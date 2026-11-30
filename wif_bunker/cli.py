"""CLI entry point for WIF Bunker (pure-Python OIDC WIF + pluggable hardware signers)."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import threading
from pathlib import Path
from typing import Any

import google.auth
import google.auth.exceptions
import requests
from google.auth.transport.requests import Request as GoogleAuthRequest

from wif_bunker import __version__
from wif_bunker.agent import run_agent_foreground, start_agent
from wif_bunker.config import (
    DEFAULT_AGENT_ADC_FILE,
    DEFAULT_AGENT_REFRESH_MARGIN_SECONDS,
    DEFAULT_EXECUTABLE_ADC_FILE,
    DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS,
    SIGNER_TYPES,
    BunkerConfig,
    WorkloadConfig,
    infer_project_from_sa_email,
    resolve_config_path,
)
from wif_bunker.gcp_client import GCPClient
from wif_bunker.guided import (
    DEFAULT_GUIDED_PROVIDER_ID,
    DEFAULT_JWKS_FILENAME,
    GCP_SETUP_MODES,
    default_workload_subject,
    format_console_guide,
    format_gcloud_guide,
    prompt_gcp_mode,
    prompt_guided_verification,
    resolve_manual_gcp_targets,
)
from wif_bunker.interactive import prompt_gcp_targets, prompt_hardware_key
from wif_bunker.modes import (
    _classify_adc_file,
    _probe_agent_endpoint,
    _run_status,
    _run_version,
)
from wif_bunker.oidc import (
    build_executable_adc_config,
    build_jwks_from_signer,
    format_executable_response,
    mint_google_access_token,
    mint_oidc_jwt,
    verify_project_access,
)
from wif_bunker.signers import load_signer
from wif_bunker.utils import (
    SYM_FAIL,
    SYM_OK,
    _CleanFormatter,
    format_env_cmd,
    format_unset_env_cmd,
    persist_env_vars,
    preflight_check_write_access,
    set_redaction,
    with_retries,
    write_secure_file,
)

logger = logging.getLogger(__name__)


def _add_signer_args(parser: argparse.ArgumentParser) -> None:
    """Attach hardware/software signer selection flags to *parser*."""
    group = parser.add_argument_group(
        "Hardware signer options (uses a pre-existing key — see https://github.com/jay0lee/dpop-signers)"
    )
    group.add_argument(
        "--signer",
        choices=list(SIGNER_TYPES),
        help=(
            "Signer backend to use (linux-tpm, windows-certstore, macos-secureenclave, "
            "yubikey, pkcs11, fido2-previewsign, software)."
        ),
    )
    group.add_argument("--key-id", help="Optional custom JWK 'kid' override.")

    # Linux TPM 2.0
    group.add_argument(
        "--tpm-handle",
        help="Linux TPM 2.0 persistent handle (e.g. 0x81000001). Used with --signer linux-tpm.",
    )
    group.add_argument("--tpm-tcti", help="Optional TPM2 TCTI string (default: TPM2TOOLS_TCTI or /dev/tpmrm0).")
    group.add_argument("--tpm-auth", help="Optional TPM key authorization password.")

    # Windows Certificate Store / TPM CNG
    group.add_argument(
        "--windows-subject",
        help="Certificate CN in Windows Cert Store (e.g. 'WIF Bunker'). Used with --signer windows-certstore.",
    )
    group.add_argument(
        "--windows-thumbprint",
        help="Certificate SHA-1 thumbprint in Windows Cert Store. Used with --signer windows-certstore.",
    )
    group.add_argument(
        "--windows-store",
        choices=["current_user", "local_machine"],
        default="current_user",
        help="Windows Cert Store location (default: current_user).",
    )

    # macOS Secure Enclave
    group.add_argument(
        "--macos-label",
        help="CTK identity label in macOS Secure Enclave. Used with --signer macos-secureenclave.",
    )
    group.add_argument(
        "--macos-tag",
        help="Application tag for raw key in macOS Keychain/SE. Used with --signer macos-secureenclave.",
    )

    # YubiKey PIV
    group.add_argument(
        "--yubikey-slot",
        default="9c",
        choices=["9a", "9c", "9d", "9e"],
        help="YubiKey PIV slot (default: 9c).",
    )
    group.add_argument("--yubikey-serial", type=int, help="YubiKey serial number (if multiple connected).")
    group.add_argument("--yubikey-pin", help="YubiKey PIV PIN (omit to prompt interactively if needed).")

    # PKCS#11
    group.add_argument("--pkcs11-uri", help="RFC 7512 pkcs11: URI. Used with --signer pkcs11.")
    group.add_argument("--pkcs11-module", help="Optional PKCS#11 shared library path override.")
    group.add_argument("--pkcs11-pin", help="Optional PKCS#11 PIN override.")

    # FIDO2 CTAP 2.3 previewSign
    group.add_argument(
        "--fido2-credential",
        help="Path to FIDO2 previewSign credential JSON file. Used with --signer fido2-previewsign.",
    )
    group.add_argument("--fido2-pin", help="Optional FIDO2 PIN (if required by authenticator).")

    # Software PEM (CI / testing)
    group.add_argument(
        "--software-key-file",
        help="Path to a PEM private key (ES256/RS256) for CI/testing. Used with --signer software.",
    )


def _infer_signer_type(args: argparse.Namespace) -> str | None:
    """Infer signer backend type when an unambiguous backend flag was passed."""
    flag_map = (
        (bool(args.tpm_handle), "linux-tpm"),
        (bool(args.windows_subject or args.windows_thumbprint), "windows-certstore"),
        (bool(args.macos_label or args.macos_tag), "macos-secureenclave"),
        (bool(args.pkcs11_uri or args.pkcs11_module), "pkcs11"),
        (bool(args.fido2_credential), "fido2-previewsign"),
        (bool(args.software_key_file), "software"),
    )
    for matched, stype in flag_map:
        if matched:
            return stype
    return None


def _populate_linux_tpm_args(args: argparse.Namespace, _parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    cfg["handle"] = args.tpm_handle or "0x81000001"
    if args.tpm_tcti:
        cfg["tcti"] = args.tpm_tcti
    if args.tpm_auth:
        cfg["auth"] = args.tpm_auth


def _populate_windows_args(args: argparse.Namespace, parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    if not args.windows_subject and not args.windows_thumbprint:
        parser.error("--signer windows-certstore requires --windows-subject or --windows-thumbprint.")
    if args.windows_subject:
        cfg["subject"] = args.windows_subject
    if args.windows_thumbprint:
        cfg["thumbprint"] = args.windows_thumbprint
    cfg["store_location"] = args.windows_store


def _populate_macos_args(args: argparse.Namespace, parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    if not args.macos_label and not args.macos_tag:
        parser.error("--signer macos-secureenclave requires --macos-label or --macos-tag.")
    if args.macos_label:
        cfg["label"] = args.macos_label
    if args.macos_tag:
        cfg["tag"] = args.macos_tag


def _populate_yubikey_args(args: argparse.Namespace, _parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    cfg["slot"] = args.yubikey_slot
    if args.yubikey_serial is not None:
        cfg["serial"] = args.yubikey_serial
    if args.yubikey_pin is not None:
        cfg["pin"] = args.yubikey_pin


def _populate_pkcs11_args(args: argparse.Namespace, parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    if not args.pkcs11_uri and not args.pkcs11_module:
        parser.error("--signer pkcs11 requires --pkcs11-uri (or --pkcs11-module).")
    if args.pkcs11_uri:
        cfg["uri"] = args.pkcs11_uri
    if args.pkcs11_module:
        cfg["module_path"] = args.pkcs11_module
    if args.pkcs11_pin is not None:
        cfg["pin"] = args.pkcs11_pin


def _populate_fido2_args(args: argparse.Namespace, parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    if not args.fido2_credential:
        parser.error("--signer fido2-previewsign requires --fido2-credential.")
    cfg["credential_file"] = str(Path(args.fido2_credential).resolve())
    if args.fido2_pin is not None:
        cfg["pin"] = args.fido2_pin


def _populate_software_args(args: argparse.Namespace, parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    if not args.software_key_file:
        parser.error("--signer software requires --software-key-file.")
    cfg["key_file"] = str(Path(args.software_key_file).resolve())


_SIGNER_ARG_POPULATORS = {
    "linux-tpm": _populate_linux_tpm_args,
    "windows-certstore": _populate_windows_args,
    "macos-secureenclave": _populate_macos_args,
    "yubikey": _populate_yubikey_args,
    "pkcs11": _populate_pkcs11_args,
    "fido2-previewsign": _populate_fido2_args,
    "software": _populate_software_args,
}


def _is_interactive() -> bool:
    """Return True when stdin is attached to an interactive terminal."""
    return bool(sys.stdin and sys.stdin.isatty())


def _signer_config_from_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Build a serializable ``signer`` config dictionary from CLI flags (or interactive discovery)."""
    stype = args.signer or _infer_signer_type(args)
    if not stype:
        if _is_interactive():
            return prompt_hardware_key(key_id=args.key_id)
        parser.error(
            "Please specify --signer (e.g. linux-tpm, windows-certstore, "
            "macos-secureenclave, yubikey, pkcs11, fido2-previewsign, software)."
        )

    cfg: dict[str, Any] = {"type": stype}
    if args.key_id:
        cfg["key_id"] = args.key_id

    populator = _SIGNER_ARG_POPULATORS.get(stype)
    if populator is not None:
        populator(args, parser, cfg)

    return cfg


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="wif-bunker",
        description="WIF Bunker — Hardware-backed Google Cloud service account credentials",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging.")
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable redaction of credentials in log output (local debugging only).",
    )

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--debug", action="store_true", default=argparse.SUPPRESS, help="Enable verbose debug logging.")
    common.add_argument(
        "--no-redact",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable redaction of credentials in log output (local debugging only).",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # ── setup ──
    p_setup = subparsers.add_parser(
        "setup",
        parents=[common],
        help="Connect a hardware key to Google Cloud (run with no flags for guided setup).",
        description=(
            "Connect a hardware key to Google Cloud Workload Identity Federation. "
            "Run 'wif-bunker setup' with no arguments for guided interactive setup "
            "(auto-detects your hardware key), or pass flags below for scripting."
        ),
    )
    _add_signer_args(p_setup)

    gcp_group = p_setup.add_argument_group("GCP service account, project & WIF pool options")
    sa_grp = gcp_group.add_mutually_exclusive_group()
    sa_grp.add_argument(
        "--service-account",
        dest="service_account",
        metavar="SA_EMAIL",
        help="Existing GCP service account email to bind (e.g. my-sa@my-proj.iam.gserviceaccount.com).",
    )
    sa_grp.add_argument(
        "--use-service-account",
        dest="service_account",
        help=argparse.SUPPRESS,  # Kept for backwards compatibility
    )
    sa_grp.add_argument(
        "--no-service-account",
        action="store_true",
        help="Authenticate directly as the federated WIF identity (no service account impersonation).",
    )

    gcp_group.add_argument(
        "--project",
        dest="project",
        metavar="PROJECT_ID",
        help="Existing GCP project ID for the WIF pool (inferred automatically from --service-account when omitted).",
    )
    gcp_group.add_argument(
        "--use-project",
        dest="project",
        help=argparse.SUPPRESS,  # Kept for backwards compatibility
    )
    gcp_group.add_argument(
        "--project-number",
        metavar="NUMBER",
        help="GCP project number (optional; avoids resourcemanager.projects.get or required with --skip-gcp).",
    )

    pool_grp = gcp_group.add_mutually_exclusive_group()
    pool_grp.add_argument("--use-pool", metavar="POOL_ID", help="Reuse an existing WIF pool ID.")
    pool_grp.add_argument("--create-pool", metavar="POOL_ID", help="Create a WIF pool with this ID.")

    prov_grp = gcp_group.add_mutually_exclusive_group()
    prov_grp.add_argument(
        "--use-provider",
        metavar="PROVIDER_ID",
        help=(
            "Reuse and update an existing OIDC provider in place "
            "(PATCHes JWKS without soft-deleting; creates if missing)."
        ),
    )
    prov_grp.add_argument(
        "--create-provider",
        metavar="PROVIDER_ID",
        help="Create an OIDC provider with this custom ID.",
    )

    gcp_group.add_argument("--subject", help="Custom OIDC 'sub' claim (default: hostname or bunker-workload-<ts>).")
    gcp_group.add_argument(
        "--issuer-uri",
        help="Custom OIDC 'iss' URI (must start with https://; never fetched by Google).",
    )
    mode_grp = gcp_group.add_mutually_exclusive_group()
    mode_grp.add_argument(
        "--gcp-mode",
        dest="gcp_mode",
        choices=list(GCP_SETUP_MODES),
        default=None,
        help=(
            "How to configure Google Cloud: 'auto' calls GCP APIs directly, "
            "'gcloud' prints gcloud CLI commands, 'console' prints Cloud Console steps, "
            "'skip' only writes local files."
        ),
    )
    mode_grp.add_argument(
        "--guide",
        dest="gcp_mode",
        choices=("gcloud", "console"),
        help=argparse.SUPPRESS,
    )
    mode_grp.add_argument(
        "--skip-gcp",
        dest="gcp_mode",
        action="store_const",
        const="skip",
        help="Shorthand for '--gcp-mode skip' (write bunker.json and adc.json locally without GCP API calls).",
    )
    gcp_group.add_argument(
        "--use-adc",
        action="store_true",
        help="Authenticate automatic setup calls via existing ADC instead of browser OAuth.",
    )
    gcp_group.add_argument("--client-secrets-file", metavar="FILE", help="Custom Desktop OAuth client_secrets.json.")

    out_grp = p_setup.add_argument_group("Output options")
    out_grp.add_argument(
        "--config",
        default=None,
        help=(
            "Path to write bunker.json "
            "(default: ~/.config/wif-bunker/bunker.json, or %APPDATA%\\wif-bunker\\bunker.json)."
        ),
    )
    out_grp.add_argument(
        "--adc-file",
        default=None,
        help=f"Path to write executable ADC config (default: {DEFAULT_EXECUTABLE_ADC_FILE} alongside --config).",
    )
    out_grp.add_argument(
        "--jwks-file",
        default=None,
        help=(
            "Path to write public JWKS JSON in guided gcloud/console mode "
            f"(default: {DEFAULT_JWKS_FILENAME} alongside --config)."
        ),
    )
    out_grp.add_argument(
        "--no-adc",
        dest="write_executable_adc",
        action="store_false",
        default=True,
        help=(
            f"Do not write an executable-mode {DEFAULT_EXECUTABLE_ADC_FILE} "
            f"(only write bunker.json; run 'wif-bunker agent' to create {DEFAULT_AGENT_ADC_FILE})."
        ),
    )
    out_grp.add_argument(
        "--write-executable-adc",
        dest="write_executable_adc",
        action="store_true",
        help=argparse.SUPPRESS,  # Now the default; kept for backwards compatibility
    )
    out_grp.add_argument(
        "--executable-cache-file",
        help=(
            "Path for caching signed OIDC JWTs in executable ADC mode "
            "(default: .wif-bunker-jwt-cache.json alongside adc.json)."
        ),
    )
    out_grp.add_argument(
        "--jwt-lifetime",
        type=int,
        default=None,
        help=(
            "Optional OIDC JWT validity in seconds written into executable ADC command "
            f"(default: {DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS})."
        ),
    )
    out_grp.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip the post-setup live STS + agent ADC verification step.",
    )

    # ── env ──
    p_env = subparsers.add_parser(
        "env",
        parents=[common],
        help='Print shell commands to enable WIF Bunker ADC (e.g. eval "$(wif-bunker env)").',
    )
    p_env.add_argument(
        "--config", default=None, help="Path to bunker.json (default: standard config dir or ./bunker.json)."
    )
    p_env.add_argument(
        "--adc-file",
        default=None,
        help=f"Path to ADC config (default: {DEFAULT_EXECUTABLE_ADC_FILE}, or {DEFAULT_AGENT_ADC_FILE} with --agent).",
    )
    p_env.add_argument(
        "--agent",
        action="store_true",
        help=f"Print env vars for the backup caching agent ({DEFAULT_AGENT_ADC_FILE}).",
    )
    p_env.add_argument(
        "--write-adc",
        action="store_true",
        help=f"Regenerate executable {DEFAULT_EXECUTABLE_ADC_FILE} from bunker.json before printing env vars.",
    )
    p_env.add_argument(
        "--executable-cache-file",
        help="Optional JWT cache file path when generating executable ADC config.",
    )
    p_env.add_argument(
        "--jwt-lifetime",
        type=int,
        default=None,
        help="Optional OIDC JWT validity in seconds when generating executable ADC config.",
    )
    p_env.add_argument(
        "--shell",
        choices=("auto", "sh", "powershell", "cmd"),
        default="auto",
        help="Shell syntax to emit (default: auto).",
    )
    p_env.add_argument(
        "--unset",
        action="store_true",
        help="Print commands to unset WIF Bunker ADC environment variables.",
    )
    p_env.add_argument(
        "--persist",
        action="store_true",
        help=(
            "Persist environment variables for future sessions "
            "(Windows User env vars or ~/.zshrc / ~/.bashrc; combine with --unset to remove)."
        ),
    )

    # ── jwk ──
    p_jwk = subparsers.add_parser(
        "jwk",
        parents=[common],
        help="Export your hardware key's public JWKS JSON (for admins or Terraform).",
    )
    _add_signer_args(p_jwk)
    p_jwk.add_argument(
        "--config",
        default=None,
        help="Optional existing bunker.json to export the saved public JWKS from.",
    )
    p_jwk.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional file path to write JWKS JSON (default: stdout).",
    )

    # ── status ──
    p_status = subparsers.add_parser(
        "status",
        parents=[common],
        help="Inspect bunker.json, active shell ADC environment, and verify live Google Cloud auth.",
    )
    p_status.add_argument(
        "--config", default=None, help="Path to bunker.json (default: standard config dir or ./bunker.json)."
    )
    p_status.add_argument(
        "--adc-file",
        default=None,
        help=f"Path to executable ADC config (default: {DEFAULT_EXECUTABLE_ADC_FILE} alongside --config).",
    )
    p_status.add_argument(
        "--agent-adc-file",
        default=None,
        help=f"Path to optional agent ADC config (default: {DEFAULT_AGENT_ADC_FILE} alongside --adc-file).",
    )

    # ── agent ──
    p_agent = subparsers.add_parser(
        "agent",
        parents=[common],
        help="Run the optional localhost token-caching agent (writes adc-agent.json).",
    )
    p_agent.add_argument(
        "--config", default=None, help="Path to bunker.json (default: standard config dir or ./bunker.json)."
    )
    p_agent.add_argument(
        "--adc-file",
        default=None,
        help=f"Path to write/update agent ADC config (default: {DEFAULT_AGENT_ADC_FILE} alongside --config).",
    )
    p_agent.add_argument(
        "--port",
        type=int,
        default=0,
        help="TCP port on 127.0.0.1 to bind (default: 0 = OS-assigned ephemeral port).",
    )
    p_agent.add_argument(
        "--secret-file",
        help="Explicit path for the 0600 per-session secret file (default: $XDG_RUNTIME_DIR or alongside adc.json).",
    )
    p_agent.add_argument(
        "--refresh-margin",
        type=int,
        default=DEFAULT_AGENT_REFRESH_MARGIN_SECONDS,
        help=(
            f"Refresh cached tokens when fewer than N seconds remain (default: {DEFAULT_AGENT_REFRESH_MARGIN_SECONDS})."
        ),
    )
    p_agent.add_argument(
        "--warm",
        action="store_true",
        help="Pre-mint and cache the default cloud-platform access token immediately on startup.",
    )

    # ── version (plus hidden 'versions' alias for backwards compatibility) ──
    subparsers.add_parser(
        "version",
        parents=[common],
        help="Print detailed version, signer backend, and system diagnostics.",
    )
    subparsers.add_parser("versions", parents=[common])

    # ── sign-jwt (internal Pluggable Auth helper invoked by adc.json; hidden from top-level --help) ──
    p_sign = subparsers.add_parser("sign-jwt", parents=[common])
    p_sign.add_argument(
        "--config", default=None, help="Path to bunker.json (default: standard config dir or ./bunker.json)."
    )
    p_sign.add_argument(
        "--lifetime",
        type=int,
        default=DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS,
        help=f"OIDC JWT validity in seconds (default: {DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS}).",
    )
    p_sign.add_argument(
        "--output-file",
        help="Optional cache file path to also write the Pluggable Auth JSON response (mode 0600).",
    )
    p_sign.add_argument(
        "--raw",
        action="store_true",
        help="Print only the compact JWT string instead of the Pluggable Auth JSON envelope.",
    )

    return parser


def _resolve_self_command() -> str:
    """Return an executable command prefix for invoking ``wif-bunker``.

    Uses ``os.path.abspath`` (NOT ``Path.resolve()``) so Python virtual
    environment symlinks are preserved and the subprocess stays inside the venv.
    Uses POSIX forward slashes so Google's Pluggable Auth parser
    (``shlex.split(..., posix=True)``) preserves paths cleanly on Windows too.
    """
    if getattr(sys, "frozen", False):
        return f'"{Path(os.path.abspath(sys.executable)).as_posix()}"'
    argv0 = Path(os.path.abspath(sys.argv[0]))
    if argv0.name == "__main__.py" or argv0.suffix == ".py":
        return f'"{Path(os.path.abspath(sys.executable)).as_posix()}" -m wif_bunker'
    if argv0.exists():
        return f'"{argv0.as_posix()}"'
    return "wif-bunker"


def _verify_setup_end_to_end(
    bunker_cfg: BunkerConfig,
    signer: Any,
    bunker_path: Path,
    *,
    max_attempts: int = 15,
) -> None:
    """Run live OIDC STS exchange + localhost agent ADC verification after setup."""
    logger.info("=== Verifying End-to-End OIDC WIF Authentication ===")

    @with_retries(
        max_attempts=max_attempts,
        expected_errors=(400, 403, 404),
        retryable_exceptions=(google.auth.exceptions.RefreshError, google.auth.exceptions.OAuthError),
        retry_msg="Waiting for WIF/IAM propagation",
    )
    def _mint_with_retry() -> str:
        token, _exp = mint_google_access_token(
            bunker_cfg,
            signer,
            scopes=["https://www.googleapis.com/auth/cloud-platform"],
        )
        return token

    token = _mint_with_retry()
    logger.info("%s Direct OIDC STS token exchange succeeded!", SYM_OK)
    if bunker_cfg.service_account_email:
        logger.info("   Service Account:  %s", bunker_cfg.service_account_email)
    try:
        proj_result = verify_project_access(token, bunker_cfg.project_id, timeout=15)
        logger.info("   Target Project:   %s", proj_result.get("name"))
    except requests.exceptions.HTTPError as exc:
        if exc.response is None or exc.response.status_code != 403:
            raise
        logger.info("   (Skipped resourcemanager.projects.get check — normal for least-privilege service accounts)")

    # Also prove standard google-auth ADC works against our localhost agent
    verify_adc_path = bunker_path.parent / ".adc-verify.json"
    server, tmp_adc, tmp_secret = start_agent(
        bunker_cfg,
        signer,
        port=0,
        adc_path=verify_adc_path,
    )
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    prev_gac = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    try:
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = str(tmp_adc)
        adc_creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        adc_creds.refresh(GoogleAuthRequest())
        logger.info("%s Stock google-auth ADC verification succeeded!", SYM_OK)
    finally:
        if prev_gac is None:
            os.environ.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
        else:
            os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = prev_gac
        server.shutdown()
        server.server_close()
        server.token_cache.close()
        for cleanup in (tmp_secret, tmp_adc):
            try:
                if cleanup.exists():
                    cleanup.unlink()
            except OSError:
                pass


def _validate_setup_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Validate flag combinations and infer ``args.project`` from ``--service-account``."""
    if args.use_adc and args.client_secrets_file:
        parser.error("--use-adc and --client-secrets-file are mutually exclusive.")
    if args.issuer_uri and not args.issuer_uri.startswith("https://"):
        parser.error("--issuer-uri must start with 'https://'.")
    if args.project_number and not str(args.project_number).strip().isdigit():
        parser.error("--project-number must be numeric (e.g. 123456789012).")
    if args.gcp_mode in ("gcloud", "console", "skip") and (args.use_adc or args.client_secrets_file):
        parser.error(f"--use-adc and --client-secrets-file only apply to '--gcp-mode auto' (got '{args.gcp_mode}').")
    if not args.project and args.service_account:
        args.project = infer_project_from_sa_email(args.service_account)

    if args.gcp_mode is None and (args.use_adc or args.client_secrets_file or not _is_interactive()):
        args.gcp_mode = "auto"

    if args.gcp_mode == "skip":
        if not args.project_number:
            parser.error("--skip-gcp requires --project-number.")
        if not args.service_account and not args.no_service_account:
            parser.error("--skip-gcp requires --service-account SA_EMAIL (or --no-service-account).")
        if not args.project:
            parser.error("--skip-gcp requires --project PROJECT_ID (or a standard --service-account email).")
        if not args.use_provider and not args.create_provider:
            parser.error("--skip-gcp requires --use-provider PROVIDER_ID matching the pre-created WIF provider.")
        return

    if not _is_interactive():
        if not args.service_account and not args.no_service_account:
            parser.error("Please specify --service-account SA_EMAIL (or --no-service-account).")
        if not args.project:
            parser.error("Please specify --project PROJECT_ID (could not infer from --service-account).")
        if args.gcp_mode in ("gcloud", "console") and not args.project_number:
            parser.error(f"--gcp-mode {args.gcp_mode} requires --project-number when running non-interactively.")


def _apply_workload_overrides(args: argparse.Namespace, config: WorkloadConfig) -> None:
    """Apply pool, provider, subject, and issuer CLI overrides onto *config*."""
    if args.use_pool:
        config.pool_id = args.use_pool
    elif args.create_pool:
        config.pool_id = args.create_pool
    if args.use_provider:
        config.provider_id = args.use_provider
        config.issuer_uri = f"https://wif-bunker.internal/{config.provider_id}"
    elif args.create_provider:
        config.provider_id = args.create_provider
        config.issuer_uri = f"https://wif-bunker.internal/{config.provider_id}"
    if args.subject:
        config.subject = args.subject
    if args.issuer_uri:
        config.issuer_uri = args.issuer_uri


def _provision_gcp_wif(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    config: WorkloadConfig,
    jwks: dict[str, Any],
) -> tuple[str, str | None, str]:
    """Configure WIF Pool, OIDC Provider, and SA IAM binding (or skip when ``--gcp-mode skip``)."""
    if args.gcp_mode == "skip":
        config.project_id = args.project
        project_number = str(args.project_number).strip()
        sa_email = None if args.no_service_account else args.service_account
        logger.info("=== 2) Skipping GCP Admin API Calls (--skip-gcp) ===")
        logger.info("    Project:        %s (%s)", config.project_id, project_number)
        logger.info("    WIF Pool:       %s", config.pool_id)
        logger.info("    WIF Provider:   %s", config.provider_id)
        logger.info("    Issuer URI:     %s", config.issuer_uri)
        logger.info("    Subject (sub):  %s", config.subject)
        if sa_email:
            logger.info("    Service Acct:   %s", sa_email)
        return project_number, sa_email, config.provider_id

    with GCPClient(
        use_adc=args.use_adc,
        client_secrets_file=args.client_secrets_file,
    ) as client:
        if _is_interactive() and (not args.project or (not args.service_account and not args.no_service_account)):
            prompt_gcp_targets(args, client)
            if not args.project and args.service_account:
                args.project = infer_project_from_sa_email(args.service_account)
        if not args.project:
            parser.error("Please specify --project PROJECT_ID.")
        if not args.service_account and not args.no_service_account:
            parser.error("Please specify --service-account SA_EMAIL (or --no-service-account).")

        config.project_id = args.project
        sa_email = None if args.no_service_account else args.service_account

        # Step 2: Verify existing GCP project & service account
        logger.info("=== 2) Using GCP Project: %s ===", config.project_id)
        project_number = (
            str(args.project_number).strip() if args.project_number else client.get_project_number(config.project_id)
        )
        logger.info("    Project number: %s", project_number)
        if sa_email:
            client.verify_service_account_exists(sa_email)
            logger.info("    Service account: %s", sa_email)

        # Step 3: WIF Pool + Static-JWKS OIDC Provider
        logger.info("=== 3) Configuring Static-JWKS OIDC WIF Provider ===")
        provider_id = client.setup_wif_infrastructure(
            config=config,
            project_number=project_number,
            jwks=jwks,
            reuse_pool=bool(args.use_pool),
            reuse_provider=bool(args.use_provider),
        )

        # Step 4: Service Account IAM Binding
        logger.info("=== 4) Applying Service Account IAM Binding ===")
        client.apply_iam_bindings(
            project_number=project_number,
            workload_cn=config.subject,
            pool_id=config.pool_id,
            sa_email=sa_email,
        )
    return project_number, sa_email, provider_id


def _save_local_configs(
    args: argparse.Namespace,
    *,
    config: WorkloadConfig,
    project_number: str,
    provider_id: str,
    sa_email: str | None,
    signer_cfg: dict[str, Any],
    jwk_entry: dict[str, Any],
    bunker_path: Path,
) -> tuple[BunkerConfig, Path]:
    """Write ``bunker.json`` and optional executable ``adc.json``."""
    audience = (
        f"//iam.googleapis.com/projects/{project_number}"
        f"/locations/global/workloadIdentityPools/{config.pool_id}"
        f"/providers/{provider_id}"
    )
    bunker_cfg = BunkerConfig(
        project_id=config.project_id,
        project_number=project_number,
        pool_id=config.pool_id,
        provider_id=provider_id,
        audience=audience,
        issuer_uri=config.issuer_uri,
        subject=config.subject,
        service_account_email=sa_email,
        signer=signer_cfg,
        public_jwk=jwk_entry,
    )
    bunker_cfg.save(bunker_path)
    adc_path = Path(args.adc_file).resolve() if args.adc_file else bunker_path.parent / DEFAULT_EXECUTABLE_ADC_FILE
    if args.write_executable_adc:
        _write_executable_adc_file(
            bunker_cfg,
            bunker_path=bunker_path,
            adc_path=adc_path,
            executable_cache_file=args.executable_cache_file,
            jwt_lifetime=args.jwt_lifetime,
        )
    return bunker_cfg, adc_path


def _log_setup_complete_banner(*, write_executable_adc: bool, adc_path: Path) -> None:
    """Print the post-setup shell activation banner."""
    logger.info("")
    logger.info("=" * 70)
    logger.info("WIF Bunker OIDC Setup Complete!")
    if write_executable_adc:
        logger.info("")
        logger.info("Ready to use immediately (1 HW sign/hour):")
        if sys.platform == "win32":
            logger.info("  wif-bunker env | Invoke-Expression")
            logger.info("  (Tip: run 'wif-bunker env --persist' to set User environment variables permanently)")
        else:
            logger.info('  eval "$(wif-bunker env)"')
            logger.info("  (Tip: run 'wif-bunker env --persist' to add this to ~/.zshrc or ~/.bashrc)")
        logger.info("")
        logger.info("Or set the environment variables manually:")
        logger.info("  %s", format_env_cmd("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1"))
        logger.info("  %s", format_env_cmd("GOOGLE_APPLICATION_CREDENTIALS", str(adc_path)))
    else:
        logger.info("")
        logger.info("Generate adc.json and print shell exports anytime with:")
        logger.info("  wif-bunker env")
    logger.info("=" * 70)


def _cmd_setup(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Execute ``wif-bunker setup``."""
    _validate_setup_args(args, parser)

    signer_cfg = _signer_config_from_args(args, parser)
    bunker_path = resolve_config_path(args.config, for_setup=True).resolve()
    try:
        bunker_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except PermissionError:
        pass
    preflight_check_write_access(bunker_path.parent)

    # Step 1: Load the user's pre-existing hardware key & build JWKS
    logger.info("=== 1) Loading Pre-Existing Hardware Key (%s) ===", signer_cfg["type"])
    signer = load_signer(signer_cfg)
    jwks, jwk_entry = build_jwks_from_signer(signer)
    logger.info("    Algorithm: %s", jwk_entry["alg"])
    logger.info("    Key ID:    %s", jwk_entry["kid"])

    if args.gcp_mode is None:
        args.gcp_mode = prompt_gcp_mode()

    config = WorkloadConfig()
    if args.gcp_mode in ("gcloud", "console"):
        config.provider_id = DEFAULT_GUIDED_PROVIDER_ID
        config.issuer_uri = f"https://wif-bunker.internal/{config.provider_id}"
        config.subject = default_workload_subject()
    _apply_workload_overrides(args, config)

    if args.gcp_mode in ("gcloud", "console"):
        project_id, project_number, sa_email = resolve_manual_gcp_targets(args, parser, interactive=_is_interactive())
        config.project_id = project_id
        jwks_path = Path(args.jwks_file).resolve() if args.jwks_file else bunker_path.parent / DEFAULT_JWKS_FILENAME
        jwks_path.parent.mkdir(parents=True, exist_ok=True)
        jwks_path.write_text(json.dumps(jwks, indent=2) + "\n", encoding="utf-8")

        bunker_cfg, adc_path = _save_local_configs(
            args,
            config=config,
            project_number=project_number,
            provider_id=config.provider_id,
            sa_email=sa_email,
            signer_cfg=signer_cfg,
            jwk_entry=jwk_entry,
            bunker_path=bunker_path,
        )
        logger.info("=== 2) Local Configuration & Public Key Saved ===")
        logger.info("    Public JWKS:    %s", jwks_path)
        logger.info("    Bunker config:  %s", bunker_path)
        if args.write_executable_adc:
            logger.info("    ADC config:     %s", adc_path)

        guide_fn = format_gcloud_guide if args.gcp_mode == "gcloud" else format_console_guide
        logger.info(
            "%s",
            guide_fn(
                bunker_cfg,
                jwks_path=jwks_path,
                reuse_pool=bool(args.use_pool),
                reuse_provider=bool(args.use_provider),
            ),
        )

        if args.skip_verify or not _is_interactive():
            logger.info("Once Google Cloud is configured, test live auth anytime with: wif-bunker status")
        else:
            prompt_guided_verification(
                lambda: _verify_setup_end_to_end(bunker_cfg, signer, bunker_path, max_attempts=4)
            )
        _log_setup_complete_banner(write_executable_adc=args.write_executable_adc, adc_path=adc_path)
        return

    project_number, sa_email, provider_id = _provision_gcp_wif(args, parser, config, jwks)
    bunker_cfg, adc_path = _save_local_configs(
        args,
        config=config,
        project_number=project_number,
        provider_id=provider_id,
        sa_email=sa_email,
        signer_cfg=signer_cfg,
        jwk_entry=jwk_entry,
        bunker_path=bunker_path,
    )
    logger.info("=== 5) Configuration Saved: %s ===", bunker_path)
    if args.write_executable_adc:
        logger.info("    Executable ADC config written: %s", adc_path)

    if not args.skip_verify:
        _verify_setup_end_to_end(bunker_cfg, signer, bunker_path)

    _log_setup_complete_banner(write_executable_adc=args.write_executable_adc, adc_path=adc_path)


def _write_executable_adc_file(
    bunker_cfg: BunkerConfig,
    *,
    bunker_path: Path,
    adc_path: Path,
    executable_cache_file: str | None = None,
    jwt_lifetime: int | None = None,
) -> Path:
    """Write an executable-mode ``adc.json`` with a sibling JWT cache file."""
    cache_file = (
        Path(executable_cache_file).resolve()
        if executable_cache_file
        else adc_path.parent / ".wif-bunker-jwt-cache.json"
    )
    exec_adc = build_executable_adc_config(
        bunker_cfg,
        bunker_config_path=bunker_path,
        command_path=_resolve_self_command(),
        output_file=cache_file,
        jwt_lifetime_seconds=jwt_lifetime,
    )
    write_secure_file(adc_path, json.dumps(exec_adc, indent=2) + "\n")
    return adc_path


def _cmd_env(args: argparse.Namespace) -> None:
    """Execute ``wif-bunker env`` (print copy-pasteable/eval-able shell env vars)."""
    if args.unset:
        if args.persist:
            loc = persist_env_vars(
                {
                    "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES": "",
                    "GOOGLE_APPLICATION_CREDENTIALS": "",
                },
                unset=True,
            )
            logger.warning("Removed persisted environment variables from %s", loc)
        print(format_unset_env_cmd("GOOGLE_APPLICATION_CREDENTIALS", shell=args.shell))
        print(format_unset_env_cmd("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", shell=args.shell))
        return

    bunker_path = resolve_config_path(args.config, for_setup=False).resolve()
    if args.agent:
        adc_path = Path(args.adc_file).resolve() if args.adc_file else bunker_path.parent / DEFAULT_AGENT_ADC_FILE
        kind, adc_cfg = _classify_adc_file(adc_path)
        if kind == "missing":
            raise FileNotFoundError(
                f"Agent ADC config not found: {adc_path}\n"
                f"Start the backup agent first: wif-bunker agent --config {bunker_path}"
            )
        if kind == "agent" and adc_cfg is not None:
            token_url = str(adc_cfg.get("token_url", ""))
            if _probe_agent_endpoint(token_url) is None:
                logger.warning("WIF Bunker agent does not appear to be running at %s", token_url)
        if args.persist:
            loc = persist_env_vars({"GOOGLE_APPLICATION_CREDENTIALS": str(adc_path)})
            logger.warning("Persisted environment variables to %s", loc)
        print(format_env_cmd("GOOGLE_APPLICATION_CREDENTIALS", str(adc_path), shell=args.shell))
        return

    adc_path = Path(args.adc_file).resolve() if args.adc_file else bunker_path.parent / DEFAULT_EXECUTABLE_ADC_FILE
    kind, _ = _classify_adc_file(adc_path)
    if args.write_adc or kind != "executable":
        bunker_cfg = BunkerConfig.load(bunker_path)
        _write_executable_adc_file(
            bunker_cfg,
            bunker_path=bunker_path,
            adc_path=adc_path,
            executable_cache_file=args.executable_cache_file,
            jwt_lifetime=args.jwt_lifetime,
        )
        logger.warning("Generated executable ADC config: %s", adc_path)

    if args.persist:
        loc = persist_env_vars(
            {
                "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES": "1",
                "GOOGLE_APPLICATION_CREDENTIALS": str(adc_path),
            }
        )
        logger.warning("Persisted environment variables to %s", loc)

    print(format_env_cmd("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1", shell=args.shell))
    print(format_env_cmd("GOOGLE_APPLICATION_CREDENTIALS", str(adc_path), shell=args.shell))


def _cmd_jwk(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Execute ``wif-bunker jwk`` (export RFC 7517 public JWKS JSON)."""
    if args.config and not (args.signer or _infer_signer_type(args)):
        bunker_cfg = BunkerConfig.load(resolve_config_path(args.config, for_setup=False))
        jwks: dict[str, Any] = {"keys": [bunker_cfg.public_jwk]}
    else:
        signer_cfg = _signer_config_from_args(args, parser)
        signer = load_signer(signer_cfg)
        jwks, _ = build_jwks_from_signer(signer)

    rendered = json.dumps(jwks, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        logger.info("JWKS written to %s", out_path)
    else:
        print(rendered)


def _cmd_agent(args: argparse.Namespace) -> None:
    """Execute ``wif-bunker agent``."""
    bunker_path = resolve_config_path(args.config, for_setup=False).resolve()
    bunker_cfg = BunkerConfig.load(bunker_path)
    signer = load_signer(bunker_cfg.signer)
    adc_path = Path(args.adc_file) if args.adc_file else bunker_path.parent / DEFAULT_AGENT_ADC_FILE
    run_agent_foreground(
        bunker_cfg,
        signer,
        port=args.port,
        adc_path=adc_path,
        secret_path=args.secret_file,
        refresh_margin_seconds=args.refresh_margin,
        eager_warm=args.warm,
    )


def _cmd_sign_jwt(args: argparse.Namespace) -> None:
    """Execute ``wif-bunker sign-jwt`` (daemon-less pluggable auth executable)."""
    bunker_path = resolve_config_path(args.config, for_setup=False).resolve()
    bunker_cfg = BunkerConfig.load(bunker_path)
    signer = load_signer(bunker_cfg.signer)

    jwt_str, exp = mint_oidc_jwt(
        signer,
        issuer_uri=bunker_cfg.issuer_uri,
        audience=bunker_cfg.audience,
        subject=bunker_cfg.subject,
        lifetime_seconds=args.lifetime,
        kid=bunker_cfg.public_jwk.get("kid"),
    )

    if args.raw:
        print(jwt_str)
        return

    payload = format_executable_response(jwt_str, exp)
    serialized = json.dumps(payload)
    if args.output_file:
        write_secure_file(Path(args.output_file), serialized + "\n")
    print(serialized)


def _main_impl() -> None:
    """Parse arguments and dispatch WIF Bunker subcommands."""
    parser = _build_arg_parser()
    args = parser.parse_args()

    # Google's Pluggable Auth (google.auth.pluggable) merges stderr into stdout
    # (stderr=subprocess.STDOUT) and calls json.loads() on the combined output.
    # Suppress INFO/WARNING logs during `sign-jwt` unless --debug is set so
    # signer init messages never corrupt the Pluggable Auth JSON envelope.
    if args.command == "sign-jwt":
        log_stream = sys.stderr
        log_level = logging.DEBUG if args.debug else logging.ERROR
    elif args.command == "env":
        log_stream = sys.stderr
        log_level = logging.DEBUG if args.debug else logging.WARNING
    elif args.command == "jwk":
        log_stream = sys.stderr
        log_level = logging.DEBUG if args.debug else logging.INFO
    else:
        log_stream = None
        log_level = logging.DEBUG if args.debug else logging.INFO

    handler = logging.StreamHandler(log_stream)
    handler.setFormatter(_CleanFormatter())
    logging.basicConfig(
        level=log_level,
        handlers=[handler],
        force=True,
    )

    if args.no_redact:
        set_redaction(False)

    if args.command in ("version", "versions"):
        _run_version()
        return

    if args.command == "setup":
        _cmd_setup(args, parser)
    elif args.command == "agent":
        _cmd_agent(args)
    elif args.command == "env":
        _cmd_env(args)
    elif args.command == "jwk":
        _cmd_jwk(args, parser)
    elif args.command == "sign-jwt":
        _cmd_sign_jwt(args)
    elif args.command == "status":
        _run_status(config_path=args.config, adc_path=args.adc_file, agent_adc_path=args.agent_adc_file)
    else:
        parser.print_help()


def main() -> None:
    """Top-level CLI entry point with clean error formatting."""
    try:
        _main_impl()
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "?"
        body = exc.response.text if exc.response is not None else str(exc)
        req_info = f"\n    {exc.request.method} {exc.request.url}" if exc.request is not None else ""
        logger.error("%s GCP API call failed (HTTP %s).%s\n%s", SYM_FAIL, status, req_info, body)
        sys.exit(1)
    except (RuntimeError, ValueError, FileNotFoundError) as exc:
        logger.error("%s %s", SYM_FAIL, exc)
        sys.exit(1)
    except google.auth.exceptions.GoogleAuthError as exc:
        logger.error("%s Google authentication error: %s", SYM_FAIL, exc)
        sys.exit(1)
    except TimeoutError as exc:
        logger.error("%s Operation timed out: %s", SYM_FAIL, exc)
        sys.exit(1)
    except KeyboardInterrupt:
        logger.info("\nInterrupted.")
        sys.exit(130)


if __name__ == "__main__":
    main()
