"""Command-line argument parser definitions for WIF Bunker."""

from __future__ import annotations

import argparse
from typing import Any

from wif_bunker import __version__
from wif_bunker.config import (
    DEFAULT_AGENT_ADC_FILE,
    DEFAULT_AGENT_REFRESH_MARGIN_SECONDS,
    DEFAULT_EXECUTABLE_ADC_FILE,
    DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS,
    SIGNER_TYPES,
)
from wif_bunker.guided import DEFAULT_JWKS_FILENAME, GCP_SETUP_MODES


def add_signer_args(parser: argparse.ArgumentParser) -> None:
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


def _add_setup_subparser(subparsers: Any, common: argparse.ArgumentParser) -> None:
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
    add_signer_args(p_setup)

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
        help=argparse.SUPPRESS,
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
    gcp_group.add_argument("--use-project", dest="project", help=argparse.SUPPRESS)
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
    prov_grp.add_argument("--create-provider", metavar="PROVIDER_ID", help="Create an OIDC provider with this ID.")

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
    mode_grp.add_argument("--guide", dest="gcp_mode", choices=("gcloud", "console"), help=argparse.SUPPRESS)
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
        help=argparse.SUPPRESS,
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


def _add_env_subparser(subparsers: Any, common: argparse.ArgumentParser) -> None:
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


def _add_other_subparsers(subparsers: Any, common: argparse.ArgumentParser) -> None:
    p_jwk = subparsers.add_parser(
        "jwk",
        parents=[common],
        help="Export your hardware key's public JWKS JSON (for admins or Terraform).",
    )
    add_signer_args(p_jwk)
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

    subparsers.add_parser(
        "version",
        parents=[common],
        help="Print detailed version, signer backend, and system diagnostics.",
    )
    subparsers.add_parser("versions", parents=[common])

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


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser and all subcommands."""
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
    _add_setup_subparser(subparsers, common)
    _add_env_subparser(subparsers, common)
    _add_other_subparsers(subparsers, common)
    return parser
