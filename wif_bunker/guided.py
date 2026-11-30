"""Guided Google Cloud setup workflows (``gcloud`` CLI and Cloud Console)."""

from __future__ import annotations

import argparse
import logging
import re
import socket
from collections.abc import Callable
from pathlib import Path

import google.auth.exceptions
import requests

from wif_bunker.config import BunkerConfig, infer_project_from_sa_email
from wif_bunker.interactive import (
    _prompt_choice,
    _prompt_project_id,
    _prompt_sa_email,
    _stderr_input,
    detect_default_gcp_project,
)
from wif_bunker.utils import SYM_WARN

logger = logging.getLogger(__name__)

GCP_SETUP_MODES = ("auto", "gcloud", "console", "skip")
DEFAULT_GUIDED_PROVIDER_ID = "bunker-oidc"
DEFAULT_JWKS_FILENAME = "jwks.json"


def default_workload_subject() -> str:
    """Return a clean, human-readable default OIDC ``sub`` derived from the local hostname."""
    try:
        raw_host = socket.gethostname().split(".", 1)[0].lower()
    except OSError:
        raw_host = ""
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", raw_host).strip("-._")[:64]
    return cleaned or "bunker-workload"


def prompt_gcp_mode(*, input_fn: Callable[[str], str] | None = None) -> str:
    """Ask how the user wants to configure Google Cloud WIF."""
    ask = input_fn or _stderr_input
    logger.info("")
    logger.info("How would you like to configure Google Cloud?")
    logger.info("  [1] Automatically — sign in and let WIF Bunker create/update WIF resources (default)")
    logger.info("  [2] Guided gcloud CLI — save local config + jwks.json and print gcloud commands")
    logger.info("  [3] Guided Cloud Console — save local config + jwks.json and print Console steps")
    choice = _prompt_choice("Select an option [1-3, default 1]: ", ("1", "2", "3"), "1", ask)
    return {"1": "auto", "2": "gcloud", "3": "console"}[choice]


def _prompt_project_number(project_id: str, ask: Callable[[str], str]) -> str:
    """Prompt until a numeric GCP project number is entered."""
    logger.info("")
    logger.info("Enter the numeric Project Number for '%s':", project_id)
    logger.info("  • Cloud Console: https://console.cloud.google.com/welcome?project=%s", project_id)
    logger.info('  • gcloud CLI:    gcloud projects describe "%s" --format="value(projectNumber)"', project_id)
    while True:
        entered = ask("GCP project number: ").strip()
        if entered.isdigit():
            return entered
        logger.info("Please enter digits only (e.g. 123456789012, not the project ID '%s').", project_id)


def resolve_manual_gcp_targets(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    *,
    interactive: bool,
    input_fn: Callable[[str], str] | None = None,
) -> tuple[str, str, str | None]:
    """Resolve ``(project_id, project_number, sa_email)`` for guided ``gcloud`` / ``console`` modes."""
    ask = input_fn or _stderr_input

    if not args.service_account and not args.no_service_account:
        if not interactive:
            parser.error(
                f"--gcp-mode {args.gcp_mode} requires --service-account SA_EMAIL (or --no-service-account) "
                "when running non-interactively."
            )
        logger.info("")
        logger.info("Target Google Cloud identity:")
        logger.info("  [1] Service account email (recommended — replaces a JSON key file)")
        logger.info("  [2] None — authenticate directly as the federated WIF identity (--no-service-account)")
        choice = _prompt_choice("Select an option [1-2, default 1]: ", ("1", "2"), "1", ask)
        if choice == "1":
            args.service_account = _prompt_sa_email(ask)
        else:
            args.no_service_account = True

    if not args.project and args.service_account:
        args.project = infer_project_from_sa_email(args.service_account)

    if not args.project:
        if not interactive:
            parser.error(
                f"--gcp-mode {args.gcp_mode} requires --project PROJECT_ID (could not infer from --service-account)."
            )
        logger.info("")
        args.project = _prompt_project_id(detect_default_gcp_project(), ask)

    if not args.project_number:
        if not interactive:
            parser.error(f"--gcp-mode {args.gcp_mode} requires --project-number NUMBER when running non-interactively.")
        args.project_number = _prompt_project_number(args.project, ask)

    sa_email = None if args.no_service_account else args.service_account
    return str(args.project), str(args.project_number).strip(), sa_email


def _wif_principal_uri(bunker_cfg: BunkerConfig) -> str:
    """Build the ``principal://`` URI for *bunker_cfg*'s workload subject."""
    return (
        f"principal://iam.googleapis.com/projects/{bunker_cfg.project_number}"
        f"/locations/global/workloadIdentityPools/{bunker_cfg.pool_id}"
        f"/subject/{bunker_cfg.subject}"
    )


def format_gcloud_guide(
    bunker_cfg: BunkerConfig,
    *,
    jwks_path: Path,
    reuse_pool: bool = False,
    reuse_provider: bool = False,
) -> str:
    """Return step-by-step copy-pasteable ``gcloud`` commands to configure WIF."""
    proj = bunker_cfg.project_id
    pool = bunker_cfg.pool_id
    prov = bunker_cfg.provider_id
    jwks_str = str(jwks_path)
    principal = _wif_principal_uri(bunker_cfg)

    lines = [
        "",
        "=" * 70,
        "Guided Google Cloud Setup — gcloud CLI",
        "=" * 70,
        "Run these commands in a terminal with gcloud installed, or in Google Cloud Shell",
        f"(https://shell.cloud.google.com/?cloudshell_git_repo=&project={proj}):",
        f"(If using browser Cloud Shell, upload '{jwks_str}' first and pass --jwk-json-path=\"jwks.json\".)",
        "",
        "Step A — Ensure required APIs are enabled on the project:",
        (
            "  gcloud services enable iam.googleapis.com sts.googleapis.com "
            f'iamcredentials.googleapis.com --project="{proj}"'
        ),
        "",
    ]

    if reuse_pool:
        lines.append(f"Step B — Reusing existing Workload Identity Pool '{pool}'.")
    else:
        lines.extend(
            [
                "Step B — Create the Workload Identity Pool:",
                (
                    f'  gcloud iam workload-identity-pools create "{pool}" '
                    f'--project="{proj}" --location="global" --display-name="WIF Bunker Pool"'
                ),
            ]
        )
    lines.append("")

    prov_verb = "update-oidc" if reuse_provider else "create-oidc"
    prov_action = "Update" if reuse_provider else "Create"
    lines.extend(
        [
            f"Step C — {prov_action} the Static-JWKS OIDC Provider (uploads your hardware's public key):",
            (
                f'  gcloud iam workload-identity-pools providers {prov_verb} "{prov}" '
                f'--project="{proj}" --location="global" --workload-identity-pool="{pool}" '
                f'--issuer-uri="{bunker_cfg.issuer_uri}" --jwk-json-path="{jwks_str}" '
                '--attribute-mapping="google.subject=assertion.sub"'
            ),
            "",
        ]
    )

    if bunker_cfg.service_account_email:
        sa_email = bunker_cfg.service_account_email
        sa_proj = infer_project_from_sa_email(sa_email) or proj
        lines.extend(
            [
                "Step D — Allow your hardware identity to impersonate the service account:",
                (
                    f'  gcloud iam service-accounts add-iam-policy-binding "{sa_email}" '
                    f'--project="{sa_proj}" --role="roles/iam.workloadIdentityUser" '
                    f'--member="{principal}"'
                ),
            ]
        )
    else:
        lines.extend(
            [
                "Step D — Direct WIF mode (--no-service-account):",
                "  Grant resource IAM roles directly to your federated principal:",
                f"  {principal}",
            ]
        )

    lines.append("=" * 70)
    return "\n".join(lines)


def format_console_guide(
    bunker_cfg: BunkerConfig,
    *,
    jwks_path: Path,
    reuse_pool: bool = False,
    reuse_provider: bool = False,
) -> str:
    """Return step-by-step Google Cloud Console UI instructions to configure WIF."""
    proj = bunker_cfg.project_id
    pool = bunker_cfg.pool_id
    prov = bunker_cfg.provider_id
    principal = _wif_principal_uri(bunker_cfg)
    enable_url = (
        "https://console.cloud.google.com/flows/enableapi"
        f"?apiid=iam.googleapis.com,sts.googleapis.com,iamcredentials.googleapis.com&project={proj}"
    )
    pools_url = f"https://console.cloud.google.com/iam-admin/workload-identity-pools?project={proj}"

    lines = [
        "",
        "=" * 70,
        "Guided Google Cloud Setup — Cloud Console",
        "=" * 70,
        "1. Enable required APIs (one-click):",
        f"   {enable_url}",
        "   Click 'Continue' → 'Enable'.",
        "",
        "2. Configure the Workload Identity Pool & OIDC Provider:",
        f"   Open: {pools_url}",
    ]

    if reuse_pool and reuse_provider:
        lines.extend(
            [
                f"   • Open pool '{pool}' → edit provider '{prov}':",
                f"     - Issuer (URL):     {bunker_cfg.issuer_uri}",
                f"     - JWK file (JSON):  upload {jwks_path}",
                "     - Audiences:        Default audience",
                "     - Attribute mapping: google.subject = assertion.sub",
                "   • Click 'Save'.",
            ]
        )
    elif reuse_pool:
        lines.extend(
            [
                f"   • Open existing pool '{pool}' and click 'Add a provider':",
                "     - Select a provider: OpenID Connect (OIDC)",
                f"     - Provider name/ID:  {prov}",
                f"     - Issuer (URL):      {bunker_cfg.issuer_uri}",
                f"     - JWK file (JSON):   upload {jwks_path}",
                "     - Audiences:         leave 'Default audience' selected → Continue",
                "     - Attribute mapping: set google.subject = assertion.sub → Save",
            ]
        )
    else:
        lines.extend(
            [
                "   • Click 'Create pool':",
                f"     - Name / Pool ID:    {pool} → click 'Continue'",
                "   • Under 'Add a provider to pool':",
                "     - Select a provider: OpenID Connect (OIDC)",
                f"     - Provider name/ID:  {prov}",
                f"     - Issuer (URL):      {bunker_cfg.issuer_uri}",
                f"     - JWK file (JSON):   upload {jwks_path}",
                "     - Audiences:         leave 'Default audience' selected → Continue",
                "   • Under 'Configure provider attributes':",
                "     - Set google.subject = assertion.sub → click 'Save'",
            ]
        )

    lines.append("")
    if bunker_cfg.service_account_email:
        sa_email = bunker_cfg.service_account_email
        sa_proj = infer_project_from_sa_email(sa_email) or proj
        sa_url = f"https://console.cloud.google.com/iam-admin/serviceaccounts?project={sa_proj}"
        lines.extend(
            [
                "3. Grant your hardware identity access to the service account:",
                f"   Open: {sa_url}",
                f"   • Click '{sa_email}' → 'Permissions' tab → 'Grant access':",
                f"     - New principals: {principal}",
                "     - Role:           Workload Identity User (roles/iam.workloadIdentityUser)",
                "   • Click 'Save'.",
            ]
        )
    else:
        lines.extend(
            [
                "3. Direct WIF mode (--no-service-account):",
                "   Grant IAM roles on your target Google Cloud resources directly to:",
                f"     {principal}",
            ]
        )

    lines.append("=" * 70)
    return "\n".join(lines)


def prompt_guided_verification(
    verify_fn: Callable[[], None],
    *,
    input_fn: Callable[[str], str] | None = None,
) -> None:
    """Wait for the user to finish guided Cloud steps, then verify (with retry prompt on error)."""
    ask = input_fn or _stderr_input
    prompt = "\nPress Enter once you've completed the steps above to verify live authentication (or 's' to skip): "
    while True:
        ans = ask(prompt).strip().lower()
        if ans in ("s", "skip", "q", "quit"):
            logger.info("Skipped live verification. Run 'wif-bunker status' anytime to test authentication.")
            return
        try:
            verify_fn()
            return
        except (
            requests.exceptions.RequestException,
            google.auth.exceptions.GoogleAuthError,
            RuntimeError,
            TimeoutError,
            ValueError,
        ) as exc:
            detail = str(exc)
            if isinstance(exc, requests.exceptions.HTTPError) and exc.response is not None:
                detail = f"HTTP {exc.response.status_code}: {exc.response.text[:300]}"
            logger.warning("%s Verification did not succeed yet: %s", SYM_WARN, detail)
            prompt = (
                "Fix any missing step (or wait a few seconds for IAM propagation) "
                "and press Enter to retry (or 's' to skip): "
            )
