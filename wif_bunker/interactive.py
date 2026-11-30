"""Hardware key auto-discovery and interactive prompts for ``wif-bunker setup``."""

from __future__ import annotations

import argparse
import configparser
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DiscoveredKey:
    """A pre-existing hardware key discovered on the local machine."""

    label: str
    signer_cfg: dict[str, Any]


def _discover_linux_tpm_keys() -> list[DiscoveredKey]:
    """Discover persistent signing handles (0x81000000+) in a Linux TPM 2.0."""
    tcti = os.environ.get("TPM2TOOLS_TCTI")
    handles: list[int] = []
    try:
        from tpm2_pytss import ESAPI, TPM2_CAP  # pylint: disable=import-outside-toplevel,import-error

        with ESAPI(tcti=tcti) as esys:
            _more, cap_data = esys.get_capability(TPM2_CAP.HANDLES, 0x81000000, 64)
            handles = [int(h) for h in cap_data.data.handles]
    except Exception:  # pylint: disable=broad-exception-caught
        try:
            proc = subprocess.run(
                ["tpm2_getcap", "handles-persistent"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                handles = [int(m, 16) for m in re.findall(r"0x[0-9A-Fa-f]+", proc.stdout)]
        except Exception:  # pylint: disable=broad-exception-caught
            pass

    results: list[DiscoveredKey] = []
    for handle in sorted(set(handles)):
        cfg: dict[str, Any] = {"type": "linux-tpm", "handle": f"{handle:#010x}"}
        if tcti:
            cfg["tcti"] = tcti
        results.append(DiscoveredKey(label=f"Linux TPM 2.0 handle {handle:#010x}", signer_cfg=cfg))
    return results


def _discover_macos_se_keys() -> list[DiscoveredKey]:
    """Discover CryptoTokenKit Secure Enclave identities via ``sc_auth`` on macOS."""
    try:
        proc = subprocess.run(
            ["sc_auth", "list-ctk-identities"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:  # pylint: disable=broad-exception-caught
        return []
    if proc.returncode != 0:
        return []

    results: list[DiscoveredKey] = []
    row_re = re.compile(r"^(p-256\S*)\s+([0-9A-Fa-f]{40})\s+(\S+)\s+(\S+)")
    for line in proc.stdout.splitlines():
        match = row_re.match(line.strip())
        if not match:
            continue
        _key_type, _pub_hash, prot, ident_label = match.groups()
        results.append(
            DiscoveredKey(
                label=f"macOS Secure Enclave '{ident_label}' (protection: {prot})",
                signer_cfg={"type": "macos-secureenclave", "label": ident_label},
            )
        )
    return results


def _discover_windows_certstore_keys() -> list[DiscoveredKey]:
    """Discover certificates with private keys in ``Cert:\\CurrentUser\\My`` on Windows."""
    ps_cmd = (
        "@(Get-ChildItem Cert:\\CurrentUser\\My -ErrorAction SilentlyContinue "
        "| Where-Object { $_.HasPrivateKey } "
        "| Select-Object Thumbprint,Subject) | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except Exception:  # pylint: disable=broad-exception-caught
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []

    try:
        parsed = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        return []

    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
    results: list[DiscoveredKey] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        thumb = str(item.get("Thumbprint", "")).strip()
        subj = str(item.get("Subject", "")).strip() or thumb
        if not thumb:
            continue
        results.append(
            DiscoveredKey(
                label=f"Windows Cert Store '{subj}' ({thumb[:12]}...)",
                signer_cfg={
                    "type": "windows-certstore",
                    "thumbprint": thumb,
                    "store_location": "current_user",
                },
            )
        )
    return results


def _discover_yubikey_keys() -> list[DiscoveredKey]:
    """Discover populated PIV slots (9c, 9a, 9d, 9e) across connected YubiKeys."""
    try:
        from ykman.device import list_all_devices  # pylint: disable=import-outside-toplevel
        from yubikit.core.smartcard import SmartCardConnection  # pylint: disable=import-outside-toplevel
        from yubikit.piv import SLOT, PivSession  # pylint: disable=import-outside-toplevel
    except Exception:  # pylint: disable=broad-exception-caught
        return []

    slot_pairs = (
        ("9c", SLOT.SIGNATURE),
        ("9a", SLOT.AUTHENTICATION),
        ("9d", SLOT.KEY_MANAGEMENT),
        ("9e", SLOT.CARD_AUTH),
    )
    results: list[DiscoveredKey] = []
    try:
        devices = list(list_all_devices())
    except Exception:  # pylint: disable=broad-exception-caught
        return []

    for dev, info in devices:
        serial = getattr(info, "serial", None)
        try:
            with dev.open_connection(SmartCardConnection) as conn:
                piv = PivSession(conn)
                for slot_hex, slot_enum in slot_pairs:
                    has_key = False
                    try:
                        piv.get_certificate(slot_enum)
                        has_key = True
                    except Exception:  # pylint: disable=broad-exception-caught
                        try:
                            meta = piv.get_slot_metadata(slot_enum)
                            has_key = getattr(meta, "public_key_encoded", None) is not None
                        except Exception:  # pylint: disable=broad-exception-caught
                            has_key = False
                    if has_key:
                        cfg: dict[str, Any] = {"type": "yubikey", "slot": slot_hex}
                        label_prefix = f"YubiKey #{serial}" if serial is not None else "YubiKey"
                        if serial is not None:
                            cfg["serial"] = int(serial)
                        results.append(
                            DiscoveredKey(
                                label=f"{label_prefix} (PIV slot {slot_hex})",
                                signer_cfg=cfg,
                            )
                        )
        except Exception:  # pylint: disable=broad-exception-caught
            continue
    return results


def discover_hardware_keys() -> list[DiscoveredKey]:
    """Auto-discover available pre-existing hardware keys on the current machine."""
    discovered: list[DiscoveredKey] = []
    if sys.platform.startswith("linux"):
        discovered.extend(_discover_linux_tpm_keys())
    elif sys.platform == "darwin":
        discovered.extend(_discover_macos_se_keys())
    elif sys.platform == "win32":
        discovered.extend(_discover_windows_certstore_keys())
    discovered.extend(_discover_yubikey_keys())
    return discovered


def format_key_setup_instructions() -> str:
    """Return copy-pasteable key-creation instructions tailored to the current OS."""
    if sys.platform == "darwin":
        return (
            "No hardware keys were detected on this Mac.\n\n"
            "Create a non-exportable Secure Enclave key in one command:\n"
            "  sc_auth create-ctk-identity -l wif-bunker -k p-256-ne\n"
            "  # Optional: add '-t bio' to require Touch ID once per hour\n\n"
            "Or create a key on a YubiKey 5 (PIV slot 9c):\n"
            "  ykman piv keys generate -a ECCP256 9c /tmp/yk-pub.pem && \\\n"
            '  ykman piv certificates generate -s "CN=WIF Bunker" -d 10950 9c /tmp/yk-pub.pem && \\\n'
            "  rm -f /tmp/yk-pub.pem\n\n"
            "Then run 'wif-bunker setup' again."
        )
    if sys.platform == "win32":
        return (
            "No hardware keys were detected on this Windows machine.\n\n"
            "Run PowerShell to create a non-exportable TPM-backed key:\n"
            '  New-SelfSignedCertificate -Subject "CN=WIF Bunker" -KeyAlgorithm ECDSA_nistP256 `\n'
            "    -CertStoreLocation Cert:\\CurrentUser\\My -KeyExportPolicy NonExportable `\n"
            '    -Provider "Microsoft Platform Crypto Provider" -NotAfter (Get-Date).AddYears(30)\n\n'
            "Or create a key on a YubiKey 5 (PIV slot 9c):\n"
            "  ykman piv keys generate -a ECCP256 9c $env:TEMP\\yk-pub.pem\n"
            '  ykman piv certificates generate -s "CN=WIF Bunker" -d 10950 9c $env:TEMP\\yk-pub.pem\n'
            "  Remove-Item $env:TEMP\\yk-pub.pem\n\n"
            "Then run 'wif-bunker setup' again."
        )
    return (
        "No hardware keys were detected on this Linux machine.\n\n"
        "Create a non-exportable TPM 2.0 key at handle 0x81000001:\n"
        "  tpm2_createprimary -C o -g sha256 -G ecc256 -c /tmp/primary.ctx && \\\n"
        "  tpm2_create -C /tmp/primary.ctx -g sha256 -G ecc:ecdsa-sha256 -u /tmp/key.pub -r /tmp/key.priv && \\\n"
        "  tpm2_load -C /tmp/primary.ctx -u /tmp/key.pub -r /tmp/key.priv -c /tmp/key.ctx && \\\n"
        "  tpm2_evictcontrol -C o -c /tmp/key.ctx 0x81000001 && \\\n"
        "  rm -f /tmp/primary.ctx /tmp/key.pub /tmp/key.priv /tmp/key.ctx\n\n"
        "Or create a key on a YubiKey 5 (PIV slot 9c):\n"
        "  ykman piv keys generate -a ECCP256 9c /tmp/yk-pub.pem && \\\n"
        '  ykman piv certificates generate -s "CN=WIF Bunker" -d 10950 9c /tmp/yk-pub.pem && \\\n'
        "  rm -f /tmp/yk-pub.pem\n\n"
        "Then run 'wif-bunker setup' again."
    )


def detect_default_gcp_project() -> str | None:
    """Detect the active GCP project from env vars or local ``gcloud`` config."""
    for env_key in ("GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val

    cloudsdk_cfg = os.environ.get("CLOUDSDK_CONFIG")
    if cloudsdk_cfg:
        gcloud_dir = Path(cloudsdk_cfg)
    elif sys.platform == "win32":
        appdata = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
        gcloud_dir = Path(appdata) / "gcloud"
    else:
        gcloud_dir = Path.home() / ".config" / "gcloud"

    active_name = "default"
    active_file = gcloud_dir / "active_config"
    try:
        if active_file.is_file():
            raw = active_file.read_text(encoding="utf-8").strip()
            if raw:
                active_name = raw
        cfg_file = gcloud_dir / "configurations" / f"config_{active_name}"
        if not cfg_file.is_file():
            return None
        cp = configparser.ConfigParser()
        cp.read(cfg_file, encoding="utf-8")
        proj = cp.get("core", "project", fallback="").strip()
        return proj or None
    except OSError:
        return None


def _prompt_choice(
    prompt_text: str,
    valid_choices: tuple[str, ...],
    default: str,
    input_fn: Callable[[str], str],
) -> str:
    """Prompt until the user enters one of *valid_choices* (or Enter for *default*)."""
    while True:
        ans = input_fn(prompt_text).strip()
        if not ans:
            return default
        if ans in valid_choices:
            return ans
        logger.info("Please enter one of: %s", ", ".join(valid_choices))


def prompt_hardware_key(
    *,
    key_id: str | None = None,
    input_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Auto-discover hardware keys and interactively confirm or select one."""
    ask = input_fn or input
    keys = discover_hardware_keys()
    if not keys:
        logger.info("")
        logger.info(format_key_setup_instructions())
        raise SystemExit(1)

    logger.info("")
    if len(keys) == 1:
        logger.info("Detected hardware key:")
        logger.info("  [1] %s", keys[0].label)
        yn = ask("Use this hardware key? [Y/n]: ").strip().lower()
        if yn in ("n", "no"):
            logger.info("")
            logger.info(format_key_setup_instructions())
            raise SystemExit(0)
        chosen = dict(keys[0].signer_cfg)
    else:
        logger.info("Detected hardware keys:")
        for idx, item in enumerate(keys, 1):
            logger.info("  [%d] %s", idx, item.label)
        valid = tuple(str(i) for i in range(1, len(keys) + 1))
        sel = _prompt_choice(f"Select a hardware key [1-{len(keys)}, default 1]: ", valid, "1", ask)
        chosen = dict(keys[int(sel) - 1].signer_cfg)

    if key_id:
        chosen["key_id"] = key_id
    return chosen


def prompt_gcp_targets(
    args: argparse.Namespace,
    *,
    default_generated_project_id: str,
    input_fn: Callable[[str], str] | None = None,
) -> bool:
    """Interactively prompt for GCP project & service account when flags were omitted.

    Returns:
        ``True`` if an existing project was selected interactively (so setup can
        best-effort ensure required APIs are enabled), ``False`` otherwise.
    """
    ask = input_fn or input
    prompted_existing_project = False

    if not args.use_project and not args.create_project:
        default_proj = detect_default_gcp_project()
        logger.info("")
        logger.info("Google Cloud project:")
        logger.info("  [1] Use an existing project (recommended)")
        logger.info("  [2] Create a new project")
        choice = _prompt_choice("Choice [1]: ", ("1", "2"), "1", ask)
        if choice == "1":
            hint = f" [{default_proj}]" if default_proj else ""
            while True:
                entered = ask(f"Existing GCP project ID{hint}: ").strip() or (default_proj or "")
                if entered:
                    args.use_project = entered
                    prompted_existing_project = True
                    break
                logger.info("Please enter a GCP project ID.")
        else:
            entered = ask(f"New GCP project ID [{default_generated_project_id}]: ").strip()
            args.create_project = entered or default_generated_project_id

    target_proj = args.use_project or args.create_project or default_generated_project_id
    if not args.use_service_account and not args.create_service_account and not args.no_service_account:
        logger.info("")
        logger.info("Service account in '%s':", target_proj)
        logger.info("  [1] Create or reuse 'bunker-wif-sa@%s.iam.gserviceaccount.com' (default)", target_proj)
        logger.info("  [2] Use an existing service account email (e.g. your GAM service account)")
        logger.info("  [3] None — authenticate directly without a service account")
        sa_choice = _prompt_choice("Choice [1]: ", ("1", "2", "3"), "1", ask)
        if sa_choice == "2":
            while True:
                sa_email = ask("Existing service account email: ").strip()
                if "@" in sa_email:
                    args.use_service_account = sa_email
                    break
                logger.info("Please enter a full service account email (e.g. name@project.iam.gserviceaccount.com).")
        elif sa_choice == "3":
            args.no_service_account = True

    return prompted_existing_project
