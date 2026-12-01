"""Configuration dataclasses and constants for WIF Bunker (OIDC WIF)."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wif_bunker.utils import MAX_BACKOFF_SECONDS, write_secure_file

# --- Tuning Constants ---
API_RETRY_TIMEOUT_SECONDS = 900  # 15 minutes max total retry time
LRO_TIMEOUT_SECONDS = 300

# Default lifetimes
DEFAULT_OIDC_JWT_LIFETIME_SECONDS = 60  # Short-lived in-RAM assertion for agent mode
DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS = 3600  # 1-hour assertion for executable mode (1 HW sign/hr)
DEFAULT_AGENT_REFRESH_MARGIN_SECONDS = 300  # Refresh 5 min before 1-hour expiry

# Default config & ADC filenames (kept separate so executable & agent modes never clash)
DEFAULT_CONFIG_FILENAME = "bunker.json"
DEFAULT_EXECUTABLE_ADC_FILE = "adc.json"
DEFAULT_AGENT_ADC_FILE = "adc-agent.json"


def default_config_dir() -> Path:
    """Return the platform-appropriate default WIF Bunker config directory."""
    override = os.environ.get("WIF_BUNKER_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
        return Path(appdata) / "wif-bunker"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "wif-bunker"
    return Path.home() / ".config" / "wif-bunker"


def resolve_config_path(config_arg: str | Path | None = None, *, for_setup: bool = False) -> Path:
    """Resolve ``bunker.json`` from ``--config``, CWD (if present), or default config dir."""
    if config_arg is not None:
        return Path(config_arg).expanduser()
    if not for_setup:
        cwd_cfg = Path.cwd() / DEFAULT_CONFIG_FILENAME
        if cwd_cfg.exists():
            return cwd_cfg
    return default_config_dir() / DEFAULT_CONFIG_FILENAME


def gcloud_config_dir() -> Path:
    """Return the active Google Cloud SDK configuration directory."""
    cloudsdk_cfg = os.environ.get("CLOUDSDK_CONFIG")
    if cloudsdk_cfg:
        return Path(cloudsdk_cfg)
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
        return Path(appdata) / "gcloud"
    return Path.home() / ".config" / "gcloud"


_SA_EMAIL_PROJECT_RE = re.compile(r"^[^@\s]+@([a-z][a-z0-9-]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com$")


def infer_project_from_sa_email(sa_email: str | None) -> str | None:
    """Extract the GCP project ID from ``<name>@<project-id>.iam.gserviceaccount.com``."""
    if not sa_email:
        return None
    match = _SA_EMAIL_PROJECT_RE.match(sa_email.strip())
    return match.group(1) if match else None


# Algorithms supported by GCP Workload Identity Federation OIDC static JWKS
SUPPORTED_OIDC_ALGORITHMS = ("ES256", "RS256")

# Supported pluggable hardware/software signer backends
SIGNER_TYPES = (
    "linux-tpm",
    "windows-certstore",
    "macos-secureenclave",
    "yubikey",
    "pkcs11",
    "fido2-previewsign",
    "software",
)

__all__ = [
    "API_RETRY_TIMEOUT_SECONDS",
    "DEFAULT_AGENT_ADC_FILE",
    "DEFAULT_AGENT_REFRESH_MARGIN_SECONDS",
    "DEFAULT_CONFIG_FILENAME",
    "DEFAULT_EXECUTABLE_ADC_FILE",
    "DEFAULT_EXECUTABLE_JWT_LIFETIME_SECONDS",
    "DEFAULT_OIDC_JWT_LIFETIME_SECONDS",
    "LRO_TIMEOUT_SECONDS",
    "MAX_BACKOFF_SECONDS",
    "SIGNER_TYPES",
    "SUPPORTED_OIDC_ALGORITHMS",
    "BunkerConfig",
    "WorkloadConfig",
    "default_config_dir",
    "gcloud_config_dir",
    "infer_project_from_sa_email",
    "resolve_config_path",
]


@dataclass
class BunkerConfig:
    """Persistent local configuration written to ``bunker.json`` (0600).

    Contains NO private key material — only the GCP WIF resource coordinates,
    public JWK metadata, and parameters telling the chosen signer how to locate
    the pre-existing hardware key.
    """

    project_id: str
    project_number: str
    pool_id: str
    provider_id: str
    audience: str
    issuer_uri: str
    subject: str
    signer: dict[str, Any]
    public_jwk: dict[str, Any]
    service_account_email: str | None = None
    version: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "version": self.version,
            "project_id": self.project_id,
            "project_number": self.project_number,
            "pool_id": self.pool_id,
            "provider_id": self.provider_id,
            "audience": self.audience,
            "issuer_uri": self.issuer_uri,
            "subject": self.subject,
            "service_account_email": self.service_account_email,
            "signer": self.signer,
            "public_jwk": self.public_jwk,
        }
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BunkerConfig:
        """Deserialize from a dictionary loaded from ``bunker.json``."""
        required = (
            "project_id",
            "project_number",
            "pool_id",
            "provider_id",
            "audience",
            "issuer_uri",
            "subject",
            "signer",
            "public_jwk",
        )
        missing = [k for k in required if k not in data]
        if missing:
            raise ValueError(f"Invalid bunker.json: missing required field(s): {', '.join(missing)}")
        return cls(
            version=int(data.get("version", 1)),
            project_id=str(data["project_id"]),
            project_number=str(data["project_number"]),
            pool_id=str(data["pool_id"]),
            provider_id=str(data["provider_id"]),
            audience=str(data["audience"]),
            issuer_uri=str(data["issuer_uri"]),
            subject=str(data["subject"]),
            service_account_email=data.get("service_account_email"),
            signer=dict(data["signer"]),
            public_jwk=dict(data["public_jwk"]),
        )

    def save(self, path: Path | str) -> Path:
        """Write configuration to *path* with strict 0600 permissions."""
        out_path = Path(path)
        write_secure_file(out_path, json.dumps(self.to_dict(), indent=2) + "\n")
        return out_path

    @classmethod
    def load(cls, path: Path | str) -> BunkerConfig:
        """Load configuration from *path*."""
        in_path = Path(path)
        if not in_path.exists():
            raise FileNotFoundError(f"WIF Bunker config file not found: {in_path}")
        try:
            raw = json.loads(in_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {in_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"Invalid bunker.json in {in_path}: expected JSON object")
        return cls.from_dict(raw)


@dataclass
class WorkloadConfig:
    """Runtime configuration for ``wif-bunker setup``."""

    pool_id: str = "bunker-wif-pool"
    provider_id: str = field(init=False)
    suffix: str = field(default_factory=lambda: str(int(time.time())))
    project_id: str = ""
    workload_cn: str = field(init=False)  # OIDC JWT `sub` claim
    issuer_uri: str = field(init=False)

    def __post_init__(self) -> None:
        self.provider_id = f"bunker-oidc-prov-{self.suffix}"
        self.workload_cn = f"bunker-workload-{self.suffix}"
        self.issuer_uri = f"https://wif-bunker.internal/{self.provider_id}"

    @property
    def subject(self) -> str:
        """OIDC JWT subject claim (`sub`)."""
        return self.workload_cn

    @subject.setter
    def subject(self, value: str) -> None:
        self.workload_cn = value
