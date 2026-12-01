"""Tests for wif_bunker.config (BunkerConfig & WorkloadConfig)."""

from __future__ import annotations

import importlib
import stat
import sys
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest

import wif_bunker
from wif_bunker.config import (
    SIGNER_TYPES,
    SUPPORTED_OIDC_ALGORITHMS,
    BunkerConfig,
    WorkloadConfig,
    default_config_dir,
    infer_project_from_sa_email,
    resolve_config_path,
)


def test_workload_config_defaults():
    config = WorkloadConfig()
    assert config.pool_id == "bunker-wif-pool"
    assert config.project_id == ""
    assert config.provider_id.startswith("bunker-oidc-prov-")
    assert config.issuer_uri == f"https://wif-bunker.internal/{config.provider_id}"
    assert config.subject == config.workload_cn


def test_infer_project_from_sa_email():
    assert infer_project_from_sa_email("gam-sa@my-cool-proj-123.iam.gserviceaccount.com") == "my-cool-proj-123"
    assert infer_project_from_sa_email("  bot@alpha-beta-01.iam.gserviceaccount.com  ") == "alpha-beta-01"
    assert infer_project_from_sa_email("123456789-compute@developer.gserviceaccount.com") is None
    assert infer_project_from_sa_email("not-an-email") is None
    assert infer_project_from_sa_email("") is None
    assert infer_project_from_sa_email(None) is None


def test_default_config_dir_and_resolve(monkeypatch, tmp_path):
    # Explicit env override wins everywhere
    monkeypatch.setenv("WIF_BUNKER_CONFIG_DIR", str(tmp_path / "override-cfg"))
    assert default_config_dir() == tmp_path / "override-cfg"

    # Platform defaults when WIF_BUNKER_CONFIG_DIR is unset
    monkeypatch.delenv("WIF_BUNKER_CONFIG_DIR", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    with patch("sys.platform", "linux"):
        assert default_config_dir().as_posix().endswith("/.config/wif-bunker")
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        assert default_config_dir() == tmp_path / "xdg" / "wif-bunker"
    with patch("sys.platform", "win32"):
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
        assert default_config_dir() == tmp_path / "Roaming" / "wif-bunker"

    # resolve_config_path precedence: explicit > CWD (read-only) > default_config_dir
    cfg_dir = tmp_path / "std-cfg"
    monkeypatch.setenv("WIF_BUNKER_CONFIG_DIR", str(cfg_dir))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    assert resolve_config_path("/custom/bunker.json") == Path("/custom/bunker.json")
    assert resolve_config_path(None, for_setup=False) == cfg_dir / "bunker.json"
    assert resolve_config_path(None, for_setup=True) == cfg_dir / "bunker.json"

    # Local ./bunker.json in CWD takes precedence for read commands, but NOT for setup
    (work / "bunker.json").write_text("{}", encoding="utf-8")
    assert resolve_config_path(None, for_setup=False) == work / "bunker.json"
    assert resolve_config_path(None, for_setup=True) == cfg_dir / "bunker.json"


def test_workload_config_subject_setter():
    config = WorkloadConfig()
    config.subject = "custom-host-01"
    assert config.workload_cn == "custom-host-01"
    assert config.subject == "custom-host-01"


def test_constants():
    assert "ES256" in SUPPORTED_OIDC_ALGORITHMS
    assert "RS256" in SUPPORTED_OIDC_ALGORITHMS
    assert "linux-tpm" in SIGNER_TYPES
    assert "yubikey" in SIGNER_TYPES
    assert "software" in SIGNER_TYPES


def test_bunker_config_roundtrip(tmp_path):
    cfg = BunkerConfig(
        project_id="my-proj",
        project_number="999",
        pool_id="my-pool",
        provider_id="bunker-oidc-prov-1",
        audience="//iam.googleapis.com/projects/999/locations/global/workloadIdentityPools/my-pool/providers/bunker-oidc-prov-1",
        issuer_uri="https://wif-bunker.internal/bunker-oidc-prov-1",
        subject="my-sub",
        service_account_email="sa@my-proj.iam.gserviceaccount.com",
        signer={"type": "linux-tpm", "handle": "0x81000001"},
        public_jwk={"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "k1", "use": "sig"},
    )
    out = tmp_path / "bunker.json"
    cfg.save(out)
    if sys.platform != "win32":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600

    loaded = BunkerConfig.load(out)
    assert loaded == cfg


def test_bunker_config_load_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        BunkerConfig.load(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        BunkerConfig.load(bad_json)

    not_obj = tmp_path / "list.json"
    not_obj.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError, match="expected JSON object"):
        BunkerConfig.load(not_obj)

    missing_fields = tmp_path / "incomplete.json"
    missing_fields.write_text('{"project_id": "p"}', encoding="utf-8")
    with pytest.raises(ValueError, match="missing required field"):
        BunkerConfig.load(missing_fields)


def test_python_311_minimum_enforced(monkeypatch):
    pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    assert pyproject["project"]["requires-python"] == ">=3.11"
    assert pyproject["tool"]["ruff"]["target-version"] == "py311"
    classifiers = pyproject["project"]["classifiers"]
    assert "Programming Language :: Python :: 3.10" not in classifiers
    for minor in ("3.11", "3.12", "3.13", "3.14", "3.15"):
        assert f"Programming Language :: Python :: {minor}" in classifiers

    with monkeypatch.context() as mp:
        mp.setattr(sys, "version_info", (3, 10, 19, "final", 0))
        with pytest.raises(RuntimeError, match=r"Python 3\.11 or newer"):
            importlib.reload(wif_bunker)
    importlib.reload(wif_bunker)
