"""Tests for wif_bunker.modes (status, attest, versions)."""

from __future__ import annotations

import json
import logging
import time
from unittest.mock import MagicMock, patch

import requests

from wif_bunker.attestation.base import AttestationReport
from wif_bunker.config import WorkloadConfig
from wif_bunker.modes import (
    _check_agent_health,
    _classify_adc_file,
    _default_attest_dir,
    _describe_jwt_cache,
    _gcloud_adc_path,
    _report_shell_adc_status,
    _run_all_versions,
    _run_attest,
    _run_status,
)
from wif_bunker.utils import format_env_cmd, format_unset_env_cmd


class TestDefaultAttestDir:
    @patch("sys.platform", "win32")
    def test_windows_path(self, monkeypatch):
        monkeypatch.setenv("LOCALAPPDATA", "/fake/appdata")
        result = _default_attest_dir()
        assert "wif-bunker" in result
        assert "attestation" in result

    @patch("sys.platform", "linux")
    def test_non_windows_path(self):
        result = _default_attest_dir()
        assert ".config/wif-bunker/attestation" in result.replace("\\", "/")


class TestCheckAgentHealth:
    def test_missing_adc_file(self, tmp_path, caplog):
        with caplog.at_level(logging.INFO):
            _check_agent_health(tmp_path / "adc.json")
        assert "not generated yet" in caplog.text

    def test_invalid_adc_json(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text("{bad", encoding="utf-8")
        with caplog.at_level(logging.ERROR):
            _check_agent_health(adc)
        assert "Invalid JSON" in caplog.text

    def test_agent_running(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")

        mock_resp = MagicMock()
        mock_resp.json.return_value = {"status": "ok", "hardware_signs": 1, "cache_hits": 42}
        with patch("wif_bunker.modes.requests.get", return_value=mock_resp), caplog.at_level(logging.INFO):
            _check_agent_health(adc)
        assert "hardware_signs=1" in caplog.text
        assert "cache_hits=42" in caplog.text

    def test_agent_not_running(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")

        with (
            patch("wif_bunker.modes.requests.get", side_effect=requests.ConnectionError("refused")),
            caplog.at_level(logging.WARNING),
        ):
            _check_agent_health(adc)
        assert "Not running" in caplog.text

    def test_executable_adc_mode(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        cache = tmp_path / ".wif-bunker-jwt-cache.json"
        cache.write_text(json.dumps({"expiration_time": int(time.time()) + 1800}), encoding="utf-8")
        adc.write_text(
            json.dumps(
                {
                    "credential_source": {
                        "executable": {"command": "wif-bunker sign-jwt", "output_file": str(cache)},
                    }
                }
            ),
            encoding="utf-8",
        )
        with caplog.at_level(logging.INFO):
            kind, running = _check_agent_health(adc)
        assert kind == "executable"
        assert running is False
        assert "Executable" in caplog.text
        assert "JWT cached" in caplog.text

    def test_executable_adc_mode_without_output_file(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text(
            json.dumps({"credential_source": {"executable": {"command": "wif-bunker sign-jwt"}}}),
            encoding="utf-8",
        )
        with caplog.at_level(logging.INFO):
            _check_agent_health(adc)
        assert "Executable" in caplog.text


class TestAdcHelpersAndShellStatus:
    def test_classify_adc_file_variants(self, tmp_path):
        assert _classify_adc_file(tmp_path / "nope.json") == ("missing", None)

        non_dict = tmp_path / "list.json"
        non_dict.write_text("[1, 2, 3]", encoding="utf-8")
        assert _classify_adc_file(non_dict) == ("invalid", None)

        sa = tmp_path / "sa.json"
        sa.write_text(json.dumps({"type": "service_account"}), encoding="utf-8")
        assert _classify_adc_file(sa)[0] == "service_account"

        user = tmp_path / "user.json"
        user.write_text(json.dumps({"type": "authorized_user"}), encoding="utf-8")
        assert _classify_adc_file(user)[0] == "authorized_user"

        other = tmp_path / "other.json"
        other.write_text(json.dumps({"type": "something_else"}), encoding="utf-8")
        assert _classify_adc_file(other)[0] == "unknown"

    def test_describe_jwt_cache_states(self, tmp_path):
        missing = tmp_path / "missing.json"
        assert "cache empty" in _describe_jwt_cache(missing)

        bad = tmp_path / "bad.json"
        bad.write_text("{bad", encoding="utf-8")
        assert "cache unreadable" in _describe_jwt_cache(bad)

        expired = tmp_path / "expired.json"
        expired.write_text(json.dumps({"expiration_time": int(time.time()) - 10}), encoding="utf-8")
        assert "expired" in _describe_jwt_cache(expired)

        valid = tmp_path / "valid.json"
        valid.write_text(json.dumps({"expiration_time": int(time.time()) + 600}), encoding="utf-8")
        assert "JWT cached" in _describe_jwt_cache(valid)

    def test_gcloud_adc_path_variants(self, monkeypatch, tmp_path):
        monkeypatch.setenv("CLOUDSDK_CONFIG", str(tmp_path / "gcloud-cfg"))
        assert _gcloud_adc_path() == tmp_path / "gcloud-cfg" / "application_default_credentials.json"

        monkeypatch.delenv("CLOUDSDK_CONFIG", raising=False)
        with patch("sys.platform", "win32"):
            monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
            assert _gcloud_adc_path().name == "application_default_credentials.json"
        with patch("sys.platform", "linux"):
            assert ".config/gcloud/application_default_credentials.json" in _gcloud_adc_path().as_posix()

    def test_format_env_cmd_platforms(self):
        with patch("sys.platform", "linux"):
            assert format_env_cmd("FOO", "1") == "export FOO=1"
            assert format_env_cmd("FOO", "/a b/adc.json") == "export FOO='/a b/adc.json'"
            assert format_unset_env_cmd("FOO") == "unset FOO"
        with patch("sys.platform", "win32"):
            assert format_env_cmd("FOO", r"C:\path\adc.json") == r'$env:FOO="C:\path\adc.json"'
            assert format_unset_env_cmd("FOO") == "Remove-Item Env:FOO -ErrorAction SilentlyContinue"
        assert format_env_cmd("FOO", "1", shell="cmd") == "set FOO=1"
        assert format_unset_env_cmd("FOO", shell="cmd") == "set FOO="

    def test_shell_adc_active_executable(self, tmp_path, monkeypatch, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text(json.dumps({"credential_source": {"executable": {"command": "x"}}}), encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(adc))
        monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1")

        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=adc,
                exec_kind="executable",
                agent_adc_path=tmp_path / "adc-agent.json",
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "Active (WIF Bunker executable ADC" in caplog.text

    def test_shell_adc_missing_allow_executables(self, tmp_path, monkeypatch, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text(json.dumps({"credential_source": {"executable": {"command": "x"}}}), encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(adc))
        monkeypatch.delenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", raising=False)

        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=adc,
                exec_kind="executable",
                agent_adc_path=tmp_path / "adc-agent.json",
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES is not set to 1" in caplog.text
        assert "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES" in caplog.text

    def test_shell_adc_active_and_stopped_agent(self, tmp_path, monkeypatch, caplog):
        exec_adc = tmp_path / "adc.json"
        exec_adc.write_text(json.dumps({"credential_source": {"executable": {"command": "x"}}}), encoding="utf-8")
        agent_adc = tmp_path / "adc-agent.json"
        agent_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:12345/v1/token"}), encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(agent_adc))
        monkeypatch.delenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", raising=False)

        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=exec_adc,
                exec_kind="executable",
                agent_adc_path=agent_adc,
                agent_running=True,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "Active (running WIF Bunker agent" in caplog.text

        caplog.clear()
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=exec_adc,
                exec_kind="executable",
                agent_adc_path=agent_adc,
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "Points to stopped WIF Bunker agent" in caplog.text
        assert "GOOGLE_APPLICATION_CREDENTIALS" in caplog.text

    def test_shell_adc_unset_and_other_sa_key_and_agent_option(self, tmp_path, monkeypatch, caplog):
        exec_adc = tmp_path / "adc.json"
        exec_adc.write_text(json.dumps({"credential_source": {"executable": {"command": "x"}}}), encoding="utf-8")
        agent_adc = tmp_path / "adc-agent.json"
        other_sa = tmp_path / "old-sa.json"
        other_sa.write_text(json.dumps({"type": "service_account"}), encoding="utf-8")

        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(other_sa))
        monkeypatch.delenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", raising=False)
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=exec_adc,
                exec_kind="executable",
                agent_adc_path=agent_adc,
                agent_running=True,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "static service account JSON key" in caplog.text
        assert "running backup agent" in caplog.text

        # Unset with gcloud ADC fallback
        caplog.clear()
        monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
        gcloud_dir = tmp_path / "gcloud"
        gcloud_dir.mkdir()
        (gcloud_dir / "application_default_credentials.json").write_text("{}", encoding="utf-8")
        monkeypatch.setenv("CLOUDSDK_CONFIG", str(gcloud_dir))
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=tmp_path / "missing.json",
                exec_kind="missing",
                agent_adc_path=agent_adc,
                agent_running=True,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "falling back to gcloud ADC" in caplog.text
        assert "running WIF Bunker agent" in caplog.text

        # Unset with no ADC anywhere
        caplog.clear()
        monkeypatch.setenv("CLOUDSDK_CONFIG", str(tmp_path / "empty-gcloud"))
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=tmp_path / "missing.json",
                exec_kind="missing",
                agent_adc_path=agent_adc,
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "no local ADC active" in caplog.text
        assert "No active executable ADC file found" in caplog.text

        # Windows PowerShell tip when executable ADC exists and env is unset
        caplog.clear()
        with patch("sys.platform", "win32"), caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=exec_adc,
                exec_kind="executable",
                agent_adc_path=agent_adc,
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "Invoke-Expression" in caplog.text


class TestRunStatusSuccess:
    def test_full_status_success(self, tmp_path, sample_bunker_config, caplog):
        bunker_file = tmp_path / "bunker.json"
        adc_file = tmp_path / "adc.json"
        sample_bunker_config.save(bunker_file)
        adc_file.write_text(json.dumps({"type": "external_account"}), encoding="utf-8")

        mock_resp = MagicMock()
        mock_resp.json.return_value = {"name": "Test Project"}

        with (
            patch("wif_bunker.modes.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.oidc.requests.get", return_value=mock_resp),
            caplog.at_level(logging.INFO),
        ):
            _run_status(config_path=str(bunker_file), adc_path=str(adc_file))

        assert "Token minted successfully" in caplog.text
        assert "Project call succeeded (Test Project)" in caplog.text

    def test_status_detects_side_by_side_agent_adc(self, tmp_path, sample_bunker_config, monkeypatch, caplog):
        bunker_file = tmp_path / "bunker.json"
        exec_adc = tmp_path / "adc.json"
        agent_adc = tmp_path / "adc-agent.json"
        sample_bunker_config.save(bunker_file)
        exec_adc.write_text(
            json.dumps({"credential_source": {"executable": {"command": "wif-bunker sign-jwt"}}}),
            encoding="utf-8",
        )
        agent_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(exec_adc))
        monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1")

        mock_health = MagicMock()
        mock_health.json.return_value = {"status": "ok", "hardware_signs": 1, "cache_hits": 3}

        with (
            patch("wif_bunker.modes.requests.get", return_value=mock_health),
            patch("wif_bunker.modes.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.modes.verify_project_access", return_value={"name": "Test Project"}),
            caplog.at_level(logging.INFO),
        ):
            _run_status(config_path=str(bunker_file), adc_path=str(exec_adc))

        assert "Executable" in caplog.text
        assert "hardware_signs=1" in caplog.text
        assert "Active (WIF Bunker executable ADC" in caplog.text


class TestRunAttestMacosHint:
    @patch("wif_bunker.modes.generate_attestation")
    def test_loads_macos_label_from_bunker_json(self, mock_attest, tmp_path, sample_bunker_config):
        sample_bunker_config.signer = {"type": "macos-secureenclave", "label": "my-se-key"}
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)

        mock_attest.return_value = AttestationReport(platform="macos-se", supported=False, hardware_type="SE")
        cfg = WorkloadConfig()
        _run_attest(cfg, output_dir=str(tmp_path / "out"), bunker_config_path=str(bunker_file))
        assert cfg.workload_cn == "my-se-key"


class TestRunAllVersions:
    def test_prints_core_sections(self, monkeypatch, tmp_path, capsys):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "bunker.json").write_text("{}", encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "adc.json"))

        _run_all_versions()
        out = capsys.readouterr().out
        assert "WIF Bunker" in out
        assert "Core Dependencies" in out
        assert "Hardware Signer Backends (dpop-signers)" in out
        assert "GOOGLE_APPLICATION_CREDENTIALS" in out
        assert "bunker.json" in out
        assert "adc.json" in out

    def test_frozen_linux_no_env_vars_and_broken_module(self, monkeypatch, tmp_path, capsys):
        monkeypatch.chdir(tmp_path)
        for key in (
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES",
            "GOOGLE_CLOUD_PROJECT",
            "XDG_RUNTIME_DIR",
            "TPM2TOOLS_TCTI",
            "PKCS11_MODULE",
        ):
            monkeypatch.delenv(key, raising=False)

        monkeypatch.setattr("sys.frozen", True, raising=False)
        monkeypatch.setattr("sys.platform", "linux")

        orig_import = __import__

        def flaky_import(name, *args, **kwargs):
            if name == "dpop_signer_yubikey":
                raise RuntimeError("broken driver")
            return orig_import(name, *args, **kwargs)

        with patch("wif_bunker.modes.importlib.import_module", side_effect=flaky_import):
            _run_all_versions()

        out = capsys.readouterr().out
        assert "PyInstaller bundle" in out
        assert "tpm2-pytss:" in out
        assert "(error: broken driver)" in out
        assert "(none of the relevant variables are set)" in out
