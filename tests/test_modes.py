"""Tests for wif_bunker.modes (status diagnostics, active shell ADC checks, and version output)."""

from __future__ import annotations

import json
import logging
import time
from unittest.mock import MagicMock, patch

import requests

from wif_bunker.modes import (
    _check_agent_health,
    _classify_adc_file,
    _describe_jwt_cache,
    _gcloud_adc_path,
    _report_shell_adc_status,
    _run_status,
    _run_version,
)


class TestCheckAgentHealth:
    def test_missing_and_invalid_adc_file(self, tmp_path, caplog):
        with caplog.at_level(logging.INFO):
            _check_agent_health(tmp_path / "adc.json")
        assert "not generated yet" in caplog.text

        adc = tmp_path / "adc.json"
        adc.write_text("{bad", encoding="utf-8")
        with caplog.at_level(logging.ERROR):
            _check_agent_health(adc)
        assert "Invalid JSON" in caplog.text

    def test_agent_running_and_not_running(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")

        mock_resp = MagicMock()
        mock_resp.json.return_value = {"status": "ok", "hardware_signs": 1, "cache_hits": 42}
        with patch("wif_bunker.modes.requests.get", return_value=mock_resp), caplog.at_level(logging.INFO):
            _check_agent_health(adc)
        assert "hardware_signs=1" in caplog.text
        assert "cache_hits=42" in caplog.text

        caplog.clear()
        with (
            patch("wif_bunker.modes.requests.get", side_effect=requests.ConnectionError("refused")),
            caplog.at_level(logging.WARNING),
        ):
            _check_agent_health(adc)
        assert "Not running" in caplog.text

    def test_executable_and_other_adc_modes(self, tmp_path, caplog):
        adc = tmp_path / "adc.json"
        cache = tmp_path / ".wif-bunker-jwt-cache.json"
        cache.write_text(json.dumps({"expiration_time": int(time.time()) + 1800}), encoding="utf-8")
        adc.write_text(
            json.dumps(
                {"credential_source": {"executable": {"command": "wif-bunker sign-jwt", "output_file": str(cache)}}}
            ),
            encoding="utf-8",
        )
        with caplog.at_level(logging.INFO):
            kind, running = _check_agent_health(adc)
        assert (kind, running) == ("executable", False)
        assert "JWT cached" in caplog.text

        caplog.clear()
        adc.write_text(
            json.dumps({"credential_source": {"executable": {"command": "wif-bunker sign-jwt"}}}), encoding="utf-8"
        )
        with caplog.at_level(logging.INFO):
            _check_agent_health(adc)
        assert "Executable" in caplog.text


class TestAdcHelpersAndShellStatus:
    def test_classify_adc_file_and_jwt_cache_variants(self, tmp_path):
        assert _classify_adc_file(tmp_path / "nope.json") == ("missing", None)

        non_dict = tmp_path / "list.json"
        non_dict.write_text("[1, 2, 3]", encoding="utf-8")
        assert _classify_adc_file(non_dict) == ("invalid", None)

        for fname, typ, expected in (
            ("sa.json", "service_account", "service_account"),
            ("user.json", "authorized_user", "authorized_user"),
            ("other.json", "something_else", "unknown"),
        ):
            p = tmp_path / fname
            p.write_text(json.dumps({"type": typ}), encoding="utf-8")
            assert _classify_adc_file(p)[0] == expected

        assert "cache empty" in _describe_jwt_cache(tmp_path / "missing.json")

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

    def test_shell_adc_reporting_branches(self, tmp_path, monkeypatch, caplog):
        exec_adc = tmp_path / "adc.json"
        exec_adc.write_text(json.dumps({"credential_source": {"executable": {"command": "x"}}}), encoding="utf-8")
        agent_adc = tmp_path / "adc-agent.json"
        agent_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:12345/v1/token"}), encoding="utf-8")

        # 1) Active executable ADC
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(exec_adc))
        monkeypatch.setenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "1")
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=exec_adc,
                exec_kind="executable",
                agent_adc_path=agent_adc,
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "Active (WIF Bunker executable ADC" in caplog.text

        # 2) Missing GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES
        caplog.clear()
        monkeypatch.delenv("GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", raising=False)
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=exec_adc,
                exec_kind="executable",
                agent_adc_path=agent_adc,
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES is not set to 1" in caplog.text

        # 3) Active and stopped agent
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(agent_adc))
        for running, expected_text in (
            (True, "Active (running WIF Bunker agent"),
            (False, "Points to stopped WIF Bunker agent"),
        ):
            caplog.clear()
            with caplog.at_level(logging.INFO):
                _report_shell_adc_status(
                    exec_adc_path=exec_adc,
                    exec_kind="executable",
                    agent_adc_path=agent_adc,
                    agent_running=running,
                    bunker_path=tmp_path / "bunker.json",
                )
            assert expected_text in caplog.text

        # 4) Other static SA JSON key + running backup agent option
        other_sa = tmp_path / "old-sa.json"
        other_sa.write_text(json.dumps({"type": "service_account"}), encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(other_sa))
        caplog.clear()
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

        # 5) Unset with gcloud fallback vs no ADC vs Windows PowerShell tip
        monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
        gcloud_dir = tmp_path / "gcloud"
        gcloud_dir.mkdir()
        (gcloud_dir / "application_default_credentials.json").write_text("{}", encoding="utf-8")
        monkeypatch.setenv("CLOUDSDK_CONFIG", str(gcloud_dir))
        caplog.clear()
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=tmp_path / "missing.json",
                exec_kind="missing",
                agent_adc_path=agent_adc,
                agent_running=True,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "falling back to gcloud ADC" in caplog.text

        monkeypatch.setenv("CLOUDSDK_CONFIG", str(tmp_path / "empty-gcloud"))
        caplog.clear()
        with caplog.at_level(logging.INFO):
            _report_shell_adc_status(
                exec_adc_path=tmp_path / "missing.json",
                exec_kind="missing",
                agent_adc_path=agent_adc,
                agent_running=False,
                bunker_path=tmp_path / "bunker.json",
            )
        assert "no local ADC active" in caplog.text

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


class TestRunStatus:
    def test_full_status_success_and_side_by_side_agent(self, tmp_path, sample_bunker_config, monkeypatch, caplog):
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

        assert "Token minted successfully" in caplog.text
        assert "Project call succeeded (Test Project)" in caplog.text
        assert "hardware_signs=1" in caplog.text

    def test_status_tolerates_403_project_access_and_logs_500(self, tmp_path, sample_bunker_config, caplog):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)

        err_403 = requests.exceptions.HTTPError("forbidden", response=MagicMock(status_code=403))
        with (
            patch("wif_bunker.modes.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.modes.verify_project_access", side_effect=err_403),
            caplog.at_level(logging.INFO),
        ):
            _run_status(config_path=str(bunker_file))
        assert "lacks resourcemanager.projects.get" in caplog.text

        caplog.clear()
        err_500 = requests.exceptions.HTTPError("boom", response=MagicMock(status_code=500, text="Server Boom"))
        with (
            patch("wif_bunker.modes.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.modes.verify_project_access", side_effect=err_500),
            caplog.at_level(logging.ERROR),
        ):
            _run_status(config_path=str(bunker_file))
        assert "HTTP 500: Server Boom" in caplog.text

    def test_status_unhappy_missing_corrupt_signer_and_sts_errors(
        self, monkeypatch, tmp_path, sample_bunker_config, caplog
    ):
        monkeypatch.chdir(tmp_path)
        with caplog.at_level(logging.ERROR):
            _run_status()
        assert "not found" in caplog.text

        caplog.clear()
        (tmp_path / "bunker.json").write_text("{corrupt", encoding="utf-8")
        with caplog.at_level(logging.ERROR):
            _run_status()
        assert "Failed to load" in caplog.text

        caplog.clear()
        sample_bunker_config.signer = {"type": "software", "key_file": str(tmp_path / "nonexistent.pem")}
        sample_bunker_config.save(tmp_path / "bunker.json")
        with caplog.at_level(logging.ERROR):
            _run_status()
        assert "Signer:" in caplog.text

        # Restore valid signer, test STS generic error
        caplog.clear()
        sample_bunker_config = sample_bunker_config.from_dict(
            {**sample_bunker_config.to_dict(), "signer": {"type": "yubikey"}}
        )
        sample_bunker_config.save(tmp_path / "bunker.json")
        with (
            patch("wif_bunker.modes.load_signer", return_value=MagicMock(algorithm="ES256", key_id="k1")),
            patch("wif_bunker.modes.mint_google_access_token", side_effect=RuntimeError("offline")),
            caplog.at_level(logging.ERROR),
        ):
            _run_status()
        assert "offline" in caplog.text


class TestRunVersion:
    def test_prints_core_sections(self, monkeypatch, tmp_path, capsys):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "bunker.json").write_text("{}", encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "adc.json"))

        _run_version()
        out = capsys.readouterr().out
        assert "WIF Bunker" in out
        assert "Core Dependencies" in out
        assert "Hardware Signer Backends (dpop-signers)" in out
        assert "GOOGLE_APPLICATION_CREDENTIALS" in out
        assert "bunker.json" in out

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
            _run_version()

        out = capsys.readouterr().out
        assert "PyInstaller bundle" in out
        assert "tpm2-pytss:" in out
        assert "(error: broken driver)" in out
        assert "(none of the relevant variables are set)" in out
