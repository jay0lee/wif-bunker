"""Tests for WIF Bunker v2 CLI argument parsing and subcommand dispatch."""

from __future__ import annotations

import json
import logging
import os
import shlex
import sys
from unittest.mock import patch

import pytest

from wif_bunker.cli import _main_impl
from wif_bunker.utils import preflight_check_write_access


class TestSubcommandDispatch:
    @patch("wif_bunker.cli._run_status")
    def test_status_subcommand(self, mock_status):
        with patch(
            "sys.argv",
            ["wif-bunker", "status", "--config", "b.json", "--adc-file", "a.json", "--agent-adc-file", "ag.json"],
        ):
            _main_impl()
        mock_status.assert_called_once_with(config_path="b.json", adc_path="a.json", agent_adc_path="ag.json")

    @patch("wif_bunker.cli._run_version")
    def test_version_and_hidden_versions_subcommand(self, mock_version):
        with patch("sys.argv", ["wif-bunker", "version"]):
            _main_impl()
        with patch("sys.argv", ["wif-bunker", "versions"]):
            _main_impl()
        assert mock_version.call_count == 2

    @patch("wif_bunker.cli.run_agent_foreground")
    def test_agent_subcommand(self, mock_run_agent, tmp_path, sample_bunker_config):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        with patch(
            "sys.argv",
            [
                "wif-bunker",
                "agent",
                "--config",
                str(bunker_file),
                "--port",
                "8765",
                "--warm",
            ],
        ):
            _main_impl()
        mock_run_agent.assert_called_once()
        assert mock_run_agent.call_args.kwargs["port"] == 8765
        assert mock_run_agent.call_args.kwargs["adc_path"] == tmp_path.resolve() / "adc-agent.json"
        assert mock_run_agent.call_args.kwargs["eager_warm"] is True

    def test_env_subcommand_generates_adc_and_prints_exports(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        expected_adc = tmp_path.resolve() / "adc.json"
        assert not expected_adc.exists()

        with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--shell", "sh"]):
            _main_impl()

        assert expected_adc.exists()
        captured = capsys.readouterr()
        lines = captured.out.strip().splitlines()
        assert lines == [
            "export GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1",
            f"export GOOGLE_APPLICATION_CREDENTIALS={shlex.quote(str(expected_adc))}",
        ]
        # Second run reuses existing executable adc.json without rewriting
        mtime_before = expected_adc.stat().st_mtime_ns
        with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--shell", "powershell"]):
            _main_impl()
        assert expected_adc.stat().st_mtime_ns == mtime_before
        ps_lines = capsys.readouterr().out.strip().splitlines()
        assert ps_lines == [
            '$env:GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES="1"',
            f'$env:GOOGLE_APPLICATION_CREDENTIALS="{expected_adc}"',
        ]

    def test_env_subcommand_upgrades_old_agent_adc_and_supports_write_adc(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        adc_file = tmp_path / "adc.json"
        adc_file.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")

        with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--shell", "cmd"]):
            _main_impl()

        data = json.loads(adc_file.read_text(encoding="utf-8"))
        assert "executable" in data["credential_source"]
        out_lines = capsys.readouterr().out.strip().splitlines()
        assert out_lines == [
            "set GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1",
            f"set GOOGLE_APPLICATION_CREDENTIALS={adc_file.resolve()}",
        ]

        # Explicit --write-adc with custom lifetime
        with patch(
            "sys.argv",
            [
                "wif-bunker",
                "env",
                "--config",
                str(bunker_file),
                "--write-adc",
                "--jwt-lifetime",
                "900",
                "--shell",
                "sh",
            ],
        ):
            _main_impl()
        data = json.loads(adc_file.read_text(encoding="utf-8"))
        assert "--lifetime 900" in data["credential_source"]["executable"]["command"]

    def test_env_subcommand_agent_and_unset(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        agent_adc = tmp_path / "adc-agent.json"

        # Missing agent ADC raises FileNotFoundError
        with (
            patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--agent"]),
            pytest.raises(FileNotFoundError, match="Agent ADC config not found"),
        ):
            _main_impl()

        # Present but stopped agent logs warning to stderr and prints export to stdout
        agent_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")
        with (
            patch("wif_bunker.cli._probe_agent_endpoint", return_value=None),
            patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--agent", "--shell", "sh"]),
        ):
            _main_impl()
        captured = capsys.readouterr()
        assert captured.out.strip() == f"export GOOGLE_APPLICATION_CREDENTIALS={shlex.quote(str(agent_adc.resolve()))}"

        # --unset across all shells
        for shell, expected in (
            ("sh", ["unset GOOGLE_APPLICATION_CREDENTIALS", "unset GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES"]),
            (
                "powershell",
                [
                    "Remove-Item Env:GOOGLE_APPLICATION_CREDENTIALS -ErrorAction SilentlyContinue",
                    "Remove-Item Env:GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES -ErrorAction SilentlyContinue",
                ],
            ),
            ("cmd", ["set GOOGLE_APPLICATION_CREDENTIALS=", "set GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES="]),
        ):
            with patch("sys.argv", ["wif-bunker", "env", "--unset", "--shell", shell]):
                _main_impl()
            assert capsys.readouterr().out.strip().splitlines() == expected

    def test_env_persist_executable_agent_and_unset(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        agent_adc = tmp_path / "adc-agent.json"
        agent_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")

        with patch("wif_bunker.cli.persist_env_vars", return_value="~/.zshrc") as mock_persist:
            with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--persist", "--shell", "sh"]):
                _main_impl()
            capsys.readouterr()
            assert mock_persist.call_count == 1
            assert mock_persist.call_args.args[0]["GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES"] == "1"

            with (
                patch("wif_bunker.cli._probe_agent_endpoint", return_value={"status": "ok"}),
                patch(
                    "sys.argv",
                    ["wif-bunker", "env", "--config", str(bunker_file), "--agent", "--persist", "--shell", "sh"],
                ),
            ):
                _main_impl()
            capsys.readouterr()
            assert mock_persist.call_count == 2
            assert list(mock_persist.call_args.args[0].keys()) == ["GOOGLE_APPLICATION_CREDENTIALS"]

            with patch("sys.argv", ["wif-bunker", "env", "--persist", "--unset", "--shell", "sh"]):
                _main_impl()
            capsys.readouterr()
            assert mock_persist.call_count == 3
            assert mock_persist.call_args.kwargs["unset"] is True

    def test_jwk_subcommand_stdout_file_and_config(
        self, tmp_path, sample_bunker_config, sample_software_pem_file, capsys
    ):
        # 1) Direct hardware/software signer -> stdout pure JSON
        with patch("sys.argv", ["wif-bunker", "jwk", "--software-key-file", str(sample_software_pem_file)]):
            _main_impl()
        jwks1 = json.loads(capsys.readouterr().out)
        assert jwks1["keys"][0]["kty"] == "EC"

        # 2) Write to file via -o
        out_file = tmp_path / "out" / "jwks.json"
        with patch(
            "sys.argv",
            ["wif-bunker", "jwk", "--software-key-file", str(sample_software_pem_file), "-o", str(out_file)],
        ):
            _main_impl()
        capsys.readouterr()
        assert json.loads(out_file.read_text(encoding="utf-8")) == jwks1

        # 3) Export saved public_jwk from existing bunker.json
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        with patch("sys.argv", ["wif-bunker", "jwk", "--config", str(bunker_file)]):
            _main_impl()
        jwks2 = json.loads(capsys.readouterr().out)
        assert jwks2["keys"][0] == sample_bunker_config.public_jwk

    def test_sign_jwt_subcommand_json_and_raw(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        cache_file = tmp_path / "cache.json"
        sample_bunker_config.save(bunker_file)

        with patch(
            "sys.argv",
            ["wif-bunker", "sign-jwt", "--config", str(bunker_file), "--output-file", str(cache_file)],
        ):
            _main_impl()

        out = json.loads(capsys.readouterr().out)
        assert out["version"] == 1
        assert out["success"] is True
        assert out["id_token"].count(".") == 2
        assert json.loads(cache_file.read_text(encoding="utf-8")) == out

        with patch("sys.argv", ["wif-bunker", "sign-jwt", "--config", str(bunker_file), "--raw"]):
            _main_impl()
        raw = capsys.readouterr().out.strip()
        assert raw.count(".") == 2

    @patch("wif_bunker.cli.logging.basicConfig")
    @patch("wif_bunker.cli._run_status")
    def test_debug_flag_before_or_after_subcommand(self, mock_status, mock_basic_config):
        with patch("sys.argv", ["wif-bunker", "status", "--debug"]):
            _main_impl()
        mock_status.assert_called_once()
        assert mock_basic_config.call_args.kwargs["level"] == logging.DEBUG


class TestSetupArgValidation:
    def test_missing_signer_errors(self):
        with (
            patch("sys.argv", ["wif-bunker", "setup", "--project", "p", "--no-service-account"]),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2

    @pytest.mark.parametrize(
        "argv",
        [
            # Non-interactive missing --service-account / --no-service-account
            ["wif-bunker", "setup", "--signer", "yubikey", "--project", "my-proj"],
            # Non-interactive non-standard SA email without --project
            [
                "wif-bunker",
                "setup",
                "--signer",
                "yubikey",
                "--service-account",
                "12345-compute@developer.gserviceaccount.com",
            ],
            # --skip-gcp missing --project-number
            [
                "wif-bunker",
                "setup",
                "--skip-gcp",
                "--signer",
                "yubikey",
                "--service-account",
                "sa@my-proj-123.iam.gserviceaccount.com",
                "--use-provider",
                "prov",
            ],
            # --skip-gcp missing SA / --no-service-account
            [
                "wif-bunker",
                "setup",
                "--skip-gcp",
                "--signer",
                "yubikey",
                "--project",
                "my-proj",
                "--project-number",
                "123",
                "--use-provider",
                "prov",
            ],
            # --skip-gcp missing --project (non-standard SA email)
            [
                "wif-bunker",
                "setup",
                "--skip-gcp",
                "--signer",
                "yubikey",
                "--project-number",
                "123",
                "--service-account",
                "12345-compute@developer.gserviceaccount.com",
                "--use-provider",
                "prov",
            ],
            # --skip-gcp missing --use-provider / --create-provider
            [
                "wif-bunker",
                "setup",
                "--skip-gcp",
                "--signer",
                "yubikey",
                "--project-number",
                "123",
                "--service-account",
                "sa@my-proj-123.iam.gserviceaccount.com",
            ],
        ],
    )
    def test_setup_target_and_skip_gcp_validation_errors(self, argv):
        with (
            patch("wif_bunker.cli._is_interactive", return_value=False),
            patch("sys.argv", argv),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2

    def test_use_adc_and_client_secrets_mutually_exclusive(self):
        with (
            patch(
                "sys.argv",
                ["wif-bunker", "setup", "--signer", "yubikey", "--use-adc", "--client-secrets-file", "f.json"],
            ),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2

    def test_issuer_uri_must_be_https(self):
        with (
            patch("sys.argv", ["wif-bunker", "setup", "--signer", "yubikey", "--issuer-uri", "http://bad"]),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2

    def test_windows_certstore_requires_selector(self):
        with (
            patch("sys.argv", ["wif-bunker", "setup", "--signer", "windows-certstore"]),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2

    def test_macos_se_requires_selector(self):
        with (
            patch("sys.argv", ["wif-bunker", "setup", "--signer", "macos-secureenclave"]),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2


class TestPreflightWriteAccess:
    def test_writable_dir_passes(self, tmp_path):
        preflight_check_write_access(tmp_path)

    @pytest.mark.skipif(sys.platform == "win32", reason="chmod 0o444 behavior varies on Windows")
    def test_readonly_dir_exits(self, tmp_path):
        os.chmod(tmp_path, 0o444)
        try:
            with pytest.raises(SystemExit) as exc_info:
                preflight_check_write_access(tmp_path)
            assert exc_info.value.code == 1
        finally:
            os.chmod(tmp_path, 0o755)

    def test_probe_file_cleaned_up(self, tmp_path):
        preflight_check_write_access(tmp_path)
        probe = tmp_path / ".wif-bunker-write-test"
        assert not probe.exists()


class TestResolveSelfCommand:
    def test_python_module_invocation_uses_sys_executable_dash_m(self):
        from wif_bunker.cli import _resolve_self_command

        with patch("sys.argv", ["/repo/wif_bunker/__main__.py"]):
            cmd = _resolve_self_command()
        assert cmd.endswith('" -m wif_bunker')
        assert "__main__.py" not in cmd

    def test_sign_jwt_suppresses_info_logs_on_stderr(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)

        orig_load = __import__("wif_bunker.signers", fromlist=["load_signer"]).load_signer

        def noisy_load_signer(cfg):
            logging.getLogger("dpop_signer_noisy").info("Signer initialized noise!")
            return orig_load(cfg)

        with (
            patch("wif_bunker.cli.load_signer", side_effect=noisy_load_signer),
            patch("sys.argv", ["wif-bunker", "sign-jwt", "--config", str(bunker_file)]),
        ):
            _main_impl()

        captured = capsys.readouterr()
        assert captured.err == ""
        parsed = json.loads(captured.out)
        assert parsed["success"] is True
