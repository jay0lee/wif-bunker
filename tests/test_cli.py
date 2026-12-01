"""Tests for wif_bunker.cli and wif_bunker.parser."""

from __future__ import annotations

import json
import logging
import os
import shlex
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import google.auth.exceptions
import pytest
import requests

from wif_bunker import __version__
from wif_bunker.cli import _build_arg_parser, _main_impl, _resolve_self_command, _signer_config_from_args, main


class TestTopLevelAndSubcommandDispatch:
    def test_version_constant_and_subprocess_flag(self):
        assert isinstance(__version__, str) and len(__version__) > 0
        repo_root = Path(__file__).parent.parent
        res = subprocess.run(
            [sys.executable, "-m", "wif_bunker", "--version"],
            capture_output=True,
            text=True,
            cwd=str(repo_root),
            check=False,
        )
        assert res.returncode == 0
        assert __version__ in res.stdout

    def test_help_version_and_no_subcommand(self, capsys):
        for flag in ("--help", "--version"):
            with patch("sys.argv", ["wif-bunker", flag]), pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

        capsys.readouterr()
        with patch("sys.argv", ["wif-bunker"]):
            main()
        out = capsys.readouterr().out
        for visible in ("setup", "env", "jwk", "status", "agent", "version"):
            assert visible in out
        for hidden in ("sign-jwt", "attest", "--all-versions"):
            assert hidden not in out

    @patch("wif_bunker.cli._run_status")
    def test_status_and_debug_dispatch(self, mock_status):
        with patch(
            "sys.argv",
            ["wif-bunker", "status", "--config", "b.json", "--adc-file", "a.json", "--agent-adc-file", "ag.json"],
        ):
            _main_impl()
        mock_status.assert_called_once_with(config_path="b.json", adc_path="a.json", agent_adc_path="ag.json")

        with (
            patch("wif_bunker.cli.logging.basicConfig") as mock_basic,
            patch("sys.argv", ["wif-bunker", "status", "--debug"]),
        ):
            _main_impl()
        assert mock_basic.call_args.kwargs["level"] == logging.DEBUG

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
        with patch("sys.argv", ["wif-bunker", "agent", "--config", str(bunker_file), "--port", "8765", "--warm"]):
            _main_impl()
        assert mock_run_agent.call_args.kwargs["port"] == 8765
        assert mock_run_agent.call_args.kwargs["adc_path"] == tmp_path.resolve() / "adc-agent.json"
        assert mock_run_agent.call_args.kwargs["eager_warm"] is True

    def test_env_subcommand_all_modes_and_persist(self, tmp_path, sample_bunker_config, capsys):
        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        expected_adc = tmp_path.resolve() / "adc.json"

        # 1) Auto-generates adc.json and prints sh / powershell / cmd exports
        with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--shell", "sh"]):
            _main_impl()
        assert expected_adc.exists()
        assert capsys.readouterr().out.strip().splitlines() == [
            "export GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1",
            f"export GOOGLE_APPLICATION_CREDENTIALS={shlex.quote(str(expected_adc))}",
        ]

        mtime_before = expected_adc.stat().st_mtime_ns
        with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--shell", "powershell"]):
            _main_impl()
        assert expected_adc.stat().st_mtime_ns == mtime_before
        assert capsys.readouterr().out.strip().splitlines() == [
            '$env:GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES="1"',
            f'$env:GOOGLE_APPLICATION_CREDENTIALS="{expected_adc}"',
        ]

        # 2) Upgrades non-executable adc.json & supports --write-adc + --jwt-lifetime
        expected_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")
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
                "cmd",
            ],
        ):
            _main_impl()
        capsys.readouterr()
        assert (
            "--lifetime 900"
            in json.loads(expected_adc.read_text(encoding="utf-8"))["credential_source"]["executable"]["command"]
        )

        # 3) --agent mode (missing raises, stopped warns, running + --persist works)
        agent_adc = tmp_path / "adc-agent.json"
        with (
            patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--agent"]),
            pytest.raises(FileNotFoundError, match="Agent ADC config not found"),
        ):
            _main_impl()

        agent_adc.write_text(json.dumps({"token_url": "http://127.0.0.1:41234/v1/token"}), encoding="utf-8")
        with (
            patch("wif_bunker.cli._probe_agent_endpoint", return_value=None),
            patch("wif_bunker.cli.persist_env_vars", return_value="~/.zshrc") as mock_persist,
            patch(
                "sys.argv",
                ["wif-bunker", "env", "--config", str(bunker_file), "--agent", "--persist", "--shell", "sh"],
            ),
        ):
            _main_impl()
        assert (
            capsys.readouterr().out.strip()
            == f"export GOOGLE_APPLICATION_CREDENTIALS={shlex.quote(str(agent_adc.resolve()))}"
        )
        assert list(mock_persist.call_args.args[0].keys()) == ["GOOGLE_APPLICATION_CREDENTIALS"]

        # 4) --persist executable and --persist --unset
        with patch("wif_bunker.cli.persist_env_vars", return_value="~/.zshrc") as mock_persist2:
            with patch("sys.argv", ["wif-bunker", "env", "--config", str(bunker_file), "--persist", "--shell", "sh"]):
                _main_impl()
            capsys.readouterr()
            assert mock_persist2.call_args.args[0]["GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES"] == "1"

            with patch("sys.argv", ["wif-bunker", "env", "--persist", "--unset", "--shell", "sh"]):
                _main_impl()
            assert capsys.readouterr().out.strip().splitlines() == [
                "unset GOOGLE_APPLICATION_CREDENTIALS",
                "unset GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES",
            ]
            assert mock_persist2.call_args.kwargs["unset"] is True

    def test_jwk_and_sign_jwt_subcommands(self, tmp_path, sample_bunker_config, sample_software_pem_file, capsys):
        # jwk from signer -> stdout & file, and from --config
        with patch("sys.argv", ["wif-bunker", "jwk", "--software-key-file", str(sample_software_pem_file)]):
            _main_impl()
        jwks1 = json.loads(capsys.readouterr().out)
        assert jwks1["keys"][0]["kty"] == "EC"

        out_file = tmp_path / "out" / "jwks.json"
        with patch(
            "sys.argv",
            ["wif-bunker", "jwk", "--software-key-file", str(sample_software_pem_file), "-o", str(out_file)],
        ):
            _main_impl()
        capsys.readouterr()
        assert json.loads(out_file.read_text(encoding="utf-8")) == jwks1

        bunker_file = tmp_path / "bunker.json"
        sample_bunker_config.save(bunker_file)
        with patch("sys.argv", ["wif-bunker", "jwk", "--config", str(bunker_file)]):
            _main_impl()
        assert json.loads(capsys.readouterr().out)["keys"][0] == sample_bunker_config.public_jwk

        # sign-jwt suppresses noisy INFO logs on stderr and supports --output-file and --raw
        cache_file = tmp_path / "cache.json"
        orig_load = __import__("wif_bunker.signers", fromlist=["load_signer"]).load_signer

        def noisy_load(cfg):
            logging.getLogger("dpop_signer_noisy").info("Signer initialized noise!")
            return orig_load(cfg)

        with (
            patch("wif_bunker.cli.load_signer", side_effect=noisy_load),
            patch(
                "sys.argv", ["wif-bunker", "sign-jwt", "--config", str(bunker_file), "--output-file", str(cache_file)]
            ),
        ):
            _main_impl()
        captured = capsys.readouterr()
        assert captured.err == ""
        parsed = json.loads(captured.out)
        assert parsed["success"] is True
        assert json.loads(cache_file.read_text(encoding="utf-8")) == parsed

        with patch("sys.argv", ["wif-bunker", "sign-jwt", "--config", str(bunker_file), "--raw"]):
            _main_impl()
        assert capsys.readouterr().out.strip().count(".") == 2


class TestSetupWorkflowsAndValidation:
    @patch("wif_bunker.cli.GCPClient")
    def test_setup_auto_infers_project_and_writes_executable_adc(
        self, mock_gcp_cls, tmp_path, sample_software_pem_file
    ):
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.get_project_number.return_value = "123456"
        mock_client.setup_wif_infrastructure.return_value = "bunker-ci-oidc"

        bunker_path = tmp_path / "bunker.json"
        adc_path = tmp_path / "adc.json"
        with patch(
            "sys.argv",
            [
                "wif-bunker",
                "setup",
                "--software-key-file",
                str(sample_software_pem_file),
                "--use-pool",
                "bunker-ci-pool",
                "--use-provider",
                "bunker-ci-oidc",
                "--service-account",
                "sa@my-inferred-proj.iam.gserviceaccount.com",
                "--subject",
                "bunker-ci-workload",
                "--config",
                str(bunker_path),
                "--adc-file",
                str(adc_path),
                "--skip-verify",
            ],
        ):
            _main_impl()

        mock_client.get_project_number.assert_called_once_with("my-inferred-proj")
        mock_client.verify_service_account_exists.assert_called_once_with("sa@my-inferred-proj.iam.gserviceaccount.com")
        assert bunker_path.exists() and adc_path.exists()

    @patch("wif_bunker.cli.GCPClient")
    def test_setup_with_project_number_custom_issuer_and_live_verify_403_tolerated(
        self, mock_gcp_cls, tmp_path, sample_software_pem_file, monkeypatch
    ):
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.setup_wif_infrastructure.return_value = "custom-prov"

        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/orig/creds.json")
        bunker_path = tmp_path / "bunker.json"
        err_403 = requests.exceptions.HTTPError("forbidden", response=MagicMock(status_code=403))

        with (
            patch("wif_bunker.cli.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.agent.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.cli.verify_project_access", side_effect=err_403),
            patch("wif_bunker.cli.set_redaction") as mock_redact,
            patch(
                "sys.argv",
                [
                    "wif-bunker",
                    "--no-redact",
                    "setup",
                    "--software-key-file",
                    str(sample_software_pem_file),
                    "--project",
                    "my-proj",
                    "--project-number",
                    "654321",
                    "--create-pool",
                    "new-pool",
                    "--create-provider",
                    "custom-prov",
                    "--issuer-uri",
                    "https://custom.issuer.internal/test",
                    "--no-service-account",
                    "--no-adc",
                    "--config",
                    str(bunker_path),
                    "--adc-file",
                    str(tmp_path / "should-not-exist.json"),
                ],
            ),
        ):
            _main_impl()

        mock_client.get_project_number.assert_not_called()
        mock_redact.assert_called_once_with(False)
        assert not (tmp_path / "should-not-exist.json").exists()
        assert os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") == "/orig/creds.json"

    def test_setup_skip_gcp_zero_admin_api_calls(self, tmp_path, sample_software_pem_file):
        bunker_path = tmp_path / "bunker.json"
        adc_path = tmp_path / "adc.json"
        with (
            patch("wif_bunker.cli.GCPClient") as mock_gcp_cls,
            patch(
                "sys.argv",
                [
                    "wif-bunker",
                    "setup",
                    "--skip-gcp",
                    "--software-key-file",
                    str(sample_software_pem_file),
                    "--project-number",
                    "987654321",
                    "--service-account",
                    "gam-sa@corp-proj.iam.gserviceaccount.com",
                    "--use-pool",
                    "corp-pool",
                    "--use-provider",
                    "corp-oidc-prov",
                    "--subject",
                    "gam-vm-01",
                    "--config",
                    str(bunker_path),
                    "--adc-file",
                    str(adc_path),
                    "--skip-verify",
                ],
            ),
        ):
            _main_impl()

        mock_gcp_cls.assert_not_called()
        saved = json.loads(bunker_path.read_text(encoding="utf-8"))
        assert saved["project_id"] == "corp-proj"
        assert saved["project_number"] == "987654321"
        assert adc_path.exists()

    @pytest.mark.parametrize(
        ("argv", "expected_type", "expected_subset"),
        [
            (
                [
                    "setup",
                    "--tpm-handle",
                    "0x81000002",
                    "--tpm-tcti",
                    "swtpm:port=2321",
                    "--tpm-auth",
                    "pw",
                    "--key-id",
                    "k1",
                ],
                "linux-tpm",
                {"handle": "0x81000002", "tcti": "swtpm:port=2321", "auth": "pw", "key_id": "k1"},
            ),
            (
                [
                    "setup",
                    "--windows-subject",
                    "CN=Test",
                    "--windows-thumbprint",
                    "ABCD",
                    "--windows-store",
                    "local_machine",
                ],
                "windows-certstore",
                {"subject": "CN=Test", "thumbprint": "ABCD", "store_location": "local_machine"},
            ),
            (
                ["setup", "--macos-label", "MyKey", "--macos-tag", "com.example.tag"],
                "macos-secureenclave",
                {"label": "MyKey", "tag": "com.example.tag"},
            ),
            (
                [
                    "setup",
                    "--signer",
                    "yubikey",
                    "--yubikey-slot",
                    "9a",
                    "--yubikey-serial",
                    "12345",
                    "--yubikey-pin",
                    "123456",
                ],
                "yubikey",
                {"slot": "9a", "serial": 12345, "pin": "123456"},
            ),
            (
                ["setup", "--pkcs11-uri", "pkcs11:token=t", "--pkcs11-module", "/lib/p11.so", "--pkcs11-pin", "9999"],
                "pkcs11",
                {"uri": "pkcs11:token=t", "module_path": "/lib/p11.so", "pin": "9999"},
            ),
            (
                ["setup", "--fido2-credential", "cred.json", "--fido2-pin", "4321"],
                "fido2-previewsign",
                {"pin": "4321"},
            ),
        ],
    )
    def test_signer_config_from_args_all_backends(self, argv, expected_type, expected_subset):
        parser = _build_arg_parser()
        cfg = _signer_config_from_args(parser.parse_args(argv), parser)
        assert cfg["type"] == expected_type
        for k, v in expected_subset.items():
            assert cfg[k] == v

    @pytest.mark.parametrize(
        "argv",
        [
            ["wif-bunker", "setup", "--project", "p", "--no-service-account"],
            ["wif-bunker", "setup", "--signer", "windows-certstore", "--project", "p", "--no-service-account"],
            ["wif-bunker", "setup", "--signer", "macos-secureenclave", "--project", "p", "--no-service-account"],
            ["wif-bunker", "setup", "--signer", "pkcs11", "--project", "p", "--no-service-account"],
            ["wif-bunker", "setup", "--signer", "fido2-previewsign", "--project", "p", "--no-service-account"],
            ["wif-bunker", "setup", "--signer", "software", "--project", "p", "--no-service-account"],
            ["wif-bunker", "setup", "--signer", "yubikey", "--use-adc", "--client-secrets-file", "f.json"],
            ["wif-bunker", "setup", "--signer", "yubikey", "--issuer-uri", "http://bad"],
            ["wif-bunker", "setup", "--signer", "yubikey", "--project", "my-proj"],
            [
                "wif-bunker",
                "setup",
                "--signer",
                "yubikey",
                "--service-account",
                "123-compute@developer.gserviceaccount.com",
            ],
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
            [
                "wif-bunker",
                "setup",
                "--skip-gcp",
                "--signer",
                "yubikey",
                "--project-number",
                "123",
                "--service-account",
                "123-compute@developer.gserviceaccount.com",
                "--use-provider",
                "prov",
            ],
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
    def test_setup_validation_errors_exit_2(self, argv):
        with (
            patch("wif_bunker.cli._is_interactive", return_value=False),
            patch("sys.argv", argv),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2

    def test_resolve_self_command_variants(self, tmp_path, monkeypatch):
        fake_bin = tmp_path / "wif-bunker"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

        monkeypatch.setattr("sys.frozen", True, raising=False)
        monkeypatch.setattr("sys.executable", str(fake_bin))
        assert _resolve_self_command() == f'"{fake_bin.as_posix()}"'

        monkeypatch.setattr("sys.frozen", False, raising=False)
        monkeypatch.setattr("sys.argv", [str(fake_bin)])
        assert _resolve_self_command() == f'"{fake_bin.as_posix()}"'

        monkeypatch.setattr("sys.argv", ["/repo/wif_bunker/__main__.py"])
        assert _resolve_self_command().endswith('" -m wif_bunker')


class TestMainExceptionHandlers:
    @pytest.mark.parametrize(
        ("exc", "expected_code"),
        [
            (KeyboardInterrupt(), 130),
            (RuntimeError("TPM not found"), 1),
            (google.auth.exceptions.RefreshError("bad token"), 1),
            (TimeoutError("timed out"), 1),
        ],
    )
    def test_main_exception_mapping(self, exc, expected_code):
        with (
            patch("wif_bunker.cli._run_status", side_effect=exc),
            patch("sys.argv", ["wif-bunker", "status"]),
            pytest.raises(SystemExit) as info,
        ):
            main()
        assert info.value.code == expected_code

    def test_main_http_error_with_request_info(self):
        resp = MagicMock(status_code=500, text="Internal Server Error")
        req = MagicMock(method="GET", url="https://api.example.com/resource")
        err = requests.exceptions.HTTPError("HTTP Error", response=resp)
        err.request = req
        with (
            patch("wif_bunker.cli._run_status", side_effect=err),
            patch("sys.argv", ["wif-bunker", "status"]),
            pytest.raises(SystemExit) as info,
        ):
            main()
        assert info.value.code == 1
