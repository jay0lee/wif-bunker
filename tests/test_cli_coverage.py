"""Tests for full `wif-bunker setup` workflow and CLI exception handling."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import google.auth.exceptions
import pytest
import requests

from wif_bunker.cli import _build_arg_parser, _main_impl, _resolve_self_command, _signer_config_from_args, main


class TestSetupFullWorkflow:
    @patch("wif_bunker.cli.GCPClient")
    def test_setup_use_project_and_executable_adc(
        self,
        mock_gcp_cls,
        tmp_path,
        sample_software_pem_file,
    ):
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.get_project_number.return_value = "123456"
        mock_client.setup_wif_infrastructure.return_value = "bunker-oidc-prov-999"
        mock_client.apply_iam_bindings.return_value = None

        bunker_path = tmp_path / "bunker.json"
        adc_path = tmp_path / "adc.json"
        cache_path = tmp_path / "jwt_cache.json"

        with patch(
            "sys.argv",
            [
                "wif-bunker",
                "setup",
                "--signer",
                "software",
                "--software-key-file",
                str(sample_software_pem_file),
                "--project",
                "my-proj",
                "--use-pool",
                "my-pool",
                "--no-service-account",
                "--config",
                str(bunker_path),
                "--adc-file",
                str(adc_path),
                "--executable-cache-file",
                str(cache_path),
                "--skip-verify",
            ],
        ):
            _main_impl()

        mock_client.get_project_number.assert_called_once_with("my-proj")
        assert bunker_path.exists()
        assert adc_path.exists()

        bunker_data = json.loads(bunker_path.read_text(encoding="utf-8"))
        assert bunker_data["project_id"] == "my-proj"
        assert bunker_data["service_account_email"] is None
        assert bunker_data["public_jwk"]["alg"] == "ES256"

        adc_data = json.loads(adc_path.read_text(encoding="utf-8"))
        assert adc_data["type"] == "external_account"
        assert adc_data["credential_source"]["executable"]["output_file"] == str(cache_path.resolve())

    @patch("wif_bunker.cli.GCPClient")
    def test_setup_infers_project_from_sa_and_patches_provider_in_place(
        self, mock_gcp_cls, tmp_path, sample_software_pem_file
    ):
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.get_project_number.return_value = "123456"
        mock_client.setup_wif_infrastructure.return_value = "bunker-ci-oidc"
        mock_client.apply_iam_bindings.return_value = None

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
        kwargs = mock_client.setup_wif_infrastructure.call_args.kwargs
        assert kwargs["reuse_pool"] is True
        assert kwargs["reuse_provider"] is True
        assert kwargs["config"].provider_id == "bunker-ci-oidc"
        assert kwargs["config"].issuer_uri == "https://wif-bunker.internal/bunker-ci-oidc"
        assert kwargs["config"].subject == "bunker-ci-workload"
        assert adc_path.exists()
        adc_data = json.loads(adc_path.read_text(encoding="utf-8"))
        assert adc_data["credential_source"]["executable"]["output_file"] == str(
            (tmp_path / ".wif-bunker-jwt-cache.json").resolve()
        )

    @patch("wif_bunker.cli.GCPClient")
    def test_setup_with_project_number_and_live_verify_403_tolerated(
        self,
        mock_gcp_cls,
        tmp_path,
        sample_software_pem_file,
    ):
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.setup_wif_infrastructure.return_value = "bunker-oidc-prov-777"
        mock_client.apply_iam_bindings.return_value = None

        bunker_path = tmp_path / "bunker.json"
        resp_403 = MagicMock(status_code=403)
        err_403 = requests.exceptions.HTTPError("forbidden", response=resp_403)

        with (
            patch("wif_bunker.cli.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.agent.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.cli.verify_project_access", side_effect=err_403),
            patch(
                "sys.argv",
                [
                    "wif-bunker",
                    "setup",
                    "--software-key-file",
                    str(sample_software_pem_file),
                    "--project-number",
                    "654321",
                    "--create-pool",
                    "new-pool",
                    "--service-account",
                    "my-sa@existing-proj.iam.gserviceaccount.com",
                    "--config",
                    str(bunker_path),
                    "--adc-file",
                    str(tmp_path / "adc.json"),
                ],
            ),
        ):
            _main_impl()

        mock_client.get_project_number.assert_not_called()
        assert bunker_path.exists()
        assert (tmp_path / "adc.json").exists()
        assert not (tmp_path / ".adc-verify.json").exists()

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
        assert saved["pool_id"] == "corp-pool"
        assert saved["provider_id"] == "corp-oidc-prov"
        assert saved["subject"] == "gam-vm-01"
        assert saved["service_account_email"] == "gam-sa@corp-proj.iam.gserviceaccount.com"
        assert adc_path.exists()


class TestMainExceptionHandlers:
    @patch("wif_bunker.cli._run_status")
    def test_http_error_with_request_info(self, mock_status):
        response = MagicMock()
        response.status_code = 500
        response.text = "Internal Server Error"
        req = MagicMock()
        req.method = "GET"
        req.url = "https://api.example.com/resource"
        exc = requests.exceptions.HTTPError("HTTP Error", response=response)
        exc.request = req
        mock_status.side_effect = exc

        with patch("sys.argv", ["wif-bunker", "status"]), pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 1

    @patch("wif_bunker.cli._run_status")
    def test_google_auth_error_exits_1(self, mock_status):
        mock_status.side_effect = google.auth.exceptions.RefreshError("bad token")
        with patch("sys.argv", ["wif-bunker", "status"]), pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 1

    @patch("wif_bunker.cli._run_status")
    def test_timeout_error_exits_1(self, mock_status):
        mock_status.side_effect = TimeoutError("timed out")
        with patch("sys.argv", ["wif-bunker", "status"]), pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 1


class TestSignerArgBuildingAndMiscCli:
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
        args = parser.parse_args(argv)
        cfg = _signer_config_from_args(args, parser)
        assert cfg["type"] == expected_type
        for k, v in expected_subset.items():
            assert cfg[k] == v

    @pytest.mark.parametrize(
        "argv",
        [
            ["setup"],
            ["setup", "--signer", "windows-certstore"],
            ["setup", "--signer", "macos-secureenclave"],
            ["setup", "--signer", "pkcs11"],
            ["setup", "--signer", "fido2-previewsign"],
            ["setup", "--signer", "software"],
        ],
    )
    def test_signer_config_missing_required_flags_exits_2(self, argv):
        parser = _build_arg_parser()
        args = parser.parse_args(argv)
        with pytest.raises(SystemExit) as exc_info:
            _signer_config_from_args(args, parser)
        assert exc_info.value.code == 2

    def test_resolve_self_command_frozen_and_existing_script(self, tmp_path, monkeypatch):
        fake_bin = tmp_path / "wif-bunker"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

        monkeypatch.setattr("sys.frozen", True, raising=False)
        monkeypatch.setattr("sys.executable", str(fake_bin))
        assert _resolve_self_command() == f'"{fake_bin.as_posix()}"'

        monkeypatch.setattr("sys.frozen", False, raising=False)
        monkeypatch.setattr("sys.argv", [str(fake_bin)])
        assert _resolve_self_command() == f'"{fake_bin.as_posix()}"'

    @patch("wif_bunker.cli.GCPClient")
    def test_setup_create_provider_custom_issuer_and_no_redact(
        self, mock_gcp_cls, tmp_path, sample_software_pem_file, monkeypatch
    ):
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.get_project_number.return_value = "999"
        mock_client.setup_wif_infrastructure.return_value = "custom-prov"
        mock_client.apply_iam_bindings.return_value = None

        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/orig/creds.json")
        bunker_path = tmp_path / "bunker.json"
        mock_proj_resp = MagicMock()
        mock_proj_resp.json.return_value = {"name": "Custom Proj"}

        with (
            patch("wif_bunker.cli.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.agent.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.oidc.requests.get", return_value=mock_proj_resp),
            patch("wif_bunker.cli.set_redaction") as mock_redact,
            patch(
                "sys.argv",
                [
                    "wif-bunker",
                    "--no-redact",
                    "setup",
                    "--software-key-file",
                    str(sample_software_pem_file),
                    "--use-project",
                    "my-proj",
                    "--use-pool",
                    "my-pool",
                    "--create-provider",
                    "custom-prov",
                    "--issuer-uri",
                    "https://custom.issuer.internal/test",
                    "--no-service-account",
                    "--no-adc",
                    "--config",
                    str(bunker_path),
                    "--adc-file",
                    str(tmp_path / "should-not-exist-adc.json"),
                ],
            ),
        ):
            _main_impl()

        assert not (tmp_path / "should-not-exist-adc.json").exists()

        mock_redact.assert_called_once_with(False)
        assert mock_client.setup_wif_infrastructure.call_args.kwargs["config"].issuer_uri == (
            "https://custom.issuer.internal/test"
        )
        import os

        assert os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") == "/orig/creds.json"

    @patch("wif_bunker.cli.GCPClient")
    def test_setup_defaults_to_standard_config_dir(self, mock_gcp_cls, tmp_path, monkeypatch, sample_software_pem_file):
        cfg_dir = tmp_path / "user-config-dir"
        monkeypatch.setenv("WIF_BUNKER_CONFIG_DIR", str(cfg_dir))
        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.get_project_number.return_value = "123456"
        mock_client.setup_wif_infrastructure.return_value = "bunker-prov"

        with patch(
            "sys.argv",
            [
                "wif-bunker",
                "setup",
                "--software-key-file",
                str(sample_software_pem_file),
                "--service-account",
                "sa@my-proj-123.iam.gserviceaccount.com",
                "--use-pool",
                "my-pool",
                "--skip-verify",
            ],
        ):
            _main_impl()

        assert (cfg_dir / "bunker.json").exists()
        assert (cfg_dir / "adc.json").exists()
