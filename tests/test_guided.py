"""Tests for guided Google Cloud setup workflows (gcloud CLI & Cloud Console)."""

from __future__ import annotations

import argparse
import json
import logging
from unittest.mock import MagicMock, patch

import google.auth.exceptions
import pytest
import requests

from wif_bunker.cli import _build_arg_parser, _main_impl
from wif_bunker.guided import (
    default_workload_subject,
    format_console_guide,
    format_gcloud_guide,
    prompt_gcp_mode,
    prompt_guided_verification,
    resolve_manual_gcp_targets,
)


class TestGuidedHelpers:
    def test_default_workload_subject_normal_and_fallback(self):
        with patch("wif_bunker.guided.socket.gethostname", return_value="Jay's MacBook-Pro.local"):
            assert default_workload_subject() == "jay-s-macbook-pro"
        with patch("wif_bunker.guided.socket.gethostname", side_effect=OSError("no host")):
            assert default_workload_subject() == "bunker-workload"
        with patch("wif_bunker.guided.socket.gethostname", return_value="---"):
            assert default_workload_subject() == "bunker-workload"

    def test_prompt_gcp_mode_choices(self):
        assert prompt_gcp_mode(input_fn=lambda _: "") == "auto"
        assert prompt_gcp_mode(input_fn=lambda _: "1") == "auto"
        assert prompt_gcp_mode(input_fn=lambda _: "2") == "gcloud"
        assert prompt_gcp_mode(input_fn=lambda _: "3") == "console"

    def test_resolve_manual_gcp_targets_interactive_and_noninteractive(self, monkeypatch):
        parser = _build_arg_parser()
        monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "detected-proj")

        # Interactive: choose SA [1], enter SA email (infers project), retry non-digit project number then valid
        args1 = argparse.Namespace(
            gcp_mode="gcloud",
            service_account=None,
            no_service_account=False,
            project=None,
            project_number=None,
        )
        inputs1 = iter(["1", "gam@my-org-proj.iam.gserviceaccount.com", "not-a-number", "123456789012"])
        pid1, pnum1, sa1 = resolve_manual_gcp_targets(args1, parser, interactive=True, input_fn=lambda _: next(inputs1))
        assert (pid1, pnum1, sa1) == ("my-org-proj", "123456789012", "gam@my-org-proj.iam.gserviceaccount.com")

        # Interactive: choose --no-service-account [2], accept detected default project, enter project number
        args2 = argparse.Namespace(
            gcp_mode="console",
            service_account=None,
            no_service_account=False,
            project=None,
            project_number=None,
        )
        inputs2 = iter(["2", "", "987654321"])
        pid2, pnum2, sa2 = resolve_manual_gcp_targets(args2, parser, interactive=True, input_fn=lambda _: next(inputs2))
        assert (pid2, pnum2, sa2) == ("detected-proj", "987654321", None)

        # Non-interactive missing flags error cleanly
        for bad_kwargs in (
            {
                "gcp_mode": "gcloud",
                "service_account": None,
                "no_service_account": False,
                "project": "p",
                "project_number": "1",
            },
            {
                "gcp_mode": "gcloud",
                "service_account": "123-compute@developer.gserviceaccount.com",
                "no_service_account": False,
                "project": None,
                "project_number": "1",
            },
            {
                "gcp_mode": "gcloud",
                "service_account": "sa@my-org-proj.iam.gserviceaccount.com",
                "no_service_account": False,
                "project": None,
                "project_number": None,
            },
        ):
            with pytest.raises(SystemExit) as exc:
                resolve_manual_gcp_targets(argparse.Namespace(**bad_kwargs), parser, interactive=False)
            assert exc.value.code == 2

    def test_format_gcloud_and_console_guides_all_variants(self, tmp_path, sample_bunker_config):
        jwks_path = tmp_path / "jwks.json"

        # 1) With SA, fresh pool & provider
        g_new = format_gcloud_guide(sample_bunker_config, jwks_path=jwks_path)
        assert "workload-identity-pools create" in g_new
        assert "providers create-oidc" in g_new
        assert "roles/iam.workloadIdentityUser" in g_new
        assert str(jwks_path) in g_new

        c_new = format_console_guide(sample_bunker_config, jwks_path=jwks_path)
        assert "Create pool" in c_new
        assert "OpenID Connect (OIDC)" in c_new
        assert "Workload Identity User" in c_new

        # 2) Reuse pool only vs reuse pool + provider, and --no-service-account
        sample_bunker_config.service_account_email = None
        g_reuse = format_gcloud_guide(sample_bunker_config, jwks_path=jwks_path, reuse_pool=True, reuse_provider=True)
        assert "Reusing existing Workload Identity Pool" in g_reuse
        assert "providers update-oidc" in g_reuse
        assert "Direct WIF mode" in g_reuse

        c_pool_only = format_console_guide(
            sample_bunker_config, jwks_path=jwks_path, reuse_pool=True, reuse_provider=False
        )
        assert "Add a provider" in c_pool_only
        assert "Direct WIF mode" in c_pool_only

        c_both = format_console_guide(sample_bunker_config, jwks_path=jwks_path, reuse_pool=True, reuse_provider=True)
        assert "edit provider" in c_both

    def test_prompt_guided_verification_retry_and_skip(self, caplog):
        # 1) Immediate skip ('s')
        called = 0

        def never_call():
            nonlocal called
            called += 1

        prompt_guided_verification(never_call, input_fn=lambda _: "s")
        assert called == 0

        # 2) First attempt fails with HTTPError, second fails with RefreshError, third succeeds!
        attempts = 0
        resp_403 = MagicMock(status_code=403, text="IAM not propagated yet")

        def flaky_verify():
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise requests.exceptions.HTTPError("403", response=resp_403)
            if attempts == 2:
                raise google.auth.exceptions.RefreshError("still propagating")

        answers = iter(["", "", ""])
        with caplog.at_level(logging.WARNING):
            prompt_guided_verification(flaky_verify, input_fn=lambda _: next(answers))
        assert attempts == 3
        assert "HTTP 403" in caplog.text


class TestCliGuidedModesEndToEnd:
    def test_setup_gcp_mode_gcloud_noninteractive_writes_jwks_bunker_and_adc(
        self, tmp_path, sample_software_pem_file, capsys
    ):
        bunker_path = tmp_path / "bunker.json"
        adc_path = tmp_path / "adc.json"
        jwks_path = tmp_path / "custom-jwks.json"

        with (
            patch("wif_bunker.cli._is_interactive", return_value=False),
            patch("wif_bunker.cli.GCPClient") as mock_gcp_cls,
            patch(
                "sys.argv",
                [
                    "wif-bunker",
                    "setup",
                    "--gcp-mode",
                    "gcloud",
                    "--software-key-file",
                    str(sample_software_pem_file),
                    "--service-account",
                    "gam-sa@corp-proj-01.iam.gserviceaccount.com",
                    "--project-number",
                    "112233445566",
                    "--config",
                    str(bunker_path),
                    "--adc-file",
                    str(adc_path),
                    "--jwks-file",
                    str(jwks_path),
                ],
            ),
        ):
            _main_impl()

        err = capsys.readouterr().err
        mock_gcp_cls.assert_not_called()
        assert jwks_path.exists()
        assert bunker_path.exists()
        assert adc_path.exists()
        jwks = json.loads(jwks_path.read_text(encoding="utf-8"))
        saved = json.loads(bunker_path.read_text(encoding="utf-8"))
        assert jwks["keys"][0] == saved["public_jwk"]
        assert saved["provider_id"] == "bunker-oidc"
        assert saved["project_id"] == "corp-proj-01"
        assert saved["project_number"] == "112233445566"
        assert "Guided Google Cloud Setup — gcloud CLI" in err

    def test_setup_interactive_console_mode_with_live_verify(
        self, tmp_path, monkeypatch, sample_software_pem_file, capsys
    ):
        cfg_dir = tmp_path / "cfg"
        monkeypatch.setenv("WIF_BUNKER_CONFIG_DIR", str(cfg_dir))

        prompts = iter(["3", "1", "app@console-proj-99.iam.gserviceaccount.com", "9988776655", ""])
        mock_proj_resp = MagicMock()
        mock_proj_resp.json.return_value = {"name": "Console Proj"}

        with (
            patch("wif_bunker.cli._is_interactive", return_value=True),
            patch("wif_bunker.guided._stderr_input", side_effect=lambda _p="": next(prompts)),
            patch("wif_bunker.cli.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.agent.mint_google_access_token", return_value=("ya29.tok", 9999999999)),
            patch("wif_bunker.oidc.requests.get", return_value=mock_proj_resp),
            patch(
                "sys.argv",
                [
                    "wif-bunker",
                    "setup",
                    "--software-key-file",
                    str(sample_software_pem_file),
                ],
            ),
        ):
            _main_impl()

        err = capsys.readouterr().err
        assert (cfg_dir / "jwks.json").exists()
        assert (cfg_dir / "bunker.json").exists()
        assert (cfg_dir / "adc.json").exists()
        assert "Guided Google Cloud Setup — Cloud Console" in err
        assert "Stock google-auth ADC verification succeeded" in err

    @pytest.mark.parametrize(
        "argv",
        [
            # Non-numeric --project-number
            [
                "wif-bunker",
                "setup",
                "--signer",
                "yubikey",
                "--service-account",
                "sa@my-proj-123.iam.gserviceaccount.com",
                "--project-number",
                "my-proj-id",
            ],
            # --use-adc combined with --gcp-mode gcloud
            [
                "wif-bunker",
                "setup",
                "--gcp-mode",
                "gcloud",
                "--use-adc",
                "--signer",
                "yubikey",
                "--service-account",
                "sa@my-proj-123.iam.gserviceaccount.com",
                "--project-number",
                "12345",
            ],
            # Non-interactive --guide console missing --project-number
            [
                "wif-bunker",
                "setup",
                "--guide",
                "console",
                "--signer",
                "yubikey",
                "--service-account",
                "sa@my-proj-123.iam.gserviceaccount.com",
            ],
        ],
    )
    def test_gcp_mode_validation_errors(self, argv):
        with (
            patch("wif_bunker.cli._is_interactive", return_value=False),
            patch("sys.argv", argv),
            pytest.raises(SystemExit) as exc,
        ):
            _main_impl()
        assert exc.value.code == 2
