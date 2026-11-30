"""Tests for hardware key auto-discovery and interactive ``wif-bunker setup``."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import types
from unittest.mock import MagicMock, patch

import pytest
import requests

from wif_bunker.cli import _main_impl
from wif_bunker.interactive import (
    DiscoveredKey,
    _discover_linux_tpm_keys,
    _discover_macos_se_keys,
    _discover_windows_certstore_keys,
    _discover_yubikey_keys,
    detect_default_gcp_project,
    discover_hardware_keys,
    format_key_setup_instructions,
    prompt_gcp_targets,
    prompt_hardware_key,
)


class TestHardwareKeyDiscovery:
    def test_linux_tpm_esapi_discovery(self, monkeypatch):
        monkeypatch.setenv("TPM2TOOLS_TCTI", "tabrmd:bus_type=session")
        fake_esys = MagicMock()
        fake_cap = MagicMock()
        fake_cap.data.handles = [0x81000002, 0x81000001]
        fake_esys.get_capability.return_value = (False, fake_cap)
        fake_esapi_cls = MagicMock()
        fake_esapi_cls.return_value.__enter__ = MagicMock(return_value=fake_esys)
        fake_esapi_cls.return_value.__exit__ = MagicMock(return_value=False)

        fake_mod = types.SimpleNamespace(ESAPI=fake_esapi_cls, TPM2_CAP=types.SimpleNamespace(HANDLES=1))
        with patch.dict(sys.modules, {"tpm2_pytss": fake_mod}):
            keys = _discover_linux_tpm_keys()

        assert len(keys) == 2
        assert keys[0].signer_cfg == {
            "type": "linux-tpm",
            "handle": "0x81000001",
            "tcti": "tabrmd:bus_type=session",
        }
        assert keys[1].signer_cfg["handle"] == "0x81000002"

    def test_linux_tpm_cli_fallback_and_failure(self, monkeypatch):
        monkeypatch.delenv("TPM2TOOLS_TCTI", raising=False)
        proc = subprocess.CompletedProcess(["tpm2_getcap"], 0, stdout="- 0x81000001\n- 0x81000005\n", stderr="")
        with (
            patch.dict(sys.modules, {"tpm2_pytss": None}),
            patch("wif_bunker.interactive.subprocess.run", return_value=proc),
        ):
            keys = _discover_linux_tpm_keys()
        assert [k.signer_cfg["handle"] for k in keys] == ["0x81000001", "0x81000005"]

        with (
            patch.dict(sys.modules, {"tpm2_pytss": None}),
            patch("wif_bunker.interactive.subprocess.run", side_effect=FileNotFoundError),
        ):
            assert _discover_linux_tpm_keys() == []

    def test_macos_se_discovery(self):
        sample_out = (
            "Key Type Public Key Hash                          Prot Label        Common Name\n"
            "p-256-ne 7220A1165871AC462010D5598AF62C987E14D0EF none wif-bunker   wif-bunker\n"
            "p-256-ne 5F95F4EE497F9F70963855F411346A826439AF48 bio  touch-key    Joe\n"
        )
        ok_proc = subprocess.CompletedProcess(["sc_auth"], 0, stdout=sample_out, stderr="")
        with patch("wif_bunker.interactive.subprocess.run", return_value=ok_proc):
            keys = _discover_macos_se_keys()
        assert len(keys) == 2
        assert keys[0].signer_cfg == {"type": "macos-secureenclave", "label": "wif-bunker"}
        assert "protection: bio" in keys[1].label

        bad_proc = subprocess.CompletedProcess(["sc_auth"], 1, stdout="", stderr="err")
        with patch("wif_bunker.interactive.subprocess.run", return_value=bad_proc):
            assert _discover_macos_se_keys() == []

        with patch("wif_bunker.interactive.subprocess.run", side_effect=OSError("missing")):
            assert _discover_macos_se_keys() == []

    def test_windows_certstore_discovery(self):
        single = json.dumps({"Thumbprint": "AABBCCDDEEFF00112233", "Subject": "CN=WIF Bunker"})
        proc1 = subprocess.CompletedProcess(["powershell"], 0, stdout=single, stderr="")
        with patch("wif_bunker.interactive.subprocess.run", return_value=proc1):
            keys = _discover_windows_certstore_keys()
        assert len(keys) == 1
        assert keys[0].signer_cfg == {
            "type": "windows-certstore",
            "thumbprint": "AABBCCDDEEFF00112233",
            "store_location": "current_user",
        }

        multi = json.dumps(
            [
                {"Thumbprint": "11112222333344445555", "Subject": "CN=One"},
                {"Thumbprint": "", "Subject": "CN=SkipEmpty"},
                "not-a-dict",
            ]
        )
        proc2 = subprocess.CompletedProcess(["powershell"], 0, stdout=multi, stderr="")
        with patch("wif_bunker.interactive.subprocess.run", return_value=proc2):
            assert len(_discover_windows_certstore_keys()) == 1

        bad_json = subprocess.CompletedProcess(["powershell"], 0, stdout="{bad", stderr="")
        with patch("wif_bunker.interactive.subprocess.run", return_value=bad_json):
            assert _discover_windows_certstore_keys() == []

        empty_proc = subprocess.CompletedProcess(["powershell"], 1, stdout="", stderr="")
        with patch("wif_bunker.interactive.subprocess.run", return_value=empty_proc):
            assert _discover_windows_certstore_keys() == []

        with patch("wif_bunker.interactive.subprocess.run", side_effect=OSError("no ps")):
            assert _discover_windows_certstore_keys() == []

    def test_yubikey_discovery(self):
        fake_piv = MagicMock()

        def get_cert(slot):
            if slot == "SLOT_9C":
                return MagicMock()
            raise RuntimeError("no cert")

        def get_meta(slot):
            if slot == "SLOT_9A":
                return types.SimpleNamespace(public_key_encoded=b"\x04...")
            raise RuntimeError("empty")

        fake_piv.get_certificate.side_effect = get_cert
        fake_piv.get_slot_metadata.side_effect = get_meta

        fake_dev = MagicMock()
        fake_dev.open_connection.return_value.__enter__ = MagicMock(return_value="conn")
        fake_dev.open_connection.return_value.__exit__ = MagicMock(return_value=False)
        broken_dev = MagicMock()
        broken_dev.open_connection.side_effect = RuntimeError("busy")

        fake_ykman = types.ModuleType("ykman")
        fake_ykman_dev = types.SimpleNamespace(
            list_all_devices=lambda: [
                (fake_dev, types.SimpleNamespace(serial=987654)),
                (broken_dev, types.SimpleNamespace(serial=111111)),
            ]
        )
        fake_sc = types.SimpleNamespace(SmartCardConnection=object)
        fake_slot = types.SimpleNamespace(
            SIGNATURE="SLOT_9C",
            AUTHENTICATION="SLOT_9A",
            KEY_MANAGEMENT="SLOT_9D",
            CARD_AUTH="SLOT_9E",
        )
        fake_piv_mod = types.SimpleNamespace(SLOT=fake_slot, PivSession=lambda _c: fake_piv)

        with patch.dict(
            sys.modules,
            {
                "ykman": fake_ykman,
                "ykman.device": fake_ykman_dev,
                "yubikit.core.smartcard": fake_sc,
                "yubikit.piv": fake_piv_mod,
            },
        ):
            keys = _discover_yubikey_keys()

        assert len(keys) == 2
        assert keys[0].signer_cfg == {"type": "yubikey", "slot": "9c", "serial": 987654}
        assert keys[1].signer_cfg == {"type": "yubikey", "slot": "9a", "serial": 987654}

        # Import failure & list_all_devices failure degrade gracefully
        with patch.dict(sys.modules, {"ykman.device": None}):
            assert _discover_yubikey_keys() == []

        err_dev = types.SimpleNamespace(list_all_devices=MagicMock(side_effect=RuntimeError("pcsc down")))
        with patch.dict(
            sys.modules,
            {
                "ykman.device": err_dev,
                "yubikit.core.smartcard": fake_sc,
                "yubikit.piv": fake_piv_mod,
            },
        ):
            assert _discover_yubikey_keys() == []

    def test_discover_hardware_keys_dispatch_and_instructions(self):
        yk_key = DiscoveredKey("YK", {"type": "yubikey", "slot": "9c"})
        with (
            patch("wif_bunker.interactive._discover_yubikey_keys", return_value=[yk_key]),
            patch("wif_bunker.interactive._discover_linux_tpm_keys", return_value=[]),
            patch("wif_bunker.interactive._discover_macos_se_keys", return_value=[]),
            patch("wif_bunker.interactive._discover_windows_certstore_keys", return_value=[]),
        ):
            for plat, expected_snippet in (
                ("linux", "tpm2_createprimary"),
                ("darwin", "sc_auth create-ctk-identity"),
                ("win32", "New-SelfSignedCertificate"),
            ):
                with patch("sys.platform", plat):
                    assert discover_hardware_keys() == [yk_key]
                    assert expected_snippet in format_key_setup_instructions()


class TestDetectDefaultGcpProject:
    def test_env_and_gcloud_config_detection(self, monkeypatch, tmp_path):
        monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "env-proj-1")
        assert detect_default_gcp_project() == "env-proj-1"

        for k in ("GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT"):
            monkeypatch.delenv(k, raising=False)

        gcloud_dir = tmp_path / "gcloud"
        (gcloud_dir / "configurations").mkdir(parents=True)
        (gcloud_dir / "active_config").write_text("work\n", encoding="utf-8")
        (gcloud_dir / "configurations" / "config_work").write_text("[core]\nproject = my-work-proj\n", encoding="utf-8")
        monkeypatch.setenv("CLOUDSDK_CONFIG", str(gcloud_dir))
        assert detect_default_gcp_project() == "my-work-proj"

        # Missing config file returns None
        monkeypatch.setenv("CLOUDSDK_CONFIG", str(tmp_path / "empty"))
        assert detect_default_gcp_project() is None

        # Default POSIX & Windows paths when CLOUDSDK_CONFIG is unset
        monkeypatch.delenv("CLOUDSDK_CONFIG", raising=False)
        with patch("sys.platform", "win32"):
            monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
            assert detect_default_gcp_project() is None
        with patch("sys.platform", "linux"), patch("pathlib.Path.home", return_value=tmp_path / "fakehome"):
            assert detect_default_gcp_project() is None


class TestInteractivePromptsAndEndToEnd:
    def test_prompt_hardware_key_zero_one_and_many(self):
        # 0 keys -> SystemExit(1)
        with patch("wif_bunker.interactive.discover_hardware_keys", return_value=[]), pytest.raises(SystemExit) as e1:
            prompt_hardware_key(input_fn=lambda _: "")
        assert e1.value.code == 1

        # 1 key declined -> SystemExit(0)
        k1 = DiscoveredKey("Linux TPM 0x81000001", {"type": "linux-tpm", "handle": "0x81000001"})
        with patch("wif_bunker.interactive.discover_hardware_keys", return_value=[k1]), pytest.raises(SystemExit) as e2:
            prompt_hardware_key(input_fn=lambda _: "n")
        assert e2.value.code == 0

        # 1 key accepted with Enter + custom key_id
        with patch("wif_bunker.interactive.discover_hardware_keys", return_value=[k1]):
            cfg = prompt_hardware_key(key_id="custom-kid", input_fn=lambda _: "")
        assert cfg == {"type": "linux-tpm", "handle": "0x81000001", "key_id": "custom-kid"}

        # Multiple keys with invalid retry then selection '2'
        k2 = DiscoveredKey("YubiKey #1 (slot 9c)", {"type": "yubikey", "slot": "9c", "serial": 1})
        answers = iter(["99", "2"])
        with patch("wif_bunker.interactive.discover_hardware_keys", return_value=[k1, k2]):
            cfg2 = prompt_hardware_key(input_fn=lambda _: next(answers))
        assert cfg2["type"] == "yubikey"

    def test_prompt_gcp_targets_branches(self, monkeypatch):
        for k in ("GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("CLOUDSDK_CONFIG", "/nonexistent/gcloud")

        # Branch 1: existing project (with empty retry) + existing SA email (with invalid retry)
        args1 = argparse.Namespace(
            use_project=None,
            create_project=None,
            use_service_account=None,
            create_service_account=None,
            no_service_account=False,
        )
        inputs1 = iter(
            ["1", "", "my-existing-proj", "2", "not-an-email", "gam@my-existing-proj.iam.gserviceaccount.com"]
        )
        prompted = prompt_gcp_targets(
            args1, default_generated_project_id="bunker-wif-1", input_fn=lambda _: next(inputs1)
        )
        assert prompted is True
        assert args1.use_project == "my-existing-proj"
        assert args1.use_service_account == "gam@my-existing-proj.iam.gserviceaccount.com"

        # Branch 2: create new project (default) + no service account ('3')
        args2 = argparse.Namespace(
            use_project=None,
            create_project=None,
            use_service_account=None,
            create_service_account=None,
            no_service_account=False,
        )
        inputs2 = iter(["2", "", "3"])
        prompted2 = prompt_gcp_targets(
            args2, default_generated_project_id="bunker-wif-2", input_fn=lambda _: next(inputs2)
        )
        assert prompted2 is False
        assert args2.create_project == "bunker-wif-2"
        assert args2.no_service_account is True

    @patch("wif_bunker.cli.GCPClient")
    def test_zero_flag_interactive_setup_end_to_end(
        self,
        mock_gcp_cls,
        tmp_path,
        monkeypatch,
        sample_software_pem_file,
    ):
        cfg_dir = tmp_path / "cfg"
        monkeypatch.setenv("WIF_BUNKER_CONFIG_DIR", str(cfg_dir))
        monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "detected-proj")

        mock_client = MagicMock()
        mock_gcp_cls.return_value.__enter__ = MagicMock(return_value=mock_client)
        mock_gcp_cls.return_value.__exit__ = MagicMock(return_value=False)
        mock_client.ensure_project.return_value = "123456"
        # Simulate restricted user getting 403 on best-effort enable_apis (should be tolerated!)
        resp_403 = MagicMock(status_code=403, text="Forbidden")
        mock_client.enable_apis.side_effect = requests.exceptions.HTTPError("403", response=resp_403)
        mock_client.setup_wif_infrastructure.return_value = (
            "bunker-wif-sa@detected-proj.iam.gserviceaccount.com",
            "bunker-prov-1",
        )

        discovered = [
            DiscoveredKey(
                label="Local Test Key",
                signer_cfg={"type": "software", "key_file": str(sample_software_pem_file)},
            )
        ]
        # User presses Enter on every prompt: accept key [Y], existing project [1], default project, default SA [1]
        with (
            patch("wif_bunker.cli._is_interactive", return_value=True),
            patch("wif_bunker.interactive.discover_hardware_keys", return_value=discovered),
            patch("builtins.input", return_value=""),
            patch("sys.argv", ["wif-bunker", "setup", "--skip-verify"]),
        ):
            _main_impl()

        assert (cfg_dir / "bunker.json").exists()
        assert (cfg_dir / "adc.json").exists()
        saved = json.loads((cfg_dir / "bunker.json").read_text(encoding="utf-8"))
        assert saved["project_id"] == "detected-proj"
        assert saved["service_account_email"] == "bunker-wif-sa@detected-proj.iam.gserviceaccount.com"
