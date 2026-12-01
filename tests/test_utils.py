"""Tests for wif_bunker.utils (unicode detection, redaction, env persistence, retries, secure I/O)."""

from __future__ import annotations

import logging
import os
import stat
import sys
import time
import types
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import pytest
import requests

from wif_bunker.utils import (
    _CleanFormatter,
    _supports_unicode,
    format_env_cmd,
    format_unset_env_cmd,
    persist_env_vars,
    preflight_check_write_access,
    redact_tokens,
    set_redaction,
    with_retries,
    write_secure_file,
    yubikey_not_found_hint,
)


@pytest.fixture
def readonly_dir(tmp_path):
    d = tmp_path / "readonly"
    d.mkdir()
    d.chmod(0o444)
    yield d
    d.chmod(0o755)


class TestSupportsUnicode:
    def test_github_actions_forces_unicode(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "1"}):
            assert _supports_unicode() is True

    def test_windows_cp65001_and_cp1252(self):
        mock_ctypes = MagicMock()
        mock_ctypes.windll.kernel32.GetConsoleOutputCP.return_value = 65001
        with (
            patch.dict(os.environ, clear=True),
            patch("sys.platform", "win32"),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
        ):
            assert _supports_unicode() is True

        mock_ctypes.windll.kernel32.GetConsoleOutputCP.return_value = 1252
        with (
            patch.dict(os.environ, clear=True),
            patch("sys.platform", "win32"),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
            patch("sys.stdout") as mock_stdout,
        ):
            mock_stdout.encoding = "utf-8"
            assert _supports_unicode() is True

    def test_windows_ctypes_errors_and_missing_encoding(self):
        for err in (AttributeError("no windll"), OSError("failed")):
            mock_ctypes = MagicMock()
            mock_ctypes.windll.kernel32.GetConsoleOutputCP.side_effect = err
            with (
                patch.dict(os.environ, clear=True),
                patch("sys.platform", "win32"),
                patch("wif_bunker.utils.ctypes", mock_ctypes),
                patch("sys.stdout") as mock_stdout,
            ):
                mock_stdout.encoding = "cp1252"
                assert _supports_unicode() is False

        mock_ctypes = MagicMock()
        mock_ctypes.windll.kernel32.GetConsoleOutputCP.return_value = 1252
        with (
            patch.dict(os.environ, clear=True),
            patch("sys.platform", "win32"),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
            patch("sys.stdout", Mock(spec=[])),
        ):
            assert _supports_unicode() is False

    def test_non_windows_encoding_variants(self):
        with patch.dict(os.environ, clear=True), patch("sys.platform", "linux"):
            with patch("sys.stdout") as mock_stdout:
                mock_stdout.encoding = "utf-8"
                assert _supports_unicode() is True
                mock_stdout.encoding = None
                assert _supports_unicode() is False
            with patch("sys.stdout", Mock(spec=[])):
                assert _supports_unicode() is False


class TestFormattingAndRedaction:
    def test_clean_formatter_levels(self):
        fmt = _CleanFormatter("%(levelname)s:%(message)s")
        info_rec = logging.LogRecord("test", logging.INFO, "path", 1, "info msg", (), None)
        warn_rec = logging.LogRecord("test", logging.WARNING, "path", 1, "warn msg", (), None)
        debug_rec = logging.LogRecord("test", logging.DEBUG, "path", 1, "debug msg", (), None)
        assert fmt.format(info_rec) == "info msg"
        assert fmt.format(warn_rec).startswith("WARNING")
        assert fmt.format(debug_rec).startswith("DEBUG")

    def test_set_redaction_toggle(self):
        sample = '{"access_token": "ya29.secret-value"}'
        try:
            set_redaction(False)
            assert redact_tokens(sample) == sample
            set_redaction(True)
            assert "***REDACTED***" in redact_tokens(sample)
        finally:
            set_redaction(True)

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

    @pytest.mark.parametrize(
        ("plat", "expected"),
        [
            ("linux", "pcscd"),
            ("darwin", "Privacy & Security"),
            ("win32", "Smart Card"),
            ("freebsd", "Ensure the YubiKey is plugged in."),
        ],
    )
    def test_yubikey_not_found_hint_per_platform(self, plat, expected):
        with patch("sys.platform", plat):
            assert expected in yubikey_not_found_hint()


class TestPersistEnvVars:
    def test_posix_rc_file_write_idempotent_and_unset(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        monkeypatch.setenv("SHELL", "/bin/zsh")
        with patch("sys.platform", "darwin"), patch("pathlib.Path.home", return_value=fake_home):
            rc = fake_home / ".zshrc"
            rc.write_text("# existing line\nexport PATH=/usr/local/bin:$PATH\n", encoding="utf-8")
            loc = persist_env_vars(
                {
                    "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES": "1",
                    "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/adc.json",
                }
            )
            assert loc == str(rc)
            content1 = rc.read_text(encoding="utf-8")
            assert "# >>> wif-bunker >>>" in content1
            assert "export GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1" in content1
            assert "# existing line" in content1

            # Second write replaces block in-place instead of duplicating
            persist_env_vars({"GOOGLE_APPLICATION_CREDENTIALS": "/tmp/adc2.json"})
            content2 = rc.read_text(encoding="utf-8")
            assert content2.count("# >>> wif-bunker >>>") == 1
            assert "/tmp/adc2.json" in content2
            assert "/tmp/adc.json" not in content2

            # Unset removes the block cleanly while preserving user lines
            persist_env_vars({"GOOGLE_APPLICATION_CREDENTIALS": ""}, unset=True)
            content3 = rc.read_text(encoding="utf-8")
            assert "# >>> wif-bunker >>>" not in content3
            assert "# existing line" in content3

        only_rc = tmp_path / "bashrc"
        persist_env_vars({"FOO": "bar"}, rc_file=only_rc)
        persist_env_vars({"FOO": ""}, unset=True, rc_file=only_rc)
        assert only_rc.read_text(encoding="utf-8") == ""

    def test_windows_winreg_persist_and_unset(self):
        reg_store: dict[str, str] = {}
        fake_key = MagicMock()
        fake_key.__enter__ = MagicMock(return_value=fake_key)
        fake_key.__exit__ = MagicMock(return_value=False)

        def set_val(_k, name, _res, _typ, val):
            reg_store[name] = val

        def del_val(_k, name):
            if name not in reg_store:
                raise FileNotFoundError(name)
            del reg_store[name]

        fake_winreg = types.SimpleNamespace(
            HKEY_CURRENT_USER=1,
            KEY_SET_VALUE=2,
            REG_SZ=1,
            OpenKey=MagicMock(return_value=fake_key),
            SetValueEx=set_val,
            DeleteValue=del_val,
        )
        mock_ctypes = MagicMock()
        mock_ctypes.windll.user32.SendMessageTimeoutW.side_effect = AttributeError("headless")

        with (
            patch("sys.platform", "win32"),
            patch.dict(sys.modules, {"winreg": fake_winreg}),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
        ):
            loc = persist_env_vars({"GOOGLE_APPLICATION_CREDENTIALS": r"C:\Users\me\adc.json"})
            assert "HKCU\\Environment" in loc
            assert reg_store["GOOGLE_APPLICATION_CREDENTIALS"] == r"C:\Users\me\adc.json"

            persist_env_vars(
                {"GOOGLE_APPLICATION_CREDENTIALS": "", "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES": ""},
                unset=True,
            )
            assert reg_store == {}


class TestWithRetries:
    @pytest.fixture(autouse=True)
    def _no_sleep(self, monkeypatch):
        monkeypatch.setattr(time, "sleep", lambda _x: None)

    def test_succeeds_first_try_and_after_retryable_exception(self):
        attempts = 0

        @with_retries(max_attempts=3, retryable_exceptions=(ValueError,))
        def flaky():
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise ValueError("transient")
            return "ok"

        assert flaky() == "ok"
        assert attempts == 3

    def test_retryable_exception_exhausted_and_non_retryable_immediate(self):
        @with_retries(max_attempts=2, retryable_exceptions=(ValueError,))
        def always_val_err():
            raise ValueError("fail")

        with pytest.raises(ValueError):
            always_val_err()

        @with_retries(max_attempts=3, retryable_exceptions=(ValueError,))
        def type_err():
            raise TypeError("stop")

        with pytest.raises(TypeError):
            type_err()

    def test_http_expected_retries_and_unexpected_raises_immediately(self):
        attempts = 0

        @with_retries(max_attempts=3, expected_errors=(403,))
        def http_flaky():
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                resp = Mock(status_code=403, text="Forbidden")
                raise requests.exceptions.HTTPError("403", response=resp)
            return "done"

        assert http_flaky() == "done"
        assert attempts == 2

        @with_retries(max_attempts=3, expected_errors=(403,))
        def http_500():
            resp = Mock(status_code=500, text="Server Error")
            raise requests.exceptions.HTTPError("500", response=resp)

        with pytest.raises(requests.exceptions.HTTPError):
            http_500()

    @patch("wif_bunker.utils.logger.error")
    def test_final_attempt_http_error_logged(self, mock_error):
        @with_retries(max_attempts=2, expected_errors=(403,))
        def fail_func():
            resp = Mock(status_code=403, text="forbidden text")
            raise requests.exceptions.HTTPError("403", response=resp)

        with pytest.raises(requests.exceptions.HTTPError):
            fail_func()
        mock_error.assert_called_once_with(
            "HTTP %d from %s FAILED after %d attempts — %s", 403, "fail_func", 2, "forbidden text"
        )


class TestSecureFilesAndPreflight:
    def test_writes_and_overwrites_content(self, tmp_path):
        filepath = tmp_path / "test.txt"
        write_secure_file(filepath, "first")
        assert filepath.read_text(encoding="utf-8") == "first"
        write_secure_file(filepath, "second")
        assert filepath.read_text(encoding="utf-8") == "second"
        if sys.platform != "win32":
            assert stat.S_IMODE(filepath.stat().st_mode) == 0o600

    @pytest.mark.skipif(sys.platform == "win32", reason="chmod not enforced on Windows")
    def test_readonly_dir_errors_posix(self, readonly_dir):
        with pytest.raises(RuntimeError, match="Cannot write to"):
            write_secure_file(readonly_dir / "test.txt", "hello")
        with pytest.raises(SystemExit):
            preflight_check_write_access(readonly_dir)

    def test_permission_denied_mocked_cross_platform(self, tmp_path):
        with patch("os.open", side_effect=PermissionError("denied")), pytest.raises(RuntimeError, match="Cannot write"):
            write_secure_file(tmp_path / "blocked.txt", "hello")

        with patch.object(Path, "write_text", side_effect=PermissionError("denied")), pytest.raises(SystemExit) as exc:
            preflight_check_write_access(tmp_path)
        assert exc.value.code == 1

    def test_preflight_cleans_up_probe_file(self, tmp_path):
        preflight_check_write_access(tmp_path)
        assert not (tmp_path / ".wif-bunker-write-test").exists()
