"""Tests to cover uncovered lines in wif_bunker/utils.py.

Covers:
- _supports_unicode: Windows ctypes error branches
- _CleanFormatter: non-INFO levels
- with_retries: custom_error_text match, final attempt error logging
"""

from __future__ import annotations

import logging
import os
import sys
import time
import types
from unittest.mock import MagicMock, Mock, patch

import pytest
import requests

from wif_bunker.utils import (
    _CleanFormatter,
    _supports_unicode,
    persist_env_vars,
    redact_tokens,
    set_redaction,
    with_retries,
    yubikey_not_found_hint,
)

# ---------------------------------------------------------------------------
# _supports_unicode edge cases
# ---------------------------------------------------------------------------


class TestSupportsUnicodeEdgeCases:
    """Tests for _supports_unicode edge cases."""

    def test_windows_ctypes_attribute_error(self):
        """Covers lines 37: ctypes.windll raises AttributeError."""
        mock_ctypes = MagicMock()
        mock_ctypes.windll.kernel32.GetConsoleOutputCP.side_effect = AttributeError("no windll")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch("sys.platform", "win32"),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
            patch("sys.stdout") as mock_stdout,
        ):
            mock_stdout.encoding = "utf-8"
            assert _supports_unicode() is True

    def test_windows_ctypes_os_error(self):
        """Covers lines 37: ctypes.windll raises OSError."""
        mock_ctypes = MagicMock()
        mock_ctypes.windll.kernel32.GetConsoleOutputCP.side_effect = OSError("failed")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch("sys.platform", "win32"),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
            patch("sys.stdout") as mock_stdout,
        ):
            mock_stdout.encoding = "cp1252"
            assert _supports_unicode() is False

    def test_windows_no_stdout_encoding(self):
        """Covers lines 41-42: sys.stdout has no encoding attribute on Windows."""
        mock_ctypes = MagicMock()
        mock_ctypes.windll.kernel32.GetConsoleOutputCP.return_value = 1252

        mock_stdout = Mock(spec=[])  # No encoding attribute
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("sys.platform", "win32"),
            patch("wif_bunker.utils.ctypes", mock_ctypes),
            patch("sys.stdout", mock_stdout),
        ):
            assert _supports_unicode() is False

    def test_non_windows_no_encoding(self):
        """Covers lines 45-46: non-Windows stdout without encoding."""
        mock_stdout = Mock(spec=[])
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("sys.platform", "linux"),
            patch("sys.stdout", mock_stdout),
        ):
            assert _supports_unicode() is False

    def test_non_windows_none_encoding(self):
        """Covers line 44: encoding is None."""
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("sys.platform", "linux"),
            patch("sys.stdout") as mock_stdout,
        ):
            mock_stdout.encoding = None
            assert _supports_unicode() is False


# ---------------------------------------------------------------------------
# _CleanFormatter
# ---------------------------------------------------------------------------


class TestCleanFormatterEdge:
    """Tests for _CleanFormatter edge cases."""

    def test_warning_level_includes_prefix(self):
        """Covers lines 79-81: non-INFO levels include standard prefix."""
        fmt = _CleanFormatter("%(levelname)s:%(message)s")
        record = logging.LogRecord("test", logging.WARNING, "path", 1, "warn msg", (), None)
        assert fmt.format(record).startswith("WARNING")

    def test_debug_level_includes_prefix(self):
        """Covers lines 79-81: DEBUG level includes standard prefix."""
        fmt = _CleanFormatter("%(levelname)s:%(message)s")
        record = logging.LogRecord("test", logging.DEBUG, "path", 1, "debug msg", (), None)
        assert fmt.format(record).startswith("DEBUG")

    def test_info_level_returns_message_only(self):
        """Covers lines 79-80: INFO level returns just the message."""
        fmt = _CleanFormatter("%(levelname)s:%(message)s")
        record = logging.LogRecord("test", logging.INFO, "path", 1, "info msg", (), None)
        assert fmt.format(record) == "info msg"


# ---------------------------------------------------------------------------
# with_retries: custom_error_text
# ---------------------------------------------------------------------------


class TestWithRetriesCustomErrorText:
    """Tests for with_retries custom_error_text matching."""

    @pytest.fixture(autouse=True)
    def mock_sleep(self, monkeypatch):
        """Disable sleep in retry tests."""
        monkeypatch.setattr(time, "sleep", lambda x: None)

    def test_custom_error_text_retry(self):
        """Covers lines 120-131: retry on custom error text match."""
        attempts = 0

        @with_retries(max_attempts=3, expected_errors=(), custom_error_text="PENDING")
        def my_func():
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                resp = Mock()
                resp.status_code = 400
                resp.text = "Operation PENDING"
                exc = requests.exceptions.HTTPError()
                exc.response = resp
                raise exc
            return "done"

        assert my_func() == "done"
        assert attempts == 3

    def test_custom_error_text_no_match_raises(self):
        """Covers lines 133-140: custom_error_text doesn't match — raises immediately."""

        @with_retries(max_attempts=3, expected_errors=(), custom_error_text="PENDING")
        def my_func():
            resp = Mock()
            resp.status_code = 400
            resp.text = "DIFFERENT_ERROR"
            exc = requests.exceptions.HTTPError()
            exc.response = resp
            raise exc

        with pytest.raises(requests.exceptions.HTTPError):
            my_func()

    def test_http_error_non_expected_status_raises(self):
        """Covers lines 133-140: non-expected HTTP status raises immediately."""

        @with_retries(max_attempts=3, expected_errors=(403,))
        def my_func():
            resp = Mock()
            resp.status_code = 500
            resp.text = "Server Error"
            exc = requests.exceptions.HTTPError()
            exc.response = resp
            raise exc

        with pytest.raises(requests.exceptions.HTTPError):
            my_func()

    def test_final_attempt_error_logging(self):
        """Covers lines 133-140: error logged on final attempt with expected status."""

        @with_retries(max_attempts=1, expected_errors=(403,))
        def my_func():
            resp = Mock()
            resp.status_code = 403
            resp.text = "Forbidden"
            exc = requests.exceptions.HTTPError()
            exc.response = resp
            raise exc

        with pytest.raises(requests.exceptions.HTTPError):
            my_func()


class TestRedactionAndHints:
    def test_set_redaction_toggle(self):
        sample = '{"access_token": "ya29.secret-value"}'
        try:
            set_redaction(False)
            assert redact_tokens(sample) == sample
            set_redaction(True)
            assert "***REDACTED***" in redact_tokens(sample)
        finally:
            set_redaction(True)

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

        # Unset on file that only had wif-bunker block leaves empty file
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

            # Unset removes existing key and ignores missing key
            persist_env_vars(
                {"GOOGLE_APPLICATION_CREDENTIALS": "", "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES": ""},
                unset=True,
            )
            assert reg_store == {}
