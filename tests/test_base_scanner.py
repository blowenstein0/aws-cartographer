"""Tests for BaseScanner."""

import pytest
from unittest.mock import MagicMock

from cartographer.scanners import BaseScanner


class TestBaseScanner:
    def test_init(self):
        session = MagicMock()
        scanner = BaseScanner(session, "us-east-1")
        assert scanner.session is session
        assert scanner.region == "us-east-1"

    def test_scan_raises_not_implemented(self):
        scanner = BaseScanner(MagicMock(), "us-east-1")
        with pytest.raises(NotImplementedError):
            scanner.scan()

    def test_safe_call_success(self):
        scanner = BaseScanner(MagicMock(), "us-east-1")
        result = scanner._safe_call(lambda: {"key": "value"})
        assert result == {"key": "value"}

    def test_safe_call_returns_default_on_exception(self):
        scanner = BaseScanner(MagicMock(), "us-east-1")
        result = scanner._safe_call(lambda: 1 / 0, default="fallback")
        assert result == "fallback"

    def test_safe_call_returns_empty_list_on_exception_no_default(self):
        scanner = BaseScanner(MagicMock(), "us-east-1")
        result = scanner._safe_call(lambda: 1 / 0)
        assert result == []

    def test_safe_call_default_none_returns_empty_list(self):
        """When default=None, _safe_call treats it as 'no default' and returns []."""
        scanner = BaseScanner(MagicMock(), "us-east-1")
        result = scanner._safe_call(lambda: 1 / 0, default=None)
        assert result == []
