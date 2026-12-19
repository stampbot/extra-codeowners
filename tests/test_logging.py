"""Logging must keep credentials out of diagnostic output."""

import logging
from datetime import UTC, datetime
from unittest.mock import patch

import pytest
import structlog

from extra_codeowners.github import InstallationToken
from extra_codeowners.logging import configure_logging


def test_installation_token_repr_hides_value() -> None:
    # Verifies XCO-011.
    token = InstallationToken(value="fictional-value", expires_at=datetime.now(UTC))
    assert token.value not in repr(token)


@pytest.mark.parametrize("json_logs", [False, True])
def test_traceback_omits_local_variables(
    json_logs: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    # Verifies XCO-011. Keep the sentinel off the line shown in the traceback.
    previous = structlog.get_config()
    configured = structlog.is_configured()
    try:
        with patch.object(logging, "basicConfig"):
            configure_logging("INFO", json_logs=json_logs)
        local_value = "fictional-local-value"
        try:
            raise ValueError("example error")
        except ValueError:
            structlog.get_logger().exception("example failure")
        output = capsys.readouterr().out
        assert "ValueError: example error" in output
        assert local_value not in output
    finally:
        if configured:
            structlog.configure(**previous)
        else:
            structlog.reset_defaults()
