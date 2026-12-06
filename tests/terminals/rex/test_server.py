"""Finding the Rex server and checking that it can run omnigent's terminals."""

from __future__ import annotations

from pathlib import Path

import pytest

from omnigent.terminals.rex.server import (
    REX_SERVER_ENV,
    resolve_rex_endpoint,
    rex_unavailable_reason,
)


@pytest.mark.parametrize(
    ("environ", "platform", "endpoint"),
    [
        (
            {"HOME": "/Users/a"},
            "darwin",
            "unix:///Users/a/Library/Application%20Support/rex/server.sock",
        ),
        (
            {"HOME": "/home/a", "XDG_RUNTIME_DIR": "/run/user/1000"},
            "linux",
            "unix:///run/user/1000/rex/server.sock",
        ),
        (
            {"HOME": "/home/a", "XDG_RUNTIME_DIR": "/run/user/1000", "REX_RUNTIME_DIR": "/r"},
            "linux",
            "unix:///r/server.sock",
        ),
        ({"HOME": "/home/a"}, "linux", "unix:///home/a/.local/state/rex/run/server.sock"),
        (
            {"HOME": "/home/a", "XDG_STATE_HOME": "/state"},
            "linux",
            "unix:///state/rex/run/server.sock",
        ),
        (
            {"HOME": "/home/a", REX_SERVER_ENV: "unix:///tmp/mine.sock"},
            "win32",
            "unix:///tmp/mine.sock",
        ),
    ],
    ids=[
        "mac",
        "linux-runtime-dir",
        "linux-rex-runtime-dir",
        "linux-no-runtime-dir",
        "linux-state-home",
        "configured",
    ],
)
def test_the_endpoint_is_the_configured_one_or_the_platform_default(
    environ: dict[str, str], platform: str, endpoint: str
) -> None:
    assert resolve_rex_endpoint(environ, platform) == endpoint


@pytest.mark.parametrize(
    ("environ", "platform"),
    [({REX_SERVER_ENV: "/tmp/s.sock"}, "darwin"), ({"HOME": "C:/Users/a"}, "win32")],
    ids=["not-a-unix-endpoint", "no-default-on-windows"],
)
def test_an_endpoint_that_cannot_be_known_is_an_error(
    environ: dict[str, str], platform: str
) -> None:
    with pytest.raises(ValueError):
        resolve_rex_endpoint(environ, platform)


def test_a_running_server_can_run_terminals(
    rex_endpoint: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(REX_SERVER_ENV, rex_endpoint)

    assert rex_unavailable_reason() is None


def test_a_missing_server_says_where_it_looked_and_how_to_start_one(
    short_socket_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    endpoint = f"unix://{short_socket_dir}/missing.sock"
    monkeypatch.setenv(REX_SERVER_ENV, endpoint)

    reason = rex_unavailable_reason()

    assert reason is not None
    assert endpoint in reason
    assert "rex server start" in reason
