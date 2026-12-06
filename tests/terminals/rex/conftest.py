"""Throwaway Rex servers for the Rex client tests; they skip when no rex binary exists."""

from __future__ import annotations

import contextlib
import os
import shutil
import socket
import subprocess
import tempfile
import urllib.parse
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from omnigent.terminals.rex.control import RexControlConnection
from tests._helpers.live_server import terminate_process
from tests._helpers.polling import poll_until

_MAC_APP_BINARY = Path(
    "~/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current"
    "/Rex Server.app/Contents/MacOS/rex"
).expanduser()


def _find_rex_binary() -> Path | None:
    candidates = [Path(os.environ.get("REX_BIN_DIR", "/nonexistent")) / "rex", _MAC_APP_BINARY]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("rex")
    return Path(found) if found else None


def _accepts_connections(socket_path: Path) -> bool:
    with socket.socket(socket.AF_UNIX) as probe:
        try:
            probe.connect(str(socket_path))
        except OSError:
            return False
    return True


@dataclass
class RexServer:
    endpoint: str
    process: subprocess.Popen[bytes]

    def stop(self) -> None:
        terminate_process(self.process)


@contextlib.contextmanager
def _running_rex_server(binary: Path) -> Iterator[RexServer]:
    # Under /tmp, not tmp_path: macOS caps Unix socket paths near 104 bytes.
    directory = Path(tempfile.mkdtemp(prefix="rex-", dir="/tmp"))
    socket_path = directory / "s.sock"
    config = directory / "init.lua"
    config.write_text("")
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith("REX_")
    }
    command = [
        str(binary),
        *("server", "run", "--listen", f"unix://{socket_path}"),
        *("--state-dir", str(directory / "state"), "--config", str(config), "--restore=false"),
    ]
    with (directory / "server.log").open("wb") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=environment)
    try:
        poll_until(
            lambda: process.poll() is not None or _accepts_connections(socket_path),
            timeout_s=15,
            interval_s=0.05,
        )
        if process.poll() is not None:
            log_text = (directory / "server.log").read_text(errors="replace")
            raise RuntimeError(f"rex server exited early:\n{log_text}")
        yield RexServer(f"unix://{urllib.parse.quote(str(socket_path))}", process)
    finally:
        terminate_process(process)
        shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture(scope="module")
def rex_binary() -> Path:
    binary = _find_rex_binary()
    if binary is None:
        pytest.skip("needs the rex binary (Rex Server)")
    return binary


@pytest.fixture(scope="module")
def rex_endpoint(rex_binary: Path) -> Iterator[str]:
    """A throwaway server shared by a module's tests; each test makes its own sessions."""
    with _running_rex_server(rex_binary) as server:
        yield server.endpoint


@pytest.fixture
def dedicated_rex_server(rex_binary: Path) -> Iterator[RexServer]:
    """A throwaway server the test may stop."""
    with _running_rex_server(rex_binary) as server:
        yield server


@pytest.fixture
async def control(rex_endpoint: str) -> AsyncIterator[RexControlConnection]:
    async with await RexControlConnection.connect(rex_endpoint) as connection:
        yield connection


@pytest.fixture
def short_socket_dir() -> Iterator[Path]:
    directory = Path(tempfile.mkdtemp(prefix="rexp-", dir="/tmp"))
    yield directory
    shutil.rmtree(directory, ignore_errors=True)
