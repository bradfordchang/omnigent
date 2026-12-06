"""Throwaway Rex servers for the Rex client tests; they skip when no rex binary exists."""

from __future__ import annotations

import shutil
import tempfile
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from omnigent.terminals.rex.address import RexAddress
from omnigent.terminals.rex.control import RexControlConnection
from omnigent.terminals.rex.terminal import RexLaunchSpec, close, launch
from omnigent.util.multiplexer import REX_ADDRESS_FILENAME
from tests._helpers.rex_server import RexServer, find_rex_binary, running_rex_server


@pytest.fixture(scope="module")
def rex_binary() -> Path:
    binary = find_rex_binary()
    if binary is None:
        pytest.skip("needs the rex binary (Rex Server)")
    return binary


@pytest.fixture(scope="module")
def tmux_binary() -> str:
    found = shutil.which("tmux")
    if found is None:
        pytest.skip("the comparison with tmux needs real tmux")
    return found


@pytest.fixture(scope="module")
def rex_endpoint(rex_binary: Path) -> Iterator[str]:
    """A throwaway server shared by a module's tests; each test makes its own sessions."""
    with running_rex_server(rex_binary) as server:
        yield server.endpoint


@pytest.fixture
def dedicated_rex_server(rex_binary: Path) -> Iterator[RexServer]:
    """A throwaway server the test may stop."""
    with running_rex_server(rex_binary) as server:
        yield server


@pytest.fixture
def restoring_rex_server(rex_binary: Path) -> Iterator[RexServer]:
    """A throwaway server that restores its sessions when the test restarts it."""
    with running_rex_server(rex_binary, restore=True) as server:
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


@pytest.fixture
def launch_rex_terminal(rex_endpoint: str, tmp_path: Path) -> Iterator[Callable[..., RexAddress]]:
    """Launch terminals whose address files sit where a terminal's socket path would.

    Each address file is ``rex-address.json`` in its own directory, so the terminal
    bridges route it to Rex. Every terminal is closed after the test.
    """
    addresses: list[RexAddress] = []

    def launch_one(argv: list[str], endpoint: str = rex_endpoint, **options: Any) -> RexAddress:
        spec = RexLaunchSpec(
            argv=argv,
            env=options.pop("env", {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}),
            cwd=options.pop("cwd", tmp_path),
            label=f"omnigent/test:{uuid.uuid4().hex[:8]}",
            window_label="test",
            **options,
        )
        directory = Path(tempfile.mkdtemp(dir=tmp_path))
        address = launch(directory / REX_ADDRESS_FILENAME, spec, endpoint=endpoint)
        addresses.append(address)
        return address

    yield launch_one
    for address in addresses:
        close(address)
