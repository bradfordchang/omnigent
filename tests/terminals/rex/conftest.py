"""Throwaway Rex servers for the Rex client tests; they skip when no rex binary exists."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest

from omnigent.terminals.rex.control import RexControlConnection
from tests._helpers.rex_server import RexServer, find_rex_binary, running_rex_server


@pytest.fixture(scope="module")
def rex_binary() -> Path:
    binary = find_rex_binary()
    if binary is None:
        pytest.skip("needs the rex binary (Rex Server)")
    return binary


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
