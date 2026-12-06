"""The native CLIs attach a Rex-backed terminal with the viewer and a tmux one with tmux.

Each of the twelve ``omnigent <harness>`` modules is driven at its own attach
and preflight functions, with the attach process's spawn replaced, as the tmux
attach tests replace it.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import click
import pytest

from omnigent.terminals import ws_common
from omnigent.terminals.rex.address import RexAddress
from omnigent.terminals.rex.server import REX_SERVER_ENV
from omnigent.util.multiplexer import TERMINAL_BACKEND_ENV

HARNESSES = [
    "antigravity",
    "claude",
    "codex",
    "cursor",
    "devin",
    "goose",
    "hermes",
    "kimi",
    "kiro",
    "opencode",
    "pi",
    "qwen",
]


@pytest.fixture(params=HARNESSES)
def main(request: pytest.FixtureRequest) -> ModuleType:
    return importlib.import_module(f"omnigent.harnesses.{request.param}_native.main")


class _Exited:
    returncode = 0

    async def wait(self) -> int:
        return 0

    def kill(self) -> None:
        """The pane watcher's kill; never needed for a process that has exited."""


async def spawned_argv(
    main: ModuleType, socket_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[str, ...]:
    spawned: list[tuple[str, ...]] = []

    async def spawn(*argv: str, **_options: Any) -> _Exited:
        spawned.append(argv)
        return _Exited()

    async def answer(*_args: object) -> bool:
        return True

    monkeypatch.setattr(
        main, "asyncio", SimpleNamespace(**(vars(asyncio) | {"create_subprocess_exec": spawn}))
    )
    # What claude and antigravity ask about the pane once the attach exits.
    monkeypatch.setattr(ws_common, "_check_pane_dead_definitive", answer)
    monkeypatch.setattr(ws_common, "_tmux_session_alive", answer)
    await main._attach_direct_tmux(socket_path, "main")
    (argv,) = spawned
    return argv


async def test_a_tmux_socket_attaches_with_todays_tmux_argv(
    main: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    socket_path = tmp_path / "tmux.sock"

    argv = await spawned_argv(main, socket_path, monkeypatch)

    assert argv == ("tmux", "-S", str(socket_path), "-f", os.devnull, "attach", "-t", "main")


async def test_a_rex_address_attaches_with_the_viewer(
    main: ModuleType,
    launch_rex_terminal: Callable[..., RexAddress],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "exec sleep 60"])

    argv = await spawned_argv(main, address.address_file, monkeypatch)

    viewer = (sys.executable, "-I", "-m", "omnigent.terminals.rex.attach")
    assert argv == (*viewer, str(address.address_file))


def attach_available(main: ModuleType, socket_path: Path) -> bool:
    prepared = SimpleNamespace(tmux_socket=socket_path, tmux_target="main")
    if hasattr(main, "_direct_tmux_unavailable_reason"):
        return main._direct_tmux_unavailable_reason(prepared) is None
    return main._can_attach_direct_tmux(prepared)


def test_attaching_a_rex_terminal_needs_no_tmux(
    main: ModuleType,
    launch_rex_terminal: Callable[..., RexAddress],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "exec sleep 60"])
    socket_path = tmp_path / "tmux.sock"
    socket_path.write_text("")
    monkeypatch.setattr(main.shutil, "which", lambda _name: None)

    assert attach_available(main, address.address_file)
    assert not attach_available(main, socket_path)


def preflight(main: ModuleType, monkeypatch: pytest.MonkeyPatch, *, tmux: bool) -> None:
    """Run the module's preflight with its own CLI present and tmux present or not."""
    monkeypatch.setattr(
        main.shutil, "which", lambda name: f"/usr/bin/{name}" if tmux or name != "tmux" else None
    )
    if main.__name__.endswith("claude_native.main"):
        monkeypatch.setattr(
            main, "validate_claude_hook_interpreter_compatibility", lambda _c: None
        )
        main._preflight_local_tools("claude")
    else:
        main._preflight_local_tools()


def test_preflight_in_rex_mode_asks_for_the_rex_server_not_tmux(
    main: ModuleType, rex_endpoint: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "rex")
    monkeypatch.setenv(REX_SERVER_ENV, rex_endpoint)
    preflight(main, monkeypatch, tmux=False)

    monkeypatch.setenv(REX_SERVER_ENV, f"unix://{tmp_path}/missing.sock")
    with pytest.raises(click.ClickException, match="No Rex server is listening"):
        preflight(main, monkeypatch, tmux=True)


def test_preflight_in_tmux_mode_still_asks_for_tmux(
    main: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(TERMINAL_BACKEND_ENV, raising=False)
    preflight(main, monkeypatch, tmux=True)

    with pytest.raises(click.ClickException, match="tmux was not found on local PATH"):
        preflight(main, monkeypatch, tmux=False)
