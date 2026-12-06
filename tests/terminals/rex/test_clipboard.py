"""A Rex-backed pane's ``pbcopy`` reaches its viewers, and never the host clipboard.

The terminal is made by ``create_terminal_instance`` with the Rex backend, so the
pane gets the same private ``pbcopy`` it gets in tmux mode. Browsers attach through
the routes' own bridge entry point, and the attach viewer runs as the native CLIs run it.
"""

from __future__ import annotations

import base64
import os
import re
import shlex
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from omnigent.inner.datamodel import OSEnvSandboxSpec, OSEnvSpec, TerminalEnvSpec
from omnigent.inner.terminal import TerminalInstance, create_terminal_instance
from omnigent.inner.terminal_clipboard import MAX_CLIPBOARD_BYTES
from omnigent.terminals.rex.server import REX_SERVER_ENV
from omnigent.util.multiplexer import TERMINAL_BACKEND_ENV, attach_command
from tests._helpers.polling import poll_until_async, wait_for_terminal_screen
from tests.terminals.rex.test_attach import UserTerminal
from tests.terminals.rex.test_web_bridge import BrowserSocket, attached, clipboard_texts


@pytest.fixture
async def shell(
    rex_endpoint: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> AsyncIterator[TerminalInstance]:
    """A Rex-backed bash whose PATH also holds a host ``pbcopy`` that records any use."""
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "rex")
    monkeypatch.setenv(REX_SERVER_ENV, rex_endpoint)
    host_bin = tmp_path / "host-bin"
    host_bin.mkdir()
    host_copy = host_bin / "pbcopy"
    host_copy.write_text(f"#!/bin/sh\ncat > {shlex.quote(str(tmp_path / 'host-clipboard'))}\n")
    host_copy.chmod(0o700)
    created = create_terminal_instance(
        name="shell",
        session_key=uuid.uuid4().hex[:8],
        spec=TerminalEnvSpec(
            command="bash",
            args=["--noprofile", "--norc"],
            env={"PATH": f"{host_bin}{os.pathsep}{os.environ['PATH']}", "PS1": "$ "},
            os_env=OSEnvSpec(
                type="caller_process", cwd=str(tmp_path), sandbox=OSEnvSandboxSpec(type="none")
            ),
        ),
    )
    await created.instance.launch(cwd=created.cwd)
    try:
        yield created.instance
    finally:
        await created.instance.close()


async def copy_status(shell: TerminalInstance, typist: BrowserSocket, command: str) -> int:
    """Type ``command | pbcopy`` in the browser and return pbcopy's exit status."""
    marker = uuid.uuid4().hex[:8]
    typist.type(f"{command} | pbcopy; echo {marker}-$?\r".encode())
    finished = re.compile(rf"{marker}-(\d+)")
    screen = await wait_for_terminal_screen(
        shell, lambda text: finished.search(text) is not None, description=marker
    )
    match = finished.search(screen)
    assert match is not None
    return int(match.group(1))


async def test_a_pane_copy_reaches_only_the_browser_that_typed(
    shell: TerminalInstance, tmp_path: Path
) -> None:
    copied = "pane copy λ\nsecond line\n"
    async with (
        attached(shell.socket_path) as typist,
        attached(shell.socket_path) as watcher,
        attached(shell.socket_path, read_only=True) as viewer,
    ):
        # A read-only viewer's keys are dropped, so its typing does not make it eligible.
        viewer.type(b"\r")
        assert await copy_status(shell, typist, f"printf %s {shlex.quote(copied)}") == 0
        await poll_until_async(lambda: clipboard_texts(typist))

    assert clipboard_texts(typist) == [copied]
    assert clipboard_texts(watcher) == []
    assert clipboard_texts(viewer) == []
    assert not (tmp_path / "host-clipboard").exists()


@pytest.mark.parametrize(
    ("size", "status", "forwarded"),
    [(MAX_CLIPBOARD_BYTES, 0, True), (MAX_CLIPBOARD_BYTES + 1, 1, False)],
    ids=["at-the-limit", "over-the-limit"],
)
async def test_the_copy_size_limit_holds(
    shell: TerminalInstance, tmp_path: Path, size: int, status: int, forwarded: bool
) -> None:
    async with attached(shell.socket_path) as typist:
        command = f"head -c {size} /dev/zero | tr '\\0' x"
        assert await copy_status(shell, typist, command) == status
        if forwarded:
            await poll_until_async(lambda: clipboard_texts(typist), timeout_s=20)

    assert clipboard_texts(typist) == (["x" * size] if forwarded else [])
    assert not (tmp_path / "host-clipboard").exists()


def test_a_pane_copy_reaches_the_attach_viewers_terminal(
    shell: TerminalInstance, tmp_path: Path
) -> None:
    viewer = UserTerminal(attach_command(shell.socket_path, "main"))
    try:
        viewer.shows("$")
        viewer.child.send("printf %s 'from the viewer' | pbcopy\r")
        copy = f"\x1b]52;c;{base64.b64encode(b'from the viewer').decode()}\x07"
        viewer.child.expect_exact(copy, timeout=10)
    finally:
        viewer.child.close(force=True)
    assert not (tmp_path / "host-clipboard").exists()
