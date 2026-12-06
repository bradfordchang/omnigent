"""A Claude-native terminal's OSC 7501 status, read through the relay in tmux and from Rex.

Both backends run the same scripted program through ``create_terminal_instance``
with the registry's opt-in, and the test reads ``instance.program_status`` as the
status poller does.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import textwrap
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import psutil
import pytest

from omnigent.inner.datamodel import OSEnvSandboxSpec, OSEnvSpec, TerminalEnvSpec
from omnigent.inner.terminal import TerminalInstance, create_terminal_instance
from omnigent.terminals import program_status
from omnigent.terminals.program_status import _REPLY, ProgramStatus
from omnigent.terminals.rex.address import read_rex_address
from omnigent.terminals.rex.server import REX_SERVER_ENV
from omnigent.terminals.rex.terminal import pane_process, read_screen
from omnigent.util.multiplexer import TERMINAL_BACKEND_ENV
from tests._helpers.polling import poll_until_async, wait_for_terminal_screen

APP = "claude-code"
WORKING = ProgramStatus("working", app=APP)
BLOCKED = ProgramStatus("blocked", app=APP, kind="permission", message="Answer?")
IDLE = ProgramStatus("idle", app=APP)
DONE = ProgramStatus("done", app=APP)
ERROR = ProgramStatus("error", app=APP)
# Time for a report the screen already shows to reach the status reader.
REPORT_DELIVERY_S = 0.2

# Negotiates as Claude does and records what it is and the reply it got. Then each key
# writes one report and a numbered line: root reports from its app, from another app
# and with no app, a child record, two clears, a shell prompt and a full reset.
PEER = textwrap.dedent(
    r"""
    import json, os, re, sys, tty
    tty.setraw(0)
    os.write(1, b"\x1b]7501;?\x1b\\\x1b[c")
    reply = b""
    while not re.search(rb"\x1b\[\?[0-9;]*c$", reply):
        reply += os.read(0, 1)
    identity = {
        "pid": os.getpid(),
        "tty": os.ttyname(0),
        "session_leader": os.getsid(0) == os.getpid(),
        "foreground": os.tcgetpgrp(0) == os.getpgrp(),
        "reply": reply.decode("latin-1"),
    }
    with open(sys.argv[1] + ".tmp", "w") as out:
        json.dump(identity, out)
    os.replace(sys.argv[1] + ".tmp", sys.argv[1])
    reports = {
        b"w": b"\x1b]7501;state=working:app=claude-code\x1b\\",
        b"b": b"\x1b]7501;state=blocked:app=claude-code:kind=permission:msg=QW5zd2VyPw\x07",
        b"i": b"\x1b]7501;state=idle:app=claude-code\x1b\\",
        b"d": b"\x1b]7501;state=done:app=claude-code\x1b\\",
        b"e": b"\x1b]7501;state=error:app=claude-code\x1b\\",
        b"o": b"\x1b]7501;state=working:app=other\x1b\\",
        b"n": b"\x1b]7501;state=working\x1b\\",
        b"x": b"\x1b]7501;state=idle:id=child:app=claude-code\x1b\\",
        b"c": b"\x1b]7501;state=clear:app=claude-code\x1b\\",
        b"a": b"\x1b]7501;state=clear:app=other\x1b\\",
        b"p": b"\x1b]133;A\x1b\\",
        b"r": b"\x1bc",
    }
    count = 0
    while (key := os.read(0, 1)) != b"q":
        count += 1
        os.write(1, reports.get(key, b"") + b"\r\nreport-%d\r\n" % count)
    """
)


@pytest.fixture(params=["tmux", "rex"])
def backend(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Select a terminal backend; the Rex one runs on the module's throwaway server."""
    if request.param == "tmux":
        if shutil.which("tmux") is None:
            pytest.skip("needs tmux")
    else:
        monkeypatch.setenv(REX_SERVER_ENV, request.getfixturevalue("rex_endpoint"))
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, request.param)
    return request.param


@pytest.fixture
async def claude_terminal(backend: str, tmp_path: Path) -> AsyncIterator[TerminalInstance]:
    """The scripted program in a terminal opted in to program status, as the registry does."""
    peer = tmp_path / "peer.py"
    peer.write_text(PEER)
    created = create_terminal_instance(
        name="claude",
        session_key=uuid.uuid4().hex[:8],
        spec=TerminalEnvSpec(
            command=sys.executable,
            args=[str(peer), str(tmp_path / "identity.json")],
            env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8"},
            inherit_env=False,
            os_env=OSEnvSpec(
                type="caller_process", cwd=str(tmp_path), sandbox=OSEnvSandboxSpec(type="none")
            ),
        ),
    )
    instance = created.instance
    instance.program_status_app = APP
    await instance.launch(cwd=created.cwd)
    try:
        yield instance
    finally:
        await instance.close()


async def identity(tmp_path: Path) -> dict[str, object]:
    path = tmp_path / "identity.json"
    await poll_until_async(path.exists, timeout_s=10)
    return json.loads(path.read_text())


class Peer:
    """Presses the peer's keys, each time waiting until its report shows on the screen."""

    def __init__(self, instance: TerminalInstance) -> None:
        self.instance = instance
        self.presses = 0

    async def press(self, key: str, expected: ProgramStatus | None) -> None:
        """Press ``key`` and check the status it leaves, read as the status poller reads it."""
        reader = self.instance.program_status
        assert reader is not None
        before = reader.status
        self.presses += 1
        marker = f"report-{self.presses}"
        await self.instance.send(keys=key)
        await wait_for_terminal_screen(
            self.instance, lambda screen: marker in screen, description=marker, timeout_s=10
        )
        if expected != before:
            await poll_until_async(lambda: reader.status == expected, timeout_s=10)
            return
        # A report that changes nothing has no edge to wait for.
        await asyncio.sleep(REPORT_DELIVERY_S)  # custom-lint: disable=sleep-then-assert -- no edge
        assert reader.status == expected, key


async def test_both_backends_report_the_same_status_values(
    backend: str, claude_terminal: TerminalInstance, tmp_path: Path
) -> None:
    identified = await identity(tmp_path)
    # Rex answers the capability query with the relay's own reply.
    assert str(identified["reply"]).encode("latin-1").startswith(_REPLY)
    reader = claude_terminal.program_status
    assert reader is not None
    await poll_until_async(lambda: reader.child_pid == identified["pid"], timeout_s=10)
    assert reader.status is None
    peer = Peer(claude_terminal)

    await peer.press("w", WORKING)
    await peer.press("b", BLOCKED)
    await peer.press("i", IDLE)
    # Another app's root report, one with no app, and a child record change nothing.
    for key in "oxn":
        await peer.press(key, IDLE)
    await peer.press("d", DONE)
    await peer.press("c", None)
    await peer.press("w", WORKING)
    await peer.press("p", None)
    # A shell prompt clears work in progress, not a finished or failed report.
    await peer.press("d", DONE)
    await peer.press("p", DONE)
    await peer.press("e", ERROR)
    await peer.press("p", ERROR)
    await peer.press("w", WORKING)
    await peer.press("r", None)
    await peer.press("w", WORKING)
    # Measured difference: Rex removes the root record on another app's clear, which
    # the relay ignores.
    await peer.press("a", WORKING if backend == "tmux" else None)

    await claude_terminal.send(keys="q")
    await poll_until_async(lambda: reader.status is None and reader.child_pid is None)


@pytest.mark.parametrize("backend", ["tmux"], indirect=True)
async def test_tmux_runs_the_program_behind_the_relay_on_a_second_terminal(
    backend: str, claude_terminal: TerminalInstance, tmp_path: Path
) -> None:
    peer = psutil.Process(int(str((await identity(tmp_path))["pid"])))
    relay = peer.parent()
    assert relay is not None
    assert Path(program_status.__file__).name in " ".join(relay.cmdline())
    assert relay.terminal() not in (None, peer.terminal())


@pytest.mark.parametrize("backend", ["rex"], indirect=True)
async def test_rex_runs_the_program_as_the_blocks_own_process_with_no_relay(
    backend: str, claude_terminal: TerminalInstance, tmp_path: Path
) -> None:
    identified = await identity(tmp_path)
    peer = psutil.Process(int(str(identified["pid"])))
    address = read_rex_address(claude_terminal.socket_path)
    process = pane_process(address)

    # The block's process is the program itself, started by the Rex server, and no
    # process in the block's tree is a relay.
    assert process.pane_pid == peer.pid
    assert peer.ppid() == process.server_pid
    relay = Path(program_status.__file__).name
    tree = [peer, *peer.children(recursive=True)]
    assert not [member for member in tree if relay in " ".join(member.cmdline())]
    # Its controlling terminal is the block's: it leads the terminal's session, runs in
    # its foreground, and what is written to that terminal shows on the block.
    assert identified["session_leader"] and identified["foreground"]
    assert peer.terminal() == identified["tty"]
    with open(str(identified["tty"]), "w") as terminal:
        terminal.write("\r\nwritten-to-the-program-terminal\r\n")
    await poll_until_async(
        lambda: "written-to-the-program-terminal" in read_screen(address), timeout_s=10
    )
