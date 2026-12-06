"""A Claude-native terminal's OSC 7501 status, read through the relay in tmux and from Rex.

Both backends run the same scripted program through ``create_terminal_instance``
with the registry's opt-in, and the test reads ``instance.program_status`` as the
status poller does. The Rex reader's own tests reach the server through a
test-owned socket, so they can cut its connection while the program runs.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import shutil
import sys
import textwrap
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, replace
from pathlib import Path

import psutil
import pytest

from omnigent.inner.datamodel import OSEnvSandboxSpec, OSEnvSpec, TerminalEnvSpec
from omnigent.inner.terminal import TerminalInstance, create_terminal_instance
from omnigent.terminals import program_status
from omnigent.terminals.program_status import _REPLY, ProgramStatus
from omnigent.terminals.rex import program_status as rex_program_status
from omnigent.terminals.rex.address import RexAddress, read_rex_address
from omnigent.terminals.rex.program_status import RexProgramStatus
from omnigent.terminals.rex.protocol import parse_unix_endpoint
from omnigent.terminals.rex.server import REX_SERVER_ENV
from omnigent.terminals.rex.terminal import close, pane_process, read_screen, send_text
from omnigent.util.multiplexer import TERMINAL_BACKEND_ENV
from tests._helpers.polling import poll_until, poll_until_async, wait_for_terminal_screen
from tests.terminals.rex.test_rex_server import socket_proxy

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


@dataclass
class FollowedPeer:
    """The scripted program in a Rex terminal, and a status reader reaching it via ``proxy``."""

    address: RexAddress
    pid: int
    proxy: Path
    reader: RexProgramStatus

    @property
    def target(self) -> str:
        return parse_unix_endpoint(self.address.endpoint)

    def reads(self) -> tuple[ProgramStatus | None, int | None]:
        return self.reader.status, self.reader.child_pid

    async def press(self, key: str) -> None:
        await asyncio.to_thread(send_text, self.address, key)

    async def start_working(self) -> None:
        """Start following and wait for a first report, once the proxy listens."""
        self.reader.start()
        await poll_until_async(lambda: self.reader.child_pid == self.pid, timeout_s=10)
        await self.press("w")
        await poll_until_async(lambda: self.reader.status == WORKING, timeout_s=10)


@pytest.fixture
async def followed_peer(
    launch_rex_terminal: Callable[..., RexAddress], short_socket_dir: Path, tmp_path: Path
) -> FollowedPeer:
    peer = tmp_path / "peer.py"
    peer.write_text(PEER)
    argv = [sys.executable, str(peer), str(tmp_path / "identity.json")]
    # Kept after exit, as native harness terminals are.
    address = await asyncio.to_thread(launch_rex_terminal, argv, keep_after_exit=True)
    pid = int(str((await identity(tmp_path))["pid"]))
    proxy = short_socket_dir / "p.sock"
    reader = RexProgramStatus(replace(address, endpoint=f"unix://{proxy}"), APP)
    return FollowedPeer(address, pid, proxy, reader)


def cut(link: list[asyncio.StreamWriter]) -> None:
    """Drop one proxied connection without a close frame, as a sleeping laptop does."""
    for writer in link:
        writer.transport.abort()


@contextlib.asynccontextmanager
async def refusing_socket(path: Path) -> AsyncIterator[list[float]]:
    """A socket that closes every connection at once; yields when each one arrived."""
    arrivals: list[float] = []

    def refuse(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        arrivals.append(time.monotonic())
        writer.close()

    server = await asyncio.start_unix_server(refuse, path=str(path))
    try:
        yield arrivals
    finally:
        server.close()
        await server.wait_closed()


async def end_terminal(peer: FollowedPeer, ending: str) -> None:
    if ending == "exit":
        await peer.press("q")
        await asyncio.to_thread(
            poll_until, lambda: not pane_process(peer.address).alive, timeout_s=10, interval_s=0.05
        )
    else:
        await asyncio.to_thread(close, peer.address)


async def test_rex_status_follows_the_program_across_a_lost_connection(
    followed_peer: FollowedPeer,
) -> None:
    peer = followed_peer
    async with socket_proxy(peer.target, peer.proxy) as links:
        await peer.start_working()

        cut(links[0])
        await peer.press("b")

        await poll_until_async(lambda: peer.reader.status == BLOCKED, timeout_s=10)
        assert peer.reader.child_pid == peer.pid
        # The report came over a second connection.
        assert len(links) == 2
        await peer.press("q")
        await poll_until_async(lambda: peer.reads() == (None, None), timeout_s=10)


@pytest.mark.parametrize("ending", ["exit", "close"])
async def test_rex_status_ends_with_the_terminal_after_a_reconnect(
    followed_peer: FollowedPeer, ending: str
) -> None:
    peer = followed_peer
    async with socket_proxy(peer.target, peer.proxy) as links:
        await peer.start_working()
        cut(links[0])
        await peer.press("i")
        await poll_until_async(lambda: peer.reader.status == IDLE, timeout_s=10)

        await end_terminal(peer, ending)

        await poll_until_async(lambda: peer.reads() == (None, None), timeout_s=10)


@pytest.mark.parametrize("ending", ["exit", "close"])
async def test_rex_status_ends_when_the_terminal_ended_while_it_was_away(
    followed_peer: FollowedPeer, ending: str
) -> None:
    peer = followed_peer
    async with socket_proxy(peer.target, peer.proxy):
        await peer.start_working()
    # Leaving the proxy cut the connection, and nothing listens until it is back.

    await end_terminal(peer, ending)
    # Unseen, the end changes nothing: the last report and pid stand.
    assert peer.reads() == (WORKING, peer.pid)

    async with socket_proxy(peer.target, peer.proxy) as links:
        await poll_until_async(lambda: peer.reads() == (None, None), timeout_s=15)
        assert links


@pytest.mark.parametrize(
    ("key", "expected"), [("b", BLOCKED), ("c", None)], ids=["report", "clear"]
)
async def test_rex_status_backs_off_while_no_server_answers_then_reads_the_status_again(
    followed_peer: FollowedPeer,
    caplog: pytest.LogCaptureFixture,
    key: str,
    expected: ProgramStatus | None,
) -> None:
    peer = followed_peer
    async with socket_proxy(peer.target, peer.proxy):
        await peer.start_working()

    async with refusing_socket(peer.proxy) as attempts:
        await poll_until_async(lambda: len(attempts) >= 3, timeout_s=10)
        await peer.press(key)
        # A busy loop would make three attempts in a few milliseconds.
        assert attempts[2] - attempts[0] >= 0.5
        assert peer.reads() == (WORKING, peer.pid)
        warnings = [
            record
            for record in caplog.records
            if record.name == rex_program_status.__name__ and record.levelno >= logging.WARNING
        ]
        assert len(warnings) == 1

    async with socket_proxy(peer.target, peer.proxy):
        # What the program reported while no server answered is read on the new connection.
        await poll_until_async(lambda: peer.reads() == (expected, peer.pid), timeout_s=15)
        await peer.press("q")
        await poll_until_async(lambda: peer.reads() == (None, None), timeout_s=10)
