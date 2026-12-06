"""The browser terminal for a Rex-backed terminal, through the route's own entry point.

Every test attaches with ``bridge_tmux_control_to_websocket``, as the routes do,
to a real throwaway Rex server, and asserts what the browser's xterm.js would
receive: frames in order, terminal bytes painted into a mirror terminal, and the
close code.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import struct
import sys
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import WebSocket

from omnigent.terminals.control_bridge import bridge_tmux_control_to_websocket
from omnigent.terminals.query_replies import QUERIES
from omnigent.terminals.rex import stream as stream_module
from omnigent.terminals.rex.address import RexAddress, write_rex_address
from omnigent.terminals.rex.terminal import PaneSize, close, pane_size, read_screen, send_text
from omnigent.util.multiplexer import REX_ADDRESS_FILENAME
from tests._helpers.polling import poll_until_async
from tests._helpers.rex_server import RexServer
from tests.terminals.rex.mirror import Launch, open_mirror, paints_like

PROMPT = "import sys; sys.stdout.write('ready> '); sys.stdout.flush(); sys.stdin.readline()"


class BrowserSocket:
    """The browser's end of an accepted terminal WebSocket.

    Records every frame the bridge sends, in order, and the close; the test
    types, resizes and leaves through it.
    """

    def __init__(self) -> None:
        self.frames: list[bytes | str] = []
        self.close_code: int | None = None
        self.close_reason = ""
        self.closed = asyncio.Event()
        self._inbound: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def send_bytes(self, data: bytes) -> None:
        self.frames.append(bytes(data))

    async def send_text(self, data: str) -> None:
        self.frames.append(data)

    async def receive(self) -> dict[str, Any]:
        return await self._inbound.get()

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.close_code, self.close_reason = code, reason
        self.closed.set()

    def type(self, data: bytes) -> None:
        self._inbound.put_nowait({"type": "websocket.receive", "bytes": data})

    def resize(self, columns: int, rows: int) -> None:
        message = json.dumps({"type": "resize", "cols": columns, "rows": rows})
        self._inbound.put_nowait({"type": "websocket.receive", "text": message})

    def leave(self) -> None:
        self._inbound.put_nowait({"type": "websocket.disconnect"})

    @property
    def terminal_bytes(self) -> bytes:
        return b"".join(frame for frame in self.frames if isinstance(frame, bytes))

    def control_frames(self, kind: str) -> list[dict[str, Any]]:
        messages = [json.loads(frame) for frame in self.frames if isinstance(frame, str)]
        return [message for message in messages if message.get("type") == kind]


@contextlib.asynccontextmanager
async def attached(
    socket_path: Path, *, read_only: bool = False, **options: Any
) -> AsyncIterator[BrowserSocket]:
    """A browser attached to a terminal; it leaves on exit unless the bridge closed first."""
    browser = BrowserSocket()
    bridge = asyncio.create_task(
        bridge_tmux_control_to_websocket(
            cast(WebSocket, browser),
            socket_path=str(socket_path),
            tmux_target="main",
            read_only=read_only,
            **options,
        )
    )
    try:
        yield browser
    finally:
        if not bridge.done():
            browser.leave()
        await asyncio.wait_for(bridge, timeout=15)


async def received(browser: BrowserSocket, expected: bytes, timeout_s: float = 10) -> None:
    await poll_until_async(lambda: expected in browser.terminal_bytes, timeout_s=timeout_s)


async def closed_with(browser: BrowserSocket, code: int) -> None:
    await asyncio.wait_for(browser.closed.wait(), timeout=15)
    assert browser.close_code == code, browser.close_reason


async def until(predicate: Callable[[], Any], timeout_s: float = 10) -> None:
    deadline = time.monotonic() + timeout_s
    while not await asyncio.to_thread(predicate):
        assert time.monotonic() < deadline
        await asyncio.sleep(0.05)


async def test_the_replies_frame_arrives_before_any_terminal_bytes(
    launch_rex_terminal: Launch,
) -> None:
    address = launch_rex_terminal([sys.executable, "-c", f"print('hello'); {PROMPT}"])

    async with attached(address.address_file) as browser:
        await received(browser, b"ready> ")

    replies = json.loads(browser.frames[0])
    assert replies["type"] == "tmux-replies"
    assert "da1" in replies["queries"]
    assert set(replies["queries"]) <= {"da1", *QUERIES}


@pytest.mark.parametrize(
    "scrollback", [0, 40, 15_000], ids=["screen", "scrollback", "paged-scrollback"]
)
async def test_the_seed_paints_the_main_screen_its_scrollback_and_cursor(
    launch_rex_terminal: Launch, scrollback: int
) -> None:
    # 15,000 history lines make a redraw of about 1.2 MB, past one reply.
    program = (
        "import sys\n"
        f"for i in range({scrollback}): print(f'history {{i:05}} ' + '.' * 70)\n"
        "sys.stdout.write('\\x1b[31mred\\x1b[0m and wide ' + 'x' * 100 + '\\r\\n')\n"
        "sys.stdout.write('\\x1b[?2004h\\x1b[?1000h\\x1b[?1006h\\x1b[5;12H')\n"
        "sys.stdout.flush(); sys.stdin.readline()"
    )
    source = launch_rex_terminal([sys.executable, "-c", program])
    await until(lambda: "red and wide" in read_screen(source))
    mirror = await open_mirror(launch_rex_terminal, source)

    async with attached(source.address_file) as browser:
        await poll_until_async(lambda: browser.terminal_bytes)
        await asyncio.sleep(0.3)

    assert await paints_like(mirror, browser.terminal_bytes, source)


async def test_the_seed_paints_the_alternate_screen_without_main_screen_history(
    launch_rex_terminal: Launch,
) -> None:
    program = (
        "import sys\n"
        "for i in range(40): print(f'main {i}')\n"
        "sys.stdout.write('\\x1b[?1049h\\x1b[H\\x1b[2J\\x1b[44mALT\\x1b[0m\\x1b[3;20r\\x1b[7;4H')\n"
        "sys.stdout.flush(); sys.stdin.readline()"
    )
    source = launch_rex_terminal([sys.executable, "-c", program])
    await until(lambda: "ALT" in read_screen(source))
    mirror = await open_mirror(launch_rex_terminal, source)

    async with attached(source.address_file) as browser:
        await poll_until_async(lambda: browser.terminal_bytes)
        await asyncio.sleep(0.3)

    assert b"main " not in browser.terminal_bytes
    assert await paints_like(mirror, browser.terminal_bytes, source)


async def test_typed_input_reaches_the_program_and_its_echo_comes_back(
    launch_rex_terminal: Launch,
) -> None:
    program = "import sys; line = sys.stdin.readline(); print('got ' + line.strip()); " + PROMPT
    address = launch_rex_terminal([sys.executable, "-c", program])
    interactions: list[float] = []
    reader_done, forward_done = asyncio.Event(), asyncio.Event()

    async with attached(
        address.address_file,
        on_client_interaction=lambda: interactions.append(time.monotonic()),
        reader_done=reader_done,
        forward_done=forward_done,
    ) as browser:
        browser.type("héllo wörld\r".encode())
        await received(browser, "got héllo wörld".encode())

    assert "héllo wörld".encode() in browser.terminal_bytes.split(b"got")[0]
    # Connect, the input frame, the disconnect frame, and leaving the view.
    assert len(interactions) == 4
    assert reader_done.is_set() and forward_done.is_set()


async def test_a_resize_frame_sets_the_size_until_the_view_leaves(
    launch_rex_terminal: Launch,
) -> None:
    address = launch_rex_terminal([sys.executable, "-c", PROMPT])

    async with attached(address.address_file) as browser:
        await received(browser, b"ready> ")
        browser.resize(101, 31)
        await until(lambda: (pane_size(address).columns, pane_size(address).rows) == (101, 31))
        owner = pane_size(address).owner

    assert owner is not None
    assert pane_size(address) == PaneSize(columns=101, rows=31, owner=None)


async def test_a_read_only_view_cannot_type_or_resize(launch_rex_terminal: Launch) -> None:
    program = "import sys; line = sys.stdin.readline(); print('got ' + line.strip()); " + PROMPT
    address = launch_rex_terminal([sys.executable, "-c", program])

    async with attached(address.address_file, read_only=True) as viewer:
        await poll_until_async(lambda: viewer.terminal_bytes)
        viewer.type(b"from viewer\r")
        viewer.resize(120, 40)
        await asyncio.sleep(0.5)
        await asyncio.to_thread(send_text, address, "from harness\r")
        await received(viewer, b"got from harness")

    assert b"from viewer" not in viewer.terminal_bytes
    assert pane_size(address) == PaneSize(columns=80, rows=24, owner=None)


async def test_two_views_of_one_terminal_both_type_and_both_see_output(
    launch_rex_terminal: Launch,
) -> None:
    program = "import sys\nfor line in sys.stdin: print('got ' + line.strip(), flush=True)"
    address = launch_rex_terminal([sys.executable, "-c", program])

    async with attached(address.address_file) as first, attached(address.address_file) as second:
        await poll_until_async(lambda: first.frames and second.frames)
        first.type(b"one\r")
        second.type(b"two\r")
        await received(first, b"got two")
        await received(second, b"got one")


async def test_the_latest_resize_wins_and_leaving_hands_the_size_back(
    launch_rex_terminal: Launch,
) -> None:
    address = launch_rex_terminal(["/bin/cat"])

    def size() -> tuple[int, int]:
        current = pane_size(address)
        return current.columns, current.rows

    async with attached(address.address_file) as first:
        async with attached(address.address_file) as second:
            first.resize(100, 30)
            await until(lambda: size() == (100, 30))
            second.resize(90, 20)
            await until(lambda: size() == (90, 20))
            first.type(b"typing takes no size\r")
            await received(first, b"typing takes no size")
            assert size() == (90, 20)
        await until(lambda: size() == (100, 30))


async def test_input_that_is_not_utf8_reaches_the_program_as_replacement_characters(
    launch_rex_terminal: Launch,
) -> None:
    program = (
        "import os, sys, time, tty\n"
        "tty.setraw(0)\n"
        "read = b''\n"
        "while not read.endswith(b'!'): read += os.read(0, 100)\n"
        "sys.stdout.write('read ' + read.hex() + '\\r\\n'); sys.stdout.flush(); time.sleep(30)"
    )
    address = launch_rex_terminal([sys.executable, "-c", program])

    async with attached(address.address_file) as browser:
        await poll_until_async(lambda: browser.terminal_bytes)
        await asyncio.sleep(0.3)
        # A lone 0xff, then an "é" whose two bytes arrive in separate frames.
        for frame in (b"\xff", b"\xc3", b"\xa9!"):
            browser.type(frame)
        await received(browser, b"read ")

    assert b"read efbfbdc3a921" in browser.terminal_bytes


async def test_a_server_stopping_under_a_live_view_closes_with_4404(
    launch_rex_terminal: Launch, dedicated_rex_server: RexServer
) -> None:
    address = launch_rex_terminal(
        [sys.executable, "-c", PROMPT], endpoint=dedicated_rex_server.endpoint
    )

    async with attached(address.address_file) as browser:
        await received(browser, b"ready> ")
        await asyncio.to_thread(dedicated_rex_server.stop)
        await closed_with(browser, 4404)


@pytest.mark.parametrize("keep_after_exit", [False, True], ids=["closes", "kept"])
async def test_the_program_exiting_closes_with_4404(
    launch_rex_terminal: Launch, keep_after_exit: bool
) -> None:
    program = "import sys; sys.stdin.readline(); print('bye')"
    address = launch_rex_terminal([sys.executable, "-c", program], keep_after_exit=keep_after_exit)

    async with attached(address.address_file) as browser:
        await poll_until_async(lambda: browser.terminal_bytes)
        browser.type(b"\r")
        await closed_with(browser, 4404)

    assert b"bye" in browser.terminal_bytes


async def test_a_destroyed_session_closes_with_4404(launch_rex_terminal: Launch) -> None:
    address = launch_rex_terminal([sys.executable, "-c", PROMPT])

    async with attached(address.address_file) as browser:
        await received(browser, b"ready> ")
        await asyncio.to_thread(close, address)
        await closed_with(browser, 4404)


class DataConnections:
    """Every data connection the stream opens, with a fault the test chooses."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.opened: list[Any] = []
        self.overcount_resume = False
        self.split_messages = False
        self._connect = stream_module.unix_connect
        monkeypatch.setattr(stream_module, "unix_connect", self._open)

    async def _open(self, *args: Any, **kwargs: Any) -> Any:
        connection = await self._connect(*args, **kwargs)
        self.opened.append(connection)
        if self.overcount_resume or self.split_messages:
            return _FaultyConnection(connection, self)
        return connection


class _FaultyConnection:
    def __init__(self, connection: Any, faults: DataConnections) -> None:
        self._connection = connection
        self._faults = faults
        self._handshake_done = False
        self._pieces: list[bytes] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)

    async def send(self, message: bytes) -> None:
        if self._faults.overcount_resume and message[:1] == b"\x02":
            # A RESUME that counts more bytes than the server sent is refused.
            (count,) = struct.unpack("<Q", message[17:25])
            message = message[:17] + struct.pack("<Q", count + 5)
        await self._connection.send(message)

    async def recv(self) -> bytes:
        if not self._handshake_done:
            self._handshake_done = True
            return await self._connection.recv()
        if not self._pieces:
            message = await self._connection.recv()
            if not self._faults.split_messages:
                return message
            self._pieces = [message[i : i + 3] for i in range(0, len(message), 3)]
        return self._pieces.pop(0)


async def test_a_dropped_data_connection_resumes_without_the_browser_noticing(
    launch_rex_terminal: Launch, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = "import sys\nfor line in sys.stdin: print('got ' + line.strip(), flush=True)"
    address = launch_rex_terminal([sys.executable, "-c", program])
    connections = DataConnections(monkeypatch)

    async with attached(address.address_file) as browser:
        browser.type(b"before\r")
        await received(browser, b"got before")
        connections.opened[-1].transport.abort()
        await asyncio.to_thread(send_text, address, "while away\r")
        await poll_until_async(lambda: len(connections.opened) == 2)
        browser.type(b"after\r")
        await received(browser, b"got after")

    assert browser.close_code == 1000
    assert browser.terminal_bytes.count(b"got while away") == 1


async def test_a_stream_that_cannot_resume_closes_with_4405(
    launch_rex_terminal: Launch, monkeypatch: pytest.MonkeyPatch
) -> None:
    address = launch_rex_terminal([sys.executable, "-c", PROMPT])
    connections = DataConnections(monkeypatch)
    connections.overcount_resume = True

    async with attached(address.address_file) as browser:
        await received(browser, b"ready> ")
        connections.opened[-1].transport.abort()
        await closed_with(browser, 4405)


async def test_an_unreachable_server_at_open_closes_with_4500(
    launch_rex_terminal: Launch, short_socket_dir: Path
) -> None:
    address = launch_rex_terminal([sys.executable, "-c", PROMPT])
    moved = RexAddress(
        address_file=short_socket_dir / REX_ADDRESS_FILENAME,
        endpoint=f"unix://{short_socket_dir}/no-server.sock",
        session_id=address.session_id,
        block_id=address.block_id,
        server_instance_id=address.server_instance_id,
        launch_dir=address.launch_dir,
        start_gate=None,
    )
    write_rex_address(moved)

    async with attached(moved.address_file) as browser:
        await closed_with(browser, 4500)

    assert browser.frames == []


async def test_a_missing_address_file_closes_with_4404(short_socket_dir: Path) -> None:
    async with attached(short_socket_dir / REX_ADDRESS_FILENAME) as browser:
        await closed_with(browser, 4404)


COPY_ON_INPUT = (
    "import base64, sys, time\n"
    "time.sleep(float(sys.argv[1]))\n"
    "def copy(text):\n"
    "    sys.stdout.write('\\x1b]52;c;' + base64.b64encode(text.encode()).decode() + '\\x07')\n"
    "    sys.stdout.flush()\n"
    "copy('unprompted')\n"
    # Rex reports a copy as an event apart from the output; let it land before any typing.
    "time.sleep(0.5)\n"
    "print('settled', flush=True)\n"
    "for line in sys.stdin: copy(line.strip() * int(sys.argv[2]))\n"
)


def clipboard_texts(browser: BrowserSocket) -> list[str]:
    return [
        base64.b64decode(frame["data"]).decode()
        for frame in browser.control_frames("clipboard-write")
    ]


@pytest.mark.parametrize(
    ("repeat", "forwarded"),
    [(1, True), (20_000, True), (200_000, False)],
    ids=["in-event", "read-separately", "over-the-limit"],
)
async def test_a_program_copy_reaches_only_the_browser_that_typed(
    launch_rex_terminal: Launch, repeat: int, forwarded: bool
) -> None:
    address = launch_rex_terminal([sys.executable, "-c", COPY_ON_INPUT, "1.0", str(repeat)])
    copied = "copy me" * repeat
    sequence_end = base64.b64encode(copied.encode())[-16:] + b"\x07"

    async with (
        attached(address.address_file) as typist,
        attached(address.address_file) as watcher,
        attached(address.address_file, read_only=True) as viewer,
    ):
        await received(typist, b"settled")
        typist.type(b"copy me\r")
        viewer.type(b"viewer\r")
        await received(typist, sequence_end)
        if forwarded:
            await poll_until_async(lambda: clipboard_texts(typist))
        else:
            await asyncio.sleep(1.0)

    assert clipboard_texts(typist) == ([copied] if forwarded else [])
    assert clipboard_texts(watcher) == []
    assert clipboard_texts(viewer) == []


async def test_no_snapshot_or_rex_message_reaches_the_browser_even_split_across_frames(
    launch_rex_terminal: Launch, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = "import sys\nfor line in sys.stdin: print('got ' + line.strip(), flush=True)"
    address = launch_rex_terminal([sys.executable, "-c", program])
    connections = DataConnections(monkeypatch)
    connections.split_messages = True

    async with attached(address.address_file) as browser, attached(address.address_file) as other:
        browser.type(b"one\r")
        await received(browser, b"got one")
        other.resize(90, 20)
        browser.resize(100, 30)
        browser.type(b"two\r")
        await received(browser, b"got two")

    for view in (browser, other):
        assert b"GHOSTSNP" not in view.terminal_bytes
        assert b"\x1b_" not in view.terminal_bytes
        assert b"rex1" not in view.terminal_bytes


async def test_opening_a_view_starts_a_program_waiting_for_its_first_attach(
    launch_rex_terminal: Launch,
) -> None:
    address = launch_rex_terminal(
        [sys.executable, "-c", "print('started'); " + PROMPT], start_on_attach=True
    )
    await asyncio.sleep(0.5)
    assert "started" not in await asyncio.to_thread(read_screen, address)

    async with attached(address.address_file, read_only=True) as browser:
        await received(browser, b"started")


async def test_cancelling_the_route_leaves_no_view_task_behind(
    launch_rex_terminal: Launch,
) -> None:
    address = launch_rex_terminal([sys.executable, "-c", PROMPT])
    browser = BrowserSocket()
    bridge = asyncio.create_task(
        bridge_tmux_control_to_websocket(
            cast(WebSocket, browser),
            socket_path=str(address.address_file),
            tmux_target="main",
            read_only=False,
        )
    )
    await received(browser, b"ready> ")
    browser.resize(100, 30)
    await until(lambda: pane_size(address).owner is not None)

    bridge.cancel()
    [result] = await asyncio.gather(bridge, return_exceptions=True)
    await asyncio.sleep(0)

    assert isinstance(result, asyncio.CancelledError)
    running = {task.get_name() for task in asyncio.all_tasks() if not task.done()}
    assert not {name for name in running if name.startswith(("rex-view", "rex-ws"))}
    assert pane_size(address).owner is None
