"""Show a Rex-backed terminal in a plain terminal and type into it, as ``tmux attach`` does.

``python -m omnigent.terminals.rex.attach <address file>`` puts the user's
terminal in raw mode, paints what the program has drawn so far, then passes the
program's output to the user's terminal and the user's keys to the program.
The terminal takes the size of the user's window while the viewer shows it. The
viewer ends with the view, or on SIGTERM, SIGINT or SIGHUP, which leave the
program running, and puts the user's terminal back as it found it on every path.

The exit status is ``tmux attach``'s, which the native CLIs record and otherwise
ignore: 0 when the program exited or its terminal was closed while shown, and 1
for every other end. They tell an exit from a detach by asking the terminal. An
unexpected error propagates once the user's terminal is put back, exiting 1.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import enum
import logging
import os
import queue
import signal
import sys
import termios
import threading
import tty
from collections.abc import Callable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from omnigent.terminals.rex.address import RexAddress, RexTerminalGone, read_rex_address
from omnigent.terminals.rex.attach_output import OutputFilter
from omnigent.terminals.rex.screen_stream import (
    ClipboardCopied,
    LiveOutput,
    ScreenView,
    Seed,
    SizeChanged,
    ViewEnd,
    ViewEnded,
    open_screen_view,
)

# Pushes the user's window title, which the program may change, to restore on exit.
_TITLE_PUSH: Final = b"\x1b[22;0t"
_TITLE_POP: Final = b"\x1b[23;0t"
_READ_BYTES: Final = 65536
# How long putting the user's terminal back waits for output it has not read yet.
_RESTORE_WAIT_S: Final = 2.0


class AttachEnd(enum.Enum):
    """Why the viewer ended, with its exit status and the line it prints."""

    status: int
    line: str

    def __init__(self, status: int, line: str) -> None:
        self.status = status
        self.line = line

    PROGRAM_EXITED = (0, "[exited]")
    # The terminal's session was destroyed, or its server stopped, while shown.
    TERMINAL_CLOSED = (0, "[terminal closed]")
    # The output stream dropped for good; the program runs on.
    STREAM_LOST = (1, "[lost the terminal's output]")
    SERVER_UNREACHABLE = (1, "no Rex server answered at {detail}")
    # The address file is missing or unreadable, or names a terminal that is gone.
    NO_TERMINAL = (1, "can't find the terminal: {detail}")
    NOT_A_TERMINAL = (1, "open terminal failed: not a terminal")
    # SIGHUP, or the user's terminal closed.
    HANGUP = (1, "[lost tty]")
    # SIGTERM or SIGINT.
    TERMINATED = (1, "[terminated]")


@dataclass(frozen=True)
class Ended:
    """How a viewer ended; ``detail`` fills the reason's line."""

    reason: AttachEnd
    detail: str = ""

    def message(self) -> str:
        return self.reason.line.format(detail=self.detail)


_END_FOR_VIEW: Final = {
    ViewEnd.PROGRAM_EXITED: AttachEnd.PROGRAM_EXITED,
    ViewEnd.TERMINAL_GONE: AttachEnd.TERMINAL_CLOSED,
    ViewEnd.STREAM_LOST: AttachEnd.STREAM_LOST,
    ViewEnd.SERVER_UNREACHABLE: AttachEnd.SERVER_UNREACHABLE,
}


async def attach(address_file: Path, *, stdin_fd: int = 0, stdout_fd: int = 1) -> Ended:
    """Show the terminal at ``address_file`` on the terminal at the two descriptors."""
    if not os.isatty(stdin_fd):
        return Ended(AttachEnd.NOT_A_TERMINAL)
    try:
        address = read_rex_address(address_file)
    except RexTerminalGone as error:
        return Ended(AttachEnd.NO_TERMINAL, str(error))
    return await _Viewer(address, stdin_fd, stdout_fd).run()


class _Viewer:
    def __init__(self, address: RexAddress, stdin_fd: int, stdout_fd: int) -> None:
        self._address = address
        self._stdin = stdin_fd
        self._stdout = stdout_fd
        self._output = OutputFilter()
        self._window = _window_size(stdin_fd)
        # The terminal's size as the view last reported it.
        self._terminal_size: tuple[int, int] | None = None
        self._view: ScreenView | None = None
        self._resizes: set[asyncio.Task[None]] = set()
        # One thread writes the user's terminal, in order, so a terminal slow to read
        # holds up the program's output but not the keys the user types.
        self._writer = _Writer(stdout_fd)

    def _write(self, data: bytes) -> Future[None]:
        return self._writer.write(data)

    async def run(self) -> Ended:
        loop = asyncio.get_running_loop()
        stopped: asyncio.Future[Ended] = loop.create_future()
        modes = termios.tcgetattr(self._stdin)
        restore = _once(lambda: self._restore(modes))
        handled = self._handle_signals(loop, stopped)
        try:
            tty.setraw(self._stdin)
            self._write(_TITLE_PUSH)
            async with open_screen_view(self._address) as view:
                self._view = view
                ended = await self._show(view, stopped)
                # Before the view closes, so a caller that kills a viewer still
                # closing finds the terminal put back.
                restore()
            return ended
        finally:
            restore()
            for signum in handled:
                loop.remove_signal_handler(signum)

    def _handle_signals(
        self, loop: asyncio.AbstractEventLoop, stopped: asyncio.Future[Ended]
    ) -> list[int]:
        def stop(reason: AttachEnd) -> None:
            if not stopped.done():
                stopped.set_result(Ended(reason))

        handlers: dict[int, Callable[[], None]] = {
            signal.SIGWINCH: self._follow_window,
            signal.SIGTERM: lambda: stop(AttachEnd.TERMINATED),
            signal.SIGINT: lambda: stop(AttachEnd.TERMINATED),
            signal.SIGHUP: lambda: stop(AttachEnd.HANGUP),
        }
        for signum, handler in handlers.items():
            loop.add_signal_handler(signum, handler)
        return list(handlers)

    async def _show(self, view: ScreenView, stopped: asyncio.Future[Ended]) -> Ended:
        await view.resize(*self._window)
        pumps = [
            asyncio.create_task(self._print(view), name="rex-attach-print"),
            asyncio.create_task(self._type(view), name="rex-attach-type"),
        ]
        try:
            done, _ = await asyncio.wait([*pumps, stopped], return_when=asyncio.FIRST_COMPLETED)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, *self._resizes, return_exceptions=True)
        return next(iter(done)).result()

    async def _print(self, view: ScreenView) -> Ended:
        seeded = False
        async for item in view.items():
            match item:
                case Seed(data=data) | LiveOutput(data=data):
                    seeded = seeded or isinstance(item, Seed)
                    await asyncio.wrap_future(self._write(self._output.feed(data)))
                case SizeChanged(columns=columns, rows=rows):
                    self._terminal_size = (columns, rows)
                case ClipboardCopied():
                    # The program's OSC 52 already reached the user's terminal.
                    pass
                case ViewEnded(reason=ViewEnd.TERMINAL_GONE) if not seeded:
                    return Ended(AttachEnd.NO_TERMINAL, f"{self._address.block_id} is gone")
                case ViewEnded(reason=reason):
                    return Ended(_END_FOR_VIEW[reason], self._address.endpoint)
        raise AssertionError("a view's items end with ViewEnded")

    async def _type(self, view: ScreenView) -> Ended:
        while data := await _read(self._stdin):
            # The window of the viewer typed in last sets the size, as in tmux.
            if self._terminal_size not in (None, self._window):
                await view.resize(*self._window)
            await view.write(data)
        return Ended(AttachEnd.HANGUP)

    def _follow_window(self) -> None:
        self._window = _window_size(self._stdin)
        if self._view is not None:
            task = asyncio.create_task(self._view.resize(*self._window))
            self._resizes.add(task)
            task.add_done_callback(self._resizes.discard)

    def _restore(self, modes: list[Any]) -> None:
        with contextlib.suppress(OSError, TimeoutError):
            # After the program's output already queued, as the terminal must end on it.
            # Bounded, so a terminal that reads nothing still gets its modes back.
            self._write(self._output.reset() + _TITLE_POP).result(_RESTORE_WAIT_S)
        with contextlib.suppress(termios.error, OSError):
            termios.tcsetattr(self._stdin, termios.TCSANOW, modes)


class _Writer:
    """Writes to the user's terminal in order, on a thread that never holds up the exit."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._pending: queue.SimpleQueue[tuple[bytes, Future[None]]] = queue.SimpleQueue()
        threading.Thread(target=self._run, name="rex-attach-output", daemon=True).start()

    def write(self, data: bytes) -> Future[None]:
        written: Future[None] = Future()
        self._pending.put((data, written))
        return written

    def _run(self) -> None:
        while True:
            data, written = self._pending.get()
            try:
                _write_all(self._fd, data)
            except OSError as error:
                written.set_exception(error)
            else:
                written.set_result(None)


def _once(action: Callable[[], None]) -> Callable[[], None]:
    done = False

    def run() -> None:
        nonlocal done
        if not done:
            done = True
            action()

    return run


def _window_size(fd: int) -> tuple[int, int]:
    size = os.get_terminal_size(fd)
    return size.columns, size.lines


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


async def _read(fd: int) -> bytes:
    """The next bytes the user typed; empty once the user's terminal is gone."""
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    loop.add_reader(fd, lambda: ready.done() or ready.set_result(None))
    try:
        await ready
    finally:
        loop.remove_reader(fd)
    try:
        return os.read(fd, _READ_BYTES)
    except OSError:
        return b""


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m omnigent.terminals.rex.attach",
        description="Show a Rex-backed terminal here and type into it, as tmux attach does.",
    )
    parser.add_argument("address_file", type=Path, help="the terminal's rex-address.json")
    arguments = parser.parse_args(argv)
    # A log line would paint over the program's screen.
    logging.getLogger().addHandler(logging.NullHandler())
    ended = asyncio.run(attach(arguments.address_file))
    stream = sys.stdout if ended.reason.status == 0 else sys.stderr
    try:
        _Writer(stream.fileno()).write(f"{ended.message()}\n".encode()).result(_RESTORE_WAIT_S)
    except (OSError, TimeoutError):
        # The terminal reads nothing, so leave without the line or a flush it cannot take.
        os._exit(ended.reason.status)
    return ended.reason.status


if __name__ == "__main__":
    sys.exit(main())
