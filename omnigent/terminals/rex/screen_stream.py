"""One live view of a Rex terminal: a seed to paint, then the program's live output.

A view holds its own control connection for its whole life, because the server
allows one stream per client per block and cancels a stream when the client that
opened it leaves. The web terminal and the local attach viewer each open one.

The stream goes live before the seed is read, and its bytes are held back. A
seed read during which no stream bytes arrive, from a short quiet gap before the
read until a short grace after it, is exact: the held bytes are in it and every
later byte is not. Otherwise the seed is read again, a bounded number of times,
and the last read joins at the bytes that arrived after its reply.
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import enum
import logging
from collections.abc import AsyncIterator, Coroutine
from dataclasses import dataclass
from typing import Any, Final

from websockets.exceptions import InvalidHandshake

from omnigent.inner.terminal_clipboard import MAX_CLIPBOARD_BYTES
from omnigent.terminals.rex.address import RexAddress, RexTerminalGone
from omnigent.terminals.rex.control import EventSubscription, RexControlConnection
from omnigent.terminals.rex.protocol import BlockEvent, ChildExited, Output, Resize, RexError
from omnigent.terminals.rex.stream import BlockClosed, open_terminal_stream
from omnigent.terminals.rex.terminal import (
    LiveTerminal,
    attach_live,
    pane_process,
    release_start_gate,
)

_logger = logging.getLogger(__name__)

# Home and clear, so the redraw lands on a blank screen.
_SEED_PREFIX: Final = b"\x1b[H\x1b[2J"
# Stream bytes trail the terminal by about 1 ms locally; this leaves a wide margin.
_QUIET_S: Final = 0.02
# The longest wait for a quiet gap before each seed read.
_QUIET_WAIT_S: Final = 0.25
# One read and up to three retries.
_SEED_READS: Final = 4
_CALL_TIMEOUT_S: Final = 10.0
_RELEASE_TIMEOUT_S: Final = 2.0


class ViewEnd(enum.Enum):
    """Why a view ended."""

    # The terminal's program exited.
    PROGRAM_EXITED = "program exited"
    # The block or session is gone, or its server stopped or restarted.
    TERMINAL_GONE = "terminal gone"
    # The output stream dropped and could not resume while the block lives.
    STREAM_LOST = "stream lost"
    # The server did not answer the calls that open the view.
    SERVER_UNREACHABLE = "server unreachable"


@dataclass(frozen=True)
class Seed:
    """What to paint first: home and clear, then Rex's redraw of the terminal."""

    data: bytes
    # How many times the screen was read; each read after the first is a retry.
    reads: int
    # False when output never paused for a read, so the join may repeat or skip bytes.
    exact: bool


@dataclass(frozen=True)
class LiveOutput:
    """Bytes the program wrote after the seed, unchanged."""

    data: bytes


@dataclass(frozen=True)
class SizeChanged:
    """The terminal's size when the view opened, and after each change by any client."""

    columns: int
    rows: int
    owner: str | None


@dataclass(frozen=True)
class ClipboardCopied:
    """The program copied text to the clipboard with OSC 52."""

    text: str


@dataclass(frozen=True)
class ViewEnded:
    """The last item of a view that was not closed first."""

    reason: ViewEnd


# A view yields a Seed first, unless it ends before one can be read.
ViewItem = Seed | LiveOutput | SizeChanged | ClipboardCopied | ViewEnded


@contextlib.asynccontextmanager
async def open_screen_view(address: RexAddress) -> AsyncIterator[ScreenView]:
    """Open a live view of a terminal; closing it releases any size claim.

    Opening never raises for a missing terminal or server: the view's items then
    hold only a :class:`ViewEnded`. Opening releases the terminal's start gate
    once the seed is read, as a first tmux attach does.
    """
    view = ScreenView(address)
    try:
        await view._open()
        yield view
    finally:
        await view._close()


class ScreenView:
    """A live view opened with :func:`open_screen_view`."""

    def __init__(self, address: RexAddress) -> None:
        self.address = address
        self._items: asyncio.Queue[ViewItem] = asyncio.Queue()
        # Items held back until the seed joins the stream; None once it has.
        self._held: list[ViewItem] | None = []
        self._ended = False
        # Live stream bytes received, and when the last of them arrived.
        self._stream_bytes = 0
        self._output_at = 0.0
        self._control: RexControlConnection | None = None
        self._terminal: LiveTerminal | None = None
        self._claimed = False
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._tasks: list[asyncio.Task[None]] = []

    async def items(self) -> AsyncIterator[ViewItem]:
        """Yield the view's items until a :class:`ViewEnded`; one consumer only."""
        while True:
            item = await self._items.get()
            yield item
            if isinstance(item, ViewEnded):
                return

    async def write(self, data: bytes) -> None:
        """Type bytes into the terminal, as a viewer's keys and pastes.

        Rex takes text, so bytes that are not UTF-8 arrive as U+FFFD; a character
        split across calls arrives whole. A failure is logged, and the view's
        items report the end it causes.
        """
        text = self._decoder.decode(data)
        if not text or self._terminal is None:
            return
        try:
            async with asyncio.timeout(_CALL_TIMEOUT_S):
                await self._terminal.write(text)
        except (RexError, TimeoutError) as error:
            _logger.warning(
                "input to Rex terminal %s was dropped: %r", self.address.block_id, error
            )

    async def resize(self, columns: int, rows: int) -> None:
        """Own the block and ask for a size; the block keeps it while this view owns it."""
        if self._terminal is None:
            return
        self._claimed = True
        try:
            async with asyncio.timeout(_CALL_TIMEOUT_S):
                await self._terminal.claim_size(columns, rows)
        except (RexError, TimeoutError) as error:
            _logger.warning("resize of Rex terminal %s failed: %r", self.address.block_id, error)

    async def _open(self) -> None:
        try:
            async with asyncio.timeout(_CALL_TIMEOUT_S):
                self._control = await RexControlConnection.connect(self.address.endpoint)
        except (OSError, TimeoutError, InvalidHandshake, RexError) as error:
            _logger.info("no Rex server at %s: %r", self.address.endpoint, error)
            self._end_unseeded(ViewEnd.SERVER_UNREACHABLE)
            return
        # Subscribe before attaching, so no event after the attach is missed.
        subscription = self._control.subscribe()
        try:
            async with asyncio.timeout(_CALL_TIMEOUT_S):
                self._terminal = await attach_live(self._control, self.address)
        except RexTerminalGone:
            subscription.close()
            self._end_unseeded(ViewEnd.TERMINAL_GONE)
            return
        except (RexError, TimeoutError) as error:
            _logger.info("Rex server at %s failed the attach: %r", self.address.endpoint, error)
            subscription.close()
            self._end_unseeded(ViewEnd.SERVER_UNREACHABLE)
            return
        self._spawn(self._follow_output(self._terminal), "rex-view-output")
        self._spawn(self._follow_events(self._terminal, subscription), "rex-view-events")

    async def _close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._terminal is not None and self._claimed:
            try:
                async with asyncio.timeout(_RELEASE_TIMEOUT_S):
                    await self._terminal.release_size()
            except (RexError, TimeoutError) as error:
                _logger.debug("releasing Rex terminal %s failed: %r", self.address.block_id, error)
        if self._control is not None:
            await self._control.close()

    def _spawn(self, coroutine: Coroutine[Any, Any, None], name: str) -> None:
        self._tasks.append(asyncio.create_task(coroutine, name=name))

    def _deliver(self, item: ViewItem) -> None:
        if isinstance(item, ViewEnded):
            if self._ended:
                return
            self._ended = True
        if self._held is None:
            self._items.put_nowait(item)
        else:
            self._held.append(item)

    def _finish(self, reason: ViewEnd) -> None:
        self._deliver(ViewEnded(reason))

    def _end_unseeded(self, reason: ViewEnd) -> None:
        self._join(None, 0)
        self._finish(reason)

    def _join(self, seed: Seed | None, mark: int) -> None:
        """Yield the seed, then the held items without the first ``mark`` stream bytes."""
        held, self._held = self._held or [], None
        if seed is not None:
            self._items.put_nowait(seed)
        skipped = 0
        for item in held:
            # Stream chunks arrive whole, so ``mark`` always falls between two.
            if isinstance(item, LiveOutput) and (seed is None or skipped < mark):
                skipped += len(item.data)
                continue
            self._items.put_nowait(item)

    async def _follow_output(self, terminal: LiveTerminal) -> None:
        loop = asyncio.get_running_loop()
        stream = open_terminal_stream(
            terminal.control, self.address.session_id, self.address.block_id
        )
        seeding = False
        try:
            async with contextlib.aclosing(stream):
                async for item in stream:
                    if not seeding:
                        # The first item follows the snapshot: from here bytes are live.
                        seeding = True
                        self._output_at = loop.time()
                        self._spawn(self._seed(terminal), "rex-view-seed")
                    match item:
                        case Output(data=data):
                            self._stream_bytes += len(data)
                            self._output_at = loop.time()
                            self._deliver(LiveOutput(data))
                        case Resize(columns=columns, rows=rows, owner=owner):
                            self._deliver(SizeChanged(columns, rows, owner))
                        case ChildExited():
                            self._finish(ViewEnd.PROGRAM_EXITED)
                            return
                        case BlockClosed():
                            self._finish(ViewEnd.TERMINAL_GONE)
                            return
                        case _:
                            # A theme or unknown message, or a stream the server ended
                            # or refused to resume, which the probe below explains.
                            pass
        except RexError as error:
            _logger.info("Rex terminal %s stream ended: %r", self.address.block_id, error)
        finally:
            if not seeding:
                self._join(None, 0)
        self._finish(await self._probe_end())

    async def _seed(self, terminal: LiveTerminal) -> None:
        try:
            async with asyncio.timeout(_CALL_TIMEOUT_S * _SEED_READS):
                seed, mark = await self._read_seed(terminal)
        except RexTerminalGone:
            self._end_unseeded(ViewEnd.TERMINAL_GONE)
            return
        except (RexError, TimeoutError) as error:
            _logger.info("Rex terminal %s seed failed: %r", self.address.block_id, error)
            self._end_unseeded(await self._probe_end())
            return
        self._join(seed, mark)
        try:
            release_start_gate(self.address)
        except OSError as error:
            _logger.warning("Rex terminal %s start gate: %r", self.address.block_id, error)

    async def _read_seed(self, terminal: LiveTerminal) -> tuple[Seed, int]:
        """The seed and how many held stream bytes it already shows."""
        loop = asyncio.get_running_loop()
        reads = 0
        while True:
            reads += 1
            deadline = loop.time() + _QUIET_WAIT_S
            while (wait := min(self._output_at + _QUIET_S, deadline) - loop.time()) > 0:
                await asyncio.sleep(wait)
            mark = self._stream_bytes
            data = _SEED_PREFIX + (await terminal.redraw()).encode()
            after_read = self._stream_bytes
            # Let bytes the terminal produced before the read finish arriving.
            await asyncio.sleep(_QUIET_S)
            if self._stream_bytes == mark:
                return Seed(data, reads, exact=True), mark
            if reads == _SEED_READS:
                return Seed(data, reads, exact=False), after_read

    async def _follow_events(
        self, terminal: LiveTerminal, subscription: EventSubscription
    ) -> None:
        with subscription:
            try:
                async for event in subscription:
                    if (
                        isinstance(event, BlockEvent)
                        and event.block_id == self.address.block_id
                        and event.name == "clipboard_written"
                    ):
                        await self._deliver_copy(terminal, event.payload)
            except RexError as error:
                # The stream reports how the view ends.
                _logger.debug("Rex terminal %s events ended: %r", self.address.block_id, error)

    async def _deliver_copy(self, terminal: LiveTerminal, payload: object) -> None:
        try:
            text = await self._copied_text(terminal, payload)
        except (RexError, TimeoutError) as error:
            _logger.info("Rex terminal %s copy unread: %r", self.address.block_id, error)
            return
        if text:
            self._deliver(ClipboardCopied(text))

    async def _copied_text(self, terminal: LiveTerminal, payload: object) -> str | None:
        if not isinstance(payload, dict):
            return None
        text = payload.get("text")
        if isinstance(text, str):
            return text if len(text.encode()) <= MAX_CLIPBOARD_BYTES else None
        # A copy too large for the event is read in parts.
        copy_id, size = payload.get("id"), payload.get("bytes")
        if not isinstance(copy_id, int) or not isinstance(size, int) or copy_id <= 0:
            return None
        if not 0 < size <= MAX_CLIPBOARD_BYTES:
            return None
        async with asyncio.timeout(_CALL_TIMEOUT_S):
            return await terminal.clipboard_text(copy_id, max_bytes=MAX_CLIPBOARD_BYTES)

    async def _probe_end(self) -> ViewEnd:
        """Why a stream ended unexplained: the block lives, its program exited, or it is gone."""
        try:
            process = await asyncio.to_thread(pane_process, self.address)
        except (RexError, TimeoutError, OSError):
            return ViewEnd.TERMINAL_GONE
        return ViewEnd.STREAM_LOST if process.alive else ViewEnd.PROGRAM_EXITED
