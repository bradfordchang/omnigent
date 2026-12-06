"""The OSC 7501 status a Rex terminal's program reports, read from Rex instead of a relay.

Rex parses OSC 7501 itself and answers the capability query, so in Rex mode the
program runs as the block's own process, with no relay and no second
pseudo-terminal. :class:`RexProgramStatus` has the relay reader's interface and
keeps the relay's rules: only root reports from the terminal's app set the status,
and a removal of the root record clears it.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from typing import Any, Final

from websockets.exceptions import InvalidHandshake

from omnigent.terminals.program_status import _KINDS, ProgramStatus
from omnigent.terminals.rex.address import RexAddress, RexTerminalGone
from omnigent.terminals.rex.control import EventSubscription, RexControlConnection
from omnigent.terminals.rex.protocol import BlockEvent, Event, RexError, ServerEvent, SessionEvent
from omnigent.terminals.rex.terminal import attach_live

_logger = logging.getLogger(__name__)

_OPEN_TIMEOUT_S: Final = 10.0
# The wait before each new connection doubles from the first to the last, and starts
# over once a connection has followed events for the last.
_FIRST_RETRY_S: Final = 0.25
_LAST_RETRY_S: Final = 10.0
# After these the terminal may still run. RexTerminalGone is a RexError too, so the
# follower catches it first.
_CONNECTION_LOST: Final = (OSError, TimeoutError, InvalidHandshake, RexError)
_REPORTED_STATES: Final = frozenset({"idle", "working", "done", "blocked", "error"})


class RexProgramStatus:
    """One Rex terminal's program status, kept current from the block's events.

    A daemon thread follows the terminal from :meth:`start` until the program
    exits, the terminal is gone or its server is another run; both properties
    then read None. A lost connection is replaced, with backoff, for as long as
    that takes, and the new one reads the status again. Meanwhile both
    properties keep their last values: the program still runs as far as anyone
    knows, and a None status would hand the session to the fallback source.

    :param address: The terminal.
    :param app: The app whose root reports count, e.g. ``"claude-code"``.
    """

    def __init__(self, address: RexAddress, app: str) -> None:
        self._address = address
        self._app = app
        self._status: ProgramStatus | None = None
        self._pid: int | None = None
        self._thread = threading.Thread(
            target=self._run, name=f"rex-program-status-{address.block_id}", daemon=True
        )

    @property
    def status(self) -> ProgramStatus | None:
        """The app's current root report, or None before one and once the program exited."""
        return self._status

    @property
    def child_pid(self) -> int | None:
        """The program's pid while it runs; with no relay it is the block's own process."""
        return self._pid

    def start(self) -> None:
        """Start following the terminal's events."""
        self._thread.start()

    def _run(self) -> None:
        asyncio.run(self._follow())

    async def _follow(self) -> None:
        delay = _FIRST_RETRY_S
        try:
            while True:
                following_since: float | None = None
                try:
                    async with self._connected() as events:
                        if events is None:
                            return
                        following_since = time.monotonic()
                        async for event in events:
                            if self._ends(event):
                                return
                            self._apply(event)
                except RexTerminalGone as error:
                    _logger.info("Rex terminal %s status ended: %r", self._address.block_id, error)
                    return
                except _CONNECTION_LOST as error:
                    stayed_open = (
                        following_since is not None
                        and time.monotonic() - following_since >= _LAST_RETRY_S
                    )
                    if stayed_open:
                        delay = _FIRST_RETRY_S
                    # Once per outage, not on every attempt.
                    if delay == _FIRST_RETRY_S:
                        _logger.warning(
                            "Rex terminal %s status connection lost; reconnecting: %r",
                            self._address.block_id,
                            error,
                        )
                await asyncio.sleep(delay)
                delay = min(delay * 2, _LAST_RETRY_S)
        finally:
            self._status = None
            self._pid = None

    @contextlib.asynccontextmanager
    async def _connected(self) -> AsyncIterator[EventSubscription | None]:
        """A new connection that has read the status: its events, or None once the program exited.

        Raises RexTerminalGone when the terminal or its server run is gone, and
        one of ``_CONNECTION_LOST`` when the connection fails or drops.
        """
        async with asyncio.timeout(_OPEN_TIMEOUT_S):
            control = await RexControlConnection.connect(self._address.endpoint)
        async with control:
            # Subscribe before attaching, so no report after the attach is missed.
            with control.subscribe() as events:
                async with asyncio.timeout(_OPEN_TIMEOUT_S):
                    terminal = await attach_live(control, self._address)
                    pid = await terminal.program_pid()
                    if pid is not None:
                        self._pid = pid
                        self._read_records(await terminal.program_status_records())
                yield None if pid is None else events

    def _read_records(self, records: Sequence[Mapping[str, Any]]) -> None:
        root = next((record for record in records if not record.get("id")), None)
        if root is None:
            # Never reported, or cleared while the follower was away.
            self._status = None
        else:
            self._apply_record(root)

    def _apply_record(self, record: Mapping[str, Any]) -> None:
        # As in the relay, child records and other apps' reports leave the status as it was.
        state = record.get("state")
        if record.get("id") or record.get("app") != self._app:
            return
        if not isinstance(state, str) or state not in _REPORTED_STATES:
            return
        kind = record.get("kind") if state == "blocked" else None
        self._status = ProgramStatus(
            state=state,
            app=self._app,
            kind=kind if kind in _KINDS else None,
            message=record.get("msg"),
        )

    def _apply(self, event: Event) -> None:
        if not isinstance(event, BlockEvent) or event.block_id != self._address.block_id:
            return
        payload = event.payload if isinstance(event.payload, dict) else {}
        record = payload.get("record")
        if event.name == "program_status_changed" and isinstance(record, dict):
            self._apply_record(record)
        elif event.name == "program_status_removed" and "" in (payload.get("ids") or ()):
            self._status = None

    def _ends(self, event: Event) -> bool:
        payload = event.payload if isinstance(event.payload, dict) else {}
        match event:
            case BlockEvent(name="child_exited"):
                return event.block_id == self._address.block_id
            case SessionEvent(name="block_closed"):
                return payload.get("block_id") == self._address.block_id
            case ServerEvent(name="session_destroyed"):
                return payload.get("session_id") == self._address.session_id
        return False
