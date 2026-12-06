"""Asyncio client for the Rex control connection over a Unix socket."""

from __future__ import annotations

import asyncio
import concurrent.futures
import itertools
import logging
from collections.abc import Callable, Coroutine, Mapping
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self

from websockets.asyncio.client import ClientConnection, unix_connect
from websockets.exceptions import ConnectionClosed
from websockets.typing import Subprotocol

from omnigent.terminals.rex.protocol import (
    CONTROL_SUBPROTOCOL,
    ControlWelcome,
    Event,
    JsonObject,
    Response,
    RexError,
    RexProtocolError,
    build_control_hello,
    build_request,
    parse_control_message,
    parse_unix_endpoint,
    parse_welcome,
)
from omnigent.version import VERSION

# websockets logs every frame at DEBUG, typed text and screen contents included, so
# Rex connections log through a logger that never enables DEBUG.
WIRE_LOGGER = logging.getLogger(f"{__name__}.wire")
WIRE_LOGGER.setLevel(logging.INFO)


class RexConnectionClosed(RexError):
    """A connection to the server closed; ``code`` is None when it dropped."""

    def __init__(self, code: int | None, reason: str) -> None:
        detail = f"code {code}" if code is not None else "no close frame"
        super().__init__(f"Rex connection closed ({detail}{f': {reason}' if reason else ''})")
        self.code = code
        self.reason = reason

    @classmethod
    def from_websocket(cls, closed: ConnectionClosed) -> RexConnectionClosed:
        if closed.rcvd is None:
            return cls(None, "")
        return cls(closed.rcvd.code, closed.rcvd.reason)


class RexRequestTooLarge(RexError, ValueError):
    """A request is larger than the server's message limit, so it was not sent."""

    def __init__(self, method: str, size: int, limit: int) -> None:
        super().__init__(f"{method} request of {size} bytes exceeds the {limit}-byte limit")
        self.size = size
        self.limit = limit


@dataclass(frozen=True)
class _End:
    error: RexConnectionClosed | None


class EventSubscription:
    """Every event the connection receives from subscription until close.

    Iterating stops after :meth:`RexControlConnection.close` and raises
    :class:`RexConnectionClosed` when the server closes the connection.
    """

    def __init__(self, unsubscribe: Callable[[EventSubscription], None]) -> None:
        self._unsubscribe = unsubscribe
        self._queue: asyncio.Queue[Event | _End] = asyncio.Queue()

    def _deliver(self, item: Event | _End) -> None:
        self._queue.put_nowait(item)

    def close(self) -> None:
        self._unsubscribe(self)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> Event:
        item = await self._queue.get()
        if not isinstance(item, _End):
            return item
        self._queue.put_nowait(item)
        if item.error is None:
            raise StopAsyncIteration
        raise RexConnectionClosed(item.error.code, item.error.reason)


class RexControlConnection:
    """One control connection, opened with :meth:`connect`: concurrent calls and events."""

    def __init__(self, websocket: ClientConnection, welcome: ControlWelcome, socket_path: str):
        self.socket_path = socket_path
        self.welcome = welcome
        self._websocket = websocket
        self._request_ids = itertools.count(1)
        self._pending: dict[str, asyncio.Future[JsonObject]] = {}
        self._subscriptions: set[EventSubscription] = set()
        self._closing = False
        self._closed: RexConnectionClosed | None = None
        self._reader = asyncio.create_task(self._read_messages())

    @classmethod
    async def connect(
        cls, endpoint: str, *, client_name: str = "omnigent", client_version: str = VERSION
    ) -> Self:
        """Open a connection to a ``unix:///path`` endpoint and complete the hello."""
        socket_path = parse_unix_endpoint(endpoint)
        websocket = await unix_connect(
            socket_path,
            uri="ws://localhost/api/control",
            subprotocols=[Subprotocol(CONTROL_SUBPROTOCOL)],
            compression=None,
            max_size=None,
            logger=WIRE_LOGGER,
        )
        try:
            await websocket.send(build_control_hello(name=client_name, version=client_version))
            message = await websocket.recv()
            if not isinstance(message, str):
                raise RexProtocolError("the welcome is not a text message")
            welcome = parse_welcome(message)
        except ConnectionClosed as closed:
            raise RexConnectionClosed.from_websocket(closed) from closed
        except BaseException:
            await websocket.close()
            raise
        return cls(websocket, welcome, socket_path)

    async def call(self, method: str, payload: Mapping[str, Any] | None = None) -> JsonObject:
        """Call a method and return its result; a failed call raises RexApiError."""
        if self._closed is not None:
            raise RexConnectionClosed(self._closed.code, self._closed.reason)
        request_id = str(next(self._request_ids))
        message = build_request(request_id, method, payload)
        if len(message.encode()) > self.welcome.max_message_bytes:
            raise RexRequestTooLarge(method, len(message.encode()), self.welcome.max_message_bytes)
        future: asyncio.Future[JsonObject] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        try:
            await self._websocket.send(message)
            return await future
        except ConnectionClosed as closed:
            raise RexConnectionClosed.from_websocket(closed) from closed
        except RexError as error:
            error.add_note(f"method: {method}")
            raise
        finally:
            self._pending.pop(request_id, None)

    async def attach(self, session_id: str) -> JsonObject:
        """Attach to a session: receive its events and return its current view."""
        return await self.call("session.attach", {"session_id": session_id})

    async def call_block(
        self,
        session_id: str,
        block_id: str,
        method: str,
        args: Mapping[str, Any] | None = None,
    ) -> JsonObject:
        """Call a block method such as ``com.superlogical.terminal.write``."""
        payload = {"session_id": session_id, "block_id": block_id, "args": dict(args or {})}
        return await self.call(method, payload)

    def subscribe(self) -> EventSubscription:
        """Receive every later event in an unbounded queue; close it when done reading."""
        subscription = EventSubscription(self._subscriptions.discard)
        if self._closed is None:
            self._subscriptions.add(subscription)
        else:
            subscription._deliver(_End(None if self._closing else self._closed))
        return subscription

    async def close(self) -> None:
        """Close the connection; pending calls fail and subscriptions stop."""
        self._closing = True
        await self._websocket.close()
        await self._reader

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()

    async def _read_messages(self) -> None:
        closed = RexConnectionClosed(None, "the reader stopped")
        try:
            while True:
                message = await self._websocket.recv()
                if not isinstance(message, str):
                    raise RexProtocolError("the server sent a binary control message")
                self._dispatch(message)
        except ConnectionClosed as error:
            closed = RexConnectionClosed.from_websocket(error)
        except RexProtocolError as error:
            closed = RexConnectionClosed(1002, str(error))
            await self._websocket.close(1002, "protocol error")
        finally:
            self._finish(closed)

    def _dispatch(self, message: str) -> None:
        parsed = parse_control_message(message)
        if parsed is None:
            return
        if not isinstance(parsed, Response):
            for subscription in self._subscriptions:
                subscription._deliver(parsed)
            return
        future = self._pending.get(parsed.request_id)
        if future is None or future.done():
            return
        if isinstance(parsed.result, RexError):
            future.set_exception(parsed.result)
        else:
            future.set_result(parsed.result)

    def _finish(self, closed: RexConnectionClosed) -> None:
        self._closed = closed
        for future in self._pending.values():
            if not future.done():
                future.set_exception(RexConnectionClosed(closed.code, closed.reason))
        for subscription in self._subscriptions:
            subscription._deliver(_End(None if self._closing else closed))
        self._subscriptions.clear()


def call_sync(
    endpoint: str,
    method: str,
    payload: Mapping[str, Any] | None = None,
    *,
    attach_session_id: str | None = None,
    timeout_s: float = 10.0,
) -> JsonObject:
    """Connect, optionally attach to a session, make one call, and close.

    For plain synchronous callers. When the calling thread already runs an
    event loop, the call runs on a worker thread while that loop waits blocked.
    """

    async def call_once() -> JsonObject:
        async with asyncio.timeout(timeout_s):
            async with await RexControlConnection.connect(endpoint) as control:
                if attach_session_id is not None:
                    await control.attach(attach_session_id)
                return await control.call(method, payload)

    return run_sync(call_once())


def run_sync[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Run a coroutine to completion for a synchronous caller.

    When the calling thread already runs an event loop, the coroutine runs on a
    worker thread while that loop waits blocked.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as worker:
        return worker.submit(asyncio.run, coroutine).result()
