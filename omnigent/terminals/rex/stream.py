"""A terminal's live output stream over a Rex data connection."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from dataclasses import dataclass

from websockets.asyncio.client import ClientConnection, unix_connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake
from websockets.typing import Subprotocol

from omnigent.terminals.rex.control import WIRE_LOGGER, RexConnectionClosed, RexControlConnection
from omnigent.terminals.rex.protocol import (
    TERMINAL_SUBPROTOCOL,
    Reject,
    RejectReason,
    RexProtocolError,
    StreamItem,
    TerminalStreamDecoder,
    Welcome,
    build_data_hello,
    build_data_resume,
    parse_data_handshake,
)

_HANDSHAKE_TIMEOUT_S = 10.0
_STREAM_ENDED = 1000
_KEEPALIVE_TIMEOUT = (1001, "keepalive timeout")
_BLOCK_CLOSED = 4000


@dataclass(frozen=True)
class BlockClosed:
    """The block closed, which ends its stream for good."""


@dataclass(frozen=True)
class StreamRejected:
    """The server refused the HELLO or RESUME; a new stream needs a new ticket."""

    reason: RejectReason


@dataclass(frozen=True)
class StreamFinished:
    """The server ended the stream with a normal close."""


StreamEnd = BlockClosed | StreamRejected | StreamFinished


async def open_terminal_stream(
    control: RexControlConnection, session_id: str, block_id: str
) -> AsyncGenerator[StreamItem | StreamEnd, None]:
    """Yield a terminal's output and Rex messages, then a StreamEnd if the server ends it.

    ``control`` must be attached to the session and stay open: the server cancels
    the stream when the client that opened it leaves. Each drop gets one RESUME
    attempt; a failed attempt or any other close raises :class:`RexConnectionClosed`.
    Close the generator (``contextlib.aclosing``) to end the stream early.
    """
    grant = await control.call(
        "data.connect",
        {
            "session_id": session_id,
            "block_id": block_id,
            "data_ref_id": "terminal",
            "subprotocol": TERMINAL_SUBPROTOCOL,
        },
    )
    opened = await _open_data_connection(control.socket_path, build_data_hello(grant["ticket"]))
    if isinstance(opened, Reject):
        yield StreamRejected(opened.reason)
        return
    websocket, welcome = opened
    decoder = TerminalStreamDecoder(welcome.channel_nonce)
    try:
        while True:
            try:
                message = await websocket.recv()
            except ConnectionClosed as closed:
                close = RexConnectionClosed.from_websocket(closed)
            else:
                if isinstance(message, str):
                    raise RexProtocolError("the server sent a text message on a data connection")
                for item in decoder.feed(message):
                    yield item
                continue
            if close.code == _BLOCK_CLOSED:
                yield BlockClosed()
                return
            if close.code == _STREAM_ENDED:
                yield StreamFinished()
                return
            # Only a drop or a missed keepalive leaves the stream waiting for a RESUME.
            if close.code is not None and (close.code, close.reason) != _KEEPALIVE_TIMEOUT:
                raise close
            resume = build_data_resume(welcome.reconnect_token, decoder.bytes_received)
            opened = await _open_data_connection(control.socket_path, resume)
            if isinstance(opened, Reject):
                yield StreamRejected(opened.reason)
                return
            websocket, welcome = opened
            if welcome.channel_nonce != decoder.channel_nonce:
                raise RexProtocolError("a resumed stream changed its channel nonce")
    finally:
        await websocket.close()


async def _open_data_connection(
    socket_path: str, handshake: bytes
) -> tuple[ClientConnection, Welcome] | Reject:
    try:
        async with asyncio.timeout(_HANDSHAKE_TIMEOUT_S):
            websocket = await unix_connect(
                socket_path,
                uri="ws://localhost/api/data",
                subprotocols=[Subprotocol(TERMINAL_SUBPROTOCOL)],
                compression=None,
                logger=WIRE_LOGGER,
            )
    except (OSError, InvalidHandshake) as error:
        raise RexConnectionClosed(None, f"could not open a data connection: {error}") from error
    try:
        async with asyncio.timeout(_HANDSHAKE_TIMEOUT_S):
            await websocket.send(handshake)
            reply = await websocket.recv()
        if isinstance(reply, str):
            raise RexProtocolError("the data handshake reply is not binary")
        parsed = parse_data_handshake(reply)
    except ConnectionClosed as closed:
        raise RexConnectionClosed.from_websocket(closed) from closed
    except TimeoutError as error:
        await websocket.close()
        raise RexConnectionClosed(None, "the data handshake timed out") from error
    except BaseException:
        await websocket.close()
        raise
    if isinstance(parsed, Reject):
        await websocket.close()
        return parsed
    return websocket, parsed
