"""Pure codecs for the Rex server protocol, with no I/O.

The control connection carries JSON envelopes (hello, welcome, request,
response, event). A data connection opens with a fixed-layout binary
handshake (HELLO or RESUME, answered by WELCOME or REJECT) and then carries a
terminal stream: a binary snapshot, then program output with Rex's own
``ESC _ rex1;<nonce>;<json> ESC \\`` messages placed inline.
"""

from __future__ import annotations

import base64
import binascii
import enum
import json
import struct
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

CONTROL_SUBPROTOCOL = "rex.control.v1"
TERMINAL_SUBPROTOCOL = "rex.data.terminal.v1"
# The control API revision whose message shapes this module parses. Older servers
# refuse the hello with close code 1008, which names the side to update.
API_REVISION = 31
_MAX_HELLO_BYTES = 512

_TICKET_BYTES = 16
_TOKEN_BYTES = 16
_HELLO = 0x01
_RESUME = 0x02
_WELCOME = 0x81
_REJECT = 0x82
_WELCOME_LAYOUT = struct.Struct("<B16s3xIQ")

_STRING_TERMINATOR = b"\x1b\\"

JsonObject = dict[str, Any]


class RexError(Exception):
    """Base class for every error this client raises."""


class RexProtocolError(RexError):
    """The server sent something the protocol does not allow."""


class RexApiError(RexError):
    """A request failed; branch on ``code``, or on ``status`` for an unknown code."""

    def __init__(self, code: str, status: int, message: str) -> None:
        super().__init__(f"{code} ({status}): {message}")
        self.code = code
        self.status = status
        self.message = message


def parse_unix_endpoint(endpoint: str) -> str:
    """Return the socket path of a ``unix:///path`` endpoint, percent-decoded."""
    parts = urllib.parse.urlsplit(endpoint)
    if (
        parts.scheme != "unix"
        or parts.netloc
        or parts.query
        or parts.fragment
        or not parts.path.startswith("/")
    ):
        raise ValueError(f"expected a unix:///absolute/path endpoint, got {endpoint!r}")
    return urllib.parse.unquote(parts.path)


# Data connection handshake


class RejectReason(enum.IntEnum):
    """Why the server refused a HELLO or RESUME."""

    UNKNOWN = 0x00
    INVALID_TICKET = 0x01
    ALREADY_CONNECTED = 0x02
    STREAM_UNAVAILABLE = 0x03
    LIMIT_REACHED = 0x04
    MALFORMED = 0x05
    SERVER_FAILED = 0x06
    WRONG_SUBPROTOCOL = 0x07


@dataclass(frozen=True)
class Welcome:
    """The server accepted the handshake; stream bytes follow."""

    reconnect_token: bytes = field(repr=False)
    # How long the server keeps the stream waiting for a RESUME after a drop.
    keep_alive_ms: int
    channel_nonce: int


@dataclass(frozen=True)
class Reject:
    """The server refused the handshake and closes the connection."""

    reason: RejectReason


def build_data_hello(ticket: str) -> bytes:
    """Build a HELLO from the base64url ticket that ``data.connect`` returned."""
    try:
        raw = base64.urlsafe_b64decode(ticket + "=" * (-len(ticket) % 4))
    except (binascii.Error, ValueError) as error:
        raise ValueError("ticket is not base64url") from error
    if len(raw) != _TICKET_BYTES:
        raise ValueError(f"ticket decodes to {len(raw)} bytes, expected {_TICKET_BYTES}")
    return bytes([_HELLO]) + raw


def build_data_resume(reconnect_token: bytes, bytes_received: int) -> bytes:
    """Build a RESUME that continues a stream after ``bytes_received`` stream bytes."""
    if len(reconnect_token) != _TOKEN_BYTES:
        raise ValueError(f"reconnect token must be {_TOKEN_BYTES} bytes")
    return bytes([_RESUME]) + reconnect_token + struct.pack("<Q", bytes_received)


def parse_data_handshake(message: bytes) -> Welcome | Reject:
    """Parse the server's first data-connection message."""
    if len(message) == _WELCOME_LAYOUT.size and message[0] == _WELCOME:
        _, token, keep_alive_ms, nonce = _WELCOME_LAYOUT.unpack(message)
        if nonce == 0:
            raise RexProtocolError("WELCOME carries a zero channel nonce")
        return Welcome(reconnect_token=token, keep_alive_ms=keep_alive_ms, channel_nonce=nonce)
    if len(message) >= 2 and message[0] == _REJECT:
        try:
            return Reject(RejectReason(message[1]))
        except ValueError:
            return Reject(RejectReason.UNKNOWN)
    raise RexProtocolError(f"unexpected data handshake reply of {len(message)} bytes")


# Terminal stream


@dataclass(frozen=True)
class Output:
    """Bytes the terminal's program wrote, passed through unchanged."""

    data: bytes


@dataclass(frozen=True)
class Resize:
    """The terminal's size; cell sizes are 0 when unknown, owner is a client ID."""

    columns: int
    rows: int
    cell_width_px: int
    cell_height_px: int
    owner: str | None


@dataclass(frozen=True)
class Theme:
    """The terminal's default colors as ``#RRGGBB``; None means the built-in color."""

    foreground: str | None
    background: str | None
    cursor: str | None
    # (palette index, color) changes to the 256-color palette.
    palette: tuple[tuple[int, str], ...]
    scheme: str | None


@dataclass(frozen=True)
class ChildExited:
    """The terminal's program exited; no more program output follows."""

    exit_code: int


@dataclass(frozen=True)
class UnknownMessage:
    """A Rex message of a type this client does not know, for a newer server."""

    type: str
    payload: JsonObject


StreamItem = Output | Resize | Theme | ChildExited | UnknownMessage


class _Phase(enum.Enum):
    SNAPSHOT = enum.auto()
    LIVE = enum.auto()


class TerminalStreamDecoder:
    """Split a terminal stream into program output and Rex's own messages.

    The opening snapshot is discarded: everything before the first Rex message
    that carries ``channel_nonce``. After it, program bytes pass through as
    :class:`Output`, including ``rex1`` look-alikes whose nonce differs. Only a
    suffix that could still become a Rex message is held back between chunks.
    """

    def __init__(self, channel_nonce: int) -> None:
        self.channel_nonce = channel_nonce
        # Every stream byte fed so far, which is the count a RESUME needs.
        self.bytes_received = 0
        self._marker = b"\x1b_rex1;%d;" % channel_nonce
        self._phase = _Phase.SNAPSHOT
        self._held = b""

    def feed(self, chunk: bytes) -> list[StreamItem]:
        """Decode the next stream bytes; adjacent calls may each yield an Output."""
        self.bytes_received += len(chunk)
        buffer = self._held + chunk
        items: list[StreamItem] = []
        position = 0
        while True:
            start = buffer.find(self._marker, position)
            if start == -1:
                hold_from = self._partial_marker_start(buffer, position)
                break
            end = buffer.find(_STRING_TERMINATOR, start + len(self._marker))
            if end == -1:
                hold_from = start
                break
            self._pass_through(items, buffer[position:start])
            items.append(_parse_rex_message(buffer[start + len(self._marker) : end]))
            self._phase = _Phase.LIVE
            position = end + len(_STRING_TERMINATOR)
        self._pass_through(items, buffer[position:hold_from])
        self._held = buffer[hold_from:]
        return items

    def _pass_through(self, items: list[StreamItem], data: bytes) -> None:
        if data and self._phase is _Phase.LIVE:
            items.append(Output(data))

    def _partial_marker_start(self, buffer: bytes, floor: int) -> int:
        # The marker holds ESC only at its start, so the last ESC in the tail is
        # the one place a partial marker can begin.
        escape = buffer.rfind(b"\x1b", max(floor, len(buffer) - len(self._marker) + 1))
        if escape != -1 and self._marker.startswith(buffer[escape:]):
            return escape
        return len(buffer)


def _parse_rex_message(raw: bytes) -> StreamItem:
    try:
        message = json.loads(raw)
        kind = message["type"]
        match kind:
            case "resize":
                return Resize(
                    columns=message["cols"],
                    rows=message["rows"],
                    cell_width_px=message.get("cell_width_px", 0),
                    cell_height_px=message.get("cell_height_px", 0),
                    owner=message.get("owner"),
                )
            case "theme":
                return Theme(
                    foreground=_color(message.get("foreground")),
                    background=_color(message.get("background")),
                    cursor=_color(message.get("cursor")),
                    palette=tuple(_palette_entry(entry) for entry in message.get("palette") or ()),
                    scheme=message.get("scheme") or None,
                )
            case "child_exited":
                return ChildExited(exit_code=message["exit_code"])
            case str():
                return UnknownMessage(type=kind, payload=message)
    except (ValueError, KeyError, TypeError) as error:
        raise RexProtocolError(f"malformed Rex stream message: {raw[:200]!r}") from error
    raise RexProtocolError(f"Rex stream message without a string type: {raw[:200]!r}")


def _color(value: str | None) -> str | None:
    if not value:
        return None
    return value if value.startswith("#") else f"#{value}"


def _palette_entry(entry: str) -> tuple[int, str]:
    index, color = entry.split("=", 1)
    return int(index), f"#{color.removeprefix('#')}"


# Control connection envelopes


@dataclass(frozen=True)
class ControlWelcome:
    """The server's first control message."""

    client_id: str | None
    max_message_bytes: int
    api_revision: int
    features: tuple[str, ...]


@dataclass(frozen=True)
class Response:
    """The answer to the request with ``request_id``.

    ``seq`` is the last event the server had queued before it started the
    request, so events with a higher seq apply on top of the result.
    """

    request_id: str
    seq: int
    result: JsonObject | RexApiError


@dataclass(frozen=True)
class ServerEvent:
    """An event that concerns the whole server or account."""

    seq: int
    name: str
    payload: Any


@dataclass(frozen=True)
class SessionEvent:
    """An event that happened in one session."""

    seq: int
    session_id: str
    name: str
    payload: Any


@dataclass(frozen=True)
class BlockEvent:
    """An event one block sent, such as a terminal's ``child_exited``."""

    seq: int
    session_id: str
    block_id: str
    creator_name: str | None
    name: str
    payload: Any


Event = ServerEvent | SessionEvent | BlockEvent


def build_control_hello(*, name: str, version: str, kind: str = "agent") -> str:
    """Build the hello that must open every control connection."""
    hello = json.dumps(
        {
            "type": "hello",
            "api_revision": API_REVISION,
            "api_min_revision": API_REVISION,
            "client": {"kind": kind, "name": name, "version": version},
        }
    )
    if len(hello.encode()) >= _MAX_HELLO_BYTES:
        raise ValueError(f"hello must stay under {_MAX_HELLO_BYTES} bytes")
    return hello


def build_request(request_id: str, method: str, payload: Mapping[str, Any] | None = None) -> str:
    """Build a request envelope; leave ``payload`` out for a method without arguments."""
    request: JsonObject = {"type": "request", "id": request_id, "method": method}
    if payload is not None:
        request["payload"] = dict(payload)
    return json.dumps(request)


def parse_welcome(text: str) -> ControlWelcome:
    """Parse the welcome, raising unless it is one for ``rex.control.v1``."""
    message = _json_object(text)
    if message.get("type") != "welcome" or message.get("protocol") != CONTROL_SUBPROTOCOL:
        raise RexProtocolError(f"expected a {CONTROL_SUBPROTOCOL} welcome, got {text[:200]!r}")
    try:
        client = message.get("client") or {}
        return ControlWelcome(
            client_id=client.get("id"),
            max_message_bytes=message["limits"]["max_message_bytes"],
            api_revision=message.get("api_revision", 0),
            features=tuple(message.get("features") or ()),
        )
    except (KeyError, TypeError) as error:
        raise RexProtocolError(f"malformed welcome: {text[:200]!r}") from error


def parse_control_message(text: str) -> Response | Event | None:
    """Parse a message after the welcome; None for a type this client skips."""
    message = _json_object(text)
    try:
        match message.get("type"):
            case "response":
                return _parse_response(message)
            case "event":
                return _parse_event(message["seq"], message["payload"])
            case _:
                return None
    except (KeyError, TypeError) as error:
        raise RexProtocolError(f"malformed control message: {text[:200]!r}") from error


def _parse_response(message: JsonObject) -> Response:
    error = message.get("error")
    result: JsonObject | RexApiError
    if error is not None:
        result = RexApiError(error["code"], error["status"], error["message"])
    else:
        result = message.get("payload") or {}
        if not isinstance(result, dict):
            raise TypeError("response payload is not an object")
    return Response(request_id=message["id"], seq=message["seq"], result=result)


def _parse_event(seq: int, event: JsonObject) -> Event:
    if event["type"] != "session_event":
        return ServerEvent(seq=seq, name=event["type"], payload=event.get("payload"))
    session_id = event["payload"]["session_id"]
    inner = event["payload"]["event"]
    if inner["type"] != "block_event":
        return SessionEvent(
            seq=seq, session_id=session_id, name=inner["type"], payload=inner.get("payload")
        )
    block = inner["payload"]
    return BlockEvent(
        seq=seq,
        session_id=session_id,
        block_id=block["block_id"],
        creator_name=block.get("creator_name"),
        name=block["name"],
        payload=block.get("payload"),
    )


def _json_object(text: str) -> JsonObject:
    try:
        message = json.loads(text)
    except ValueError as error:
        raise RexProtocolError(f"control message is not JSON: {text[:200]!r}") from error
    if not isinstance(message, dict):
        raise RexProtocolError(f"control message is not an object: {text[:200]!r}")
    return message
