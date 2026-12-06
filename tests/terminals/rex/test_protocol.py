"""Rex protocol codecs against the byte layouts and envelopes in the server's reference."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from omnigent.terminals.rex.protocol import (
    API_REVISION,
    BlockEvent,
    ChildExited,
    ControlWelcome,
    Output,
    Reject,
    RejectReason,
    Resize,
    Response,
    RexApiError,
    RexProtocolError,
    ServerEvent,
    SessionEvent,
    StreamItem,
    TerminalStreamDecoder,
    Theme,
    UnknownMessage,
    Welcome,
    build_control_hello,
    build_data_hello,
    build_data_resume,
    build_request,
    parse_control_message,
    parse_data_handshake,
    parse_unix_endpoint,
    parse_welcome,
)

# A real stream from a throwaway server: a 40x6 terminal running a short sh script
# that reads "hi", prints a rex1 look-alike with nonce 1, is resized and re-themed,
# then exits 3. FIXTURE_NONCE is the channel nonce from that connection's WELCOME.
FIXTURE = (Path(__file__).parent / "data" / "terminal_stream.bin").read_bytes()
FIXTURE_NONCE = 14922472979779022424
FIXTURE_ITEMS = [
    Resize(columns=40, rows=6, cell_width_px=8, cell_height_px=16, owner=None),
    Output(b'hi\r\ngot:hi\r\n\x1b_rex1;1;{"type":"child_exited","exit_code":9}\x1b\\after\r\n'),
    Resize(columns=50, rows=8, cell_width_px=8, cell_height_px=16, owner=None),
    Theme(
        foreground="#d6deeb",
        background="#011627",
        cursor=None,
        palette=((1, "#ef5350"),),
        scheme="dark",
    ),
    Output(b"\r\n"),
    ChildExited(exit_code=3),
]

TOKEN = bytes(range(16))


def rex_message(nonce: int, message: dict[str, object]) -> bytes:
    return b"\x1b_rex1;%d;" % nonce + json.dumps(message).encode() + b"\x1b\\"


def merge_outputs(items: list[StreamItem]) -> list[StreamItem]:
    merged: list[StreamItem] = []
    for item in items:
        if isinstance(item, Output) and merged and isinstance(merged[-1], Output):
            merged[-1] = Output(merged[-1].data + item.data)
        else:
            merged.append(item)
    return merged


def live_decoder(nonce: int = 7) -> TerminalStreamDecoder:
    decoder = TerminalStreamDecoder(nonce)
    assert decoder.feed(b"snapshot" + rex_message(nonce, {"type": "child_exited", "exit_code": 0}))
    return decoder


# Data connection handshake


def test_hello_is_type_byte_then_the_decoded_ticket() -> None:
    assert build_data_hello("AAECAwQFBgcICQoLDA0ODw") == b"\x01" + TOKEN


@pytest.mark.parametrize("ticket", ["AAECAwQFBgcICQoLDA0O", "not*base64url*at*all!"])
def test_hello_refuses_a_ticket_that_is_not_16_bytes(ticket: str) -> None:
    with pytest.raises(ValueError):
        build_data_hello(ticket)


def test_resume_is_type_byte_token_and_little_endian_byte_count() -> None:
    resume = build_data_resume(TOKEN, 0x0102030405060708)

    assert resume == b"\x02" + TOKEN + bytes([8, 7, 6, 5, 4, 3, 2, 1])


def test_welcome_layout_parses_and_keeps_the_token_out_of_repr() -> None:
    nonce = 0xFEDCBA9876543210
    message = b"\x81" + TOKEN + b"\x00\x00\x00" + (60_000).to_bytes(4, "little")
    message += nonce.to_bytes(8, "little")

    welcome = parse_data_handshake(message)

    assert welcome == Welcome(reconnect_token=TOKEN, keep_alive_ms=60_000, channel_nonce=nonce)
    assert "reconnect_token" not in repr(welcome)


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        (0x01, RejectReason.INVALID_TICKET),
        (0x02, RejectReason.ALREADY_CONNECTED),
        (0x03, RejectReason.STREAM_UNAVAILABLE),
        (0x04, RejectReason.LIMIT_REACHED),
        (0x05, RejectReason.MALFORMED),
        (0x06, RejectReason.SERVER_FAILED),
        (0x07, RejectReason.WRONG_SUBPROTOCOL),
        (0x2A, RejectReason.UNKNOWN),
    ],
)
def test_reject_maps_each_reason_byte(code: int, reason: RejectReason) -> None:
    assert parse_data_handshake(bytes([0x82, code])) == Reject(reason)


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"\x81" + bytes(30),
        b"\x81" + TOKEN + bytes(15),
        b"\x82",
        b"\x01" + TOKEN,
    ],
    ids=["empty", "short-welcome", "zero-nonce", "short-reject", "hello-echo"],
)
def test_malformed_handshake_replies_are_protocol_errors(message: bytes) -> None:
    with pytest.raises(RexProtocolError):
        parse_data_handshake(message)


# Terminal stream


def test_captured_stream_drops_the_snapshot_and_lifts_rex_messages() -> None:
    assert TerminalStreamDecoder(FIXTURE_NONCE).feed(FIXTURE) == FIXTURE_ITEMS


def test_captured_stream_decodes_the_same_when_split_at_any_offset() -> None:
    for offset in range(len(FIXTURE) + 1):
        decoder = TerminalStreamDecoder(FIXTURE_NONCE)
        items = decoder.feed(FIXTURE[:offset]) + decoder.feed(FIXTURE[offset:])
        assert merge_outputs(items) == FIXTURE_ITEMS, f"split at {offset}"


def test_captured_stream_decodes_the_same_one_byte_at_a_time() -> None:
    decoder = TerminalStreamDecoder(FIXTURE_NONCE)
    items = [
        item for index in range(len(FIXTURE)) for item in decoder.feed(FIXTURE[index : index + 1])
    ]

    assert merge_outputs(items) == FIXTURE_ITEMS


def test_bytes_received_counts_every_byte_fed_including_held_and_snapshot_bytes() -> None:
    decoder = TerminalStreamDecoder(FIXTURE_NONCE)
    snapshot_end = FIXTURE.index(b"\x1b_rex1;%d;" % FIXTURE_NONCE) + 3

    assert decoder.feed(FIXTURE[:snapshot_end]) == []
    assert decoder.bytes_received == snapshot_end
    decoder.feed(FIXTURE[snapshot_end:])
    assert decoder.bytes_received == len(FIXTURE)


def test_look_alike_with_another_nonce_passes_through_unchanged() -> None:
    decoder = live_decoder(nonce=7)
    look_alike = rex_message(77, {"type": "resize", "cols": 1, "rows": 1})

    assert decoder.feed(b"a" + look_alike + b"b") == [Output(b"a" + look_alike + b"b")]


def test_look_alike_inside_the_snapshot_does_not_end_it() -> None:
    decoder = TerminalStreamDecoder(7)

    assert (
        decoder.feed(b"GHOSTSNP" + rex_message(8, {"type": "child_exited", "exit_code": 1})) == []
    )
    assert decoder.feed(rex_message(7, {"type": "child_exited", "exit_code": 2}) + b"x") == [
        ChildExited(exit_code=2),
        Output(b"x"),
    ]


def test_output_is_released_at_once_unless_its_tail_could_start_a_rex_message() -> None:
    decoder = live_decoder(nonce=7)

    assert decoder.feed(b"plain text") == [Output(b"plain text")]
    assert decoder.feed(b"line\x1b_rex1;") == [Output(b"line")]
    assert decoder.feed(b"8") == [Output(b"\x1b_rex1;8")]
    assert decoder.feed(b"\x1b[0m\x1b") == [Output(b"\x1b[0m")]
    assert decoder.feed(b"[1m") == [Output(b"\x1b[1m")]


def test_unknown_message_type_is_lifted_out_with_its_payload() -> None:
    decoder = live_decoder(nonce=7)

    items = decoder.feed(rex_message(7, {"type": "future_thing", "level": 3}))

    assert items == [
        UnknownMessage(type="future_thing", payload={"type": "future_thing", "level": 3})
    ]


@pytest.mark.parametrize(
    "payload",
    [b"not json", b"[1, 2]", b'{"type": 5}', b'{"type": "resize", "cols": 80}'],
    ids=["not-json", "array", "non-string-type", "resize-missing-rows"],
)
def test_malformed_rex_message_is_a_protocol_error(payload: bytes) -> None:
    decoder = live_decoder(nonce=7)

    with pytest.raises(RexProtocolError):
        decoder.feed(b"\x1b_rex1;7;" + payload + b"\x1b\\")


# Control connection envelopes


def test_hello_names_the_client_and_its_api_revision() -> None:
    hello = json.loads(build_control_hello(name="tool", version="1.2.3"))

    assert hello == {
        "type": "hello",
        "api_revision": API_REVISION,
        "api_min_revision": API_REVISION,
        "client": {"kind": "agent", "name": "tool", "version": "1.2.3"},
    }


def test_hello_refuses_to_reach_512_bytes() -> None:
    with pytest.raises(ValueError):
        build_control_hello(name="n" * 500, version="1")


def test_request_carries_id_method_and_payload_only_when_given() -> None:
    assert json.loads(build_request("7", "session.create", {"label": "work"})) == {
        "type": "request",
        "id": "7",
        "method": "session.create",
        "payload": {"label": "work"},
    }
    assert "payload" not in json.loads(build_request("8", "session.list"))


def test_welcome_parses_client_limits_and_revision() -> None:
    welcome = parse_welcome(
        json.dumps(
            {
                "type": "welcome",
                "protocol": "rex.control.v1",
                "limits": {"max_message_bytes": 1048576},
                "client": {"id": "client:a", "reconnect_token": "secret"},
                "api_revision": 31,
                "extra": "ignored",
            }
        )
    )

    assert welcome == ControlWelcome(
        client_id="client:a", max_message_bytes=1048576, api_revision=31, features=()
    )


@pytest.mark.parametrize(
    "message",
    [
        {"type": "welcome", "protocol": "rex.control.v2", "limits": {"max_message_bytes": 1}},
        {"type": "response", "id": "1", "seq": 0},
        {"type": "welcome", "protocol": "rex.control.v1"},
    ],
    ids=["other-protocol", "not-a-welcome", "no-limits"],
)
def test_anything_but_a_control_welcome_is_a_protocol_error(message: dict[str, object]) -> None:
    with pytest.raises(RexProtocolError):
        parse_welcome(json.dumps(message))


def test_successful_response_carries_its_result() -> None:
    message = {"type": "response", "id": "1", "seq": 4, "payload": {"session_id": "session:a"}}

    assert parse_control_message(json.dumps(message)) == Response(
        request_id="1", seq=4, result={"session_id": "session:a"}
    )


def test_failed_response_maps_to_rex_api_error() -> None:
    message = {
        "type": "response",
        "id": "2",
        "seq": 0,
        "error": {"code": "not_found", "message": "block not found", "status": 404},
    }

    response = parse_control_message(json.dumps(message))

    assert isinstance(response, Response)
    assert isinstance(response.result, RexApiError)
    assert (response.result.code, response.result.status, response.result.message) == (
        "not_found",
        404,
        "block not found",
    )


def test_events_parse_by_where_they_happened() -> None:
    server = {"type": "session_destroyed", "payload": {"session_id": "session:a"}}
    session = {
        "type": "session_event",
        "payload": {
            "session_id": "session:a",
            "event": {"type": "block_created", "payload": {"block_id": "block:b"}},
        },
    }
    block = {
        "type": "session_event",
        "payload": {
            "session_id": "session:a",
            "event": {
                "type": "block_event",
                "payload": {
                    "block_id": "block:b",
                    "creator_name": "com.superlogical.terminal",
                    "name": "child_exited",
                    "payload": {"exit_code": 5},
                },
            },
        },
    }

    parsed = [
        parse_control_message(json.dumps({"type": "event", "seq": seq, "payload": payload}))
        for seq, payload in enumerate([server, session, block], start=1)
    ]

    assert parsed == [
        ServerEvent(seq=1, name="session_destroyed", payload={"session_id": "session:a"}),
        SessionEvent(
            seq=2, session_id="session:a", name="block_created", payload={"block_id": "block:b"}
        ),
        BlockEvent(
            seq=3,
            session_id="session:a",
            block_id="block:b",
            creator_name="com.superlogical.terminal",
            name="child_exited",
            payload={"exit_code": 5},
        ),
    ]


def test_control_message_of_unknown_type_is_skipped() -> None:
    assert parse_control_message(json.dumps({"type": "something_new", "x": 1})) is None


@pytest.mark.parametrize("text", ["not json", "[]", '{"type": "event", "seq": 1}'])
def test_malformed_control_message_is_a_protocol_error(text: str) -> None:
    with pytest.raises(RexProtocolError):
        parse_control_message(text)


# Endpoints


@pytest.mark.parametrize(
    ("endpoint", "path"),
    [
        ("unix:///tmp/rex/s.sock", "/tmp/rex/s.sock"),
        (
            "unix:///Users/x/Library/Application%20Support/rex/server.sock",
            "/Users/x/Library/Application Support/rex/server.sock",
        ),
    ],
)
def test_unix_endpoint_yields_the_decoded_socket_path(endpoint: str, path: str) -> None:
    assert parse_unix_endpoint(endpoint) == path


@pytest.mark.parametrize(
    "endpoint",
    ["/tmp/s.sock", "unix://tmp/s.sock", "http://127.0.0.1:7297", "unix:///tmp/s.sock?x=1"],
)
def test_anything_but_an_absolute_unix_endpoint_is_refused(endpoint: str) -> None:
    with pytest.raises(ValueError):
        parse_unix_endpoint(endpoint)
