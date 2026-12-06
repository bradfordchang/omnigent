"""The Rex client against a real throwaway Rex server."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest

from omnigent.terminals.rex.control import RexConnectionClosed, RexControlConnection, call_sync
from omnigent.terminals.rex.protocol import (
    BlockEvent,
    ChildExited,
    Output,
    RejectReason,
    Resize,
    RexApiError,
    StreamItem,
    parse_unix_endpoint,
)
from omnigent.terminals.rex.stream import (
    BlockClosed,
    StreamEnd,
    StreamRejected,
    open_terminal_stream,
)
from tests._helpers.rex_server import RexServer

TERMINAL = "com.superlogical.terminal"
Items = list[StreamItem | StreamEnd]


def command_session(
    command: list[str],
    *,
    cwd: str = "/",
    env: dict[str, str] | None = None,
    columns: int = 40,
    rows: int = 6,
) -> dict[str, Any]:
    """A session.create payload whose one block runs ``command`` without a shell."""
    options = {
        "shell": "none",
        "login": False,
        "command": command,
        "cwd": cwd,
        "env": env or {},
        "size": {"columns": columns, "rows": rows},
        "exit": {"on_completion": False},
    }
    block = {"flavor": f"{TERMINAL}.shell", "options": options}
    return {"initial_windows": [{"layout": {"block": block}}]}


async def start_command(
    control: RexControlConnection, command: list[str], **options: Any
) -> tuple[str, str]:
    created = await control.call("session.create", command_session(command, **options))
    session_id = created["session_id"]
    await control.attach(session_id)
    return session_id, created["initial_windows"][0]["block_ids"][0]


def output_of(items: Items) -> bytes:
    return b"".join(item.data for item in items if isinstance(item, Output))


async def read_until(
    stream: AsyncIterator[StreamItem | StreamEnd],
    done: Callable[[Items], bool],
    *,
    timeout_s: float = 10.0,
) -> Items:
    items: Items = []
    async with asyncio.timeout(timeout_s):
        async for item in stream:
            items.append(item)
            if done(items):
                return items
    raise AssertionError(f"the stream ended first: {items}")


async def screen_text(control: RexControlConnection, session_id: str, block_id: str) -> str:
    args = {"format": "text", "trim": True, "unwrap": True}
    result = await control.call_block(session_id, block_id, f"{TERMINAL}.format", args)
    return result["content"]


async def wait_for_screen(
    control: RexControlConnection, session_id: str, block_id: str, expected: str
) -> str:
    screen = ""
    async with asyncio.timeout(10):
        while expected not in screen:
            screen = await screen_text(control, session_id, block_id)
            await asyncio.sleep(0.05)
    return screen


@contextlib.asynccontextmanager
async def socket_proxy(
    target: str, listen: Path
) -> AsyncIterator[list[list[asyncio.StreamWriter]]]:
    """Forward connections to ``target``; each entry holds one connection's two writers."""
    links: list[list[asyncio.StreamWriter]] = []

    async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        writer.close()

    async def forward(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream_reader, upstream_writer = await asyncio.open_unix_connection(target)
        links.append([writer, upstream_writer])
        await asyncio.gather(pipe(reader, upstream_writer), pipe(upstream_reader, writer))

    server = await asyncio.start_unix_server(forward, path=str(listen))
    try:
        yield links
    finally:
        for link in links:
            for writer in link:
                writer.transport.abort()
        server.close()
        await server.wait_closed()


async def test_command_runs_in_its_cwd_with_its_env_and_size_and_reads_typed_text(
    control: RexControlConnection, tmp_path: Path
) -> None:
    script = 'printf "cwd=%s greeting=%s\\n" "$(pwd -P)" "$GREETING"; stty size; exec cat'
    session_id, block_id = await start_command(
        control,
        ["/bin/sh", "-c", script],
        cwd=str(tmp_path),
        env={"GREETING": "hello rex"},
        columns=45,
        rows=7,
    )

    await wait_for_screen(control, session_id, block_id, "7 45")
    await control.call_block(session_id, block_id, f"{TERMINAL}.write", {"data": "typed text\r"})
    screen = await wait_for_screen(control, session_id, block_id, "typed text")

    assert f"cwd={tmp_path.resolve()} greeting=hello rex" in screen.splitlines()
    assert "7 45" in screen.splitlines()


async def test_live_stream_carries_output_resizes_and_the_exit_code(
    control: RexControlConnection,
) -> None:
    session_id, block_id = await start_command(control, ["/bin/sh", "-c", "cat; exit 7"])

    async with contextlib.aclosing(open_terminal_stream(control, session_id, block_id)) as stream:
        first = await anext(stream)
        await control.call_block(
            session_id, block_id, f"{TERMINAL}.write", {"data": "over the stream\r"}
        )
        await read_until(stream, lambda items: b"over the stream" in output_of(items))
        resize = {"columns": 60, "rows": 9}
        await control.call_block(session_id, block_id, f"{TERMINAL}.resize", resize)
        resized = await read_until(stream, lambda items: isinstance(items[-1], Resize))
        await control.call_block(session_id, block_id, f"{TERMINAL}.write", {"data": "\x04"})
        exited = await read_until(stream, lambda items: isinstance(items[-1], ChildExited))

    assert isinstance(first, Resize) and (first.columns, first.rows) == (40, 6)
    assert isinstance(resized[-1], Resize) and (resized[-1].columns, resized[-1].rows) == (60, 9)
    assert exited[-1] == ChildExited(exit_code=7)


async def test_stream_ends_with_block_closed_when_the_block_closes(
    control: RexControlConnection,
) -> None:
    session_id, block_id = await start_command(control, ["/bin/cat"])

    async with contextlib.aclosing(open_terminal_stream(control, session_id, block_id)) as stream:
        await anext(stream)
        await control.call("block.close", {"session_id": session_id, "block_id": block_id})
        rest = [item async for item in stream]

    assert rest[-1:] == [BlockClosed()]


async def test_second_stream_of_one_block_is_rejected(control: RexControlConnection) -> None:
    session_id, block_id = await start_command(control, ["/bin/cat"])

    async with contextlib.aclosing(open_terminal_stream(control, session_id, block_id)) as first:
        await anext(first)
        second = [item async for item in open_terminal_stream(control, session_id, block_id)]

    assert second == [StreamRejected(RejectReason.ALREADY_CONNECTED)]


async def test_dropped_stream_resumes_without_losing_or_repeating_output(
    rex_endpoint: str, short_socket_dir: Path
) -> None:
    proxy_socket = short_socket_dir / "p.sock"
    async with socket_proxy(parse_unix_endpoint(rex_endpoint), proxy_socket) as links:
        async with await RexControlConnection.connect(f"unix://{proxy_socket}") as control:
            command = ["/bin/sh", "-c", "stty -echo; exec cat"]
            session_id, block_id = await start_command(control, command)
            async with contextlib.aclosing(
                open_terminal_stream(control, session_id, block_id)
            ) as stream:
                await anext(stream)
                write = {"data": "before the drop\r"}
                await control.call_block(session_id, block_id, f"{TERMINAL}.write", write)
                before = await read_until(stream, lambda items: b"drop" in output_of(items))
                for writer in links[-1]:
                    writer.transport.abort()
                write = {"data": "while away\r"}
                await control.call_block(session_id, block_id, f"{TERMINAL}.write", write)
                after = await read_until(stream, lambda items: b"away" in output_of(items))

    output = output_of(before + after)
    assert output.count(b"before the drop") == 1
    assert output.count(b"while away") == 1
    assert len(links) == 3


async def test_events_arrive_and_concurrent_calls_get_their_own_results(
    control: RexControlConnection,
) -> None:
    with control.subscribe() as events:
        session_id, block_id = await start_command(control, ["/bin/sh", "-c", "read line; exit 5"])
        size, process, screen = await asyncio.gather(
            control.call_block(session_id, block_id, f"{TERMINAL}.size"),
            control.call_block(session_id, block_id, f"{TERMINAL}.process"),
            control.call_block(session_id, block_id, f"{TERMINAL}.format", {"format": "text"}),
        )
        await control.call_block(session_id, block_id, f"{TERMINAL}.write", {"data": "\r"})
        async with asyncio.timeout(10):
            async for event in events:
                if isinstance(event, BlockEvent) and event.name == "child_exited":
                    exited = event
                    break

    assert (size["columns"], size["rows"]) == (40, 6)
    assert process["last_exit"] is None
    assert isinstance(screen["content"], str)
    assert (exited.block_id, exited.payload["exit_code"]) == (block_id, 5)


async def test_failed_call_raises_the_servers_error_code(control: RexControlConnection) -> None:
    session_id, block_id = await start_command(control, ["/bin/cat"])
    await control.call("block.close", {"session_id": session_id, "block_id": block_id})

    with pytest.raises(RexApiError) as raised:
        await control.call_block(session_id, block_id, f"{TERMINAL}.size")

    assert (raised.value.code, raised.value.status) == ("not_found", 404)


async def test_server_shutdown_ends_subscriptions_and_fails_later_calls(
    dedicated_rex_server: RexServer,
) -> None:
    control = await RexControlConnection.connect(dedicated_rex_server.endpoint)
    events = control.subscribe()

    await asyncio.to_thread(dedicated_rex_server.stop)

    with pytest.raises(RexConnectionClosed):
        async with asyncio.timeout(10):
            await anext(events)
    with pytest.raises(RexConnectionClosed):
        await control.call("session.list")
    await control.close()


def test_call_sync_attaches_when_asked(rex_endpoint: str) -> None:
    created = call_sync(rex_endpoint, "session.create", command_session(["/bin/cat"], rows=7))
    session_id = created["session_id"]
    block = {"session_id": session_id, "block_id": created["initial_windows"][0]["block_ids"][0]}

    with pytest.raises(RexApiError) as unattached:
        call_sync(rex_endpoint, f"{TERMINAL}.size", block)
    size = call_sync(rex_endpoint, f"{TERMINAL}.size", block, attach_session_id=session_id)

    assert unattached.value.code == "conflict"
    assert size["rows"] == 7


async def test_call_sync_works_inside_a_running_event_loop(rex_endpoint: str) -> None:
    created = call_sync(rex_endpoint, "session.create", command_session(["/bin/cat"], columns=33))
    session_id = created["session_id"]
    block = {"session_id": session_id, "block_id": created["initial_windows"][0]["block_ids"][0]}

    size = call_sync(rex_endpoint, f"{TERMINAL}.size", block, attach_session_id=session_id)

    assert size["columns"] == 33
