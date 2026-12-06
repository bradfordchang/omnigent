"""The browser terminal for a Rex-backed terminal, framed as the tmux bridge frames it.

The browser's xterm.js sees the same WebSocket protocol in both modes: a
``tmux-replies`` text frame before any terminal bytes, binary frames of
terminal bytes (a seed, then live output), ``clipboard-write`` text frames,
binary input frames and JSON ``resize`` frames from the browser, and the
shared 4404, 4405 and 4500 close codes.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Final

from fastapi import WebSocket, WebSocketDisconnect

from omnigent.terminals.control_bridge import (
    _CLIPBOARD_RECENT_INPUT_WINDOW_S,
    _FORWARD_DRAIN_TIMEOUT_S,
    _WS_CLOSE_EXPECTED_ERRORS,
)
from omnigent.terminals.rex.address import RexTerminalGone, read_rex_address
from omnigent.terminals.rex.query_replies import rex_answered_queries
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
from omnigent.terminals.ws_common import (
    WS_CLOSE_INTERNAL_ERROR,
    WS_CLOSE_TERMINAL_DETACHED,
    WS_CLOSE_TERMINAL_NOT_FOUND,
    _coalesce_limit_after_input,
    _forward_terminal_to_ws,
    _monotonic,
)

_logger = logging.getLogger(__name__)

__all__ = ["bridge_rex_to_websocket"]

_CLOSE_FOR_END: Final[dict[ViewEnd, tuple[int, str]]] = {
    ViewEnd.PROGRAM_EXITED: (WS_CLOSE_TERMINAL_NOT_FOUND, "terminal session ended"),
    ViewEnd.TERMINAL_GONE: (WS_CLOSE_TERMINAL_NOT_FOUND, "terminal session ended"),
    ViewEnd.STREAM_LOST: (WS_CLOSE_TERMINAL_DETACHED, "terminal detached"),
    ViewEnd.SERVER_UNREACHABLE: (WS_CLOSE_INTERNAL_ERROR, "Rex server unreachable"),
}


async def bridge_rex_to_websocket(
    websocket: WebSocket,
    *,
    socket_path: str,
    tmux_target: str,
    read_only: bool,
    on_client_interaction: Callable[[], None] | None = None,
    reader_done: asyncio.Event | None = None,
    forward_done: asyncio.Event | None = None,
) -> None:
    """Bridge a live view of a Rex terminal to an already-accepted *websocket*.

    Takes the arguments of
    :func:`~omnigent.terminals.control_bridge.bridge_tmux_control_to_websocket`
    and honors each as it does.

    :param socket_path: The terminal's Rex address file.
    :param tmux_target: Unused: the address file names the block.
    :param read_only: Drop input and resize frames, so the viewer neither types
        nor claims the terminal's size.
    :param on_client_interaction: Called on connect, on each browser frame and
        on disconnect, so the idle watcher can discount client-driven repaints.
    :param reader_done: Test-only; set once the view's last item is queued.
    :param forward_done: Test-only; set once the forwarder returns.
    """
    del tmux_target
    if on_client_interaction is not None:
        on_client_interaction()
    try:
        address = read_rex_address(Path(socket_path))
    except RexTerminalGone as error:
        _logger.info("no Rex terminal to attach: %s", error)
        await _close(websocket, ViewEnd.TERMINAL_GONE)
        return

    # The browser drops its reply to these queries, which Rex answers itself.
    # Sent before any terminal bytes so no query reaches the browser first.
    rex_answers = await rex_answered_queries(address.endpoint)
    if rex_answers is not None:
        message = json.dumps({"type": "tmux-replies", "queries": sorted(rex_answers)})
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await websocket.send_text(message)

    end: ViewEnd | None = None
    try:
        async with open_screen_view(address) as view:
            end = await _bridge_view(
                websocket,
                view,
                read_only=read_only,
                on_client_interaction=on_client_interaction,
                reader_done=reader_done,
                forward_done=forward_done,
            )
    finally:
        # Leaving the view gives the size back to the remaining clients.
        if on_client_interaction is not None:
            on_client_interaction()
        if end is None:
            with contextlib.suppress(*_WS_CLOSE_EXPECTED_ERRORS):
                await websocket.close()
        else:
            await _close(websocket, end)


async def _bridge_view(
    websocket: WebSocket,
    view: ScreenView,
    *,
    read_only: bool,
    on_client_interaction: Callable[[], None] | None,
    reader_done: asyncio.Event | None,
    forward_done: asyncio.Event | None,
) -> ViewEnd | None:
    """Pump the view to the browser and the browser to the view.

    :returns: Why the view ended, or None when the browser left first.
    """
    output_chunks: asyncio.Queue[bytes | None] = asyncio.Queue()
    ws_send_lock = asyncio.Lock()
    last_client_input_at: float | None = None
    end: ViewEnd | None = None

    async def _read_view() -> None:
        nonlocal end
        try:
            async for item in view.items():
                match item:
                    case Seed(data=data) | LiveOutput(data=data):
                        output_chunks.put_nowait(data)
                    case ClipboardCopied(text=text):
                        # Only the viewer whose input led to the copy gets it.
                        if (
                            not read_only
                            and last_client_input_at is not None
                            and _monotonic() - last_client_input_at
                            <= _CLIPBOARD_RECENT_INPUT_WINDOW_S
                        ):
                            await _send_clipboard(websocket, ws_send_lock, text)
                    case SizeChanged():
                        # The browser keeps its own size; no frame carries another's.
                        pass
                    case ViewEnded(reason=reason):
                        end = reason
        finally:
            output_chunks.put_nowait(None)
            if reader_done is not None:
                reader_done.set()

    async def _ws_to_view() -> None:
        nonlocal last_client_input_at
        try:
            while True:
                message = await websocket.receive()
                if on_client_interaction is not None:
                    on_client_interaction()
                if message.get("type") == "websocket.disconnect":
                    return
                text = message.get("text")
                data = message.get("bytes")
                if read_only:
                    continue
                if text is not None:
                    size = _parse_resize(text)
                    if size is not None:
                        await view.resize(*size)
                elif data is not None:
                    # Stamp before sending so the echo takes the small frame cap.
                    last_client_input_at = _monotonic()
                    await view.write(data)
        except WebSocketDisconnect:
            return

    read_task = asyncio.create_task(_read_view(), name="rex-view-read")
    forward_task = asyncio.create_task(
        _forward_terminal_to_ws(
            websocket,
            output_chunks,
            max_coalesce_bytes=lambda: _coalesce_limit_after_input(last_client_input_at),
            send_lock=ws_send_lock,
        ),
        name="rex-view-forward",
    )
    if forward_done is not None:
        forward_task.add_done_callback(lambda _task: forward_done.set())
    ws_task = asyncio.create_task(_ws_to_view(), name="rex-ws-to-view")
    tasks = {read_task, forward_task, ws_task}
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if read_task in done and not forward_task.done():
            # The reader queued every chunk and the EOF sentinel; let the tail drain.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(forward_task), _FORWARD_DRAIN_TIMEOUT_S)
    finally:
        for task in tasks:
            task.cancel()
        for result in await asyncio.gather(*tasks, return_exceptions=True):
            if isinstance(result, Exception):
                _logger.warning("Rex terminal bridge task failed: %r", result)
    if read_task.cancelled() or read_task.exception() is not None:
        return None
    return end


def _parse_resize(text: str) -> tuple[int, int] | None:
    try:
        control = json.loads(text)
        if not isinstance(control, dict) or control.get("type") != "resize":
            return None
        return int(control["cols"]), int(control["rows"])
    except (KeyError, TypeError, ValueError):
        return None


async def _send_clipboard(websocket: WebSocket, send_lock: asyncio.Lock, text: str) -> None:
    message = json.dumps(
        {
            "type": "clipboard-write",
            "encoding": "base64",
            "data": base64.b64encode(text.encode()).decode("ascii"),
        },
        separators=(",", ":"),
    )
    with contextlib.suppress(RuntimeError, WebSocketDisconnect):
        async with send_lock:
            await websocket.send_text(message)


async def _close(websocket: WebSocket, end: ViewEnd) -> None:
    code, reason = _CLOSE_FOR_END[end]
    with contextlib.suppress(*_WS_CLOSE_EXPECTED_ERRORS):
        await websocket.close(code=code, reason=reason)
