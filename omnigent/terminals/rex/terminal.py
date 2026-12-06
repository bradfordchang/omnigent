"""Typed operations on one Rex-backed terminal, the Rex half of a terminal backend.

This is the only module that names a Rex API method for terminal work. Each
operation is a plain function that opens one control connection, checks the
server is the run that launched the terminal, attaches to its session, does its
work and closes. Writes are never retried: a lost response does not mean the
request did not run.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import unicodedata
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from omnigent.terminals.rex.address import (
    RexAddress,
    RexServerUnreachable,
    RexTerminalGone,
    write_rex_address,
)
from omnigent.terminals.rex.control import RexControlConnection, run_sync
from omnigent.terminals.rex.keys import parse_tmux_key
from omnigent.terminals.rex.protocol import JsonObject, RexApiError

_TERMINAL = "com.superlogical.terminal"
_FLAVOR = f"{_TERMINAL}.shell"
_TRAMPOLINE = Path(__file__).with_name("launch_trampoline.py")
_SPEC_FILE = "spec.json"
_START_GATE = "start"
_TIMEOUT_S = 10.0
# Characters per write: even escaped as \uXXXX pairs, a chunk stays under 1 MiB.
_WRITE_CHUNK_CHARS = 64 * 1024
# blob_read and format return at most this many bytes per reply.
_PAGE_BYTES = 983_040
_FIRST_TAIL_BYTES = 64 * 1024
_GONE_CODES = frozenset({"not_found", "session_not_found"})
_ESCAPE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()*+][0-~]|[@-Z\\-_])"
)
# The vt format moves the cursor over blank cells; tmux reads them as spaces.
_CURSOR_FORWARD = re.compile(r"\x1b\[(\d*)C")


@dataclass(frozen=True)
class RexLaunchSpec:
    """What to run in a new terminal, and how its session and window are labeled."""

    argv: Sequence[str]
    # The program's whole environment. Only Rex's TERM family, PWD and, unless
    # rex_variables is False, its REX_ variables are added.
    env: Mapping[str, str]
    cwd: Path
    label: str
    window_label: str
    columns: int = 80
    rows: int = 24
    # Keep the block, its screen and its exit status after the program exits.
    keep_after_exit: bool = False
    # Wait for release_start_gate before starting the program.
    start_on_attach: bool = False
    # False drops the REX_ variables, as a sandboxed pane needs.
    rex_variables: bool = True


@dataclass(frozen=True)
class PaneProcess:
    """The terminal's program, and how it exited once it has."""

    alive: bool
    pane_pid: int | None
    exit_status: int | None
    # A signal name such as "SIGTERM" when a signal ended the program.
    exit_signal: str | None
    cwd: str | None
    foreground_name: str | None
    # The Rex server's own pid, the parent of a running program.
    server_pid: int


@dataclass(frozen=True)
class PaneSize:
    """The terminal's size; ``owner`` is the client whose size it follows, if any."""

    columns: int
    rows: int
    owner: str | None


@dataclass
class _Attached:
    control: RexControlConnection
    address: RexAddress
    view: JsonObject
    server: JsonObject

    async def call_block(self, method: str, args: Mapping[str, Any] | None = None) -> JsonObject:
        address = self.address
        try:
            return await self.control.call_block(
                address.session_id, address.block_id, f"{_TERMINAL}.{method}", args
            )
        except RexApiError as error:
            raise _gone_or(error, address) from error

    async def call(self, method: str, payload: Mapping[str, Any]) -> JsonObject:
        try:
            return await self.control.call(
                method, {"session_id": self.address.session_id, **payload}
            )
        except RexApiError as error:
            raise _gone_or(error, self.address) from error


def _gone_or(error: RexApiError, address: RexAddress) -> Exception:
    if error.code in _GONE_CODES:
        return RexTerminalGone(f"Rex terminal {address.block_id} is gone: {error.message}")
    return error


async def _connect(endpoint: str) -> RexControlConnection:
    try:
        return await RexControlConnection.connect(endpoint)
    except TimeoutError:
        raise
    except OSError as error:
        raise RexServerUnreachable(f"no Rex server is listening at {endpoint}") from error


async def _attach(
    control: RexControlConnection, address: RexAddress, *, same_server_run: bool = True
) -> _Attached:
    status = await control.call("server.status")
    if same_server_run and status["instance_id"] != address.server_instance_id:
        raise RexTerminalGone(
            f"the Rex server at {address.endpoint} restarted after "
            f"terminal {address.block_id} launched"
        )
    try:
        attached = await control.attach(address.session_id)
    except RexApiError as error:
        raise _gone_or(error, address) from error
    return _Attached(control, address, attached["view"], status)


def _on_terminal[T](
    address: RexAddress,
    operation: Callable[[_Attached], Awaitable[T]],
    *,
    same_server_run: bool = True,
) -> T:
    async def run() -> T:
        async with asyncio.timeout(_TIMEOUT_S):
            async with await _connect(address.endpoint) as control:
                return await operation(
                    await _attach(control, address, same_server_run=same_server_run)
                )

    return run_sync(run())


def launch(address_file: Path, spec: RexLaunchSpec, *, endpoint: str) -> RexAddress:
    """Start ``spec`` in a new single-block session and write its address file.

    The block runs the launch trampoline, which applies the exact environment
    and working directory, then replaces itself with ``spec.argv``. Not retried:
    after a timeout a session may exist under ``spec.label`` with no address.
    """
    launch_dir = Path(tempfile.mkdtemp(prefix="omnigent-rex-launch-"))
    try:
        start_gate = launch_dir / _START_GATE if spec.start_on_attach else None
        if start_gate is not None:
            os.mkfifo(start_gate, 0o600)
        spec_file = launch_dir / _SPEC_FILE
        record = {
            "argv": list(spec.argv),
            "env": dict(spec.env),
            "cwd": str(spec.cwd),
            "start_gate": None if start_gate is None else str(start_gate),
            "rex_variables": spec.rex_variables,
        }
        descriptor = os.open(spec_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(record, file)
        options = {
            "shell": "none",
            "login": False,
            "command": [sys.executable, "-I", "-S", str(_TRAMPOLINE), str(spec_file)],
            "cwd": str(spec.cwd),
            "size": {"columns": spec.columns, "rows": spec.rows},
            "exit": {"on_completion": not spec.keep_after_exit, "quick_exit_threshold_ms": 0},
        }
        create = {
            "label": spec.label,
            "initial_windows": [
                {
                    "window_label": spec.window_label,
                    "layout": {"block": {"flavor": _FLAVOR, "options": options}},
                }
            ],
        }

        async def create_session() -> RexAddress:
            async with asyncio.timeout(_TIMEOUT_S):
                async with await RexControlConnection.connect(endpoint) as control:
                    status = await control.call("server.status")
                    created = await control.call("session.create", create)
            return RexAddress(
                address_file=address_file,
                endpoint=endpoint,
                session_id=created["session_id"],
                block_id=created["initial_windows"][0]["block_ids"][0],
                server_instance_id=status["instance_id"],
                launch_dir=launch_dir,
                start_gate=start_gate,
            )

        address = run_sync(create_session())
    except BaseException:
        shutil.rmtree(launch_dir, ignore_errors=True)
        raise
    try:
        write_rex_address(address)
    except BaseException:
        close(address)
        raise
    return address


def send_text(address: RexAddress, text: str) -> None:
    """Type ``text`` as if the user typed it, like ``tmux send-keys -l``.

    An error can follow partial delivery of a long text; check the screen
    before sending again.
    """
    if not text:
        return

    async def write(terminal: _Attached) -> None:
        await _write(terminal, text)

    _on_terminal(address, write)


async def _write(terminal: _Attached, text: str) -> None:
    for start in range(0, len(text), _WRITE_CHUNK_CHARS):
        await terminal.call_block("write", {"data": text[start : start + _WRITE_CHUNK_CHARS]})


def send_keys(address: RexAddress, keys: Sequence[str]) -> None:
    """Press tmux-named keys in order, such as ``["C-u", "Enter"]``.

    A word that is not a key name is typed as text, as ``tmux send-keys`` does.
    """
    if not keys:
        return

    async def press(terminal: _Attached) -> None:
        for word in keys:
            key = parse_tmux_key(word)
            if key is None:
                await _write(terminal, word)
            else:
                await terminal.call(
                    "block.event", {"block_id": address.block_id, "event": key.event()}
                )

    _on_terminal(address, press)


def paste(address: RexAddress, text: str, *, bracketed: bool) -> None:
    """Paste ``text`` as ``tmux paste-buffer`` does, with each LF sent as CR.

    With ``bracketed``, like ``paste-buffer -p``, the paste is wrapped in
    ``ESC[200~`` and ``ESC[201~`` when the program turned bracketed paste on.
    A bracketed paste goes as one message, so text past the server's message
    limit raises :class:`~omnigent.terminals.rex.control.RexRequestTooLarge`.
    """
    text = text.replace("\n", "\r")
    if not text:
        return

    async def paste_text(terminal: _Attached) -> None:
        if not bracketed:
            await _write(terminal, text)
            return
        event = {"type": "paste", "payload": {"text": text}}
        await terminal.call("block.event", {"block_id": address.block_id, "event": event})

    _on_terminal(address, paste_text)


def read_screen(
    address: RexAddress,
    *,
    history_rows: int | None = 0,
    join_wrapped: bool = False,
    escapes: bool = False,
) -> str:
    """Read the screen as ``tmux capture-pane -p`` does, one ``\\n``-ended line per row.

    :param history_rows: Scrollback rows to include above the screen, or None
        for all of it.
    :param join_wrapped: Join rows the terminal wrapped, like ``-J``. A joined
        line that starts above the screen is returned whole.
    :param escapes: Keep color and style escapes, like ``-e``.
    """

    async def read(terminal: _Attached) -> str:
        size = await terminal.call_block("size")
        wanted = None if history_rows is None else size["rows"] + history_rows
        lines = [
            _CURSOR_FORWARD.sub(lambda move: " " * max(1, int(move[1] or 1)), line)
            for line in await _formatted_lines(terminal, wanted, join_wrapped=join_wrapped)
        ]
        if join_wrapped and wanted is not None:
            lines = _lines_covering(lines, wanted, size["columns"])
        elif wanted is not None:
            lines = lines[-wanted:]
        if not escapes:
            lines = [_ESCAPE.sub("", line) for line in lines]
            if not join_wrapped:
                lines = [line.rstrip(" ") for line in lines]
        return "".join(f"{line}\n" for line in lines)

    return _on_terminal(address, read)


async def _formatted_lines(
    terminal: _Attached, wanted: int | None, *, join_wrapped: bool
) -> list[str]:
    """The screen and scrollback as rows; at least the last ``wanted`` when not None."""
    args = {"format": "vt", "unwrap": join_wrapped, "max_bytes": _FIRST_TAIL_BYTES}
    first = await terminal.call_block("format", args)
    if "id" not in first:
        return first["content"].split("\r\n")
    total = first["total"]
    if wanted is None:
        rest = await _blob_text(terminal, first["id"], len(first["content"].encode()))
        return (first["content"] + rest).split("\r\n")
    tail = _FIRST_TAIL_BYTES
    while True:
        start = max(0, total - tail)
        lines = (await _blob_text(terminal, first["id"], start)).split("\r\n")
        if start == 0:
            return lines
        # The first line may begin partway through a row; never return it.
        if len(lines) > wanted:
            return lines[1:]
        tail *= 2


async def _blob_text(terminal: _Attached, blob_id: int, offset: int) -> str:
    parts = []
    while True:
        part = await terminal.call_block(
            "blob_read", {"id": blob_id, "offset": offset, "max_bytes": _PAGE_BYTES}
        )
        parts.append(part["data"])
        offset += len(part["data"].encode())
        if part["eof"]:
            return "".join(parts)


def _lines_covering(lines: list[str], rows: int, columns: int) -> list[str]:
    """The last lines that fill ``rows`` screen rows once wrapped at ``columns``."""
    covered = 0
    start = len(lines)
    while start > 0 and covered < rows:
        start -= 1
        width = _display_width(_ESCAPE.sub("", lines[start]))
        covered += max(1, -(-width // columns))
    return lines[start:]


def _display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def pane_process(address: RexAddress) -> PaneProcess:
    """The terminal's program: its pid while it runs, its exit status after."""

    async def inspect(terminal: _Attached) -> PaneProcess:
        result = await terminal.call_block("process")
        exited = result.get("last_exit")
        child = result.get("child") or {}
        foreground = result.get("foreground") or child
        # Rex reports exit code -1 when a signal ended the program.
        code = None if exited is None else exited["exit_code"]
        error = "" if exited is None else exited.get("error", "")
        return PaneProcess(
            alive=exited is None,
            pane_pid=child.get("pid"),
            exit_status=code if code is not None and code >= 0 else None,
            exit_signal=_signal_name(error) if code == -1 else None,
            cwd=foreground.get("cwd") or child.get("cwd"),
            foreground_name=foreground.get("name"),
            server_pid=terminal.server["pid"],
        )

    return _on_terminal(address, inspect)


def _signal_text(number: signal.Signals) -> str:
    # Rex reports a signal as Go's ProcessState text, such as "signal: killed",
    # which is the C library's description lowercased, without macOS's ": 9".
    description = (signal.strsignal(number) or "").split(":")[0]
    return description[:1].lower() + description[1:]


_SIGNALS_BY_TEXT = {_signal_text(number): number.name for number in signal.Signals}


def _signal_name(error: str) -> str | None:
    text = error.removeprefix("signal: ").removesuffix(" (core dumped)")
    if text == error:
        return None
    return _SIGNALS_BY_TEXT.get(text, text[:64])


def pane_size(address: RexAddress) -> PaneSize:
    """The terminal's size in cells, and the client that owns it, if any."""

    async def measure(terminal: _Attached) -> PaneSize:
        return _pane_size(await terminal.call_block("size"))

    return _on_terminal(address, measure)


def _pane_size(result: JsonObject) -> PaneSize:
    return PaneSize(columns=result["columns"], rows=result["rows"], owner=result.get("owner"))


def resize(address: RexAddress, columns: int, rows: int) -> PaneSize:
    """Ask for a size and return the size that applies.

    While another client owns the block, such as Rex.app showing it, the
    owner's size stays in force and is what this returns.
    """

    async def apply(terminal: _Attached) -> PaneSize:
        await terminal.call_block("resize", {"columns": columns, "rows": rows})
        return _pane_size(await terminal.call_block("size"))

    return _on_terminal(address, apply)


def set_window_label(address: RexAddress, label: str) -> None:
    """Set the label of the window that holds the terminal, shown as its tab title."""

    async def relabel(terminal: _Attached) -> None:
        window_id = _window_of(terminal.view, address)
        await terminal.call("session.set_window_label", {"window_id": window_id, "label": label})

    _on_terminal(address, relabel)


def _window_of(view: JsonObject, address: RexAddress) -> str:
    for window in view.get("windows") or ():
        for layer in window["layers"]:
            if any(block["block_id"] == address.block_id for block in layer["blocks"] or ()):
                return window["window_id"]
    raise RexTerminalGone(f"Rex terminal {address.block_id} is in no window")


def release_start_gate(address: RexAddress) -> None:
    """Let a terminal launched with ``start_on_attach`` start its program; idempotent."""
    gate = address.start_gate
    if gate is None:
        return
    try:
        descriptor = os.open(gate, os.O_WRONLY | os.O_NONBLOCK)
    except OSError as error:
        # ENXIO: the trampoline has not opened the gate yet, and will find it removed.
        if error.errno not in (errno.ENOENT, errno.ENXIO):
            raise
    else:
        try:
            os.write(descriptor, b"\n")
        finally:
            os.close(descriptor)
    gate.unlink(missing_ok=True)


def close(address: RexAddress) -> bool:
    """Destroy the terminal's session; idempotent.

    Unlike the other operations this acts after a server restart too, so a
    restored session's login shell does not outlive the terminal.

    :returns: False when no server listened, so a server that restores its
        sessions may later bring this one back.
    """

    async def destroy(terminal: _Attached) -> None:
        await terminal.call("session.destroy", {})

    answered = True
    try:
        _on_terminal(address, destroy, same_server_run=False)
    except RexServerUnreachable:
        answered = False
    except RexTerminalGone:
        pass
    # A program closed before it started never ran the trampoline that deletes these.
    (address.launch_dir / _SPEC_FILE).unlink(missing_ok=True)
    (address.launch_dir / _START_GATE).unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        address.launch_dir.rmdir()
    return answered


def server_build(endpoint: str) -> str:
    """The Rex build a server runs, such as ``1.0.1 darwin_arm64 <commit> <time>``.

    For results cached per build; raises RexTerminalGone when no server listens.
    """

    async def ask() -> JsonObject:
        async with asyncio.timeout(_TIMEOUT_S):
            async with await _connect(endpoint) as control:
                return await control.call("server.version")

    version = run_sync(ask())
    fields = ("rex_version", "platform", "commit", "built_at")
    return " ".join(str(version.get(name) or "") for name in fields)


# What a redraw restores besides the cells. The palette and default colors stay
# the viewer's own, as they do for a tmux attach.
_REDRAW_EXTRAS = (
    "charsets",
    "cursor",
    "hyperlink",
    "keyboard",
    "kitty_keyboard",
    "modes",
    "scrolling_region",
    "style",
    "tabstops",
)


@dataclass(frozen=True)
class LiveTerminal:
    """A terminal on a control connection that a live view holds open for its life.

    The view owns ``control``: it subscribes to events before :func:`attach_live`
    and closes the connection itself. Calls raise RexTerminalGone once the
    terminal is gone.
    """

    control: RexControlConnection
    address: RexAddress

    def _attached(self) -> _Attached:
        return _Attached(self.control, self.address, {}, {})

    async def redraw(self) -> str:
        """Escape sequences that paint the screen and scrollback on a blank terminal.

        Wrapped rows come joined, as ``capture-pane -J`` joins them. The modes
        come first, so an alternate screen is entered before it is painted; the
        cursor, style, charsets and keyboard state follow the cells.
        """
        terminal = self._attached()
        args: dict[str, Any] = {f"extra_{name}": True for name in _REDRAW_EXTRAS}
        args.update(format="vt", unwrap=True, max_bytes=_PAGE_BYTES)
        first = await terminal.call_block("format", args)
        if "id" not in first:
            return first["content"]
        offset = len(first["content"].encode())
        return first["content"] + await _blob_text(terminal, first["id"], offset)

    async def write(self, text: str) -> None:
        """Type ``text`` as if the user typed it; never retried."""
        await _write(self._attached(), text)

    async def claim_size(self, columns: int, rows: int) -> None:
        """Own the block, so its size follows this connection, and ask for a size."""
        terminal = self._attached()
        claim = {"block_ids": [self.address.block_id], "mode": "take"}
        await terminal.call("session.own_block", claim)
        await terminal.call_block("resize", {"columns": columns, "rows": rows})

    async def release_size(self) -> None:
        """Give up the claim; the block follows the next client in line, or none."""
        await self._attached().call("session.disown_block", {"block_ids": [self.address.block_id]})

    async def clipboard_text(self, copy_id: int, *, max_bytes: int) -> str | None:
        """The text of a program's clipboard copy, or None past ``max_bytes`` or expired."""
        parts: list[str] = []
        offset = 0
        while True:
            try:
                part = await self.control.call_block(
                    self.address.session_id,
                    self.address.block_id,
                    f"{_TERMINAL}.clipboard_read",
                    {"id": copy_id, "offset": offset, "max_bytes": _PAGE_BYTES},
                )
            except RexApiError as error:
                if error.code == "not_found":
                    return None
                raise
            if part["total"] > max_bytes:
                return None
            parts.append(part["data"])
            offset += len(part["data"].encode())
            if part["eof"]:
                return "".join(parts)

    async def program_pid(self) -> int | None:
        """The pid of the terminal's program, or None once it exited."""
        result = await self._attached().call_block("process")
        if result.get("last_exit") is not None:
            return None
        return (result.get("child") or {}).get("pid")

    async def program_status_records(self) -> list[JsonObject]:
        """The OSC 7501 status records programs reported, the root record first."""
        return (await self._attached().call_block("program_status"))["records"]


async def attach_live(control: RexControlConnection, address: RexAddress) -> LiveTerminal:
    """Check ``control`` reaches the server run that launched the terminal, then attach.

    :raises RexTerminalGone: The server restarted, or the session is gone.
    """
    await _attach(control, address)
    return LiveTerminal(control, address)
