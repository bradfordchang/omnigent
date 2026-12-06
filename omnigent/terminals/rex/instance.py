"""A managed terminal whose pane is a Rex block instead of a private tmux server.

:class:`RexTerminalInstance` keeps :class:`~omnigent.inner.terminal.TerminalInstance`'s
environment, sandbox, launch and watcher logic, and replaces each method that drives tmux
with the typed operations in :mod:`omnigent.terminals.rex.terminal`. The tmux funnels
raise, so a tmux call the base class gains later fails loudly instead of running tmux
against an address file.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import shutil
import time
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from omnigent.inner.sandbox import SandboxPolicy, with_denied_unix_sockets
from omnigent.inner.terminal import (
    _EXIT_DIAGNOSTIC_SCROLLBACK_LINES,
    TerminalInstance,
    TerminalResult,
    _strip_ansi,
    _TmuxProcessStartError,
)
from omnigent.terminals.rex.address import RexAddress, RexTerminalGone, read_rex_address
from omnigent.terminals.rex.program_status import RexProgramStatus
from omnigent.terminals.rex.protocol import RexError, parse_unix_endpoint
from omnigent.terminals.rex.server import resolve_rex_endpoint
from omnigent.terminals.rex.terminal import (
    PaneProcess,
    RexLaunchSpec,
    close,
    launch,
    pane_process,
    read_screen,
    send_keys,
    send_text,
    set_window_label,
)
from omnigent.terminals.shell_inspection import (
    UNKNOWN,
    ShellInspection,
    read_block_shell,
    sandbox_launchers,
)
from omnigent.util.multiplexer import rex_address_file

logger = logging.getLogger(__name__)

# A Rex call that failed without showing the terminal gone, such as one past its timeout.
# RexTerminalGone is a RexError too, so handlers catch it first.
_REX_CALL_ERRORS = (RexError, TimeoutError)
# The pause the tmux path takes between typed text and the keys after it.
_KEYS_AFTER_TEXT_DELAY_S = 0.05


class TmuxCallInRexTerminal(TypeError):
    """A tmux call reached a Rex-backed terminal; the method that made it needs a Rex override.

    Not a RuntimeError, so the base class's handlers for failed tmux calls never swallow it.
    """


class _RexLivenessUnknown(_TmuxProcessStartError):
    """A Rex call failed without showing the terminal gone, so its liveness is unknown."""


class _RexTerminalEnded(RuntimeError):
    """Rex reported the terminal's block, session or server run gone."""


@contextlib.contextmanager
def _as_probe_errors() -> Iterator[None]:
    """Raise a failed Rex call as the probe errors the base class's watchers classify."""
    try:
        yield
    except RexTerminalGone as error:
        raise _RexTerminalEnded(str(error)) from error
    except _REX_CALL_ERRORS as error:
        raise _RexLivenessUnknown(f"Rex call failed: {error!r}") from error


def _no_tmux(call: str) -> TmuxCallInRexTerminal:
    error = TmuxCallInRexTerminal(
        f"{call} ran on a Rex-backed terminal; give its caller a RexTerminalInstance override"
    )
    logger.error("%s", error, stack_info=True)
    return error


@dataclass
class RexTerminalInstance(TerminalInstance):
    """A terminal that runs as the one block of its own session on a Rex server.

    ``socket_path`` holds the terminal's address file and ``tmux_target`` stays ``"main"``,
    so everything that carries the two keeps working.

    :param rex_endpoint: The Rex server, e.g. ``"unix:///tmp/rex/s.sock"``.
    """

    rex_endpoint: str = field(default_factory=resolve_rex_endpoint)
    _address: RexAddress | None = field(default=None, init=False, repr=False)

    def _tmux_base_cmd(self, path_env: str | None = None) -> list[str]:
        raise _no_tmux(f"_tmux_base_cmd(path_env={path_env!r})")

    async def _tmux(self, *args: str) -> None:
        raise _no_tmux(f"_tmux{args!r}")

    async def _tmux_output(self, *args: str) -> str:
        raise _no_tmux(f"_tmux_output{args!r}")

    def _tmux_output_sync(self, *args: str) -> str:
        raise _no_tmux(f"_tmux_output_sync{args!r}")

    def _rex_address(self) -> RexAddress:
        """The address this instance launched, else the one in its address file.

        :raises RexTerminalGone: When neither exists.
        """
        if self._address is None:
            self._address = read_rex_address(self.socket_path)
        return self._address

    def _gone_error(self) -> TerminalResult:
        self.running = False
        return {
            "error": (
                f"Terminal {self.name}:{self.session_key} is no longer running "
                "(its Rex terminal is gone)"
            )
        }

    def _remember_process(self, process: PaneProcess) -> None:
        if not process.alive:
            self._last_exit_status = process.exit_status
            self._last_exit_signal = process.exit_signal

    async def _start_pane(self, inner_cmd: list[str], env: dict[str, str], host_cwd: str) -> None:
        """Start ``inner_cmd`` as the one block of a new Rex session."""
        sandboxed = self.sandbox_policy is not None and self.sandbox_policy.active
        if sandboxed:
            # A sandboxed pane must not learn where the Rex server is.
            env = {name: value for name, value in env.items() if not name.startswith("REX_")}
        spec = RexLaunchSpec(
            argv=inner_cmd,
            env=env,
            cwd=Path(host_cwd),
            label=f"omnigent/{self.name}:{self.session_key}",
            window_label=self.conversation_link or self.name,
            keep_after_exit=self.keep_alive_after_exit,
            start_on_attach=self.tmux_start_on_attach,
            rex_variables=not sandboxed,
        )
        previous, self._address = self._address, None
        try:
            if previous is not None:
                await asyncio.to_thread(close, previous)
            self._address = await asyncio.to_thread(
                launch, self.socket_path, spec, endpoint=self.rex_endpoint
            )
        except _REX_CALL_ERRORS as error:
            raise RuntimeError(f"Rex launch failed: {error}") from error
        if self.program_status_app is not None:
            status = RexProgramStatus(self._address, self.program_status_app)
            status.start()
            self.program_status = status

    def _with_program_status_relay(self, inner_cmd: list[str]) -> list[str]:
        """Run the program as the block's own process: Rex reads its OSC 7501 reports."""
        return inner_cmd

    async def set_conversation_link(self, conversation_link: str | None) -> None:
        """Show the conversation link, or the terminal's name, as its Rex window's label."""
        self.conversation_link = conversation_link
        if not self.running:
            return
        try:
            await asyncio.to_thread(
                set_window_label, self._rex_address(), conversation_link or self.name
            )
        except _REX_CALL_ERRORS as error:
            raise RuntimeError(f"Rex rejected the window label: {error}") from error

    async def _send_input(self, text: str | None, keys: str) -> TerminalResult:
        """Type ``text``, then press each space-separated tmux key name in ``keys``."""
        try:
            address = self._rex_address()
            if text:
                await asyncio.to_thread(send_text, address, text)
            if keys:
                if text:
                    await asyncio.sleep(_KEYS_AFTER_TEXT_DELAY_S)
                await asyncio.to_thread(send_keys, address, keys.split())
        except RexTerminalGone:
            return self._gone_error()
        except _REX_CALL_ERRORS as error:
            return {"error": f"Rex input failed: {error!r}"}
        return {"status": "sent"}

    async def _read_pane(self, scrollback: int, join_wrapped: bool) -> TerminalResult:
        """Read the screen and ``scrollback`` lines above it, as :meth:`read` returns."""
        try:
            screen = await asyncio.to_thread(
                read_screen,
                self._rex_address(),
                history_rows=max(scrollback, 0),
                join_wrapped=join_wrapped,
            )
        except RexTerminalGone:
            return self._gone_error()
        except _REX_CALL_ERRORS as error:
            return {"error": f"Rex read failed: {error!r}"}
        self._remember_pane_snapshot(screen)
        return {
            "terminal": f"{self.name}:{self.session_key}",
            "screen": screen,
            "scrollback_lines": scrollback,
        }

    async def _stop_pane(self) -> None:
        """Destroy the terminal's Rex session, which an exited block leaves behind."""
        try:
            address = self._rex_address()
        except RexTerminalGone:
            return
        try:
            answered = await asyncio.to_thread(close, address)
        except _REX_CALL_ERRORS as error:
            logger.warning(
                "Could not destroy the Rex session of terminal %s:%s: %r",
                self.name,
                self.session_key,
                error,
            )
            return
        if not answered:
            logger.warning(
                "No Rex server answered at %s while closing terminal %s:%s; a server that "
                "restores sessions may bring its session back",
                address.endpoint,
                self.name,
                self.session_key,
            )

    async def is_alive(self) -> bool:
        """Ask Rex whether the program runs, keeping the running state when Rex can't say."""
        if not self.running:
            return False
        try:
            address = self._rex_address()
            process = await asyncio.to_thread(pane_process, address)
        except RexTerminalGone:
            self.running = False
            return False
        except _REX_CALL_ERRORS as error:
            logger.warning(
                "Rex liveness probe failed for terminal %s:%s; preserving optimistic "
                "running state: %r",
                self.name,
                self.session_key,
                error,
            )
            return self.running
        self._remember_process(process)
        if process.alive:
            return True
        # A client liveness probe can beat the exit watcher; keep the final frame.
        with contextlib.suppress(*_REX_CALL_ERRORS):
            self._remember_pane_snapshot(
                await asyncio.to_thread(read_screen, address, escapes=True)
            )
        await self._capture_exit_snapshot()
        self.running = False
        return False

    async def _capture_pane_snapshot(self) -> str:
        """The visible screen with its escapes, as the idle watcher compares it."""
        with _as_probe_errors():
            return await asyncio.to_thread(read_screen, self._rex_address(), escapes=True)

    def _capture_pane_state_or_none(self) -> tuple[bool, str] | None:
        """Whether the program exited, and the visible screen with its escapes.

        :returns: ``None`` when Rex reports the terminal gone.
        :raises _RexLivenessUnknown: When Rex did not answer, so liveness is unknown.
        """
        started_at = time.monotonic()
        try:
            with _as_probe_errors():
                address = self._rex_address()
                process = pane_process(address)
                snapshot = read_screen(address, escapes=True)
        except _RexTerminalEnded as exc:
            self._remember_probe_failure("pane", exc, started_at)
            self._last_capture_probe_error = str(exc)
            logger.warning(
                "Rex pane probe failed for terminal %s:%s: %s",
                self.name,
                self.session_key,
                exc,
                extra=self._probe_log_extra("terminal_probe_failed"),
            )
            return None
        self._remember_process(process)
        return not process.alive, snapshot

    def _tmux_session_exists_sync(self) -> bool | None:
        """Whether the terminal's Rex block exists, or ``None`` when Rex did not answer."""
        started_at = time.monotonic()
        try:
            with _as_probe_errors():
                pane_process(self._rex_address())
        except _RexLivenessUnknown as exc:
            logger.warning(
                "Rex block probe failed for terminal %s:%s; liveness remains unknown: %s",
                self.name,
                self.session_key,
                exc,
            )
            return None
        except _RexTerminalEnded as exc:
            self._remember_probe_failure("block", exc, started_at)
            self._last_session_probe_error = str(exc)
            return False
        return True

    async def _tmux_session_exists_async(self) -> bool | None:
        """Async :meth:`_tmux_session_exists_sync` for the asyncio watcher."""
        return await asyncio.to_thread(self._tmux_session_exists_sync)

    async def _pane_is_dead_async(self) -> bool | None:
        """Whether the program exited; False when Rex reports the terminal gone."""
        try:
            with _as_probe_errors():
                process = await asyncio.to_thread(pane_process, self._rex_address())
        except _RexLivenessUnknown as exc:
            logger.warning(
                "Rex exit probe failed for terminal %s:%s; liveness remains unknown: %s",
                self.name,
                self.session_key,
                exc,
            )
            return None
        except _RexTerminalEnded:
            return False
        self._remember_process(process)
        return not process.alive

    def session_killed_by_tmux(self) -> bool:
        """Whether the Rex session, or its server run, ended under a kept block."""
        return self.keep_alive_after_exit and self._last_session_probe_error is not None

    async def _release_attached_clients(self) -> None:
        """Nothing to release: Rex views end on the block's exit themselves."""

    def _release_attached_clients_sync(self) -> None:
        """Nothing to release: Rex views end on the block's exit themselves."""

    def _refresh_exit_status_sync(self) -> None:
        """Record the exit status or signal Rex reports for the program."""
        if self._last_exit_status is not None:
            return
        with contextlib.suppress(*_REX_CALL_ERRORS):
            self._remember_process(pane_process(self._rex_address()))

    async def _refresh_exit_status(self) -> None:
        """Async :meth:`_refresh_exit_status_sync` for the asyncio watcher."""
        await asyncio.to_thread(self._refresh_exit_status_sync)

    def _capture_exit_snapshot_sync(self) -> None:
        """Keep the program's last output before cleanup destroys the session."""
        self._refresh_exit_status_sync()
        with contextlib.suppress(*_REX_CALL_ERRORS):
            # Joined rows start at a whole line, so no record lost its start, unlike tmux's.
            captured = read_screen(
                self._rex_address(),
                history_rows=_EXIT_DIAGNOSTIC_SCROLLBACK_LINES,
                join_wrapped=True,
                escapes=True,
            )
            if _strip_ansi(captured).strip():
                self._last_exit_snapshot = captured

    async def _capture_exit_snapshot(self) -> None:
        """Async :meth:`_capture_exit_snapshot_sync` for the asyncio watcher."""
        await asyncio.to_thread(self._capture_exit_snapshot_sync)

    def pane_pid_sync(self) -> int | None:
        """The pid of the block's program, or ``None`` once it exited or Rex can't say."""
        try:
            return pane_process(self._rex_address()).pane_pid
        except _REX_CALL_ERRORS:
            return None

    async def inspect_shell(self) -> ShellInspection:
        """Whether this terminal's shell is idle, busy with a named job, or unknown.

        Reads only the block's own process tree, since the Rex server runs other
        terminals' programs too.
        """
        policy = self.sandbox_policy
        backend = policy.backend_type if policy is not None and policy.active else None
        try:
            address = self._rex_address()
            before = await asyncio.to_thread(pane_process, address)
            if not before.alive or before.pane_pid is None:
                return UNKNOWN
            answer = await read_block_shell(
                before.server_pid, before.pane_pid, self.command, sandbox_launchers(backend)
            )
            after = await asyncio.to_thread(pane_process, address)
        except _REX_CALL_ERRORS:
            return UNKNOWN
        # The same live program around the snapshot means its pid was not reused.
        if not after.alive or after.pane_pid != before.pane_pid:
            return UNKNOWN
        return answer


def rex_pane_sandbox(sandbox: SandboxPolicy, address_file: Path) -> SandboxPolicy:
    """Deny a sandboxed pane the Rex server's socket and hide the terminal's address directory.

    Through the socket the pane could start an unsandboxed block; through the address file
    it could redirect the text omnigent types to another block.
    """
    server_socket = Path(parse_unix_endpoint(resolve_rex_endpoint()))
    sandbox = with_denied_unix_sockets(sandbox, [server_socket])
    hidden = address_file.parent.resolve()
    return replace(sandbox, mask_paths=[*(sandbox.mask_paths or []), hidden])


def reap_orphaned_rex_terminal(entry: Path, owner_pid: int) -> bool:
    """Destroy a dead owner's Rex session and remove its terminal directory.

    :param entry: The terminal's private directory, e.g. ``/tmp/omnigent-terminal-ab12``.
    :param owner_pid: The dead owner's pid, for the log.
    :returns: Whether the directory was removed. It stays for a later sweep when no server
        answered, since a server that restores sessions would bring this one back.
    """
    try:
        address: RexAddress | None = read_rex_address(rex_address_file(entry))
    except RexTerminalGone:
        # Never launched, or the address is unreadable: no session to destroy.
        address = None
    if address is not None:
        try:
            answered = close(address)
        except _REX_CALL_ERRORS as error:
            logger.warning(
                "Could not reap Rex terminal %s; preserving it for retry: %r", entry, error
            )
            return False
        if not answered:
            logger.warning(
                "No Rex server answered at %s for orphaned terminal %s; preserving it for retry",
                address.endpoint,
                entry,
            )
            return False
    shutil.rmtree(entry, ignore_errors=True)
    logger.warning(
        "orphan sweep reaped terminal instance dir %s (Rex session %s, owner pid %s no "
        "longer running)",
        entry.name,
        address.session_id if address is not None else "never launched",
        owner_pid,
    )
    return True
