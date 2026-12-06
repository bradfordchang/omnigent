"""The tmux commands omnigent's harness bridges send, answered for a Rex-backed terminal.

Temporary: delete this once the bridges call :mod:`omnigent.terminals.rex.terminal` directly.

The bridges run in their own processes and build ``tmux -S <socket> ...`` argv.
:func:`omnigent.util.multiplexer.run_multiplexer` hands an argv whose socket slot holds a
Rex address file here. Each command, flag and format string the bridges send maps onto a
typed operation, and the answer comes back as :func:`subprocess.run` reports a tmux run:
the exit status, stdout, and the stderr line tmux prints, so the callers' own parsing and
error handling classify it. Anything else fails with stderr naming it; tmux never runs.
"""

from __future__ import annotations

import asyncio
import getopt
import os
import queue
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from omnigent.terminals.rex.address import (
    RexAddress,
    RexServerUnreachable,
    RexTerminalGone,
    read_rex_address,
)
from omnigent.terminals.rex.protocol import RexError
from omnigent.terminals.rex.terminal import (
    PaneProcess,
    PaneSize,
    close,
    pane_process,
    pane_size,
    paste,
    read_screen,
    resize,
    send_keys,
    send_text,
)

# The only tmux target a Rex-backed terminal has, as tmux.json advertises it.
_TARGET = "main"
_PS_TIMEOUT_S = 5.0


class _TmuxFailure(Exception):
    """A command failed as tmux reports it: exit status 1 and this stderr line."""


@dataclass
class _Terminal:
    """The terminal one tmux invocation addresses; its address file is read once."""

    address_file: Path
    _address: RexAddress | None = None

    def address(self) -> RexAddress:
        if self._address is None:
            try:
                self._address = read_rex_address(self.address_file)
            except RexTerminalGone as error:
                raise _TmuxFailure(
                    f"no server running on {self.address_file} ({error})"
                ) from error
        return self._address


@dataclass(frozen=True)
class _Call:
    """One parsed command: its flags (``-l`` maps to ``""``) and its other words."""

    terminal: _Terminal
    flags: Mapping[str, str]
    args: Sequence[str]

    def address(self) -> RexAddress:
        return self.terminal.address()

    def require(self, flag: str, why: str) -> None:
        if flag not in self.flags:
            raise _TmuxFailure(f"{why}; the Rex adapter answers it only with {flag}")

    def one_arg(self, command: str) -> str:
        if len(self.args) != 1:
            raise _TmuxFailure(f"{command}: the Rex adapter answers exactly one argument")
        return self.args[0]


class _Buffers:
    """Paste buffers by terminal and name, held in this process between commands.

    ``load-buffer`` and the ``paste-buffer`` after it run as separate commands, and Rex
    has no buffers, so the text waits here, as it waits in a tmux server.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._texts: dict[tuple[Path, str], str] = {}

    def put(self, terminal: _Terminal, name: str, text: str) -> None:
        with self._lock:
            self._texts[terminal.address_file, name] = text

    def get(self, terminal: _Terminal, name: str) -> str:
        with self._lock:
            text = self._texts.get((terminal.address_file, name))
        if text is None:
            raise _TmuxFailure(f"no buffer {name}")
        return text

    def drop(self, terminal: _Terminal, name: str) -> None:
        with self._lock:
            self._texts.pop((terminal.address_file, name), None)


_BUFFERS = _Buffers()


def _count(value: str, flag: str) -> int:
    if not value.isdigit():
        raise _TmuxFailure(f"{flag} {value!r} is not a count")
    return int(value)


def _send_keys(call: _Call) -> str:
    repeat = _count(call.flags.get("-N", "1"), "-N")
    if "-l" in call.flags:
        send_text(call.address(), "".join(call.args) * repeat)
    else:
        send_keys(call.address(), list(call.args) * repeat)
    return ""


def _copy_mode(call: _Call) -> str:
    # Rex keeps scrollback in each viewer, so typed keys always reach the program.
    call.require("-q", "copy-mode: a Rex terminal has no copy mode to enter")
    return ""


def _load_buffer(call: _Call) -> str:
    call.require("-b", "load-buffer: an unnamed buffer")
    path = call.one_arg("load-buffer")
    if path == "-":
        raise _TmuxFailure("load-buffer: the Rex adapter answers only a file, not stdin")
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        raise _TmuxFailure(f"{error.strerror}: {path}") from error
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _TmuxFailure(f"load-buffer: {path} is not UTF-8 text") from error
    _BUFFERS.put(call.terminal, call.flags["-b"], text)
    return ""


def _paste_buffer(call: _Call) -> str:
    call.require("-b", "paste-buffer: the most recent buffer")
    name = call.flags["-b"]
    paste(call.address(), _BUFFERS.get(call.terminal, name), bracketed="-p" in call.flags)
    if "-d" in call.flags:
        _BUFFERS.drop(call.terminal, name)
    return ""


def _capture_pane(call: _Call) -> str:
    call.require("-p", "capture-pane: capturing into a buffer")
    return read_screen(call.address(), join_wrapped="-J" in call.flags)


@dataclass(frozen=True)
class _Format[T]:
    """A format string's answer: what to read from Rex and how to print it."""

    read: Callable[[RexAddress], T]
    render: Callable[[T], str]


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _pane_tty(process: PaneProcess) -> str:
    # Not psutil's terminal(): it memoizes the device map, so a newer pty reads as none.
    if process.pane_pid is None:
        return ""
    try:
        listed = subprocess.run(
            ["ps", "-o", "tty=", "-p", str(process.pane_pid)],
            capture_output=True,
            text=True,
            timeout=_PS_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    name = listed.stdout.strip()
    return f"/dev/{name}" if name and "?" not in name else ""


def _size_and_policy(size: PaneSize) -> str:
    if size.owner is not None:
        # Rex ignores every other client's resize while one owns the block.
        raise _TmuxFailure(
            f"display-message: client {size.owner} owns the size of this Rex terminal, "
            "so no window-size policy applies"
        )
    # With no owner, a Rex block keeps the size last asked for, as tmux's manual does.
    return f"{size.columns} {size.rows} manual"


# Every format string the bridges pass to ``display-message -p``.
_DISPLAY_FORMATS: dict[str, _Format[Any]] = {
    "#{pane_pid}": _Format(pane_process, lambda process: _text(process.pane_pid)),
    "#{pane_dead}": _Format(pane_process, lambda process: "0" if process.alive else "1"),
    "#{?pane_id,#{pane_dead} #{pane_dead_status},missing}": _Format(
        pane_process,
        lambda process: "0 " if process.alive else f"1 {_text(process.exit_status)}",
    ),
    "#{pane_tty}": _Format(pane_process, _pane_tty),
    "#{window_width} #{window_height} #{window-size}": _Format(pane_size, _size_and_policy),
}
# Formats the bridges send that Rex has no value for.
_UNANSWERED_FORMATS = {
    "#{window_activity}": "Rex reports no time of a terminal's last output",
}
# A Rex terminal has no tmux client: Rex.app and the web view are Rex clients, which
# can show neither a tmux popup nor a keypress time. So these list no clients.
_CLIENT_FORMATS = frozenset({"#{client_name}", "#{client_control_mode} #{client_activity}"})
# Window options the bridges read and restore. Rex sizes a block to the client that
# owns it, else to the last request, so restoring a sizing policy already holds.
_WINDOW_OPTIONS = frozenset({"window-size"})


def _display_message(call: _Call) -> str:
    call.require("-p", "display-message: showing a message on a status line")
    template = call.one_arg("display-message")
    if template in _UNANSWERED_FORMATS:
        raise _TmuxFailure(
            f"display-message: {template} has no Rex answer: {_UNANSWERED_FORMATS[template]}"
        )
    answer = _DISPLAY_FORMATS.get(template)
    if answer is None:
        raise _TmuxFailure(f"display-message: the Rex adapter does not answer {template!r}")
    return f"{answer.render(answer.read(call.address()))}\n"


def _list_clients(call: _Call) -> str:
    template = call.flags.get("-F")
    if template not in _CLIENT_FORMATS:
        raise _TmuxFailure(f"list-clients: the Rex adapter does not answer {template!r}")
    pane_process(call.address())
    return ""


def _has_session(call: _Call) -> str:
    pane_process(call.address())
    return ""


def _kill_session(call: _Call) -> str:
    address = call.address()
    pane_process(address)
    if not close(address):
        raise RexServerUnreachable(f"no Rex server is listening at {address.endpoint}")
    return ""


def _resize_window(call: _Call) -> str:
    address = call.address()
    current = pane_size(address)
    columns = _count(call.flags.get("-x", str(current.columns)), "-x")
    rows = _count(call.flags.get("-y", str(current.rows)), "-y")
    applied = resize(address, columns, rows)
    if (applied.columns, applied.rows) != (columns, rows):
        raise _TmuxFailure(
            f"resize-window: client {applied.owner} owns the size of this Rex terminal, "
            f"which stays {applied.columns}x{applied.rows}"
        )
    return ""


def _window_option(call: _Call, command: str) -> str:
    call.require("-w", f"{command}: a server or session option")
    option = call.args[0] if call.args else ""
    if option not in _WINDOW_OPTIONS:
        raise _TmuxFailure(f"{command}: the Rex adapter does not answer option {option!r}")
    return option


def _show_options(call: _Call) -> str:
    call.require("-v", "show-options: an option name with its value")
    _window_option(call, "show-options")
    # Rex has no window options, so none is set on the window and tmux prints nothing.
    return ""


def _set_option(call: _Call) -> str:
    _window_option(call, "set-option")
    return ""


@dataclass(frozen=True)
class _Command:
    """One tmux command: its flags as a getopt spec, and its answer on Rex."""

    options: str
    run: Callable[[_Call], str]


# Every tmux command the bridges send.
_COMMANDS: dict[str, _Command] = {
    "send-keys": _Command("lN:t:", _send_keys),
    "copy-mode": _Command("qt:", _copy_mode),
    "load-buffer": _Command("b:", _load_buffer),
    "paste-buffer": _Command("dpb:t:", _paste_buffer),
    "capture-pane": _Command("Jpt:", _capture_pane),
    "display-message": _Command("pt:", _display_message),
    "list-clients": _Command("F:t:", _list_clients),
    "has-session": _Command("t:", _has_session),
    "kill-session": _Command("t:", _kill_session),
    "resize-window": _Command("t:x:y:", _resize_window),
    "show-options": _Command("vwt:", _show_options),
    "set-option": _Command("uwt:", _set_option),
}
# Commands the bridges send that a Rex terminal cannot carry out.
_UNANSWERED_COMMANDS = {
    "display-popup": "a Rex terminal has no tmux client to show a popup on",
}


def _run_command(terminal: _Terminal, words: Sequence[str]) -> str:
    name, *rest = words
    if name in _UNANSWERED_COMMANDS:
        raise _TmuxFailure(f"{name}: {_UNANSWERED_COMMANDS[name]}")
    command = _COMMANDS.get(name)
    if command is None:
        raise _TmuxFailure(f"unknown command: {name}")
    try:
        pairs, args = getopt.getopt(rest, command.options)
    except getopt.GetoptError as error:
        raise _TmuxFailure(f"command {name}: {error.msg}") from error
    flags = dict(pairs)
    target = flags.get("-t", _TARGET)
    if target != _TARGET:
        raise _TmuxFailure(f"can't find session: {target}")
    return command.run(_Call(terminal, flags, args))


@dataclass(frozen=True)
class _Answer:
    returncode: int
    stdout: str
    stderr: str


def _answer(argv: Sequence[str | os.PathLike[str]]) -> _Answer:
    """Run ``tmux -S <address file> <command> [; <command>]...`` against Rex.

    As tmux does, a batch stops at its first failing command.
    """
    words = [os.fspath(word) for word in argv]
    if len(words) < 3 or Path(words[0]).name != "tmux" or words[1] != "-S":
        return _Answer(1, "", f"the Rex adapter answers only tmux -S <address file>: {words}\n")
    terminal = _Terminal(Path(words[2]))
    commands: list[list[str]] = [[]]
    for word in words[3:]:
        if word == ";":
            commands.append([])
        else:
            commands[-1].append(word)
    printed: list[str] = []
    for command in filter(None, commands):
        try:
            printed.append(_run_command(terminal, command))
        except _TmuxFailure as failure:
            return _Answer(1, "".join(printed), f"{failure}\n")
        except RexServerUnreachable as error:
            gone = f"no server running on {terminal.address_file} ({error})"
            return _Answer(1, "".join(printed), f"{gone}\n")
        except RexTerminalGone as error:
            return _Answer(1, "".join(printed), f"can't find session: {_TARGET} ({error})\n")
        except RexError as error:
            return _Answer(1, "".join(printed), f"Rex call failed: {error}\n")
    return _Answer(0, "".join(printed), "")


def _answer_within(argv: Sequence[str | os.PathLike[str]], timeout: float | None) -> _Answer:
    """:func:`_answer`, raising :class:`subprocess.TimeoutExpired` past ``timeout``.

    A command still running at the timeout finishes on its own thread, as a tmux
    server finishes a command whose client was killed.
    """
    results: queue.SimpleQueue[_Answer | BaseException] = queue.SimpleQueue()

    def answer() -> None:
        try:
            results.put(_answer(argv))
        except BaseException as error:  # noqa: BLE001 - re-raised on the calling thread
            results.put(error)

    worker = threading.Thread(target=answer, name="rex-tmux-adapter", daemon=True)
    worker.start()
    worker.join(timeout)
    words = [os.fspath(word) for word in argv]
    if worker.is_alive():
        raise subprocess.TimeoutExpired(words, timeout or 0.0)
    result = results.get_nowait()
    if isinstance(result, TimeoutError):
        # The typed operation's own bound passed first.
        raise subprocess.TimeoutExpired(words, timeout or 0.0) from result
    if isinstance(result, BaseException):
        raise result
    return result


def _output(text: str, captured: bool, as_text: bool) -> str | bytes | None:
    if not captured:
        return None
    return text if as_text else text.encode()


def run_tmux(
    argv: Sequence[str | os.PathLike[str]],
    *,
    check: bool = False,
    capture_output: bool = False,
    text: bool = False,
    timeout: float | None = None,
    stdin: int | None = None,
    stdout: int | None = None,
    stderr: int | None = None,
) -> subprocess.CompletedProcess[Any]:
    """Answer a tmux argv for a Rex-backed terminal as :func:`subprocess.run` reports tmux.

    Takes the keyword arguments the bridges pass to :func:`subprocess.run` and
    :class:`subprocess.Popen`; a fire-and-forget ``Popen`` caller gets the finished
    result instead of a process. ``stdin`` is ignored: no command reads it.
    """
    del stdin
    answer = _answer_within(argv, timeout)
    completed = subprocess.CompletedProcess(
        [os.fspath(word) for word in argv],
        answer.returncode,
        _output(answer.stdout, capture_output or stdout == subprocess.PIPE, text),
        _output(answer.stderr, capture_output or stderr == subprocess.PIPE, text),
    )
    if check:
        completed.check_returncode()
    return completed


class RexTmuxProcess:
    """What :func:`asyncio.create_subprocess_exec` returns, for a tmux argv answered by Rex.

    The answer is worked out on a thread when :meth:`communicate` runs, so the caller's
    ``asyncio.wait_for`` bounds it. :meth:`kill` does nothing: an abandoned answer ends
    on its own within the typed operations' timeout. A stream that is not piped reads
    as empty.
    """

    def __init__(self, argv: Sequence[str], *, stdout: int | None, stderr: int | None) -> None:
        self._argv = list(argv)
        self._pipes = (stdout == subprocess.PIPE, stderr == subprocess.PIPE)
        self.returncode: int | None = None

    async def communicate(self) -> tuple[bytes, bytes]:
        answer = await asyncio.to_thread(_answer, self._argv)
        self.returncode = answer.returncode
        return (
            answer.stdout.encode() if self._pipes[0] else b"",
            answer.stderr.encode() if self._pipes[1] else b"",
        )

    def kill(self) -> None:
        """Nothing to kill; the answer's thread finishes by itself."""


async def spawn_tmux(
    argv: Sequence[str], *, stdout: int | None = None, stderr: int | None = None
) -> RexTmuxProcess:
    """:func:`asyncio.create_subprocess_exec` for a tmux argv a Rex-backed terminal answers."""
    return RexTmuxProcess(argv, stdout=stdout, stderr=stderr)
