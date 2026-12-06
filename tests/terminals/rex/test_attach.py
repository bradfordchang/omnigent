"""The attach viewer, run as the native CLIs run it, under a pseudo-terminal.

Each test starts the viewer with ``attach_command``'s argv on a real throwaway
Rex server and drives it as a user's terminal would: a pyte screen renders what
it prints, and the fake terminal answers the queries it sees, as a real one does.
"""

from __future__ import annotations

import asyncio
import os
import re
import signal
import subprocess
import termios
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pexpect
import psutil
import pytest

from omnigent.terminals.rex import attach as attach_module
from omnigent.terminals.rex.address import RexAddress, write_rex_address
from omnigent.terminals.rex.terminal import close, pane_process, pane_size, read_screen
from omnigent.util.multiplexer import REX_ADDRESS_FILENAME, attach_command
from tests._helpers.polling import poll_until
from tests._helpers.terminal_screen import TerminalScreen

_TIMEOUT_S = 15.0
# What the fake terminal answers, so an answer that got through is told from Rex's.
_FAKE_ANSWERS = {
    "\x1b[c": "\x1b[?1;2c",
    "\x1b[6n": "\x1b[9;9R",
    "\x1b]11;?\x07": "\x1b]11;rgb:1111/1111/1111\x07",
}
_STTY_STATE = re.compile(r"stty-state=(\S+)")


class UserTerminal:
    """A pexpect child seen through a terminal that renders it and answers its queries."""

    def __init__(self, argv: list[str], *, rows: int = 24, columns: int = 80) -> None:
        environment = {
            "PATH": os.environ["PATH"],
            "HOME": os.environ["HOME"],
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
        }
        self.child = pexpect.spawn(
            argv[0], argv[1:], dimensions=(rows, columns), encoding="utf-8", env=environment
        )
        self.screen = TerminalScreen(self.child)
        self.output = ""
        self.child.logfile_read = self

    def write(self, data: str) -> None:
        self.output += data
        self.screen.write(data)
        for query, answer in _FAKE_ANSWERS.items():
            if query in data:
                self.child.send(answer)

    def flush(self) -> None:
        """Satisfy pexpect's log-file protocol."""

    def shows(self, text: str, *, count: int = 1) -> str:
        return self.screen.wait_for(
            lambda screen: screen.count(text) >= count, timeout=_TIMEOUT_S, what=repr(text)
        )

    def finish(self) -> int | None:
        """Read to the end, then the child's exit status."""
        self.child.expect(pexpect.EOF, timeout=_TIMEOUT_S)
        self.child.close()
        return self.child.exitstatus


@pytest.fixture
def user_terminals() -> Iterator[Callable[..., UserTerminal]]:
    started: list[UserTerminal] = []

    def start(argv: list[str], **size: int) -> UserTerminal:
        started.append(UserTerminal(argv, **size))
        return started[-1]

    yield start
    for terminal in started:
        terminal.child.close(force=True)


def viewer(address: RexAddress) -> list[str]:
    return attach_command(address.address_file, "main")


def shows_on_rex(address: RexAddress, text: str) -> None:
    poll_until(lambda: text in read_screen(address), timeout_s=_TIMEOUT_S, interval_s=0.05)


def test_seed_shows_what_the_program_drew_on_the_alternate_screen(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    script = "printf 'main-line\\n\\033[?1049h\\033[Halt-line'; exec sleep 60"
    address = launch_rex_terminal(["/bin/sh", "-c", script])
    shows_on_rex(address, "alt-line")

    screen = user_terminals(viewer(address)).shows("alt-line")

    assert "main-line" not in screen


def test_seed_shows_the_main_screen(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "printf 'first\\nsecond\\n'; exec sleep 60"])
    shows_on_rex(address, "second")

    screen = user_terminals(viewer(address)).shows("second")

    assert screen.splitlines()[:2] == ["first", "second"]


def test_typed_input_reaches_the_program_and_its_echo_shows(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "echo ready; exec cat"])
    terminal = user_terminals(viewer(address))
    terminal.shows("ready")

    terminal.child.send("typed-here\r")

    # The pane's echo, then cat's copy.
    terminal.shows("typed-here", count=2)
    shows_on_rex(address, "typed-here\ntyped-here")


def test_keys_reach_the_program_while_the_users_terminal_reads_nothing(
    launch_rex_terminal: Callable[..., RexAddress],
) -> None:
    # tmux attach keeps passing keys while a slow terminal leaves its output unread.
    address = launch_rex_terminal(["/bin/sh", "-c", "seq 1 20000; exec cat"])
    shows_on_rex(address, "20000")
    argv = viewer(address)
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "TERM": "xterm-256color",
    }
    child = pexpect.spawn(argv[0], argv[1:], dimensions=(24, 80), env=environment)
    try:
        # The viewer prints only once its terminal is raw; nothing after this byte is read.
        child.read_nonblocking(size=1, timeout=_TIMEOUT_S)
        child.send("typed-unread")

        shows_on_rex(address, "typed-unread")
    finally:
        child.close(force=True)


def test_a_viewer_whose_terminal_reads_nothing_still_ends_and_puts_the_terminal_back(
    launch_rex_terminal: Callable[..., RexAddress],
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "seq 1 20000; exec cat"])
    shows_on_rex(address, "20000")
    argv = viewer(address)
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "TERM": "xterm-256color",
    }
    child = pexpect.spawn(argv[0], argv[1:], dimensions=(24, 80), env=environment)
    try:
        # The seed is far larger than a terminal's buffer. Once it starts to arrive,
        # nothing more is read, so the rest of it backs up behind the viewer.
        unread_after = 4096
        while unread_after > 0:
            unread_after -= len(child.read_nonblocking(size=unread_after, timeout=_TIMEOUT_S))
        assert not termios.tcgetattr(child.child_fd)[3] & termios.ICANON

        child.kill(signal.SIGTERM)

        poll_until(lambda: not child.isalive(), timeout_s=_TIMEOUT_S, interval_s=0.05)
        assert termios.tcgetattr(child.child_fd)[3] & termios.ICANON
    finally:
        child.close(force=True)


def test_the_terminal_takes_the_size_of_the_users_window(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    script = "trap 'echo size=$(stty size)' WINCH; echo ready; while :; do sleep 0.05; done"
    address = launch_rex_terminal(["/bin/sh", "-c", script], columns=100, rows=30)
    shows_on_rex(address, "ready")
    terminal = user_terminals(viewer(address), rows=24, columns=80)
    terminal.shows("size=24 80")

    terminal.child.setwinsize(40, 120)

    terminal.shows("size=40 120")
    assert (pane_size(address).columns, pane_size(address).rows) == (120, 40)


def test_a_program_that_exits_ends_the_viewer_with_status_zero(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "echo waiting; read line; exit 3"])
    terminal = user_terminals(viewer(address))
    terminal.shows("waiting")

    terminal.child.send("\r")

    assert terminal.finish() == 0
    assert "[exited]" in terminal.output


@pytest.mark.parametrize(
    ("signum", "line"), [(signal.SIGTERM, "[terminated]"), (signal.SIGHUP, "[lost tty]")]
)
def test_killing_the_viewer_leaves_the_program_running_and_the_terminal_as_it_was(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
    signum: signal.Signals,
    line: str,
) -> None:
    script = "printf '\\033[?1049h\\033[?1000;1006h\\033[?2004hfull-screen'; exec sleep 60"
    address = launch_rex_terminal(["/bin/sh", "-c", script])
    shows_on_rex(address, "full-screen")
    shell = (
        'echo "stty-state=$(stty -g)"; "$@"; echo "viewer-status=$?"; '
        'echo "stty-state=$(stty -g)"; echo wrapper-done; exec sleep 60'
    )
    terminal = user_terminals(["/bin/sh", "-c", shell, "sh", *viewer(address)])
    terminal.shows("full-screen")
    (shown,) = psutil.Process(terminal.child.pid).children()

    shown.send_signal(signum)

    terminal.shows("wrapper-done")
    assert "viewer-status=1" in terminal.output
    before, after = _STTY_STATE.findall(terminal.output)
    assert _settled_stty(before) == _settled_stty(after)
    assert line in terminal.output
    # The program's screen, mouse and paste modes were turned off on the way out.
    left = terminal.output.split("full-screen", 1)[1]
    assert all(mode in left for mode in ("\x1b[?1049l", "\x1b[?1000l", "\x1b[?2004l"))
    assert pane_process(address).alive


def test_two_viewers_show_the_same_terminal_at_once(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "echo ready; exec cat"])
    first, second = user_terminals(viewer(address)), user_terminals(viewer(address))
    first.shows("ready")
    second.shows("ready")

    first.child.send("from-first\r")
    first.shows("from-first", count=2)
    second.shows("from-first", count=2)
    second.child.send("from-second\r")

    first.shows("from-second", count=2)
    second.shows("from-second", count=2)


def test_a_destroyed_session_ends_the_viewer_cleanly(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    address = launch_rex_terminal(["/bin/sh", "-c", "echo running; exec sleep 60"])
    terminal = user_terminals(viewer(address))
    terminal.shows("running")

    close(address)

    assert terminal.finish() == 0
    assert "[terminal closed]" in terminal.output


def test_a_missing_address_file_is_a_clear_error(
    tmp_path: Path, user_terminals: Callable[..., UserTerminal]
) -> None:
    missing = tmp_path / "gone" / REX_ADDRESS_FILENAME
    terminal = user_terminals(attach_command(missing, "main"))

    assert terminal.finish() == 1
    assert f"can't find the terminal: no Rex terminal address at {missing}" in terminal.output


def test_without_a_terminal_the_viewer_refuses_to_start(tmp_path: Path) -> None:
    result = subprocess.run(
        attach_command(tmp_path / REX_ADDRESS_FILENAME, "main"),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_S,
    )

    assert result.returncode == 1
    assert "not a terminal" in result.stderr


def test_the_program_hears_one_answer_to_each_query(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
    tmp_path: Path,
) -> None:
    replies = tmp_path / "replies"
    script = (
        "stty raw -echo; printf '\\033[c\\033[6n\\033]11;?\\007\\033[c'; "
        f"printf queries-sent; exec cat > {replies}"
    )
    # The program starts when the viewer opens, so the viewer sees every query.
    address = launch_rex_terminal(["/bin/sh", "-c", script], start_on_attach=True)
    terminal = user_terminals(viewer(address))
    terminal.shows("queries-sent")

    # Anything the fake terminal answered went in ahead of this.
    terminal.child.send("end")
    poll_until(
        lambda: replies.read_bytes().endswith(b"end"), timeout_s=_TIMEOUT_S, interval_s=0.05
    )

    answers = replies.read_bytes().removesuffix(b"end")
    # Rex answers both device attribute requests and the cursor report, once each,
    # and leaves the background color request unanswered.
    assert re.fullmatch(rb"(\x1b\[\?[\d;]+c)\x1b\[\d+;\d+R\1", answers), answers
    assert not any(answer.encode() in answers for answer in _FAKE_ANSWERS.values())
    assert not any(query in terminal.output for query in _FAKE_ANSWERS)


def test_a_terminal_that_starts_on_first_attach_starts_when_the_viewer_opens(
    launch_rex_terminal: Callable[..., RexAddress],
    user_terminals: Callable[..., UserTerminal],
) -> None:
    script = "echo started-by-viewer; exec sleep 60"
    address = launch_rex_terminal(["/bin/sh", "-c", script], start_on_attach=True)
    time.sleep(0.5)  # A gated program prints nothing, however long it waits.
    assert "started-by-viewer" not in read_screen(address)

    user_terminals(viewer(address)).shows("started-by-viewer")


def _settled(modes: list[Any]) -> list[Any]:
    """Terminal modes without PENDIN, which the kernel sets on a return to canonical mode."""
    local = modes[3] & ~getattr(termios, "PENDIN", 0)
    return [*modes[:3], local, *modes[4:]]


def _settled_stty(state: str) -> str:
    """``stty -g`` output without PENDIN, as :func:`_settled`."""
    pending = getattr(termios, "PENDIN", 0)
    return re.sub(
        r"lflag=([0-9a-f]+)", lambda flags: f"lflag={int(flags[1], 16) & ~pending:x}", state
    )


def test_an_unexpected_error_still_puts_the_terminal_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    address = RexAddress(
        address_file=tmp_path / REX_ADDRESS_FILENAME,
        endpoint="unix:///nonexistent/s.sock",
        session_id="session:test",
        block_id="block:test",
        server_instance_id="instance",
        launch_dir=tmp_path,
        start_gate=None,
    )
    write_rex_address(address)

    def broken_view(_address: RexAddress) -> object:
        raise RuntimeError("view failed")

    monkeypatch.setattr(attach_module, "open_screen_view", broken_view)
    controller, user_side = os.openpty()
    try:
        modes = termios.tcgetattr(user_side)
        with pytest.raises(RuntimeError, match="view failed"):
            asyncio.run(
                attach_module.attach(address.address_file, stdin_fd=user_side, stdout_fd=user_side)
            )
        assert _settled(termios.tcgetattr(user_side)) == _settled(modes)
    finally:
        os.close(controller)
        os.close(user_side)
