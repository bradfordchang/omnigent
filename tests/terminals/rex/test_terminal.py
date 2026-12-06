"""Typed Rex terminal operations against a real throwaway Rex server.

Where tmux is installed, input and screen reads are compared with what real tmux,
configured as omnigent configures it, delivers for the same program.
"""

from __future__ import annotations

import contextlib
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from omnigent.inner.terminal import _tmux_command_sequence, _tmux_managed_option_commands
from omnigent.terminals.rex.address import RexAddress, RexTerminalGone
from omnigent.terminals.rex.control import RexRequestTooLarge, call_sync
from omnigent.terminals.rex.terminal import (
    PaneSize,
    RexLaunchSpec,
    close,
    launch,
    pane_process,
    pane_size,
    paste,
    read_screen,
    release_start_gate,
    resize,
    send_keys,
    send_text,
    set_window_label,
)
from tests._helpers.polling import poll_until
from tests._helpers.rex_server import RexServer

# What Rex sets in every block to describe the terminal, as tmux sets TERM and TMUX.
REX_FORCED_VARIABLES = {
    "TERM",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "REX_BLOCK",
    "REX_BIN_DIR",
    "REX_SERVER",
}
# Each matches its own TERM: tmux-256color has khome=\E[1~, xterm-256color \E[H.
KEY_GAPS = {"Home": (b"\x1b[1~", b"\x1b[H"), "End": (b"\x1b[4~", b"\x1b[F")}
OMNIGENT_KEY_NAMES = [
    *("Enter", "Escape", "C-u", "C-c", "C-a", "C-k", "C-l", "C-o", "C-s", "BTab"),
    *("Space", "End", "Down", "Up", "Left", "Right", "Home", "Tab", "BSpace"),
    *("PPage", "NPage", "M-a", "M-x", "M-B", "C-d", "F1", "DC", "S-Up", "C-Left"),
]
RAW_CAPTURE = 'stty raw -echo; exec cat > "$0"'
BRACKETED_RAW_CAPTURE = f"printf '\\033[?2004h'; {RAW_CAPTURE}"

Launch = Callable[..., RexAddress]


@pytest.fixture
def launch_terminal(rex_endpoint: str, tmp_path: Path) -> Iterator[Launch]:
    """Launch terminals into a throwaway server and close them after the test."""
    addresses: list[RexAddress] = []

    def launch_one(argv: list[str], endpoint: str = rex_endpoint, **options: Any) -> RexAddress:
        spec = RexLaunchSpec(
            argv=argv,
            env=options.pop("env", {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}),
            cwd=options.pop("cwd", tmp_path),
            label=f"omnigent/test:{uuid.uuid4().hex[:8]}",
            window_label="test",
            **options,
        )
        address_file = tmp_path / f"rex-address-{len(addresses)}.json"
        address = launch(address_file, spec, endpoint=endpoint)
        addresses.append(address)
        return address

    yield launch_one
    for address in addresses:
        close(address)


@pytest.fixture(scope="module")
def tmux_binary() -> str:
    found = shutil.which("tmux")
    if found is None:
        pytest.skip("the differential needs real tmux")
    return found


@contextlib.contextmanager
def tmux_pane(
    tmux: str, command: list[str], *, columns: int = 80, rows: int = 24
) -> Iterator[list[str]]:
    """A private tmux server set up as omnigent sets up its own, running ``command``."""
    directory = Path(tempfile.mkdtemp(prefix="tmx-", dir="/tmp"))
    base = [tmux, "-S", str(directory / "t.sock"), "-f", "/dev/null"]
    new_session = ["new-session", "-d", "-s", "main", "-x", str(columns), "-y", str(rows)]
    sequence = [*_tmux_managed_option_commands(10000), [*new_session, shlex.join(command)]]
    # SHELL is the shell tmux runs the command with; the user's could print to the pane.
    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(directory),
        "SHELL": "/bin/sh",
    }
    subprocess.run([*base, *_tmux_command_sequence(sequence)], check=True, env=environment)
    try:
        yield base
    finally:
        subprocess.run([*base, "kill-server"], capture_output=True, check=False)
        shutil.rmtree(directory, ignore_errors=True)


def captured(capture: Path, ends_with: bytes) -> bytes:
    poll_until(
        lambda: capture.exists() and capture.read_bytes().endswith(ends_with),
        timeout_s=10,
        interval_s=0.02,
    )
    return capture.read_bytes()


def wait_for_screen(address: RexAddress, expected: str, **read: Any) -> str:
    screens = [""]

    def shows_expected() -> bool:
        screens[0] = read_screen(address, **read)
        return expected in screens[0]

    poll_until(shows_expected, timeout_s=10, interval_s=0.05)
    return screens[0]


def wait_for_exit(address: RexAddress) -> None:
    poll_until(lambda: not pane_process(address).alive, timeout_s=10, interval_s=0.05)


def test_the_program_gets_exactly_the_requested_env_and_cwd_with_no_value_in_any_argv(
    launch_terminal: Launch, tmp_path: Path
) -> None:
    secret = f"secret-{uuid.uuid4().hex}"
    requested = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path),
        "LANG": "C.UTF-8",
        "TOKEN": secret,
    }
    workdir = tmp_path / "work"
    workdir.mkdir()

    address = launch_terminal(
        ["/usr/bin/env"], env=requested, cwd=workdir, keep_after_exit=True, start_on_attach=True
    )
    trampoline = _command_line(pane_process(address).pane_pid)
    every_command_line = _command_line(None)
    release_start_gate(address)
    wait_for_exit(address)
    screen = read_screen(address, history_rows=None, join_wrapped=True)
    environment = dict(line.split("=", 1) for line in screen.splitlines() if "=" in line)
    cwd = launch_terminal(["/bin/pwd", "-P"], cwd=workdir, keep_after_exit=True)
    wait_for_exit(cwd)

    assert "launch_trampoline" in trampoline
    assert secret not in every_command_line
    assert not Path(trampoline.split()[-1]).exists()
    assert {k: v for k, v in environment.items() if k not in REX_FORCED_VARIABLES} == {
        **requested,
        "PWD": str(workdir),
    }
    assert environment["TERM"] == "xterm-256color"
    assert environment["REX_BLOCK"] == address.block_id
    assert read_screen(cwd, join_wrapped=True).splitlines()[0] == str(workdir.resolve())


@pytest.mark.parametrize(
    ("script", "exit_status", "exit_signal"),
    [("exit 7", 7, None), ("kill -TERM $$", None, "SIGTERM"), ("kill -KILL $$", None, "SIGKILL")],
    ids=["exit-7", "sigterm", "sigkill"],
)
def test_a_kept_terminal_reports_how_its_program_ended(
    launch_terminal: Launch, script: str, exit_status: int | None, exit_signal: str | None
) -> None:
    address = launch_terminal(
        ["/bin/sh", "-c", f"echo last words; {script}"], keep_after_exit=True
    )

    wait_for_exit(address)
    process = pane_process(address)

    assert (process.exit_status, process.exit_signal) == (exit_status, exit_signal)
    assert "last words" in read_screen(address)


def test_a_terminal_not_kept_after_exit_is_gone(launch_terminal: Launch) -> None:
    address = launch_terminal(["/bin/sh", "-c", "exit 3"], keep_after_exit=False)

    poll_until(lambda: _raises_gone(lambda: pane_process(address)), timeout_s=10, interval_s=0.05)

    for operation in _every_operation(address):
        with pytest.raises(RexTerminalGone):
            operation()


def test_start_on_attach_holds_the_program_until_the_gate_is_released(
    launch_terminal: Launch, tmp_path: Path
) -> None:
    marker = tmp_path / "started"
    address = launch_terminal(
        ["/bin/sh", "-c", 'touch "$0"; exec sleep 600', str(marker)], start_on_attach=True
    )
    assert address.start_gate is not None

    time.sleep(0.5)  # custom-lint: disable=sleep-then-assert -- the program must not start
    held = not marker.exists() and pane_process(address).alive
    release_start_gate(address)
    poll_until(marker.exists, timeout_s=10, interval_s=0.02)
    release_start_gate(address)

    assert held
    assert not address.launch_dir.exists()


def test_after_a_restart_every_operation_says_gone_and_types_nothing(
    restoring_rex_server: RexServer, launch_terminal: Launch, tmp_path: Path
) -> None:
    address = launch_terminal(["/bin/cat"], endpoint=restoring_rex_server.endpoint)
    marker = tmp_path / "typed-into-the-restored-shell"

    restoring_rex_server.restart()
    restored = _poll_restored_shell(restoring_rex_server.endpoint, address)
    for operation in [
        lambda: send_text(address, f"touch {marker}\r"),
        lambda: send_keys(address, [f"touch {marker}", "Enter"]),
        lambda: paste(address, f"touch {marker}\n", bracketed=True),
        *_every_operation(address),
    ]:
        with pytest.raises(RexTerminalGone):
            operation()
    close(address)
    time.sleep(0.5)  # custom-lint: disable=sleep-then-assert -- typed text would have run

    assert restored["last_exit"] is None
    assert not marker.exists()
    sessions = call_sync(restoring_rex_server.endpoint, "session.list")["sessions"]
    assert address.session_id not in {session["session_id"] for session in sessions}


def test_a_visible_read_after_a_clear_shows_only_the_screen_as_tmux_does(
    launch_terminal: Launch, tmux_binary: str
) -> None:
    script = (
        'i=1; while [ $i -le 40 ]; do echo "scroll $i"; i=$((i+1)); done; '
        "printf '\\033[2J\\033[H'; printf 'after clear  \\n\\033[31mred\\033[0m text\\n'; "
        "exec sleep 600"
    )
    address = launch_terminal(["/bin/sh", "-c", script], columns=30, rows=8)

    screen = wait_for_screen(address, "red text")
    with tmux_pane(tmux_binary, ["/bin/sh", "-c", script], columns=30, rows=8) as tmux:
        poll_until(lambda: "red text" in _tmux_capture(tmux), timeout_s=10, interval_s=0.05)
        tmux_screen = _tmux_capture(tmux)

    assert "scroll" not in screen
    assert screen == tmux_screen


def test_cells_a_program_skips_with_cursor_moves_read_as_spaces_as_tmux_does(
    launch_terminal: Launch, tmux_binary: str
) -> None:
    # Claude Code's renderer moves the cursor over blank cells instead of printing spaces.
    script = (
        "printf 'Claude\\033[1CCode\\033[3Cv2\\n\\033[4C? for shortcuts\\n"
        "\\033[31mred\\033[2Cgap\\033[0m\\n'; exec sleep 600"
    )
    address = launch_terminal(["/bin/sh", "-c", script], columns=40, rows=6)

    screen = wait_for_screen(address, "gap")
    colored = read_screen(address, escapes=True)
    with tmux_pane(tmux_binary, ["/bin/sh", "-c", script], columns=40, rows=6) as tmux:
        poll_until(lambda: "gap" in _tmux_capture(tmux), timeout_s=10, interval_s=0.05)
        tmux_screen = _tmux_capture(tmux)

    assert screen.splitlines()[:3] == ["Claude Code   v2", "    ? for shortcuts", "red  gap"]
    assert screen == tmux_screen
    assert "red  gap" in re.sub(r"\x1b\[[0-9;]*m", "", colored)


def test_reads_page_through_two_megabytes_of_scrollback(launch_terminal: Launch) -> None:
    line = "x" * 88
    script = (
        f"i=0; while [ $i -lt 20000 ]; do printf 'line %06d {line}\\n' $i; i=$((i+1)); done; "
        "echo done; exec sleep 600"
    )
    address = launch_terminal(["/bin/sh", "-c", script], columns=120, rows=10)

    visible = wait_for_screen(address, "done")
    history = read_screen(address, history_rows=None).splitlines()
    some_history = read_screen(address, history_rows=5).splitlines()

    assert visible.splitlines() == [f"line {n:06d} {line}" for n in range(19992, 20000)] + [
        "done",
        "",
    ]
    numbered = [row for row in history if row.startswith("line ")]
    assert len("\n".join(history)) > 2_000_000
    assert numbered == [f"line {n:06d} {line}" for n in range(20000)]
    assert some_history == [f"line {n:06d} {line}" for n in range(19987, 20000)] + ["done", ""]


def test_join_wrapped_joins_a_soft_wrapped_line(launch_terminal: Launch) -> None:
    token = "https://example.com/" + "a" * 40
    address = launch_terminal(["/bin/sh", "-c", f"echo {token}; exec sleep 600"], columns=20)

    wrapped = wait_for_screen(address, "aaaa")
    joined = read_screen(address, join_wrapped=True)

    assert token not in wrapped.splitlines()
    assert token in joined.splitlines()


def test_escapes_keep_colors(launch_terminal: Launch) -> None:
    address = launch_terminal(
        ["/bin/sh", "-c", "printf '\\033[31mwarning\\033[0m\\n'; exec sleep 600"]
    )

    plain = wait_for_screen(address, "warning")
    colored = read_screen(address, escapes=True)

    assert "\x1b" not in plain
    assert re.search(r"\x1b\[(?:[0-9;]*;)?(?:31|38;5;1)mwarning", colored)


def test_every_key_name_arrives_as_the_bytes_tmux_sends(
    launch_terminal: Launch, tmux_binary: str, tmp_path: Path
) -> None:
    # "#" separates the keys; "hello" and "bye" are words tmux types as text.
    names = ["hello", *OMNIGENT_KEY_NAMES, "bye"]
    words = [part for name in names for part in (name, "#")]
    rex_capture, tmux_capture = tmp_path / "rex.bin", tmp_path / "tmux.bin"
    address = launch_terminal(["/bin/sh", "-c", RAW_CAPTURE, str(rex_capture)])
    poll_until(rex_capture.exists, timeout_s=10, interval_s=0.02)

    send_keys(address, words)
    with tmux_pane(tmux_binary, ["/bin/sh", "-c", RAW_CAPTURE, str(tmux_capture)]) as tmux:
        poll_until(tmux_capture.exists, timeout_s=10, interval_s=0.02)
        subprocess.run([*tmux, "send-keys", "-t", "main", *words], check=True)
        tmux_bytes = captured(tmux_capture, b"bye#").split(b"#")
    rex_bytes = captured(rex_capture, b"bye#").split(b"#")

    differences = {
        name: (tmux_sent, rex_sent)
        for name, tmux_sent, rex_sent in zip(names, tmux_bytes, rex_bytes, strict=False)
        if tmux_sent != rex_sent
    }
    assert len(rex_bytes) == len(tmux_bytes) == len(names) + 1
    assert differences == KEY_GAPS


@pytest.mark.parametrize("program_enabled_it", [True, False], ids=["mode-on", "mode-off"])
def test_a_bracketed_paste_arrives_once_as_tmux_paste_buffer_p_sends_it(
    launch_terminal: Launch, tmux_binary: str, tmp_path: Path, program_enabled_it: bool
) -> None:
    text = "first line\nsecond line\r\n  third é\n"
    capture_program = BRACKETED_RAW_CAPTURE if program_enabled_it else RAW_CAPTURE
    rex_capture, tmux_capture = tmp_path / "rex.bin", tmp_path / "tmux.bin"
    address = launch_terminal(["/bin/sh", "-c", capture_program, str(rex_capture)])
    poll_until(rex_capture.exists, timeout_s=10, interval_s=0.02)

    paste(address, text, bracketed=True)
    send_text(address, "#")
    with tmux_pane(tmux_binary, ["/bin/sh", "-c", capture_program, str(tmux_capture)]) as tmux:
        poll_until(tmux_capture.exists, timeout_s=10, interval_s=0.02)
        subprocess.run([*tmux, "load-buffer", "-b", "p", "-"], input=text.encode(), check=True)
        subprocess.run([*tmux, "paste-buffer", "-p", "-d", "-b", "p", "-t", "main"], check=True)
        subprocess.run([*tmux, "send-keys", "-l", "-t", "main", "#"], check=True)
        tmux_bytes = captured(tmux_capture, b"#")
    rex_bytes = captured(rex_capture, b"#")

    assert rex_bytes == tmux_bytes
    wrapped = int(program_enabled_it)
    assert rex_bytes.count(b"\x1b[200~") == rex_bytes.count(b"\x1b[201~") == wrapped
    assert rex_bytes.count(b"third") == 1


def test_an_unbracketed_paste_is_never_wrapped_and_a_huge_paste_is_refused(
    launch_terminal: Launch, tmp_path: Path
) -> None:
    capture = tmp_path / "rex.bin"
    address = launch_terminal(["/bin/sh", "-c", BRACKETED_RAW_CAPTURE, str(capture)])
    poll_until(capture.exists, timeout_s=10, interval_s=0.02)

    with pytest.raises(RexRequestTooLarge):
        paste(address, "x" * 2_000_000, bracketed=True)
    paste(address, "one\ntwo\n", bracketed=False)

    assert captured(capture, b"two\r") == b"one\rtwo\r"


def test_resize_changes_the_reported_size(launch_terminal: Launch) -> None:
    address = launch_terminal(["/bin/cat"])

    resized = resize(address, 100, 30)

    assert resized == pane_size(address) == PaneSize(columns=100, rows=30, owner=None)


def test_the_window_label_shows_in_the_session_view(
    launch_terminal: Launch, rex_endpoint: str
) -> None:
    address = launch_terminal(["/bin/cat"])

    set_window_label(address, "omnigent: build agent")

    view = call_sync(
        rex_endpoint,
        "session.view",
        {"session_id": address.session_id},
        attach_session_id=address.session_id,
    )
    assert [window["label"] for window in view["windows"]] == ["omnigent: build agent"]


def test_close_is_idempotent_and_leaves_no_launch_spec(launch_terminal: Launch) -> None:
    address = launch_terminal(["/bin/cat"])

    close(address)
    close(address)

    with pytest.raises(RexTerminalGone):
        pane_process(address)
    assert not address.launch_dir.exists()


def _every_operation(address: RexAddress) -> list[Callable[[], object]]:
    return [
        lambda: send_text(address, "x"),
        lambda: send_keys(address, ["Enter"]),
        lambda: paste(address, "x", bracketed=True),
        lambda: read_screen(address),
        lambda: pane_process(address),
        lambda: pane_size(address),
        lambda: resize(address, 90, 20),
        lambda: set_window_label(address, "x"),
    ]


def _raises_gone(operation: Callable[[], object]) -> bool:
    try:
        operation()
    except RexTerminalGone:
        return True
    return False


def _poll_restored_shell(endpoint: str, address: RexAddress) -> dict[str, Any]:
    """The restored block's process, once its new shell runs."""
    results: list[dict[str, Any]] = []

    def shell_runs() -> bool:
        try:
            result = call_sync(
                endpoint,
                "com.superlogical.terminal.process",
                {"session_id": address.session_id, "block_id": address.block_id, "args": {}},
                attach_session_id=address.session_id,
            )
        except Exception:
            return False
        results.append(result)
        return result.get("child") is not None

    poll_until(shell_runs, timeout_s=15, interval_s=0.1)
    return results[-1]


def _command_line(pid: int | None) -> str:
    """One process's command line, or every process's when ``pid`` is None."""
    selection = ["-ax"] if pid is None else ["-p", str(pid)]
    return subprocess.run(
        ["ps", *selection, "-ww", "-o", "command="], capture_output=True, text=True, check=True
    ).stdout


def _tmux_capture(tmux: list[str]) -> str:
    return subprocess.run(
        [*tmux, "capture-pane", "-p", "-t", "main"], capture_output=True, text=True, check=True
    ).stdout
