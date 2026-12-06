"""omnigent's own terminal object running in a real throwaway Rex server.

Each terminal is made by ``create_terminal_instance`` with the Rex backend selected, so
these drive the same path the registry and ``sys_terminal`` tools take.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import logging
import os
import socket
import sys
import textwrap
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

import omnigent.inner.terminal as terminal_mod
from omnigent.inner.datamodel import OSEnvSandboxSpec, OSEnvSpec, TerminalEnvSpec
from omnigent.inner.terminal import (
    TerminalInstance,
    TmuxUnavailableError,
    create_terminal_instance,
)
from omnigent.inner.terminal_lifecycle import (
    TERMINAL_INSTANCE_ID_ENV,
    TERMINAL_LAUNCH_ID_ENV,
    TERMINAL_LAUNCH_SESSION_ID_ENV,
)
from omnigent.native import owner_claim
from omnigent.terminals.rex.address import read_rex_address
from omnigent.terminals.rex.control import call_sync
from omnigent.terminals.rex.instance import RexTerminalInstance, TmuxCallInRexTerminal
from omnigent.terminals.rex.launch_trampoline import TERMINAL_VARIABLES
from omnigent.terminals.rex.protocol import parse_unix_endpoint
from omnigent.terminals.rex.server import REX_SERVER_ENV
from omnigent.terminals.rex.terminal import RexLaunchSpec, launch
from omnigent.terminals.shell_inspection import ShellState
from omnigent.util.multiplexer import (
    TERMINAL_BACKEND_ENV,
    configured_backend_unavailable_reason,
    rex_address_file,
)
from omnigent.util.tmux_compat import tmux_unavailable_reason
from tests._helpers.polling import poll_until, poll_until_async
from tests._helpers.rex_server import RexServer

_FUNNELS = frozenset({"_tmux", "_tmux_output", "_tmux_output_sync", "_tmux_base_cmd"})
# TerminalInstance methods that reach a tmux funnel yet need no Rex override, each with
# the reason. A method missing from both this map and RexTerminalInstance fails the guard.
_FUNNEL_CALLERS_WITHOUT_OVERRIDE: dict[str, str] = {}
_LIFECYCLE_VARIABLES = {
    TERMINAL_INSTANCE_ID_ENV,
    TERMINAL_LAUNCH_ID_ENV,
    TERMINAL_LAUNCH_SESSION_ID_ENV,
}
_DUMP_ENV = textwrap.dedent(
    """
    import json, os, sys, time
    with open(sys.argv[1] + ".tmp", "w") as out:
        json.dump({"env": dict(os.environ), "cwd": os.getcwd()}, out)
    os.replace(sys.argv[1] + ".tmp", sys.argv[1])
    time.sleep(600)
    """
)
_SANDBOX_PROBE = textwrap.dedent(
    """
    import json, os, socket
    out, rex_socket, open_socket, address_file = input().split()

    def attempt(action):
        try:
            action()
        except OSError as error:
            return error.strerror
        return "allowed"

    def connect(path):
        with socket.socket(socket.AF_UNIX) as probe:
            probe.connect(path)

    def write_address():
        with open(address_file, "w") as file:
            file.write("{}")

    staged = out + ".staged"
    with open(staged, "w") as file:
        file.write("{}")
    result = {
        "rex_variables": sorted(name for name in os.environ if name.startswith("REX_")),
        "rex_socket": attempt(lambda: connect(rex_socket)),
        "open_socket": attempt(lambda: connect(open_socket)),
        "write_address": attempt(write_address),
        "read_address": attempt(lambda: open(address_file).read()),
        "replace_address": attempt(lambda: os.replace(staged, address_file)),
        "move_address_dir": attempt(
            lambda: os.rename(os.path.dirname(address_file), out + ".moved")
        ),
    }
    with open(out + ".tmp", "w") as file:
        json.dump(result, file)
    os.replace(out + ".tmp", out)
    """
)

Start = Callable[..., Awaitable[TerminalInstance]]


def _rex_backend(monkeypatch: pytest.MonkeyPatch, endpoint: str) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "rex")
    monkeypatch.setenv(REX_SERVER_ENV, endpoint)


@pytest.fixture
async def start_terminal(
    rex_endpoint: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> AsyncIterator[Start]:
    """Create and launch Rex-backed terminals, closing them after the test."""
    _rex_backend(monkeypatch, rex_endpoint)
    started: list[TerminalInstance] = []

    async def start(
        command: str,
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: Path = tmp_path,
        sandbox: str = "none",
        **spec: Any,
    ) -> TerminalInstance:
        created = create_terminal_instance(
            name="shell",
            session_key=uuid.uuid4().hex[:8],
            spec=TerminalEnvSpec(
                command=command,
                args=args,
                env=env or {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                inherit_env=False,
                os_env=OSEnvSpec(
                    type="caller_process",
                    cwd=str(cwd),
                    sandbox=OSEnvSandboxSpec(type=sandbox, allow_network=True),
                ),
                **spec,
            ),
        )
        started.append(created.instance)
        await created.instance.launch(cwd=created.cwd)
        return created.instance

    yield start
    for instance in started:
        await instance.close()


async def _screen_shows(instance: TerminalInstance, text: str, **read: Any) -> str:
    screens = [""]

    async def shows() -> bool:
        screens[0] = (await instance.read(**read)).get("screen", "")
        return text in screens[0]

    deadline = time.monotonic() + 10
    while not await shows():
        assert time.monotonic() < deadline, f"{text!r} never showed; last screen {screens[0]!r}"
        await asyncio.sleep(0.05)
    return screens[0]


def _sessions(endpoint: str) -> set[str]:
    return {session["session_id"] for session in call_sync(endpoint, "session.list")["sessions"]}


def _address_of(instance: TerminalInstance) -> Any:
    return read_rex_address(instance.socket_path)


def test_every_base_method_that_reaches_tmux_has_a_rex_override() -> None:
    source = textwrap.dedent(inspect.getsource(TerminalInstance))
    (cls,) = ast.parse(source).body
    assert isinstance(cls, ast.ClassDef)
    reaching_tmux = {
        method.name
        for method in cls.body
        if isinstance(method, ast.FunctionDef | ast.AsyncFunctionDef)
        for node in ast.walk(method)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
        and node.attr in _FUNNELS
    }
    overridden = set(vars(RexTerminalInstance))

    assert reaching_tmux, "the scan found no tmux calls; it no longer reads the base class"
    assert reaching_tmux - overridden - set(_FUNNEL_CALLERS_WITHOUT_OVERRIDE) == set()
    assert overridden >= _FUNNELS


async def test_every_tmux_funnel_refuses_to_run_on_a_rex_terminal(tmp_path: Path) -> None:
    instance = RexTerminalInstance(
        name="shell",
        session_key="s1",
        socket_path=rex_address_file(tmp_path),
        private_dir=tmp_path,
        rex_endpoint="unix:///nonexistent/s.sock",
    )

    with pytest.raises(TmuxCallInRexTerminal, match="has-session"):
        instance._tmux_output_sync("has-session")
    with pytest.raises(TmuxCallInRexTerminal):
        instance._tmux_base_cmd()
    with pytest.raises(TmuxCallInRexTerminal):
        await instance._tmux("kill-server")
    with pytest.raises(TmuxCallInRexTerminal):
        await instance._tmux_output("capture-pane")


def test_an_unknown_backend_fails_terminal_creation_by_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "screen")

    with pytest.raises(TmuxUnavailableError, match="screen"):
        create_terminal_instance(
            "shell", "s1", TerminalEnvSpec(os_env=OSEnvSpec(cwd=str(tmp_path)))
        )


def test_an_unreachable_rex_server_fails_terminal_creation_with_a_remedy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _rex_backend(monkeypatch, f"unix://{tmp_path}/missing.sock")
    # Rex mode never needs tmux.
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(TmuxUnavailableError, match="No Rex server is listening"):
        create_terminal_instance(
            "shell", "s1", TerminalEnvSpec(os_env=OSEnvSpec(cwd=str(tmp_path)))
        )


def test_rex_readiness_passes_with_a_live_server_and_no_tmux(
    rex_endpoint: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _rex_backend(monkeypatch, rex_endpoint)
    monkeypatch.setenv("PATH", str(tmp_path))

    assert tmux_unavailable_reason() is not None
    assert configured_backend_unavailable_reason(tmux_unavailable_reason) is None


async def test_launch_gives_the_program_exactly_its_environment_and_cwd(
    start_terminal: Start, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AMBIENT_RUNNER_VARIABLE", "must not reach the pane")
    seen_file = tmp_path / "seen.json"
    workdir = tmp_path / "work"
    workdir.mkdir()
    requested = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PROBE": "a value with spaces"}

    instance = await start_terminal(
        sys.executable, ["-c", _DUMP_ENV, str(seen_file)], env=requested, cwd=workdir
    )
    poll_until(seen_file.exists, timeout_s=10, interval_s=0.05)
    seen = json.loads(seen_file.read_text())
    # macOS CoreFoundation sets this inside the Python process itself.
    added = set(seen["env"]) - set(requested) - {"__CF_USER_TEXT_ENCODING"}

    assert isinstance(instance, RexTerminalInstance)
    assert instance.socket_path == rex_address_file(instance.private_dir)
    assert instance.tmux_target == "main"
    # The private pbcopy helper's directory leads PATH, as it does in a tmux pane.
    helpers = str(instance.private_dir / "clipboard-bin")
    expected = {**requested, "PATH": os.pathsep.join([helpers, requested["PATH"]])}
    assert {name: seen["env"][name] for name in requested} == expected
    assert {name for name in added if not name.startswith("REX_")} <= {
        *TERMINAL_VARIABLES,
        "PWD",
        *_LIFECYCLE_VARIABLES,
    }
    assert seen["env"]["REX_BLOCK"] == _address_of(instance).block_id
    assert seen["cwd"] == str(workdir.resolve())


async def test_send_types_text_then_presses_each_key(
    start_terminal: Start, tmp_path: Path
) -> None:
    capture = tmp_path / "typed"
    instance = await start_terminal(
        "/bin/sh", ["-c", 'stty raw -echo; exec cat > "$0"', str(capture)]
    )
    # The redirect creates the file after stty has set raw mode.
    await poll_until_async(capture.exists, timeout_s=10)

    sent = await instance.send("héllo", keys="Enter C-c BTab")
    poll_until(
        lambda: capture.exists() and capture.read_bytes().endswith(b"\x1b[Z"),
        timeout_s=10,
        interval_s=0.02,
    )

    assert sent == {"status": "sent"}
    assert capture.read_bytes() == "héllo".encode() + b"\r\x03\x1b[Z"


async def test_typed_text_and_the_screen_never_reach_debug_logs(
    start_terminal: Start, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    # Short, since a frame log shows only a long message's head and tail.
    secret = f"pw-{uuid.uuid4().hex[:8]}"
    instance = await start_terminal("/bin/cat", [])

    await instance.send(secret)
    screen = await _screen_shows(instance, secret)

    assert secret in screen
    assert secret not in caplog.text


async def test_read_returns_the_screen_scrollback_and_joined_lines(
    start_terminal: Start,
) -> None:
    long_line = "W" * 150
    instance = await start_terminal(
        "/bin/sh",
        [
            "-c",
            f'i=1; while [ $i -le 60 ]; do echo "line $i"; i=$((i+1)); done; '
            f"echo {long_line}; echo end; exec sleep 600",
        ],
    )

    visible = await _screen_shows(instance, "end")
    with_history = (await instance.read(scrollback=20))["screen"]
    joined = (await instance.read(join_wrapped=True))["screen"]

    assert len(visible.splitlines()) == 24
    assert "line 40" not in visible
    assert "line 40" in with_history
    assert len(with_history.splitlines()) == 44
    assert long_line not in visible
    assert long_line in joined.splitlines()
    assert instance.last_pane_text() is not None


@pytest.mark.parametrize(
    ("script", "keep", "status", "exit_signal"),
    [
        ("exit 7", True, 7, None),
        ("kill -TERM $$", True, None, "SIGTERM"),
        ("exit 7", False, None, None),
    ],
    ids=["kept-exit-7", "kept-sigterm", "not-kept"],
)
async def test_exit_reports_status_signal_and_last_output(
    start_terminal: Start, script: str, keep: bool, status: int | None, exit_signal: str | None
) -> None:
    instance = await start_terminal(
        "/bin/sh",
        ["-c", f"echo last words; sleep 0.5; {script}"],
        keep_alive_after_exit=keep,
    )
    alive_at_start = await instance.is_alive()

    await _wait_until_dead(instance)

    assert alive_at_start
    assert (instance.last_exit_status(), instance.last_exit_signal()) == (status, exit_signal)
    exit_text = instance.last_exit_text()
    if keep:
        assert exit_text is not None and "last words" in exit_text
    else:
        assert exit_text is None


async def _wait_until_dead(instance: TerminalInstance) -> None:
    deadline = time.monotonic() + 10
    while await instance.is_alive():
        assert time.monotonic() < deadline, "the program never exited"
        await asyncio.sleep(0.05)


@pytest.mark.parametrize("keep", [True, False], ids=["kept", "not-kept"])
async def test_the_threaded_watcher_reports_idle_after_output_stops_then_exit(
    start_terminal: Start, keep: bool
) -> None:
    instance = await start_terminal(
        "/bin/sh",
        ["-c", "for i in 1 2 3 4 5; do echo tick $i; sleep 0.1; done; echo done; sleep 2"],
        keep_alive_after_exit=keep,
    )
    idle_screens: list[str | None] = []
    exited = threading.Event()

    instance.start_idle_watcher_thread(
        on_idle=lambda: idle_screens.append(instance.last_pane_text()),
        on_exit=exited.set,
        idle_threshold_s=0.5,
        poll_interval_s=0.1,
    )
    poll_until(lambda: idle_screens, timeout_s=10, interval_s=0.05)
    poll_until(exited.is_set, timeout_s=15, interval_s=0.05)

    assert len(idle_screens) == 1
    assert "done" in (idle_screens[0] or "")
    assert not instance.running
    assert instance.last_exit_status() == (0 if keep else None)


async def test_the_asyncio_watcher_reports_idle_after_output_stops(
    start_terminal: Start, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(terminal_mod, "_IDLE_POLL_INTERVAL_SECONDS", 0.1)
    monkeypatch.setattr(terminal_mod, "_IDLE_THRESHOLD_SECONDS", 0.5)
    instance = await start_terminal(
        "/bin/sh", ["-c", "echo working; sleep 0.3; echo done; exec sleep 600"]
    )
    idle_screens: list[str | None] = []

    instance.start_idle_watcher(lambda: idle_screens.append(instance.last_pane_text()))
    await poll_until_async(lambda: idle_screens, timeout_s=10)

    assert "done" in (idle_screens[0] or "")


async def test_close_leaves_no_rex_session_and_no_files(
    start_terminal: Start, rex_endpoint: str
) -> None:
    instance = await start_terminal("/bin/sh", ["-c", "exec sleep 600"])
    address = _address_of(instance)
    assert address.session_id in _sessions(rex_endpoint)

    await instance.close()
    await instance.close()

    assert address.session_id not in _sessions(rex_endpoint)
    assert not instance.private_dir.exists()
    assert not address.launch_dir.exists()
    assert not instance.running


async def test_the_conversation_link_labels_the_rex_window(
    start_terminal: Start, rex_endpoint: str
) -> None:
    instance = await start_terminal("/bin/sh", ["-c", "exec sleep 600"])
    address = _address_of(instance)

    await instance.set_conversation_link("/c/conv_abc123")
    view = call_sync(rex_endpoint, "session.attach", {"session_id": address.session_id})["view"]

    assert [window["label"] for window in view["windows"]] == ["/c/conv_abc123"]


async def test_the_pane_pid_and_shell_inspection_read_only_the_blocks_own_tree(
    start_terminal: Start, tmp_path: Path
) -> None:
    # Another terminal on the same server must not make this one read as unknown.
    await start_terminal("/bin/sh", ["-c", "exec sleep 600"])
    shell = await start_terminal("/bin/bash", ["--norc", "--noprofile", "-i"])
    await _screen_shows(shell, "$")
    marker = tmp_path / "busy"

    idle = await shell.inspect_shell()
    await shell.send(f"touch {marker}; sleep 600")
    poll_until(marker.exists, timeout_s=10, interval_s=0.05)
    busy = await shell.inspect_shell()

    assert shell.pane_pid_sync() == _process_of(shell)
    assert idle.state is ShellState.IDLE
    assert (busy.state, busy.foreground) == (ShellState.BUSY, "sleep")


def _process_of(instance: TerminalInstance) -> int | None:
    from omnigent.terminals.rex.terminal import pane_process

    return pane_process(_address_of(instance)).pane_pid


async def test_after_a_server_restart_the_terminal_reads_dead_and_types_nothing(
    restoring_rex_server: RexServer, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _rex_backend(monkeypatch, restoring_rex_server.endpoint)
    created = create_terminal_instance(
        "shell",
        "s1",
        TerminalEnvSpec(command="/bin/cat", os_env=OSEnvSpec(cwd=str(tmp_path))),
    )
    instance = created.instance
    await instance.launch(cwd=created.cwd)
    address = _address_of(instance)
    marker = tmp_path / "typed-into-the-restored-shell"
    try:
        restoring_rex_server.restart()
        poll_until(
            lambda: address.session_id in _sessions(restoring_rex_server.endpoint),
            timeout_s=15,
            interval_s=0.1,
        )

        sent = await instance.send(f"touch {marker}")
        read = await instance.read()
        alive = await instance.is_alive()
    finally:
        await instance.close()
    time.sleep(0.5)  # custom-lint: disable=sleep-then-assert -- typed text would have run

    assert "no longer running" in sent["error"]
    assert "error" in read
    assert not alive
    assert not marker.exists()
    assert address.session_id not in _sessions(restoring_rex_server.endpoint)


def test_the_orphan_sweep_closes_only_a_dead_owners_rex_terminal(
    rex_endpoint: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dead_pid = 123456789
    monkeypatch.setattr(terminal_mod, "_terminals_tmp_root", lambda: tmp_path / "root")
    monkeypatch.setattr(terminal_mod, "_tmux_available", lambda: False)
    monkeypatch.setattr(terminal_mod, "_process_alive", lambda pid: pid != dead_pid)
    monkeypatch.setattr(owner_claim, "current_pid_namespace", lambda: "local-ns")
    monkeypatch.setattr(owner_claim, "current_boot_id", lambda: "local-boot")

    def rex_terminal(directory: Path, owner_pid: int | None) -> str:
        address_file = rex_address_file(directory)
        address_file.parent.mkdir(parents=True)
        if owner_pid is not None:
            (directory / owner_claim.OWNER_PID_FILENAME).write_text(
                f"{owner_pid}\npid_ns=local-ns\nboot=local-boot\n"
            )
        spec = RexLaunchSpec(
            argv=["/bin/sleep", "600"],
            env={"PATH": "/usr/bin:/bin"},
            cwd=tmp_path,
            label=f"omnigent/sweep:{directory.name}",
            window_label="sweep",
        )
        return launch(address_file, spec, endpoint=rex_endpoint).session_id

    dead = tmp_path / "root" / "omnigent-terminal-dead"
    live = tmp_path / "root" / "omnigent-terminal-live"
    dead_session = rex_terminal(dead, dead_pid)
    live_session = rex_terminal(live, os.getpid())
    untied_session = rex_terminal(tmp_path / "elsewhere", None)
    try:
        reaped = terminal_mod.reap_orphaned_terminals()
        remaining = _sessions(rex_endpoint)
    finally:
        for directory in (live, tmp_path / "elsewhere"):
            from omnigent.terminals.rex.terminal import close

            close(read_rex_address(rex_address_file(directory)))

    assert reaped == 1
    assert not dead.exists()
    assert live.exists()
    assert dead_session not in remaining
    assert {live_session, untied_session} <= remaining


def test_the_orphan_sweep_keeps_a_rex_terminal_while_its_server_is_down(
    dedicated_rex_server: RexServer, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dead_pid = 123456789
    root = tmp_path / "root"
    monkeypatch.setattr(terminal_mod, "_terminals_tmp_root", lambda: root)
    monkeypatch.setattr(terminal_mod, "_tmux_available", lambda: False)
    monkeypatch.setattr(terminal_mod, "_process_alive", lambda pid: pid != dead_pid)
    monkeypatch.setattr(owner_claim, "current_pid_namespace", lambda: "local-ns")
    monkeypatch.setattr(owner_claim, "current_boot_id", lambda: "local-boot")
    directory = root / "omnigent-terminal-dead"
    rex_address_file(directory).parent.mkdir(parents=True)
    (directory / owner_claim.OWNER_PID_FILENAME).write_text(
        f"{dead_pid}\npid_ns=local-ns\nboot=local-boot\n"
    )
    spec = RexLaunchSpec(
        argv=["/bin/sleep", "600"],
        env={"PATH": "/usr/bin:/bin"},
        cwd=tmp_path,
        label="omnigent/sweep:down",
        window_label="sweep",
    )
    launch(rex_address_file(directory), spec, endpoint=dedicated_rex_server.endpoint)

    dedicated_rex_server.stop()
    while_down = terminal_mod.reap_orphaned_terminals()
    kept = directory.exists()
    dedicated_rex_server.start()
    once_back = terminal_mod.reap_orphaned_terminals()

    assert (while_down, kept) == (0, True)
    assert once_back == 1
    assert not directory.exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="exercises the macOS seatbelt sandbox")
async def test_a_sandboxed_pane_cannot_reach_rex_or_its_address_and_has_no_rex_variables(
    start_terminal: Start, rex_endpoint: str, tmp_path: Path
) -> None:
    instance = await start_terminal(
        sys.executable,
        ["-c", _SANDBOX_PROBE],
        sandbox="darwin_seatbelt",
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "REX_SERVER": rex_endpoint},
    )
    address = _address_of(instance)
    private_dir = instance.private_dir.resolve()
    result_file = private_dir / "probe.json"
    # A socket the sandbox does not deny, so a refused Rex connect is the deny at work.
    open_socket_path = private_dir / "open.sock"
    with socket.socket(socket.AF_UNIX) as open_socket:
        open_socket.bind(str(open_socket_path))
        open_socket.listen()
        sent = await instance.send(
            " ".join(
                [
                    str(result_file),
                    parse_unix_endpoint(rex_endpoint),
                    str(open_socket_path),
                    str(instance.socket_path.resolve()),
                ]
            )
        )
        poll_until(result_file.exists, timeout_s=20, interval_s=0.05)
    result = json.loads(result_file.read_text())

    assert sent == {"status": "sent"}
    assert result == {
        "rex_variables": [],
        "rex_socket": "Operation not permitted",
        "open_socket": "allowed",
        "write_address": "Operation not permitted",
        "read_address": "Operation not permitted",
        "replace_address": "Operation not permitted",
        "move_address_dir": "Operation not permitted",
    }
    assert read_rex_address(instance.socket_path) == address
