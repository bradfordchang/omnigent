"""The callers that build tmux argv themselves, driving a Rex-backed terminal.

Each harness bridge's own injection entry point runs at a Rex address and at real
tmux. The pane runs a stand-in composer that records every byte it receives, shows
a bracketed paste as its draft and submits the draft on a carriage return. Each
bridge must deliver the message as one bracketed paste and a submit key, read the
stand-in's screen as it does tmux's, and send Rex the bytes it sends tmux. The
pane probes, the cost popup and claude's composer resize are checked at a Rex
address too.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

import pytest

from omnigent.harnesses.antigravity_native import bridge as antigravity
from omnigent.harnesses.antigravity_native import rpc as antigravity_rpc
from omnigent.harnesses.claude_native import bridge as claude
from omnigent.harnesses.cursor_native import bridge as cursor
from omnigent.harnesses.devin_native import bridge as devin
from omnigent.harnesses.goose_native import bridge as goose
from omnigent.harnesses.hermes_native import bridge as hermes
from omnigent.harnesses.kimi_native import bridge as kimi
from omnigent.harnesses.kiro_native import bridge as kiro
from omnigent.harnesses.qwen_native import bridge as qwen
from omnigent.native import native_cost_popup
from omnigent.terminals import ws_common
from omnigent.terminals.rex.address import RexAddress, read_rex_address
from omnigent.terminals.rex.control import RexControlConnection
from omnigent.terminals.rex.terminal import attach_live, close, pane_process, pane_size
from omnigent.util.multiplexer import run_multiplexer
from tests._helpers.polling import poll_until
from tests.terminals.rex.tmux_reference import tmux_pane

Launch = Callable[..., RexAddress]

ROWS = 24
MESSAGE = "hello from the web é"
PASTE_START, PASTE_END = b"\x1b[200~", b"\x1b[201~"
# Renders the idle screen, or the draft screen formatted with draft=, from a JSON layout.
STAND_IN = r"""
import json, os, sys, tty
received, delivered, ready, layout = sys.argv[1:5]
screens = json.loads(open(layout).read())
tty.setraw(0)
sys.stdout.write("\x1b[?2004h")


def render(draft=None):
    lines = screens["idle"] if draft is None else screens["draft"]
    text = "\r\n".join(line.format(draft=draft or "") for line in lines)
    sys.stdout.write("\x1b[H\x1b[2J" + text)
    sys.stdout.flush()


render()
open(ready, "w").close()
pending, draft, messages = b"", None, []
while chunk := os.read(0, 65536):
    with open(received, "ab") as log:
        log.write(chunk)
    pending += chunk
    if b"\x1b[200~" in pending and b"\x1b[201~" in pending:
        pasted, pending = pending.split(b"\x1b[200~", 1)[1].split(b"\x1b[201~", 1)
        draft = pasted.decode().replace("\r", " ").strip()
        render(draft)
    if draft is not None and b"\r" in pending:
        messages.append(draft)
        open(delivered + ".new", "w").write(json.dumps(messages))
        os.replace(delivered + ".new", delivered)
        draft, pending = None, b""
        render()
"""


def _rule(width: int) -> str:
    return "─" * width


def _framed(width: int) -> str:
    """Kimi's input row, padded so the frame's right edge stays put."""
    return f" │ > {{draft:<{width - 7}}}│"


@dataclass(frozen=True)
class Screen:
    """What the stand-in shows: its width, and its lines idle and with a draft."""

    width: int
    idle: list[str]
    # Formatted with draft=; the idle lines when None.
    draft: list[str] | None = None


@dataclass(frozen=True)
class Bridge:
    """A bridge, a screen its readiness reads accept, and how to inject through it."""

    module: ModuleType
    screen: Screen
    inject: Callable[[ModuleType, Path], None]
    # Patches a bridge needs to run outside a live session, beyond its pane.
    prepare: Callable[[pytest.MonkeyPatch, Path], None] = lambda _patch, _root: None
    # Bytes a bridge sends whose Rex encoding differs from tmux's: (tmux, Rex).
    key_gaps: dict[bytes, bytes] = field(default_factory=dict)


def _inject_message(module: ModuleType, bridge_dir: Path) -> None:
    module.inject_user_message(bridge_dir, content=MESSAGE, timeout_s=10.0)


def _inject_via_tui(module: ModuleType, bridge_dir: Path) -> None:
    module.inject_user_message_via_tui(bridge_dir, content=MESSAGE, timeout_s=10.0)


def _claude_root(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setattr(claude, "_TRUSTED_PARENT", root)
    monkeypatch.setattr(claude, "_BRIDGE_ROOT", root)


def _no_hermes_store(monkeypatch: pytest.MonkeyPatch, _root: Path) -> None:
    # Store confirmation reads Hermes's own database, not the terminal.
    monkeypatch.setattr(hermes, "_state_db_path", lambda _bridge_dir: None)


def _prompt(width: int, prompt: str, placeholder: str = "", *, frame: bool = True) -> Screen:
    """A composer row between rules, showing ``placeholder`` until it holds a draft."""
    rule = [_rule(width)] if frame else []
    return Screen(
        width,
        [_rule(width), f"{prompt}{placeholder}", *rule],
        [_rule(width), f"{prompt}{{draft}}", *rule],
    )


_KIMI_FRAME = f" ╭{_rule(56)}╮", _framed(60), f" ╰{_rule(56)}╯", " context: 0%"
BRIDGES = {
    "claude": Bridge(claude, _prompt(120, "❯ "), _inject_message, prepare=_claude_root),
    "cursor": Bridge(
        cursor,
        _prompt(80, " → ", "Plan, search, build anything"),
        _inject_message,
        # The composer clear presses End.
        key_gaps={b"\x1b[4~": b"\x1b[F"},
    ),
    "devin": Bridge(
        devin,
        _prompt(100, "❯ ", "Ask Devin to build features, fix bugs, or work on your code"),
        _inject_message,
    ),
    "goose": Bridge(goose, _prompt(80, "( O)> ", frame=False), _inject_message),
    "hermes": Bridge(
        hermes, _prompt(80, "❯ ", frame=False), _inject_message, prepare=_no_hermes_store
    ),
    "kimi": Bridge(kimi, Screen(60, list(_KIMI_FRAME)), _inject_message),
    "kiro": Bridge(
        kiro, _prompt(80, "", "ask a question or describe a task", frame=False), _inject_message
    ),
    "antigravity": Bridge(
        antigravity,
        Screen(
            80,
            [_rule(80), ">", _rule(80), "? for shortcuts"],
            [_rule(80), "> {draft}", _rule(80), "? for shortcuts"],
        ),
        _inject_via_tui,
    ),
}


@pytest.fixture(scope="module")
def tmux_binary() -> str:
    found = shutil.which("tmux")
    if found is None:
        pytest.skip("the comparison needs real tmux")
    return found


@dataclass(frozen=True)
class StandIn:
    """The stand-in's files, and the socket slot value a bridge reads from tmux.json."""

    socket: str
    received: Path
    delivered: Path

    def received_bytes(self) -> bytes:
        return self.received.read_bytes() if self.received.exists() else b""

    def messages(self) -> list[str]:
        return json.loads(self.delivered.read_text()) if self.delivered.exists() else []


def _stand_in_argv(directory: Path, screen: Screen) -> tuple[list[str], Path]:
    layout = directory / "layout.json"
    layout.write_text(json.dumps({"idle": screen.idle, "draft": screen.draft or screen.idle}))
    ready = directory / "ready"
    argv = [
        sys.executable,
        "-c",
        STAND_IN,
        *(str(directory / name) for name in ("received.bin", "delivered.json")),
        str(ready),
        str(layout),
    ]
    return argv, ready


@pytest.fixture
def stand_in(
    tmux_binary: str, launch_rex_terminal: Launch, tmp_path: Path
) -> Iterator[Callable[[Screen, str], StandIn]]:
    """Start the stand-in for a bridge on ``"tmux"`` or ``"rex"``; stopped afterwards."""
    with contextlib.ExitStack() as tmux_servers:

        def start(screen: Screen, backend: str) -> StandIn:
            directory = tmp_path / backend
            directory.mkdir()
            argv, ready = _stand_in_argv(directory, screen)
            if backend == "rex":
                address = launch_rex_terminal(argv, columns=screen.width, rows=ROWS)
                socket = str(address.address_file)
            else:
                pane = tmux_pane(tmux_binary, argv, columns=screen.width, rows=ROWS)
                socket = tmux_servers.enter_context(pane)
            poll_until(ready.exists, timeout_s=10, interval_s=0.02)
            return StandIn(socket, directory / "received.bin", directory / "delivered.json")

        yield start


def _deliver(bridge: Bridge, pane: StandIn, bridge_dir: Path) -> tuple[str, bytes, list[str]]:
    """Inject through the bridge; return its idle capture, the bytes sent and the messages."""
    bridge.module.write_tmux_target(bridge_dir, socket_path=Path(pane.socket), tmux_target="main")
    screen = bridge.module._capture_pane(pane.socket, "main")
    bridge.inject(bridge.module, bridge_dir)
    poll_until(lambda: pane.messages() == [MESSAGE], timeout_s=10, interval_s=0.05)
    return screen, pane.received_bytes(), pane.messages()


@pytest.mark.parametrize("name", sorted(BRIDGES))
def test_each_bridge_injects_one_bracketed_paste_and_a_submit_on_rex_as_on_tmux(
    name: str,
    stand_in: Callable[[Screen, str], StandIn],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge = BRIDGES[name]
    bridge.prepare(monkeypatch, tmp_path)

    tmux_screen, tmux_bytes, _ = _deliver(
        bridge, stand_in(bridge.screen, "tmux"), tmp_path / "tmux-bridge"
    )
    rex_screen, rex_bytes, rex_messages = _deliver(
        bridge, stand_in(bridge.screen, "rex"), tmp_path / "rex-bridge"
    )

    before, pasted = rex_bytes.split(PASTE_START, 1)
    pasted, after = pasted.split(PASTE_END, 1)
    assert rex_messages == [MESSAGE]
    assert PASTE_START not in before + after and PASTE_END not in after
    # Some bridges end the paste with a carriage return that absorbs a trailing backslash.
    assert pasted.removesuffix(b"\r") == MESSAGE.encode()
    assert b"\r" in after
    assert rex_screen == tmux_screen
    assert bridge.screen.idle[1].format(draft="").strip() in rex_screen
    expected = tmux_bytes
    for tmux_key, rex_key in bridge.key_gaps.items():
        expected = expected.replace(tmux_key, rex_key)
    assert rex_bytes == expected


def _session_exists(socket: str) -> bool:
    probe = run_multiplexer(
        subprocess.run,
        ["tmux", "-S", socket, "has-session", "-t", "main"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return probe.returncode == 0


@pytest.mark.parametrize("backend", ["tmux", "rex"])
def test_qwen_interrupts_with_escape_and_kills_its_session(
    backend: str, stand_in: Callable[[Screen, str], StandIn], tmp_path: Path
) -> None:
    pane = stand_in(BRIDGES["goose"].screen, backend)
    bridge_dir = tmp_path / "qwen-bridge"
    qwen.write_tmux_target(bridge_dir, socket_path=Path(pane.socket), tmux_target="main")

    qwen.inject_interrupt(bridge_dir, timeout_s=5.0)
    poll_until(lambda: pane.received_bytes() == b"\x1b", timeout_s=10, interval_s=0.05)
    qwen.kill_session(bridge_dir, timeout_s=5.0)

    assert not _session_exists(pane.socket)
    with pytest.raises(RuntimeError, match=r"can.t find session|no server running"):
        qwen.kill_session(bridge_dir, timeout_s=5.0)


def _codex_controls(socket: str, digit: str) -> list[str]:
    """Replay what native_controls sends through the claude helpers; return the popup rows."""
    claude._run_tmux(socket, "send-keys", "-t", "main", "C-u")
    claude._run_tmux(socket, "send-keys", "-l", "-t", "main", "/model gpt-x")
    claude._run_tmux(socket, "send-keys", "-t", "main", "Enter")
    claude._run_tmux(socket, "send-keys", "-t", "main", "Escape")
    claude._run_tmux(socket, "send-keys", "-l", "-t", "main", "/permissions")
    claude._run_tmux(socket, "send-keys", "-l", "-t", "main", digit)
    claude._run_tmux(socket, "send-keys", "-t", "main", "BTab")
    return claude._capture_pane(socket, "main", join_wrapped=True).splitlines()


@pytest.mark.parametrize("backend", ["tmux", "rex"])
def test_the_claude_helpers_native_controls_uses_drive_a_pane(
    backend: str, stand_in: Callable[[Screen, str], StandIn]
) -> None:
    menu = Screen(60, ["  Update permissions", "› 1. Ask for approval", "  2. Full Access"])
    pane = stand_in(menu, backend)

    rows = _codex_controls(pane.socket, "2")

    poll_until(lambda: pane.received_bytes().endswith(b"\x1b[Z"), timeout_s=10, interval_s=0.05)
    assert pane.received_bytes() == b"\x15/model gpt-x\r\x1b/permissions2\x1b[Z"
    assert rows[:3] == menu.idle


def _composer_height(socket: str) -> tuple[bool, int]:
    """Whether the claude bridge grew the pane for delivery, and the rows it had meanwhile."""
    with claude._usable_composer_height(socket, "main") as grew:
        rows = pane_size(read_rex_address(Path(socket))).rows
    return grew, rows


async def test_claude_grows_a_short_rex_pane_only_while_no_client_owns_its_size(
    launch_rex_terminal: Launch,
) -> None:
    address = launch_rex_terminal(["/bin/cat"], columns=80, rows=15)
    socket = str(address.address_file)

    unowned = await asyncio.to_thread(_composer_height, socket)
    restored = await asyncio.to_thread(pane_size, address)
    async with await RexControlConnection.connect(address.endpoint) as viewer:
        await (await attach_live(viewer, address)).claim_size(80, 15)
        owned = await asyncio.to_thread(_composer_height, socket)

    assert unowned == (True, 24)
    assert (restored.columns, restored.rows) == (80, 15)
    assert owned == (False, 15)


def test_no_cost_popup_opens_on_a_rex_terminal_and_the_reaper_sees_no_activity(
    launch_rex_terminal: Launch, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    address = launch_rex_terminal(["/bin/cat"])
    socket = str(address.address_file)
    spawned: list[object] = []
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **_options: spawned.append(args))

    native_cost_popup.launch_cost_popup(
        socket,
        "main",
        tmp_path / "cost_popup.json",
        session_id="conv_example",
        elicitation_id="elicit_example",
        message="Continue?",
    )

    assert spawned == []
    assert native_cost_popup.wait_for_tmux_client(socket, "main", timeout_s=0.3) is False
    assert native_cost_popup._tmux_window_activity_at(socket, "main") is None
    assert native_cost_popup._tmux_last_client_input_at(socket, "main") is None


async def test_the_pane_probes_read_a_rex_terminal(launch_rex_terminal: Launch) -> None:
    live = launch_rex_terminal(["/bin/cat"])
    exited = launch_rex_terminal(["/bin/sh", "-c", "exit 3"], keep_after_exit=True)
    poll_until(lambda: not pane_process(exited).alive, timeout_s=10, interval_s=0.05)
    live_socket, exited_socket = str(live.address_file), str(exited.address_file)

    assert await ws_common._tmux_session_alive(live_socket, "main") is True
    assert await ws_common._check_pane_dead_definitive(live_socket, "main") is False
    assert await ws_common._tmux_session_alive(exited_socket, "main") is False
    assert await ws_common._check_pane_dead_definitive(exited_socket, "main") is True
    assert antigravity_rpc._pane_pid(live.address_file, "main") == pane_process(live).pane_pid
    close(live)
    assert await ws_common._tmux_session_alive(live_socket, "main") is False
    assert await ws_common._check_pane_dead_definitive(live_socket, "main") is None
