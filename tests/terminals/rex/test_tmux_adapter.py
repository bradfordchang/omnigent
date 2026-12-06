"""Every tmux argv form the harness bridges send, run on real tmux and on Rex, compared.

The forms come from the bridges' own source (``bridge_tmux_forms``), so a form a
bridge starts sending fails here until it has a case. Each case runs against real
tmux, set up as omnigent sets up its own, on a private socket, and against a Rex
block through ``run_multiplexer``, both running the same scripted program. The
comparison is what the program received, what the screen shows, and for probes the
exit status and what they printed. ``KNOWN_DIFFERENCES`` lists where Rex differs.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import pytest

from omnigent.inner.terminal import _tmux_reports_target_gone
from omnigent.terminals.rex.address import RexAddress, read_rex_address
from omnigent.terminals.rex.terminal import pane_size
from omnigent.util.multiplexer import is_rex_address, run_multiplexer
from tests._helpers.polling import poll_until
from tests.terminals.rex.bridge_tmux_forms import bridge_tmux_forms
from tests.terminals.rex.tmux_reference import tmux_pane

Launch = Callable[..., RexAddress]
Effect = Literal["input", "probe", "size", "gone"]
PaneKind = Literal["live", "exited"]

COLUMNS, ROWS = 40, 12
# Records every byte it receives once its terminal is raw, after printing a known
# screen: a wrapped line for -J, and its pid and tty for the probes that name them.
PROGRAM = r"""
import json, os, sys, tty
capture, info = sys.argv[1:3]
sys.stdout.write("\x1b[?2004homnigent differential pane\r\n")
sys.stdout.write("x" * 50 + " wrapped tail\r\nlast row  \r\n")
sys.stdout.flush()
tty.setraw(0)
with open(info, "w") as file:
    json.dump({"pid": os.getpid(), "tty": os.ttyname(0)}, file)
with open(capture, "wb", buffering=0) as out:
    while data := os.read(0, 65536):
        out.write(data)
"""
EXITED_PROGRAM = "printf 'last words\\n'; exit 7"
PASTE = b"first line\rsecond line \xc3\xa9\r"
SENTINEL = "#END#"
_PANE_DEAD = ("display-message", "-p", "-t", "main", "#{pane_dead}")
# Not a bridge form: how the test reads tmux's size.
_WINDOW_SIZE = ("display-message", "-p", "-t", "main", "#{window_width} #{window_height}")


@dataclass(frozen=True)
class Case:
    """Concrete argv tails for one form; each tail follows ``tmux -S <socket>``."""

    tails: tuple[tuple[str, ...], ...]
    effect: Effect


def _tails(*tails: tuple[str, ...]) -> tuple[tuple[str, ...], ...]:
    return tails


_LOAD = ("load-buffer", "-b", "omnigent-paste", "{paste}")
_PASTE = ("paste-buffer", "-p", "-d", "-b", "omnigent-paste", "-t", "main")
_LOAD_NAMED = ("load-buffer", "-b", "omnigent-goose-paste", "{paste}")
_PASTE_NAMED = ("paste-buffer", "-p", "-d", "-b", "omnigent-goose-paste", "-t", "main")
_RESIZE = ("resize-window", "-t", "main", "-x", "40", "-y", "10", ";")
# Forms whose values are more than a "-t main" target, made concrete by hand.
EXPLICIT: dict[str, Case] = {
    "send-keys -t <> <>": Case(_tails(("send-keys", "-t", "main", "1")), "input"),
    "send-keys -t <> <*>": Case(_tails(("send-keys", "-t", "main", "Down", "Enter")), "input"),
    "send-keys -t <> -N <> BSpace": Case(
        _tails(("send-keys", "-t", "main", "-N", "200", "BSpace")), "input"
    ),
    "send-keys -l -t <> <>": Case(_tails(("send-keys", "-l", "-t", "main", "/effort é")), "input"),
    "send-keys -t <> -l <>": Case(_tails(("send-keys", "-t", "main", "-l", "/model x")), "input"),
    "copy-mode -q -t <> ; <*>": Case(
        _tails(
            ("copy-mode", "-q", "-t", "main", ";", "send-keys", "-t", "main", "Enter"),
            ("copy-mode", "-q", "-t", "main", ";", "send-keys", "-l", "-t", "main", "/x"),
        ),
        "input",
    ),
    "load-buffer -b omnigent-paste <>": Case(_tails(_LOAD, _PASTE), "input"),
    "paste-buffer -p -d -b omnigent-paste -t <>": Case(_tails(_LOAD, _PASTE), "input"),
    "load-buffer -b <> <>": Case(_tails(_LOAD_NAMED, _PASTE_NAMED), "input"),
    "paste-buffer -p -d -b <> -t <>": Case(_tails(_LOAD_NAMED, _PASTE_NAMED), "input"),
    # The claude bridge appends -J when asked to join wrapped rows.
    "capture-pane -t <> -p": Case(
        _tails(("capture-pane", "-t", "main", "-p"), ("capture-pane", "-t", "main", "-p", "-J")),
        "probe",
    ),
    "resize-window -t <> -x <> -y <> ; set-option -w -t <> window-size <>": Case(
        _tails((*_RESIZE, "set-option", "-w", "-t", "main", "window-size", "latest")), "size"
    ),
    "resize-window -t <> -x <> -y <> ; set-option -wu -t <> window-size": Case(
        _tails((*_RESIZE, "set-option", "-wu", "-t", "main", "window-size")), "size"
    ),
    "display-popup -E -c <> -t <> -w 80% -h 50% <>": Case(
        _tails(("display-popup", "-E", "-c", "/dev/ttys999", "-t", "main", "-w", "80%")),
        "probe",
    ),
}
_EFFECTS: dict[str, Effect] = {
    "send-keys": "input",
    "copy-mode": "input",
    "capture-pane": "probe",
    "display-message": "probe",
    "has-session": "probe",
    "list-clients": "probe",
    "resize-window": "size",
    "kill-session": "gone",
}
# Probes that also run once the program has exited, its pane kept.
EXITED_FORMS = (
    "display-message -p -t <> #{pane_dead}",
    "display-message -p -t <> #{?pane_id,#{pane_dead} #{pane_dead_status},missing}",
    "display-message -p -t <> #{pane_pid}",
    "display-message -p -t <> #{pane_tty}",
    "has-session -t <>",
)
# tmux has no client to show the popup on either, so both fail it.
FAILS_ON_TMUX = frozenset({"display-popup -E -c <> -t <> -w 80% -h 50% <>"})
# Where Rex measurably differs from tmux, by form and pane.
KNOWN_DIFFERENCES = {
    ("send-keys -t <> End", "live"): "End is ESC[F from Rex and ESC[4~ from tmux",
    ("display-message -p -t <> #{window_activity}", "live"): (
        "Rex reports no time of last output, so the probe fails"
    ),
    (
        "display-message -p -t <> #{window_width} #{window_height} #{window-size} ; "
        "show-options -w -v -t <> window-size",
        "live",
    ): "with no client, tmux's policy reads latest and Rex's manual",
    ("display-message -p -t <> #{pane_tty}", "exited"): (
        "tmux keeps a dead pane's tty; Rex has no process to name one"
    ),
}


def case_for(form: str) -> Case:
    """The concrete case for a form: by hand, or each ``-t <>`` made ``-t main``."""
    if form in EXPLICIT:
        return EXPLICIT[form]
    words = FORMS[form].words
    concrete = [
        "main" if word == "<>" and index and words[index - 1] == "-t" else word
        for index, word in enumerate(words)
    ]
    assert "<>" not in concrete and "<*>" not in concrete, f"give {form!r} an EXPLICIT case"
    return Case((tuple(concrete),), _EFFECTS[words[0]])


FORMS = bridge_tmux_forms()
PARAMS = [
    pytest.param(form, pane, id=f"{pane}:{form}")
    for form in sorted(FORMS)
    for pane in ("live", *(("exited",) if form in EXITED_FORMS else ()))
]


@pytest.fixture(scope="module")
def tmux_binary() -> str:
    found = shutil.which("tmux")
    if found is None:
        pytest.skip("the differential needs real tmux")
    return found


@dataclass(frozen=True)
class Pane:
    """One scripted program on one backend, driven by the argv a bridge would send."""

    socket: str
    capture: Path
    info: Path

    def run(self, tail: tuple[str, ...], paste: Path) -> subprocess.CompletedProcess[str]:
        words = [word.replace("{paste}", str(paste)) for word in tail]
        return run_multiplexer(
            subprocess.run,
            ["tmux", "-S", self.socket, *words],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def program(self) -> dict[str, object]:
        return json.loads(self.info.read_text())

    def exited(self) -> bool:
        return self.run(_PANE_DEAD, self.info).stdout == "1\n"

    def size(self) -> tuple[int, int]:
        if is_rex_address(self.socket):
            size = pane_size(read_rex_address(Path(self.socket)))
            return size.columns, size.rows
        columns, rows = self.run(_WINDOW_SIZE, self.info).stdout.split()
        return int(columns), int(rows)


@pytest.fixture
def panes(
    tmux_binary: str, launch_rex_terminal: Launch, tmp_path: Path, request: pytest.FixtureRequest
) -> Iterator[dict[str, Pane]]:
    """The same scripted program on tmux and on Rex, ready for input or exited.

    Both keep the pane after the program exits, so a program that fails shows why.
    """
    kind: PaneKind = request.param

    def command(backend: str) -> list[str]:
        if kind == "exited":
            return ["/bin/sh", "-c", EXITED_PROGRAM]
        files = (tmp_path / f"{backend}.bin", tmp_path / f"{backend}.json")
        return [sys.executable, "-c", PROGRAM, *map(str, files)]

    address = launch_rex_terminal(command("rex"), columns=COLUMNS, rows=ROWS, keep_after_exit=True)
    with tmux_pane(tmux_binary, command("tmux"), columns=COLUMNS, rows=ROWS, keep=True) as socket:
        panes = {
            backend: Pane(path, tmp_path / f"{backend}.bin", tmp_path / f"{backend}.json")
            for backend, path in (("tmux", socket), ("rex", str(address.address_file)))
        }
        for backend, pane in panes.items():
            ready = pane.exited if kind == "exited" else pane.capture.exists
            try:
                poll_until(ready, timeout_s=10, interval_s=0.02)
            except AssertionError as error:
                screen = pane.run(("capture-pane", "-p", "-t", "main"), tmp_path).stdout
                raise AssertionError(f"the {backend} program is not ready:\n{screen}") from error
        yield panes


def _normalized(text: str, program: dict[str, object] | None) -> str:
    if program is not None:
        text = text.replace(str(program["tty"]), "<tty>").replace(str(program["pid"]), "<pid>")
    return text


def effect(pane: Pane, case: Case, kind: PaneKind, paste: Path) -> tuple[list[int], object]:
    """The exit status of each argv, and then what a bridge can observe of the backend."""
    results = [pane.run(tail, paste) for tail in case.tails]
    codes = [result.returncode for result in results]
    if case.effect == "input":
        pane.run(("send-keys", "-l", "-t", "main", SENTINEL), paste)
        poll_until(
            lambda: pane.capture.read_bytes().endswith(SENTINEL.encode()),
            timeout_s=10,
            interval_s=0.02,
        )
        return codes, pane.capture.read_bytes().removesuffix(SENTINEL.encode())
    if case.effect == "size":
        return codes, pane.size()
    if case.effect == "gone":
        after = pane.run(("has-session", "-t", "main"), paste)
        return codes, (after.returncode, _tmux_reports_target_gone(after.stderr.strip()))
    program = pane.program() if kind == "live" else None
    return codes, [_normalized(result.stdout, program) for result in results]


def test_every_form_the_bridges_send_has_a_case() -> None:
    missing = [form for form in FORMS if form not in EXPLICIT and _needs_explicit(form)]
    stale = [form for form in EXPLICIT if form not in FORMS]

    assert missing == [], "forms with values beyond a -t target need an EXPLICIT case"
    assert stale == [], "no bridge sends these forms any more"
    assert all(form in FORMS for form, _ in KNOWN_DIFFERENCES)
    assert all(form in FORMS for form in (*EXITED_FORMS, *FAILS_ON_TMUX))


def _needs_explicit(form: str) -> bool:
    words = FORMS[form].words
    return (
        any(
            word in {"<>", "<*>"} and not (index and words[index - 1] == "-t")
            for index, word in enumerate(words)
        )
        or words[0] not in _EFFECTS
    )


@pytest.mark.parametrize(("form", "panes"), PARAMS, indirect=["panes"])
def test_rex_answers_each_bridge_form_as_tmux_does(
    form: str, panes: dict[str, Pane], tmp_path: Path, request: pytest.FixtureRequest
) -> None:
    kind: PaneKind = request.node.callspec.params["panes"]
    case = case_for(form)
    paste = tmp_path / "paste.bin"
    paste.write_bytes(PASTE)

    tmux_effect = effect(panes["tmux"], case, kind, paste)
    rex_effect = effect(panes["rex"], case, kind, paste)

    # Equal failures would prove nothing, so tmux must accept each argv.
    tmux_codes = tmux_effect[0]
    assert tmux_codes == [int(form in FAILS_ON_TMUX)] * len(tmux_codes)
    if (form, kind) in KNOWN_DIFFERENCES:
        assert tmux_effect != rex_effect, f"fixed: {KNOWN_DIFFERENCES[form, kind]}"
    else:
        assert rex_effect == tmux_effect
