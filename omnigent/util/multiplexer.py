"""Which terminal multiplexer backs a terminal: tmux, the default, or Rex."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Literal, get_args

TerminalBackendKind = Literal["tmux", "rex"]

TERMINAL_BACKEND_ENV = "OMNIGENT_TERMINAL_BACKEND"
# A Rex-backed terminal carries this file's path wherever a tmux terminal
# carries its socket path, so the basename names the backend.
REX_ADDRESS_FILENAME = "rex-address.json"


def configured_terminal_backend() -> TerminalBackendKind:
    """The backend new terminals use, from ``OMNIGENT_TERMINAL_BACKEND``.

    Only terminal creation, readiness and doctor ask this. Every other caller
    asks :func:`is_rex_address`, so existing terminals keep their backend.
    """
    value = os.environ.get(TERMINAL_BACKEND_ENV, "").strip().lower() or "tmux"
    for kind in get_args(TerminalBackendKind):
        if value == kind:
            return kind
    raise ValueError(
        f"{TERMINAL_BACKEND_ENV}={value!r} is not a terminal backend; "
        f"use one of {', '.join(get_args(TerminalBackendKind))}"
    )


def is_rex_address(socket_path: str | os.PathLike[str] | None) -> bool:
    """Whether a terminal's socket path slot holds a Rex address file."""
    return socket_path is not None and os.path.basename(socket_path) == REX_ADDRESS_FILENAME


def rex_address_file(private_dir: Path) -> Path:
    """Where a Rex-backed terminal keeps its address inside its private directory.

    A sandboxed pane may write the private directory, so the address sits in a
    subdirectory its sandbox masks.
    """
    return private_dir / "rex" / REX_ADDRESS_FILENAME


def configured_backend_unavailable_reason(
    tmux_unavailable_reason: Callable[[], str | None],
) -> str | None:
    """Why the configured backend can't run terminals here, or ``None``.

    :param tmux_unavailable_reason: The caller's own tmux check, run only in tmux mode.
    :returns: A remedy, such as an unknown backend value or an unreachable Rex server.
    """
    try:
        backend = configured_terminal_backend()
    except ValueError as error:
        return str(error)
    if backend == "tmux":
        return tmux_unavailable_reason()
    from omnigent.terminals.rex.server import rex_unavailable_reason

    return rex_unavailable_reason()


def attach_command(socket_path: str | os.PathLike[str], target: str) -> list[str]:
    """The argv that shows a terminal in the user's own terminal, as a native CLI runs it.

    tmux: ``tmux -S <socket> -f /dev/null attach -t <target>``. Rex: the viewer in
    :mod:`omnigent.terminals.rex.attach` on this Python, isolated from the
    caller's working directory; the address file names the block, so ``target``
    is unused.
    """
    if is_rex_address(socket_path):
        import sys

        viewer = "omnigent.terminals.rex.attach"
        return [sys.executable, "-I", "-m", viewer, os.fspath(socket_path)]
    return ["tmux", "-S", str(socket_path), "-f", os.devnull, "attach", "-t", target]


def attach_client_missing(
    socket_path: str | os.PathLike[str] | None, which: Callable[[str], str | None]
) -> bool:
    """Whether this machine lacks the program :func:`attach_command` runs.

    :param which: The caller's own ``shutil.which``, to look up tmux. The Rex
        viewer runs on this Python, so it is never missing.
    """
    return not is_rex_address(socket_path) and which("tmux") is None


def attach_preflight_problem(tmux_missing: str, which: Callable[[str], str | None]) -> str | None:
    """Why a native CLI here can't attach to new terminals of the configured backend.

    :param tmux_missing: The caller's message for tmux missing from PATH.
    :param which: The caller's own ``shutil.which``, to look up tmux.
    :returns: ``None``, ``tmux_missing`` in tmux mode, or in Rex mode, where tmux
        is not needed, the remedy for an unreachable Rex server.
    """
    return configured_backend_unavailable_reason(
        lambda: tmux_missing if which("tmux") is None else None
    )
