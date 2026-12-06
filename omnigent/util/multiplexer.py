"""Which terminal multiplexer backs a terminal: tmux, the default, or Rex."""

from __future__ import annotations

import os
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
