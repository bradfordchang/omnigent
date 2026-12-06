"""Where a Rex-backed terminal lives, kept in a per-terminal address file."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from omnigent.terminals.rex.protocol import RexError

_FORMAT_VERSION = 1


class RexTerminalGone(RexError):
    """The terminal's block or session is gone, or its Rex server stopped or restarted."""


class RexServerUnreachable(RexTerminalGone):
    """No Rex server listens at the terminal's endpoint."""


@dataclass(frozen=True)
class RexAddress:
    """One terminal: the single block of a session on one run of a Rex server."""

    address_file: Path
    endpoint: str
    session_id: str
    block_id: str
    # server.status.instance_id at launch. A restored session keeps its IDs across a
    # server restart but runs a new login shell, so a different instance means gone.
    server_instance_id: str
    # Private directory with the launch spec until the program starts.
    launch_dir: Path
    # The FIFO the launch trampoline waits on before it starts the program, or None.
    start_gate: Path | None


def write_rex_address(address: RexAddress) -> None:
    """Write ``address.address_file`` atomically, readable only by its owner."""
    record = {
        "version": _FORMAT_VERSION,
        "endpoint": address.endpoint,
        "session_id": address.session_id,
        "block_id": address.block_id,
        "server_instance_id": address.server_instance_id,
        "launch_dir": str(address.launch_dir),
        "start_gate": None if address.start_gate is None else str(address.start_gate),
    }
    descriptor, temporary = tempfile.mkstemp(
        dir=address.address_file.parent, prefix=f".{address.address_file.name}."
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(record, file)
        os.replace(temporary, address.address_file)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def read_rex_address(address_file: Path) -> RexAddress:
    """Read an address file; a missing or unreadable one raises RexTerminalGone."""
    try:
        record = json.loads(address_file.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise RexTerminalGone(f"no Rex terminal address at {address_file}") from error
    except (OSError, ValueError) as error:
        raise RexTerminalGone(f"unreadable Rex terminal address {address_file}") from error
    fields = ("endpoint", "session_id", "block_id", "server_instance_id", "launch_dir")
    if (
        not isinstance(record, dict)
        or record.get("version") != _FORMAT_VERSION
        or not all(isinstance(record.get(name), str) for name in fields)
        or not isinstance(record.get("start_gate"), str | None)
    ):
        raise RexTerminalGone(f"unreadable Rex terminal address {address_file}")
    start_gate = record["start_gate"]
    return RexAddress(
        address_file=address_file,
        endpoint=record["endpoint"],
        session_id=record["session_id"],
        block_id=record["block_id"],
        server_instance_id=record["server_instance_id"],
        launch_dir=Path(record["launch_dir"]),
        start_gate=None if start_gate is None else Path(start_gate),
    )
