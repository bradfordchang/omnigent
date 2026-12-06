"""Throwaway Rex servers for tests that need a real one."""

from __future__ import annotations

import contextlib
import os
import shutil
import socket
import subprocess
import tempfile
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from tests._helpers.live_server import terminate_process
from tests._helpers.polling import poll_until

_MAC_APP_BINARY = Path(
    "~/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current"
    "/Rex Server.app/Contents/MacOS/rex"
).expanduser()


def find_rex_binary() -> Path | None:
    """The rex binary: ``$REX_BIN_DIR/rex``, then Rex.app's, then ``rex`` on PATH."""
    candidates = [Path(os.environ.get("REX_BIN_DIR", "/nonexistent")) / "rex", _MAC_APP_BINARY]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("rex")
    return Path(found) if found else None


def _accepts_connections(socket_path: Path) -> bool:
    with socket.socket(socket.AF_UNIX) as probe:
        try:
            probe.connect(str(socket_path))
        except OSError:
            return False
    return True


@dataclass
class RexServer:
    """A server on its own socket, state and empty config; never the user's own server."""

    binary: Path
    directory: Path
    restore: bool
    process: subprocess.Popen[bytes] | None = field(default=None, init=False)

    @property
    def socket_path(self) -> Path:
        return self.directory / "s.sock"

    @property
    def endpoint(self) -> str:
        return f"unix://{urllib.parse.quote(str(self.socket_path))}"

    def start(self) -> None:
        command = [
            str(self.binary),
            *("server", "run", "--listen", f"unix://{self.socket_path}"),
            *("--state-dir", str(self.directory / "state")),
            *("--config", str(self.directory / "init.lua")),
            f"--restore={str(self.restore).lower()}",
        ]
        # A server inherits REX_ variables from a Rex terminal and would act on them.
        environment = {
            name: value for name, value in os.environ.items() if not name.startswith("REX_")
        }
        log_path = self.directory / "server.log"
        with log_path.open("ab") as log:
            process = subprocess.Popen(
                command, stdout=log, stderr=subprocess.STDOUT, env=environment
            )
        self.process = process
        poll_until(
            lambda: process.poll() is not None or _accepts_connections(self.socket_path),
            timeout_s=15,
            interval_s=0.05,
        )
        if process.poll() is not None:
            log_text = log_path.read_text(errors="replace")
            raise RuntimeError(f"rex server exited early:\n{log_text}")

    def stop(self) -> None:
        """Stop with SIGTERM, which saves the sessions of a restoring server."""
        terminate_process(self.process)

    def restart(self) -> None:
        self.stop()
        self.start()


@contextlib.contextmanager
def running_rex_server(binary: Path, *, restore: bool = False) -> Iterator[RexServer]:
    """Start a server and stop it afterwards; ``restore`` keeps sessions across restarts."""
    # Under /tmp, not tmp_path: macOS caps Unix socket paths near 104 bytes.
    directory = Path(tempfile.mkdtemp(prefix="rex-", dir="/tmp"))
    (directory / "init.lua").write_text("")
    server = RexServer(binary=binary, directory=directory, restore=restore)
    try:
        server.start()
        yield server
    finally:
        server.stop()
        shutil.rmtree(directory, ignore_errors=True)
