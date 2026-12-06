"""Real tmux, set up as omnigent sets up a managed terminal, to compare Rex against."""

from __future__ import annotations

import contextlib
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from omnigent.inner.terminal import _tmux_command_sequence, _tmux_managed_option_commands


@contextlib.contextmanager
def tmux_pane(
    tmux: str,
    command: list[str],
    *,
    columns: int = 80,
    rows: int = 24,
    keep: bool = False,
) -> Iterator[str]:
    """A private tmux server running ``command`` in session ``main``; yields its socket.

    :param keep: Keep the pane after the program exits, as ``keep_alive_after_exit`` does.
    """
    # Under /tmp, not tmp_path: macOS caps Unix socket paths near 104 bytes.
    directory = Path(tempfile.mkdtemp(prefix="tmx-", dir="/tmp"))
    socket_path = directory / "t.sock"
    base = [tmux, "-S", str(socket_path), "-f", "/dev/null"]
    options = _tmux_managed_option_commands(10000, keep_alive_after_exit=keep)
    new_session = ["new-session", "-d", "-s", "main", "-x", str(columns), "-y", str(rows)]
    sequence = [*options, [*new_session, shlex.join(command)]]
    # SHELL is the shell tmux runs the command with; the user's could print to the pane.
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "SHELL": "/bin/sh"}
    subprocess.run([*base, *_tmux_command_sequence(sequence)], check=True, env=environment)
    try:
        yield str(socket_path)
    finally:
        subprocess.run([*base, "kill-server"], capture_output=True, check=False)
        shutil.rmtree(directory, ignore_errors=True)
