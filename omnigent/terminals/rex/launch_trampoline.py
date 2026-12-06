"""Start a Rex terminal's program with exactly the environment omnigent chose.

Rex runs this file as a block's command, ``python -I launch_trampoline.py SPEC``.
Rex starts the block from its own server's environment, so this reads the launch
spec, deletes it, keeps only the terminal variables Rex sets for the block, waits
on the start gate if there is one, and replaces itself with the program. The
spec file, not the command line, carries the environment, so no value shows in a
process list. Standard library only, so the program starts within milliseconds.

The spec is a JSON object: ``argv``, ``env``, ``cwd``, ``start_gate`` (a FIFO path
or null) and ``rex_variables`` (whether to keep the ``REX_`` variables).
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import select
import sys
from typing import Any

# What Rex sets to describe the terminal itself, as tmux sets TERM and TMUX.
TERMINAL_VARIABLES = ("TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION")
_GATE_CHECK_S = 0.05


def wait_for_start_gate(gate: str) -> None:
    """Return once a byte arrives on the FIFO ``gate`` or the FIFO is removed."""
    try:
        # Read-write, so the open neither blocks nor sees end of file without a writer.
        descriptor = os.open(gate, os.O_RDWR | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    try:
        while os.path.lexists(gate):
            readable, _, _ = select.select([descriptor], [], [], _GATE_CHECK_S)
            if readable:
                return
    finally:
        os.close(descriptor)


def program_environment(spec: dict[str, Any], inherited: dict[str, str]) -> dict[str, str]:
    """The spec's environment plus the variables Rex set to describe this terminal."""
    environment = dict(spec["env"])
    for name in TERMINAL_VARIABLES:
        if name in inherited:
            environment[name] = inherited[name]
    if spec["rex_variables"]:
        environment.update(
            {name: value for name, value in inherited.items() if name.startswith("REX_")}
        )
    environment["PWD"] = spec["cwd"]
    return environment


def main(arguments: list[str]) -> int:
    spec_path = arguments[1]
    try:
        with open(spec_path, encoding="utf-8") as file:
            spec = json.load(file)
    except (OSError, ValueError) as error:
        print(f"omnigent: cannot read the launch spec: {error}", file=sys.stderr)
        return 1
    finally:
        with contextlib.suppress(OSError):
            os.unlink(spec_path)
    environment = program_environment(spec, dict(os.environ))
    try:
        os.chdir(spec["cwd"])
    except OSError as error:
        print(f"omnigent: cannot enter {spec['cwd']}: {error.strerror}", file=sys.stderr)
        return 1
    if spec["start_gate"] is not None:
        wait_for_start_gate(spec["start_gate"])
        with contextlib.suppress(OSError):
            os.unlink(spec["start_gate"])
    with contextlib.suppress(OSError):
        os.rmdir(os.path.dirname(spec_path))
    argv = spec["argv"]
    try:
        os.execvpe(argv[0], argv, environment)
    except OSError as error:
        print(f"omnigent: cannot start {argv[0]}: {error.strerror}", file=sys.stderr)
        return 127 if error.errno == errno.ENOENT else 126


if __name__ == "__main__":
    sys.exit(main(sys.argv))
