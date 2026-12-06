"""Which Rex server runs omnigent's terminals, and whether it can."""

from __future__ import annotations

import asyncio
import os
import sys
import urllib.parse
from collections.abc import Mapping
from pathlib import Path

from websockets.exceptions import InvalidHandshake

from omnigent.terminals.rex.control import RexConnectionClosed, RexControlConnection, run_sync
from omnigent.terminals.rex.protocol import API_REVISION, RexError, parse_unix_endpoint

REX_SERVER_ENV = "OMNIGENT_REX_SERVER"
TERMINAL_FLAVOR = "com.superlogical.terminal.shell"
_READINESS_TIMEOUT_S = 5.0
# The close code a server sends when it shares no API revision with the client.
_NO_COMMON_REVISION = 1008


def resolve_rex_endpoint(
    environ: Mapping[str, str] | None = None, platform: str | None = None
) -> str:
    """``OMNIGENT_REX_SERVER``, else the platform's default personal server socket.

    :raises ValueError: The variable is not a ``unix:///path`` endpoint, or the
        platform has no default socket.
    """
    environ = os.environ if environ is None else environ
    configured = environ.get(REX_SERVER_ENV)
    if configured:
        parse_unix_endpoint(configured)
        return configured
    socket_path = _default_socket(environ, platform or sys.platform)
    return f"unix://{urllib.parse.quote(str(socket_path))}"


def _default_socket(environ: Mapping[str, str], platform: str) -> Path:
    home = Path(environ.get("HOME") or Path.home())
    if platform == "darwin":
        return home / "Library" / "Application Support" / "rex" / "server.sock"
    if platform.startswith("linux"):
        # https://www.superlogical.com/rex/docs/linux/server-modes#personal-server
        if environ.get("REX_RUNTIME_DIR"):
            return Path(environ["REX_RUNTIME_DIR"]) / "server.sock"
        if environ.get("XDG_RUNTIME_DIR"):
            return Path(environ["XDG_RUNTIME_DIR"]) / "rex" / "server.sock"
        state = Path(environ.get("XDG_STATE_HOME") or home / ".local" / "state")
        return state / "rex" / "run" / "server.sock"
    raise ValueError(
        f"Rex has no default server socket on {platform}; "
        f"set {REX_SERVER_ENV} to the server's unix:///path endpoint"
    )


def rex_unavailable_reason() -> str | None:
    """Return why omnigent can't run terminals on the Rex server, or ``None``.

    Resolves the endpoint on each call, so a server started later is found.
    """
    try:
        endpoint = resolve_rex_endpoint()
    except ValueError as error:
        return str(error)
    try:
        return run_sync(_unavailable_reason(endpoint))
    except TimeoutError:
        return f"The Rex server at {endpoint} did not answer within {_READINESS_TIMEOUT_S:g}s."
    except RexConnectionClosed as closed:
        if closed.code == _NO_COMMON_REVISION:
            return (
                f"The Rex server at {endpoint} does not speak API revision {API_REVISION} "
                f"({closed.reason}). Update Rex."
            )
        return f"The Rex server at {endpoint} closed the connection: {closed}"
    except (RexError, InvalidHandshake) as error:
        return f"The endpoint {endpoint} did not answer as a Rex server: {error}"


async def _unavailable_reason(endpoint: str) -> str | None:
    async with asyncio.timeout(_READINESS_TIMEOUT_S):
        try:
            control = await RexControlConnection.connect(endpoint)
        except TimeoutError:
            raise
        except OSError:
            return (
                f"No Rex server is listening at {endpoint}. Start Rex (open Rex.app, or run "
                f"`rex server start`), or set {REX_SERVER_ENV} to a running server."
            )
        async with control:
            creators = (await control.call("block_creator.list"))["creators"] or ()
    flavors = {flavor["flavor"] for creator in creators for flavor in creator["flavors"] or ()}
    if TERMINAL_FLAVOR not in flavors:
        return f"The Rex server at {endpoint} has no {TERMINAL_FLAVOR} terminals. Update Rex."
    return None
