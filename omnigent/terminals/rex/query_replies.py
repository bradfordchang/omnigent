"""Which terminal queries a Rex server's terminals answer themselves.

Rex is the terminal a program in a Rex-backed pane talks to, and it answers
many queries itself, while the output stream still carries each query to the
browser. So, as with tmux, the browser drops its own reply to the queries Rex
answers. The probe writes the same queries the tmux probe writes, from a
throwaway block on the same server, once per Rex build.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import shlex
import shutil
import tempfile
from pathlib import Path
from typing import Final

from omnigent.terminals.query_replies import (
    _SENTINEL,
    _SENTINEL_REPLY,
    QUERIES,
    answered_queries,
)
from omnigent.terminals.rex.protocol import RexError
from omnigent.terminals.rex.terminal import RexLaunchSpec, close, launch, server_build
from omnigent.util.multiplexer import REX_ADDRESS_FILENAME

_logger = logging.getLogger(__name__)

# A probe takes about 0.2 s; past this its result is treated as unknown.
_PROBE_TIMEOUT_S: Final = 5.0
_POLL_S: Final = 0.02
# Raw mode keeps the replies from being echoed or line-buffered. A read that
# waits 2 s for input returns nothing, so the block ends on its own even if
# the probe is abandoned.
_PROBE_COMMAND: Final = "stty raw -echo min 0 time 20; cat {queries}; exec cat > {replies}"

_cache: dict[str, frozenset[str] | None] = {}
_cache_lock = asyncio.Lock()


async def _probe(endpoint: str) -> frozenset[str] | None:
    workdir = Path(tempfile.mkdtemp(prefix="omnigent-rex-replies-"))
    queries_path = workdir / "queries"
    replies_path = workdir / "replies"
    query_ids = list(QUERIES)
    queries_path.write_bytes(b"".join(QUERIES[query_id] + _SENTINEL for query_id in query_ids))
    command = _PROBE_COMMAND.format(
        queries=shlex.quote(str(queries_path)), replies=shlex.quote(str(replies_path))
    )
    spec = RexLaunchSpec(
        argv=["/bin/sh", "-c", command],
        env={"PATH": "/usr/bin:/bin"},
        cwd=workdir,
        label="omnigent/terminal-query-probe",
        window_label="terminal query probe",
        rex_variables=False,
    )
    launched = asyncio.create_task(
        asyncio.to_thread(launch, workdir / REX_ADDRESS_FILENAME, spec, endpoint=endpoint)
    )
    try:
        await asyncio.shield(launched)
        while True:
            replies = replies_path.read_bytes() if replies_path.exists() else b""
            if len(_SENTINEL_REPLY.findall(replies)) >= len(query_ids):
                return answered_queries(replies, query_ids)
            await asyncio.sleep(_POLL_S)
    finally:
        # A probe cancelled mid-launch still closes the session the launch makes.
        with contextlib.suppress(RexError, OSError, TimeoutError):
            await asyncio.to_thread(close, await launched)
        shutil.rmtree(workdir, ignore_errors=True)


async def rex_answered_queries(endpoint: str) -> frozenset[str] | None:
    """Return the queries this Rex server's terminals answer themselves.

    :param endpoint: The server's ``unix:///path`` endpoint.
    :returns: Identifiers from :data:`~omnigent.terminals.query_replies.QUERIES`,
        plus ``"da1"``, or ``None`` when the probe failed. ``None`` means the
        browser drops none of its replies.
    """
    try:
        build = await asyncio.to_thread(server_build, endpoint)
    except (RexError, TimeoutError, OSError) as error:
        _logger.info("no Rex build from %s for the query-reply probe: %r", endpoint, error)
        return None
    async with _cache_lock:
        if build not in _cache:
            try:
                _cache[build] = await asyncio.wait_for(_probe(endpoint), _PROBE_TIMEOUT_S)
            except (TimeoutError, RexError, OSError) as error:
                _logger.warning("Rex query-reply probe failed on %s: %r", endpoint, error)
                _cache[build] = None
        return _cache[build]
