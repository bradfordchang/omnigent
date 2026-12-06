"""A second Rex terminal that paints the bytes a viewer received, to compare with the source.

The mirror echoes every byte typed into it to its own screen, so it shows what a
viewer's terminal shows after those bytes. Two Rex terminals in the same state
give the same redraw: screen, scrollback, cursor and modes.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from omnigent.terminals.rex.address import RexAddress
from omnigent.terminals.rex.control import RexControlConnection
from omnigent.terminals.rex.terminal import attach_live, pane_process, pane_size, send_text

Launch = Callable[..., RexAddress]

MIRROR_ARGV = ["/bin/sh", "-c", "stty raw -echo; exec cat"]


async def open_mirror(launch: Launch, source: RexAddress) -> RexAddress:
    """A mirror the size of ``source``, ready for input once ``cat`` runs in raw mode."""
    size = await asyncio.to_thread(pane_size, source)
    mirror = await asyncio.to_thread(launch, MIRROR_ARGV, columns=size.columns, rows=size.rows)
    deadline = time.monotonic() + 10
    while (await asyncio.to_thread(pane_process, mirror)).foreground_name != "cat":
        # Bytes typed before stty runs would be echoed by the line discipline too.
        assert time.monotonic() < deadline, "the mirror never started cat"
        await asyncio.sleep(0.02)
    return mirror


async def redraw(address: RexAddress) -> str:
    """Rex's redraw of a terminal: screen, scrollback, cursor and modes."""
    async with await RexControlConnection.connect(address.endpoint) as control:
        return await (await attach_live(control, address)).redraw()


async def paints_like(
    mirror: RexAddress, painted: bytes, source: RexAddress, *, timeout_s: float = 10.0
) -> bool:
    """Type ``painted`` into ``mirror`` and wait until it shows exactly what ``source`` shows."""
    await asyncio.to_thread(send_text, mirror, painted.decode())
    expected = await redraw(source)
    deadline = time.monotonic() + timeout_s
    while await redraw(mirror) != expected:
        if time.monotonic() > deadline:
            return False
        await asyncio.sleep(0.05)
    return True
