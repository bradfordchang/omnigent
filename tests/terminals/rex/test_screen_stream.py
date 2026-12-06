"""Live views of a Rex terminal against a real throwaway Rex server.

Each check paints what a view yielded into a mirror terminal, as a viewer's
terminal would paint it, and compares the mirror with the source.
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import sys
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

from omnigent.terminals.rex.address import RexAddress
from omnigent.terminals.rex.screen_stream import LiveOutput, Seed, ViewItem, open_screen_view
from omnigent.terminals.rex.terminal import close, read_screen
from tests.terminals.rex.mirror import Launch, open_mirror, paints_like

# Repaints an alternate screen about ten times a second, then prints numbered
# lines on the main screen in bursts, then idles. Between full repaints each
# frame also writes at the cursor, so a frame painted twice shows.
REPAINT_THEN_PRINT = r"""
import sys, time
write = sys.stdout.write
write("\x1b[?1049h")
for frame in range(45):
    if frame % 5 == 0:
        write("\x1b[H\x1b[2J\x1b[44m frame %d \x1b[0m" % frame)
        for row in range(2, 24):
            column, color = 1 + frame % 9, row % 8
            write("\x1b[%d;%dH\x1b[3%dmrow %d of frame %d" % (row, column, color, row, frame))
        write("\x1b[0m\x1b[24;1H")
    write("+%d " % frame)
    sys.stdout.flush()
    time.sleep(0.1)
write("\x1b[?1049l")
for burst in range(10):
    for line in range(4):
        write("line %d.%d %s\r\n" % (burst, line, "=" * (burst * 7 + line)))
    sys.stdout.flush()
    time.sleep(0.1)
write("DONE")
sys.stdout.flush()
time.sleep(600)
"""


@dataclass
class Watched:
    """What one view yielded, and how long after the source started it opened."""

    opened_at: float
    seed: Seed | None = None
    live: bytearray = field(default_factory=bytearray)

    @property
    def painted(self) -> bytes:
        assert self.seed is not None
        return self.seed.data + bytes(self.live)


async def watch(address: RexAddress, opened_at: float, stop: asyncio.Event) -> Watched:
    """Collect one view's seed and live output until ``stop`` is set."""
    watched = Watched(opened_at)

    async def collect(items: AsyncIterator[ViewItem]) -> None:
        async for item in items:
            match item:
                case Seed():
                    watched.seed = item
                case LiveOutput(data=data):
                    watched.live += data

    async with open_screen_view(address) as view:
        collector = asyncio.create_task(collect(view.items()))
        await stop.wait()
        collector.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await collector
    return watched


async def test_views_opened_at_random_moments_paint_the_same_screen(
    launch_rex_terminal: Launch,
) -> None:
    attaches = 50
    source = launch_rex_terminal([sys.executable, "-c", REPAINT_THEN_PRINT])
    started = time.monotonic()
    stop = asyncio.Event()
    moments = sorted(random.uniform(0.0, 9.0) for _ in range(attaches))

    async def watch_at(moment: float) -> Watched:
        await asyncio.sleep(max(0.0, moment - (time.monotonic() - started)))
        return await watch(source, time.monotonic() - started, stop)

    views = [asyncio.create_task(watch_at(moment)) for moment in moments]
    screen = ""
    deadline = time.monotonic() + 60
    while "DONE" not in screen or time.monotonic() - started < moments[-1] + 0.5:
        assert time.monotonic() < deadline, screen
        await asyncio.sleep(0.1)
        screen = await asyncio.to_thread(read_screen, source)
    stop.set()
    watched = await asyncio.gather(*views)
    limit = asyncio.Semaphore(8)

    async def matches(one: Watched) -> bool:
        async with limit:
            mirror = await open_mirror(launch_rex_terminal, source)
            try:
                return await paints_like(mirror, one.painted, source)
            finally:
                await asyncio.to_thread(close, mirror)

    matched = await asyncio.gather(*(matches(one) for one in watched))
    seeds = [one.seed for one in watched if one.seed is not None]
    mismatched = [
        (round(one.opened_at, 2), one.seed.reads if one.seed else None)
        for one, ok in zip(watched, matched, strict=True)
        if not ok
    ]
    print(
        f"\n{sum(matched)}/{attaches} matched; "
        f"{sum(seed.reads > 1 for seed in seeds)} of {len(seeds)} seeds took a retry, "
        f"{sum(seed.reads - 1 for seed in seeds)} retries in {sum(seed.reads for seed in seeds)} "
        f"reads; {sum(not seed.exact for seed in seeds)} inexact; "
        f"mismatches (opened at s, reads): {mismatched}"
    )
    assert len(seeds) == attaches
    assert all(seed.exact for seed in seeds)
    assert not mismatched


# Writes a few bytes every 4 ms for three seconds, never pausing long enough for
# an exact seed, then idles.
NEVER_PAUSES = r"""
import sys, time
end = time.monotonic() + 3
count = 0
while time.monotonic() < end:
    sys.stdout.write("%d " % count)
    sys.stdout.flush()
    count += 1
    pause = time.monotonic()
    while time.monotonic() - pause < 0.004:
        pass
time.sleep(600)
"""


async def test_a_view_of_output_that_never_pauses_seeds_after_bounded_retries(
    launch_rex_terminal: Launch,
) -> None:
    source = launch_rex_terminal([sys.executable, "-c", NEVER_PAUSES])
    await asyncio.sleep(0.5)
    opened = time.monotonic()
    live = bytearray()

    async with open_screen_view(source) as view:
        items = view.items()
        seed = await anext(items)
        seeded = time.monotonic()
        async for item in items:
            if isinstance(item, LiveOutput):
                live += item.data
            if len(live) > 1000:
                break

    assert isinstance(seed, Seed)
    assert (seed.reads, seed.exact) == (4, False)
    assert seeded - opened < 2.0
