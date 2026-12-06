"""What the attach viewer passes from a program's output to the user's terminal."""

from __future__ import annotations

import pytest

from omnigent.terminals.rex.attach_output import OutputFilter

QUERIES = [
    b"\x1b[c",
    b"\x1b[0c",
    b"\x1b[>c",
    b"\x1b[=c",
    b"\x1b[5n",
    b"\x1b[6n",
    b"\x1b[?6n",
    b"\x1b[?996n",
    b"\x1b[2$p",
    b"\x1b[?2004$p",
    b"\x1b[>q",
    b"\x1b[?u",
    b"\x1b[14t",
    b"\x1b[8;40;120t",
    b"\x1bP$qm\x1b\\",
    b"\x1bP+q544e\x1b\\",
    b"\x1b]10;?\x07",
    b"\x1b]11;?\x1b\\",
    b"\x1b]4;1;?;2;?\x07",
    b"\x1b]52;c;?\x07",
    b"\x1b_Gi=1,a=q;AAAA\x1b\\",
    b"\x1bZ",
    b"\x05",
]
PASSED_ON = [
    b"plain text, \xe2\x9c\xb3 and a newline\r\n",
    b"\x1b[1;31mred\x1b[0m",
    b"\x1b[12;40H",
    b"\x1b[>4n",
    b"\x1b[?25l",
    b"\x1b[ q",
    b"\x1b]0;a title\x07",
    b"\x1b]8;;https://example.com/?q=1\x1b\\link\x1b]8;;\x1b\\",
    b"\x1b]52;c;aGVsbG8=\x07",
    b"\x1bPq#0;2;0;0;0#0~~\x1b\\",
    b"\x1b(B\x1b7\x1b8",
]


def filtered(*chunks: bytes) -> bytes:
    output = OutputFilter()
    return b"".join(output.feed(chunk) for chunk in chunks)


def splits(data: bytes) -> list[tuple[bytes, bytes]]:
    return [(data[:index], data[index:]) for index in range(len(data) + 1)]


@pytest.mark.parametrize("query", QUERIES)
def test_each_query_is_dropped_wherever_a_chunk_splits_it(query: bytes) -> None:
    data = b"before" + query + b"after"
    for head, tail in splits(data):
        assert filtered(head, tail) == b"beforeafter", (head, tail)


@pytest.mark.parametrize("sequence", PASSED_ON)
def test_everything_else_passes_on_unchanged_wherever_a_chunk_splits_it(sequence: bytes) -> None:
    for head, tail in splits(sequence):
        assert filtered(head, tail) == sequence, (head, tail)


def test_modes_whose_reports_rex_sends_are_dropped_from_a_mode_switch() -> None:
    assert filtered(b"\x1b[?1049;2048;2004h") == b"\x1b[?1049;2004h"
    assert filtered(b"\x1b[?2031h\x1b[?2048l") == b""


def test_a_long_string_passes_on_as_it_arrives_and_filtering_resumes_after_it() -> None:
    output = OutputFilter()
    start = b"\x1b]52;c;" + b"A" * 10_000
    end = b"A\x07" + b"\x1b[c" + b"tail"

    first = output.feed(start)

    assert first == start
    assert output.feed(end) == b"A\x07tail"


def test_reset_turns_off_what_the_program_left_on() -> None:
    output = OutputFilter()
    output.feed(b"\x1b[?1049h\x1b[>1u\x1b[>4;2m")

    reset = output.reset()

    assert reset.startswith(b"\x18\x1b[?1049l")
    assert b"\x1b[=0;1u" in reset and b"\x1b[>4m" in reset
    assert b"\x1b[?1000l" in reset and b"\x1b[?2004l" in reset


def test_reset_leaves_the_main_screen_alone_once_the_program_left_the_alternate_one() -> None:
    output = OutputFilter()
    output.feed(b"\x1b[?1049h\x1b[?1049l")

    assert b"\x1b[?1049l" not in output.reset()
