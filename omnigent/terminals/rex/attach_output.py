"""What of a Rex terminal's output the attach viewer passes on to the user's terminal.

The viewer copies the program's bytes to a real terminal, which answers every
query it sees, while Rex, the program's own terminal, has answered already. So
the viewer drops each query, and each switch of a mode whose reports Rex sends
itself, before the user's terminal sees it: the program hears only Rex, however
many viewers watch. A query Rex leaves unanswered gets no answer, as under
``tmux attach`` when tmux does not answer it. Window operations, which would move
or resize the user's own window, are dropped too. Everything else passes unchanged.
"""

from __future__ import annotations

import re
from typing import Final

_ESC: Final = 0x1B
_BEL: Final = 0x07
# CAN and SUB abort a sequence.
_ABORT: Final = frozenset({0x18, 0x1A})
_STRING_INTRODUCERS: Final = frozenset(b"]P_^X")
# Queries are short; a longer string sequence passes on as it arrives.
_MAX_HELD_BYTES: Final = 4096
# ESC starts a sequence; ENQ asks for the answerback message.
_NEXT_CONTROL: Final = re.compile(rb"[\x05\x1b]")

# (private marker, intermediates, final byte) of CSI requests that a terminal answers.
_CSI_QUERIES: Final = frozenset(
    {
        (b"", b"", b"c"),  # primary device attributes
        (b">", b"", b"c"),  # secondary device attributes
        (b"=", b"", b"c"),  # tertiary device attributes
        (b"?", b"", b"n"),  # DEC status reports: cursor, color scheme, keyboard, printer
        (b"", b"$", b"p"),  # ANSI mode request
        (b"?", b"$", b"p"),  # DEC mode request
        (b">", b"", b"q"),  # terminal name and version
        (b"?", b"", b"u"),  # kitty keyboard flags
        (b"?", b"", b"m"),  # key modifier options
        (b"?", b"", b"S"),  # sixel and ReGIS graphics attributes
        (b"", b"$", b"u"),  # terminal state report
        (b"", b"$", b"w"),  # presentation state report
        (b"", b"*", b"y"),  # rectangle checksum
        (b"", b'"', b"v"),  # displayed extent
        (b"", b"#", b"|"),  # SGR report
        (b"", b"", b"t"),  # window reports, and window operations on the user's window
    }
)
# Final bytes that both request and act, with the first parameters that request.
_CSI_REQUEST_PARAMETERS: Final = {
    (b"", b"", b"n"): frozenset({5, 6}),
    (b"", b"", b"x"): frozenset({0, 1}),
}
# Modes that make a terminal send reports unasked: color scheme and size changes.
_REPORTING_MODES: Final = frozenset({b"2031", b"2048"})
_ALTERNATE_SCREEN_MODES: Final = frozenset({b"47", b"1047", b"1049"})

# What tmux attach turns off on exit: scroll region (keeping the cursor), style,
# charset, cursor, wrapping, keypad, mouse, focus, paste and synchronized output.
_RESET: Final = (
    b"\x1b7\x1b[r\x1b8\x1b[0m\x1b(B\x0f\x1b[?25h\x1b[?7h\x1b[?1l\x1b>"
    b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l"
    b"\x1b[?1004l\x1b[?2004l\x1b[?2026l"
)


class OutputFilter:
    """Takes the program's bytes in order and returns what the user's terminal may see.

    It also notes the modes a program can leave on that a shell does not undo,
    so :meth:`reset` can turn them off when the viewer leaves.
    """

    def __init__(self) -> None:
        # The start of a sequence that a later chunk completes.
        self._held = b""
        # The introducer of a long string sequence passing on, until its end.
        self._passing: int | None = None
        # The mode number that switched to the alternate screen, while it shows.
        self._alternate_mode: bytes | None = None
        self._kitty_keyboard = False
        self._modify_other_keys = False

    def feed(self, data: bytes) -> bytes:
        buffer = self._held + data
        self._held = b""
        out = bytearray()
        index = 0
        while index < len(buffer):
            if self._passing is not None:
                index = self._pass_string(buffer, index, out)
                continue
            found = _NEXT_CONTROL.search(buffer, index)
            if found is None:
                out += buffer[index:]
                break
            out += buffer[index : found.start()]
            index = found.start()
            if buffer[index] != _ESC:
                index += 1
                continue
            end = _sequence_end(buffer, index)
            if end is not None:
                out += self._filter(buffer[index:end])
                index = end
            elif len(buffer) - index <= _MAX_HELD_BYTES:
                self._held = buffer[index:]
                break
            elif buffer[index + 1] in _STRING_INTRODUCERS:
                # Too long to be a query: pass it on and follow it to its end.
                self._passing = buffer[index + 1]
                out += buffer[index : index + 2]
                index += 2
            else:
                out += buffer[index : index + 1]
                index += 1
        return bytes(out)

    def reset(self) -> bytes:
        """Escape sequences that turn off what the program turned on in the user's terminal."""
        # CAN first ends a string sequence the view stopped in the middle of.
        parts = [b"\x18"]
        if self._alternate_mode is not None:
            parts.append(b"\x1b[?" + self._alternate_mode + b"l")
        parts.append(_RESET)
        if self._kitty_keyboard:
            parts.append(b"\x1b[=0;1u")
        if self._modify_other_keys:
            parts.append(b"\x1b[>4m")
        return b"".join(parts)

    def _pass_string(self, buffer: bytes, index: int, out: bytearray) -> int:
        for position in range(index, len(buffer)):
            byte = buffer[position]
            if byte in _ABORT or (byte == _BEL and self._passing == ord("]")):
                out += buffer[index : position + 1]
                self._passing = None
                return position + 1
            if byte != _ESC:
                continue
            if position + 1 == len(buffer):
                out += buffer[index:position]
                self._held = buffer[position:]
                return len(buffer)
            self._passing = None
            if buffer[position + 1] == ord("\\"):
                out += buffer[index : position + 2]
                return position + 2
            # An ESC that does not start ST ends the string and starts a sequence.
            out += buffer[index:position]
            return position
        out += buffer[index:]
        return len(buffer)

    def _filter(self, sequence: bytes) -> bytes:
        introducer = sequence[1:2]
        if introducer == b"[":
            return self._filter_csi(sequence)
        if introducer == b"]":
            return b"" if _is_osc_query(sequence) else sequence
        if introducer == b"P":
            # DECRQSS and XTGETTCAP.
            return b"" if sequence[2:4] in (b"$q", b"+q") else sequence
        if introducer == b"_":
            # Kitty graphics: Rex answers each command itself.
            return b"" if sequence[2:3] == b"G" else sequence
        if introducer == b"Z":
            # DECID, the old primary device attributes request.
            return b""
        return sequence

    def _filter_csi(self, sequence: bytes) -> bytes:
        body, final = sequence[2:-1], sequence[-1:]
        marker = body[:1] if body[:1] and body[:1] in b"<=>?" else b""
        rest = body[len(marker) :]
        split = len(rest)
        while split > 0 and 0x20 <= rest[split - 1] <= 0x2F:
            split -= 1
        fields, intermediates = rest[:split].split(b";"), rest[split:]
        key = (marker, intermediates, final)
        first = int(fields[0]) if fields[0].isdigit() else 0
        if key in _CSI_QUERIES or first in _CSI_REQUEST_PARAMETERS.get(key, ()):
            return b""
        if final == b"u" and marker in (b">", b"="):
            self._kitty_keyboard = True
        elif key == (b">", b"", b"m") and first == 4:
            self._modify_other_keys = True
        elif marker == b"?" and not intermediates and final in (b"h", b"l"):
            for mode in _ALTERNATE_SCREEN_MODES.intersection(fields):
                self._alternate_mode = mode if final == b"h" else None
            kept = [field for field in fields if field not in _REPORTING_MODES]
            if len(kept) < len(fields):
                return b"\x1b[?" + b";".join(kept) + final if kept else b""
        return sequence


def _sequence_end(buffer: bytes, start: int) -> int | None:
    """Where the escape sequence at ``start`` ends, or None while it is incomplete.

    A sequence that a stray byte breaks ends before that byte, which reads anew.
    """
    if start + 1 == len(buffer):
        return None
    introducer = buffer[start + 1]
    if introducer == ord("["):
        for position in range(start + 2, len(buffer)):
            byte = buffer[position]
            if 0x40 <= byte <= 0x7E:
                return position + 1
            if not 0x20 <= byte <= 0x3F:
                return position
        return None
    if introducer in _STRING_INTRODUCERS:
        for position in range(start + 2, len(buffer)):
            byte = buffer[position]
            if byte in _ABORT or (byte == _BEL and introducer == ord("]")):
                return position + 1
            if byte == _ESC:
                if position + 1 == len(buffer):
                    return None
                return position + 2 if buffer[position + 1] == ord("\\") else position
        return None
    return start + 2 if introducer == ord("Z") else start + 1


def _is_osc_query(sequence: bytes) -> bool:
    """Whether an OSC asks for a value, such as ``OSC 11;?`` or ``OSC 52;c;?``."""
    payload = sequence[2:].removesuffix(b"\x1b\\").removesuffix(b"\x07")
    return b"?" in payload.split(b";")[1:]
