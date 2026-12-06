"""tmux key names, such as ``Enter``, ``C-c`` and ``BTab``, as Rex key events.

Rex encodes a key event the way the terminal's program asked for, as tmux does,
so a key sent this way arrives as the bytes the program expects.
"""

from __future__ import annotations

import string
from dataclasses import dataclass
from typing import Any

# tmux's own names (key-string.c), matched without regard to case.
_NAMED_KEYS = {
    "enter": "enter",
    "escape": "escape",
    "tab": "tab",
    "space": "space",
    "bspace": "backspace",
    "up": "arrow_up",
    "down": "arrow_down",
    "left": "arrow_left",
    "right": "arrow_right",
    "home": "home",
    "end": "end",
    "ppage": "page_up",
    "pageup": "page_up",
    "pgup": "page_up",
    "npage": "page_down",
    "pagedown": "page_down",
    "pgdn": "page_down",
    "ic": "insert",
    "insert": "insert",
    "dc": "delete",
    "delete": "delete",
    **{f"f{number}": f"f{number}" for number in range(1, 13)},
}

# Printable characters on a US keyboard: the physical key, and whether shift types it.
_CHARACTER_KEYS: dict[str, tuple[str, bool]] = {
    **{letter: (f"key_{letter}", False) for letter in string.ascii_lowercase},
    **{letter: (f"key_{letter.lower()}", True) for letter in string.ascii_uppercase},
    **{digit: (f"digit_{digit}", False) for digit in string.digits},
    " ": ("space", False),
    **{
        character: (key, shifted)
        for key, plain, shift in (
            ("backquote", "`", "~"),
            ("minus", "-", "_"),
            ("equal", "=", "+"),
            ("bracket_left", "[", "{"),
            ("bracket_right", "]", "}"),
            ("backslash", "\\", "|"),
            ("semicolon", ";", ":"),
            ("quote", "'", '"'),
            ("comma", ",", "<"),
            ("period", ".", ">"),
            ("slash", "/", "?"),
        )
        for character, shifted in ((plain, False), (shift, True))
    },
    **{
        shift: (f"digit_{digit}", True)
        for digit, shift in zip("1234567890", "!@#$%^&*()", strict=True)
    },
}
_UNSHIFTED = {
    key: character for character, (key, shifted) in _CHARACTER_KEYS.items() if not shifted
}
_MODIFIER_PREFIXES = {"c": "ctrl", "m": "alt", "s": "shift"}
_MODIFIER_ORDER = ("shift", "ctrl", "alt")


@dataclass(frozen=True)
class KeyPress:
    """One key press as Rex's ``block.event`` takes it."""

    key: str
    mods: frozenset[str] = frozenset()
    text: str = ""

    def event(self) -> dict[str, Any]:
        """The ``event`` argument of ``block.event``."""
        shifted = "shift" if "shift" in self.mods and self.text else ""
        unshifted = _UNSHIFTED.get(self.key, self.text)
        return {
            "type": "key",
            "payload": {
                "key": self.key,
                "mods": "+".join(name for name in _MODIFIER_ORDER if name in self.mods),
                "consumed_mods": shifted,
                "text": self.text,
                "unshifted_codepoint": ord(unshifted) if len(unshifted) == 1 else 0,
                "composing": False,
                "action": "press",
            },
        }


def parse_tmux_key(word: str) -> KeyPress | None:
    """Parse one ``tmux send-keys`` argument; None means tmux would type it as text.

    Modifier prefixes are ``C-``, ``M-``, ``S-`` and ``^``, as in ``C-u``, ``M-x``
    and ``^c``. ``BTab`` is Shift+Tab.
    """
    mods: set[str] = set()
    rest = word
    while len(rest) > 2 and rest[1] == "-" and rest[0].lower() in _MODIFIER_PREFIXES:
        mods.add(_MODIFIER_PREFIXES[rest[0].lower()])
        rest = rest[2:]
    if len(rest) == 2 and rest[0] == "^":
        mods.add("ctrl")
        rest = rest[1]
    if rest.lower() == "btab":
        return KeyPress("tab", frozenset(mods | {"shift"}))
    if rest.lower() in _NAMED_KEYS:
        key = _NAMED_KEYS[rest.lower()]
        text = " " if key == "space" and "ctrl" not in mods else ""
        return KeyPress(key, frozenset(mods), text)
    if len(rest) != 1:
        return None
    if rest in _CHARACTER_KEYS:
        key, shifted = _CHARACTER_KEYS[rest]
        if shifted:
            mods.add("shift")
        # A control character types nothing; Rex derives it from the key and ctrl.
        return KeyPress(key, frozenset(mods), "" if "ctrl" in mods else rest)
    return KeyPress("unidentified", frozenset(mods), rest)
