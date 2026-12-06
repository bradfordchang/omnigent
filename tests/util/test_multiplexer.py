from __future__ import annotations

from pathlib import Path

import pytest

from omnigent.util.multiplexer import (
    REX_ADDRESS_FILENAME,
    TERMINAL_BACKEND_ENV,
    configured_terminal_backend,
    is_rex_address,
)


def test_tmux_is_the_backend_when_nothing_is_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(TERMINAL_BACKEND_ENV, raising=False)
    assert configured_terminal_backend() == "tmux"


@pytest.mark.parametrize(
    ("value", "backend"), [("rex", "rex"), (" Rex ", "rex"), ("tmux", "tmux")]
)
def test_the_environment_selects_the_backend(
    monkeypatch: pytest.MonkeyPatch, value: str, backend: str
) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, value)
    assert configured_terminal_backend() == backend


def test_an_unknown_backend_is_refused_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "screen")
    with pytest.raises(ValueError, match="screen"):
        configured_terminal_backend()


def test_only_an_address_file_path_is_a_rex_address(tmp_path: Path) -> None:
    assert is_rex_address(tmp_path / REX_ADDRESS_FILENAME)
    assert is_rex_address(str(tmp_path / REX_ADDRESS_FILENAME))
    assert not is_rex_address(tmp_path / "tmux.sock")
    assert not is_rex_address(None)
