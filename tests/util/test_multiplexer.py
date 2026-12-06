from __future__ import annotations

from pathlib import Path

import pytest

from omnigent.terminals.rex.server import REX_SERVER_ENV
from omnigent.util.multiplexer import (
    REX_ADDRESS_FILENAME,
    TERMINAL_BACKEND_ENV,
    configured_backend_unavailable_reason,
    configured_terminal_backend,
    is_rex_address,
    rex_address_file,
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


def test_a_rex_address_is_named_as_one_inside_the_private_dir(tmp_path: Path) -> None:
    address_file = rex_address_file(tmp_path)

    assert is_rex_address(address_file)
    assert address_file.parent.parent == tmp_path


def test_readiness_runs_the_callers_tmux_check_in_tmux_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(TERMINAL_BACKEND_ENV, raising=False)

    assert configured_backend_unavailable_reason(lambda: "tmux 3.2 is too old") == (
        "tmux 3.2 is too old"
    )


def test_readiness_names_an_unknown_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "screen")

    reason = configured_backend_unavailable_reason(lambda: None)

    assert reason is not None and "screen" in reason


def test_rex_readiness_reports_the_rex_server_and_never_asks_tmux(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(TERMINAL_BACKEND_ENV, "rex")
    monkeypatch.setenv(REX_SERVER_ENV, f"unix://{tmp_path}/missing.sock")

    def tmux_check() -> str:
        raise AssertionError("Rex mode must not check tmux")

    reason = configured_backend_unavailable_reason(tmux_check)

    assert reason is not None and "No Rex server is listening" in reason
