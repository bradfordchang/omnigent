"""The per-terminal Rex address file."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from omnigent.terminals.rex.address import (
    RexAddress,
    RexTerminalGone,
    read_rex_address,
    write_rex_address,
)


def an_address(address_file: Path, start_gate: Path | None) -> RexAddress:
    return RexAddress(
        address_file=address_file,
        endpoint="unix:///tmp/rex%20test/s.sock",
        session_id="session:0001",
        block_id="block:0002",
        server_instance_id="instance-0003",
        launch_dir=Path("/tmp/omnigent-rex-launch-x"),
        start_gate=start_gate,
    )


@pytest.mark.parametrize("start_gate", [None, Path("/tmp/omnigent-rex-launch-x/start")])
def test_an_address_reads_back_as_written_and_only_its_owner_can_read_it(
    tmp_path: Path, start_gate: Path | None
) -> None:
    address = an_address(tmp_path / "rex-address.json", start_gate)

    write_rex_address(address)

    assert read_rex_address(address.address_file) == address
    assert stat.S_IMODE(address.address_file.stat().st_mode) == 0o600
    assert [path.name for path in tmp_path.iterdir()] == ["rex-address.json"]


@pytest.mark.parametrize(
    "contents",
    [None, "not json", "[]", '{"version": 1}', '{"version": 2, "endpoint": "unix:///s"}'],
    ids=["missing", "not-json", "not-an-object", "fields-missing", "unknown-version"],
)
def test_a_missing_or_unreadable_address_means_the_terminal_is_gone(
    tmp_path: Path, contents: str | None
) -> None:
    address_file = tmp_path / "rex-address.json"
    if contents is not None:
        address_file.write_text(contents)

    with pytest.raises(RexTerminalGone):
        read_rex_address(address_file)
