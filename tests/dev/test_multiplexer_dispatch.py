"""Every tmux subprocess call that can address a Rex-backed terminal goes through the dispatcher.

``omnigent.util.multiplexer.run_multiplexer`` and ``spawn_multiplexer`` hand an argv
whose socket slot holds a Rex address file to the Rex adapter. A tmux argv that
reaches ``subprocess`` or ``asyncio`` directly would run tmux against that file.
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest

from dev.multiplexer_dispatch_codemod import IN_SCOPE, REPO_ROOT, rewrite, tmux_process_calls

# Code that only ever drives tmux, so it may call it directly.
TMUX_ONLY = {
    "omnigent/inner/terminal.py": (
        "TerminalInstance's tmux path; RexTerminalInstance overrides every method that "
        "reaches it, and its tmux funnels raise"
    ),
    "omnigent/terminals/control_bridge.py": (
        "the tmux web bridge; it hands a Rex address to the Rex web bridge first"
    ),
    "omnigent/terminals/query_replies.py": "probes a throwaway tmux server it starts itself",
    "omnigent/util/tmux_compat.py": "reads the installed tmux's version",
    "omnigent/terminals/shell_inspection.py": (
        "runs the tmux argv TerminalInstance passes; RexTerminalInstance.inspect_shell "
        "reads the Rex block's processes instead"
    ),
    "omnigent/inner/terminal_clipboard.py": (
        "the tmux clipboard chain; a Rex terminal reports clipboard writes as events"
    ),
    "omnigent/harnesses/codex_native/process_registry.py": (
        "a session on the user's default tmux server, not a managed terminal"
    ),
    "omnigent/repl/_repl.py": "the user's own tmux, not a managed terminal",
    "omnigent/repl/_tmux_pane.py": "the user's own tmux, not a managed terminal",
    "omnigent/cli.py": "the user's own tmux, not a managed terminal",
    **{
        f"omnigent/harnesses/{harness}_native/main.py": (
            "human attach; the attach viewer replaces it for a Rex address"
        )
        for harness in (
            "antigravity",
            "claude",
            "codex",
            "cursor",
            "devin",
            "goose",
            "hermes",
            "kimi",
            "kiro",
            "opencode",
            "pi",
            "qwen",
        )
    },
}


def _undispatched(sources: Mapping[str, str]) -> list[str]:
    return [
        f"{path}:{call.line}: {call.function} must go through {call.dispatcher}"
        for path, source in sources.items()
        if path not in TMUX_ONLY
        for call in tmux_process_calls(source)
        if not call.dispatched
    ]


def _omnigent_sources() -> dict[str, str]:
    listed = subprocess.run(
        ["git", "ls-files", "omnigent/*.py"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    return {path: (REPO_ROOT / path).read_text(encoding="utf-8") for path in listed}


def test_every_tmux_call_outside_tmux_only_code_goes_through_the_dispatcher() -> None:
    sources = _omnigent_sources()

    assert _undispatched(sources) == []
    assert sorted(path for path in TMUX_ONLY if path not in sources) == []


def test_the_lint_reports_a_call_site_reverted_to_subprocess() -> None:
    path = "omnigent/harnesses/goose_native/bridge.py"
    source = (REPO_ROOT / path).read_text(encoding="utf-8")
    dispatched = "run_multiplexer(\n            subprocess.run,\n"
    assert dispatched in source

    reverted = source.replace(dispatched, "subprocess.run(\n", 1)

    reports = _undispatched({path: reverted})
    assert len(reports) == 1
    assert reports[0].startswith(f"{path}:")
    assert reports[0].endswith("subprocess.run must go through run_multiplexer")


@pytest.mark.parametrize("path", IN_SCOPE, ids=str)
def test_the_codemod_leaves_a_routed_file_unchanged(path: Path) -> None:
    source = (REPO_ROOT / path).read_text(encoding="utf-8")

    assert rewrite(source) == source
    assert any(call.dispatched for call in tmux_process_calls(source))


def test_the_codemod_routes_each_kind_of_call_and_imports_its_dispatcher() -> None:
    source = (
        "import asyncio\n"
        "import subprocess\n"
        "\n"
        "\n"
        "async def probe(socket_path, *args):\n"
        '    cmd = ["tmux", "-S", socket_path, *args]\n'
        "    subprocess.run(cmd, check=False)\n"
        '    subprocess.Popen(["tmux", "-S", socket_path, "display-popup"])\n'
        '    return await asyncio.create_subprocess_exec("tmux", "-S", socket_path)\n'
    )

    rewritten = rewrite(source)

    assert rewritten == (
        "import asyncio\n"
        "import subprocess\n"
        "from omnigent.util.multiplexer import run_multiplexer, spawn_multiplexer\n"
        "\n"
        "\n"
        "async def probe(socket_path, *args):\n"
        '    cmd = ["tmux", "-S", socket_path, *args]\n'
        "    run_multiplexer(subprocess.run, cmd, check=False)\n"
        '    run_multiplexer(subprocess.Popen, ["tmux", "-S", socket_path, "display-popup"])\n'
        "    return await spawn_multiplexer(asyncio.create_subprocess_exec, "
        '"tmux", "-S", socket_path)\n'
    )
    assert rewrite(rewritten) == rewritten
