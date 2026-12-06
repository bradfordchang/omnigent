"""Route tmux subprocess calls through :mod:`omnigent.util.multiplexer`, so Rex can answer them.

Each call whose argv is a tmux literal changes by one mechanical edit, and the
file gains one import::

    subprocess.run(["tmux", ...], ...)   -> run_multiplexer(subprocess.run, ["tmux", ...], ...)
    subprocess.Popen(cmd, ...)           -> run_multiplexer(subprocess.Popen, cmd, ...)
    asyncio.create_subprocess_exec("tmux", ...)
        -> spawn_multiplexer(asyncio.create_subprocess_exec, "tmux", ...)

An argv is tmux's when it starts with ``"tmux"`` or a name such as ``tmux`` or
``tmux_path``: a list or tuple literal, a name the same function assigns one to, or
``create_subprocess_exec``'s spread-out arguments. Rerunning changes nothing.

Usage::

    .venv/bin/python -m dev.multiplexer_dispatch_codemod [--check] [PATH ...]

With no paths it rewrites the files whose tmux calls Rex answers. ``--check`` only
reports the calls it would rewrite and exits 1 if there are any.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
# The callers that build tmux argv themselves and may address a Rex-backed terminal.
IN_SCOPE = tuple(
    Path(path)
    for path in (
        *(
            f"omnigent/harnesses/{harness}_native/bridge.py"
            for harness in (
                "antigravity",
                "claude",
                "cursor",
                "devin",
                "goose",
                "hermes",
                "kimi",
                "kiro",
                "qwen",
            )
        ),
        "omnigent/harnesses/antigravity_native/rpc.py",
        "omnigent/native/native_cost_popup.py",
        "omnigent/terminals/ws_common.py",
    )
)
_SUBPROCESS_MODULES = frozenset({"subprocess", "_subprocess"})
_SUBPROCESS_FUNCTIONS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
# Names that hold the tmux executable, such as tmux, tmux_path or _tmux_bin.
_TMUX_NAME = re.compile(r"_?tmux(?:_[a-z]+)?")
_RUN_DISPATCHER = "run_multiplexer"
_SPAWN_DISPATCHER = "spawn_multiplexer"
_DISPATCHER_MODULE = "omnigent.util.multiplexer"


@dataclass(frozen=True)
class TmuxProcessCall:
    """A call that starts a process with a tmux argv, wrapped in a dispatcher or not."""

    line: int
    # The process function as written, e.g. "subprocess.run".
    function: str
    # The dispatcher it goes through, or must go through.
    dispatcher: str
    dispatched: bool
    # Where ``<function>(`` starts and ends, as (line, UTF-8 byte column).
    start: tuple[int, int]
    end: tuple[int, int]


def _is_tmux(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return node.value == "tmux"
    return isinstance(node, ast.Name) and _TMUX_NAME.fullmatch(node.id) is not None


def _is_tmux_literal(node: ast.expr) -> bool:
    return isinstance(node, ast.List | ast.Tuple) and bool(node.elts) and _is_tmux(node.elts[0])


def _is_tmux_argv(node: ast.expr, assigned: dict[str, list[ast.expr]]) -> bool:
    if isinstance(node, ast.Name):
        return any(_is_tmux_literal(value) for value in assigned.get(node.id, ()))
    return _is_tmux_literal(node)


def _process_function(node: ast.expr) -> tuple[str, str] | None:
    """``("subprocess.run", "run_multiplexer")`` when ``node`` names a process function."""
    if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
        return None
    if node.value.id in _SUBPROCESS_MODULES and node.attr in _SUBPROCESS_FUNCTIONS:
        return f"{node.value.id}.{node.attr}", _RUN_DISPATCHER
    if node.value.id == "asyncio" and node.attr == "create_subprocess_exec":
        return "asyncio.create_subprocess_exec", _SPAWN_DISPATCHER
    return None


def _starts_with_tmux(call: ast.Call, first: int, assigned: dict[str, list[ast.expr]]) -> bool:
    """Whether the argv beginning at positional argument ``first`` is tmux's."""
    if len(call.args) <= first:
        return False
    argument = call.args[first]
    # create_subprocess_exec takes the argv spread out: "tmux", "-S", ...
    return _is_tmux(argument) or _is_tmux_argv(argument, assigned)


def _scopes(tree: ast.Module) -> Iterator[ast.AST]:
    yield tree
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            yield node


def _own_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """The nodes of ``scope``, without those of functions nested in it."""
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            pending.extend(ast.iter_child_nodes(node))


def tmux_process_calls(source: str) -> list[TmuxProcessCall]:
    """Every call in ``source`` that starts a process with a tmux argv."""
    calls: list[TmuxProcessCall] = []
    for scope in _scopes(ast.parse(source)):
        nodes = list(_own_nodes(scope))
        assigned: dict[str, list[ast.expr]] = {}
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, []).append(node.value)
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            direct = _process_function(node.func)
            if direct is not None and _starts_with_tmux(node, 0, assigned):
                function, dispatcher = direct
                calls.append(_call(node, function, dispatcher, dispatched=False))
                continue
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in {_RUN_DISPATCHER, _SPAWN_DISPATCHER}
                and node.args
                and (wrapped := _process_function(node.args[0])) is not None
                and _starts_with_tmux(node, 1, assigned)
            ):
                calls.append(_call(node, wrapped[0], node.func.id, dispatched=True))
    return sorted(calls, key=lambda call: call.start)


def _call(node: ast.Call, function: str, dispatcher: str, *, dispatched: bool) -> TmuxProcessCall:
    func = node.func
    assert func.end_lineno is not None and func.end_col_offset is not None
    return TmuxProcessCall(
        line=node.lineno,
        function=function,
        dispatcher=dispatcher,
        dispatched=dispatched,
        start=(func.lineno, func.col_offset),
        end=(func.end_lineno, func.end_col_offset),
    )


def _dispatcher_import(tree: ast.Module) -> ast.ImportFrom | None:
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == _DISPATCHER_MODULE:
            return node
    return None


def _with_import(source: str, needed: set[str]) -> str:
    """``source`` importing ``needed`` from the dispatcher module at its top level."""
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    existing = _dispatcher_import(tree)
    if existing is not None:
        names = {alias.name for alias in existing.names}
        if needed <= names:
            return source
        assert existing.end_lineno is not None
        statement = f"from {_DISPATCHER_MODULE} import {', '.join(sorted(names | needed))}\n"
        lines[existing.lineno - 1 : existing.end_lineno] = [statement]
        return "".join(lines)
    imports = [node for node in tree.body if isinstance(node, ast.Import | ast.ImportFrom)]
    after = imports[-1].end_lineno if imports else 0
    assert after is not None
    lines.insert(after, f"from {_DISPATCHER_MODULE} import {', '.join(sorted(needed))}\n")
    return "".join(lines)


def rewrite(source: str) -> str:
    """``source`` with every tmux process call going through its dispatcher."""
    pending = [call for call in tmux_process_calls(source) if not call.dispatched]
    if not pending:
        return source
    lines = [line.encode() for line in source.splitlines(keepends=True)]
    # From the end, so earlier positions stay valid.
    for call in reversed(pending):
        (start_line, start_col), (end_line, end_col) = call.start, call.end
        if start_line != end_line:
            raise ValueError(f"line {call.line}: {call.function} spans lines")
        line = lines[start_line - 1]
        if line[end_col : end_col + 1] != b"(":
            raise ValueError(f"line {call.line}: no '(' right after {call.function}")
        rest = line[end_col + 1 :]
        separator = b"," if rest.strip() == b"" else b", "
        opening = f"{call.dispatcher}({call.function}".encode() + separator
        lines[start_line - 1] = line[:start_col] + opening + rest
    rewritten = b"".join(lines).decode()
    return _with_import(rewritten, {call.dispatcher for call in pending})


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dev.multiplexer_dispatch_codemod")
    parser.add_argument("--check", action="store_true", help="report, do not rewrite")
    parser.add_argument("paths", nargs="*", type=Path, help="files; default: the bridges")
    options = parser.parse_args(argv)
    paths = options.paths or [REPO_ROOT / path for path in IN_SCOPE]
    pending = 0
    for path in paths:
        source = path.read_text(encoding="utf-8")
        for call in tmux_process_calls(source):
            if not call.dispatched:
                pending += 1
                print(f"{path}:{call.line}: {call.function} -> {call.dispatcher}")
        if not options.check:
            rewritten = rewrite(source)
            if rewritten != source:
                path.write_text(rewritten, encoding="utf-8")
    return 1 if options.check and pending else 0


if __name__ == "__main__":
    sys.exit(main())
