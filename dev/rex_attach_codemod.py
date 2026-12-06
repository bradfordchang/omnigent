"""Point the native CLIs' terminal attach at the configured multiplexer backend.

Rewrites each ``omnigent/harnesses/*_native/main.py`` in place:

- ``asyncio.create_subprocess_exec("tmux", "-S", str(s), ..., "attach", "-t", t, ...)``
  becomes ``asyncio.create_subprocess_exec(*attach_command(s, t), ...)``, so the
  call stays where tests that replace the module's ``asyncio`` intercept it.
- ``shutil.which("tmux") is None`` in the attach-time checks becomes
  ``attach_client_missing(prepared.tmux_socket, shutil.which)``.
- The tmux check in ``_preflight_local_tools`` asks ``attach_preflight_problem``,
  keeping its message for tmux mode.

Safe to rerun: a file with nothing left to rewrite is unchanged. Run from the
repository root: ``python dev/rex_attach_codemod.py [--check]``.
"""

from __future__ import annotations

import argparse
import ast
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

_MAINS = "omnigent/harnesses/*_native/main.py"
_ATTACH_CHECKS = frozenset({"_direct_tmux_unavailable_reason", "_can_attach_direct_tmux"})
_PREFLIGHT = "_preflight_local_tools"
_HELPERS = ("attach_client_missing", "attach_command", "attach_preflight_problem")


@dataclass(frozen=True)
class _Edit:
    start: int
    end: int
    text: bytes


class _Source:
    def __init__(self, source: bytes) -> None:
        self.source = source
        self._line_starts = [0]
        for line in source.splitlines(keepends=True):
            self._line_starts.append(self._line_starts[-1] + len(line))

    def offset(self, line: int, column: int) -> int:
        # ast columns count UTF-8 bytes.
        return self._line_starts[line - 1] + column

    def span(self, node: ast.expr | ast.stmt) -> tuple[int, int]:
        assert node.end_lineno is not None and node.end_col_offset is not None
        start = self.offset(node.lineno, node.col_offset)
        return start, self.offset(node.end_lineno, node.end_col_offset)

    def text(self, node: ast.expr) -> bytes:
        start, end = self.span(node)
        return self.source[start:end]


def _is_which_tmux(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Call)
        and ast.unparse(node.func) == "shutil.which"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "tmux"
    )


def _which_tmux_compare(node: ast.AST) -> ast.Compare | None:
    """``shutil.which("tmux") is None`` or ``is not None``."""
    if (
        isinstance(node, ast.Compare)
        and _is_which_tmux(node.left)
        and len(node.ops) == 1
        and isinstance(node.ops[0], ast.Is | ast.IsNot)
        and isinstance(node.comparators[0], ast.Constant)
        and node.comparators[0].value is None
    ):
        return node
    return None


def _spawn_edits(tree: ast.Module, source: _Source) -> Iterator[_Edit]:
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "asyncio.create_subprocess_exec"
            and node.args
        ):
            continue
        words = [arg.value if isinstance(arg, ast.Constant) else None for arg in node.args]
        if words[0] != "tmux" or "attach" not in words:
            continue
        socket_arg = node.args[words.index("-S") + 1]
        target_arg = node.args[words.index("-t") + 1]
        assert isinstance(socket_arg, ast.Call) and ast.unparse(socket_arg.func) == "str"
        socket = source.text(socket_arg.args[0])
        start, _ = source.span(node.args[0])
        _, end = source.span(node.args[-1])
        yield _Edit(
            start, end, b"*attach_command(" + socket + b", " + source.text(target_arg) + b")"
        )


def _check_edits(tree: ast.Module, source: _Source) -> Iterator[_Edit]:
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef) or function.name not in _ATTACH_CHECKS:
            continue
        for node in ast.walk(function):
            compare = _which_tmux_compare(node)
            if compare is None:
                continue
            missing = b"attach_client_missing(prepared.tmux_socket, shutil.which)"
            negated = isinstance(compare.ops[0], ast.IsNot)
            yield _Edit(*source.span(compare), b"not " + missing if negated else missing)


def _preflight_edits(tree: ast.Module, source: _Source) -> Iterator[_Edit]:
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef) or function.name != _PREFLIGHT:
            continue
        for statement in function.body:
            if not (
                isinstance(statement, ast.If)
                and _which_tmux_compare(statement.test) is not None
                and not statement.orelse
                and len(statement.body) == 1
                and isinstance(raised := statement.body[0], ast.Raise)
                and isinstance(raised.exc, ast.Call)
                and ast.unparse(raised.exc.func) == "click.ClickException"
            ):
                continue
            indent = b" " * statement.col_offset
            argument = raised.exc.args[0]
            # Continuation lines of an implicitly joined message move with its first line.
            message = source.text(argument).replace(
                b"\n" + b" " * argument.col_offset, b"\n" + indent + b"    "
            )
            text = (
                b"problem = attach_preflight_problem(\n"
                + indent
                + b"    "
                + message
                + b",\n"
                + indent
                + b"    shutil.which,\n"
                + indent
                + b")\n"
                + indent
                + b"if problem is not None:\n"
                + indent
                + b"    raise click.ClickException(problem)"
            )
            yield _Edit(*source.span(statement), text)


def _import_edit(tree: ast.Module, source: _Source, used: set[str]) -> _Edit | None:
    """One import of the helpers the edits use, after the module's last ``omnigent`` import."""
    names = sorted(used)
    imports = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("omnigent.")
    ]
    if not names or not imports:
        return None
    _, end = source.span(imports[-1])
    lines = "".join(f"    {name},\n" for name in names)
    return _Edit(end, end, f"\nfrom omnigent.util.multiplexer import (\n{lines})".encode())


def rewrite(source: bytes) -> bytes:
    """The rewritten module, or ``source`` itself when nothing is left to rewrite."""
    tree = ast.parse(source)
    located = _Source(source)
    edits = [
        *_spawn_edits(tree, located),
        *_check_edits(tree, located),
        *_preflight_edits(tree, located),
    ]
    if not edits:
        return source
    used = {name for name in _HELPERS for edit in edits if name.encode() in edit.text}
    import_edit = _import_edit(tree, located, used)
    if import_edit is not None:
        edits.append(import_edit)
    result = source
    for edit in sorted(edits, key=lambda edit: edit.start, reverse=True):
        result = result[: edit.start] + edit.text + result[edit.end :]
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="report files it would change")
    arguments = parser.parse_args(argv)
    pending = []
    for path in sorted(Path.cwd().glob(_MAINS)):
        source = path.read_bytes()
        rewritten = rewrite(source)
        if rewritten == source:
            continue
        pending.append(path)
        if not arguments.check:
            path.write_bytes(rewritten)
        print(f"{'would rewrite' if arguments.check else 'rewrote'} {path}")
    return 1 if arguments.check and pending else 0


if __name__ == "__main__":
    sys.exit(main())
