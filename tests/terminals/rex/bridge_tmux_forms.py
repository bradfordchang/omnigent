"""The tmux argv forms the harness bridges send, read from their source.

A form is a tmux command line after ``tmux -S <socket>``, with each value the
source computes shown as ``<>`` and each spliced-in sequence as ``<*>``, such as
``send-keys -t <> Enter``. Reading them from the source makes a form a bridge
starts sending show up in a test as a missing case.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from dev.multiplexer_dispatch_codemod import IN_SCOPE, REPO_ROOT

# native_controls reaches tmux through the claude bridge's _run_tmux.
FORM_SOURCES = (*IN_SCOPE, Path("omnigent/runner/native_controls.py"))
_VALUE = "<>"
_SPLICE = "<*>"


def _functions(tree: ast.Module) -> Iterator[ast.FunctionDef | ast.AsyncFunctionDef]:
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            yield node


def _own_nodes(function: ast.AST) -> Iterator[ast.AST]:
    """The nodes of ``function``, without those of functions nested in it."""
    pending = list(ast.iter_child_nodes(function))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            pending.extend(ast.iter_child_nodes(node))


def _assignments(function: ast.AST) -> dict[str, list[ast.expr]]:
    assigned: dict[str, list[ast.expr]] = {}
    for node in _own_nodes(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.value)
    return assigned


class _Expander:
    """Every word sequence an argv expression can produce, as far as the source shows."""

    def __init__(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._assigned = _assignments(function)
        self._vararg = function.args.vararg.arg if function.args.vararg else None

    def words(self, tokens: list[ast.expr], seen: frozenset[str] = frozenset()) -> list[list[str]]:
        variants: list[list[str]] = [[]]
        for token in tokens:
            options = self._token(token, seen)
            variants = [variant + option for variant in variants for option in options]
        return variants

    def _token(self, token: ast.expr, seen: frozenset[str]) -> list[list[str]]:
        if isinstance(token, ast.Constant) and isinstance(token.value, str):
            return [[token.value]]
        if not isinstance(token, ast.Starred):
            return [[_VALUE]]
        return self._sequence(token.value, seen)

    def _sequence(self, value: ast.expr, seen: frozenset[str]) -> list[list[str]]:
        if isinstance(value, ast.List | ast.Tuple):
            return self.words(list(value.elts), seen)
        if isinstance(value, ast.IfExp):
            return self._sequence(value.body, seen) + self._sequence(value.orelse, seen)
        if isinstance(value, ast.Name) and value.id not in seen:
            options = [
                option
                for assigned in self._assigned.get(value.id, ())
                for option in self._sequence(assigned, seen | {value.id})
            ]
            if value.id == self._vararg or not options:
                options.append([_SPLICE])
            return options
        return [[_SPLICE]]

    def argv_tail(self, argv: ast.expr) -> list[list[str]]:
        """The words after ``tmux -S <socket>`` of a list argv, or of a name bound to one."""
        literals = self._assigned.get(argv.id, []) if isinstance(argv, ast.Name) else [argv]
        return [
            words
            for literal in literals
            if isinstance(literal, ast.List | ast.Tuple)
            for words in self.words(list(literal.elts[3:]))
        ]


def _call_forms(call: ast.Call, expander: _Expander) -> list[list[str]]:
    function = call.func
    name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
    if name == "_run_tmux":
        return expander.words(list(call.args[1:]))
    if name == "run_multiplexer" and len(call.args) > 1:
        return expander.argv_tail(call.args[1])
    if name == "spawn_multiplexer":
        return expander.words(list(call.args[4:]))
    return []


@dataclass
class Form:
    """One form: its words, and the ``path:line`` of every call that sends it."""

    words: tuple[str, ...]
    sites: list[str] = field(default_factory=list)


def bridge_tmux_forms() -> dict[str, Form]:
    """Each form the bridges send, keyed by its words joined with spaces."""
    forms: dict[str, Form] = {}
    for path in FORM_SOURCES:
        tree = ast.parse((REPO_ROOT / path).read_text(encoding="utf-8"))
        for function in _functions(tree):
            expander = _Expander(function)
            for node in _own_nodes(function):
                if not isinstance(node, ast.Call):
                    continue
                for words in _call_forms(node, expander):
                    if words != [_SPLICE]:
                        form = forms.setdefault(" ".join(words), Form(tuple(words)))
                        form.sites.append(f"{path}:{node.lineno}")
    return forms
