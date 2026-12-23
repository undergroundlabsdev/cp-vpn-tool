# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Guard: the code and tests run on Python 3.7, the python3 of Gaia R81.20.

On 3.7 itself, importing and running the suite is the real check. On newer
Pythons these tests catch what a newer parser or library would quietly accept.
"""
from __future__ import annotations

import ast
import io
import re
import sys
import tokenize
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# lab/, where there is one, is imported by the tests, so it must run on 3.7 too.
SOURCES = sorted(p for d in ("cp_vpn", "tests", "lab") for p in (ROOT / d).glob("*.py")) + \
    sorted(ROOT.glob("*.py"))

BUILTIN_GENERICS = {"list", "dict", "tuple", "set", "frozenset", "type"}
NEW_KEYWORDS = {"missing_ok": "Path.unlink(missing_ok=) is 3.8",
                "dirs_exist_ok": "copytree(dirs_exist_ok=) is 3.8",
                "process_group": "Popen(process_group=) is 3.11"}
NEW_ATTRIBUTES = {"removeprefix": "3.9", "removesuffix": "3.9", "cached_property": "3.8",
                  "is_relative_to": "3.9", "waitstatus_to_exitcode": "3.9",
                  "raise_signal": "3.8", "pairwise": "3.10", "enterContext": "3.11",
                  "BooleanOptionalAction": "3.9"}
NEW_QUALIFIED = {("shlex", "join"): "3.8", ("functools", "cache"): "3.9", ("math", "prod"): "3.8"}


def _annotation_nodes(tree: ast.AST) -> set:
    """ids of every node inside an annotation, which 3.7 never evaluates here
    because each file with annotations has `from __future__ import annotations`."""
    roots = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.returns:
            roots.append(n.returns)
        elif isinstance(n, ast.arg) and n.annotation:
            roots.append(n.annotation)
        elif isinstance(n, ast.AnnAssign):
            roots.append(n.annotation)
    return {id(x) for r in roots for x in ast.walk(r)}


def _has_annotations(tree: ast.AST) -> bool:
    return any(isinstance(n, ast.AnnAssign)
               or (isinstance(n, ast.arg) and n.annotation is not None)
               or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.returns)
               for n in ast.walk(tree))


def _future_annotations(tree: ast.Module) -> bool:
    return any(isinstance(n, ast.ImportFrom) and n.module == "__future__"
               and any(a.name == "annotations" for a in n.names) for n in tree.body)


def _is_dict(n: ast.AST) -> bool:
    """A node that is plainly a dict: a literal, a comprehension or dict(...).
    Enough to catch a | b where either side is one; a dict from elsewhere
    (a function's result, a variable) is only caught by running on 3.7."""
    return isinstance(n, (ast.Dict, ast.DictComp)) or (
        isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "dict")


def _runtime_problems(tree: ast.AST) -> list:
    """3.8+ library features and runtime-evaluated 3.9+ type syntax."""
    out = []
    in_annotation = _annotation_nodes(tree)
    for n in ast.walk(tree):
        line = getattr(n, "lineno", "?")
        if id(n) in in_annotation:
            continue
        if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) \
                and n.value.id in BUILTIN_GENERICS:
            out.append("%s: %s[...] outside an annotation is 3.9" % (line, n.value.id))
        elif isinstance(n, (ast.BinOp, ast.AugAssign)) and isinstance(n.op, ast.BitOr) \
                and any(_is_dict(x) for x in ((n.left, n.right) if isinstance(n, ast.BinOp)
                                               else (n.target, n.value))):
            out.append("%s: dict | dict is 3.9" % line)
        elif isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name) and f.id == "isinstance" and len(n.args) == 2 \
                    and isinstance(n.args[1], ast.BinOp) and isinstance(n.args[1].op, ast.BitOr):
                out.append("%s: isinstance(x, A | B) is 3.10" % line)
            if isinstance(f, ast.Name) and f.id == "zip" and any(k.arg == "strict" for k in n.keywords):
                out.append("%s: zip(strict=) is 3.10" % line)
            for k in n.keywords:
                if k.arg in NEW_KEYWORDS:
                    out.append("%s: %s" % (line, NEW_KEYWORDS[k.arg]))
        elif isinstance(n, ast.Attribute):
            if n.attr in NEW_ATTRIBUTES:
                out.append("%s: .%s is %s" % (line, n.attr, NEW_ATTRIBUTES[n.attr]))
            if isinstance(n.value, ast.Name) and (n.value.id, n.attr) in NEW_QUALIFIED:
                out.append("%s: %s.%s is %s" % (line, n.value.id, n.attr,
                                                NEW_QUALIFIED[(n.value.id, n.attr)]))
            # mock's call.args / call.kwargs are 3.8; call[0] / call[1] work on 3.7
            if n.attr in ("args", "kwargs"):
                v = n.value
                if isinstance(v, ast.Subscript):
                    v = v.value
                if isinstance(v, ast.Attribute) and v.attr in ("call_args", "call_args_list",
                                                              "await_args", "mock_calls"):
                    out.append("%s: mock call .%s is 3.8" % (line, n.attr))
    return out


def _clashes(outer: str, inner: str) -> bool:
    """Before 3.12 a string inside an f-string expression cannot hold the
    f-string's own quote: one quote mark for '...' and "...", three for
    triple-quoted ones."""
    if outer[:3] in ('"""', "'''"):
        return inner.startswith(outer[:3])
    return inner[0] == outer[0]


def _fstring_problems(src: str) -> list:
    """f"{x=}" (3.8) and quotes reused inside an f-string (3.12), which
    ast.parse(feature_version=(3, 7)) accepts on newer Pythons."""
    out = []
    toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    fstart = getattr(tokenize, "FSTRING_START", None)
    if fstart is None:  # 3.8 to 3.11: an f-string is one STRING token
        for t in toks:
            if t.type == tokenize.STRING and re.match(r"(?i)[rb]*f", t.string) \
                    and re.search(r"\{[^{}]*?[^=!<>]=\s*[}!:]", t.string):
                out.append("%d: f-string '=' specifier is 3.8" % t.start[0])
        return out
    quotes = []  # the quote of each open f-string, outermost first
    depth = []   # brace depth inside each open f-string
    for i, t in enumerate(toks):
        if t.type == fstart:
            q = t.string.lstrip("rRbBfF")
            if quotes and depth[-1] > 0 and _clashes(quotes[-1], q):
                out.append("%d: quotes reused inside an f-string is 3.12" % t.start[0])
            quotes.append(q)
            depth.append(0)
        elif t.type == tokenize.FSTRING_END:
            quotes.pop()
            depth.pop()
        elif quotes and t.type == tokenize.STRING and depth[-1] > 0:
            q = t.string.lstrip("rRbBuU")
            if _clashes(quotes[-1], q):
                out.append("%d: quotes reused inside an f-string is 3.12" % t.start[0])
            if "\\" in t.string:
                out.append("%d: backslash inside an f-string expression is 3.12" % t.start[0])
        elif quotes and t.type == tokenize.OP:
            if t.string == "{":
                depth[-1] += 1
            elif t.string == "}":
                depth[-1] -= 1
            elif t.string == "=" and depth[-1] == 1 and i + 1 < len(toks) \
                    and toks[i + 1].string in ("}", "!", ":"):
                out.append("%d: f-string '=' specifier is 3.8" % t.start[0])
    return out


class Python37Tests(unittest.TestCase):
    def test_sources_parse_as_37(self):
        for p in SOURCES:
            with self.subTest(p.relative_to(ROOT).as_posix()):
                kw = {"feature_version": (3, 7)} if sys.version_info >= (3, 8) else {}
                ast.parse(p.read_text(encoding="utf-8"), str(p), **kw)

    def test_annotations_are_not_evaluated(self):
        for p in SOURCES:
            tree = ast.parse(p.read_text(encoding="utf-8"))
            if _has_annotations(tree):
                with self.subTest(p.relative_to(ROOT).as_posix()):
                    self.assertTrue(_future_annotations(tree),
                                    "annotations need `from __future__ import annotations`")

    def test_no_newer_library_features(self):
        for p in SOURCES:
            with self.subTest(p.relative_to(ROOT).as_posix()):
                self.assertEqual(_runtime_problems(ast.parse(p.read_text(encoding="utf-8"))), [])

    def test_no_newer_fstrings(self):
        for p in SOURCES:
            with self.subTest(p.relative_to(ROOT).as_posix()):
                self.assertEqual(_fstring_problems(p.read_text(encoding="utf-8")), [])

    def test_the_checks_catch_what_they_should(self):
        self.assertTrue(_runtime_problems(ast.parse("P = tuple[list[int], int]")))
        self.assertFalse(_runtime_problems(ast.parse("def f(x: list[int]) -> dict[str, int]: pass")))
        self.assertTrue(_runtime_problems(ast.parse("isinstance(x, int | str)")))
        self.assertTrue(_runtime_problems(ast.parse("zip(a, b, strict=True)")))
        self.assertTrue(_runtime_problems(ast.parse("p.unlink(missing_ok=True)")))
        self.assertTrue(_runtime_problems(ast.parse("m.call_args.args[0]")))
        self.assertTrue(_runtime_problems(ast.parse("m.call_args_list[0].kwargs")))
        self.assertFalse(_runtime_problems(ast.parse("m.call_args[0][0]")))
        self.assertTrue(_runtime_problems(ast.parse("shlex.join(a)")))
        self.assertTrue(_runtime_problems(ast.parse("s.removeprefix('x')")))
        self.assertTrue(_runtime_problems(ast.parse("d = f() | {k: v for k, v in x}")))
        self.assertTrue(_runtime_problems(ast.parse("d = {'a': 1} | g()")))
        self.assertTrue(_runtime_problems(ast.parse("d |= dict(a=1)")))
        self.assertFalse(_runtime_problems(ast.parse("s = set(a) | {1}; f = A | B")))
        self.assertFalse(_has_annotations(ast.parse("x = 1")))
        self.assertTrue(_has_annotations(ast.parse("x: int = 1")))
        if sys.version_info >= (3, 8):
            self.assertTrue(_fstring_problems('x = f"{a=}"\n'))
            self.assertFalse(_fstring_problems('x = f"{a == b} {g(k=1)}"\n'))
            self.assertFalse(_fstring_problems('x = f"{d[\'k\']}"\n'))
        if sys.version_info >= (3, 12):
            self.assertTrue(_fstring_problems('x = f"{d["k"]}"\n'))
            self.assertTrue(_fstring_problems('x = f"{\'\\\\n\'.join(a)}"\n'))
            self.assertFalse(_fstring_problems('x = f"""{d["k"]}"""\n'))
            self.assertTrue(_fstring_problems('x = f"""{d["""k"""]}"""\n'))


if __name__ == "__main__":
    unittest.main()
