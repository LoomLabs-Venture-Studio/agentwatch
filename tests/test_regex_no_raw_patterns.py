"""Sprint 49: every compiled pattern the security scanners hold goes through
compile_linear. A plain `re.Pattern` at module or class level (or inside a
list/tuple there, or on a detector instance) in detectors/security/* or
parser/security_patterns fails this test, so a new regex added later cannot
skip the linear engine unnoticed.
"""

from __future__ import annotations

import importlib
import pkgutil
import re

import agentwatch.detectors.security as security_pkg
from agentwatch._regex import LinearPattern
from agentwatch.detectors.registry import create_registry


def _modules():
    names = [f"{security_pkg.__name__}.{m.name}"
             for m in pkgutil.iter_modules(security_pkg.__path__)]
    names.append("agentwatch.parser.security_patterns")
    return [importlib.import_module(n) for n in names]


def _raw(value, depth=0):
    if isinstance(value, re.Pattern):
        return True
    if depth < 2 and isinstance(value, (list, tuple)):
        return any(_raw(v, depth + 1) for v in value)
    return False


def _scan(where, namespace, out):
    for name, value in namespace.items():
        if _raw(value):
            out.append(f"{where}.{name}")


def test_no_plain_re_patterns_in_security_scanners():
    found: list[str] = []
    for mod in _modules():
        _scan(mod.__name__, vars(mod), found)
        for name, value in vars(mod).items():
            if isinstance(value, type) and value.__module__ == mod.__name__:
                _scan(f"{mod.__name__}.{name}", vars(value), found)
    for det in create_registry(mode="security").security_detectors:
        _scan(type(det).__name__, vars(det), found)
    assert not found, found


def test_scan_sees_the_modules():
    names = {m.__name__.rsplit(".", 1)[-1] for m in _modules()}
    assert {"secret_scanner", "credentials", "privilege", "network", "injection",
            "supply_chain", "pii", "example_keys", "local_defaults",
            "security_patterns"} <= names


# --- the command guard (Sprint 49 Wave B) ---------------------------------------

# guard.py patterns kept on plain `re`, each linear there by its shape (every
# one is timed on 1 MB of adversarial text in test_regex_timing.py). Every
# other pattern in guard.py is a compile_linear one.
_RUN = "one char class run (or one char): one pass, nothing to backtrack into"
_HOT = "; matched at every offset of a command, where RE2 one call at a time is ~10x slower"
_DET = ("no backtracking: each quantified piece is followed by a char it cannot match "
        "(alternatives start with different chars)")
GUARD_EXEMPT = {
    "_CODE_RUN": _RUN + _HOT,
    "_DQ_RUN": _RUN + _HOT,
    "_BRACE_RUN": _RUN + _HOT,
    "_SUB_RUN": _RUN + _HOT,
    "_PAIR_CHARS": _RUN + "; searched once per comment",
    "_PARENS": _RUN + "; one match object per paren of a command",
    "_SHELL_WORD": _RUN + "; one match object per word of a command",
    "_ASSIGN_WORD": _DET + _HOT,
    "_SUB_OPEN": _DET + _HOT,
    "_ASSIGN_SUB": _DET + " (the subscript bounded at 500)" + _HOT,
    "_ANSI": _DET + "; matched once per $'...' at its offset",
    "_BACKTICK": _DET + "; matched once per backtick at its offset",
    "_DL_BODY": ("matched once per substitution inside its own (pos, endpos) span; "
                 "`\\S*[/\\\\]` reads the span's first word once, back to its last slash"),
    "_GROUP_REDIR": (_DET + "; reads whole commands of any length and its `[ \\t]*` match "
                     "has no length limit, so a fallback window could cut it"),
    "_SPLIT": ("tokens of 1-2 chars; splits the whole command before the first clock "
               "tick, one match object per token on RE2"),
    "_ENV_ESC": "2-char tokens, one match per backslash of an env -S value",
    "_ENV_SEP": "2-char tokens, one match per escape of an env -S value",
    "_BT_ESCAPED": "2-char tokens, one match per escape of a backtick body",
    "_BT_ESCAPED_QUOTED": "2-char tokens, one match per escape of a backtick body",
    "_ESCAPE": "matches of at most 10 chars, one per escape of a printf/$'...' text",
    "_GUARD_RAW": (_DET + "; searched on texts of any length (a 1 MB printf output at depth "
                   "> 3) and its `\\s+` / `[/\\\\]+` match has no length limit, so a fallback "
                   "window could cut it: a guard-off bypass without RE2 (QA, PR #276)"),
    "_SLASHES": _RUN + "; one match per slash run of an rm operand (.sub)",
    "_DECODER": ("matches of at most 14 chars (a name, `.exe`, a 1-char lookahead); every "
                 "match of a script (up to 1 MB) is collected, ~10x slower one by one on RE2"),
    "_DIRECTIVE": ("rewritten possessive (GUARD_REWRITTEN): every piece deterministic; every "
                   "directive of a printf format is iterated, ~10x slower one by one on RE2"),
    "_FORK_BOMB": ("backreference (RE2 cannot take it) and the windowed fallback could miss a "
                   "bomb spread over long whitespace; linear on `re`: the lookbehind starts it "
                   "only at a word's start, the word gives back one char at a time to a "
                   "failing `\\s*\\(`, and each \\s* is followed by a fixed char"),
}


def _guard_raw_patterns():
    from agentwatch import guard

    out = {}
    for name, value in vars(guard).items():
        if isinstance(value, re.Pattern):
            out[name] = value
        elif isinstance(value, dict) and value and all(
                isinstance(v, (re.Pattern, LinearPattern)) for v in value.values()):
            if any(isinstance(v, re.Pattern) for v in value.values()):
                out[name] = value
    return out


def test_guard_patterns_are_linear_or_exempt():
    raw = _guard_raw_patterns()
    assert set(raw) == set(GUARD_EXEMPT), set(raw) ^ set(GUARD_EXEMPT)


def test_guard_has_no_inline_re_calls():
    """No `re.search(...)` & co. inside a function: a pattern there would skip
    both compile_linear and the GUARD_EXEMPT review. Module-level `re.compile`
    only (each one listed in GUARD_EXEMPT)."""
    import ast
    from pathlib import Path

    from agentwatch import guard

    tree = ast.parse(Path(guard.__file__).read_text(encoding="utf-8"))
    module_level = set()
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            module_level |= {id(n) for n in ast.walk(node)}
    found = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "re" \
                and n.func.attr not in ("escape",):
            if n.func.attr != "compile" or id(n) not in module_level:
                found.append((n.lineno, n.func.attr))
    assert not found, found


# --- the ledger (Sprint 49 Wave B2) ----------------------------------------------

# ledger.py patterns kept on plain `re` (timed on 1 MB in test_regex_timing.py).
LEDGER_EXEMPT = {
    "_URL": ("each start reads at most 31 scheme chars before `://`, and the `[^...]+` run "
             "ends the match (nothing after it to backtrack into); a URL has no length limit "
             "and .sub reads whole commands, so a fallback window could cut a long signed URL "
             "and leave its query in a row"),
    "_home_re()": ("built from the home dir at run time: two escaped literals and a one-char "
                   "lookahead, so each start compares at most the home's length; .sub replaces "
                   "every home in a command, ~10x slower one match at a time on RE2"),
}


def _module_raw_patterns(mod) -> dict:
    """Plain `re` patterns a module holds: module constants, class attributes,
    and dicts / lists / tuples of them (one level of (kind, pattern) pairs)."""
    out = {}

    def visit(name, value, depth=0):
        if isinstance(value, re.Pattern):
            out[name] = value
        elif depth < 2 and isinstance(value, (list, tuple)):
            for i, v in enumerate(value):
                visit(f"{name}[{i}]", v, depth + 1)
        elif depth < 2 and isinstance(value, dict):
            for k, v in value.items():
                visit(f"{name}[{k}]", v, depth + 1)

    for name, value in vars(mod).items():
        visit(name, value)
        if isinstance(value, type) and value.__module__ == mod.__name__:
            for attr, v in vars(value).items():
                visit(f"{name}.{attr}", v)
    return out


def _inline_re_calls(mod, exempt=()) -> list:
    """`re.search(...)` & co. inside a function, and `re.compile` anywhere but
    a module-level (or class-level) assignment: a pattern there would skip both
    compile_linear and the exempt review. A `re.compile` inside a function
    listed in *exempt* (as "name()") is allowed."""
    import ast
    from pathlib import Path

    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    allowed = set()
    for node in tree.body:
        nodes = node.body if isinstance(node, ast.ClassDef) else [node]
        for n in nodes:
            if isinstance(n, (ast.Assign, ast.AnnAssign)):
                allowed |= {id(x) for x in ast.walk(n)}
            if isinstance(n, ast.FunctionDef) and f"{n.name}()" in exempt:
                allowed |= {id(x) for x in ast.walk(n)
                            if isinstance(x, ast.Call) and getattr(x.func, "attr", "") == "compile"}
    return [(n.lineno, n.func.attr) for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name) and n.func.value.id == "re"
            and n.func.attr != "escape" and (n.func.attr != "compile" or id(n) not in allowed)]


def test_ledger_patterns_are_linear_or_exempt():
    from agentwatch import ledger

    assert set(_module_raw_patterns(ledger)) == {n for n in LEDGER_EXEMPT if "(" not in n}
    assert not _inline_re_calls(ledger, LEDGER_EXEMPT)
