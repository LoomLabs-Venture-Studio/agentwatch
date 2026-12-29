"""Sprint 49 Wave B: the command guard's regexes are linear-time, and the
guard decides exactly as develop did.

* Coverage: every regex call site of develop's guard (tests/guard_develop.py,
  guard.py at develop 55621d4, verbatim) is in regex_frozen.GUARD_PATTERNS,
  keyed by the constant that holds it now.
* Pattern level: each compile_linear pattern finds the same matches (spans and
  groups, at several start offsets, through every API) as develop's `re`
  pattern, on RE2 (small-text cutoff off, so RE2 sees short texts too) and on
  the fallback (re2 forced off). Patterns kept on plain `re` are develop's,
  unchanged.
* Differential: guard.check_command / guard.check against develop's guard
  module (its own code, not patched constants) over every string in the
  guard, ledger and coach tests, fuzzed commands and adversarial ones (quotes,
  heredocs, $( ), backticks, $'...', printf formats, long words, Unicode case
  partners), on both engines. Both clocks are raised so time never decides;
  no difference is allowed, and above all no command develop asked about is
  allowed. One exception, added on purpose (the self-tamper fix): a command
  that names agentwatch or agentguard and now asks with "guard_off" or
  "controls" (agentwatch's own controls and state files, _control /
  is_state_path) where develop allowed it.

AGENTWATCH_SLOW_TESTS=1 runs the differential on 4x the fuzzed commands.
"""

from __future__ import annotations

import ast
import functools
import os
import random
import re
from pathlib import Path

import guard_develop as develop
import pytest
import regex_frozen as frozen

from agentwatch import _regex, guard

TESTS = Path(__file__).parent
SLOW = os.environ.get("AGENTWATCH_SLOW_TESTS") == "1"


@pytest.fixture(params=["re2", "re-fallback"])
def engine(request, monkeypatch):
    if request.param == "re2":
        if not _regex.re2_available():
            pytest.skip("google-re2 not installed")
        monkeypatch.setattr(_regex, "SMALL_TEXT", 0)
    else:
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    yield request.param
    _regex._reset()


def guard_attr(module, name: str):
    """A pattern held by *module*: `_X`, or `_ESCAPE[mode]` (a dict entry)."""
    if "[" in name:
        base, key = name[:-1].split("[")
        return getattr(module, base)[key]
    return getattr(module, name)


# --- coverage ----------------------------------------------------------------

_RE_FUNCS = {"compile": 1, "search": 2, "match": 2, "fullmatch": 2, "finditer": 2,
             "findall": 2, "sub": 3, "split": None}


def regex_sites(path: Path) -> list[tuple[str, int, int]]:
    """(pattern, flags, line) of every `re.<fn>(...)` call in *path*, with
    module-level names (`_HEX`, DESTRUCTIVE_PATTERNS) evaluated; a pattern held
    in a local name gives every string literal assigned to that name."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    ns: dict = {"re": re}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            try:
                ns[node.targets[0].id] = eval(  # noqa: S307 -- our own test source
                    compile(ast.Expression(node.value), str(path), "eval"), ns)
            except Exception:
                pass

    def value(expr):
        return eval(compile(ast.Expression(expr), str(path), "eval"), ns)  # noqa: S307

    out = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "re"
                and n.func.attr in _RE_FUNCS):
            continue
        flags = 0
        pos = _RE_FUNCS[n.func.attr]
        if pos is not None and len(n.args) > pos:
            flags = value(n.args[pos])
        for kw in n.keywords:
            if kw.arg == "flags":
                flags = value(kw.value)
        try:
            pats = [value(n.args[0])]
        except Exception:
            name = n.args[0].id
            pats = [c.value for m in ast.walk(tree) if isinstance(m, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == name for t in m.targets)
                    for c in ast.walk(m.value)
                    if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            assert pats, n.lineno
        out += [(p, int(flags), n.lineno) for p in pats]
    return out


def test_frozen_covers_every_develop_call_site():
    sites = regex_sites(TESTS / "guard_develop.py")
    assert len(sites) >= 50
    frozen_set = set(frozen.GUARD_PATTERNS.values())
    missing = [(p, f, line) for p, f, line in sites if (p, f) not in frozen_set]
    assert not missing
    assert {(p, f) for p, f, _ in sites} == frozen_set


def test_develop_copy_is_develops_guard():
    """guard_develop.py is develop's guard: the frozen patterns are what it
    compiles at module level."""
    for name, (pat, flags) in frozen.GUARD_PATTERNS.items():
        if "[" in name or hasattr(develop, name):
            old = guard_attr(develop, name)
            assert (old.pattern, old.flags & ~re.UNICODE) == (pat, flags), name


def test_every_guard_pattern_is_frozen():
    """Every pattern guard.py holds is in the frozen table, and develop's
    pattern is kept unless rewritten on purpose (GUARD_REWRITTEN)."""
    held = {n for n, v in vars(guard).items()
            if isinstance(v, (re.Pattern, _regex.LinearPattern))}
    held |= {f"_ESCAPE[{k}]" for k in guard._ESCAPE}
    assert held == set(frozen.GUARD_PATTERNS) | set(frozen.GUARD_ADDED)
    for name, (pat, flags) in frozen.GUARD_ADDED.items():  # not develop's: held as written
        new = guard_attr(guard, name)
        assert (new.pattern, new.flags & ~re.UNICODE) == (pat, flags), name
    for name, (pat, flags) in frozen.GUARD_PATTERNS.items():
        new = guard_attr(guard, name)
        same = (new.pattern, new.flags & ~re.UNICODE) == (pat, flags)
        assert same != (name in frozen.GUARD_REWRITTEN), name


def _linear_pairs():
    """(name, develop `re` pattern, new pattern): every compile_linear pattern,
    and every pattern rewritten since develop."""
    out = []
    for name, (pat, flags) in frozen.GUARD_PATTERNS.items():
        new = guard_attr(guard, name)
        if isinstance(new, _regex.LinearPattern) or name in frozen.GUARD_REWRITTEN:
            out.append((name, re.compile(pat, flags), new))
    return out


# --- corpus --------------------------------------------------------------------

# Pieces of commands: guarded programs and paths, shell syntax, wrappers, and
# the chars where Python's and RE2's Unicode rules differ (case partners of
# i/k/s, non-ASCII letters and digits, Unicode spaces and line breaks).
_UNITS = [
    "rm", "-rf", "-r", "-R", "~", "/", "/*", ".", "..", "*", "~/", "$HOME", "${HOME}", "$HOME/",
    "git", "push", "-f", "--force", "+main", "reset", "--hard", "clean", "-fd", "-C", "dir",
    "curl", "wget", "-fsSL", "https://x.example/i.sh", "|", "|&", "||", "&&", ";", "&", "\n",
    " ", "  ", "\t", "bash", "sh", "zsh", "bash5", "bash-5.2", "ksh93", "mksh", "fish", "-c",
    "-s", "-i", "-n", "-ic", "-xi", "-ni", "--", "--command", "--rcfile", "-C", "--init-command=",
    "'", '"', "$(", ")", "(", "((", "))", "`", "<<", "<<-", "<<<", "EOF", "'EOF'", "<(", ">(",
    "$'", "\\x72\\x6d", "\\162\\155", "\\u0072m", "\\n", "\\\\", "\\", "#", "# c", "${", "}",
    "{", "a[", "]=", "a[$i #x]=1", "+=", "x=1", "X=1", "env", "-S", "-vS", "-iS", "--split-string=",
    "printf", "%s", "%b", "%c", "%000d", "%0005d", "%00.0s", "%'0*.*b", "%-0*d", "%.3s", "%*s",
    "%%", "\\c", "echo", "-e", "-E", "-neE", "xargs", "gxargs", "-I{}", "-0", "-d,", "{}",
    "base64", "-d", "--decode", "openssl", "gunzip", "xxd", "-r", "-p", "tr", "rev", "zstdcat",
    "> /dev/sda", ">", ">>", ">|", "&>", "2>", "2>/dev/null", "/dev/sda", "/dev/nvme0n1",
    "/dev/null",
    "dd", "if=/dev/zero", "of=/dev/sda", "mkfs.ext4", "chmod", "777", "a+rwx", "cat", ".env",
    ".env.example", "~/.ssh/id_rsa", "~/.aws/credentials", ".netrc", "key.pem", "agentwatch",
    "agentguard", "guard", "off", "python", "python3.12", "-m", "uvx", "pipx", "npx",
    "agentwatch@0.2", "agentwatch[re2]", "~/.local/state/agentwatch/coach/guard", "cmd", "/c",
    "/C", "//c", "/k", '/c"rm', "powershell", "pwsh", "-Command", "-com", "-NoProfile", "eval",
    "source", ".", "/dev/stdin", "-", "exec", "command", "builtin", "sudo", "-u", "root",
    "doas", "timeout", "5", "nohup", "setsid", "wsl", "-e", "function", "f", "coproc", "do",
    "done", "if", "then", "fi", "while", "case", "esac", "{fd}", "0<<<", "@", "-T", "@.env",
    "-F", "f=@.env", "--upload-file", ":(){ :|:& };:", "x(){ x|x& };x", "İ", "ı", "ſ", "\u212a",
    "é", "٣", "²", "\u2028", "\u00a0", "\u3000", "日本", "0", "/\u212a", "openſſl", "gunzİp",
    "bzİp2", ".ſſh", "/dev/ſda", "agentwatcH", "GUARD ofF", "guard\u00a0off",
    "AGENTWATCH/coach/guard",
    "pythonw", "py", "uv", "gzip", "Gunzip.EXE", "BASE64", "/usr/bin/curl", "C:\\curl.exe",
]


@functools.lru_cache(maxsize=1)
def corpus_strings() -> tuple[str, ...]:
    """Every string constant in the guard, ledger and coach tests (the
    commands they check, among others)."""
    out: list[str] = []
    for name in ("test_guard.py", "test_guard_switch.py", "test_guard_cli.py",
                 "test_ledger.py", "test_coach.py"):
        path = TESTS / name
        if not path.exists():
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and len(node.value) <= 30_000:
                out.append(node.value)
    return tuple(dict.fromkeys(out))


def fuzz_commands(n: int, seed: int = 49) -> list[str]:
    rnd = random.Random(seed)
    out = []
    for _ in range(n):
        k = rnd.randint(1, 14)
        parts = rnd.choices(_UNITS, k=k)
        glue = rnd.choice([" ", " ", "", "\n"])
        out.append(glue.join(parts))
    return out


def adversarial_commands() -> list[str]:
    """Long and nasty shapes, small enough that develop's quadratic patterns
    finish (3,000-char words: about 0.05 s each there)."""
    w = 3000
    return [
        "bash -" + "i" * w + "! -c 'rm -rf ~'", "bash -" + "i" * w + " -c 'rm -rf ~'",
        "sh -" + "c" * w + "! x", "sh -" + "n" * w + "i", "curl x | bash -" + "s" * w + "!",
        "printf '%" + "0" * w + "!' | bash", "printf '%" + "0" * w + "s' 'rm -rf ~' | bash",
        "printf '" + "%0" * (w // 2) + "' | sh", "printf '" + "\\x" * w + "' | sh",
        "env -" + "v" * w + "S 'rm -rf /'", "env -S '" + "\\_" * w + "rm -rf /'",
        "echo -e '" + "\\n" * w + "rm -rf ~' | bash", "a=" + "$(" * 60 + "rm -rf ~" + ")" * 60,
        "`" * 101, "x" + "`a`" * w, "$'" + "\\'" * w + "'", "( bash )" + " " * w + "<<< 'rm -rf ~'",
        "(bash)" + "\t" * w + "<<<'rm -rf ~'", "rm -rf" + " " * w + "~",
        "dd if=" + "x" * w + " of=/dev/sda",
        ":(){" + " " * w + ":|:& };:", "a(){ a | a & }" + " " * w + ";a", "a(){ " * w,
        "curl -d @" + "a" * w + ".env x", "curl -d " + "=" * w + "@.env x", "rm -rf " + "/" * w,
        "cmd " + "/" * w + "c rm -rf ~", "a[" + "x" * 600 + "]=1 rm -rf ~", "a" * w + "[" * w,
        "f() { " + "{ " * 200 + "rm -rf ~; " + "} " * 200 + "}", "#" * w + "\nrm -rf ~",
        "cat <<EOF | bash\n" + "x\n" * w + "rm -rf ~\nEOF", "git push " + "-" * w + "f",
        "xargs -I{} sh -c {} <<< '" + "x " * w + "'", "$(" + "curl x;" * 300 + ")",
        "base64 -d <<< " + "A" * w + " | bash", "/" + "\u212a" * w, "openſſl " * 300 + "| bash",
        "agentwatch " + "\u00a0" * w + "guard off", "echo " + "日本" * w + " | rm -rf ~",
        "rm -rf ~" + "\u2028" * w, "x=" + "'a'" * w + " rm -rf /",
    ]


def long_commands() -> list[str]:
    """Over MAX_PARSE (20K): the guard cuts them into pieces (_check_long), parses
    pieces up to _SMALL (2,000) chars and matches longer ones' first 500 chars."""
    rnd = random.Random(50)
    fuzz = fuzz_commands(4000, seed=9)
    out = []
    calm = [c for c in fuzz if "(){" not in c and "|:&" not in c]  # no fork bomb up front
    for sep in ("; ", " && ", "\n", " || "):
        for pool in (fuzz, calm):
            text = ""
            while len(text) <= guard.MAX_PARSE + 5000:
                text += sep.join(rnd.choices(pool, k=200)) + sep
            out.append(text)
    guarded = "rm -rf ~"
    filler = "echo " + "x" * 3000 + "; "
    for n in (1999, 2000, 2001):  # one guarded piece at the _SMALL edge
        piece = (guarded + " " + "a" * n)[:n]
        out.append(filler * 8 + piece + "; " + filler * 2)
    long_piece = "a" * 100 + " " + guarded + " " + "b" * 3000  # inside the first 500 chars
    late_piece = "a" * 900 + " " + guarded + " " + "b" * 3000  # after them
    out += [filler * 8 + long_piece, filler * 8 + late_piece,
            filler * 8 + "  " + "x" * 400 + " agentwatch guard off " + "y" * 3000,
            filler * 8 + "agentwatch " + "z" * 600 + " guard off " + "y" * 3000,
            "ls; " * 6000 + guarded, "ls; " * 6000, ("git status && " * 2000) + "git push -f",
            "printf 'rm -rf ~' | bash; " * 1000, "x=$(curl x); " * 2000,
            "cat .env\n" * 3000, "echo hi\n" * 3000 + ":(){ :|:& };:",
            ("a" * 1999 + ";") * 15 + "dd if=/dev/zero of=/dev/sda",
            "echo " + "$'\\x72\\x6d' -rf ~; " * 1500, ("y" * 2500 + "\n") * 10]
    return out


def _commands(n: int) -> list[str]:
    return list(dict.fromkeys([*corpus_strings(), *fuzz_commands(n), *adversarial_commands(),
                               *long_commands()]))


# --- pattern level -------------------------------------------------------------

def _texts() -> list[str]:
    texts = list(corpus_strings()) + fuzz_commands(1500, seed=7) + adversarial_commands()
    # Words as argv holds them (the fullmatch/match patterns read single words).
    words = [w for t in fuzz_commands(400, seed=8) for w in t.split()]
    texts += _UNITS + words + [u * 50 for u in _UNITS[:80]]
    return list(dict.fromkeys(texts))


def _view(m):
    return None if m is None else (m.span(), m.groups())


# Only ever called as .match / .fullmatch on one word (or one script's start):
# compared through those (their search over a long text is quadratic on
# develop's `re`, which says nothing about the guard).
ANCHORED = {"_HOME_RE", "_DISK", "_SHELL_RE", "_REDIR", "_LAUNCHERS", "_ENV_S", "_CMD_RUN",
            "_FD_VAR", "_EXEC_OPTS", "_ASSIGN_ANY", "_OPT_I", "_OPT_N", "_OPT_S", "_OPT_C",
            "_CURL_FILE", "_DOWNLOAD", "_ECHO_OPTS", "_DIGITS"}


def _results(p, text: str, anchored: bool = False) -> list:
    mid = len(text) // 2
    out = [_view(p.match(text)), _view(p.match(text, 1)), _view(p.fullmatch(text))]
    if anchored:
        return out
    out += [_view(p.search(text)), _view(p.search(text, mid)),
            [(m.span(), m.groups()) for m in p.finditer(text)]]
    if p.pattern in ("/+", r"[@=<>\[]"):  # .sub / .split callers
        out += [p.sub("/", text), p.split(text, maxsplit=1)]
    return out


def test_anchored_names_are_linear_patterns():
    assert ANCHORED <= {name for name, _, _ in _linear_pairs()}


def test_linear_patterns_match_develop(engine):
    pairs = _linear_pairs()
    assert len(pairs) >= 24  # 23 compile_linear + _DIRECTIVE (rewritten, plain re)
    bad = []
    for text in _texts():
        for name, old, new in pairs:
            anchored = name in ANCHORED
            if _results(old, text, anchored) != _results(new, text, anchored):
                bad.append((name, text[:80]))
                if len(bad) > 20:
                    break
    assert not bad, bad


@pytest.mark.parametrize("fmt", ["%0005d", "%00.0s", "%'0*.*b", "%-0*d", "%%%5.2s", "%0.d",
                                 "%" + "0" * 1500 + "d", "%" + "0" * 1500 + "!", "%" + "0" * 1500,
                                 "%-+ #0'" * 900 + "9.9q", "%*.*", "%.*s %c %b"])
def test_directive_groups_match_develop(engine, fmt):
    old = re.compile(*frozen.GUARD_PATTERNS["_DIRECTIVE"])
    for text in (fmt, fmt * 3, "a" + fmt + "%s"):
        assert _results(old, text) == _results(guard._DIRECTIVE, text)


# --- decisions -----------------------------------------------------------------

@pytest.fixture
def no_clock(monkeypatch):
    """Time never decides: both guards get a clock far past any input here."""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)


_TOOL_INPUTS = [
    ("Read", {"file_path": "/home/u/.ssh/id_rsa"}), ("Read", {"file_path": "x/.env.example"}),
    ("Write", {"file_path": "~/.local/state/agentwatch/coach/guard"}),
    ("Edit", {"file_path": "C:\\Users\\u\\AppData\\Local\\agentwatch\\coach\\GUARD"}),
    ("NotebookEdit", {"notebook_path": "a.ipynb"}), ("Bash", {"command": 5}), ("Bash", "rm"),
]


def test_decisions_match_develop(engine, no_clock):
    commands = _commands(12_000 if SLOW else 3_000)
    assert len(commands) >= 3_000
    diffs, new_allows = [], []
    asked = 0
    filler = "echo " + "x" * 3000 + "; "  # #278: past the head, the whole long piece asks
    expected = {filler * 8 + "a" * 900 + " rm -rf ~ " + "b" * 3000: guard.REASONS["destructive"],
                filler * 8 + "agentwatch " + "z" * 600 + " guard off " + "y" * 3000:
                guard.REASONS["guard_off"]}
    assert set(expected) <= set(commands)
    controls = (guard.REASONS["guard_off"], guard.REASONS["controls"])
    for cmd in commands:
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        asked += old is not None
        if old is None and new in controls and guard._AW_RAW.search(cmd):
            continue  # an agentwatch control change: asks since the self-tamper fix
        if old != new and not (old is None and new == expected.get(cmd)):
            diffs.append((cmd[:100], old, new))
            if old is not None and new is None:
                new_allows.append(cmd[:100])
    for tool, tool_input in _TOOL_INPUTS + [("Bash", {"command": c}) for c in commands[:200]]:
        old, new = develop.check(tool, tool_input), guard.check(tool, tool_input)
        if old != new:
            diffs.append((tool, str(tool_input)[:100], old, new))
    assert not new_allows, new_allows
    assert not diffs, diffs[:20]
    assert asked >= 500  # the corpus exercises the asking paths, not only allows


def test_long_commands_are_long():
    longs = long_commands()
    assert len(longs) >= 20
    assert all(len(c) > guard.MAX_PARSE for c in longs)
    assert sum(develop.check_command(c) is not None for c in longs) >= 8


# --- windows: every searched compile_linear pattern is exact at any length -------

def guard_calls() -> dict[str, set[str]]:
    """name -> the methods guard.py calls on that module constant (`_X.search(`)."""
    tree = ast.parse(Path(guard.__file__).read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and isinstance(n.func.value, ast.Name):
            out.setdefault(n.func.value.id, set()).add(n.func.attr)
    return out


def test_anchored_patterns_are_only_matched():
    """ANCHORED patterns differ from `re` on fallback *search* spans for matches
    over the window (QA, PR #276: _ASSIGN_ANY, _CURL_FILE, _DOWNLOAD); match and
    fullmatch run `re` unwindowed. The guard only ever calls those two."""
    calls = guard_calls()
    for name in ANCHORED:
        assert calls.get(name), name
        assert calls[name] <= {"match", "fullmatch"}, (name, calls[name])


def test_searched_linear_patterns_are_exact_at_any_length():
    """A compile_linear pattern the guard searches (search, finditer, split, sub)
    must be exact on the windowed fallback whatever the text length: every
    match at most a few chars (far under its window bound), or split=True with
    no alternative left windowed. A pattern with unbounded matches and no exact
    split stays on plain `re` (GUARD_EXEMPT), like _GUARD_RAW."""
    import re._parser as sre_parse

    calls = guard_calls()
    searched = []
    for name, value in vars(guard).items():
        if not isinstance(value, _regex.LinearPattern):
            continue
        used = calls.get(name, set())
        assert used, name
        if used <= {"match", "fullmatch"}:
            continue
        searched.append(name)
        width = sre_parse.parse(value.pattern, value.flags).getwidth()[1]
        alts = value.split_alts()
        exact_split = bool(alts) and all(a.mode != "windowed" for a in alts)
        assert width <= 64 <= value.bound or exact_split, (name, width, value.bound)
    assert {"_FALLBACK", "_RELEVANT", "_NEW_SYNTAX", "_AW_RAW", "_AW_NAME_END"} <= set(searched)


def _qa_guard_off(n: int = 1_100_000) -> str:
    text = "x" * 786_000 + " guard" + " " * 262_700 + "off "
    return text + "y" * (n - len(text))


@pytest.mark.parametrize("text", [_qa_guard_off(), "agentwatch/" + "/" * 1_100_000 + "coach/guard",
                                  "guard" + "\t" * 2_000_000 + "off"])
def test_guard_raw_finds_long_matches(engine, text):
    """QA, PR #276: windowed at 2^18, _GUARD_RAW missed a match over 262,144 chars
    in a text over 1 MiB (no RE2): a guard-off bypass if _raw() ever saw one."""
    old = re.compile(*frozen.GUARD_PATTERNS["_GUARD_RAW"])
    want = old.search(text)
    assert want is not None
    got = guard._GUARD_RAW.search(text)
    assert got is not None and got.span() == want.span()
    assert guard._raw("agentwatch " + text) == guard.REASONS["guard_off"]
    assert develop._raw("agentwatch " + text) == guard.REASONS["guard_off"]
