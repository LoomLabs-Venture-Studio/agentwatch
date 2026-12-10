"""Sprint 49 Wave B2: the ledger's regexes are linear-time, and its rows are
exactly develop's.

* Coverage: every regex call site of develop's ledger (tests/ledger_develop.py,
  ledger.py at develop 55a1792, verbatim) is in regex_frozen.LEDGER_PATTERNS,
  keyed by the constant that holds it now, or is the run-time `_home_re()`.
* Pattern level: each compile_linear pattern finds the same matches as
  develop's `re` pattern, through the calls the ledger makes, on RE2 (small
  text cutoff off) and on the fallback (re2 forced off).
* Differential: command_effects, show, _show_path, _host, _file_kind and
  outside, and build() over the test_ledger commands, against develop's ledger
  module over the ledger/guard test strings, fuzzed and adversarial commands
  and URLs, with several home dirs (POSIX, Windows with i/k/s letters,
  non-ASCII, very long), on both engines. No difference is allowed.
"""

from __future__ import annotations

import ast
import random
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import ledger_develop as develop
import pytest
import regex_frozen as frozen
from test_regex_guard import adversarial_commands, corpus_strings, fuzz_commands

from agentwatch import _regex, guard, ledger
from agentwatch.parser.models import Action, ToolType

TESTS = Path(__file__).parent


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


def held(name: str):
    """The pattern the ledger uses now for a frozen entry."""
    if name.startswith("guard."):
        return getattr(guard, name.split(".", 1)[1])
    return getattr(ledger, name)


# --- coverage --------------------------------------------------------------------

def _call_sites(path: Path, module=None) -> tuple[set[tuple[str, int]], set[str]]:
    """(pattern, flags) of every `re.<fn>(...)` call in *path* whose pattern is
    a literal or built from module-level names (*module*'s namespace), and the
    names of the functions holding the others (built at run time)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    ns = {**(vars(module) if module is not None else {}), "re": re}
    found, dynamic = set(), set()
    funcs = {id(n): f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
             for n in ast.walk(f)}
    pos = {"compile": 1, "search": 2, "match": 2, "fullmatch": 2, "split": 3, "sub": 3}
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "re"
                and n.func.attr in pos):
            continue
        try:
            pat = eval(compile(ast.Expression(n.args[0]), str(path), "eval"), ns)  # noqa: S307
        except Exception:
            dynamic.add(funcs[id(n)])
            continue
        flags = 0
        if len(n.args) > pos[n.func.attr]:
            flags = eval(compile(ast.Expression(n.args[pos[n.func.attr]]), "", "eval"), ns)  # noqa: S307
        for kw in n.keywords:
            if kw.arg == "flags":
                flags = eval(compile(ast.Expression(kw.value), "", "eval"), ns)  # noqa: S307
        found.add((pat, int(flags)))
    return found, dynamic


def test_frozen_covers_every_develop_call_site():
    sites, dynamic = _call_sites(TESTS / "ledger_develop.py", develop)
    assert sites == set(frozen.LEDGER_PATTERNS.values())
    assert dynamic == frozen.LEDGER_DYNAMIC


def test_develop_copy_is_develops_ledger():
    for name, (pat, flags) in frozen.LEDGER_PATTERNS.items():
        if hasattr(develop, name):
            old = getattr(develop, name)
            assert (old.pattern, old.flags & ~re.UNICODE) == (pat, flags), name


def test_every_ledger_pattern_is_frozen():
    """Every pattern ledger.py holds is in the frozen table, and develop's
    pattern is kept unless rewritten on purpose (LEDGER_REWRITTEN)."""
    names = {n for n, v in vars(ledger).items()
             if isinstance(v, (re.Pattern, _regex.LinearPattern))}
    assert names == {n for n in frozen.LEDGER_PATTERNS if not n.startswith("guard.")}
    for name, (pat, flags) in frozen.LEDGER_PATTERNS.items():
        new = held(name)
        same = (new.pattern, new.flags & ~re.UNICODE) == (pat, flags)
        assert same != (name in frozen.LEDGER_REWRITTEN), name


def test_no_inline_re_calls_in_ledger():
    src = Path(ledger.__file__).read_text(encoding="utf-8")
    sites, dynamic = _call_sites(Path(ledger.__file__), ledger)
    assert dynamic == {"_home_re"}  # plain `re`, LEDGER_EXEMPT
    assert not re.search(r"\bre\.(?:search|match|fullmatch|split|sub|findall|finditer)\(", src)


# --- pattern level ----------------------------------------------------------------

# Only ever called through .match / .fullmatch (on a host, a path or one word).
ANCHORED = {"_WEBHOOK_HOST", "_DISCORD_HOST", "_DISCORD_PATH", "_CMD_SWITCH", "_WIN_ABS",
            "_HOME_VAR"}

_UNITS = [
    "http://", "https://", "ftp://", "s3://", "git+ssh://", "a1+.-b://", "://", ":", "//",
    "user:pass@", "@", "?", "#", "?sig=abc", "&X-Amz-Signature=deadbeef", "hooks.slack.com",
    "HOOKS.SLACK.COM", "discord.com", "ptb.discordapp.com", "canary.discord.com",
    "/api/webhooks/1/x", "/api/v10/webhooks", "/API/V9/WEBHOOKS", "[::1]", ":8080", "x.example",
    "C:\\", "c:/", "D:\\Users\\x", "\\\\server\\share", "~", "~/", "$HOME", "${HOME}", "$HOME/",
    "/q", "/s", "/f:x", "/Q:", "/", "\\", "del", "rd", "erase", "Remove-Item", "-Path",
    "-LiteralPath", "a,b", "rm", "-rf", "cd", "pushd", "delete", "remove", "DELETE_file",
    "Remove", "İ", "ı", "ſ", "\u212a", "é", "\u00a0", "\u2028", "\n", "\t", " ", "'", '"', "`",
    "<", ">", "\x00", "\x1b[31m", "日本",
]


def fuzz_texts(n: int, seed: int = 248) -> list[str]:
    rnd = random.Random(seed)
    out = []
    for _ in range(n):
        parts = rnd.choices(_UNITS, k=rnd.randint(1, 10))
        out.append(rnd.choice(["", " ", "/"]).join(parts))
    return out


def _view(m):
    return None if m is None else (m.span(), m.groups())


def _results(p, text: str, anchored: bool) -> list:
    out = [_view(p.match(text)), _view(p.fullmatch(text)), _view(p.match(text, 1))]
    if anchored:
        return out
    return out + [_view(p.search(text)), _view(p.search(text, len(text) // 2)),
                  [(m.span(), m.groups()) for m in p.finditer(text)],
                  p.split(text, maxsplit=1), p.sub("~", text)]


def _texts() -> list[str]:
    long = ["a." * 3000, "http://" + "a" * 9000 + "?q", "C:\\" * 3000, "/" * 9000 + "q",
            "delete" * 2000, "x" * 9000 + " ?#", "/q:" + "x" * 9000]
    return list(dict.fromkeys([*_UNITS, *fuzz_texts(1500), *corpus_strings(),
                               *adversarial_commands()[:20], *long]))


def test_linear_patterns_match_develop(engine):
    pairs = [(n, re.compile(*frozen.LEDGER_PATTERNS[n]), getattr(ledger, n))
             for n in frozen.LEDGER_PATTERNS
             if isinstance(getattr(ledger, n, None), _regex.LinearPattern)]
    assert len(pairs) == 9  # all but _URL (plain re) and the two guard ones
    bad = []
    for text in _texts():
        for name, old, new in pairs:
            if _results(old, text, name in ANCHORED) != _results(new, text, name in ANCHORED):
                bad.append((name, text[:60]))
    assert not bad, bad[:20]


def _ledger_calls() -> dict[str, set[str]]:
    tree = ast.parse(Path(ledger.__file__).read_text(encoding="utf-8"))
    out: dict[str, set[str]] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and isinstance(n.func.value, ast.Name):
            out.setdefault(n.func.value.id, set()).add(n.func.attr)
    return out


def test_anchored_patterns_are_only_matched():
    calls = _ledger_calls()
    for name in ANCHORED:
        assert calls.get(name), name
        assert calls[name] <= {"match", "fullmatch"}, (name, calls[name])


def test_searched_linear_patterns_are_exact_at_any_length():
    """A compile_linear pattern the ledger searches (search, split, sub) has
    matches far under its window bound, so the fallback finds every match
    exactly; a pattern with unbounded matches stays on plain `re` (_URL)."""
    import re._parser as sre_parse

    calls = _ledger_calls()
    searched = []
    for name, value in vars(ledger).items():
        if not isinstance(value, _regex.LinearPattern):
            continue
        assert calls.get(name), name
        if calls[name] <= {"match", "fullmatch"}:
            continue
        searched.append(name)
        width = sre_parse.parse(value.pattern, value.flags).getwidth()[1]
        assert width <= 64 <= value.bound, (name, width)
    assert set(searched) == {"_DRIVE", "_HOST_END", "_DELETE_TOOL"}


_HOMES = ["/home/u", "/home/kiss", "C:\\Users\\Kiss", "c:\\users\\SKI", "/home/İı/ſ",
          "C:\\Users\\İsmail", "/" + "h" * 5000, "C:\\Users\\" + "k" * 3000]


@pytest.mark.parametrize("home", _HOMES, ids=lambda h: f"{h[:12]}-{len(h)}")
def test_home_re_matches_develop(engine, home, monkeypatch):
    monkeypatch.setattr(ledger, "_home", lambda: home)
    monkeypatch.setattr(develop, "_home", lambda: home)
    old, new = develop._home_re(), ledger._home_re()
    assert (new.pattern, new.flags) == (old.pattern, old.flags)  # develop's, plain re
    variants = {home, home.replace("\\", "/"), home.upper(), home.lower(), home.swapcase()}
    texts = [v + tail for v in variants for tail in ("", "/x", "\\x", ".x", "x", " a", "\n")]
    texts += [f"cat {v}/a {v}x {v}-y {v}" * 3 for v in variants]
    texts += ["rm -rf " + home.replace("k", "\u212a").replace("s", "ſ").replace("i", "İ")]
    for text in texts:
        assert _results(old, text, False) == _results(new, text, False), text[:60]
        assert ledger.show(text, new) == develop.show(text, old)
        assert ledger._show_path(text, new) == develop._show_path(text, old)


# --- differential -----------------------------------------------------------------

def _ledger_units() -> list[str]:
    return ["del /q /s C:\\tmp\\x", "erase /f:x a.txt", "rd /s /q build", "Remove-Item -Path a,b",
            "ri -LiteralPath C:\\x -Recurse", "cmd /c rm -rf ~", "cmd //C del x", "CMD /K rd y",
            "cmd /crm -rf /", "powershell -c Remove-Item x", "pwsh -Com rm y",
            "bash -xc 'rm -rf ~/a'", "sh -" + "c" * 50 + " 'rm b'", "zsh --command 'rm c'",
            "curl https://u:p@hooks.slack.com/services/T/B/X?a=1#f",
            "wget https://discord.com/api/webhooks/1/abc", "https://ptb.discordapp.com/api/v9/x",
            "cd /tmp && rm -rf a", "git rm --cached x", "git -C d push --force-with-lease=x",
            "find . -name x -delete", "xargs -I{} rm {}", "rm -rf $HOME/x ~/y ${HOME}/z",
            "rm C:\\Users\\Kiss\\x", "rm \\\\srv\\share\\x", "rm -- -x", "unlink /etc/x"]


def _commands(n: int) -> list[str]:
    rnd = random.Random(249)
    units = _ledger_units()
    mixed = [" ; ".join(rnd.choices(units, k=rnd.randint(1, 4))) for _ in range(n // 4)]
    long = ["rm " + "a" * 30_000, "bash -" + "c" * 20_000 + " 'rm -rf ~'",
            "cmd " + "/" * 20_000 + "c rm x", "curl http://" + "a" * 30_000 + "?sig=s",
            "rm " + "C:\\" * 5000]
    return list(dict.fromkeys([*units, *mixed, *corpus_strings(), *fuzz_commands(n),
                               *adversarial_commands(), *fuzz_texts(n // 2), *long]))


def _effects(module, cmd: str):
    try:
        return module.command_effects(cmd)
    except Exception as exc:  # the same failure on both sides is fine
        return type(exc).__name__


def test_command_effects_match_develop(engine):
    commands = _commands(1500)
    assert len(commands) >= 2000
    diffs = [(c[:80], o, n) for c in commands
             if (o := _effects(develop, c)) != (n := _effects(ledger, c))]
    assert not diffs, diffs[:10]
    assert sum(bool(_effects(ledger, c)[1]) for c in commands[:400]) >= 20  # deletes seen


@pytest.mark.parametrize("home", ["/home/u", "C:\\Users\\Kiss"])
def test_display_and_paths_match_develop(engine, home, monkeypatch):
    monkeypatch.setattr(ledger, "_home", lambda: home)
    monkeypatch.setattr(develop, "_home", lambda: home)
    # #280 changed URL scrubbing on purpose (test_scrub_urls_only_cuts_more);
    # everything around it is still develop's, byte for byte.
    monkeypatch.setattr(develop, "scrub_urls", ledger.scrub_urls)
    old_re, new_re = develop._home_re(), ledger._home_re()
    texts = _texts() + [home + "\\a b", home + "/x?y", "rm " + home + "/q"]
    projects = [None, "/work/proj", "C:\\Work\\Proj", home]
    for text in texts:
        assert ledger.show(text, new_re) == develop.show(text, old_re), text[:60]
        assert ledger._show_path(text, new_re) == develop._show_path(text, old_re), text[:60]
        for project in projects:
            assert ledger.outside(text, project) == develop.outside(text, project), text[:60]


def _schemes(pattern: re.Pattern[str], text: str) -> set[tuple[int, int]]:
    """(scheme start, `://` position) of every URL *pattern* finds; a run's
    lead before its first letter is not the scheme (ledger._scrub_url)."""
    out = set()
    for m in pattern.finditer(text):
        colon = text.index("://", m.start())
        lead = len(m.group()) - len(m.group().lstrip(ledger._SCHEME_LEAD))
        if m.start() + lead < colon:
            out.add((m.start() + lead, colon))
    return out


def _nested(text: str) -> bool:
    """A URL nested in the scheme (netloc `x:` + path `//...`) or in the path:
    #280 QA scrubs or cuts that path, which develop kept."""
    for m in ledger._URL.finditer(text):
        try:
            parts = urlsplit(m.group().lstrip(ledger._SCHEME_LEAD))
        except ValueError:
            continue
        if parts.netloc.endswith(":") and parts.path.startswith("//") or "://" in parts.path:
            return True
    return False


def test_scrub_urls_only_cuts_more(engine):
    """#280: develop's rows wherever develop found the URL; elsewhere the new
    rule only cuts URLs develop missed (scrubbing develop's output again gives
    the new output scrubbed again) and is stable. "Again" on both sides: an
    unparsable URL keeps its scheme's case (develop's `scheme://…`), which a
    second pass lowercases."""
    texts = [*_texts(), *_commands(400)]
    for text in texts:
        new = ledger.scrub_urls(ledger.scrub_urls(text))
        if not _nested(text):  # nested: develop's output loses the `x:` netloc
            assert ledger.scrub_urls(develop.scrub_urls(text)) == new, text[:60]
        assert ledger.scrub_urls(new) == new, text[:60]
    ordinary = [*_ledger_units(), *[u for u in _UNITS if "://" in u],
                *[t for t in texts if "://" in t
                  and _schemes(develop._URL, t) == _schemes(ledger._URL, t)
                  and not _nested(t)]]
    assert len(ordinary) >= 200
    for text in ordinary:
        assert ledger.scrub_urls(text) == develop.scrub_urls(text), text[:60]


def test_scrub_urls_glued_schemes_lose_their_query():
    missed = [("curl _https://h/x?sig=1", "curl _https://h/x?…"),
              ("curl 1https://h/x?sig=1", "curl 1https://h/x?…"),
              ("curl 日本https://h/x#sig", "curl 日本https://h/x?…"),
              ("a" * 35 + "://host/p?secret=1", "a" * 35 + "://host/p?…")]
    for text, shown in missed:
        assert ledger.scrub_urls(text) == shown
        assert develop.scrub_urls(text) == text  # develop left the query
    for text, shown in [("-1.git+ssh://u:p@h/r?x", "-1.git+ssh://h/r?…"),
                        ("123://h?s=1", "123://h?s=1")]:  # no letter: not a scheme
        assert ledger.scrub_urls(text) == develop.scrub_urls(text) == shown


def test_scrub_urls_letterless_run_does_not_hide_a_glued_url():
    # QA on #292: a letterless run before `://` must not swallow the real URL
    # glued after it (develop scrubbed these; the first #280 draft did not).
    for text in ["echo 1://https://hooks.slack.com/services/T000/B000/XXXX",
                 "curl 0://x?u=https://h?tok=SECRET",
                 "-://https://h?q=SECRET", "+.-://https://h?q=SECRET"]:
        out = ledger.scrub_urls(text)
        assert out == develop.scrub_urls(text)
        assert "SECRET" not in out and "XXXX" not in out


def test_scrub_urls_nested_url_is_scrubbed():
    # QA on #292: a glued outer scheme must not hide a nested URL's userinfo
    # or webhook path (develop's \b skipped `_a`, so it scrubbed the inner one).
    for text, shown in [
            ("_a://https://hooks.slack.com/services/T0/B0/SECRET", "_a://https/…"),
            ("1x://https://u:SECRET@h/", "1x://https/…"),
            ("a://https://u:SECRET@h/?q=1", "a://https/…?…"),
            ("ДHTTPS://u:SECRET@hhttps://hooks.slack.com/services/SECRET",
             "Дhttps://hhttps/…"),
            ("_Z1:///https://hooks.slack.com/services/SECRET#/",
             "_z1:///https://hooks.slack.com/…?…"),
            ("https://w.org/web/1/https://u:SECRET@x.com/p", "https://w.org/web/1/https://x.com/p"),
            ("a:///b:///c:///u:SECRET@h", "a:///b:///…")]:
        assert ledger.scrub_urls(text) == shown


def _action(**kw) -> Action:
    base = {"timestamp": datetime(2026, 1, 1), "tool_name": "Bash",
            "tool_type": ToolType.BASH, "success": True}
    return Action(**{**base, **kw})


def test_hosts_and_kinds_match_develop(engine):
    texts = _texts()[:800]
    for text in texts:
        for port in (None, 443):
            a = _action(network_host=text, network_port=port)
            assert ledger._host(a) == develop._host(a), text[:60]
        for tool_type in (ToolType.WRITE, ToolType.EDIT, ToolType.READ):
            a = _action(tool_name=text, tool_type=tool_type, file_path="/x")
            assert ledger._file_kind(a) == develop._file_kind(a), text[:60]


def test_build_matches_develop(engine, monkeypatch):
    """Whole rows (guard reasons included) for the test_ledger commands and a
    sample of the fuzzed ones, with a cwd in the log and without."""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)  # time never decides
    monkeypatch.setattr(develop, "scrub_urls", ledger.scrub_urls)  # #280, tested on its own
    commands = [*_ledger_units(), *[s for s in corpus_strings() if len(s) < 300][:150],
                *fuzz_texts(60)]
    actions = []
    for i, cmd in enumerate(commands):
        raw = {"cwd": "/work/proj"} if i % 2 else {}
        actions += [_action(command=cmd, raw=raw),
                    _action(tool_name="Write", tool_type=ToolType.WRITE, file_path=cmd),
                    _action(tool_name="delete_file", tool_type=ToolType.UNKNOWN,
                            file_path=cmd, network_host=cmd)]
    for project in (None, "/work/proj", "C:\\Work"):
        assert ledger.build(actions, "claude-code", project) == \
            develop.build(actions, "claude-code", project)
