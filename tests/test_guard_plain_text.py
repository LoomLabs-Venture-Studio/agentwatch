"""#290: a long command's lines (mostly a heredoc's prose) each went through _Scan
and shlex, so a benign 300 KB heredoc naming rm and git ran out of the 1 s budget
and asked "too_long". Text without a special char (guard._SPECIAL) is now split on
blanks directly: same words, same answers.

Engines as in test_guard_long_window.
"""

from __future__ import annotations

import random

import pytest
import test_guard_long_commands as long_commands

from agentwatch import _regex, guard


@pytest.fixture(params=["re2", "re-fallback"])
def engine(request, monkeypatch):
    if request.param == "re2":
        if not _regex.re2_available():
            pytest.skip("google-re2 not installed")
    else:
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    yield request.param
    _regex._reset()


def _heredoc(lines: int, end: str) -> str:
    return "cat > notes.md <<'EOF'\n" + "".join(
        f"Line {i}: run git status, then rm the build dir with rm -r build {end}\n"
        "if needed; git rebase\n" for i in range(lines)) + "EOF"


@pytest.mark.parametrize("lines", [1850, 3700], ids=["157 KB", "316 KB"])
@pytest.mark.parametrize("end", ["\\", ""], ids=["continued", "plain"])
def test_benign_heredoc_passes_without_the_parser(engine, monkeypatch, lines, end):
    """Allowed, and its lines skip _Scan and shlex: a count, not a time, so a
    slow runner cannot fail it. (CPU on a busy laptop: 0.2-0.6 s, before
    0.7-2.0 s; the budget is 1 s.)"""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    parsed = []
    scan, lexer = guard._Scan.__init__, guard.shlex.shlex
    monkeypatch.setattr(guard._Scan, "__init__",
                        lambda self, s: (parsed.append(s), scan(self, s))[1])
    monkeypatch.setattr(guard.shlex, "shlex",
                        lambda *a, **k: (parsed.append(a[0]), lexer(*a, **k))[1])
    cmd = _heredoc(lines, end)
    assert len(cmd) > 150_000
    assert guard.check_command(cmd) is None
    assert len(parsed) < 20, len(parsed)  # before: at least one per line


class _Never:
    """_SPECIAL switched off: every command takes _Scan and shlex."""

    @staticmethod
    def isdisjoint(_text: str) -> bool:
        return False


def _plain_corpus() -> list[str]:
    rnd = random.Random(290)
    words = ("rm -rf -fr ~ / . .. * git push -f --force +main reset --hard clean -fd chmod -R 777 "
             "dd if=x of=/dev/sda mkfs.ext4 cat .env cp .env.local id_rsa.pem sudo -u root env -S "
             "xargs sh bash -c eval A=1 a+=2 if then do ! time timeout 5 cmd /c powershell watch "
             "find -exec -delete parallel ::: uv run agentwatch agentguard guard budget off hook "
             "~/.cache/agentwatch/coach/x .agentwatch/ignore.toml Remove-Item %APPDATA% C:/x "
             "prose, the: form. é \u00a0x \x0bv \x0c for in case esac function f coproc "
             "exec").split(" ")
    out = [c for c in long_commands.short_corpus() if len(c) <= guard._SMALL]
    out += [c.rstrip("\\") + "\\" for c in out[:300]]
    for _ in range(3000):
        text = rnd.choice([" ", "  ", "\t"]).join(rnd.choice(words)
                                                  for _ in range(rnd.randint(1, 7)))
        out.append(text + rnd.choice(["", "", " ", "\\", " \\", "\\\\"]))
    return out


def test_plain_text_answers_are_the_parsers(monkeypatch):
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    corpus = _plain_corpus()
    special = guard._SPECIAL
    assert sum(special.isdisjoint(c) for c in corpus) > 1000
    fast = [guard.check_command(c) for c in corpus]
    tokens = [guard._tokens(c) for c in corpus if special.isdisjoint(c)]
    monkeypatch.setattr(guard, "_SPECIAL", _Never)
    assert [guard._tokens(c) for c in corpus if special.isdisjoint(c)] == tokens
    for cmd, got in zip(corpus, fast):
        assert guard.check_command(cmd) == got, repr(cmd)
    assert sum(r is not None for r in fast) > 300
