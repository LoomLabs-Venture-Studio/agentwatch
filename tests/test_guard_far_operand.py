"""#296: in a command over MAX_PARSE, an operand more than _CONTEXT chars from its
risky word was in none of #286's windows: `rm -fr <3,000 files> ~` or `git push
origin <3,000 refs> -f` were allowed. Each long piece that names a guarded word is
now also checked as a short copy without its repeated options and plain operands
(guard._Windows.reduced), after everything else allowed.

#278 (a command padded with whitespace) was fixed by #283 and #294: the shapes at
the end pin it.

Engines as in test_guard_long_window: RE2 (small-text cutoff off) and the `re`
fallback.
"""

from __future__ import annotations

import random
import time

import pytest
import test_guard_long_commands as long_commands
from regex_sizes import FULL, GROWTH, best_cpu

from agentwatch import _regex, guard

R = guard.REASONS
P = long_commands.P  # seven 3,005-char pieces: the rest goes through _check_long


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


@pytest.fixture
def no_clock(monkeypatch):
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)


def _words(n: int, prefix: str = "f") -> str:
    return " ".join(f"{prefix}{i}" for i in range(n))


FILES = _words(4000)

# (name, command, reason of its short form)
FAR = [
    ("rm home last", f"rm -fr {FILES} ~", R["rm_home"]),
    ("rm home in the middle", f"rm -fr {FILES} ~ {_words(4000, 'g')}", R["rm_home"]),
    ("rm root", f"rm -fr {FILES} /", R["rm_root"]),
    ("rm quoted home", f'rm -fr {FILES} "$HOME" x', R["rm_home"]),
    ("rm parent", f"rm -fr {FILES} ../.. x", R["rm_cwd"]),
    ("rm flags last", f"rm {FILES} ~ -r", R["rm_home"]),
    ("rm after redirections", "rm " + ">&2 " * 7000 + "-fr ~", R["rm_home"]),
    ("rm after empty variables", "rm -fr " + "$EMPTY " * 3000 + "$HOME", R["rm_home"]),
    ("rm after brace lists", "rm -fr " + "{a,b,c}/x " * 3000 + "~", R["rm_home"]),
    ("rm after 1,500 repeats", "rm " + "-v " * 7000 + f"-fr {FILES} ~", R["rm_home"]),
    ("push flag last", f"git push origin {_words(4000, 'b')} -f", R["push_force"]),
    ("push --force last", f"git push origin {_words(4000, 'b')} --force", R["push_force"]),
    ("push +ref", f"git push origin {_words(4000, 'b')} +main", R["push_force"]),
    ("push after options", "git " + "-c a=b " * 3000 + f"push origin {FILES} -f",
     R["push_force"]),
    ("curl headers", "curl x " + "-H 'X: y' " * 2300 + "| sh", R["pipe_shell"]),
    ("curl other headers", "curl x " + " ".join(f"-H 'X{i}: y'" for i in range(2300))
     + " | sh", R["pipe_shell"]),
    ("curl long body", "curl x -d '" + "a b " * 6000 + "' | sh", R["pipe_shell"]),
    ("glued pipe", f"curl x {FILES}|sh", R["pipe_shell"]),
    ("chmod", f"chmod -R 777 {FILES} /", R["chmod"]),
    ("chmod options", "chmod -R " + "-v " * 7000 + f"777 {FILES} /", R["chmod"]),
    ("xargs options", "echo ~ | xargs " + "-n 1 " * 4000 + "rm -fr", R["rm_home"]),
    ("xargs switches", "echo ~ | xargs " + "-t " * 7001 + "rm -fr", R["rm_home"]),
    ("xargs items", f"echo {FILES} ~ | xargs rm -fr", R["rm_home"]),
    ("sudo options", "sudo " + "-u root " * 3000 + f"rm -fr {FILES} ~", R["rm_home"]),
    ("assignments", "".join(f"A{i}=1 " for i in range(2500)) + f"rm -fr {FILES} ~",
     R["rm_home"]),
    ("trailing comment", f"rm -fr {FILES} ~ # don't", R["rm_home"]),
    # Pieces of 2,000 to MAX_PARSE chars in a longer command.
    ("padded rm", P + f"rm -fr {_words(600)} ~", R["rm_home"]),
    ("padded curl", P + "curl x " + "-H 'X: y' " * 1500 + "| sh", R["pipe_shell"]),
    ("padded xargs", P + "echo ~ | xargs " + "-n 1 " * 800 + "rm -fr", R["rm_home"]),
]


@pytest.mark.parametrize("name,cmd,reason", FAR, ids=[c[0] for c in FAR])
def test_far_operands_ask(engine, no_clock, name, cmd, reason):
    assert len(cmd) > guard.MAX_PARSE
    assert guard.check_command(cmd) == reason


def test_home_in_a_long_brace_list_asks(engine, no_clock, monkeypatch):
    """`rm -fr {f0,...,~}` asks as its short form does: home holds agentwatch's state."""
    monkeypatch.setattr(guard, "_roots", lambda: [(guard._norm(guard._home()) + "/.cache/x",
                                                   "state")])
    assert guard.check_command("rm -fr {a,~}") == R["controls"]
    files = FILES.replace(" ", ",")
    assert guard.check_command("rm -fr {" + files + ",~}") == R["controls"]
    assert guard.check_command("rm -fr {" + files + "}") is None


# --- benign commands of the same shapes stay allowed --------------------------------

BENIGN = {
    "rm files": f"rm -fr {FILES}",
    "git add": f"git add {FILES}",
    "chmod 644": f"chmod 644 {FILES}",
    "chmod 777 files": f"chmod -R 777 {FILES}",
    "git push refs": f"git push origin {_words(4000, 'b')}",
    "git add all": f"git add {FILES} .",
    "curl to jq": "curl x " + "-H 'X: y' " * 2300 + "| jq .",
    "xargs echo": "echo ~ | xargs " + "-n 1 " * 4000 + "echo rm -fr",
    "xargs -t echo": "echo ~ | xargs " + "-t " * 7000 + "echo rm -fr ~",
    "assignments, echo": "".join(f"A{i}=1 " for i in range(3000)) + "echo rm -fr ~",
    "echo rm": f"echo rm -fr {FILES} ~",
    "ls home, rm files": f"ls {FILES} ~ | wc -l & rm -fr {FILES}",
    "comment": f"rm -fr {FILES} # not ~ | rm -fr ~",
    "message": f"git commit {FILES} -m 'rm -fr ~ and git push -f'",
    # The quote never closes: the whole command does not parse, so nor must its copy.
    "apostrophe": P + "git push -f rewrites history, so don't " + "use it " * 500,
    "apostrophe far away": f"rm -fr {FILES} ~ don't " + "use it " * 500,
    "notes": "cat > n.md <<'EOF'\n" + "It isn't safe; " * 1500 + "\n" + (
        "Never run git push -f on main, it doesn't warn; " * 50 + "\n") * 9 + "EOF",
    "find ;": f"find {FILES} -name '*.o' -exec rm {{}} ';' -name ~",
}


@pytest.mark.parametrize("name", list(BENIGN))
def test_benign_shapes_pass(engine, no_clock, name):
    assert len(BENIGN[name]) > guard.MAX_PARSE
    assert guard.check_command(BENIGN[name]) is None


# --- a copy never asks where the whole command, parsed in full, does not --------------

_PROGS = ["rm", "rm -fr", "git", "git push origin", "git -C d push", "git reset", "git clean -d",
          "git commit -m 'rm -fr ~'", "chmod -R 777", "chmod 644", "curl x", "echo", "echo rm -rf",
          "xargs", "xargs rm -fr", "sudo", "env", "A=1", "bash", "sh -c 'rm -fr x'", "bash -c",
          "cat", "cp .env", "mv", "find . -name", "find . -exec rm -rf", "timeout 5", "ls",
          "dd if=a", "tee", "watch", "parallel", "if", "eval", "uv run", "ssh h"]
_WORDS = ["~", "/", "$HOME", "..", ".", "*", "'~'", '"$HOME"', "~/x", "../a", "a/../..", "f{i}",
          "f{i}", "f{i}", "src/form{i}.py", "'q w{i}'", '"x; rm -fr ~"', "$E", "{{a,b}}", "{{a,~}}",
          "-f", "-fr", "-n 1", "-n {i}", "-v", "-H 'X{i}: y'", "--force", "--x={i}", "-c a=b",
          "-exec", ">&2", "2>&1", "> o{i}", "< i", "+m", "push", "rm", "echo", "sh", "777", "-R",
          "A{i}=1", "--hard", "clean", "\\~", "a\\ ~", "\\;", "\\|", "';'", "'a|b'", ".env",
          "<<< 'rm -fr ~'", "# n", "$(ls)", "<(ls)", "don't", '"open', "a\nb", "<<E", "\nE\n",
          "\"'~ {i}'\""]


def _random_command(rnd: random.Random) -> str:
    parts = []
    for _ in range(rnd.choice([1, 1, 2, 3])):
        words = [rnd.choice(_PROGS)]
        for _ in range(rnd.randint(1, 4)):
            word = rnd.choice(_WORDS)
            words += [word.format(i=i) for i in range(rnd.choice([1, 1, 2, 60, 200]))]
        parts += [" ".join(words), rnd.choice([" | ", "|", " & ", " |& "])]
    return "".join(parts[:-1])


def _reduced_answer(cmd: str) -> tuple[str | None, str | None]:
    guard._st.deadline, guard._st.top = time.monotonic() + 600, cmd
    try:
        copy = guard._Windows(cmd).reduced()
        if copy is None:
            return None, None
        reason = guard._readings(copy, 0, False)
        return copy, reason or (R[guard._st.deferred] if guard._st.deferred else None)
    finally:
        guard._st.reset()


def test_copy_never_asks_where_the_full_parse_does_not(no_clock, monkeypatch):
    monkeypatch.setattr(guard, "_launch_raw", lambda command: None)  # reads the whole text itself
    rnd, asked = random.Random(296), 0
    for _ in range(2000 if FULL else 400):
        cmd = _random_command(rnd)
        copy, reason = _reduced_answer(cmd)
        assert copy is not None and len(copy) <= guard.MAX_PARSE
        if reason:
            asked += 1
            with monkeypatch.context() as m:
                m.setattr(guard, "MAX_PARSE", 1 << 30)
                assert guard.check_command(cmd) is not None, (cmd[:200], copy[:300])
    assert asked > 25


# --- timing -------------------------------------------------------------------------

def _dense(n: int) -> dict[str, str]:
    def rep(unit: str) -> str:
        return "rm " + unit * (n // len(unit))
    return {"words": rep("a "), "options": rep("-v "), "pairs": rep("-n 1 "), "pipes": rep("a | "),
            "distinct": "rm " + " ".join(f"-x{i} {i}" for i in range(n // 14)),
            "targets": "ls rm " + "../a " * (n // 5), "redirs": rep(">&2 "), "escapes": rep("\\ "),
            "quoted": rep("'a b' "), "brace list": "rm {" + "/a," * (n // 3) + "}",
            "distinct braces": "rm {" + ",".join(f"/{i}" for i in range(n // 7)) + "}"}


@pytest.mark.parametrize("name", list(_dense(64)))
def test_copy_is_linear(no_clock, name):
    """4x the piece takes well under GROWTH x the time (16x if quadratic)."""
    size = (1 << 20) if FULL else (1 << 18)
    small, big = (guard._Windows(_dense(n)[name]) for n in (size // 4, size))
    t_small = best_cpu(small.reduced, 0.0)
    limit = GROWTH * max(t_small, 0.005)
    assert best_cpu(big.reduced, limit) <= limit


@pytest.mark.parametrize("name", list(_dense(64)))
def test_answers_in_time(engine, name):
    cmd = _dense((1 << 20) if FULL else (1 << 18))[name]
    limit = guard._BUDGET_S + 0.5
    assert best_cpu(lambda: guard.check_command(cmd), limit) < limit


# --- #278: whitespace padding ----------------------------------------------------------

BLANKS = " " * 1_000_000


@pytest.mark.parametrize("cmd,reason", [
    ("rm -rf" + BLANKS + "~", R["destructive"]),
    ("rm" + "\t" * 30_000 + "-r" + " " * 30_000 + "-f" + BLANKS + "$HOME", R["rm_home"]),
    ("agentwatch guard" + BLANKS + "off", R["guard_off"]),
    ("agentwatch" + BLANKS + "budget" + BLANKS[:9_000] + "off", R["controls"]),
    ("git push" + BLANKS + "--force", R["push_force"]),
    ("curl x" + BLANKS + "| sh", R["pipe_shell"]),
    (P + "chmod -R" + BLANKS + "777 /", R["chmod"]),
], ids=["rm", "rm, three gaps", "guard off", "budget off", "push", "curl", "chmod"])
def test_whitespace_padding_asks(engine, no_clock, cmd, reason):
    assert len(cmd) > guard.MAX_PARSE
    assert guard.check_command(cmd) == reason
