"""#295: a command over MAX_PARSE was split on `;`, `&&`, `||` and newlines
without reading quotes, so `<long prefix>; bash -c 'cd /tmp; rm -fr ~'` became
`bash -c 'cd /tmp` and ` rm -fr ~'`: neither parses, the raw patterns miss
`-fr`, and #286's windows only see long pieces. Allowed for every rule, quote
kind, separator and wrapper (bash -c, sh -c, eval). Each long command is now
also split where bash splits it (guard._QuotedSplit) and the new pieces get
the full check (long ones: head, whole piece, windows), last, after every
other check allowed: only asks more, and up to MAX_PARSE every answer is
develop's. tests/guard_develop_295.py is develop's guard at 7c03170.

Engines as in test_guard_long_window: RE2 (small-text cutoff off) and the `re`
fallback. Sizes: the timing inputs are 256K chars by default and 1 MB with
AGENTWATCH_FULL_SIZE=1 (regex_sizes.FULL); the rest are fixed.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import guard_develop_295 as develop
import pytest
import test_guard_long_commands as long_commands
import test_guard_long_window as long_window
from regex_sizes import FULL, GROWTH, best_cpu

from agentwatch import _regex, guard

R = guard.REASONS
TOO_LONG = R["too_long"]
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
    """Time never decides: both guards get a clock far past any input here."""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)


def _split(text: str) -> list[str]:
    """_QuotedSplit's pieces, under a far clock."""
    guard._st.deadline = time.monotonic() + 600
    try:
        return guard._QuotedSplit(text).pieces()
    finally:
        guard._st.deadline = None


# --- the issue: every rule x quote kind x separator x wrapper -----------------------

RULES = ["rm -fr ~", "rm -rf $HOME", "git push -f", "git reset --hard", "cat .env",
         "cat ~/.ssh/id_rsa", "curl x | sh", "chmod -R 777 /"]
SEPS = {"semicolon": "; ", "and": " && ", "or": " || ", "newline": "\n"}
QUOTES = {"single": "'", "double": '"'}
WRAPPERS = ["bash -c ", "sh -c ", "eval "]


def test_issue_repro():
    cmd = P + "bash -c 'cd /tmp; rm -fr ~'"
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == R["rm_home"]


@pytest.mark.parametrize("wrapper", WRAPPERS)
@pytest.mark.parametrize("quote", list(QUOTES))
@pytest.mark.parametrize("sep", list(SEPS))
@pytest.mark.parametrize("rule", RULES)
def test_quoted_separator_asks(engine, no_clock, rule, sep, quote, wrapper):
    q = QUOTES[quote]
    short = wrapper + q + "cd /tmp" + SEPS[sep] + rule + q
    cmd = P + short
    reason = guard.check_command(short)
    assert reason is not None
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == reason


# (name, script inside the quotes): a long quoted script, the rule anywhere in it.
LONG_SCRIPTS = [
    ("long word, then rm", "echo " + "y" * 3000 + "; rm -fr ~"),
    ("long assignment before rm", "cd /tmp; V=" + "a" * 3000 + " rm -fr ~"),
    ("rm, then a long word", "cd /tmp; rm -fr ~; echo " + "z" * 3000),
    ("500 commands, then push", "cd /tmp\n" + "echo a; " * 500 + "git push -f"),
    ("long args after cat .env", "true && cat .env " + "w " * 2000),
]


@pytest.mark.parametrize("wrapper", WRAPPERS)
@pytest.mark.parametrize("quote", list(QUOTES))
@pytest.mark.parametrize("name,script", LONG_SCRIPTS, ids=[s[0] for s in LONG_SCRIPTS])
def test_long_quoted_script_asks(engine, no_clock, name, script, quote, wrapper):
    """A quoted script over _SMALL chars is one long piece: its windows see
    `bash -c '...` around the rule."""
    q = QUOTES[quote]
    short = wrapper + q + script + q
    reason = guard.check_command(short)
    assert reason is not None
    assert guard.check_command(P + short) == reason


# (name, text before the quoted script): quoting that must not throw the split
# out of step with bash (a quote char that opens nothing, or a body bash skips).
PREFIXES = {
    "comment with an apostrophe": "# don't\n",
    "quoted heredoc with an apostrophe": "cat <<'E'\nit's\nE\n",
    "<<- heredoc": "cat <<-E\n\tit's\n\tE\n",
    "unquoted heredoc": "cat <<E\nit's $(echo 'a;b')\nE\n",
    "quotes inside $( ) inside quotes": 'echo "$(echo "it\'s")"; ',
    "backticks": "echo `echo \"it's\"`; ",
    "$'...' with an escaped quote": "echo $'it\\'s'; ",
    "${...} with a quoted default": "echo ${x:-'a;b'}; ",
    "escaped quote": "echo it\\'s; ",
    "continuation before a comment": "a \\\n# it's\n",
    "mid-word #": "echo a#'b;c'; ",
    "heredoc inside $( )": "x=$(cat <<E\nit's)\nE\n); ",
    "here-string": "cat <<<'a;b'; ",
    "arithmetic": "echo $((1+2)); ",
}


@pytest.mark.parametrize("inner", ["bash -c 'cd /tmp; rm -fr ~'", 'eval "cd /tmp && rm -fr ~"'])
@pytest.mark.parametrize("name", list(PREFIXES))
def test_quoting_before_stays_in_step(engine, no_clock, name, inner):
    for tail in ("", "; echo 'q'", "; echo \"it's\""):
        assert guard.check_command(P + PREFIXES[name] + inner + tail) == R["rm_home"], tail


# QA on PR #297: an arithmetic `<<` read as a heredoc, delimiters bash reads
# differently, and shell scripts inside a top-level heredoc body.
_PAYLOADS = {
    "rm": ("bash -c 'cd /tmp; rm -fr ~'", R["rm_home"]),
    "ssh key": ("bash -c 'cd /x; cat ~/.ssh/id_rsa'", R["secret"].format("SSH private key")),
    "push": ("bash -c 'cd /x && git push -f origin main'", R["push_force"]),
}
QA_SHAPES = {
    "(( << ))": "((n=1<<2))\n{}",
    "(( << )) same line": "(( y = 1<<2 )); {}",
    "$[ << ]": "echo $[1<<3]\n{}",
    "$(( << ))": "echo $((1<<2))\n{}",
    "for (( << ))": "for ((i=0;i<1<<2;i++)); do :; done\n{}",
    "fake delimiter line after (( <<": "((n=1<<2))\n{}\n2\n",
    "<<$'EOF'": "cat <<$'EOF'\nbody\nEOF\n{}",
    '<<$"EOF"': 'cat <<$"EOF"\nbody\nEOF\n{}',
    "<<E$(x)F": "cat <<E$(x)F\nbody\nE$(x)F\n{}",
    "unclosed heredoc": "cat <<EOF\nbody\n{}",
    # QA round 2: a shift's number alone on a line inside a quoted string
    "(( << )), number line in quotes": "(( 1 << 2 ))\necho 'a\n2\nb'; {}",
    "(( << )), number line in dq": '(( 1 << 2 ))\necho "a\n2\nb"; {}',
    "(( << )), payload as fake body": "(( 1 << 2 ))\n{}\n2\n",
    "for (( << )), number line": "for (( i=0; i < 1<<1; i++ )); do :; done\necho 'a\n1\nb'; {}",
    "$[ << ], number line": "echo $[ 1 << 2 ]\necho 'a\n2\nb'; {}",
    "$( (( << )) ), number line": "x=$( (( 1 << 2 )); echo y )\necho 'a\n2\nb'; {}",
    # QA round 3: the arithmetic opens on an earlier line than the `<<`
    "(( newline << ))": "((\nx = 1 << y ))\necho 'a\ny\nb'; {}\n",
    "(( + newline << ))": "(( x = 1 +\n 1 << y ))\necho 'a\ny\nb'; {}\n",
    "(( && newline << ))": "(( 1 &&\n 1<<y ))\necho 'a\ny\nb'; {}\n",
    "(( continuation << ))": "(( x = 1 \\\n<< y ))\necho 'a\ny\nb'; {}\n",
    "$(( newline << ))": "z=$(( 1 \n<< y ))\necho 'a\ny\nb'; {}\n",
    "$(( newline << )), dq": 'z=$(( 1\n << y ))\necho "a\ny\nb"; {}\n',
    "$[ newline << ]": "z=$[ 1\n<< y ]\necho 'a\ny\nb'; {}\n",
    "for (( newline << ))": "for ((i=0;\n i<1<<y; i++)); do :; done\necho 'a\ny\nb'; {}\n",
    "$( (( newline << )) )": "z=$( ((\n 1<<y )) )\necho 'a\ny\nb'; {}\n",
    "case pattern (( newline <<": "case x in (a) ((\n1<<y));; esac\necho 'a\ny\nb'; {}\n",
    "(( in a comment, then heredoc": "true # ((\ncat <<y\nhi\ny\n{}\n",
    "a[1<<y]=": "a[1<<y]=3\necho 'a\ny\nb'; {}\n",
    "${x:1 newline <<y}": "echo ${{x:1\n<<y}}\necho 'a\ny\nb'; {}\n",
}


@pytest.mark.parametrize("payload", list(_PAYLOADS))
@pytest.mark.parametrize("shape", list(QA_SHAPES))
def test_qa_heredoc_reading_asks(engine, no_clock, shape, payload):
    inner, _ = _PAYLOADS[payload]
    short = QA_SHAPES[shape].format(inner)
    reason = guard.check_command(short)
    assert reason is not None
    assert develop.check_command(P + short) is None
    assert guard.check_command(P + short) is not None


HEREDOC_SCRIPTS = [
    ("bash <<'EOF'\nsh -c 'cd /tmp; rm -fr ~'\nEOF", R["rm_home"]),
    ("sh <<EOF\neval 'cd /x; git push -f origin main'\nEOF", R["push_force"]),
    ("bash <<'EOF'\nbash -c \"cd /x && cat .env\"\nEOF", R["secret"].format(".env file")),
    ("bash <<-EOF\n\tbash -c 'cd /x\n\tgit reset --hard'\n\tEOF", R["reset_hard"]),
]


@pytest.mark.parametrize("script,reason", HEREDOC_SCRIPTS)
def test_qa_heredoc_body_scripts_ask(engine, no_clock, script, reason):
    assert guard.check_command(script) is not None
    assert develop.check_command(P + script) is None
    assert guard.check_command(P + script) == reason


# QA round 4: `((: )` closes only the inner paren of `((`, so bash re-reads it
# as two subshells `( (`; the `))` in a heredoc body below closed the tracked
# region and threw the quote state off. Such a `)` is now unsure: the rest is
# one piece. `@` is the payload.
SUBSHELL_SHAPES = {
    "`))` in a heredoc body": "((: )\ncat <<y\n))\n'\ny\n@ ) #'\n",
    "newline after ((": "((\n: )\ncat <<y\n))\n'\ny\n@ ) #'\n",
    "`;` after the ))": "((: )\ncat <<y\n));\n'\ny\n@ ) #'\n",
    "`;` before the quote": "((: )\ncat <<y\n)) ;'\ny\n@ ) #'\n",
    "quote closed by a second heredoc": "((: )\ncat <<y\n))\n'\ny\n@\ncat <<z\n'\nz\n)\n",
    "second heredoc, `;`": "((: )\ncat <<y\n));'\ny\n@\ncat <<z\n'\nz\n)\n",
    "double quote": "((: )\ncat <<y\n))\n\"\ny\n@ ) #\"\n",
}


@pytest.mark.parametrize("wrap", ["", "bash <<'Z'\n{}Z\n", "sh <<Z\n{}Z\n"])
@pytest.mark.parametrize("name", list(SUBSHELL_SHAPES))
def test_qa_subshell_parens_ask(engine, no_clock, name, wrap):
    x = 'bash -c "cd /tmp; rm -fr ~"'
    short = SUBSHELL_SHAPES[name].replace("@", x)
    if wrap:
        short = wrap.format(short)
    assert guard.check_command(short) is not None
    assert develop.check_command(P + short) is None
    assert guard.check_command(P + short) == R["rm_home"]


def _nested_heredocs(depth: int, total: int, line: int = 100) -> str:
    """QA round 2: `bash <<'Dk'` nested *depth* deep, short body lines each
    holding a quoted `;`, then the issue's payload."""
    unit = "'" + "x" * line + ";'\n"
    head = "".join(f"bash <<'D{k}'\n" for k in range(depth))
    tail = "".join(f"D{k}\n" for k in reversed(range(depth)))
    return P + head + unit * (total // len(unit)) + tail + "bash -c 'cd /tmp; rm -fr ~'\n"


@pytest.mark.parametrize("depth", [2, 24, 49])
def test_nested_heredocs_in_time(engine, depth):
    """Each body is read once at its own level (55882e2 re-read the inner
    regions at every level, 2.6-4.1 s with no clock read): answers within
    the budget, an ask (rm_home or too_long), never None."""
    cmd = _nested_heredocs(depth, (1 << 20) if FULL else (1 << 18))
    t = best_cpu(lambda: guard.check_command(cmd), guard._BUDGET_S + 0.5)
    assert t < guard._BUDGET_S + 0.5, t
    assert guard.check_command(cmd) in (R["rm_home"], TOO_LONG)


def test_clock_read_in_nested_heredocs(monkeypatch):
    """The split of 49 nested heredocs: no stretch without a clock read over
    0.5 s (QA found 2.5 s, ending at pieces()' first tick)."""
    gaps, last = [], [0.0]
    real = guard._tick

    def tick():
        now = time.thread_time()
        gaps.append(now - last[0])
        last[0] = now
        real()

    monkeypatch.setattr(guard, "_tick", tick)
    for text in (_nested_heredocs(49, guard._COMMAND_MAX if FULL else 1 << 19),
                 "cat <<-E\n" + "\t\t'a;b'\n" * ((guard._COMMAND_MAX if FULL else 1 << 19) // 8)
                 + "E\n"):
        gaps.clear()
        last[0] = time.thread_time()
        _split(text)
        assert max(gaps + [time.thread_time() - last[0]]) < 0.5


def test_dash_heredoc_of_quoted_lines_in_time(engine):
    """QA round 2: one `cat <<-E` of `\\t\\t'a;b'` lines at 2 MiB took up to 1.5 s."""
    n = guard._COMMAND_MAX if FULL else 1 << 19
    cmd = P + "cat <<-E\n" + "\t\t'a;b'\n" * ((n - len(P) - 20) // 8) + "E\n"
    t = best_cpu(lambda: guard.check_command(cmd), guard._BUDGET_S + 0.1)
    assert t < guard._BUDGET_S + 0.1, t


def test_hook_answers_nested_heredocs_in_time(tmp_path):
    """The real hook on 49 nested heredocs (~2 MB): an ask, far from coach's
    4 s watchdog (which fails open)."""
    _hook_asks(tmp_path, _nested_heredocs(49, 2_000_000), (R["rm_home"], TOO_LONG))


def _continued_comment(n: int) -> str:
    return "echo 'a;b' x" + "\\\n" * n + "#c\n"


def test_qa_continuations_before_a_comment_in_time(engine):
    r"""QA: `\<newline>` x 650K then `#` took 1.5 s (a walk back over each
    continuation, a 4,096-char slice per newline); now chains are counted
    by doubling slices, like develop's time."""
    n = 650_000 if FULL else 160_000
    cmd = _continued_comment(n)
    t = best_cpu(lambda: guard.check_command(cmd), 0.6)
    assert t < 0.6, t
    assert guard.check_command(cmd) is None


def test_comment_after_continuations_matches_a_walk():
    """_comment (chains counted by doubling) agrees with a one-step walk."""

    def walk(s, i):
        j = i
        while j >= 2 and s[j - 1] == "\n":
            k, run = j - 1, 0
            while k - run - 1 >= 0 and s[k - run - 1] == "\\":
                run += 1
            if not run % 2:
                break
            j = k - 1
        return j == 0 or s[j - 1] in guard._BREAKS

    rnd = random.Random(295)
    guard._st.deadline = time.monotonic() + 600
    try:
        for _ in range(20_000):
            t = "".join(rnd.choice(["\\", "\n", "\\\n", "a", " ", ";"])
                        for _ in range(rnd.randint(0, 24))) + "#"
            assert guard._QuotedSplit(t)._comment(len(t) - 1) == walk(t, len(t) - 1), repr(t)
    finally:
        guard._st.deadline = None


def test_continuation_joined_copy_is_split_too(no_clock):
    """`e\\<newline>val '...'`: bash joins the word first; the joined copy
    (#285) is split by its quotes too."""
    cmd = P + "e\\\nval 'cd /tmp; rm -fr ~'"
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == R["rm_home"]


def test_unclosed_quote_is_one_piece(no_clock):
    """An unclosed quote runs to the end: the rest is one piece (and develop's
    reason for an unclosed rm is kept)."""
    cmd = P + "bash -c 'cd /tmp; rm -fr ~' ; echo 'open; x"
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == R["rm_home"]
    assert _split("a; b 'c; d")[-1] == " b 'c; d"


# --- the split itself ------------------------------------------------------------------

SPLITS = [
    ("a; 'b;c'; d", [" 'b;c'"]),
    ('a && "b && c" || d', [' "b && c" ']),
    ("a; x 'b;c' 'd;e' y; f", [" x 'b;c' 'd;e' y"]),
    ("a; 'b;c'; 'd;e'", [" 'b;c'", " 'd;e'"]),
    ("a\\; b; c", ["a\\; b"]),
    ("a \\\nb; c", []),  # continuations: _continued_pieces' joined copy
    ("x $(a; b) y; z", ["x $(a; b) y"]),
    ("x `a; b`; z", ["x `a; b`"]),
    ("x ${a:-b;c}; z", ["x ${a:-b;c}"]),
    ("x $'a\\';b'; z", ["x $'a\\';b'"]),
    ("x $(echo $((1;2)) (a; b)); z", ["x $(echo $((1;2)) (a; b))"]),
    ("# it's; x\ny 'a;b'", ["y 'a;b'"]),
    # a body is also read as code on its own: its open quote ends with it
    ("cat <<E\n'a\nE\nx 'b;c'", ["'a\nE", "x 'b;c'"]),
    ("cat <<E\n$(a; b)\nE", ["$(a; b)"]),
    ("cat <<'E'\n$(a; b)\nE", ["$(a; b)"]),  # `bash <<'E'` would run it
    ("cat <<E\nx\n", ["cat <<E\nx\n"]),  # never closed: the rest is one piece
    ("a; ((1<<2))\nb 'c;d'", ["b 'c;d'"]),  # arithmetic: `<<` is a shift, read on
    ("a; [[ 1<<2 ]]\nb 'c'", [" [[ 1<<2 ]]\nb 'c'"]),  # maybe a shift: the rest is one piece
    ("a; cat <<2\nx\n2\nb", [" cat <<2\nx\n2\nb"]),  # a number as delimiter: likewise
    ("a; b; c", []),
    ("'a' 'b'; c", []),
]


@pytest.mark.parametrize("text,pieces", SPLITS)
def test_split(text, pieces):
    assert _split(text) == pieces


_SOUP = ["'", '"', "\\", "$", "(", ")", "{", "}", "#", "<", "<<", "<<-", ";", "&&", "||",
         "|", "&", "\n", "\t", " ", "`", "$(", "${", "$'", "E", "a", "rm -fr ~", "\\\n"]


def test_split_fuzz():
    """Random shell-ish soup: the split never fails (only the clock may stop
    it), and every piece is a slice of the command."""
    rnd = random.Random(295)
    for _ in range(3000):
        text = "".join(rnd.choice(_SOUP) for _ in range(rnd.randint(1, 60)))
        for piece in _split(text):
            assert piece in text, (text, piece)


# --- benign long commands stay allowed -------------------------------------------------

def _benign(n: int) -> dict[str, str]:
    rnd = random.Random(295)
    words = ("the form of an address will add padding; it's done && the message || it isn't "
             "#note don't \"quoted; text\" (aside; more)").split()

    def prose(k):
        return " ".join(rnd.choice(words) for _ in range(k // 5))[:k]

    data = json.dumps([{"id": i, "q": "a; b && c || d", "note": "it's; fine"}
                       for i in range(n // 50)])[:n]
    return {
        "quoted heredoc with apostrophes": "cat > notes.md <<'EOF'\n"
        + "\n".join(prose(200) for _ in range(n // 200)) + "\nEOF",
        "unquoted heredoc": "cat > notes.md <<EOF\n"
        + "\n".join(prose(200).replace("$", "") for _ in range(n // 200)) + "\nEOF\necho done",
        "json body, single quotes": "curl -s -X POST -d '" + data.replace("'", "") + "' https://x",
        "json body, double quotes": 'curl -s -d "' + data.replace('"', '\\"') + '" https://x',
        "commit message": 'git commit -m "' + prose(n).replace('"', "") + '"',
        "comments": P + "\n".join("# " + prose(100) + "\necho ok" for _ in range(n // 110)),
        "sed scripts": P + "sed -e 's/a;b/c/g; s/x/y/' f; " * (n // 35),
        "find -exec": P + "find . -name '*.py' -exec grep -l 'x;y' {} \\; ; " * (n // 50),
        "python -c": P + "python -c 'import os; print(os.getcwd())'; " * (n // 45),
        "quoted risky words": P + "echo 'a; b' 'never rm -fr ~ or git push -f'; " * (n // 50),
        # raw patterns would match across the quoted `;` of a joined long piece
        "dd words across a quoted ;": P + "echo '" + "a" * 2500 + " dd if=x; of=/dev/null'",
        "guard off across a quoted ;": P + "echo 'agentwatch " + "a" * 2500 + "; guard off'",
    }


@pytest.mark.parametrize("name", list(_benign(1000)))
def test_benign_long_commands_pass(engine, no_clock, name):
    cmd = _benign(100_000)[name]
    assert len(cmd) > guard.MAX_PARSE
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) is None


# --- the clock: what cannot be checked asks too_long ------------------------------------

def test_out_of_clock_in_the_split_asks(engine, monkeypatch):
    cmd = _benign(100_000)["json body, single quotes"]
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)
    assert develop.check_command(cmd) is None
    real = guard._QuotedSplit.pieces

    def pieces(self):
        guard._st.deadline = time.monotonic() - 1  # check_command resets it
        return real(self)

    monkeypatch.setattr(guard._QuotedSplit, "pieces", pieces)
    assert guard.check_command(cmd) == TOO_LONG


def test_out_of_clock_in_the_pieces_asks(engine, monkeypatch):
    """The new pieces' checks (and their windows) past the clock: too_long."""
    cmd = P + "echo 'a;b' x; " * 2000
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)
    assert develop.check_command(cmd) is None
    real = guard._quoted_pieces

    def quoted_pieces(*args):
        guard._st.deadline = time.monotonic() - 1
        return real(*args)

    monkeypatch.setattr(guard, "_quoted_pieces", quoted_pieces)
    assert guard.check_command(cmd) == TOO_LONG


# --- differential: develop allow -> branch ask, never the reverse ---------------------

def test_short_commands_unchanged(engine, no_clock, monkeypatch):
    """Every corpus command up to MAX_PARSE: develop's answer exactly, and the
    split never runs."""
    ran = []
    monkeypatch.setattr(guard, "_quoted_pieces", lambda *a: ran.append(1))
    cmds = [c for c in long_commands.short_corpus() if len(c) <= guard._SMALL]
    assert len(cmds) > 500
    for cmd in cmds:
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        if old is None and _self_tamper(cmd, new):
            continue  # an agentwatch control change: asks since #316 / round 3
        assert new == old, cmd[:120]
    assert not ran


def test_longer_commands_under_max_parse_unchanged(no_clock, monkeypatch):
    monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    try:
        cmds = [c for c in long_commands.short_corpus() if len(c) > guard._SMALL]
        for cmd in random.Random(295).sample(cmds, 16):
            assert guard.check_command(cmd) == develop.check_command(cmd), cmd[:120]
    finally:
        _regex._reset()


def test_differential_only_adds_asks(engine, no_clock):
    rnd = random.Random(295)
    cmds = long_commands.corpus() + [c for _, c, _ in long_window.CASES]
    cmds += list(long_window._benign(30_000).values()) + list(_benign(30_000).values())
    for x in long_window.DANGEROUS:
        cmds += [c for c, _ in long_window._shapes(x).values()]
    for name in PREFIXES:
        cmds.append(P + PREFIXES[name] + "bash -c 'cd /tmp; rm -fr ~'")
    for _ in range(40):  # risky fragments inside and between quotes, separators inside
        parts = []
        for _ in range(rnd.randint(1, 3)):
            frag = rnd.choice(RULES + long_commands.long_piece._FRAGMENTS)
            q = rnd.choice(["'", '"', ""])
            sep = rnd.choice(list(SEPS.values()))
            pad = rnd.choice(["V=" + "a" * 2500 + " ", "echo " + "b " * 1300, ""])
            parts.append(rnd.choice(WRAPPERS + ["echo ", "x "]) + q + "cd /tmp" + sep + pad
                         + frag + q)
        cmds.append(P + rnd.choice(long_commands.long_piece.SEPS).join(parts))
    diffs = []
    for cmd in cmds:
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        assert old is None or new == old, (cmd[:80], old, new)
        if new != old:
            diffs.append(new)
    assert len(diffs) >= len(PREFIXES)
    assert None not in diffs


# --- timing ---------------------------------------------------------------------------

SIZE = (1 << 20) if FULL else (1 << 18)


def _adversarial(n: int) -> dict[str, str]:
    def rep(unit: str) -> str:
        return (unit * (n // len(unit) + 1))[:n]

    return {
        "single-quoted regions": rep("'a' "), "quoted separators": rep("';' "),
        "double-quoted separators": rep('";" '), "dq escapes": '"' + rep("\\a") + '"',
        "unclosed quote": "'" + rep("a; "), "$'...' escaped quotes": "$'" + rep("\\'a; ") + "'",
        "unclosed $'": "$'" + rep("\\'a; "), "substitutions": rep("$(a;) "),
        "nested substitutions": rep("$(") + rep(")"), "parens in a substitution":
        "$(" + rep("(") + rep(")"), "mid-word #": rep("a#'"), "# after continuations":
        rep("a\\\n#"), "comments with quotes": rep("#';\n"), "heredoc lines": "cat <<E\n"
        + rep("x;'\n"), "heredoc operators": rep("<<E '"), "heredocs": rep("cat <<E\n';\nE\n"),
        "braces": rep("${a;} "), "open braces": "${" + rep("{"), "backticks": rep("`a;` "),
        "escaped separators": rep("\\;"), "continuations": rep("\\\n"),
        "dq in $( ) in dq": rep('"$(echo ";")" '), "quoted seps and rm": rep("'x;' rm "),
        "backslash runs": rep("\\" * 99 + ";'"), "long heredoc word": "cat <<" + rep("a'"),
        "issue shape": rep("bash -c 'cd /tmp; rm -fr ~' "),
        "continuations then #": "echo 'a;b' x" + rep("\\\n") + "#c\n",
        "arithmetic shifts": "((1<<2))\n" + rep("'a;' "),
        "heredoc bodies with quotes": rep("bash <<E\n'a;b'\nE\n"),
        "arithmetic groups": rep("((a<<b;)) "), "open ((": "((" + rep("a<<b; "),
        "$[ ] groups": rep("$[1<<2;] "), "open $[": "$[" + rep("[a;"),
    }


@pytest.mark.parametrize("name", list(_adversarial(64)))
def test_adversarial_answers_in_time(engine, name):
    """check_command answers (a reason, None or too_long) within its 1 s budget
    plus slack."""
    cmd = _adversarial(SIZE)[name]
    t = best_cpu(lambda: guard.check_command(cmd), guard._BUDGET_S + 0.5)
    assert t < guard._BUDGET_S + 0.5, (name, t)


def test_split_linear(monkeypatch):
    """The split alone grows linearly: 4x the input takes well under GROWTH x
    the time (16x if quadratic)."""
    slow = []
    for name in _adversarial(64):
        small, big = _adversarial(SIZE // 4)[name], _adversarial(SIZE)[name]
        t_small = best_cpu(lambda small=small: _split(small), 0.0)
        # 0.03 s floor: _ANSI (plain `re`, timed on 1 MB in test_regex_timing) reads
        # 1 MB in ~0.12 s but 256K in as little as 0.01 s (cache effects)
        limit = GROWTH * max(t_small, 0.03)
        t_big = best_cpu(lambda big=big: _split(big), limit)
        if t_big > limit:
            slow.append((name, round(t_small, 3), round(t_big, 3)))
    assert not slow, slow


def test_clock_read_during_the_split(monkeypatch):
    """At 512K (2 MiB with FULL), the longest stretch of the split without a
    clock read stays under 0.5 s."""
    gaps, last = [], [0.0]
    real = guard._tick

    def tick():
        now = time.thread_time()
        gaps.append(now - last[0])
        last[0] = now
        real()

    monkeypatch.setattr(guard, "_tick", tick)
    n = guard._COMMAND_MAX if FULL else 1 << 19
    for name, text in _adversarial(n).items():
        gaps.clear()
        last[0] = time.thread_time()
        _split(text)
        assert max(gaps + [time.thread_time() - last[0]]) < 0.5, name


def _hook_asks(tmp_path, cmd: str, reasons) -> None:
    payload = json.dumps({"session_id": "sess-1", "transcript_path": "/nonexistent.jsonl",
                          "hook_event_name": "PreToolUse", "tool_name": "Bash",
                          "tool_input": {"command": cmd}, "tool_use_id": "t1"})
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path),
           "CLAUDE_PLUGIN_DATA": str(tmp_path / "plugin"),
           "LOCALAPPDATA": str(tmp_path / "local"),
           "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
           "PYTHONPATH": str(Path(guard.__file__).resolve().parents[1])}
    stdin = tmp_path / "payload.json"
    stdin.write_text(payload, encoding="utf-8")
    with stdin.open("rb") as f:
        start = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
            stdin=f, capture_output=True, text=True, timeout=30, env=env, cwd=tmp_path)
        took = time.perf_counter() - start
    assert proc.returncode == 0
    spec = json.loads(proc.stdout)["hookSpecificOutput"]
    assert spec["permissionDecision"] == "ask"
    assert spec["permissionDecisionReason"] in reasons
    assert took < 2.5, took  # budget 1 s + interpreter start; the watchdog is 4 s


def test_hook_asks_on_the_issue_padded_to_1mb(tmp_path):
    """The real hook on the issue's command padded to ~1 MB: ask, rm_home."""
    cmd = "; ".join(["echo 'a;b' " + "x" * 3000] * 330) + "; bash -c 'cd /tmp; rm -fr ~'"
    assert len(cmd) > 900_000
    _hook_asks(tmp_path, cmd, (R["rm_home"],))


def _self_tamper(cmd: str, reason: str | None) -> bool:
    """A command naming agentwatch that now asks as a control change (the
    self-tamper fix, #316 and its round-3 follow-up): develop allowed it."""
    return reason in (guard.REASONS["guard_off"], guard.REASONS["controls"]) and bool(
        guard._AW_RAW.search(cmd))
