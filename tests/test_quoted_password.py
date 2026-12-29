"""A password that holds quotes, backslashes or escapes is found and hidden
whole, like a plain one (#357). Every value here is fake."""

from __future__ import annotations

import json
import os
import random
import re
import shlex
import string

import pytest
from click.testing import CliRunner
from regex_sizes import best_cpu
from test_visual import sandbox  # noqa: F401 -- fixture

from agentwatch import _regex
from agentwatch.cli import cli
from agentwatch.detectors import create_registry
from agentwatch.detectors.security import secret_scanner
from agentwatch.detectors.security.credentials import SecretInOutputDetector
from agentwatch.detectors.security.secret_scanner import (
    _claimed_matches,
    _redact_line,
    one_line,
    redact_truncate,
)
from agentwatch.parser import ActionBuffer, parse_file

VALUES = [
    'correct S3cr3tPazz9x "battery" staple', 'ab"cdefg hijk"', '"zquoted" zzword Word9',
    'zends with quote"', 'zback\\slash and "q" zx', 'zuni é☃ "q" 😀 zword',
    'zline\nbreak "x" zmore', 'zends with bs \\', 'zabc\\"b c d e f', "zit's my long wordz",
    "zcorrect horse's battery staple", 'x\\\\"yyyyyyyy', "zmixed 'a' \"b\" cdef", 'zabcdefg" kl',
    'zcorrect " x " y " z', '\\"\\"zzabcdefgh', "S3c\"r3tP'zz",
]


@pytest.fixture(params=["re2", "re-windowed"], autouse=True)
def engine(request, monkeypatch):
    if request.param == "re2" and not _regex.re2_available():
        pytest.skip("google-re2 not installed")
    if request.param != "re2":
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    secret_scanner._redact_window.cache_clear()
    yield request.param
    _regex._reset()
    secret_scanner._redact_window.cache_clear()


def _left(text, value):
    """Words of *value* still in *text*."""
    words = re.findall(r"\w{4,}", value)
    assert words
    return [w for w in words if w in text]


def _wrap(line, depth):
    for _ in range(depth):
        line = json.dumps({"type": "tool_result", "content": f"{line}\nok"})
    return line


def _unwrap(line, depth):
    for _ in range(depth):
        line = json.loads(line)["content"].removesuffix("\nok")
    return line


@pytest.mark.parametrize("ascii_only", [True, False])
@pytest.mark.parametrize("depth", [0, 1, 2])
@pytest.mark.parametrize("value", VALUES)
def test_the_whole_value_is_redacted_and_nothing_else(value, depth, ascii_only):
    row = {"user": "bob", "db_password": value, "note": 'say "hi" \\ é', "n": 1}
    out, count = _redact_line(_wrap(json.dumps(row, ensure_ascii=ascii_only), depth))
    assert count == 1
    for _ in range(depth):
        out = json.loads(out)["content"].split("\nok")[0]
    assert json.loads(out) == {**row, "db_password": "[REDACTED]"}


@pytest.mark.parametrize("value", VALUES)
def test_display_text_holds_no_part_of_it(value):
    text = json.dumps({"password": value}, ensure_ascii=False)
    for out in (redact_truncate(text, 300), one_line(text, 300), one_line(text, 40),
                redact_truncate(f"{'x' * 30} {text}", 60)):
        assert not _left(out, value), out


@pytest.mark.parametrize("text", [
    'password = "zab\\"cdefgh ijkl"', "password = 'zab\\'cdefgh ijkl'",
    "password = 'zab\"cdefgh ijkl'", 'PGPASSWORD="zab\\"cdefgh ijkl" psql',
    'mysqldump --password="zab \\"cdefgh ijkl" db'])
def test_shell_and_source_forms(text):
    out, count = _redact_line(text)
    assert count == 1 and not _left(out, "cdefgh ijkl")
    assert text.startswith(out.split("[REDACTED]")[0])
    assert text.endswith(out.split("[REDACTED]")[1])


@pytest.mark.parametrize("key", ["client_secret", "auth_token", "api_key"])
@pytest.mark.parametrize("value", ['aB3$x"yZ9!kLm', '"aB3xY9!kL', 'aB3xY9!kL"', '\\"aB3"xY9!kL'])
def test_other_keys(key, value):
    row = {key: value, "u": "x"}
    assert json.loads(_redact_line(json.dumps(row))[0]) == {**row, key: "[REDACTED]"}


FORMS = {
    "yaml dq": lambda p: "password: " + json.dumps(p, ensure_ascii=False) + "  # don't share",
    "yaml sq": lambda p: "db: {password: '" + p.replace("'", "''") + "', user: 'bob'}",
    "env": lambda p: "DB_PASSWORD='" + p.replace("\\", "\\\\").replace("'", "\\'") + "'",
    "python": lambda p: f"connect(user='bob', password={p!r}, db='x')",
    "python dict": lambda p: repr({"user": "bob", "password": p, "db": "x"}),
    "shell": lambda p: f"mysqldump --password={shlex.quote(p)} db",
    "json": lambda p: json.dumps({"n": ["it's"] * 200, "password": p, "u": "bob"}),
    "json in json": lambda p: json.dumps({"content": "$ cat x\n" + json.dumps({"password": p})}),
}


@pytest.mark.parametrize("form", FORMS)
def test_random_passwords(form):
    """Whole in every format, as text of its own and inside a log line, with
    the line's other secret and its other fields."""
    rnd, aws = random.Random(357), "AKIA" + "Q3EGR7XK2MNP8WTZ"
    alphabet = string.ascii_letters + string.digits + string.punctuation + "'\"\\ " * 4
    checked = 0
    while checked < 60:
        value = "".join(rnd.choices(alphabet, k=16))
        if len(set(value)) < 13 or value[0] in "$<{[" or shlex.quote(value) == value:
            continue
        checked += 1
        text = FORMS[form](value)
        pieces = [w for w in re.split(r"['\"\\]", value) if len(w) > 2]
        plain = _redact_line(text)[0]
        row = {"type": "x", "a": "it's", "key": aws, "content": text, "z": ['"q"', 1]}
        logged = json.loads(_redact_line(json.dumps(row))[0])
        assert {**logged, "content": text} == {**row, "key": "[REDACTED]"}
        for out in (plain, logged["content"]):
            assert "[REDACTED]" in out and not [w for w in pieces if w in out], (text, out)


@pytest.mark.parametrize("line", [
    "password = 'my \"good\" pass'", '{"password": "Tr0ub\'&3xyzword"}',
    "password = 'ends in bs\\' # x", "PASSWORD='ab\\'\"'\"'cdef gh\\' run",
    "password: 'ab\\''cdef gh'", 'bash -c "PASSWORD=\'my \\"good\\" pass\' run"'])
def test_the_other_quote_does_not_end_it(line):
    out, count = _redact_line(line)
    assert count == 1 and not _left(out, "good Tr0ub 3xyzword ends cdef")
    start = re.search(r"(?i)password\"?\s*[:=]\s*['\"]", line).end()
    assert out.startswith(line[:start] + "[REDACTED]")


def _log(path, value, key="password"):
    config = json.dumps({"user": "bob", key: value})
    rows = [
        {"type": "assistant", "sessionId": "s", "timestamp": "2026-01-01T00:00:00Z", "message": {
            "role": "assistant", "id": "m", "content": [
                {"type": "tool_use", "id": "t", "name": "Write",
                 "input": {"file_path": "/p/config.json", "content": config}}]}},
        {"type": "user", "sessionId": "s", "timestamp": "2026-01-01T00:00:01Z", "message": {
            "role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t", "content": config}]}}]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


def test_every_scanner_reports_it_like_a_plain_one(tmp_path):
    def signals(value):
        log = _log(tmp_path / "s.jsonl", value)
        found = create_registry("security").scan(parse_file(log), ActionBuffer())
        assert not _left(json.dumps([[w.message, w.details, w.suggestion] for w in found],
                                    default=str), value)
        return sorted((w.signal, w.severity.name, w.details.get("channel")) for w in found)

    plain = signals("correct S3cr3tPazz9x battery staple")
    assert plain
    for value in VALUES:
        assert signals(value) == plain, value
    detector = SecretInOutputDetector()
    assert all(detector._hit(json.dumps({"password": v})) for v in VALUES)


@pytest.mark.parametrize("args", [["scrub"], ["scrub", "--in-place"], ["audit"]])
def test_scrub_and_audit(sandbox, args):  # noqa: F811
    for old in sandbox.glob("*.jsonl"):
        old.unlink()
    value = VALUES[0]
    log = _log(sandbox / "a.jsonl", value)
    os.utime(log, (log.stat().st_mtime - 3600,) * 2)
    rows = [json.loads(x) for x in log.read_text().splitlines()]
    if args == ["audit"]:
        res = CliRunner().invoke(cli, ["audit", "--all", "--json"])
        assert json.loads(res.stdout)["total_findings"] == 2 and not _left(res.output, value)
        CliRunner().invoke(cli, ["audit", "--all", "--redact"])
    else:
        res = CliRunner().invoke(cli, [*args, str(log)])
        assert res.exit_code == 0 and "Hid 2 value(s)" in res.output
    out = sandbox / "a.scrubbed.jsonl" if args == ["scrub"] else log
    hidden = json.dumps({"user": "bob", "password": "[REDACTED]"})
    rows[0]["message"]["content"][0]["input"]["content"] = hidden
    rows[1]["message"]["content"][0]["content"] = hidden
    assert [json.loads(x) for x in out.read_text().splitlines()] == rows


@pytest.mark.parametrize("text", [
    "x['password'] = '\"+password+\"'", "\"password='\" + password + \"'\"",
    '<input name="password" value="hello world">', 'password="abc", user="defghijk"',
    json.dumps({"secret": "\\\\srv1\\share"}), json.dumps({"password": 'S3"c!x'}),
    json.dumps({"password": "", "note": 'a "b" cdefgh'}),
    json.dumps({"code": 'read -rsp "Password: " PW; echo "done now"'}),
    json.dumps({"code": "p = getpass('Password: ')\n\"\"\"Log in.\"\"\"\nx = 'y'"}),
    json.dumps({"code": "getpass('Password: ', stream=\"x\")\nfoo('bar')"}),
    json.dumps({"code": "x = \"password='\" + password + \"'\""}),
    "getpass('Password: ', prompt + \"it's\")", "'{\"password\": \"' + pw + '\", \"u\": \"x\"}'",
    json.dumps({"c": "'{\"password\": \"' + pw + '\", \"u\": \"x\"}'"})])
def test_no_new_false_alarm(text):
    assert _redact_line(text) == (text, 0)


def test_a_prompt_does_not_hide_the_next_key():
    text = "read -s -p 'Password: ' PW " + json.dumps({"password": VALUES[0], "u": "bob"})
    for depth in range(3):
        assert not _left(_redact_line(_wrap(text, depth))[0], VALUES[0])


DUMP_LINES = [
    ("DB_PASSWORD=hunter22", "hunter22"),
    ("DB_PASSWORD=CorrectHorse", "CorrectHorse"),
    ("export POSTGRES_PASSWORD=letmeinplease", "letmeinplease"),
    ("JWT_SECRET=supersecretvalue", "supersecretvalue"),
    ("  password: hunter22  # old", "hunter22"),
    ("api_key: monkey123", "monkey123"),
    ("api_key = 'aB3xyZ9k$\"mLq!'", "aB3xyZ9k$\"mLq!"),
    ("DB_PASSWORD=aB3\"xyZ9", "aB3\"xyZ9"),
    ("     3\u2192DB_PASSWORD=hunter22", "hunter22"),
    (".env:3:DB_PASSWORD=hunter22\r", "hunter22"),
]


@pytest.mark.parametrize("line, value", DUMP_LINES)
def test_a_weak_password_in_a_dump_inside_a_log_is_hidden(line, value):
    """`cat .env` in a tool result: only the value goes, the next line stays."""
    for text in (f"DB_USER=app\n{line}\nDB_HOST=db1", line):
        for depth in (1, 2):
            clean = _unwrap(_redact_line(_wrap(text, depth))[0], depth)
            assert clean == text.replace(value, "[REDACTED]")


@pytest.mark.parametrize("line", [
    "PASSWORD=${DB_PASS}", "PASSWORD=$X", "PASSWORD=", "password: <your password>",
    "password: {{ pw }}", "secret: true", "token: null", "token: str", "password: string;",
    "token = get_token()", "token = tokens[0]", "token = token", "password=password,",
    "passwd=passwd)",
    "password = args.password", "PWD=/home/u", "max_tokens: 4096",
    "Enter the password: now please",
])
def test_a_reference_in_a_dump_inside_a_log_stays(line):
    raw = _wrap(f"a b\n{line}\nc d", 1)
    assert _redact_line(raw) == (raw, 0)


@pytest.mark.parametrize("text, value", [
    ("Here's the config: password: \"Tr0ub'4dor zz9\"", "Tr0ub'4dor zz9"),
    ("I've set DB_PASSWORD=\"Tr0ub'4dor!zz9\" in .env", "Tr0ub'4dor!zz9"),
    ("Don't commit this: password = 'my \"good\" pass9'", 'my "good" pass9'),
    ("/home/o'brien/.env: DB_PASSWORD=\"Tr0ub'4dor!zz9\"", "Tr0ub'4dor!zz9"),
    ("connect(b'abc', password=\"Tr0ub'4dor zz9\")", "Tr0ub'4dor zz9"),
])
def test_an_apostrophe_earlier_on_the_line_is_not_a_quote(text, value):
    want = text.replace(value, "[REDACTED]")
    assert _redact_line(text)[0] == want
    assert _unwrap(_redact_line(_wrap(text, 1))[0], 1) == want


def test_code_after_an_apostrophe_is_left_alone():
    text = "# don't: x = \"password='\" + pw + \"'\""
    assert _redact_line(text) == (text, 0)


def test_escapes_do_not_make_a_password_look_repetitive():
    line = json.dumps({"password": '\\/9u/"b"R]"]', "n": 1})
    assert json.loads(_redact_line(line)[0]) == {"password": "[REDACTED]", "n": 1}


def test_a_yaml_value_ending_in_a_quote_is_hidden_whole():
    """The text that changed in test_regex_equivalence.py."""
    text = "passwd: 'longpassword1'' .'"
    assert _redact_line(text)[0] == "passwd: '[REDACTED]'"


def test_dump_lines_match_the_same_on_every_engine():
    """The RE2 form and the windowed fallback give plain `re`'s value spans."""
    plain = re.compile(secret_scanner._DUMP_LINE, re.IGNORECASE)
    rng = random.Random(3)
    parts = ["password", "token", "API_KEY", "DB_", "a.", "-", "--", "+", "#", " ", "\t", "=", ":",
             ": ", " = ", "'", '"', "''", "\\", "12", "x9", "\u2192", "export ", "set ", "\u00e9",
             "\r", "\u2028", "# c", "$X", "k\u017f"]
    hits = 0
    for _ in range(20_000):
        line = "".join(rng.choices(parts, k=rng.randint(1, 5)))
        if rng.random() < 0.5:
            line = rng.choice(parts) + rng.choice(["password", "token"]) + rng.choice(
                ["=", ": ", " = "]) + line
        want, got = plain.fullmatch(line), secret_scanner._DUMP_LINE_RE.fullmatch(line)
        assert (want is None) == (got is None), ascii(line)
        if want:
            hits += 1
            for g in ("dq", "sq", "bare", "spaced"):
                assert want.span(g) == got.span(g), ascii(line)
    assert hits > 1000


def test_hostile_dump_lines_are_linear():
    """Lines at the 4,096 char limit, 500 KB of each."""
    n = 4000
    for line in (
        "a" * n, "a." * (n // 2), "a_" * (n // 2) + "=", "-" * n, "- " * (n // 2), "1" * n,
        "1" + " " * n, " " * n, "a:" * (n // 2), "password" * (n // 8), "token_" * (n // 6),
        "password:" + " " * n, "password" + " " * n + "x", "password =" + " " * n,
        "password: x" + " " * n + "y", "password: x" + " #" * (n // 2), 'password: "' + "a" * n,
        'password: "' + "\\" * n, "password: '" + "'" * n, "password: '" + "a''" * (n // 3),
        "password: " + "a" * n, "password: " + "a." * (n // 2), "password: " + "*" * n,
        "password: " + "a**" * (n // 3), "password: a" + "," * n, "password: true" + " " * n + "x",
    ):
        text = f"{line}\n" * 125
        assert best_cpu(lambda text=text: secret_scanner._redact_dump_lines(text, []), 5.0) < 5.0, \
            line[:20]


def test_a_plain_value_keeps_its_span():
    for text in ('password="abcdefgh" other="ijklmnop"', "{password: 'abcdefgh', user: \"it's\"}"):
        (_, _, m), = _claimed_matches(text, None)
        start, end = secret_scanner._value_span(m, "password_assignment")
        assert text[start:end] == "abcdefgh"


HOSTILE = [(head, unit) for head in ("", 'password="', "password='", 'password="x\\"',
                                     "password='x\\'", "password=\"abcdefgh'")
           for unit in ("\\", '"', "'", '\\"', "\\'", '\\\\"', "\\\"'", '"a', "'a",
                        'password="', "password='", 'password="\\"', "password='a\\'",
                        'token="\\"', "pwd=\"abcdefgh' ", "'\"'\"'", "'\\''", "\\''",
                        "password='a'\"'\"'", "password: 'a\\''", "password='a\"bcdefg' ")]


def test_long_runs_of_quotes_and_backslashes_are_linear():
    spans = [p for p in secret_scanner._SECRET_PATTERNS if p[1] == "password_assignment"]
    patterns = [p for p, label in secret_scanner._SECRET_PATTERNS
                if label in ("password_assignment", "key_value_secret")]
    patterns.append(SecretInOutputDetector()._pattern)

    def scan(text):
        for p in patterns:
            for n, _ in enumerate(p.finditer(text)):
                if n > 1000:
                    break
        secret_scanner._find_spans(text, spans)

    for head, unit in HOSTILE:
        text = head + unit * (100_000 // len(unit))
        assert best_cpu(lambda text=text: scan(text), 2.0) < 2.0, (head, unit)
