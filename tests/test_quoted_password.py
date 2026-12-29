"""A password that holds quotes, backslashes or escapes is found and hidden
whole, like a plain one (#357). Every value here is fake."""

from __future__ import annotations

import json
import os
import re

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


def test_a_cut_value_is_hidden_to_the_end_of_the_line():
    text = 'password="zabc \\"defgh ijkl' + " mnopq" * 200
    assert not _left(redact_truncate(text, 80), "zabc defgh ijkl mnopq")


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
    json.dumps({"code": 'read -rsp "Password: " PW; echo "done now"'})])
def test_no_new_false_alarm(text):
    assert _redact_line(text) == (text, 0)


def test_a_plain_value_keeps_its_span():
    for text in ('password="abcdefgh" other="ijklmnop"', "{password: 'abcdefgh', user: \"it's\"}"):
        (_, _, m), = _claimed_matches(text, None)
        start, end = secret_scanner._value_span(m, "password_assignment")
        assert text[start:end] == "abcdefgh"


HOSTILE = [(head, unit) for head in ("", 'password="', "password='", 'password="x\\"',
                                     "password='x\\'", "password=\"abcdefgh'")
           for unit in ("\\", '"', "'", '\\"', "\\'", '\\\\"', "\\\"'", '"a', "'a",
                        'password="', "password='", 'password="\\"', "password='a\\'",
                        'token="\\"', "pwd=\"abcdefgh' ")]


def test_long_runs_of_quotes_and_backslashes_are_linear():
    patterns = [p for p, label in secret_scanner._SECRET_PATTERNS
                if label in ("password_assignment", "key_value_secret")]
    patterns.append(SecretInOutputDetector()._pattern)

    def scan(text):
        for p in patterns:
            for n, _ in enumerate(p.finditer(text)):
                if n > 1000:
                    break

    for head, unit in HOSTILE:
        text = head + unit * (250_000 // len(unit))
        assert best_cpu(lambda text=text: scan(text), 2.0) < 2.0, (head, unit)
