"""`check`'s worst stretch: the lowest health score reached during the session,
sampled on the way through the log. It never changes the final result."""

from __future__ import annotations

import json
import shutil
from datetime import datetime
from pathlib import Path

import pytest
from click.testing import CliRunner
from test_tools_view import _cc_log

from agentwatch import cli as cli_mod
from agentwatch import visual
from agentwatch.cli import cli
from agentwatch.detectors import create_registry
from agentwatch.health import calculate_health
from agentwatch.health import worst_stretch as ws
from agentwatch.parser import ActionBuffer, parse_file
from agentwatch.parser.logs import UnsupportedLogFormatError
from agentwatch.parser.models import Action, ToolType
from agentwatch.themes import get_theme, list_themes, set_theme

FIXTURES = Path(__file__).parent / "fixtures"
LINE = "Worst stretch:"
# In the fixture tree but not session logs: `check` refuses them.
NOT_LOGS = {"taskHistory.json", "1760000000000_abcde.json", "qa_secret_expected.json"}


def _clean(n, tag=""):
    """*n* calls no detector minds: a new file each, tests passing."""
    out = []
    for i in range(n):
        path = f"/p/{tag}{i}.py"
        out.append(("Read", {"file_path": path}, "text", False) if i % 2
                   else ("Bash", {"command": f"echo {tag}{i}"}, "ok", False))
    return out


LOOP = [("Bash", {"command": "cat status.txt"}, "waiting", False)] * 8
SPIRAL = [("Bash", {"command": f"make step{i}"}, f"boom {'x' * i}", True) for i in range(5)]
BAD_MIDDLE = _clean(20, "a") + LOOP + _clean(40, "b")


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setattr(cli_mod, "_print_posture_advisory", lambda log: None)
    yield
    set_theme("agent")


def _check(log, *args, theme="agent"):
    return CliRunner().invoke(cli, ["-t", theme, "check", "--log", str(log), *args])


def _worst(log, *args):
    r = _check(log, "--json", *args)
    return json.loads(r.stdout)["worst_stretch"]


@pytest.fixture
def bad_middle(tmp_path):
    return _cc_log(tmp_path / "bad.jsonl", BAD_MIDDLE)


def test_bad_middle_then_clean_end_is_reported(bad_middle):
    r = _check(bad_middle, "--json")
    data = json.loads(r.stdout)
    assert r.exit_code == 0 and data["overall_score"] == 100 and data["warnings"] == []
    worst = data["worst_stretch"]
    assert set(worst) == {"score", "status", "action", "timestamp", "signals"}
    assert worst["score"] == 89 and worst["status"] == "productive"
    assert 26 <= worst["action"] <= 30  # the 6th repeat, plus at most one interval
    assert worst["timestamp"].startswith("2026-01-01T00:")
    assert [(s["signal"], s["severity"]) for s in worst["signals"]] == [("loop", "high")]
    assert "Repeated action" in worst["signals"][0]["message"]

    r = _check(bad_middle)
    lines = [x for x in r.stdout.splitlines() if LINE in x]
    assert r.exit_code == 0 and len(lines) == 1
    assert "PRODUCTIVE (89%)" in lines[0] and "UTC): loop" in lines[0]
    assert f"at action {worst['action']} of 68" in lines[0]


def test_three_failures_then_a_success_are_caught_at_any_offset(tmp_path):
    """error_spiral lasts one action here: the streak sample, not the interval."""
    for offset in range(ws.SAMPLE_EVERY):
        calls = _clean(20 + offset, "a") + SPIRAL[:3] + _clean(30, "b")
        worst = _worst(_cc_log(tmp_path / f"s{offset}.jsonl", calls))
        assert [s["signal"] for s in worst["signals"]] == ["error_spiral"], offset


def test_shortest_loop_is_caught_at_any_offset(tmp_path):
    for offset in range(ws.SAMPLE_EVERY):
        calls = _clean(20 + offset, "a") + LOOP[:6] + _clean(30, "b")
        worst = _worst(_cc_log(tmp_path / f"l{offset}.jsonl", calls))
        assert ("loop", "high") in [(s["signal"], s["severity"]) for s in worst["signals"]]


def _edit(path, old, new):
    return ("Edit", {"file_path": path, "old_string": old, "new_string": new}, "ok", False)


FAILED_RUN = ("Bash", {"command": "pytest -q"}, "1 failed", True)
DROP_TEST = _edit("/p/tests/test_x.py", "def test_gone():\n    assert f()\n", "")
MOVE_TEST = _edit("/p/tests/test_y.py", "", "def test_gone():\n    assert f()\n")


def test_a_slow_signal_alone_is_caught_at_any_offset(tmp_path):
    """test_tampering, HIGH for 41 actions: the test turns out to have moved, so
    it is excused by the end. No other detector fires."""
    for offset in range(0, 50, 6):
        calls = (_clean(20 + offset, "a") + [FAILED_RUN, DROP_TEST]
                 + _clean(40, "b") + [MOVE_TEST] + _clean(20, "c"))
        log = _cc_log(tmp_path / f"t{offset}.jsonl", calls)
        r = _check(log, "--json")
        data = json.loads(r.stdout)
        assert "high" not in {w["severity"] for w in data["warnings"]}
        worst = data["worst_stretch"]
        assert [(s["signal"], s["severity"]) for s in worst["signals"]] == [
            ("test_tampering", "high")], offset
        assert worst["score"] == 89 and _check(log).stdout.count(LINE) == 1


def test_a_recorded_score_comes_from_every_detector(tmp_path):
    """The slow detectors are not due yet, but a loop sets a new worst score."""
    calls = _clean(26, "a") + [FAILED_RUN, DROP_TEST] + LOOP + _clean(120, "b")
    worst = _worst(_cc_log(tmp_path / "both.jsonl", calls))
    assert {s["signal"] for s in worst["signals"]} >= {"loop", "test_tampering"}
    assert worst["score"] == 79  # two HIGH progress signals


def test_samples_are_not_priced(bad_middle, monkeypatch):
    from agentwatch.detectors import base

    def boom(*args):
        raise AssertionError("a sample computed a spend")

    monkeypatch.setattr(base, "calls_of", boom)
    worst, buffer = ws.WorstStretch(), ActionBuffer()
    for action in worst.watch(parse_file(bad_middle), buffer):
        buffer.add(action)
    assert worst.result(calculate_health([]), buffer)["signals"][0]["signal"] == "loop"
    with pytest.raises(AssertionError):
        base.Warning(base.Category.ERRORS, base.Severity.LOW, "x", "x").with_cost([], buffer)


def test_long_errors_are_classified_but_not_cached():
    from agentwatch.detectors.health import stuck

    stuck._classify_cached.cache_clear()
    for error, want in (("TypeError: boom", "TypeError"), ("odd", "UnknownError")):
        for text in (error, "x" * 5000 + " " + error, error + " " + "x" * 5000):
            assert stuck._classify_error(text) == stuck._classify(text) == want
    assert stuck._classify_cached.cache_info().currsize == 2  # the two short ones
    at_limit = "TypeError".ljust(4096)
    assert stuck._classify_error(at_limit) == stuck._classify_error(at_limit + " ") == "TypeError"
    assert stuck._classify_cached.cache_info().currsize == 3


def test_ties_go_to_the_end_then_to_the_first(tmp_path):
    long_loop = _cc_log(tmp_path / "end.jsonl", _clean(20, "a") + LOOP * 3)
    data = json.loads(_check(long_loop, "--json").stdout)
    assert data["overall_score"] == data["worst_stretch"]["score"] == 89  # since action 26
    assert data["worst_stretch"]["action"] == 44
    assert LINE not in _check(long_loop).stdout
    twice = _cc_log(tmp_path / "twice.jsonl",
                    _clean(20, "a") + LOOP + _clean(40, "b") + LOOP + _clean(40, "c"))
    assert 26 <= _worst(twice)["action"] <= 30


def test_only_the_single_worst_stretch_is_kept(tmp_path):
    """Documented limit: a worse ending hides a HIGH loop in the middle."""
    log = _cc_log(tmp_path / "hidden.jsonl", BAD_MIDDLE + [FAILED_RUN] * 12)
    data = json.loads(_check(log, "--json").stdout)
    assert data["worst_stretch"]["score"] == data["overall_score"] < 89
    assert LINE not in _check(log).stdout


def test_clean_session_prints_nothing_and_reports_its_end(tmp_path):
    log = _cc_log(tmp_path / "ok.jsonl", _clean(60))
    assert LINE not in _check(log).stdout
    worst = _worst(log)
    assert worst["score"] == 100 and worst["signals"] == [] and worst["action"] == 60


def test_worst_at_the_end_adds_no_line(tmp_path):
    log = _cc_log(tmp_path / "end.jsonl", _clean(20, "a") + LOOP)
    assert LINE not in _check(log).stdout
    data = json.loads(_check(log, "--json").stdout)
    worst = data["worst_stretch"]
    assert worst["score"] == data["overall_score"] == 89
    assert worst["action"] == 28  # a tie goes to the end
    assert worst["signals"][0]["message"] == data["warnings"][0]["message"]


def test_short_session(tmp_path):
    log = _cc_log(tmp_path / "short.jsonl", _clean(2))
    assert LINE not in _check(log).stdout
    assert _worst(log)["action"] == 2


def test_worse_tier_alone_prints_the_line(monkeypatch):
    end = calculate_health([])
    assert ws.tells_more({"score": 79, "signals": []}, end)
    assert not ws.tells_more({"score": 80, "signals": []}, end)
    medium = {"signal": "loop", "severity": "medium"}
    assert not ws.tells_more({"score": 94, "signals": [medium]}, end)


def test_same_with_security(bad_middle):
    assert _worst(bad_middle, "--security") == _worst(bad_middle)
    out = _check(bad_middle, "--security").stdout
    assert out.count(LINE) == 1
    assert out.index("Health (detectors):") < out.index(LINE)


def test_security_findings_never_count(tmp_path):
    """A session with a critical finding: the worst stretch holds health signals only."""
    log = FIXTURES / "check_security_critical.jsonl"
    data = json.loads(_check(log, "--security", "--json").stdout)
    assert data["security_score"] < data["health_score"]
    assert data["worst_stretch"]["score"] == data["health_score"]


@pytest.mark.parametrize("theme", list_themes())
def test_line_in_every_theme(bad_middle, theme):
    lines = [x for x in _check(bad_middle, theme=theme).stdout.splitlines() if LINE in x]
    assert len(lines) == 1 and f"{get_theme().level_0.upper()} (89%)" in lines[0]
    if theme == "ascii":
        assert lines[0].isascii()


def test_messages_are_made_safe(tmp_path):
    key = "ghp_" + "a1B2" * 9
    path = f"/p/\x1b[31m{key}.py"
    edit = ("Read", {"file_path": path}, "text", False)
    log = _cc_log(tmp_path / "s.jsonl", _clean(20, "a") + [edit] * 8 + _clean(40, "b"))
    text = json.dumps(_worst(log), ensure_ascii=False)
    assert '"loop"' in text and key not in text and "\x1b" not in text


@pytest.mark.parametrize("args", [(), ("--security",)])
def test_no_data_is_null(tmp_path, args):
    log = tmp_path / "e.jsonl"
    log.write_text("", encoding="utf-8")
    r = _check(log, "--json", *args)
    data = json.loads(r.stdout)
    assert r.exit_code == 3 and "worst_stretch" in data and data["worst_stretch"] is None


@pytest.mark.parametrize(("stamp", "want"), [
    (None, None),
    ("2026-01-01T02:00:00+02:00", "2026-01-01T00:00:00+00:00"),
    ("2026-01-01T00:00:00", "2026-01-01T00:00:00+00:00"),
    ("0001-01-01T00:00:00+05:00", None),  # no such moment in UTC
])
def test_timestamp_is_utc_or_null(stamp, want):
    buffer = ActionBuffer()
    buffer.add(Action(datetime.fromisoformat(stamp) if stamp else None, "Bash",
                      ToolType.BASH, True))
    assert ws._record(100, [], buffer)["timestamp"] == want


def test_visual_check_payload_has_it(bad_middle, monkeypatch):
    monkeypatch.setattr(cli_mod, "_default_log", lambda: (bad_middle, None))
    assert visual.API["check"](False)["worst_stretch"] == _worst(bad_middle)


class _Off:
    """`check` as it was before the worst stretch."""

    def watch(self, actions, buffer):
        return actions

    def result(self, final, buffer):
        return None


def _logs(tmp_path):
    """Every fixture log, plus sessions that make many health detectors fire."""
    # The whole tree: Cline logs are recognised by their folders and siblings.
    tree = Path(shutil.copytree(FIXTURES, tmp_path / "fixtures"))
    out = sorted(p for p in tree.rglob("*") if p.suffix in (".jsonl", ".json", ".db"))
    folders = {p.relative_to(tree).parts[0] for p in out if p.parent != tree}
    assert folders == {"benign_sessions", "cline", "copilot_vscode"}
    edits = [("Edit", {"file_path": "/p/x.py", "old_string": f"a{i}", "new_string": f"b{i}"},
              "ok", False) for i in range(8)]
    skip = ("Edit", {"file_path": "/p/tests/test_x.py", "old_string": "def test_a():",
                     "new_string": "@pytest.mark.skip\ndef test_a():"}, "ok", False)
    fails = [("Bash", {"command": f"pytest -k {i}"}, "ImportError: 1 failed", True)
             for i in range(8)]
    thrash = [c for pair in zip(edits, fails) for c in pair]
    reads = [("Read", {"file_path": f"/p/r{i % 4}.py"}, "text", False) for i in range(20)]
    mixed = (_clean(30, "a") + edits + LOOP + thrash + [skip] + SPIRAL + reads
             + _clean(60, "b") + reads + _clean(5, "c"))
    out.append(_cc_log(tmp_path / "mixed.jsonl", mixed))
    out.append(_cc_log(tmp_path / "mixed_end.jsonl", mixed[:80]))
    return out


@pytest.mark.parametrize("security", [False, True])
def test_everything_else_is_unchanged(tmp_path, monkeypatch, security):
    args = ["--security"] if security else []
    seen = 0
    for log in _logs(tmp_path):
        on = _check(log, *args), _check(log, "--json", *args)
        with monkeypatch.context() as m:
            m.setattr(cli_mod, "WorstStretch", _Off)
            off = _check(log, *args), _check(log, "--json", *args)
        assert [r.exit_code for r in on] == [r.exit_code for r in off], log.name
        assert [r.stderr for r in on] == [r.stderr for r in off], log.name
        if log.name in NOT_LOGS:
            assert on[0].exit_code and [r.stdout for r in on] == [r.stdout for r in off]
            continue
        lines = on[0].stdout.splitlines(keepends=True)
        extra = [x for x in lines if LINE in x]
        seen += len(extra)
        assert len(extra) <= 1
        assert "".join(x for x in lines if LINE not in x) == off[0].stdout, log.name
        assert LINE not in off[0].stdout
        a, b = (json.loads(r.stdout) for r in on[1:] + off[1:])
        assert "worst_stretch" in a and b["worst_stretch"] is None
        a["worst_stretch"] = None
        assert json.dumps(a) == json.dumps(b), log.name
    assert seen  # the sampler was really on


def _supported(log):
    try:
        yield from parse_file(log)
    except UnsupportedLogFormatError:
        assert log.name in NOT_LOGS


def test_view_gives_the_detectors_the_same_answers(tmp_path):
    """check_health() swallows exceptions, so a view missing something would
    silently switch a detector off: compare it at every action."""
    fired = set()
    for log in _logs(tmp_path):
        buffer = ActionBuffer(max_size=40)  # small, so that it also rolls over
        plain, viewed = create_registry("health"), create_registry("health")
        for action in _supported(log):
            view = ws._View(buffer)
            for a, b in zip(plain.detectors, viewed.detectors):
                want = a.check(buffer)
                if want:  # the one difference: a sample is not priced
                    want.tokens = want.cost_usd = None
                got = b.check(view)  # not swallowed here
                assert got == want, (log.name, a.name)
                if want:
                    fired.add(want.signal)
            buffer.add(action)
    assert fired >= {"loop", "thrash", "error_spiral", "error_blindness", "syntax_loop",
                     "file_churn", "test_tampering", "reread", "high_error_rate"}


def test_slow_detectors_exist():
    names = {d.name for d in create_registry("health").detectors}
    assert set(ws.SLOW_DETECTORS) < names


def test_sample_count_is_bounded(monkeypatch):
    def samples(n, success):
        worst, buffer = ws.WorstStretch(), ActionBuffer(max_size=20)
        monkeypatch.setattr(worst, "_sample", lambda b: (
            setattr(worst, "samples", worst.samples + 1),
            setattr(worst, "_sampled_at", worst._seen)))
        for a in worst.watch((Action(None, "Bash", ToolType.BASH, success(i))
                              for i in range(n)), buffer):
            buffer.add(a)
        return worst.samples

    monkeypatch.setattr(ws, "MAX_DENSITY", 100)
    monkeypatch.setattr(ws, "MAX_STREAK_SAMPLES", 50)
    assert samples(400, lambda i: True) == 99
    big = samples(40_000, lambda i: True)
    assert 99 < big <= 100 * (1 + 4.7)  # 100 * (1 + ln(40,000 / 400))
    assert samples(40_000, lambda i: i % 4 == 3) <= big + 50  # fail, fail, fail, pass
