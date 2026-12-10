"""pytest plugin: run with RE2 unavailable, as on a platform without the
`re2` extra. Used by test_regex_fallback_suite.py (`-p no_re2_plugin`)."""

from agentwatch import _regex


def pytest_configure(config):
    _regex._import_re2 = lambda: None
    _regex._reset()


def pytest_terminal_summary(terminalreporter):
    # Proof for the caller that RE2 stayed off for the whole session.
    engine = _regex.compile_linear("ab+").engine
    terminalreporter.write_line(f"no_re2_plugin: engine={engine}")
