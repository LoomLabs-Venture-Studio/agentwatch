"""The package's lazy (PEP 562) exports keep the old `import agentwatch` API."""

import subprocess
import sys

import pytest


def _run(code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          timeout=60)


def test_submodules_are_attributes_after_plain_import():
    names = ["parser", "detectors", "health", "themes", "cc_stats", "discovery"]
    proc = _run("import agentwatch, types\n"
                f"for n in {names!r}:\n"
                "    assert isinstance(getattr(agentwatch, n), types.ModuleType), n\n"
                "assert agentwatch.parser.models.ActionBuffer is agentwatch.ActionBuffer\n")
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("name", ["nope", "_private", "__wrapped__"])
def test_unknown_names_raise_attribute_error(name):
    proc = _run(f"import agentwatch\nassert not hasattr(agentwatch, {name!r})\n"
                "import sys\nassert 'agentwatch.cli' not in sys.modules\n")
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("package", ["agentwatch", "agentwatch.parser"])
def test_every_public_name_resolves(package):
    """Sprint 49 Wave C: parser/__init__ is lazy too. Every name in __all__
    still resolves (getattr and `from ... import *`) in a fresh process."""
    proc = _run(f"import importlib\nm = importlib.import_module({package!r})\n"
                "missing = [n for n in m.__all__ if not hasattr(m, n)]\n"
                "assert not missing, missing\n"
                "assert set(m.__all__) <= set(dir(m))\n"
                f"ns = {{}}\nexec('from {package} import *', ns)\n"
                "assert set(m.__all__) <= set(ns), set(m.__all__) - set(ns)\n")
    assert proc.returncode == 0, proc.stderr


def test_parser_names_are_the_submodule_objects():
    proc = _run("import agentwatch.parser as p\n"
                "from agentwatch.parser import logs, models, watcher, cursor_source, aider\n"
                "from agentwatch import discovery, cursor_discovery\n"
                "assert p.ActionBuffer is models.ActionBuffer\n"
                "assert p.parse_file is logs.parse_file\n"
                "assert p.MultiLogWatcher is watcher.MultiLogWatcher\n"
                "assert p.open_readonly is cursor_source.open_readonly\n"
                "assert p.AiderSession is aider.AiderSession\n"
                "assert p.find_running_agents is discovery.find_running_agents\n"
                "assert p.find_cursor_agents is cursor_discovery.find_cursor_agents\n")
    assert proc.returncode == 0, proc.stderr


def test_parser_submodules_are_attributes_after_plain_import():
    names = ["logs", "models", "watcher", "aider", "codex", "cursor_source"]
    proc = _run("import agentwatch.parser, types\n"
                f"for n in {names!r}:\n"
                "    assert isinstance(getattr(agentwatch.parser, n), types.ModuleType), n\n"
                "assert not hasattr(agentwatch.parser, 'nope')\n")
    assert proc.returncode == 0, proc.stderr


def test_parser_models_import_skips_watchers():
    proc = _run("import sys, agentwatch.parser.logs, agentwatch.parser.models\n"
                "bad = [m for m in ('agentwatch.parser.watcher', 'agentwatch.parser.aider',\n"
                "       'agentwatch.parser.cursor_source', 'watchfiles', 'sqlite3')\n"
                "       if m in sys.modules]\n"
                "assert not bad, bad\n")
    assert proc.returncode == 0, proc.stderr
