"""Sprint 49: every compiled pattern the security scanners hold goes through
compile_linear. A plain `re.Pattern` at module or class level (or inside a
list/tuple there, or on a detector instance) in detectors/security/* or
parser/security_patterns fails this test, so a new regex added later cannot
skip the linear engine unnoticed.
"""

from __future__ import annotations

import importlib
import pkgutil
import re

import agentwatch.detectors.security as security_pkg
from agentwatch.detectors.registry import create_registry


def _modules():
    names = [f"{security_pkg.__name__}.{m.name}"
             for m in pkgutil.iter_modules(security_pkg.__path__)]
    names.append("agentwatch.parser.security_patterns")
    return [importlib.import_module(n) for n in names]


def _raw(value, depth=0):
    if isinstance(value, re.Pattern):
        return True
    if depth < 2 and isinstance(value, (list, tuple)):
        return any(_raw(v, depth + 1) for v in value)
    return False


def _scan(where, namespace, out):
    for name, value in namespace.items():
        if _raw(value):
            out.append(f"{where}.{name}")


def test_no_plain_re_patterns_in_security_scanners():
    found: list[str] = []
    for mod in _modules():
        _scan(mod.__name__, vars(mod), found)
        for name, value in vars(mod).items():
            if isinstance(value, type) and value.__module__ == mod.__name__:
                _scan(f"{mod.__name__}.{name}", vars(value), found)
    for det in create_registry(mode="security").security_detectors:
        _scan(type(det).__name__, vars(det), found)
    assert not found, found


def test_scan_sees_the_modules():
    names = {m.__name__.rsplit(".", 1)[-1] for m in _modules()}
    assert {"secret_scanner", "credentials", "privilege", "network", "injection",
            "supply_chain", "pii", "example_keys", "local_defaults",
            "security_patterns"} <= names
