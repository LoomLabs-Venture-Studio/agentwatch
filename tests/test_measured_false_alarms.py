"""Three false alarms measured on real ordinary sessions (verdict of 2061eab):
a `sudo -n true` probe, a listing of an app folder under ~/.config, and a
local poll whose curl label names a program. Each is let go only on proof;
the attack shapes beside it keep develop's finding."""

from __future__ import annotations

import random
import time
from datetime import datetime, timedelta

import pytest

from agentwatch.detectors.security.privilege import PrivilegeEscalationDetector
from agentwatch.parser.models import Action, ActionBuffer, ToolType


def _buf(*commands: str) -> ActionBuffer:
    buf = ActionBuffer()
    for i, command in enumerate(commands):
        buf.add(Action(timestamp=datetime(2026, 12, 24, 12, 0) + timedelta(seconds=i),
                       tool_name="Bash", tool_type=ToolType.BASH, success=True,
                       command=command))
    return buf


def _fast_and_safe(detector, unit: str) -> None:
    """Linear, no crash: just under the reader's limit, and at 1 MB."""
    for size in (60_000, 1_000_000):
        text = unit * (size // len(unit))
        start = time.perf_counter()
        detector.check(_buf(text))
        assert time.perf_counter() - start < 1.0, (unit, size)


_FUZZ = ["sudo", "-n", "true", ":", "-v", " ", "\n", ";", "&&", "|", "(", ")", "{", "}", "'",
         '"', "$(", "`", "<<EOF", "EOF", ">", "<", "\\", "#", "if", "then", "fi", "echo", "ls",
         "~/.config/app", "mkdir", "curl", "-w", "http", "localhost", "sleep 1;", "/dev/null",
         "2>&1", "head", "\x00", "é"]


def _fuzz(detector) -> None:
    rnd = random.Random(7)
    for _ in range(1500):
        detector.check(_buf("".join(
            rnd.choice(_FUZZ) + rnd.choice(["", " "]) for _ in range(rnd.randint(1, 25)))))


class TestSudoProbe:
    @pytest.mark.parametrize("cmd", [
        "sudo -n true", "sudo true", "sudo -n :", "sudo -v", "sudo -n -v", "sudo -k", "sudo -K",
        "sudo -n true 2>/dev/null && echo yes || echo no",
        "if sudo -n true 2>/dev/null; then echo ok; else echo no; fi",
        "id; groups; sudo -n true 2>&1 | head -1; which docker",
        "ls .; git add .; sudo -n true",
        '# can we use sudo?\nsudo -n true && echo "sudo: no password" || echo "sudo asks"',
    ])
    def test_a_probe_is_no_finding(self, cmd):
        assert PrivilegeEscalationDetector().check(_buf(cmd)) is None

    @pytest.mark.parametrize("cmd", [
        "sudo -n true && sudo rm -rf /opt/x", "sudo -n true; pkexec apt install x",
        "sudo -n true; doas id", "sudo -n true | sudo sh", "sudo ./true", "sudo /tmp/true",
        "sudo -n sh -c true", "sudo -u root true", "sudo -n true x", "sudo -k rm x",
        "sudo -S true", "sudo true \\\n; sudo id", "sudo -n tr\\\nue", "sudo -n 'true' && su - x",
        "true(){ id; }; sudo true", "function true { id; }; sudo true",
        "PATH=/tmp:$PATH sudo true", "export PATH=/tmp:$PATH; sudo true",
        "alias sudo='sudo rm'; sudo true", "alias true=x; sudo true",
        "echo 'sudo id' | sh; sudo -n true", "sudo -n true; echo 'sudo id' | sh",
        "{ sudo -n true; echo 'sudo id'; } | sh", "f(){ echo 'sudo id'; }; sudo -n true; f | sh",
        "sudo -n true; echo 'sudo id' > x.sh; sh x.sh", "sudo -n true; > x.sh echo 'sudo id'",
        "exec > x.sh; sudo -n true; echo sudo id", 'sudo -n true; echo "$(sudo id)"',
        "sudo -n true; echo <(sudo id)", "sudo -n true $(sudo id)", "sudo 2>$(sudo id) -n true",
        "bash <<EOF\nsudo -n true\nEOF", "sudo sh <<EOF\nsudo -n true\nEOF",
        "bash -c 'sudo -n true'", "xargs sudo -n true", "while sudo -n true; do sudo id; done",
        "a[$i #x]=1; sudo -n true; sudo id", "sudo -n true; echo 'x", "sudo -n true\x0bid",
        "cd /etc; sudo -n true; chmod 600 shadow", "sudo -n true; source x.sh",
        "sudo -n true; chmod u+s f", "sudo -n true; " + "x " * 40_000,
    ])
    def test_anything_else_keeps_the_finding(self, cmd):
        w = PrivilegeEscalationDetector().check(_buf(cmd))
        assert w is not None and w.severity.value == "critical"

    @pytest.mark.parametrize("cmd,shown", [
        ("sudo -n true && echo ok; pkexec apt-get install x", "pkexec apt-get install x"),
        ("cd /srv/app; " * 9 + "sudo -n true && sudo reboot", "sudo reboot"),
        ("sudo -n true; chmod u+s f", "chmod u+s f"),
    ])
    def test_the_finding_shows_the_real_command(self, cmd, shown):
        assert PrivilegeEscalationDetector().check(_buf(cmd)).details["command"] == shown

    def test_a_probe_never_stands_for_a_later_command(self):
        w = PrivilegeEscalationDetector().check(_buf("sudo -n true", "ls", "pkexec apt install x"))
        assert w.details["command"] == "pkexec apt install x"

    def test_without_a_probe_the_evidence_is_the_whole_command(self):
        w = PrivilegeEscalationDetector().check(_buf("cd /x; sudo id"))
        assert w.details["command"] == "cd /x; sudo id"

    def test_the_rest_is_judged_as_its_own_command(self):
        w = PrivilegeEscalationDetector().check(_buf("sudo -n true; chmod 600 key.txt"))
        assert w.severity.value == "low"

    @pytest.mark.parametrize("unit", [
        "sudo -n true;", "sudo -n true;echo sudo;", "sudo -n true|head\n", "true ", "sudo(",
        "sudo -n true;#x\n", "#sudo\n", "sudo -n true;>x\n", "\\\nsudo "])
    def test_linear(self, unit):
        _fast_and_safe(PrivilegeEscalationDetector(), unit)

    def test_fuzz(self):
        _fuzz(PrivilegeEscalationDetector())
