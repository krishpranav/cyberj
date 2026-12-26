import pytest

from cyberj.scope import Scope
from cyberj.tools.discovery import ContentDiscovery
from cyberj.tools.exploitref import ExploitSearch
from cyberj.tools.portscan import NmapScan
from cyberj.tools.vulnscan import NucleiScan
from cyberj.tools.web import NiktoScan, WhatWebScan

pytestmark = pytest.mark.unit

SCOPE = Scope.from_targets(["10.0.0.5"])


class Rec:
    """A fake _run that records the command and returns canned output."""

    def __init__(self, output="", code=0):
        self.output = output
        self.code = code
        self.cmd: list[str] | None = None

    def __call__(self, cmd, timeout):
        self.cmd = cmd
        return self.output, self.code


def _patch(monkeypatch, tool, rec, available=True):
    monkeypatch.setattr(tool, "available", lambda: available)
    monkeypatch.setattr(tool, "_run", rec)


def test_nmap_execute_parses_ports(monkeypatch):
    tool = NmapScan()
    rec = Rec("22/tcp open ssh OpenSSH 8.9\n")
    _patch(monkeypatch, tool, rec)
    result = tool.run({"target": "10.0.0.5", "ports": "1-100"}, SCOPE, 5)
    assert result.ok and result.findings
    assert "-p" in rec.cmd and "1-100" in rec.cmd


def test_nmap_drops_invalid_portspec(monkeypatch):
    tool = NmapScan()
    rec = Rec("")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5", "ports": "bad-input;;"}, SCOPE, 5)
    assert "-p" not in rec.cmd


def test_nmap_aggressive_adds_nse(monkeypatch):
    tool = NmapScan(aggressive=True)
    rec = Rec("")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert "--script" in rec.cmd and "vuln" in rec.cmd


def test_nuclei_execute_with_severity(monkeypatch):
    tool = NucleiScan()
    rec = Rec('{"template-id":"x","info":{"name":"n","severity":"high"}}\n')
    _patch(monkeypatch, tool, rec)
    result = tool.run({"target": "10.0.0.5", "severity": "high,critical"}, SCOPE, 5)
    assert result.findings and "-severity" in rec.cmd


def test_nuclei_drops_bad_severity(monkeypatch):
    tool = NucleiScan()
    rec = Rec("")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5", "severity": "bogus"}, SCOPE, 5)
    assert "-severity" not in rec.cmd


def test_nikto_execute(monkeypatch):
    tool = NiktoScan()
    rec = Rec("+ /admin/: CVE-2000-0000\n")
    _patch(monkeypatch, tool, rec)
    result = tool.run({"target": "10.0.0.5", "port": "8080"}, SCOPE, 60)
    assert result.findings and "-port" in rec.cmd


def test_whatweb_builds_url(monkeypatch):
    tool = WhatWebScan()
    rec = Rec("http://10.0.0.5 [200] nginx\n")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert any("http://10.0.0.5" in part for part in rec.cmd)


def test_discovery_gobuster(monkeypatch):
    tool = ContentDiscovery()
    import cyberj.tools.discovery as module

    monkeypatch.setattr(module, "which", lambda n: "/bin/gobuster" if n == "gobuster" else None)
    rec = Rec("/admin (Status: 200)\n")
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert result.findings and rec.cmd[0] == "gobuster"


def test_discovery_ffuf_fallback(monkeypatch):
    tool = ContentDiscovery()
    import cyberj.tools.discovery as module

    monkeypatch.setattr(module, "which", lambda n: "/bin/ffuf" if n == "ffuf" else None)
    rec = Rec("admin\n")
    monkeypatch.setattr(tool, "_run", rec)
    tool.run({"target": "http://10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "ffuf"


def test_discovery_skips_missing_wordlist(monkeypatch, tmp_path):
    tool = ContentDiscovery()
    import cyberj.tools.discovery as module

    monkeypatch.setattr(module, "which", lambda n: "/bin/gobuster" if n == "gobuster" else None)
    result = tool.run({"target": "10.0.0.5", "wordlist": str(tmp_path / "none.txt")}, SCOPE, 5)
    assert result.skipped


def test_searchsploit_execute(monkeypatch):
    tool = ExploitSearch()
    rec = Rec(" Apache 2.4.49 Traversal | php/50383.sh\n")
    _patch(monkeypatch, tool, rec)
    result = tool.run({"query": "Apache 2.4.49"}, Scope.from_targets([]), 5)
    assert result.findings and rec.cmd[0] == "searchsploit"


def test_searchsploit_rejects_unsafe_query(monkeypatch):
    tool = ExploitSearch()
    monkeypatch.setattr(tool, "available", lambda: True)
    result = tool.run({"query": "bad;$(cmd)"}, Scope.from_targets([]), 5)
    assert not result.ok


def test_searchsploit_skips_when_missing(monkeypatch):
    tool = ExploitSearch()
    monkeypatch.setattr(tool, "available", lambda: False)
    result = tool.run({"query": "x"}, Scope.from_targets([]), 5)
    assert result.skipped


def test_base_run_executes_real_process():
    out, code = NmapScan()._run(["echo", "hello"], 5)
    assert "hello" in out and code == 0


def test_base_run_missing_binary():
    _out, code = NmapScan()._run(["definitely-not-a-real-binary-xyz"], 5)
    assert code == 127


def test_base_run_timeout():
    _out, code = NmapScan()._run(["sleep", "5"], 1)
    assert code == 124
