import pytest

from cyberj.report.findings import Severity
from cyberj.scope import Scope
from cyberj.tools.exploit import MsfExploit, MsfSearch
from cyberj.tools.parsers import parse_msf, parse_nmap
from cyberj.tools.weakspots import WeakSpotScan

pytestmark = pytest.mark.unit

SCOPE = Scope.from_targets(["10.0.0.5"])


class Rec:
    def __init__(self, out="", code=0):
        self.out, self.code, self.cmd = out, code, None

    def __call__(self, cmd, timeout):
        self.cmd = cmd
        return self.out, self.code


def test_weakspot_scan(monkeypatch):
    tool = WeakSpotScan()
    monkeypatch.setattr(tool, "available", lambda: True)
    rec = Rec(
        '{"info":{"name":"Exposed panel","severity":"medium"},"matched-at":"http://10.0.0.5/admin"}\n'
    )
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "nuclei" and "-tags" in rec.cmd
    assert result.findings and result.findings[0].source == "weakspots"


def test_msf_search_skips_when_missing(monkeypatch):
    tool = MsfSearch()
    monkeypatch.setattr(tool, "available", lambda: False)
    assert tool.run({"term": "vsftpd"}, SCOPE, 5).skipped


def test_msf_search_validates(monkeypatch):
    tool = MsfSearch()
    monkeypatch.setattr(tool, "available", lambda: True)
    assert not tool.run({"term": "bad; rm -rf /"}, SCOPE, 5).ok


def test_msf_search_exec(monkeypatch):
    tool = MsfSearch()
    monkeypatch.setattr(tool, "available", lambda: True)
    rec = Rec("Matching Modules\nexploit/unix/ftp/vsftpd_234_backdoor\n")
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"term": "vsftpd 2.3.4"}, SCOPE, 5)
    assert result.ok and rec.cmd[0] == "msfconsole" and "search" in rec.cmd[-1]


def test_msf_exploit_invalid_module(monkeypatch):
    tool = MsfExploit()
    monkeypatch.setattr(tool, "available", lambda: True)
    assert not tool.run({"target": "10.0.0.5", "module": "bad module!"}, SCOPE, 5).ok


def test_msf_exploit_invalid_option(monkeypatch):
    tool = MsfExploit()
    monkeypatch.setattr(tool, "available", lambda: True)
    bad = {"target": "10.0.0.5", "module": "exploit/x", "lhost": "bad host!!"}
    assert not tool.run(bad, SCOPE, 5).ok


def test_msf_exploit_out_of_scope(monkeypatch):
    tool = MsfExploit()
    monkeypatch.setattr(tool, "available", lambda: True)
    result = tool.run({"target": "8.8.8.8", "module": "exploit/x"}, SCOPE, 5)
    assert not result.ok and "scope" in result.output


def test_msf_exploit_session(monkeypatch):
    tool = MsfExploit()
    monkeypatch.setattr(tool, "available", lambda: True)
    rec = Rec("[*] Meterpreter session 1 opened (10.0.0.1 -> 10.0.0.5)\n")
    monkeypatch.setattr(tool, "_run", rec)
    args = {
        "target": "10.0.0.5",
        "module": "exploit/unix/ftp/vsftpd_234_backdoor",
        "lhost": "10.0.0.1",
        "lport": "4444",
        "rport": "21",
    }
    result = tool.run(args, SCOPE, 5)
    assert rec.cmd[0] == "msfconsole" and "LHOST" in rec.cmd[-1]
    assert result.findings and result.findings[0].severity is Severity.CRITICAL


def test_parse_msf_no_session():
    findings = parse_msf("Exploit completed, but no session was created.", "10.0.0.5")
    assert findings and findings[0].severity is Severity.INFO


def test_parse_msf_nothing():
    assert parse_msf("ordinary output", "x") == []


def test_parse_nmap_cpe_and_os():
    out = "80/tcp open http\ncpe:/a:apache:http_server:2.4.66\nRunning: Linux 5.X\n"
    findings = parse_nmap(out, "10.0.0.5")
    assert any(f.title.startswith("CPE ") for f in findings)
    assert any(f.title.startswith("Running:") for f in findings)
