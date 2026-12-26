import pytest

from cyberj.scope import Scope
from cyberj.tools.enum_dns import DnsEnum
from cyberj.tools.enum_smb import Enum4linux, SmbShares
from cyberj.tools.enum_tls import SslScan
from cyberj.tools.enum_web import FeroxbusterScan, WpScan

pytestmark = pytest.mark.unit

SCOPE = Scope.from_targets(["10.0.0.5"])


class Rec:
    def __init__(self, out="", code=0):
        self.out = out
        self.code = code
        self.cmd = None

    def __call__(self, cmd, timeout):
        self.cmd = cmd
        return self.out, self.code


def _patch(monkeypatch, tool, rec):
    monkeypatch.setattr(tool, "available", lambda: True)
    monkeypatch.setattr(tool, "_run", rec)


def test_smb_shares(monkeypatch):
    tool = SmbShares()
    rec = Rec("\tSharename Type\n\tpublic Disk\n")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "smbclient"


def test_enum4linux(monkeypatch):
    tool = Enum4linux()
    rec = Rec("user:[admin]\n")
    _patch(monkeypatch, tool, rec)
    result = tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "enum4linux" and result.findings


def test_dns_enum(monkeypatch):
    tool = DnsEnum()
    rec = Rec("[*] A x 1.2.3.4\n")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "dnsrecon"


def test_sslscan_custom_and_default_port(monkeypatch):
    tool = SslScan()
    rec = Rec("SSLv3 enabled\n")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5", "port": "8443"}, SCOPE, 5)
    assert "10.0.0.5:8443" in rec.cmd
    tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert "10.0.0.5:443" in rec.cmd


def test_wpscan(monkeypatch):
    tool = WpScan()
    rec = Rec("[!] Title: x\n")
    _patch(monkeypatch, tool, rec)
    tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "wpscan"


def test_ferox_default_wordlist(monkeypatch):
    tool = FeroxbusterScan()
    rec = Rec("200 GET http://10.0.0.5/admin\n")
    _patch(monkeypatch, tool, rec)
    result = tool.run({"target": "10.0.0.5"}, SCOPE, 5)
    assert rec.cmd[0] == "feroxbuster" and result.findings


def test_ferox_missing_wordlist(monkeypatch, tmp_path):
    tool = FeroxbusterScan()
    monkeypatch.setattr(tool, "available", lambda: True)
    result = tool.run({"target": "10.0.0.5", "wordlist": str(tmp_path / "no.txt")}, SCOPE, 5)
    assert result.skipped
