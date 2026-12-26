import pytest

from cyberj.report.findings import Severity
from cyberj.tools.parsers import (
    parse_discovery,
    parse_dnsrecon,
    parse_enum4linux,
    parse_exploit_mirror,
    parse_ferox,
    parse_hydra,
    parse_smb,
    parse_sqlmap,
    parse_sslscan,
    parse_wpscan,
)

pytestmark = pytest.mark.unit


def test_parse_smb_shares_and_anon():
    out = "\tSharename       Type      Comment\n\t---------\n\tpublic          Disk\nAnonymous login successful\n"
    findings = parse_smb(out, "10.0.0.5")
    assert any("public" in f.title for f in findings)
    assert any(f.severity is Severity.MEDIUM for f in findings)


def test_parse_enum4linux_users_and_null():
    out = "user:[admin] rid:[0x1]\nuser:[bob]\n[+] null session works\n"
    findings = parse_enum4linux(out, "10.0.0.5")
    assert any("admin" in f.title for f in findings)
    assert any(f.severity is Severity.MEDIUM for f in findings)


def test_parse_dnsrecon():
    out = "[*] A host.lab 10.0.0.9\n[*] Zone transfer was a success!\n"
    findings = parse_dnsrecon(out, "lab")
    assert any(f.source == "dnsrecon" for f in findings)
    assert any(f.severity is Severity.HIGH for f in findings)


def test_parse_sslscan_weak():
    findings = parse_sslscan("SSLv3   enabled\nCertificate expired\n", "10.0.0.5")
    assert any(f.severity is Severity.HIGH for f in findings)
    assert any(f.severity is Severity.MEDIUM for f in findings)


def test_parse_wpscan():
    findings = parse_wpscan("[!] Title: Plugin XYZ < 1.2 - SQLi\n", "10.0.0.5")
    assert findings and findings[0].severity is Severity.MEDIUM


def test_parse_ferox():
    findings = parse_ferox("200      GET  http://10.0.0.5/admin\n", "10.0.0.5")
    assert findings and "/admin" in findings[0].title


def test_parse_hydra():
    findings = parse_hydra("[22][ssh] host: 10.0.0.5   login: root   password: toor\n", "10.0.0.5")
    assert findings and findings[0].severity is Severity.CRITICAL


def test_parse_sqlmap():
    assert parse_sqlmap("parameter 'id' is vulnerable", "10.0.0.5")
    assert parse_sqlmap("nothing here", "x") == []


def test_parse_exploit_mirror():
    findings = parse_exploit_mirror("  Exploit: X\n  Copied to: /tmp/50383.sh\n", "50383")
    assert findings and "/tmp/50383.sh" in findings[0].reference


def test_parse_discovery_strips_ansi():
    findings = parse_discovery("\x1b[2K/admin            (Status: 200)\n", "10.0.0.5")
    assert findings and findings[0].title == "Discovered path /admin"


def test_parse_ferox_strips_ansi():
    findings = parse_ferox("\x1b[2K200  GET  http://10.0.0.5/secret\n", "10.0.0.5")
    assert findings and findings[0].title == "Discovered path /secret"
