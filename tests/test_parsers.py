import pytest

from cyberj.report.findings import Severity
from cyberj.tools.parsers import (
    parse_discovery,
    parse_nikto,
    parse_nmap,
    parse_nuclei_jsonl,
    parse_searchsploit,
    parse_whatweb,
)

pytestmark = pytest.mark.unit

NMAP = """Starting Nmap
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.9p1
80/tcp   open  http    nginx 1.18.0
443/tcp  closed https
"""


def test_parse_nmap_open_ports_only():
    findings = parse_nmap(NMAP, "10.0.0.5")
    titles = [f.title for f in findings]
    assert any("22/tcp" in t for t in titles)
    assert any("80/tcp" in t for t in titles)
    assert not any("443" in t for t in titles)
    assert all(f.severity is Severity.INFO for f in findings)


def test_parse_nmap_vulnerable_line():
    findings = parse_nmap(NMAP + "|_  VULNERABLE: nasty CVE-2020-0001\n", "10.0.0.5")
    assert any(f.severity is Severity.HIGH for f in findings)


def test_parse_nuclei_jsonl():
    line = (
        '{"template-id":"CVE-2021-1","info":{"name":"Bad thing","severity":"critical",'
        '"reference":["http://ref"]},"matched-at":"http://10.0.0.5"}'
    )
    findings = parse_nuclei_jsonl(line, "10.0.0.5")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].reference == "http://ref"


def test_parse_nuclei_ignores_non_json():
    assert parse_nuclei_jsonl("not json\n\n", "x") == []


def test_parse_nikto_flags_risky_lines():
    out = "+ Target IP: 10.0.0.5\n+ Server: nginx\n+ /admin/: indexing found. CVE-2000-0000\n"
    findings = parse_nikto(out, "10.0.0.5")
    assert any("admin" in f.title for f in findings)
    assert any(f.severity is Severity.LOW for f in findings)


def test_parse_whatweb_single_finding():
    findings = parse_whatweb("http://10.0.0.5 [200 OK] nginx[1.18.0]\n", "10.0.0.5")
    assert len(findings) == 1 and findings[0].source == "whatweb"


def test_parse_searchsploit():
    out = (
        " Exploit Title | Path\n"
        "-------------- | ----\n"
        " Apache 2.4.49 Path Traversal | php/webapps/50383.sh\n"
    )
    findings = parse_searchsploit(out, "Apache 2.4.49")
    assert any("Traversal" in f.title for f in findings)


def test_parse_discovery():
    findings = parse_discovery("/admin (Status: 200)\n/login (Status: 301)\n", "10.0.0.5")
    assert len(findings) == 2
    assert all(f.source == "content_discovery" for f in findings)
