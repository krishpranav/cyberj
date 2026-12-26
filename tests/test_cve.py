import json

import pytest

from cyberj.knowledge import cve as cvemod
from cyberj.knowledge.cve import CveRecord, extract_cves, lookup_cve_online, product_query
from cyberj.scope import Scope
from cyberj.tools.cve_lookup import CveLookup

pytestmark = pytest.mark.unit

SCOPE = Scope.from_targets([])


class Rec:
    def __init__(self, out="", code=0):
        self.out, self.code, self.cmd = out, code, None

    def __call__(self, cmd, timeout):
        self.cmd = cmd
        return self.out, self.code


class _Resp:
    def __init__(self, payload):
        self._p = payload

    def read(self):
        return self._p.encode()

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


_NVD = json.dumps(
    {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-41773",
                    "descriptions": [{"lang": "en", "value": "Path traversal"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
                }
            }
        ]
    }
)


def test_extract_cves_dedup_order():
    assert extract_cves("a CVE-2021-41773 b CVE-2021-41773 c cve-2019-0211") == [
        "CVE-2021-41773",
        "CVE-2019-0211",
    ]


def test_extract_cves_empty():
    assert extract_cves("") == []


def test_product_query_strips_parens_and_generic():
    assert product_query("http", "Apache httpd 2.4.66 ((Debian))") == "Apache 2.4.66"


def test_product_query_no_version():
    assert product_query("ssh", "OpenSSH") == "OpenSSH"


def test_product_query_fallback_service():
    assert product_query("ftp", "") == "ftp"


def test_lookup_cve_online_ok(monkeypatch):
    monkeypatch.setattr(cvemod.urllib.request, "urlopen", lambda *a, **k: _Resp(_NVD))
    records = lookup_cve_online("Apache", "2.4.49")
    assert records and records[0].cve_id == "CVE-2021-41773" and records[0].severity == "HIGH"


def test_lookup_cve_online_empty_keyword():
    assert lookup_cve_online("", "") == []


def test_lookup_cve_online_error(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("net down")

    monkeypatch.setattr(cvemod.urllib.request, "urlopen", boom)
    assert lookup_cve_online("x") == []


def test_cve_lookup_requires_product():
    assert not CveLookup().run({"product": ""}, SCOPE, 5).ok


def test_cve_lookup_offline(monkeypatch):
    monkeypatch.setattr("cyberj.tools.base.shutil.which", lambda _b: "/usr/bin/x")
    tool = CveLookup()
    rec = Rec("Apache 2.4.49 RCE CVE-2021-41773 | exploits/linux/x.rb\n")
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"product": "Apache", "version": "2.4.49"}, SCOPE, 5)
    assert result.ok and rec.cmd[0] == "searchsploit"
    assert any(f.reference == "CVE-2021-41773" for f in result.findings)


def test_cve_lookup_enrich(monkeypatch):
    monkeypatch.setattr("cyberj.tools.base.shutil.which", lambda _b: None)
    monkeypatch.setattr(
        "cyberj.tools.cve_lookup.lookup_cve_online",
        lambda *a, **k: [CveRecord("CVE-2021-41773", "high", "Path traversal")],
    )
    tool = CveLookup(enrich=True)
    assert tool.available()  # enrich alone makes it available
    result = tool.run({"product": "Apache", "version": "2.4.49"}, SCOPE, 5)
    assert result.ok and any(f.reference == "CVE-2021-41773" for f in result.findings)
