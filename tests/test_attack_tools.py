import pytest

from cyberj.scope import Scope
from cyberj.tools.attack import ExploitFetch, HydraBruteforce, SqlmapScan
from cyberj.tools.preflight import build_registry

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


def test_attack_tools_excluded_unless_enabled():
    assert "hydra_bruteforce" not in build_registry().names()
    assert "hydra_bruteforce" in build_registry(attack=True).names()


def test_hydra_rejects_unknown_service(monkeypatch):
    tool = HydraBruteforce()
    monkeypatch.setattr(tool, "available", lambda: True)
    result = tool.run({"target": "10.0.0.5", "service": "bogus"}, SCOPE, 5)
    assert not result.ok


def test_hydra_exec(monkeypatch):
    tool = HydraBruteforce()
    rec = Rec("[22][ssh] host: 10.0.0.5   login: root   password: toor\n")
    monkeypatch.setattr(tool, "available", lambda: True)
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"target": "10.0.0.5", "service": "ssh"}, SCOPE, 5)
    assert rec.cmd[0] == "hydra" and result.findings


def test_hydra_out_of_scope(monkeypatch):
    tool = HydraBruteforce()
    monkeypatch.setattr(tool, "available", lambda: True)
    result = tool.run({"target": "8.8.8.8", "service": "ssh"}, SCOPE, 5)
    assert not result.ok and "scope" in result.output


def test_sqlmap_exec(monkeypatch):
    tool = SqlmapScan()
    rec = Rec("parameter is vulnerable\n")
    monkeypatch.setattr(tool, "available", lambda: True)
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"target": "http://10.0.0.5/?id=1", "data": "id=1"}, SCOPE, 5)
    assert rec.cmd[0] == "sqlmap" and "--data" in rec.cmd and result.findings


def test_exploit_fetch_numeric(monkeypatch):
    tool = ExploitFetch()
    rec = Rec("Copied to: /tmp/50383.sh\n")
    monkeypatch.setattr(tool, "available", lambda: True)
    monkeypatch.setattr(tool, "_run", rec)
    result = tool.run({"edb_id": "50383"}, SCOPE, 5)
    assert result.findings and rec.cmd[:2] == ["searchsploit", "-m"]


def test_exploit_fetch_rejects_nonnumeric(monkeypatch):
    tool = ExploitFetch()
    monkeypatch.setattr(tool, "available", lambda: True)
    assert not tool.run({"edb_id": "abc"}, SCOPE, 5).ok


def test_exploit_fetch_skips_missing(monkeypatch):
    tool = ExploitFetch()
    monkeypatch.setattr(tool, "available", lambda: False)
    assert tool.run({"edb_id": "1"}, SCOPE, 5).skipped
