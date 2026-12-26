from contextlib import nullcontext

import pytest

from cyberj.agent.sweep import run_sweep
from cyberj.config import Config
from cyberj.report.findings import Finding, Severity
from cyberj.scope import Scope
from cyberj.tools.base import BaseTool, ToolRegistry, ToolResult

pytestmark = pytest.mark.unit


class NullUI:
    def status(self, *_a):
        return nullcontext()

    def tool_start(self, *_a):
        pass

    def tool_result(self, *_a):
        pass


class FakeNmap(BaseTool):
    name = "nmap_scan"
    binary = "nmap"

    def run(self, args, scope, timeout):
        return ToolResult(
            self.name,
            ok=True,
            output="...",
            command="nmap x",
            findings=(Finding(args["target"], "Open port 80/tcp (http)", Severity.INFO, "nmap"),),
        )


class FakeNikto(BaseTool):
    name = "nikto_scan"
    binary = "nikto"

    def run(self, args, scope, timeout):
        return ToolResult(
            self.name,
            ok=True,
            output="web",
            command="nikto x",
            findings=(Finding(args["target"], "web issue", Severity.LOW, "nikto"),),
        )


def test_run_sweep_pipeline():
    registry = ToolRegistry([FakeNmap(), FakeNikto()])
    config = Config(scope=Scope.from_targets(["10.0.0.5"]), targets=("10.0.0.5",))
    report = run_sweep(registry, config, NullUI())
    assert any(f.source == "nmap" for f in report.findings)
    assert any(f.source == "nikto" for f in report.findings)
    assert report.commands
    assert report.next_steps


def test_run_sweep_no_findings():
    registry = ToolRegistry([])
    config = Config(scope=Scope.from_targets(["10.0.0.5"]), targets=("10.0.0.5",))
    report = run_sweep(registry, config, NullUI())
    assert "No findings" in report.summary


class FakeNmapVer(BaseTool):
    name = "nmap_scan"
    binary = "nmap"

    def run(self, args, scope, timeout):
        return ToolResult(
            self.name,
            ok=True,
            output="x",
            command="nmap",
            findings=(
                Finding(
                    args["target"],
                    "Open port 80/tcp (http)",
                    Severity.INFO,
                    "nmap",
                    detail="Apache httpd 2.4.66",
                ),
            ),
        )


class FakeCve(BaseTool):
    name = "cve_lookup"
    binary = "searchsploit"

    def __init__(self):
        self.calls = []

    def run(self, args, scope, timeout):
        self.calls.append(args)
        return ToolResult(
            self.name,
            ok=True,
            output="cve",
            command="searchsploit",
            findings=(
                Finding(args.get("product", "p"), "Public exploit X", Severity.HIGH, "cve_lookup"),
            ),
        )


class FakeWeak(BaseTool):
    name = "weakspot_scan"
    binary = "nuclei"

    def __init__(self):
        self.ran = False

    def run(self, args, scope, timeout):
        self.ran = True
        return ToolResult(
            self.name,
            ok=True,
            output="w",
            command="nuclei",
            findings=(Finding(args["target"], "exposed", Severity.MEDIUM, "weakspots"),),
        )


def test_run_sweep_deep_runs_cve_and_weakspot():
    cve, weak = FakeCve(), FakeWeak()
    registry = ToolRegistry([FakeNmapVer(), cve, weak])
    config = Config(scope=Scope.from_targets(["10.0.0.5"]), targets=("10.0.0.5",), deep=True)
    report = run_sweep(registry, config, NullUI())
    assert cve.calls and cve.calls[0]["product"] == "Apache 2.4.66"
    assert weak.ran
    assert any(f.source == "cve_lookup" for f in report.findings)
    assert any(f.source == "weakspots" for f in report.findings)


def test_run_sweep_shallow_skips_cve_and_weakspot():
    cve, weak = FakeCve(), FakeWeak()
    registry = ToolRegistry([FakeNmapVer(), cve, weak])
    config = Config(scope=Scope.from_targets(["10.0.0.5"]), targets=("10.0.0.5",), deep=False)
    run_sweep(registry, config, NullUI())
    assert not cve.calls and not weak.ran
