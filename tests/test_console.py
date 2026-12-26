import io

import pytest
from rich.console import Console

from cyberj.config import Config
from cyberj.report.findings import Finding, Severity
from cyberj.report.render import Report
from cyberj.scope import Scope
from cyberj.tools.base import ToolResult
from cyberj.tools.preflight import build_registry, preflight
from cyberj.ui.console import ConsoleUI

pytestmark = pytest.mark.unit


def _ui():
    ui = ConsoleUI()
    ui.console = Console(file=io.StringIO(), width=100, force_terminal=False)
    return ui


def _text(ui):
    return ui.console.file.getvalue()


def test_welcome_and_report():
    ui = _ui()
    ui.welcome(Config(scope=Scope.from_targets(["10.0.0.1"]), targets=("10.0.0.1",)), "/tmp/x")
    report = Report(
        targets=("10.0.0.1",),
        findings=(
            Finding("10.0.0.1", "Open port 80", Severity.INFO, "nmap"),
            Finding("10.0.0.1", "RCE", Severity.CRITICAL, "nuclei", reference="CVE-1"),
        ),
        summary="done scanning",
    )
    ui.report(report)
    out = _text(ui)
    assert "Welcome to CyberJ" in out and "RCE" in out and "done scanning" in out


def test_report_no_findings():
    ui = _ui()
    ui.report(Report(targets=(), findings=(), summary="nothing found"))
    assert "nothing found" in _text(ui)


def test_tool_start():
    ui = _ui()
    ui.tool_start("nmap_scan", {"target": "10.0.0.1", "ports": ""})
    assert "nmap_scan" in _text(ui)


def test_tool_result_ok_with_findings():
    ui = _ui()
    ui.tool_result(
        ToolResult(
            "nmap_scan",
            ok=True,
            output="22/tcp open ssh",
            findings=(Finding("10.0.0.1", "x", Severity.INFO, "nmap"),),
        )
    )
    out = _text(ui)
    assert "1 finding" in out and "⎿" in out


def test_tool_result_skipped():
    ui = _ui()
    ui.tool_result(ToolResult("nuclei_scan", ok=False, output="not installed", skipped=True))
    assert "skipped" in _text(ui)


def test_tool_result_error_and_truncation():
    ui = _ui()
    ui.tool_result(ToolResult("nmap_scan", ok=False, output="boom failure"))
    ui.tool_result(
        ToolResult("nmap_scan", ok=True, output="\n".join(f"line{i}" for i in range(20)))
    )
    out = _text(ui)
    assert "error" in out and "more lines" in out


def test_help_and_messages():
    ui = _ui()
    ui.help()
    ui.info("hi-there")
    ui.error("boom")
    ui.clear()
    out = _text(ui)
    assert "/tools" in out and "boom" in out


def test_preflight():
    ui = _ui()
    ui.preflight(preflight(build_registry()))
    assert "nmap_scan" in _text(ui)


def test_status_contextmanager():
    ui = _ui()
    with ui.status("working"):
        pass


def test_assistant_blank_ignored_and_multiline():
    ui = _ui()
    ui.assistant("   ")
    ui.assistant("# Title\nbody line")
    assert "Title" in _text(ui)
