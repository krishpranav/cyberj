import json

import pytest

from cyberj.report.findings import Finding, Severity
from cyberj.report.render import Report

pytestmark = pytest.mark.unit


def _report():
    return Report(
        targets=("10.0.0.5",),
        findings=(Finding("10.0.0.5", "RCE", Severity.CRITICAL, "nuclei", reference="CVE-1"),),
        summary="s",
        commands=("nmap x", "nikto y"),
        next_steps=("[http] do X",),
    )


def test_html_contains_findings_and_steps():
    out = _report().to_html()
    assert "RCE" in out and "do X" in out and "<table" in out


def test_html_empty_findings():
    assert "No findings" in Report(targets=(), findings=()).to_html()


def test_markdown_includes_commands_and_steps():
    md = _report().to_markdown()
    assert "Commands run" in md and "nmap x" in md and "next steps" in md.lower()


def test_json_includes_commands_and_steps():
    data = json.loads(_report().to_json())
    assert data["commands"] == ["nmap x", "nikto y"]
    assert data["next_steps"] == ["[http] do X"]
