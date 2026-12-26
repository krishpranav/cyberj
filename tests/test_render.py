import json

import pytest

from cyberj.report.findings import Finding, Severity
from cyberj.report.render import Report

pytestmark = pytest.mark.unit


def _report():
    return Report(
        targets=("10.0.0.1",),
        findings=(
            Finding("10.0.0.1", "Critical RCE", Severity.CRITICAL, "nuclei", reference="CVE-1"),
            Finding("10.0.0.1", "Open port 22", Severity.INFO, "nmap"),
        ),
        summary="two findings",
    )


def test_markdown_contains_findings():
    md = _report().to_markdown()
    assert "Critical RCE" in md and "CVE-1" in md and "# CyberJ" in md


def test_json_counts_and_order():
    data = json.loads(_report().to_json())
    assert data["counts"]["Critical"] == 1
    assert data["findings"][0]["severity"] == "Critical"


def test_sorted_severe_first():
    assert _report().sorted_findings()[0].severity is Severity.CRITICAL
