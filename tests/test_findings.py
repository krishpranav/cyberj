import pytest

from cyberj.report.findings import Severity

pytestmark = pytest.mark.unit


def test_parse_known_severity():
    assert Severity.parse("HIGH") is Severity.HIGH
    assert Severity.parse("critical") is Severity.CRITICAL


def test_parse_unknown_defaults_to_info():
    assert Severity.parse("weird") is Severity.INFO
    assert Severity.parse("") is Severity.INFO


def test_ordering():
    assert Severity.CRITICAL > Severity.HIGH > Severity.LOW > Severity.INFO


def test_label():
    assert Severity.MEDIUM.label == "Medium"
