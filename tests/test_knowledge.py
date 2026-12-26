import pytest

from cyberj.knowledge.techniques import hints_for, known_services
from cyberj.scope import Scope
from cyberj.tools.hints import TechniqueHints

pytestmark = pytest.mark.unit


def test_hints_known():
    assert hints_for("ftp")


def test_hints_alias():
    assert hints_for("microsoft-ds") == hints_for("smb")


def test_hints_unknown():
    assert hints_for("nope") == []


def test_known_services():
    assert "http" in known_services()


def test_hints_tool_known():
    result = TechniqueHints().run({"service": "ftp"}, Scope.from_targets([]), 5)
    assert result.ok and "- " in result.output


def test_hints_tool_unknown():
    result = TechniqueHints().run({"service": "zzz"}, Scope.from_targets([]), 5)
    assert result.ok and "Known services" in result.output


def test_hints_tool_available():
    assert TechniqueHints().available()
