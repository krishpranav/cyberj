import pytest

from cyberj.report.findings import Severity
from cyberj.ui.theme import DEFAULT_THEME, get_theme, theme_names

pytestmark = pytest.mark.unit


def test_theme_names_include_matrix():
    assert "matrix" in theme_names()


def test_get_theme_default_fallback():
    assert get_theme("does-not-exist").name == DEFAULT_THEME
    assert get_theme(None).name == DEFAULT_THEME


def test_get_theme_known():
    assert get_theme("dracula").name == "dracula"


def test_severity_mapping():
    theme = get_theme("matrix")
    assert theme.severity(Severity.CRITICAL) == theme.critical
    assert theme.severity(Severity.INFO) == theme.info
