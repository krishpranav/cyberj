import pytest

from cyberj.ui.console import ConsoleUI

pytestmark = pytest.mark.unit


def test_confirm_yes(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda: "y")
    assert ConsoleUI().confirm("go?") is True


def test_confirm_no(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda: "n")
    assert ConsoleUI().confirm("go?") is False


def test_confirm_eof(monkeypatch):
    def boom():
        raise EOFError

    monkeypatch.setattr("builtins.input", boom)
    assert ConsoleUI().confirm("go?") is False
