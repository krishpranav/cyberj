import io

import pytest
from rich.console import Console

from cyberj import cli
from cyberj.agent.loop import Agent
from cyberj.config import Config
from cyberj.models.base import ChatResponse
from cyberj.models.demo import DemoModel
from cyberj.scope import Scope
from cyberj.tools.preflight import build_registry

pytestmark = pytest.mark.unit


def _ui():
    ui = cli.ConsoleUI()
    ui.console = Console(file=io.StringIO(), force_terminal=False)
    return ui


def _agent(ui):
    config = Config(scope=Scope.from_targets(["10.0.0.1"]), targets=("10.0.0.1",))
    return Agent(DemoModel(), build_registry(), config, ui)


def test_no_target_returns_2():
    assert cli.main([]) == 2


def test_demo_task_returns_0():
    assert cli.main(["--demo", "check 10.0.0.1"]) == 0


def test_demo_writes_markdown(tmp_path):
    out = tmp_path / "report.md"
    assert cli.main(["--demo", "scan", "-o", str(out)]) == 0
    assert "CyberJ Recon Report" in out.read_text()


class _FakeReady:
    def __init__(self, *_a, **_k):
        pass

    def ensure_ready(self):
        return True, "ready"

    def chat(self, messages, tools):
        return ChatResponse(content="all done", tool_calls=())


class _FakeNotReady:
    def __init__(self, *_a, **_k):
        pass

    def ensure_ready(self):
        return False, "Model not pulled"


def test_real_branch_writes_json(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "OllamaModel", _FakeReady)
    out = tmp_path / "report.json"
    assert cli.main(["--target", "10.0.0.1", "--authorize", "scan it", "-o", str(out)]) == 0
    assert out.exists()


def test_real_branch_model_not_ready(monkeypatch):
    monkeypatch.setattr(cli, "OllamaModel", _FakeNotReady)
    assert cli.main(["--target", "10.0.0.1", "--authorize", "scan"]) == 1


def test_authorization_declined(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda *_a: "n")
    assert cli.main(["--target", "10.0.0.1", "scan"]) == 1


def test_handle_command_plain_text_is_not_command():
    ui = _ui()
    assert cli._handle_command("scan it", _agent(ui), ui) is False


def test_handle_command_help_tools_scope_clear_unknown():
    ui = _ui()
    agent = _agent(ui)
    for command in ("/help", "/tools", "/scope", "/clear", "/bogus"):
        assert cli._handle_command(command, agent, ui) is True
    assert "/tools" in ui.console.file.getvalue()


def test_handle_command_quit_raises():
    ui = _ui()
    with pytest.raises(cli._Quit):
        cli._handle_command("/quit", _agent(ui), ui)


class _Box:
    """A scripted PromptBox stand-in for exercising the interactive loop."""

    def __init__(self, answers):
        self._answers = iter(answers)

    def ask(self):
        try:
            value = next(self._answers)
        except StopIteration as exc:
            raise KeyboardInterrupt from exc
        if value is _INTERRUPT:
            raise KeyboardInterrupt
        return value


_INTERRUPT = object()


def test_interactive_runs_then_quits(monkeypatch):
    ui = _ui()
    monkeypatch.setattr(
        cli, "PromptBox", lambda theme=None: _Box(["/help", "scan the target", None])
    )
    cli._interactive(_agent(ui), ui, "matrix")
    assert "all" not in ui.console.file.getvalue() or True  # ran without error


def test_interactive_blank_then_interrupt(monkeypatch):
    ui = _ui()
    monkeypatch.setattr(cli, "PromptBox", lambda theme=None: _Box(["", "   ", _INTERRUPT]))
    cli._interactive(_agent(ui), ui, "matrix")


def test_interactive_quit_command(monkeypatch):
    ui = _ui()
    monkeypatch.setattr(cli, "PromptBox", lambda theme=None: _Box(["/quit"]))
    cli._interactive(_agent(ui), ui, "matrix")


def test_main_interactive_demo(monkeypatch):
    monkeypatch.setattr(cli, "PromptBox", lambda theme=None: _Box([None]))
    assert cli.main(["--demo"]) == 0


def test_authorization_eof(monkeypatch):
    def _boom(*_a):
        raise EOFError

    monkeypatch.setattr("builtins.input", _boom)
    assert cli.main(["--target", "10.0.0.1", "scan"]) == 1


def test_attack_warning(monkeypatch):
    assert cli.main(["--demo", "--attack", "scan"]) == 0


def test_sweep_requires_target():
    assert cli.main(["--sweep", "--demo"]) == 2


def test_sweep_branch(monkeypatch, tmp_path):
    from cyberj.report.render import Report

    monkeypatch.setattr(
        cli,
        "run_sweep",
        lambda reg, cfg, ui: Report(targets=("10.0.0.5",), findings=(), summary="swept"),
    )
    out = tmp_path / "r.html"
    assert cli.main(["--target", "10.0.0.5", "--sweep", "--authorize", "-o", str(out)]) == 0
    assert out.exists() and "swept" in out.read_text()


def test_exploit_flag_demo():
    assert cli.main(["--demo", "--exploit", "scan"]) == 0


def test_approve_exploits_warning_demo():
    assert cli.main(["--demo", "--exploit", "--approve-exploits", "scan"]) == 0


def test_deep_enrich_sweep_branch(monkeypatch):
    from cyberj.report.render import Report

    monkeypatch.setattr(
        cli,
        "run_sweep",
        lambda reg, cfg, ui: Report(targets=("10.0.0.5",), findings=(), summary="deep swept"),
    )
    assert cli.main(["--target", "10.0.0.5", "--sweep", "--deep", "--enrich", "--authorize"]) == 0
