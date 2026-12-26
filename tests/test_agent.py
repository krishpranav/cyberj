from contextlib import nullcontext

import pytest

from cyberj.agent.loop import Agent
from cyberj.config import Config
from cyberj.models.base import ChatResponse, ToolCall
from cyberj.report.findings import Finding, Severity
from cyberj.scope import Scope
from cyberj.tools.base import BaseTool, ToolRegistry, ToolResult

pytestmark = pytest.mark.unit


class ScriptedModel:
    def __init__(self, responses):
        self._responses = list(responses)
        self._i = 0

    def chat(self, messages, tools):
        response = self._responses[min(self._i, len(self._responses) - 1)]
        self._i += 1
        return response


class NullUI:
    def status(self, *_a):
        return nullcontext()

    def assistant(self, *_a):
        pass

    def tool_start(self, *_a):
        pass

    def tool_result(self, *_a):
        pass

    def report(self, *_a):
        pass


class StubTool(BaseTool):
    name = "stub_tool"
    binary = "true"
    description = "stub"
    parameters = {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    }

    def run(self, args, scope, timeout):
        return ToolResult(
            self.name,
            ok=True,
            output="port 80 open",
            findings=(Finding("10.0.0.1", "Open port 80/tcp", Severity.INFO, "stub"),),
        )


def _config(max_steps=5):
    return Config(
        scope=Scope.from_targets(["10.0.0.1"]), targets=("10.0.0.1",), max_steps=max_steps
    )


def test_agent_collects_findings_and_finishes():
    model = ScriptedModel(
        [
            ChatResponse(
                content="scanning", tool_calls=(ToolCall("stub_tool", {"target": "10.0.0.1"}),)
            ),
            ChatResponse(content="Done. Found an open port.", tool_calls=()),
        ]
    )
    report = Agent(model, ToolRegistry([StubTool()]), _config(), NullUI()).run("scan it")
    assert any(f.title.startswith("Open port") for f in report.findings)
    assert "Done" in report.summary


def test_agent_stops_at_step_limit():
    model = ScriptedModel(
        [ChatResponse(content="again", tool_calls=(ToolCall("stub_tool", {"target": "10.0.0.1"}),))]
    )
    report = Agent(model, ToolRegistry([StubTool()]), _config(max_steps=2), NullUI()).run("loop")
    assert "step limit" in report.summary.lower()


def test_agent_handles_unknown_tool():
    model = ScriptedModel(
        [
            ChatResponse(content="", tool_calls=(ToolCall("nope", {"target": "10.0.0.1"}),)),
            ChatResponse(content="done", tool_calls=()),
        ]
    )
    report = Agent(model, ToolRegistry([StubTool()]), _config(), NullUI()).run("x")
    assert report.summary == "done"
