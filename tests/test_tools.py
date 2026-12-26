import pytest

from cyberj.scope import Scope
from cyberj.tools.base import TargetTool, ToolResult

pytestmark = pytest.mark.unit


class FakeTool(TargetTool):
    name = "fake"
    binary = "true"  # exists on POSIX systems
    description = "fake"
    parameters = {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    }

    def _execute(self, target, args, timeout):
        return ToolResult(self.name, ok=True, output=f"ran on {target}")


def test_refuses_out_of_scope():
    result = FakeTool().run({"target": "10.0.0.9"}, Scope.from_targets(["10.0.0.1"]), 5)
    assert not result.ok
    assert "outside the authorized scope" in result.output


def test_runs_in_scope():
    result = FakeTool().run({"target": "10.0.0.1"}, Scope.from_targets(["10.0.0.1"]), 5)
    assert result.ok and "ran on 10.0.0.1" in result.output


def test_missing_binary_skips(monkeypatch):
    tool = FakeTool()
    monkeypatch.setattr(type(tool), "binary", "definitely-not-a-real-binary-xyz")
    result = tool.run({"target": "10.0.0.1"}, Scope.from_targets(["10.0.0.1"]), 5)
    assert result.skipped


def test_missing_target():
    result = FakeTool().run({}, Scope.from_targets(["10.0.0.1"]), 5)
    assert not result.ok and "Missing" in result.output


def test_invalid_target_rejected_before_scope():
    result = FakeTool().run({"target": "bad host!!"}, Scope.from_targets(["bad host!!"]), 5)
    assert not result.ok and "Invalid target" in result.output
