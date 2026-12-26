"""The tool-calling reconnaissance agent loop."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from cyberj.agent.prompts import build_system_prompt
from cyberj.config import Config
from cyberj.models.base import ChatModel, ToolCall
from cyberj.report.findings import Finding
from cyberj.report.render import Report
from cyberj.tools.base import ToolRegistry, ToolResult
from cyberj.ui.console import ConsoleUI


class Agent:
    """Drives the model/tool loop and collects findings into a Report."""

    def __init__(
        self,
        model: ChatModel,
        registry: ToolRegistry,
        config: Config,
        ui: ConsoleUI,
        confirm: Callable[[str], bool] | None = None,
    ) -> None:
        self.model = model
        self.registry = registry
        self.config = config
        self.ui = ui
        # Default denies: an exploit never fires without an explicit approver.
        self.confirm = confirm or (lambda _prompt: False)

    def _offensive(self) -> bool:
        return any(tool.category == "exploit" for tool in self.registry.all())

    def run(self, user_text: str) -> Report:
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": build_system_prompt(
                    self.config.targets, self.registry.names(), offensive=self._offensive()
                ),
            },
            {"role": "user", "content": user_text},
        ]
        findings: list[Finding] = []
        commands: list[str] = []
        summary = ""
        for _ in range(self.config.max_steps):
            with self.ui.status("Thinking"):
                response = self.model.chat(messages, self.registry.schemas())
            if not response.tool_calls:
                summary = response.content
                break
            if response.content:
                self.ui.assistant(response.content)
            messages.append(self._assistant_message(response.content, response.tool_calls))
            for call in response.tool_calls:
                result = self._dispatch(call)
                findings.extend(result.findings)
                if result.command:
                    commands.append(result.command)
                self.ui.tool_result(result)
                messages.append(
                    {
                        "role": "tool",
                        "name": call.name,
                        "content": result.output[:6000] or "(no output)",
                    }
                )
        else:
            summary = summary or "Reached the step limit; returning the findings gathered so far."
        return Report(
            targets=self.config.targets,
            findings=tuple(findings),
            summary=summary,
            commands=tuple(commands),
        )

    def _dispatch(self, call: ToolCall) -> ToolResult:
        tool = self.registry.get(call.name)
        if tool is None:
            return ToolResult(call.name, ok=False, output=f"Unknown tool: {call.name}")
        self.ui.tool_start(call.name, call.arguments)
        if tool.category == "exploit" and not self.confirm(_approval_prompt(call)):
            return ToolResult(
                call.name, ok=False, output="Operator declined this exploit; skipped."
            )
        with self.ui.status(f"Running {call.name}"):
            return tool.run(call.arguments, self.config.scope, self.config.tool_timeout)

    @staticmethod
    def _assistant_message(content: str, calls: tuple[ToolCall, ...]) -> dict[str, Any]:
        return {
            "role": "assistant",
            "content": content,
            "tool_calls": [{"function": {"name": c.name, "arguments": c.arguments}} for c in calls],
        }


def _approval_prompt(call: ToolCall) -> str:
    target = call.arguments.get("target", "?")
    detail = call.arguments.get("module") or call.arguments.get("service") or ""
    extra = f" [{detail}]" if detail else ""
    return f"Approve exploit {call.name}{extra} against {target}?"
