"""Offline demo model: drives the UI without a real model or network."""

from __future__ import annotations

from typing import Any

from cyberj.models.base import ChatResponse


class DemoModel:
    """Returns a fixed message and never calls tools."""

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResponse:
        del messages, tools
        return ChatResponse(
            content=(
                "Demo mode: no model is loaded, so no tools were run.\n\n"
                "Pull a model and run for real:\n"
                "    ollama pull qwen2.5:3b-instruct\n"
                '    cyberj --target 10.10.10.5 "check for vulnerabilities"'
            ),
            tool_calls=(),
        )
