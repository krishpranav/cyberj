"""Chat-model abstraction with tool-calling support."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolCall:
    """A model's request to invoke a tool with arguments."""

    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ChatResponse:
    """One assistant turn: free text plus any tool calls it requested."""

    content: str
    tool_calls: tuple[ToolCall, ...] = ()


class ChatModel(Protocol):
    """A model that accepts chat messages and may return tool calls."""

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResponse: ...
