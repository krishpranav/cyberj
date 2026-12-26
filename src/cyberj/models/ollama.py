"""Ollama-backed chat model with tool-calling."""

from __future__ import annotations

import json
from typing import Any

from cyberj.models.base import ChatResponse, ToolCall


def _model_names(listing: Any) -> set[str]:
    """Extract model names from an Ollama list() result across client versions."""
    models = getattr(listing, "models", None)
    if models is None and isinstance(listing, dict):
        models = listing.get("models", [])
    names: set[str] = set()
    for entry in models or []:
        name = getattr(entry, "model", None)
        if name is None and isinstance(entry, dict):
            name = entry.get("model") or entry.get("name")
        if name:
            names.add(str(name))
    return names


class OllamaModel:
    """Talks to a local Ollama server via the official client."""

    def __init__(self, model: str, host: str = "http://127.0.0.1:11434") -> None:
        import ollama

        self._model = model
        self._client = ollama.Client(host=host)

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ChatResponse:
        response = self._client.chat(model=self._model, messages=messages, tools=tools or None)
        message = response.message
        calls: list[ToolCall] = []
        for tc in message.tool_calls or []:
            arguments = tc.function.arguments
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    arguments = {}
            calls.append(ToolCall(name=tc.function.name, arguments=dict(arguments or {})))
        return ChatResponse(content=message.content or "", tool_calls=tuple(calls))

    def ensure_ready(self) -> tuple[bool, str]:
        """Verify the server is reachable and the configured model is pulled."""
        try:
            names = _model_names(self._client.list())
        except Exception as exc:  # noqa: BLE001 - report any connection failure
            return False, f"Cannot reach Ollama: {exc}"
        base = self._model.split(":")[0]
        if self._model in names or any(n.split(":")[0] == base for n in names):
            return True, "ready"
        return False, f"Model '{self._model}' is not pulled. Run: ollama pull {self._model}"
