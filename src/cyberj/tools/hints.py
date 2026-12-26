"""Technique-hints tool backed by the offline knowledge base."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.knowledge.techniques import hints_for, known_services
from cyberj.scope import Scope
from cyberj.tools.base import BaseTool, ToolResult


class TechniqueHints(BaseTool):
    name = "technique_hints"
    binary = ""
    category = "recon"
    description = (
        "Look up suggested next-step techniques for a service (offline knowledge base). "
        "Use it to decide manual follow-ups for a discovered service, e.g. 'ftp' or 'smb'."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "service": {"type": "string", "description": "Service name, e.g. ftp, ssh, smb, http."}
        },
        "required": ["service"],
    }

    def available(self) -> bool:
        return True

    def run(self, args: dict[str, Any], scope: Scope, timeout: int) -> ToolResult:
        del scope, timeout
        service = str(args.get("service", "")).strip()
        hints = hints_for(service)
        if not hints:
            return ToolResult(
                self.name,
                ok=True,
                output=f"No hints for '{service}'. Known services: {', '.join(known_services())}.",
            )
        return ToolResult(self.name, ok=True, output="\n".join(f"- {h}" for h in hints))
