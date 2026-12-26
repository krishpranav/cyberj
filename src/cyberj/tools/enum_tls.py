"""TLS/SSL configuration scanner."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_sslscan


class SslScan(TargetTool):
    name = "sslscan"
    binary = "sslscan"
    category = "enum"
    description = "Check TLS protocols, ciphers, and certificate issues on an authorized target."
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP or hostname."},
            "port": {"type": "string", "description": "Optional TLS port, defaults to 443."},
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        port = str(args.get("port", "")).strip()
        port = port if port.isdigit() else "443"
        cmd = ["sslscan", "--no-colour", f"{target}:{port}"]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_sslscan(output, target)),
        )
