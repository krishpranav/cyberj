"""DNS enumeration tool."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_dnsrecon


class DnsEnum(TargetTool):
    name = "dns_enum"
    binary = "dnsrecon"
    category = "enum"
    description = "Enumerate DNS records and test zone transfer on an authorized domain (dnsrecon)."
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"target": {"type": "string", "description": "Authorized domain or IP."}},
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = ["dnsrecon", "-d", target]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_dnsrecon(output, target)),
        )
