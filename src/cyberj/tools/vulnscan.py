"""nuclei template-based vulnerability scanner (the primary detector)."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_nuclei_jsonl

_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class NucleiScan(TargetTool):
    name = "nuclei_scan"
    binary = "nuclei"
    description = (
        "Scan an authorized target for known CVEs and misconfigurations using the "
        "nuclei template library. This is the primary vulnerability detector."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP, hostname, or URL."},
            "severity": {
                "type": "string",
                "description": "Optional comma list filter: info,low,medium,high,critical.",
            },
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = [
            "nuclei",
            "-target",
            target,
            "-jsonl",
            "-silent",
            "-disable-update-check",
            "-no-color",
        ]
        severity = str(args.get("severity", "")).strip().lower()
        if severity and all(p in _SEVERITIES for p in severity.split(",")):
            cmd += ["-severity", severity]
        output, code = self._run(cmd, timeout)
        findings = parse_nuclei_jsonl(output, target)
        summary = output.strip() or "nuclei completed with no template matches."
        return ToolResult(
            self.name,
            ok=ran(code),
            output=summary[-8000:],
            command=" ".join(cmd),
            findings=tuple(findings),
        )
