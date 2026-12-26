"""Attack-surface / misconfiguration analysis (the 'review-worthy' layer).

This is NOT zero-day detection: a zero-day is by definition unknown and has no
signature. This surfaces exposures, misconfigurations, and default logins that
warrant manual review, using nuclei's exposure templates.
"""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_nuclei_jsonl


class WeakSpotScan(TargetTool):
    name = "weakspot_scan"
    binary = "nuclei"
    category = "enum"
    description = (
        "Surface review-worthy weaknesses on an authorized target: exposed panels, "
        "misconfigurations, default logins, and information disclosure (nuclei exposure "
        "templates). Flags items for manual review; it does not confirm zero-days."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP, hostname, or URL."},
        },
        "required": ["target"],
    }

    _TAGS = "exposure,misconfig,default-login,exposed-panel,disclosure"

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = [
            "nuclei",
            "-target",
            target,
            "-tags",
            self._TAGS,
            "-jsonl",
            "-silent",
            "-disable-update-check",
            "-no-color",
        ]
        output, code = self._run(cmd, timeout)
        findings = parse_nuclei_jsonl(output, target, source="weakspots")
        summary = output.strip() or "No review-worthy weaknesses matched."
        return ToolResult(
            self.name,
            ok=ran(code),
            output=summary[-6000:],
            command=" ".join(cmd),
            findings=tuple(findings),
        )
