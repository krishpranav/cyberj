"""SMB enumeration tools."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_enum4linux, parse_smb


class SmbShares(TargetTool):
    name = "smb_shares"
    binary = "smbclient"
    category = "enum"
    description = "List SMB shares on an authorized target via a null session (smbclient -L -N)."
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"target": {"type": "string", "description": "Authorized IP or hostname."}},
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = ["smbclient", "-L", target, "-N"]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_smb(output, target)),
        )


class Enum4linux(TargetTool):
    name = "enum4linux"
    binary = "enum4linux"
    category = "enum"
    description = (
        "Enumerate SMB users, shares, and policies on an authorized target (enum4linux -a)."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"target": {"type": "string", "description": "Authorized IP or hostname."}},
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = ["enum4linux", "-a", target]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-8000:],
            command=" ".join(cmd),
            findings=tuple(parse_enum4linux(output, target)),
        )
