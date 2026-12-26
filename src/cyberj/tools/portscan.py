"""nmap port/service discovery tool."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, is_valid_portspec, ran
from cyberj.tools.parsers import parse_nmap


class NmapScan(TargetTool):
    name = "nmap_scan"
    binary = "nmap"
    description = (
        "Discover open TCP ports, services, and version banners on an authorized "
        "target using nmap. Run this first to map the attack surface."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP or hostname."},
            "ports": {
                "type": "string",
                "description": "Optional nmap port spec, e.g. '1-1000' or '22,80,443'.",
            },
        },
        "required": ["target"],
    }

    def __init__(self, aggressive: bool = False, deep: bool = False) -> None:
        self._aggressive = aggressive
        self._deep = deep

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = ["nmap", "-sV", "-Pn", "-T4"]
        ports = str(args.get("ports", "")).strip()
        if ports == "-":
            cmd.append("-p-")
        elif ports and is_valid_portspec(ports):
            cmd += ["-p", ports]
        if self._deep:
            cmd += ["-sC"]
        if self._aggressive:
            cmd += ["--script", "vuln"]
        cmd.append(target)
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-8000:],
            command=" ".join(cmd),
            findings=tuple(parse_nmap(output, target)),
        )
