"""Web-server reconnaissance tools: nikto and whatweb."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_nikto, parse_whatweb


class NiktoScan(TargetTool):
    name = "nikto_scan"
    binary = "nikto"
    description = (
        "Scan a web server on an authorized target for known issues, dangerous files, "
        "and misconfigurations with nikto."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP or hostname."},
            "port": {"type": "string", "description": "Optional web port, defaults to 80."},
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = ["nikto", "-host", target, "-nointeractive", "-maxtime", str(max(30, timeout - 15))]
        port = str(args.get("port", "")).strip()
        if port.isdigit():
            cmd += ["-port", port]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-8000:],
            command=" ".join(cmd),
            findings=tuple(parse_nikto(output, target)),
        )


class WhatWebScan(TargetTool):
    name = "whatweb_scan"
    binary = "whatweb"
    description = (
        "Fingerprint web technologies (server, frameworks, CMS, versions) on an "
        "authorized target with whatweb."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP, hostname, or URL."},
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        url = target if "://" in target else f"http://{target}"
        cmd = ["whatweb", "--color=never", "--no-errors", url]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_whatweb(output, target)),
        )
