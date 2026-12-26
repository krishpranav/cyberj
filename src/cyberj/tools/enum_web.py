"""WordPress and high-speed content-discovery web tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.discovery import DEFAULT_WORDLIST
from cyberj.tools.parsers import parse_ferox, parse_wpscan


def _as_url(target: str) -> str:
    return target if "://" in target else f"http://{target}"


class WpScan(TargetTool):
    name = "wpscan"
    binary = "wpscan"
    category = "enum"
    description = "Scan a WordPress site on an authorized target for version, plugins, and vulns."
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP, hostname, or URL."}
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        cmd = [
            "wpscan",
            "--url",
            _as_url(target),
            "--no-update",
            "--random-user-agent",
            "--no-banner",
        ]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-8000:],
            command=" ".join(cmd),
            findings=tuple(parse_wpscan(output, target)),
        )


class FeroxbusterScan(TargetTool):
    name = "feroxbuster"
    binary = "feroxbuster"
    category = "enum"
    description = "Fast recursive web content/directory discovery on an authorized target."
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP, hostname, or URL."},
            "wordlist": {"type": "string", "description": "Optional path to a wordlist file."},
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        wordlist = str(args.get("wordlist", "")).strip() or str(DEFAULT_WORDLIST)
        if not Path(wordlist).is_file():
            return ToolResult(
                self.name, ok=False, output=f"Wordlist not found: {wordlist}", skipped=True
            )
        cmd = ["feroxbuster", "-u", _as_url(target), "-w", wordlist, "-q", "--no-state"]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_ferox(output, target)),
        )
