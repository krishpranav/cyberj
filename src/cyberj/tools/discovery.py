"""Web content/directory discovery using gobuster (or ffuf as a fallback)."""

from __future__ import annotations

from pathlib import Path
from shutil import which
from typing import Any, ClassVar

from cyberj.tools.base import TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_discovery

DEFAULT_WORDLIST = Path(__file__).resolve().parent.parent / "data" / "common-paths.txt"


class ContentDiscovery(TargetTool):
    name = "content_discovery"
    binary = "gobuster"
    description = (
        "Brute-force common web paths and directories on an authorized target to find "
        "hidden content. Uses gobuster, or ffuf if gobuster is absent."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP, hostname, or URL."},
            "wordlist": {"type": "string", "description": "Optional path to a wordlist file."},
        },
        "required": ["target"],
    }

    def available(self) -> bool:
        return which("gobuster") is not None or which("ffuf") is not None

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        url = target if "://" in target else f"http://{target}"
        wordlist = str(args.get("wordlist", "")).strip() or str(DEFAULT_WORDLIST)
        if not Path(wordlist).is_file():
            return ToolResult(
                self.name, ok=False, output=f"Wordlist not found: {wordlist}", skipped=True
            )
        if which("gobuster") is not None:
            cmd = ["gobuster", "dir", "-u", url, "-w", wordlist, "-q", "-t", "20", "--no-error"]
        else:
            cmd = ["ffuf", "-u", f"{url}/FUZZ", "-w", wordlist, "-s"]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_discovery(output, target)),
        )
