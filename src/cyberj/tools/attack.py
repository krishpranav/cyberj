"""Opt-in, scope-gated active attack tools for authorized CTF/pentest use.

These are excluded from the registry unless the session is started with --attack.
Every network tool still passes the mandatory authorization scope gate.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from cyberj.scope import Scope
from cyberj.tools.base import BaseTool, TargetTool, ToolResult, ran
from cyberj.tools.parsers import parse_exploit_mirror, parse_hydra, parse_sqlmap

_DATA = Path(__file__).resolve().parent.parent / "data"
DEFAULT_USERS = _DATA / "common-users.txt"
DEFAULT_PASSWORDS = _DATA / "common-passwords.txt"


class HydraBruteforce(TargetTool):
    name = "hydra_bruteforce"
    binary = "hydra"
    category = "attack"
    description = (
        "Brute-force login credentials for a service on an authorized target (opt-in). "
        "Stops on the first valid credential. Authorized CTF/pentest use only."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized IP or hostname."},
            "service": {
                "type": "string",
                "description": "Service: ssh, ftp, telnet, smb, mysql, postgres, rdp, or http-get.",
            },
            "userlist": {"type": "string", "description": "Optional path to a username wordlist."},
            "passlist": {"type": "string", "description": "Optional path to a password wordlist."},
        },
        "required": ["target", "service"],
    }

    _SERVICES: ClassVar[set[str]] = {
        "ssh",
        "ftp",
        "telnet",
        "smb",
        "mysql",
        "postgres",
        "rdp",
        "http-get",
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        service = str(args.get("service", "")).strip().lower()
        if service not in self._SERVICES:
            return ToolResult(
                self.name,
                ok=False,
                output=f"Unsupported service. Use one of: {', '.join(sorted(self._SERVICES))}.",
            )
        userlist = str(args.get("userlist", "")).strip() or str(DEFAULT_USERS)
        passlist = str(args.get("passlist", "")).strip() or str(DEFAULT_PASSWORDS)
        for path in (userlist, passlist):
            if not Path(path).is_file():
                return ToolResult(
                    self.name, ok=False, output=f"Wordlist not found: {path}", skipped=True
                )
        cmd = ["hydra", "-L", userlist, "-P", passlist, "-f", "-t", "4", f"{service}://{target}"]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-6000:],
            command=" ".join(cmd),
            findings=tuple(parse_hydra(output, target)),
        )


class SqlmapScan(TargetTool):
    name = "sqlmap_scan"
    binary = "sqlmap"
    category = "attack"
    description = (
        "Test a URL on an authorized target for SQL injection (opt-in, low detection level). "
        "Authorized CTF/pentest use only."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Authorized URL (or host) to test."},
            "data": {"type": "string", "description": "Optional POST body to test, e.g. 'id=1'."},
        },
        "required": ["target"],
    }

    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult:
        url = target if "://" in target else f"http://{target}"
        cmd = ["sqlmap", "-u", url, "--batch", "--level", "1", "--risk", "1"]
        data = str(args.get("data", "")).strip()
        if data:
            cmd += ["--data", data]
        output, code = self._run(cmd, timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-8000:],
            command=" ".join(cmd),
            findings=tuple(parse_sqlmap(output, target)),
        )


class ExploitFetch(BaseTool):
    name = "exploit_fetch"
    binary = "searchsploit"
    category = "attack"
    description = (
        "Retrieve a public exploit's source by Exploit-DB id for review (searchsploit -m). "
        "Opt-in; fetches code to the working directory, does not run it."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "edb_id": {"type": "string", "description": "Numeric Exploit-DB id, e.g. '50383'."}
        },
        "required": ["edb_id"],
    }

    def run(self, args: dict[str, Any], scope: Scope, timeout: int) -> ToolResult:
        del scope  # retrieval of a local DB entry is not a network action
        if not self.available():
            return ToolResult(
                self.name, ok=False, output="searchsploit is not installed; skipping.", skipped=True
            )
        edb_id = str(args.get("edb_id", "")).strip()
        if not edb_id.isdigit():
            return ToolResult(
                self.name, ok=False, output="Provide a numeric Exploit-DB id, e.g. 50383."
            )
        output, code = self._run(["searchsploit", "-m", edb_id], timeout)
        return ToolResult(
            self.name,
            ok=ran(code),
            output=output[-4000:],
            command=f"searchsploit -m {edb_id}",
            findings=tuple(parse_exploit_mirror(output, edb_id)),
        )
