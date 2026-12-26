"""Correlate a discovered service/version with public exploits and CVEs."""

from __future__ import annotations

from typing import Any, ClassVar

from cyberj.knowledge.cve import extract_cves, lookup_cve_online
from cyberj.report.findings import Finding, Severity
from cyberj.scope import Scope
from cyberj.tools.base import BaseTool, ToolResult
from cyberj.tools.parsers import parse_searchsploit


class CveLookup(BaseTool):
    name = "cve_lookup"
    binary = "searchsploit"
    category = "recon"
    description = (
        "Correlate a software product and version with known public exploits "
        "(Exploit-DB) and CVE identifiers. Use after nmap reveals a service version, "
        "e.g. product 'Apache', version '2.4.49'."
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "product": {
                "type": "string",
                "description": "Software name, e.g. 'Apache' or 'vsftpd'.",
            },
            "version": {"type": "string", "description": "Version string, e.g. '2.4.49'."},
        },
        "required": ["product"],
    }

    def __init__(self, enrich: bool = False) -> None:
        self._enrich = enrich

    def available(self) -> bool:
        # Online enrichment needs only the network; offline needs searchsploit.
        return self._enrich or super().available()

    def run(self, args: dict[str, Any], scope: Scope, timeout: int) -> ToolResult:
        del scope  # a DB lookup / keyword query is not an action against the target
        product = str(args.get("product", "")).strip()
        version = str(args.get("version", "")).strip()
        if not product:
            return ToolResult(self.name, ok=False, output="Provide a 'product' name.")
        findings: list[Finding] = []
        lines: list[str] = []
        command = ""
        if super().available():
            query = f"{product} {version}".strip()
            output, _ = self._run(["searchsploit", "--disable-colour", *query.split()], timeout)
            command = f"searchsploit {query}"
            exploits = parse_searchsploit(output, query)
            for exploit in exploits:
                cves = extract_cves(exploit.title)
                findings.append(
                    Finding(
                        product,
                        f"Public exploit: {exploit.title}"[:160],
                        Severity.HIGH,
                        "cve_lookup",
                        detail=exploit.detail,
                        reference=cves[0] if cves else exploit.reference,
                    )
                )
            lines.append(f"{len(exploits)} public exploit(s) via searchsploit.")
        if self._enrich:
            records = lookup_cve_online(product, version, timeout)
            for record in records:
                findings.append(
                    Finding(
                        product,
                        f"{record.cve_id}: {record.summary}"[:160],
                        Severity.parse(record.severity),
                        "cve_lookup",
                        reference=record.cve_id,
                    )
                )
            lines.append(f"online CVE enrichment: {len(records)} record(s).")
        return ToolResult(
            self.name,
            ok=True,
            output="\n".join(lines) or "No correlations found.",
            command=command,
            findings=tuple(findings),
        )
