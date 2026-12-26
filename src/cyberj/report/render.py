"""Aggregate findings into a Report and render it to Markdown, JSON, or HTML."""

from __future__ import annotations

import html
import json
from dataclasses import dataclass

from cyberj.report.findings import Finding, Severity

_HTML_COLOR = {
    "Critical": "#ff3b3b",
    "High": "#ff7b00",
    "Medium": "#d6b800",
    "Low": "#0094b3",
    "Info": "#6a6a6a",
}


def _esc_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


@dataclass(frozen=True)
class Report:
    """The final result of a recon run."""

    targets: tuple[str, ...]
    findings: tuple[Finding, ...]
    summary: str = ""
    commands: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = ()

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-int(f.severity), f.source, f.title))

    def counts(self) -> dict[str, int]:
        counts = {sev.label: 0 for sev in reversed(Severity)}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def to_markdown(self) -> str:
        lines = [
            "# CyberJ Recon Report",
            "",
            f"**Scope:** {', '.join(self.targets) or 'n/a'}",
            "",
            "**Findings by severity:** " + ", ".join(f"{k}: {v}" for k, v in self.counts().items()),
            "",
        ]
        if self.summary:
            lines += ["## Summary", "", self.summary, ""]
        lines += ["## Findings", ""]
        if not self.findings:
            lines.append("_No findings recorded._")
        else:
            lines += ["| Severity | Title | Source | Reference |", "|---|---|---|---|"]
            for f in self.sorted_findings():
                lines.append(
                    f"| {f.severity.label} | {_esc_md(f.title)} | {f.source} | {_esc_md(f.reference)} |"
                )
        if self.next_steps:
            lines += ["", "## Suggested next steps", ""]
            lines += [f"- {_esc_md(step)}" for step in self.next_steps]
        if self.commands:
            lines += ["", "## Commands run", "", "```"]
            lines += list(self.commands)
            lines.append("```")
        return "\n".join(lines) + "\n"

    def to_json(self) -> str:
        payload = {
            "targets": list(self.targets),
            "summary": self.summary,
            "counts": self.counts(),
            "findings": [
                {
                    "target": f.target,
                    "title": f.title,
                    "severity": f.severity.label,
                    "source": f.source,
                    "detail": f.detail,
                    "reference": f.reference,
                }
                for f in self.sorted_findings()
            ],
            "next_steps": list(self.next_steps),
            "commands": list(self.commands),
        }
        return json.dumps(payload, indent=2)

    def to_html(self) -> str:
        rows = (
            "".join(
                f'<tr><td style="color:{_HTML_COLOR.get(f.severity.label, "#000")};font-weight:600">'
                f"{f.severity.label}</td><td>{html.escape(f.title)}</td>"
                f"<td>{html.escape(f.source)}</td><td>{html.escape(f.reference)}</td></tr>"
                for f in self.sorted_findings()
            )
            or '<tr><td colspan="4">No findings recorded.</td></tr>'
        )
        steps = "".join(f"<li>{html.escape(s)}</li>" for s in self.next_steps)
        steps_block = f"<h2>Suggested next steps</h2><ul>{steps}</ul>" if self.next_steps else ""
        counts = ", ".join(f"{k}: {v}" for k, v in self.counts().items())
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>CyberJ Recon Report</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;"
            "padding:0 1rem;color:#1a1a1a}table{border-collapse:collapse;width:100%}"
            "th,td{border-bottom:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:14px}"
            "th{color:#555}code{background:#f2f2f2;padding:.1rem .3rem;border-radius:3px}</style>"
            "</head><body>"
            "<h1>CyberJ Recon Report</h1>"
            f"<p><strong>Scope:</strong> {html.escape(', '.join(self.targets) or 'n/a')}</p>"
            f"<p><strong>Findings by severity:</strong> {html.escape(counts)}</p>"
            f"<p><strong>Summary:</strong> {html.escape(self.summary)}</p>"
            "<h2>Findings</h2><table><tr><th>Severity</th><th>Title</th><th>Source</th>"
            f"<th>Reference</th></tr>{rows}</table>{steps_block}"
            "</body></html>"
        )
