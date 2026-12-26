"""Deterministic recon sweep: nmap -> per-service playbook tools -> report.

Runs without a model, so it is fast and reproducible. In --deep mode it also
correlates each versioned service with CVEs (cve_lookup) and runs a weak-spot scan.
"""

from __future__ import annotations

import re

from cyberj.config import Config
from cyberj.knowledge.cve import product_query
from cyberj.knowledge.techniques import hints_for
from cyberj.report.findings import Finding
from cyberj.report.render import Report
from cyberj.tools.base import ToolRegistry, ToolResult
from cyberj.tools.playbooks import tools_for_port
from cyberj.ui.console import ConsoleUI

_PORT_RE = re.compile(r"Open port (\d+)/(?:tcp|udp) \(([\w-]+)\)")
_WEB_PORT_TOOLS = {"nikto_scan", "sslscan"}


def run_sweep(registry: ToolRegistry, config: Config, ui: ConsoleUI) -> Report:
    findings: list[Finding] = []
    commands: list[str] = []
    services: set[str] = set()

    for target in config.targets:
        result = _run(registry, "nmap_scan", {"target": target}, config, ui)
        if result is None:
            continue
        findings.extend(result.findings)
        _record(commands, result)
        for port, service, version in _open_ports(result.findings):
            services.add(service)
            for tool_name in tools_for_port(port):
                args = {"target": target}
                if tool_name in _WEB_PORT_TOOLS:
                    args["port"] = str(port)
                _collect(_run(registry, tool_name, args, config, ui), findings, commands)
            if config.deep and version:
                product = product_query(service, version)
                if product:
                    _collect(
                        _run(registry, "cve_lookup", {"product": product}, config, ui),
                        findings,
                        commands,
                    )
        if config.deep:
            _collect(
                _run(registry, "weakspot_scan", {"target": target}, config, ui), findings, commands
            )

    next_steps = [f"[{svc}] {hint}" for svc in sorted(services) for hint in hints_for(svc)]
    return Report(
        targets=config.targets,
        findings=tuple(findings),
        summary=_summary(findings, config.targets),
        commands=tuple(commands),
        next_steps=tuple(next_steps),
    )


def _run(registry, name, args, config, ui) -> ToolResult | None:
    tool = registry.get(name)
    if tool is None:
        return None
    ui.tool_start(name, args)
    label = args.get("target") or args.get("product", "")
    with ui.status(f"{name} {label}"):
        result = tool.run(args, config.scope, config.tool_timeout)
    ui.tool_result(result)
    return result


def _collect(result: ToolResult | None, findings: list[Finding], commands: list[str]) -> None:
    if result is not None:
        findings.extend(result.findings)
        _record(commands, result)


def _open_ports(findings) -> list[tuple[int, str, str]]:
    ports: list[tuple[int, str, str]] = []
    for finding in findings:
        match = _PORT_RE.search(finding.title)
        if match:
            ports.append((int(match.group(1)), match.group(2), finding.detail))
    return ports


def _record(commands: list[str], result: ToolResult) -> None:
    if result.command:
        commands.append(result.command)


def _summary(findings, targets) -> str:
    scope = ", ".join(targets)
    if not findings:
        return f"Sweep of {scope} complete. No findings recorded."
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity.label] = counts.get(finding.severity.label, 0) + 1
    parts = ", ".join(f"{count} {label.lower()}" for label, count in counts.items())
    return f"Sweep of {scope} complete — {len(findings)} findings ({parts})."
