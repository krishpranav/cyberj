"""Service-aware playbooks: map open ports to recommended follow-up tools."""

from __future__ import annotations

PORT_PLAYBOOK: dict[int, list[str]] = {
    53: ["dns_enum"],
    80: ["whatweb_scan", "nikto_scan", "content_discovery", "nuclei_scan"],
    139: ["smb_shares", "enum4linux"],
    443: ["whatweb_scan", "sslscan", "nikto_scan", "nuclei_scan"],
    445: ["smb_shares", "enum4linux"],
    8000: ["whatweb_scan", "nikto_scan", "content_discovery", "nuclei_scan"],
    8080: ["whatweb_scan", "nikto_scan", "content_discovery", "nuclei_scan"],
    8443: ["whatweb_scan", "sslscan", "nuclei_scan"],
}


def tools_for_port(port: int) -> list[str]:
    return PORT_PLAYBOOK.get(port, [])


def playbook_summary() -> str:
    lines = ["Service playbook (recommended tools when a port is open):"]
    for port, tools in sorted(PORT_PLAYBOOK.items()):
        if tools:
            lines.append(f"  {port}: {', '.join(tools)}")
    return "\n".join(lines)
