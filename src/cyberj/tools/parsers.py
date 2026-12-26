"""Pure functions that turn raw tool output into Findings. Easy to unit-test."""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from cyberj.report.findings import Finding, Severity
from cyberj.tools.base import strip_ansi

_NMAP_PORT_RE = re.compile(r"^(\d{1,5}/(?:tcp|udp))\s+open\s+(\S+)\s*(.*)$")
_CPE_RE = re.compile(r"cpe:/[aohn]:[\w.\-:/+]+")
_OS_PREFIXES = ("Running:", "OS details:", "OS CPE:", "Aggressive OS guesses:", "Service Info:")
_MSF_SESSION_RE = re.compile(r"session \d+ opened", re.IGNORECASE)


def parse_nmap(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = raw.strip()
        match = _NMAP_PORT_RE.match(line)
        if match:
            port, service, version = match.group(1), match.group(2), match.group(3).strip()
            findings.append(
                Finding(
                    target, f"Open port {port} ({service})", Severity.INFO, "nmap", detail=version
                )
            )
        elif "VULNERABLE" in line:
            text = line.lstrip("|_ ").strip()
            findings.append(
                Finding(
                    target,
                    (text or "Potential vulnerability (nmap NSE)")[:120],
                    Severity.HIGH,
                    "nmap",
                    detail=text,
                )
            )
        elif "cpe:/" in line:
            for cpe in _CPE_RE.findall(line):
                findings.append(
                    Finding(
                        target, f"CPE {cpe}"[:120], Severity.INFO, "nmap", detail=cpe, reference=cpe
                    )
                )
        elif line.startswith(_OS_PREFIXES):
            findings.append(Finding(target, line[:120], Severity.INFO, "nmap", detail=line))
    return findings


def parse_msf(output: str, target: str) -> list[Finding]:
    """Detect a successful Metasploit session (remote access) in the output."""
    findings: list[Finding] = []
    low = output.lower()
    if (
        _MSF_SESSION_RE.search(low)
        or "meterpreter session" in low
        or "command shell session" in low
    ):
        findings.append(
            Finding(
                target,
                "Remote access obtained (Metasploit session opened)",
                Severity.CRITICAL,
                "msf_exploit",
                detail="A session was established against the target.",
            )
        )
    elif "exploit completed" in low:
        findings.append(
            Finding(
                target,
                "Exploit ran but no session was opened",
                Severity.INFO,
                "msf_exploit",
                detail="The module completed without establishing access.",
            )
        )
    return findings


def parse_nuclei_jsonl(output: str, target: str, source: str = "nuclei") -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = data.get("info", {}) if isinstance(data, dict) else {}
        name = info.get("name") or data.get("template-id") or "nuclei finding"
        matched = data.get("matched-at") or data.get("host") or target
        refs = info.get("reference") or []
        reference = refs[0] if isinstance(refs, list) and refs else (data.get("template-id") or "")
        findings.append(
            Finding(
                target,
                str(name)[:160],
                Severity.parse(info.get("severity", "info")),
                source,
                detail=f"matched: {matched}",
                reference=str(reference),
            )
        )
    return findings


_NIKTO_SKIP = (
    "target ip",
    "target hostname",
    "target port",
    "start time",
    "end time",
    "server:",
    "host(s) tested",
    "ssl info",
)
_NIKTO_RISK = ("cve", "osvdb", "vulnerab", "outdated", "injection", "xss", "traversal")


def parse_nikto(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("+ "):
            continue
        text = line[2:].strip()
        low = text.lower()
        if not text or low.startswith(_NIKTO_SKIP):
            continue
        severity = Severity.LOW if any(k in low for k in _NIKTO_RISK) else Severity.INFO
        findings.append(Finding(target, text[:120], severity, "nikto", detail=text))
    return findings


def parse_whatweb(output: str, target: str) -> list[Finding]:
    line = next((ln for ln in output.splitlines() if ln.strip()), "").strip()
    if not line:
        return []
    return [
        Finding(target, "Web technology fingerprint", Severity.INFO, "whatweb", detail=line[:500])
    ]


def parse_searchsploit(output: str, query: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        if "|" not in raw:
            continue
        title, _, path = raw.partition("|")
        title, path = title.strip(), path.strip()
        if not title or title.lower().startswith("exploit title") or set(title) <= set("- "):
            continue
        findings.append(
            Finding(query, title[:120], Severity.INFO, "searchsploit", detail=path, reference=path)
        )
    return findings


def parse_discovery(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = strip_ansi(raw).strip()
        if not line:
            continue
        path = line.split()[0]
        if not path.startswith("/"):
            path = "/" + path
        findings.append(
            Finding(
                target,
                f"Discovered path {path}",
                Severity.LOW,
                "content_discovery",
                detail=line[:200],
            )
        )
    return findings


# -- enumeration parsers ----------------------------------------------------
def parse_smb(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    low = output.lower()
    in_table = False
    for raw in output.splitlines():
        line = raw.strip()
        if line.lower().startswith("sharename"):
            in_table = True
            continue
        if in_table:
            if not line or set(line) <= set("- "):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1] in {"Disk", "IPC", "Printer"}:
                findings.append(
                    Finding(target, f"SMB share: {parts[0]}", Severity.INFO, "smb", detail=line)
                )
            else:
                in_table = False
    if "anonymous login successful" in low:
        findings.append(
            Finding(target, "SMB anonymous/null session allowed", Severity.MEDIUM, "smb")
        )
    return findings


def parse_enum4linux(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    low = output.lower()
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("user:[") and "]" in line:
            name = line.split("[", 1)[1].split("]", 1)[0]
            findings.append(
                Finding(target, f"SMB user: {name}", Severity.INFO, "enum4linux", detail=line)
            )
    if "null session" in low or "without a password" in low:
        findings.append(Finding(target, "SMB null session allowed", Severity.MEDIUM, "enum4linux"))
    return findings


_DNS_RECORDS = {"A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA", "SRV", "PTR"}


def parse_dnsrecon(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = raw.strip()
        match = re.match(r"\[\*\]\s+(\w+)\s+(.+)", line)
        if match and match.group(1).upper() in _DNS_RECORDS:
            findings.append(
                Finding(
                    target,
                    f"DNS {match.group(1).upper()}: {match.group(2)[:80]}",
                    Severity.INFO,
                    "dnsrecon",
                    detail=line,
                )
            )
        if "zone transfer" in line.lower() and "success" in line.lower():
            findings.append(
                Finding(
                    target,
                    "DNS zone transfer allowed (AXFR)",
                    Severity.HIGH,
                    "dnsrecon",
                    detail=line,
                )
            )
    return findings


def parse_sslscan(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    low = output.lower()
    for proto, severity in (
        ("sslv2", Severity.HIGH),
        ("sslv3", Severity.HIGH),
        ("tlsv1.0", Severity.MEDIUM),
        ("tlsv1.1", Severity.MEDIUM),
    ):
        if re.search(proto + r".{0,20}enabled", low):
            findings.append(
                Finding(target, f"Weak TLS protocol enabled: {proto.upper()}", severity, "sslscan")
            )
    if "expired" in low:
        findings.append(Finding(target, "TLS certificate expired", Severity.MEDIUM, "sslscan"))
    if "self-signed" in low or "self signed" in low:
        findings.append(Finding(target, "TLS certificate self-signed", Severity.LOW, "sslscan"))
    return findings


def parse_wpscan(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("[!]") and "title:" in line.lower():
            title = line.split(":", 1)[1].strip() if ":" in line else line
            findings.append(
                Finding(target, f"WordPress: {title[:100]}", Severity.MEDIUM, "wpscan", detail=line)
            )
    return findings


def parse_ferox(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        clean = strip_ansi(raw)
        match = re.search(r"https?://\S+", clean)
        if match:
            path = urlparse(match.group(0)).path or "/"
            findings.append(
                Finding(
                    target,
                    f"Discovered path {path}",
                    Severity.LOW,
                    "feroxbuster",
                    detail=clean.strip()[:200],
                )
            )
    return findings


# -- attack parsers (opt-in) ------------------------------------------------
def parse_hydra(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        line = raw.strip()
        if "login:" in line and "password:" in line:
            findings.append(
                Finding(
                    target,
                    f"Valid credentials found: {line[:120]}",
                    Severity.CRITICAL,
                    "hydra",
                    detail=line,
                )
            )
    return findings


def parse_sqlmap(output: str, target: str) -> list[Finding]:
    low = output.lower()
    if "is vulnerable" in low or ("parameter" in low and "injectable" in low):
        return [Finding(target, "SQL injection vulnerability detected", Severity.HIGH, "sqlmap")]
    return []


def parse_exploit_mirror(output: str, query: str) -> list[Finding]:
    findings: list[Finding] = []
    for raw in output.splitlines():
        if "Copied to:" in raw:
            path = raw.split("Copied to:", 1)[1].strip()
            findings.append(
                Finding(
                    query,
                    f"Exploit retrieved: {path}",
                    Severity.INFO,
                    "searchsploit",
                    detail=raw,
                    reference=path,
                )
            )
    return findings
