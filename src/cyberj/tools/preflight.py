"""Build the tool registry and report which external scanners are installed."""

from __future__ import annotations

from dataclasses import dataclass

from cyberj.tools.attack import ExploitFetch, HydraBruteforce, SqlmapScan
from cyberj.tools.base import ToolRegistry
from cyberj.tools.cve_lookup import CveLookup
from cyberj.tools.discovery import ContentDiscovery
from cyberj.tools.enum_dns import DnsEnum
from cyberj.tools.enum_smb import Enum4linux, SmbShares
from cyberj.tools.enum_tls import SslScan
from cyberj.tools.enum_web import FeroxbusterScan, WpScan
from cyberj.tools.exploit import MsfExploit, MsfSearch
from cyberj.tools.exploitref import ExploitSearch
from cyberj.tools.hints import TechniqueHints
from cyberj.tools.portscan import NmapScan
from cyberj.tools.vulnscan import NucleiScan
from cyberj.tools.weakspots import WeakSpotScan
from cyberj.tools.web import NiktoScan, WhatWebScan

INSTALL_HINTS = {
    "nmap": "brew install nmap",
    "nuclei": "brew install nuclei  (then: nuclei -update-templates)",
    "nikto": "brew install nikto",
    "whatweb": "brew install whatweb",
    "gobuster": "brew install gobuster",
    "feroxbuster": "brew install feroxbuster",
    "smbclient": "brew install samba",
    "enum4linux": "brew install enum4linux",
    "dnsrecon": "brew install dnsrecon",
    "sslscan": "brew install sslscan",
    "wpscan": "brew install wpscan",
    "searchsploit": "brew install exploitdb",
    "hydra": "brew install hydra",
    "sqlmap": "brew install sqlmap",
    "msfconsole": "see metasploit.com/download (large; optional)",
}


@dataclass(frozen=True)
class ToolStatus:
    name: str
    binary: str
    available: bool
    hint: str


def build_registry(
    aggressive: bool = False,
    attack: bool = False,
    exploit: bool = False,
    enrich: bool = False,
    deep: bool = False,
) -> ToolRegistry:
    tools = [
        NmapScan(aggressive=aggressive, deep=deep),
        NucleiScan(),
        NiktoScan(),
        WhatWebScan(),
        ContentDiscovery(),
        FeroxbusterScan(),
        SmbShares(),
        Enum4linux(),
        DnsEnum(),
        SslScan(),
        WpScan(),
        CveLookup(enrich=enrich),
        WeakSpotScan(),
        ExploitSearch(),
        TechniqueHints(),
    ]
    if attack:
        tools += [HydraBruteforce(), SqlmapScan(), ExploitFetch()]
    if exploit:
        tools += [MsfSearch(), MsfExploit()]
    return ToolRegistry(tools)


def preflight(registry: ToolRegistry) -> list[ToolStatus]:
    rows: list[ToolStatus] = []
    for tool in registry.all():
        if not tool.binary:
            continue
        available = tool.available()
        hint = "" if available else INSTALL_HINTS.get(tool.binary, f"install {tool.binary}")
        rows.append(ToolStatus(tool.name, tool.binary, available, hint))
    return rows
