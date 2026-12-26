"""Authorization scope: the allowlist of targets tools may act on."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlparse

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Hostname: dot-separated labels of alphanumerics/hyphens, not starting/ending in a hyphen.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def extract_host(target: str) -> str:
    """Return the bare host for a target that may be a URL or host:port."""
    value = (target or "").strip()
    if not value:
        return ""
    if "://" in value:
        return urlparse(value).hostname or ""
    if value.startswith("["):  # bracketed IPv6, optionally with :port
        return value[1 : value.find("]")] if "]" in value else value
    if value.count(":") == 1:  # host:port (single colon rules out bare IPv6)
        host, _, port = value.partition(":")
        if port.isdigit():
            return host
    return value


def is_valid_target(target: str) -> bool:
    """True if the target's host is a well-formed IP address or hostname."""
    host = extract_host(target)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOSTNAME_RE.match(host))


@dataclass(frozen=True)
class Scope:
    """Immutable authorized target set. Tools must refuse anything outside it."""

    hosts: frozenset[str] = frozenset()
    networks: tuple[_Network, ...] = ()

    @classmethod
    def from_targets(cls, targets: Iterable[str]) -> Scope:
        hosts: set[str] = set()
        networks: list[_Network] = []
        for raw in targets:
            value = (raw or "").strip()
            if not value:
                continue
            if "/" in value and "://" not in value:
                try:
                    networks.append(ipaddress.ip_network(value, strict=False))
                    continue
                except ValueError:
                    pass
            host = extract_host(value)
            if host:
                hosts.add(host)
        return cls(hosts=frozenset(hosts), networks=tuple(networks))

    def is_in_scope(self, target: str) -> bool:
        host = extract_host(target)
        if not host:
            return False
        if host in self.hosts:
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(ip in net for net in self.networks)

    def is_empty(self) -> bool:
        return not self.hosts and not self.networks
