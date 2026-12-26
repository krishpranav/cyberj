"""Offline technique knowledge base: service -> suggested next steps."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).resolve().parent.parent / "data" / "techniques.json"

_ALIASES = {
    "www": "http",
    "http-proxy": "http",
    "http-alt": "http",
    "ssl": "https",
    "https-alt": "https",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "domain": "dns",
    "ms-wbt-server": "rdp",
}


@lru_cache(maxsize=1)
def _load() -> dict[str, list[str]]:
    try:
        return json.loads(_DATA.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def known_services() -> list[str]:
    return sorted(_load())


def hints_for(service: str) -> list[str]:
    table = _load()
    key = (service or "").strip().lower()
    key = _ALIASES.get(key, key)
    return list(table.get(key, []))
