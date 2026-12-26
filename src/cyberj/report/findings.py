"""Finding and severity model shared across tools and reporting."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Ordered vulnerability severity. Higher is worse."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        """Map a tool's textual severity to a Severity, defaulting to INFO."""
        return {
            "info": cls.INFO,
            "informational": cls.INFO,
            "unknown": cls.INFO,
            "low": cls.LOW,
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL,
        }.get((value or "").strip().lower(), cls.INFO)

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass(frozen=True)
class Finding:
    """A single observation produced by a tool. Immutable by design."""

    target: str
    title: str
    severity: Severity
    source: str
    detail: str = ""
    reference: str = ""
