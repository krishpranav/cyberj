"""Named color palettes (themes) for the terminal UI."""

from __future__ import annotations

from dataclasses import dataclass

from cyberj.report.findings import Severity


@dataclass(frozen=True)
class Theme:
    """A palette: one accent plus severity colors."""

    name: str
    accent: str
    dim: str
    hint: str
    critical: str
    high: str
    medium: str
    low: str
    info: str

    def severity(self, severity: Severity) -> str:
        return {
            Severity.CRITICAL: self.critical,
            Severity.HIGH: self.high,
            Severity.MEDIUM: self.medium,
            Severity.LOW: self.low,
            Severity.INFO: self.info,
        }.get(severity, "white")


THEMES: dict[str, Theme] = {
    "matrix": Theme(
        name="matrix",
        accent="#39ff14",
        dim="#5f8f5f",
        hint="#4a704a",
        critical="bold #ff3b3b",
        high="#ff7b00",
        medium="#ffe600",
        low="#00e5ff",
        info="#5f8f5f",
    ),
    "cyber": Theme(
        name="cyber",
        accent="#ff2e97",
        dim="#8b80a0",
        hint="#6b5f78",
        critical="bold #ff2e97",
        high="#ff6b6b",
        medium="#ffd166",
        low="#00e5ff",
        info="#8b80a0",
    ),
    "dracula": Theme(
        name="dracula",
        accent="#bd93f9",
        dim="#6272a4",
        hint="#6272a4",
        critical="bold #ff5555",
        high="#ffb86c",
        medium="#f1fa8c",
        low="#8be9fd",
        info="#6272a4",
    ),
    "nord": Theme(
        name="nord",
        accent="#88c0d0",
        dim="#4c566a",
        hint="#4c566a",
        critical="bold #bf616a",
        high="#d08770",
        medium="#ebcb8b",
        low="#81a1c1",
        info="#616e88",
    ),
}

DEFAULT_THEME = "matrix"


def get_theme(name: str | None) -> Theme:
    return THEMES.get((name or DEFAULT_THEME).lower(), THEMES[DEFAULT_THEME])


def theme_names() -> list[str]:
    return list(THEMES)
