"""Claude Code-style terminal UI: ``●`` bullets, ``⎿`` tool results, themed accent."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from rich.box import ROUNDED
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cyberj.config import Config
from cyberj.report.render import Report
from cyberj.tools.base import ToolResult, strip_ansi
from cyberj.tools.preflight import ToolStatus
from cyberj.ui.theme import DEFAULT_THEME, Theme, get_theme

_STARS = "✶✳✻✽"
_RESULT_LINES = 5
_LINE_WIDTH = 200


class ConsoleUI:
    """All terminal output flows through here for one consistent, themed look."""

    def __init__(self, theme: Theme | None = None) -> None:
        self.console = Console()
        self.theme = theme or get_theme(DEFAULT_THEME)

    # -- framing ------------------------------------------------------------
    def welcome(self, config: Config, cwd: str) -> None:
        accent, dim = self.theme.accent, self.theme.dim
        body = Text()
        body.append("✻ ", style=accent)
        body.append("Welcome to CyberJ", style="bold")
        body.append("  recon agent\n\n", style=dim)
        body.append("model:  ", style=dim)
        body.append(f"{config.model}\n")
        body.append("theme:  ", style=dim)
        body.append(f"{self.theme.name}\n")
        body.append("cwd:    ", style=dim)
        body.append(f"{cwd}\n")
        body.append("scope:  ", style=dim)
        body.append(", ".join(config.targets) or "(none)")
        self.console.print(Panel(body, box=ROUNDED, border_style=accent, padding=(0, 1)))
        self.console.print(
            Text("  Try ", style=dim)
            + Text('"check what vulnerabilities exist on <target>"', style=f"italic {dim}")
        )
        self.console.print(Text("  /help for commands  ·  /quit to exit\n", style=dim))

    # -- transcript ---------------------------------------------------------
    def assistant(self, text: str) -> None:
        if text.strip():
            self._bullet(text.strip(), self.theme.accent)

    def tool_start(self, name: str, args: dict[str, Any]) -> None:
        shown = ", ".join(f"{k}={v}" for k, v in args.items() if v not in (None, ""))
        self.console.print(
            Text("● ", style=self.theme.accent)
            + Text(name, style="bold")
            + Text(f"({shown})", style=self.theme.dim)
        )

    def tool_result(self, result: ToolResult) -> None:
        clean = strip_ansi(result.output).strip()
        if result.skipped:
            head, style = f"skipped — {clean[:80]}", "yellow"
        elif result.ok:
            count = len(result.findings)
            head = f"{count} finding{'s' if count != 1 else ''}" if count else "done"
            style = "green"
        else:
            first = clean.splitlines()[0] if clean else "failed"
            head, style = f"error — {first[:80]}", "red"
        self.console.print(Text("  ⎿ ", style=self.theme.dim) + Text(head, style=style))
        body = clean
        if body and not result.skipped:
            lines = body.splitlines()
            for line in lines[:_RESULT_LINES]:
                self.console.print(Text("     " + line[:_LINE_WIDTH], style=self.theme.dim))
            extra = len(lines) - _RESULT_LINES
            if extra > 0:
                self.console.print(Text(f"     … +{extra} more lines", style=self.theme.dim))

    def report(self, report: Report) -> None:
        self.assistant(report.summary)
        if not report.findings:
            return
        self.console.print()
        table = Table(
            show_header=True, header_style=f"bold {self.theme.dim}", box=None, pad_edge=False
        )
        table.add_column("sev")
        table.add_column("finding", overflow="fold")
        table.add_column("source", style=self.theme.dim)
        table.add_column("ref", style=self.theme.dim, overflow="fold")
        for finding in report.sorted_findings():
            table.add_row(
                Text(finding.severity.label.lower(), style=self.theme.severity(finding.severity)),
                finding.title,
                finding.source,
                finding.reference or "",
            )
        self.console.print(table)

    # -- working spinner ----------------------------------------------------
    @contextmanager
    def status(self, verb: str) -> Iterator[None]:
        from rich.live import Live

        stop = threading.Event()
        start = time.monotonic()

        def frame() -> Text:
            elapsed = time.monotonic() - start
            star = _STARS[int(elapsed * 5) % len(_STARS)]
            return (
                Text(f"{star} ", style=self.theme.accent)
                + Text(f"{verb}… ", style="bold")
                + Text(f"({int(elapsed)}s · esc to interrupt)", style=self.theme.dim)
            )

        def spin() -> None:
            with Live(frame(), console=self.console, refresh_per_second=12, transient=True) as live:
                while not stop.wait(0.08):
                    live.update(frame())

        thread = threading.Thread(target=spin, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=0.5)

    # -- messages & panels --------------------------------------------------
    def preflight(self, rows: Sequence[ToolStatus]) -> None:
        table = Table(
            show_header=True, header_style=f"bold {self.theme.dim}", box=None, pad_edge=False
        )
        table.add_column("tool")
        table.add_column("status")
        table.add_column("install hint", style=self.theme.dim, overflow="fold")
        for row in rows:
            status = (
                Text("ready", style="green") if row.available else Text("missing", style="yellow")
            )
            table.add_row(row.name, status, row.hint)
        self.console.print(table)
        self.console.print()

    def help(self) -> None:
        commands = [
            ("/help", "show this help"),
            ("/tools", "scanner availability"),
            ("/scope", "authorized targets"),
            ("/clear", "clear the screen"),
            ("/quit", "exit"),
        ]
        for name, desc in commands:
            self.console.print(
                Text(f"  {name}", style=self.theme.accent)
                + Text(f"   {desc}", style=self.theme.dim)
            )

    def clear(self) -> None:
        self.console.clear()

    def info(self, message: str) -> None:
        self.console.print(Text(message, style=self.theme.dim))

    def error(self, message: str) -> None:
        self.console.print(Text("✗ ", style="red") + Text(message, style="red"))

    def confirm(self, prompt: str) -> bool:
        self.console.print(Text("● ", style=self.theme.critical) + Text(f"{prompt} [y/N] "))
        try:
            answer = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        return answer == "y"

    def _bullet(self, text: str, style: str) -> None:
        lines = text.splitlines() or [""]
        self.console.print(Text("● ", style=style) + Text(lines[0]))
        for line in lines[1:]:
            self.console.print(Text("  " + line))
