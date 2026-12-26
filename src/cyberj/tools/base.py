"""Tool abstractions: result type, base classes, and the registry.

The scope gate lives in ``TargetTool.run``: every network-acting tool refuses a
target that is not in the authorized ``Scope`` before it executes anything.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

from cyberj.report.findings import Finding
from cyberj.scope import Scope, is_valid_target

_PORTSPEC_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (e.g. a scanner's progress-line controls)."""
    return _ANSI_RE.sub("", text)


def is_valid_portspec(value: str) -> bool:
    """Accept only nmap-style port specs like '80', '1-1000', '22,80,443'."""
    return bool(_PORTSPEC_RE.match(value.strip()))


_RUN_FAILED = frozenset({124, 127})  # 124 = timeout, 127 = binary not found


def ran(code: int) -> bool:
    """True if the process executed (not a timeout or missing-binary failure).

    Many security tools exit non-zero on a successful run, so a strict ``== 0``
    check wrongly flags them as errors.
    """
    return code not in _RUN_FAILED


@dataclass(frozen=True)
class ToolResult:
    """Outcome of one tool invocation."""

    tool: str
    ok: bool
    output: str
    command: str = ""
    findings: tuple[Finding, ...] = ()
    skipped: bool = False


class BaseTool(ABC):
    """A callable tool the model can select. Subclasses set the class fields."""

    name: ClassVar[str] = ""
    binary: ClassVar[str] = ""
    description: ClassVar[str] = ""
    parameters: ClassVar[dict[str, Any]] = {}
    category: ClassVar[str] = "recon"

    def available(self) -> bool:
        return bool(self.binary) and shutil.which(self.binary) is not None

    def schema(self) -> dict[str, Any]:
        """OpenAI/Ollama-style function schema for tool-calling."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def _run(self, cmd: list[str], timeout: int) -> tuple[str, int]:
        """Run a process without a shell; return (combined_output, returncode)."""
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except FileNotFoundError:
            return f"{cmd[0]}: executable not found", 127
        except subprocess.TimeoutExpired:
            return f"{self.name}: timed out after {timeout}s", 124
        return (proc.stdout or "") + (proc.stderr or ""), proc.returncode

    @abstractmethod
    def run(self, args: dict[str, Any], scope: Scope, timeout: int) -> ToolResult: ...


class TargetTool(BaseTool):
    """A tool that acts on a network target. Gated by the authorization scope."""

    def run(self, args: dict[str, Any], scope: Scope, timeout: int) -> ToolResult:
        if not self.available():
            return ToolResult(
                self.name,
                ok=False,
                output=f"{self.binary} is not installed; skipping this step.",
                skipped=True,
            )
        target = str(args.get("target", "")).strip()
        if not target:
            return ToolResult(self.name, ok=False, output="Missing required 'target'.")
        if not is_valid_target(target):
            return ToolResult(self.name, ok=False, output=f"Invalid target: {target!r}.")
        if not scope.is_in_scope(target):
            return ToolResult(
                self.name,
                ok=False,
                output=(
                    f"Refused: {target} is outside the authorized scope. "
                    "Only explicitly authorized targets may be tested."
                ),
            )
        return self._execute(target, args, timeout)

    @abstractmethod
    def _execute(self, target: str, args: dict[str, Any], timeout: int) -> ToolResult: ...


class ToolRegistry:
    """A name-indexed collection of tools exposed to the model."""

    def __init__(self, tools: list[BaseTool]) -> None:
        self._tools: dict[str, BaseTool] = {t.name: t for t in tools}

    def get(self, name: str) -> BaseTool | None:
        return self._tools.get(name)

    def all(self) -> list[BaseTool]:
        return list(self._tools.values())

    def schemas(self) -> list[dict[str, Any]]:
        return [t.schema() for t in self._tools.values()]

    def names(self) -> list[str]:
        return list(self._tools.keys())
