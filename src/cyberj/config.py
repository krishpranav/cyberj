"""Runtime configuration for a CyberJ session."""

from __future__ import annotations

from dataclasses import dataclass

from cyberj.scope import Scope

DEFAULT_MODEL = "qwen2.5:3b-instruct"
DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"
DEFAULT_THEME = "matrix"


@dataclass(frozen=True)
class Config:
    """Immutable per-run configuration."""

    scope: Scope
    targets: tuple[str, ...] = ()
    model: str = DEFAULT_MODEL
    ollama_host: str = DEFAULT_OLLAMA_HOST
    theme: str = DEFAULT_THEME
    max_steps: int = 12
    tool_timeout: int = 180
    aggressive: bool = False
    attack: bool = False
    deep: bool = False
    exploit: bool = False
    enrich: bool = False
    approve_exploits: bool = False
