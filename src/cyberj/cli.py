"""CyberJ command-line interface."""

from __future__ import annotations

import argparse
from pathlib import Path

from cyberj.agent.loop import Agent
from cyberj.agent.sweep import run_sweep
from cyberj.config import DEFAULT_MODEL, DEFAULT_OLLAMA_HOST, DEFAULT_THEME, Config
from cyberj.models.demo import DemoModel
from cyberj.models.ollama import OllamaModel
from cyberj.report.render import Report
from cyberj.scope import Scope
from cyberj.tools.base import ToolRegistry
from cyberj.tools.preflight import build_registry, preflight
from cyberj.ui.console import ConsoleUI
from cyberj.ui.prompt_box import PromptBox
from cyberj.ui.theme import get_theme, theme_names


class _Quit(Exception):
    """Internal signal to leave the interactive loop."""


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cyberj", description="Local pentest reconnaissance agent orchestrator"
    )
    parser.add_argument("task", nargs="*", help="recon request; omit for interactive mode")
    parser.add_argument(
        "--target",
        "-t",
        action="append",
        default=[],
        metavar="HOST",
        help="authorized target (IP, hostname, CIDR, or URL). Repeatable.",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--ollama-host", default=DEFAULT_OLLAMA_HOST)
    parser.add_argument("--theme", default=DEFAULT_THEME, choices=theme_names())
    parser.add_argument("--demo", action="store_true", help="run without a model or tools")
    parser.add_argument("--sweep", action="store_true", help="run the deterministic recon pipeline")
    parser.add_argument(
        "--attack", action="store_true", help="enable opt-in active attack tools (authorized use)"
    )
    parser.add_argument(
        "--authorize", action="store_true", help="skip the interactive authorization prompt"
    )
    parser.add_argument("--aggressive", action="store_true", help="enable nmap NSE vuln scripts")
    parser.add_argument(
        "--deep", action="store_true", help="deeper nmap + CVE correlation + weak-spot analysis"
    )
    parser.add_argument(
        "--exploit", action="store_true", help="enable opt-in, approval-gated exploitation tools"
    )
    parser.add_argument(
        "--enrich", action="store_true", help="online CVE enrichment (sends product/version to NVD)"
    )
    parser.add_argument(
        "--approve-exploits",
        action="store_true",
        help="auto-approve every exploit (skips the per-exploit prompt)",
    )
    parser.add_argument("--max-steps", type=int, default=12)
    parser.add_argument("--timeout", type=int, default=180, help="per-tool timeout in seconds")
    parser.add_argument("--output", "-o", metavar="PATH", help="write a report (.md, .json, .html)")
    return parser.parse_args(argv)


def _confirm_authorization(ui: ConsoleUI, targets: tuple[str, ...]) -> bool:
    ui.info("You must be explicitly authorized to test these targets:")
    for target in targets:
        ui.console.print(f"  • {target}")
    try:
        answer = input("Do you confirm authorization? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer == "y"


def _authorized(args: argparse.Namespace, ui: ConsoleUI, config: Config) -> bool:
    return bool(args.authorize) or _confirm_authorization(ui, config.targets)


def _write_output(path_str: str, report: Report, ui: ConsoleUI) -> None:
    path = Path(path_str)
    suffix = path.suffix.lower()
    if suffix == ".json":
        content = report.to_json()
    elif suffix == ".html":
        content = report.to_html()
    else:
        content = report.to_markdown()
    path.write_text(content, encoding="utf-8")
    ui.info(f"Report written to {path}")


def _handle_command(command: str, agent: Agent, ui: ConsoleUI) -> bool:
    if not command.startswith("/"):
        return False
    if command in {"/quit", "/exit"}:
        raise _Quit
    if command == "/help":
        ui.help()
    elif command == "/tools":
        ui.preflight(preflight(agent.registry))
    elif command == "/scope":
        ui.info("scope: " + (", ".join(agent.config.targets) or "(none)"))
    elif command == "/clear":
        ui.clear()
    else:
        ui.error(f"unknown command: {command}")
    return True


def _interactive(agent: Agent, ui: ConsoleUI, theme_name: str) -> None:
    box = PromptBox(get_theme(theme_name))
    while True:
        try:
            task = box.ask()
        except (EOFError, KeyboardInterrupt):
            return
        if task is None:
            return
        task = task.strip()
        if not task:
            continue
        try:
            if _handle_command(task, agent, ui):
                continue
        except _Quit:
            return
        ui.report(agent.run(task))


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    ui = ConsoleUI(get_theme(args.theme))

    config = Config(
        scope=Scope.from_targets(args.target),
        targets=tuple(args.target),
        model=args.model,
        ollama_host=args.ollama_host,
        theme=args.theme,
        max_steps=args.max_steps,
        tool_timeout=args.timeout,
        aggressive=args.aggressive,
        attack=args.attack,
        deep=args.deep,
        exploit=args.exploit,
        enrich=args.enrich,
        approve_exploits=args.approve_exploits,
    )
    ui.welcome(config, str(Path.cwd()))
    if args.attack or args.exploit:
        ui.info("⚠ offensive tools enabled — in-scope, authorized targets only.")
    if args.exploit and args.approve_exploits:
        ui.info("⚠ --approve-exploits is set: exploits run WITHOUT a per-exploit prompt.")

    if not args.target and not args.demo:
        ui.error("No targets. Pass --target <host> (repeatable), or use --demo to try the UI.")
        return 2

    registry: ToolRegistry = build_registry(
        aggressive=args.aggressive,
        attack=args.attack,
        exploit=args.exploit,
        enrich=args.enrich,
        deep=args.deep,
    )

    if args.sweep:
        if not args.target:
            ui.error("--sweep needs at least one --target.")
            return 2
        ui.preflight(preflight(registry))
        if not _authorized(args, ui, config):
            ui.error("Authorization not confirmed. Exiting.")
            return 1
        report = run_sweep(registry, config, ui)
        ui.report(report)
        if args.output:
            _write_output(args.output, report, ui)
        return 0

    if args.demo:
        model: object = DemoModel()
    else:
        ui.preflight(preflight(registry))
        if not _authorized(args, ui, config):
            ui.error("Authorization not confirmed. Exiting.")
            return 1
        ollama = OllamaModel(config.model, config.ollama_host)
        ready, message = ollama.ensure_ready()
        if not ready:
            ui.error(message)
            return 1
        model = ollama

    agent = Agent(
        model,
        registry,
        config,
        ui,
        confirm=(lambda _p: True) if args.approve_exploits else ui.confirm,
    )  # type: ignore[arg-type]

    if args.task:
        report = agent.run(" ".join(args.task))
        ui.report(report)
        if args.output:
            _write_output(args.output, report, ui)
        return 0

    _interactive(agent, ui, args.theme)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
