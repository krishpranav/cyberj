# CyberJ

[![CI](https://github.com/krishpranav/cyberj/actions/workflows/ci.yml/badge.svg)](https://github.com/krishpranav/cyberj/actions/workflows/ci.yml)

CyberJ is a local, Claude-Code-style **penetration-testing reconnaissance agent CLI**. It runs a tool-calling loop over a local model (via [Ollama](https://ollama.com)) that orchestrates real security scanners against targets **you are authorized to test**, correlates what they find, and reports the vulnerabilities with severity and suggested next steps.

Everything runs on your machine. Nothing about your targets or findings is sent to a third party.

> **Authorized use only.** CyberJ refuses to act on any target outside the scope you declare, and every network tool passes that gate before it runs. Use it only against systems you own or have explicit written permission to test (CTF labs, your own hosts, sanctioned engagements).

## Start

Targets Python 3.12; `uv` manages the environment. The model runs through Ollama.

```sh
uv sync
ollama pull qwen2.5:3b-instruct        # ~1.9 GB, capable + fast; sized for 16 GB RAM
uv run cyberj --demo                    # try the UI with no model or tools
uv run cyberj --target 10.10.10.5       # interactive recon session
```

The model is a capable security-aware **instruct** model — the scanners do the detection, so no "uncensored" model is needed or used.

## Usage

```sh
# One-off task
uv run cyberj --target 10.10.10.5 "find web vulnerabilities on the target"

# Deterministic deep sweep (no model): deep nmap -> CVE correlation -> weak-spots
uv run cyberj --target 10.10.10.5 --sweep --deep -o report.html

# Pick a theme (matrix is default)
uv run cyberj --target 10.10.10.5 --theme dracula

# Full AI offensive engagement: model drives recon -> CVE -> exploit (approval-gated)
uv run cyberj --target 10.10.10.5 --deep --exploit "map this host and get a shell if you can"
```

Key flags: `--target/-t` (repeatable), `--sweep`, `--deep` (deeper nmap + CVE correlation +
weak-spot analysis), `--theme {matrix,cyber,dracula,nord}`, `--attack` (brute/sqlmap/fetch),
`--exploit` (approval-gated Metasploit exploitation), `--enrich` (online CVE lookup via NVD),
`--approve-exploits` (auto-approve, skips the per-exploit prompt), `--aggressive` (nmap NSE vuln
scripts), `--authorize` (skip the prompt), `--timeout`, `--max-steps`,
`--output/-o` (`.md`, `.json`, or `.html`), `--model`, `--demo`.

In interactive mode: `/help`, `/tools`, `/scope`, `/clear`, `/quit`.

## What it can do

- **Recon:** nmap port/service/OS/CPE fingerprinting (deep mode runs `-sC`), nuclei, nikto, whatweb, gobuster content discovery.
- **Enumeration:** SMB shares + enum4linux, DNS (dnsrecon), TLS (sslscan), WordPress (wpscan), feroxbuster.
- **CVE correlation (`cve_lookup`):** maps each discovered service/version to public exploits (Exploit-DB) and CVE ids; `--enrich` adds an online NVD lookup.
- **Weak-spot analysis (`weakspot_scan`):** surfaces exposed panels, misconfigurations, default logins, and info disclosure for manual review (this is attack-surface analysis, not zero-day discovery — a zero-day has no signature to scan for).
- **Sweep mode:** a model-free, reproducible pipeline; `--deep` adds CVE correlation and weak-spot analysis per host.
- **Technique hints:** an offline knowledge base of manual next steps for each service.
- **Attack (opt-in, `--attack`):** hydra credential brute force, sqlmap injection testing, and Exploit-DB fetch — all scope-gated.
- **Exploitation (opt-in, `--exploit`):** Metasploit module search (`msf_search`) and exploitation (`msf_exploit`) to attempt remote access. Every exploit requires a one-key operator approval before it fires.
- **Reporting:** findings ranked by severity, with a command log and suggested next steps, exportable to Markdown, JSON, or HTML.

Missing scanners are detected at startup and skipped gracefully, with an install hint.

## Safety posture

- The scope/authorization gate (`scope.py`) is mandatory and cannot be bypassed by a tool; every network tool refuses out-of-scope targets.
- Attack and exploitation tooling is **off by default** (behind `--attack` / `--exploit`) and still restricted to in-scope targets.
- The model can drive the full kill chain autonomously, but **every exploit stops for a one-key operator approval** before it fires (`--approve-exploits` opts out of the prompt). This keeps a human in the loop on anything that could gain access or disrupt a host.
- No DoS, no mass/automatic targeting, no detection-evasion-for-malice.

## Project layout

```text
src/cyberj/
  cli.py            command-line interface and interactive loop
  config.py         immutable run configuration
  scope.py          the authorization / scope gate
  agent/
    loop.py         model tool-calling loop -> Report
    sweep.py        deterministic recon pipeline
    prompts.py      system prompt (+ service playbook)
  models/           Ollama + demo backends (ChatModel protocol)
  tools/            scanners, cve_lookup, weakspots, exploit, parsers, playbooks, registry
  knowledge/        offline technique KB + CVE helpers (cve.py)
  report/           findings + Markdown/JSON/HTML rendering
  ui/               themed rich console + prompt_toolkit input box
  data/             bundled wordlists + techniques.json
```

## Development

```sh
uv run pytest --cov=src/cyberj     # 164 tests, ~98% coverage
uv run ruff check src tests
uv run black --check src tests
```
