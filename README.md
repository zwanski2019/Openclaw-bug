# OpenClaw v2

**Local-first bug bounty research agent for authorised hunters.** A ReAct agent plans recon, runs ProjectDiscovery and other tools in Docker, and queues candidate findings for you to review. Every tool call passes a scope gate and a rate limiter, and duplicate candidates are dropped before they reach the queue.

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](requirements.txt)
[![FastAPI + Streamlit](https://img.shields.io/badge/FastAPI_%2B_Streamlit-UI-FF4B4B.svg)](openclaw)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED.svg)](docker-compose.yml)
[![CI](https://github.com/zwanski2019/Openclaw-bug/actions/workflows/ci.yml/badge.svg)](https://github.com/zwanski2019/Openclaw-bug/actions/workflows/ci.yml)
[![Last commit](https://img.shields.io/github/last-commit/zwanski2019/Openclaw-bug)](https://github.com/zwanski2019/Openclaw-bug/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/Openclaw-bug?style=social)](https://github.com/zwanski2019/Openclaw-bug/stargazers)

[Features](#features) • [Install](#install) • [Usage](#usage) • [How it works](#how-it-works) • [Contributing](#contributing)

![OpenClaw scope gate and dedup on scopes/example.yaml](assets/demo.svg)

<sub>Real output of [`examples/safety_demo.py`](examples/safety_demo.py): the scope gate and dedup fingerprint from `openclaw/safety`, run against [`scopes/example.yaml`](scopes/example.yaml). No network, no LLM.</sub>

Built for real hunters, not slop factories: scope gate on every tool call, rate-limited, deduplicated, and a human decides what becomes a report.

## Features

- **Scope gate on every tool call.** YAML allowlist with wildcards and CIDRs; `out_of_scope` always wins; a per-scope tool allowlist. No scope file, no execution: every call returns `scope_verdict=blocked`.
- **Rate limiter.** Async token bucket per scope, enforced in the executor. Every tool takes a token before it runs.
- **Candidate dedup.** SHA-256 fingerprint over vuln class, normalised URL and stable evidence keys. Numeric IDs and UUIDs collapse, so `/users/123` and `/users/456` are one finding.
- **Human-in-the-loop.** Candidates queue for review; you promote one and the LLM drafts the Markdown report. Nothing is submitted for you.
- **AI/LLM probe.** Six prompt-injection and output-handling probes for LLM-backed endpoints.
- **GitHub secrets recon.** gitleaks and `gh` code-search wrappers.
- **Favicon hash pivot.** mmh3 + MD5 hashes with Shodan/Censys search URLs (authenticated Shodan lookup if `SHODAN_API_KEY` is set).
- **Interactsh OOB bridge.** Register and poll for blind SSRF / SSTI / desync callbacks.
- **Continuous recon.** Diff-based subdomain monitoring that writes `new_asset` entries into the agent's long-term memory.
- **LLM routing.** OpenRouter primary, Ollama fallback for scope-sensitive analysis.
- **Pluggable tools** via a `@register_tool` decorator, and your own Nuclei templates mounted from `./nuclei-custom/`.
- **57 tests** covering scope enforcement, dedup, rate limiting, parsers, planner output handling and tool registration.

## Install

You need Docker with Compose v2.

```bash
git clone https://github.com/zwanski2019/Openclaw-bug openclaw && cd openclaw
cp .env.example .env          # set OPENROUTER_API_KEY at minimum
docker compose up --build
```

| Service | URL |
|---|---|
| Streamlit UI | http://localhost:8501 |
| FastAPI backend | http://localhost:8000 (health at `/health`) |

The first run creates SQLite at `./data/openclaw.db` and writes recon output to `./data/runs/<run_id>/`.

**From source (no Docker; recon binaries must be on your PATH)**

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m openclaw --help
```

**Split deployment (Railway backend + separate Streamlit frontend)**

- Backend: `Dockerfile.backend`, start command `uvicorn openclaw.backend.api:app --host 0.0.0.0 --port $PORT`, health check `/health` (see `railway.json`).
- Frontend: `Dockerfile.frontend` with `BACKEND_BASE_URL=https://<your-backend-domain>`.

## Usage

**1. Write a scope file (mandatory)**

```yaml
# scopes/example.yaml
name: example-program
platform: hackerone
in_scope:
  - "*.example.com"
  - "api.example.net"
out_of_scope:
  - "blog.example.com"
  - "*.corp.example.com"
  - "status.example.com"
rate_limit_rps: 5
allowed_tools: [subfinder, assetfinder, httpx, httpx_list, katana, nuclei, naabu, waybackurls, ffuf]
notes: |
  No DoS, no brute force on login endpoints, no social engineering.
```

**2. Goal mode (Streamlit):** pick a scope, enter the target, describe the goal, watch the agent steps live.

**3. Headless CLI**

```bash
# run the agent
docker compose exec backend python -m openclaw run \
    --target api.example.com \
    --goal "enumerate subdomains, flag OAuth endpoints and admin panels" \
    --max-steps 15

docker compose exec backend python -m openclaw candidates --status pending
docker compose exec backend python -m openclaw report promote --id 5
docker compose exec backend python -m openclaw report show 3
docker compose exec backend python -m openclaw tools        # registered tools and availability
docker compose exec backend python -m openclaw scopes       # loaded scope files
docker compose exec backend python -m openclaw continuous --scope example-program --domain example.com
docker compose exec backend python -m openclaw sync         # SQLite -> Supabase, if configured
```

| Command | Options (from `--help`) |
|---|---|
| `run` | `--target TEXT` (required), `--goal TEXT` (required), `--max-steps INTEGER` (default 20) |
| `candidates` | `--status TEXT` (default `pending`) |
| `report` | `promote`, `list`, `show` |
| `continuous` | `--scope TEXT` (required, name from `scopes/<n>.yaml`), `--domain TEXT` (required) |
| `tools`, `scopes`, `sync` | no options |

**4. Continuous recon on cron**

```bash
# /etc/cron.d/openclaw-recon
0 6 * * * root cd /srv/openclaw && docker compose exec -T backend \
    python -m openclaw continuous --scope example-program --domain example.com \
    >> /var/log/openclaw-recon.log 2>&1
```

It diffs against the previous snapshot and stores new subdomains and newly live hosts as `new_asset` memory, so the next agent run sees them in its planner context.

**Custom Nuclei templates**

```bash
docker compose exec backend nuclei -t /app/nuclei-custom/my-templates/ -u https://target.example.com
```

## How it works

```
┌──────────────────────────────────────────────────────────────┐
│                      Streamlit UI (8501)                     │
│        Chat · Agent steps · Candidates · Reports · Tools     │
└────────────────────────┬─────────────────────────────────────┘
                         │  FastAPI backend (8000)
┌────────────────────────▼─────────────────────────────────────┐
│                  Agent Loop (ReAct)                          │
│   Planner → Executor → Analyzer → Dedup → Memory → Reflect   │
└──┬──────────────┬──────────────┬──────────────┬──────────────┘
   │              │              │              │
 LLM            Tools          Safety         Memory
 OpenRouter /   binaries +     scope gate,    SQLite
 Ollama         native Python  rate limit,    (+ Supabase sync)
                               dedup
```

**Tools**

| Tool | Runs | What it does |
|---|---|---|
| `subfinder` | subfinder | Passive subdomain enumeration |
| `assetfinder` | assetfinder | Quick passive subdomain enumeration |
| `httpx`, `httpx_list` | httpx | HTTP probe with tech detection, titles, status codes |
| `katana` | katana | JS-aware crawler |
| `nuclei` | nuclei | Template scanner |
| `naabu` | naabu | Fast port scan |
| `nmap` | nmap | Service / version detection |
| `ffuf` | ffuf | Content / parameter fuzzer |
| `waybackurls` | waybackurls | Historical URLs |
| `gitleaks` | gitleaks | Secrets in a repo or directory |
| `gh_dork` | gh | GitHub code search for target-specific secrets and paths |
| `ai_probe` | native | Prompt injection and output-handling probes |
| `favicon` | native | Favicon hashes for Shodan/Censys pivots |
| `interactsh_poll` | native | OOB callbacks (scope-exempt: talks only to the Interactsh server) |

**Safety layers**

1. **Scope gate** (`openclaw/safety/scope.py`): allowlist, CIDR and wildcard support, out-of-scope overrides in-scope, per-scope tool allowlist.
2. **Rate limiter** (`openclaw/safety/rate_limit.py`): async token bucket per scope.
3. **Dedup** (`openclaw/safety/dedup.py`): normalised fingerprints stored in memory; a repeat is logged as `dup_self` and not inserted.
4. **Human-in-the-loop**: candidates → review → promote → report. No auto-submit to HackerOne or Bugcrowd.
5. **Local LLM fallback**: task type `"local"` routes to Ollama.

**Adding a tool**

```python
# openclaw/tools/plugins/my_tool.py
from openclaw.tools.registry import register_tool, Tool

@register_tool
class MyTool(Tool):
    name = "my_tool"
    binary = "my_binary"         # or "__native__" for async Python
    description = "what it does"
    default_timeout = 600         # optional, seconds
    # skip_scope = True           # only for tools that never touch the target

    def build_args(self, target: str, **kwargs) -> list[str]:
        return ["-u", target, "-fmt", "json"]
```

Import it in `openclaw/tools/registry.py` (`from openclaw.tools import my_tool as _my  # noqa`). For native tools, add a case in `_dispatch_native()`.

**Roadmap**

- Vector embeddings on candidates for semantic dedup (today's dedup is hash-based and misses paraphrased findings)
- HTTP desync helper wrapping HTTP Request Smuggler
- Scope auto-import from HackerOne / Bugcrowd program exports
- Self-hosted Interactsh config (default is public `oast.site`)
- Draft-only report platform integration
- Caido / Burp export ingestion for offline traffic analysis

## Legal

Only run it against targets you are authorised to test. Scope files are enforcement, not decoration, and none of this replaces reading the program's policy.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## License

This repository does not have a license file yet, so default copyright applies: © Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019)).

## More tools by @zwanski2019

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents: live bug bounty scope enforced at the hook, the proxy and MCP
- [forkgap](https://github.com/zwanski2019/forkgap): find the forks, release branches and vendored copies a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): learn bug patterns from a repo's own security fixes and find the unfixed siblings at HEAD
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness (last-byte sync)
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh out-of-band callback correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): API route fuzzer with a recon playbook engine and web GUI
