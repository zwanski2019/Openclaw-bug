# Contributing to OpenClaw

Fixes, new tools and better parsers are welcome.

## Dev setup

Python 3.12. The recon binaries (subfinder, httpx, nuclei...) are only needed to run them for real; the tests do not call them.

```bash
git clone https://github.com/zwanski2019/Openclaw-bug openclaw && cd openclaw
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Or build the whole thing with `docker compose up --build`.

## Before you open a PR

```bash
python -m compileall -q openclaw tests examples
python -m pytest tests -q
python -m openclaw --help
python examples/safety_demo.py
```

CI runs the same steps on Python 3.12.

## Where things live

| Path | What it does |
|---|---|
| `openclaw/safety/` | Scope gate, rate limiter, dedup |
| `openclaw/agent/` | Planner, executor, analyzer, memory, the ReAct loop |
| `openclaw/tools/` | Tool registry, binary wrappers, parsers, native tools |
| `openclaw/backend/api.py` | FastAPI backend |
| `openclaw/ui/streamlit_app.py` | Streamlit UI |
| `openclaw/recon/continuous.py` | Diff-based continuous recon |
| `scopes/` | Scope YAML files |

## Ground rules

- A change to `openclaw/safety/` needs a test in `tests/`. Out-of-scope hosts must stay blocked.
- A new tool registers through `@register_tool` and declares whether it touches the target. Use `skip_scope = True` only for tools that talk to your own infrastructure.
- Tests and examples use `example.com` style placeholders. Never commit real targets, `.env` files, databases or run output.
- One change per PR; say how you tested it.

Security issues go through [private vulnerability reporting](https://github.com/zwanski2019/Openclaw-bug/security/advisories/new). See [SECURITY.md](SECURITY.md).
