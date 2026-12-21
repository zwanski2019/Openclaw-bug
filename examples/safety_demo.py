"""Show the OpenClaw scope gate and dedup fingerprint on scopes/example.yaml.

Uses the real openclaw.safety code. No network, no LLM, no tool runs.
Run from the repo root:  python examples/safety_demo.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from openclaw.safety.dedup import fingerprint  # noqa: E402
from openclaw.safety.scope import Scope, extract_host  # noqa: E402

scope = Scope.from_file(ROOT / "scopes" / "example.yaml")
print(f"scope {scope.name} ({scope.platform}), {scope.rate_limit_rps} req/s")

checks = [
    ("httpx", "https://api.example.com/login"),
    ("nuclei", "https://blog.example.com"),
    ("katana", "https://vpn.corp.example.com"),
    ("httpx", "https://api.example.net"),
    ("subfinder", "example.org"),
    ("nmap", "https://shop.example.com"),
]
for tool, target in checks:
    host = extract_host(target)
    if not scope.is_host_allowed(host):
        verdict = "BLOCK  host out of scope"
    elif not scope.is_tool_allowed(tool):
        verdict = "BLOCK  tool not allowed"
    else:
        verdict = "ALLOW"
    print(f"  {verdict:<24} {tool:<10} {target}")

a = fingerprint("idor", "https://api.example.com/v1/users/123?x=1", {"status": 200})
b = fingerprint("idor", "https://api.example.com/v1/users/456", {"status": 200})
print(f"dedup: /users/123 -> {a[:12]}  /users/456 -> {b[:12]}  same={a == b}")
