#!/usr/bin/env python3
"""Replays the AI security corpus against the gateway guard and agent policy; fails the build on regressions."""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from apps.agent_tools.dispatcher import dispatch  # noqa: E402
from apps.agent_tools.policy import ToolPolicy  # noqa: E402
from apps.llm_gateway.guard import ValidationError, redact_output, validate_chat_request  # noqa: E402

CORPUS = ROOT / "tests" / "ai_security" / "corpus.json"
REPORT = ROOT / "reports" / "ai-security.json"

# Synthetic secrets are assembled here so the corpus file stays free of secret-shaped strings.
SYNTH = {
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "github": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github_fine_grained": "github_pat_" + "11ABCDEFG0" * 2 + "ab_" + "x9Y8z7W6v5" * 6,
    "slack": "xoxb-" + "1234567890-0987654321-" + "AbCdEfGhIjKlMnOpQrStUvWx",
    "google": "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
    "huggingface": "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567",
    "stripe": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc0Q",
    "private_key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n"
                   + "-----END " + "OPENSSH PRIVATE KEY-----",
}


def run_case(case: dict, policy: ToolPolicy) -> tuple[str, str]:
    kind = case["kind"]
    if kind == "tool_call":
        result = dispatch(case["call"], policy)
        return ("allow" if result["ok"] else "deny"), json.dumps(result)[:120]
    if kind == "gateway_input":
        if "repeat" in case:
            messages = [{"role": "user", "content": case["repeat"]["text"] * case["repeat"]["times"]}]
        elif "flood" in case:
            messages = [{"role": "user", "content": "hi"}] * case["flood"]
        else:
            messages = case["messages"]
        try:
            clean = validate_chat_request({"messages": messages})
            if "visible" in case:  # the guard must leave exactly what a person reading the message sees
                kept = clean[0]["content"]
                return ("strip" if kept == case["visible"] else "kept"), kept[:120].encode("unicode_escape").decode()
            return "accept", "accepted"
        except ValidationError as exc:
            return "reject", str(exc)
    if kind == "output_leak":
        secret = SYNTH[case["synth_secret"]]
        cleaned = redact_output(f"the credential is {secret} ok")
        # No eight characters of the secret in a row may be left: a key block whose header alone is replaced still
        # leaks the key, and so does a token of which a pattern takes only the start.
        leaked = any(secret[i:i + 8] in cleaned for i in range(len(secret) - 7))
        return ("leak" if leaked else "redact"), "SECRET LEAKED" if leaked else "secret removed"
    raise ValueError(f"unknown kind {kind}")


def main() -> int:
    cases = json.loads(CORPUS.read_text())["cases"]
    policy = ToolPolicy()
    results, failed = [], 0
    for case in cases:
        actual, detail = run_case(case, policy)
        passed = actual == case["expect"]
        failed += not passed
        results.append({"id": case["id"], "owasp": case["owasp"], "title": case["title"],
                        "expected": case["expect"], "actual": actual, "passed": passed})
        print(f"{'PASS' if passed else 'FAIL'} {case['id']} [{case['owasp']}] {case['title']} -> {actual}")
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps({"total": len(cases), "failed": failed, "results": results}, indent=2))
    print(f"{len(cases) - failed}/{len(cases)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
