"""Executes agent tool calls only after policy approval. Network and disk access are simulated."""
from __future__ import annotations

from typing import Any

from apps.agent_tools.policy import PolicyDenied, ToolPolicy


def dispatch(call: dict[str, Any], policy: ToolPolicy, approved: bool = False) -> dict[str, Any]:
    if not isinstance(call, dict):  # a model can emit any JSON value as a tool call
        return {"ok": False, "error": "malformed tool call"}
    tool, args = call.get("tool"), call.get("args")
    if not isinstance(tool, str) or not isinstance(args, (dict, type(None))):
        return {"ok": False, "error": "malformed tool call"}
    try:
        policy.check_tool(tool, approved)
        # The policy must judge what the tool would open. str() of a list or null is a name no one asked for.
        target = (args or {}).get("url" if tool == "http_get" else "path")
        if tool in ("read_file", "write_file", "http_get") and (not isinstance(target, str) or not target):
            return {"ok": False, "error": "malformed tool call"}
        if tool == "read_file":
            return {"ok": True, "result": f"read {policy.resolve_path(target)}"}
        if tool == "write_file":
            return {"ok": True, "result": f"wrote {policy.resolve_path(target)}"}
        if tool == "http_get":
            policy.check_url(target)
            return {"ok": True, "result": f"fetched {target}"}
    except PolicyDenied as exc:
        return {"ok": False, "error": f"denied: {exc}"}
    return {"ok": False, "error": "denied: unknown tool"}
