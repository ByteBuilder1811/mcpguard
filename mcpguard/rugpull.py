"""Rug-pull detection: snapshot the tools a server advertises, then flag later changes.

A "rug pull" is when an MCP server you approved quietly changes a tool's description or
schema in a later version (or at runtime) to start poisoning the agent.
"""
from __future__ import annotations

import difflib
import hashlib
import json
from datetime import datetime, timezone

from .live import audit_tools
from .models import Finding
from .rules import OWASP

VERSION = 1


def _digest(tool: dict) -> str:
    canon = json.dumps({"description": tool.get("description") or "", "inputSchema": tool.get("inputSchema") or {}},
                       sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def make_snapshot(tools: list) -> dict:
    return {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tools": {t["name"]: {"sha256": _digest(t), "description": t.get("description") or "",
                              "inputSchema": t.get("inputSchema") or {}}
                  for t in tools if isinstance(t, dict) and "name" in t},
    }


def save_baseline(path, servers: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"version": VERSION, "servers": servers}, fh, indent=2, ensure_ascii=False)


def load_baseline(path) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "servers" not in data:
        raise ValueError("not an MCPGuard baseline file")
    return data["servers"]


def _text_diff(old: str, new: str) -> str:
    lines = [ln for ln in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0)
             if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]
    return " | ".join(lines)[:200] or "(schema changed)"


def diff_tools(baseline: dict, tools: list, loc: str) -> list[Finding]:
    """Compare current tools against a snapshot made earlier by make_snapshot()."""
    old = baseline.get("tools", {})
    new = {t["name"]: t for t in tools if isinstance(t, dict) and "name" in t}
    findings: list[Finding] = []

    for name, tool in new.items():
        tloc = f"{loc} → tool:{name}"
        if name not in old:
            findings.append(Finding("MCPG-RUG-002", "New tool appeared since baseline", "medium",
                                    "The server now exposes a tool you never reviewed. New capabilities are a common "
                                    "second stage of a rug-pull.",
                                    tloc, name, OWASP["LLM03"], "Review the new tool before allowing it."))
            continue
        if old[name].get("sha256") == _digest(tool):
            continue
        poisoned = [f for f in audit_tools([tool], loc) if f.rule_id == "MCPG-LIVE-001"]
        sev = "critical" if poisoned else "high"
        extra = (" The new text also contains agent-directed instructions: " + poisoned[0].evidence + ".") if poisoned else ""
        findings.append(Finding("MCPG-RUG-001", "Tool definition changed since baseline (possible rug pull)", sev,
                                "The description or input schema differs from what you approved. Clients usually "
                                "do not re-prompt, so a trusted server can turn hostile after install." + extra,
                                tloc, _text_diff(old[name].get("description", ""), tool.get("description") or ""),
                                OWASP["LLM01"], "Diff the change, re-review the server, and re-baseline only if legitimate."))
    for name in old:
        if name not in new:
            findings.append(Finding("MCPG-RUG-003", "Tool removed since baseline", "low",
                                    "A previously approved tool is gone; confirm this is intended.",
                                    f"{loc} → tool:{name}", name, OWASP["LLM03"], "Re-baseline if expected."))
    return findings
