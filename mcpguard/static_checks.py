"""Static source-code analysis of an MCP server project."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .flow import analyze_source
from .flow_ts import JS_EXTS, analyze_files
from .models import Finding
from .rules import (CODE_EXTS, CODE_RULES, OWASP, SKIP_DIRS, SKIP_FILES, TEXT_EXTS,
                    find_secrets, is_test_path, mask, scan_text_for_poisoning)

MAX_BYTES = 1_000_000
_JSON_TOOLISH = re.compile(r"(?i)(tool|mcp|manifest|server)")  # skip unrelated JSON such as app state files
_TOOL_HINT = re.compile(r"\.(tool|registerTool|addTool)\(|CallTool|inputSchema|\bexecute\s*[:(]")


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name in SKIP_FILES:
                continue
            p = Path(dirpath) / name
            if p.suffix.lower() in TEXT_EXTS or name.startswith(".env"):
                yield p


def _read(p: Path):
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def scan_path(root: Path, skip_secret_files: set | None = None, include_tests: bool = False,
              use_ts: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    ts_files: list[tuple[Path, str]] = []
    skip_secret_files = {Path(p).resolve() for p in (skip_secret_files or set())}
    for p in iter_files(root):
        ext = p.suffix.lower()
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        if root.is_dir() and not include_tests and is_test_path(rel):
            continue
        text = _read(p)
        if text is None:
            continue
        lines = text.splitlines()

        # reachability: tool input -> dangerous call (Python)
        flow_lines = set()
        if ext in JS_EXTS and use_ts and _TOOL_HINT.search(text):
            ts_files.append((p, rel))  # only parse files that look like they register MCP tools
        if ext == ".py":
            flow = analyze_source(text, rel)
            findings += flow
            flow_lines = {int(f.location.rsplit(":", 1)[1]) for f in flow}

        # code-pattern rules
        if ext in CODE_EXTS:
            for rule_id, title, sev, rx, exts, desc, fix, owasp in CODE_RULES:
                if ext not in exts:
                    continue
                if rule_id == "MCPG-EXEC-004" and "child_process" not in text:
                    continue  # avoids matching RegExp.exec / db.exec
                for i, line in enumerate(lines, 1):
                    s = line.strip()
                    if s.startswith(("#", "//", "*")) or not rx.search(line):
                        continue
                    if i in flow_lines and rule_id.startswith(("MCPG-EXEC-00", "MCPG-DESER")):
                        continue  # superseded by the more specific reachability finding
                    findings.append(Finding(rule_id, title, sev, desc, f"{rel}:{i}", s[:120], OWASP[owasp], fix))

        # secrets
        if p.resolve() not in skip_secret_files:
            for i, line in enumerate(lines, 1):
                for name, val in find_secrets(line):
                    findings.append(Finding(
                        "MCPG-SEC-001", f"Hardcoded secret: {name}", "high",
                        "A credential is committed to source. Anyone with repo or package access can use it, "
                        "and agents that read the file can leak it.",
                        f"{rel}:{i}", mask(val), OWASP["LLM02"],
                        "Remove it, rotate the credential, and load secrets from the environment or a vault."))

        # poisoning markers embedded in source (tool descriptions, prompts, resources)
        if ext in CODE_EXTS or (ext == ".json" and _JSON_TOOLISH.search(p.name)):
            for i, line in enumerate(lines, 1):
                for hit in scan_text_for_poisoning(line, strong_only=True):
                    findings.append(Finding(
                        "MCPG-POISON-001", f"Possible tool poisoning: {hit.label}", "medium",
                        "Text that looks like an instruction aimed at the AI agent (not the human) is embedded in "
                        "server source. If it reaches a tool description or output it can hijack the agent.",
                        f"{rel}:{i}", hit.snippet, OWASP["LLM01"],
                        "Keep tool descriptions factual and short; never embed behavioural instructions."))

    if ts_files:
        flow, covered = analyze_files(ts_files)

        def inside_analysed_handler(f):
            file_, _, ln = f.location.rpartition(":")
            return ln.isdigit() and any(c[0] == file_ and c[1] <= int(ln) <= c[2] for c in covered)

        # inside a traced tool handler the reachability result is authoritative: drop the noisier regex hit
        findings = [f for f in findings if not (f.rule_id in ("MCPG-EXEC-004", "MCPG-EXEC-005") and inside_analysed_handler(f))]
        findings += flow
    return findings
