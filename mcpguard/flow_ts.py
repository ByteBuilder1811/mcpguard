"""Bridge to the Node-based TypeScript/JavaScript reachability analyzer (mcpguard/tsflow/analyze.js).

Optional: needs `node` on PATH and `typescript` installed in mcpguard/tsflow
(`npm install --prefix mcpguard/tsflow`). If either is missing the scan continues and reports an info finding.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .models import Finding
from .rules import OWASP

TSFLOW_DIR = Path(__file__).resolve().parent / "tsflow"
SCRIPT = TSFLOW_DIR / "analyze.js"
JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def _skipped(reason: str) -> list[Finding]:
    return [Finding("MCPG-FLOW-SKIP", "TypeScript/JavaScript reachability analysis skipped", "info",
                    reason, "tsflow", "", "",
                    f"Install Node.js and run: npm install --prefix {TSFLOW_DIR}")]


def analyze_files(files: list[tuple[Path, str]], timeout: float = 180.0):
    """files: (path, display path) pairs.

    Returns (findings, covered) where covered is a list of (display path, start line, end line) ranges of tool
    handlers that were analysed, so callers can drop noisier regex hits inside them.
    """
    if not files:
        return [], []
    node = shutil.which("node")
    if not node:
        return _skipped("Node.js was not found on PATH, so JS/TS tool handlers were not traced."), []
    if not SCRIPT.exists():
        return _skipped("analyzer script is missing from this install."), []
    payload = json.dumps([{"path": str(Path(p).resolve()), "rel": rel} for p, rel in files])
    try:
        proc = subprocess.run([node, str(SCRIPT)], input=payload, capture_output=True, text=True, timeout=timeout,
                              cwd=str(TSFLOW_DIR))
    except (OSError, subprocess.TimeoutExpired) as e:
        return _skipped(f"analyzer did not complete: {e}"), []
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError:
        return _skipped("analyzer produced invalid output."), []
    if data.get("error"):
        return _skipped("the 'typescript' npm package is not installed for the analyzer."), []

    covered = [(c["file"], c["start"], c["end"]) for c in data.get("covered", [])]
    out = []
    for r in data.get("findings", []):
        path = " → ".join(list(r["trace"]) + [r["sink"]])
        out.append(Finding(
            r["rule"], r["title"], r["severity"],
            f"Model-controlled tool input reaches {r['what']} with no recognised validation. Flow: {path}. "
            "A prompt-injected agent can steer this call.",
            f"{r['file']}:{r['line']}", path[-160:], OWASP[r["owasp"]],
            "Validate against an allow-list or schema (z.enum, regex), avoid building commands/queries from "
            "strings, and sandbox the call."))
    return out, covered
