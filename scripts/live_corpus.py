"""Live-scan a list of real MCP servers and summarise.

Each line of the servers file is `label | command` (use `env KEY=dummy cmd ...` for servers that need a token
just to start; never put real credentials here). Servers are launched with MCPGuard's sandboxed environment.

Usage: python3 scripts/live_corpus.py servers.txt OUTDIR [--timeout 120] [--active]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def summarise(label, data, seconds):
    fs = data["findings"]
    err = next((f for f in fs if f["rule_id"] == "MCPG-LIVE-ERR"), None)
    info = next((f for f in fs if f["rule_id"] == "MCPG-LIVE-INFO"), None)
    real = [f for f in fs if f["rule_id"] not in ("MCPG-LIVE-ERR", "MCPG-LIVE-INFO")]
    return {"label": label, "status": "error: " + err["description"][:100] if err else "ok",
            "tools": int(info["evidence"]) if info else 0, "seconds": round(seconds, 1),
            "findings": [(f["rule_id"], f["severity"], f["location"]) for f in real]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("servers")
    ap.add_argument("outdir")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--active", action="store_true")
    ap.add_argument("--resume", action="store_true", help="reuse OUTDIR/<label>.json from an earlier run")
    a = ap.parse_args()

    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    entries = [l.split("|", 1) for l in Path(a.servers).read_text().splitlines() if "|" in l and not l.startswith("#")]
    for label, cmd in ((x.strip(), y.strip()) for x, y in entries):
        t0 = time.time()
        cached = out / f"{label}.json"
        if a.resume and cached.exists():
            rows.append(summarise(label, json.loads(cached.read_text()), 0.0))
            print(f"{label:28} (resumed) tools={rows[-1]['tools']:3} findings={len(rows[-1]['findings'])}", flush=True)
            continue
        empty = tempfile.mkdtemp(prefix="mcpguard-empty-")
        argv = [sys.executable, "-m", "mcpguard", "scan", empty, "--cmd", cmd, "--format", "json",
                "--fail-on", "none", "--timeout", str(a.timeout), "--pass-env", "npm_config_cache"]
        if a.active:
            argv.append("--active")
        env = dict(os.environ, MCPGUARD_NO_WARN="1")
        try:
            r = subprocess.run(argv, capture_output=True, text=True, cwd=ROOT, env=env, timeout=a.timeout * 3)
            data = json.loads(r.stdout)
        except Exception as e:  # noqa: BLE001 - a bad server must not stop the batch
            shutil.rmtree(empty, ignore_errors=True)
            rows.append({"label": label, "status": f"harness error: {e}", "tools": 0, "findings": []})
            print(f"{label:28} HARNESS ERROR {e}", flush=True)
            continue
        shutil.rmtree(empty, ignore_errors=True)
        (out / f"{label}.json").write_text(json.dumps(data, indent=2))
        rows.append(summarise(label, data, time.time() - t0))
        print(f"{label:28} {rows[-1]['status'][:60]:60} tools={rows[-1]['tools']:3} findings={len(rows[-1]['findings'])} "
              f"{rows[-1]['seconds']}s", flush=True)

    (out / "summary.json").write_text(json.dumps(rows, indent=2))
    ok = [r for r in rows if r["status"] == "ok"]
    print(f"\n{len(ok)}/{len(rows)} servers enumerated; {sum(r['tools'] for r in ok)} tools; "
          f"{sum(len(r['findings']) for r in ok)} findings")
    print(Counter(f[0] for r in ok for f in r["findings"]).most_common())


if __name__ == "__main__":
    main()
