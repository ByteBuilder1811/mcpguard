"""Static-only corpus scan: shallow-clone public repos and aggregate MCPGuard findings.

Nothing from the cloned repos is ever executed or installed; they are only read as text.
Usage: python3 scripts/corpus_scan.py repos.txt WORKDIR [--out results]
WORKDIR must be a new or empty directory.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mcpguard.cli import run_scan  # noqa: E402
from mcpguard.models import SEVERITIES  # noqa: E402


def clone(url: str, dest: Path) -> bool:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    try:
        r = subprocess.run(["git", "clone", "--depth", "1", "--quiet", "--no-tags", url, str(dest)],
                           env=env, capture_output=True, timeout=180)
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repos")
    ap.add_argument("workdir")
    ap.add_argument("--out", default="corpus-results")
    ap.add_argument("--reuse", action="store_true", help="rescan clones already in WORKDIR")
    a = ap.parse_args()

    work = Path(a.workdir)
    work.mkdir(parents=True, exist_ok=True)
    if any(work.iterdir()) and not a.reuse:
        sys.exit("workdir must be empty (or pass --reuse to rescan existing clones)")

    urls = [u.strip() for u in Path(a.repos).read_text().splitlines() if u.strip() and not u.startswith("#")]
    per_repo, failed = {}, []
    for i, url in enumerate(urls):
        dest = work / f"r{i:03d}"
        print(f"[{i + 1}/{len(urls)}] {url}", flush=True)
        if not (a.reuse and dest.exists()) and not clone(url, dest):
            failed.append(url)
            continue
        findings = run_scan(dest)
        per_repo[url] = [f.to_dict() for f in findings]

    rules = defaultdict(lambda: {"repos": set(), "hits": 0, "severity": "", "title": ""})
    sev_by_repo = Counter()
    for url, fs in per_repo.items():
        worst = None
        for f in fs:
            r = rules[f["rule_id"]]
            r["repos"].add(url)
            r["hits"] += 1
            r["severity"], r["title"] = f["severity"], f["title"]
            if worst is None or SEVERITIES.index(f["severity"]) < SEVERITIES.index(worst):
                worst = f["severity"]
        sev_by_repo[worst or "none"] += 1

    n = len(per_repo)
    summary = {
        "repos_requested": len(urls), "repos_scanned": n, "clone_failed": len(failed),
        "repos_by_worst_severity": dict(sev_by_repo),
        "rules": sorted(({"rule_id": k, "title": v["title"], "severity": v["severity"],
                          "repos_affected": len(v["repos"]), "pct_repos": round(100 * len(v["repos"]) / max(n, 1), 1),
                          "total_hits": v["hits"]} for k, v in rules.items()),
                        key=lambda x: -x["repos_affected"]),
    }
    out = Path(a.out)
    out.with_suffix(".summary.json").write_text(json.dumps(summary, indent=2))
    out.with_suffix(".raw.json").write_text(json.dumps(per_repo, indent=2))

    lines = [f"# MCP server corpus scan (static + config only)\n",
             f"Scanned {n} of {len(urls)} repositories ({len(failed)} failed to clone).\n",
             "| Rule | Finding | Severity | Repos affected | % |", "|---|---|---|---|---|"]
    for r in summary["rules"]:
        lines.append(f"| {r['rule_id']} | {r['title']} | {r['severity']} | {r['repos_affected']} | {r['pct_repos']}% |")
    out.with_suffix(".md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
