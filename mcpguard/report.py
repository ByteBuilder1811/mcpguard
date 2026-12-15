"""Console, JSON and HTML reporters."""
from __future__ import annotations

import html
import json
import re
import sys
from collections import Counter

from . import __version__
from .models import SEVERITIES, grade, risk_score, sort_findings

COLORS = {"critical": "\033[1;41;97m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
RESET, BOLD = "\033[0m", "\033[1m"


def summary(findings) -> dict:
    c = Counter(f.severity for f in findings)
    score = risk_score(findings)
    return {"score": score, "grade": grade(score), "counts": {s: c.get(s, 0) for s in SEVERITIES}, "total": len(findings)}


def to_console(findings, target: str) -> str:
    color = sys.stdout.isatty()
    paint = (lambda sev, s: f"{COLORS[sev]}{s}{RESET}") if color else (lambda sev, s: s)
    bold = (lambda s: f"{BOLD}{s}{RESET}") if color else (lambda s: s)
    fs, s = sort_findings(findings), summary(findings)
    out = [bold(f"MCPGuard report for {target}"), ""]
    for f in fs:
        out.append(f"{paint(f.severity, f' {f.severity.upper():8}')} {f.rule_id}  {f.title}")
        out.append(f"    at {f.location}" + (f"   [{f.evidence}]" if f.evidence else ""))
        out.append(f"    {f.description}")
        if f.owasp:
            out.append(f"    OWASP: {f.owasp}")
        if f.fix:
            out.append(f"    Fix:   {f.fix}")
        out.append("")
    counts = "  ".join(f"{k}:{v}" for k, v in s["counts"].items())
    out.append(bold(f"Risk score {s['score']}/100  grade {s['grade']}   ({counts})"))
    return "\n".join(out)


def to_json(findings, target: str) -> str:
    return json.dumps({"target": target, "summary": summary(findings),
                       "findings": [f.to_dict() for f in sort_findings(findings)]}, indent=2, ensure_ascii=False)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


def _sarif_location(loc: str):
    file_part, _, _ = loc.partition(" → ")
    m = re.match(r"^(.*):(\d+)$", file_part)
    path, line = (m.group(1), int(m.group(2))) if m else (file_part, 1)
    out = {"logicalLocations": [{"name": loc}]}
    if re.search(r"\.\w+$", path) and not path.startswith("--"):
        out["physicalLocation"] = {"artifactLocation": {"uri": path.replace("\\", "/")},
                                   "region": {"startLine": line}}
    return out


def to_sarif(findings, target: str) -> str:
    fs = sort_findings(findings)
    rules = {}
    for f in fs:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "name": f.title, "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.description}, "help": {"text": f.fix or f.description},
            "properties": {"tags": ["security", f.owasp] if f.owasp else ["security"],
                           "security-severity": _SARIF_SCORE[f.severity]},
        })
    results = [{"ruleId": f.rule_id, "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}: {f.description}" + (f" [{f.evidence}]" if f.evidence else "")},
                "locations": [_sarif_location(f.location)]} for f in fs]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "MCPGuard", "version": __version__,
                                         "informationUri": "https://github.com/", "rules": list(rules.values())}},
                     "results": results}]}
    return json.dumps(doc, indent=2, ensure_ascii=False)


_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>MCPGuard report</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{color-scheme:light dark;--bg:#0f1115;--fg:#e6e8ee;--mut:#8b93a7;--card:#171a21;--line:#262b36}}
@media(prefers-color-scheme:light){{:root{{--bg:#f6f7f9;--fg:#15171c;--mut:#5a6275;--card:#fff;--line:#e2e5ec}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}}
main{{max-width:960px;margin:0 auto;padding:32px 20px}}
h1{{margin:0 0 4px;font-size:22px}} .mut{{color:var(--mut)}}
.top{{display:flex;gap:16px;align-items:center;margin:20px 0;flex-wrap:wrap}}
.grade{{font-size:44px;font-weight:700;width:84px;height:84px;border-radius:16px;display:grid;place-items:center;color:#fff}}
.chips span{{display:inline-block;margin:0 6px 6px 0;padding:2px 10px;border-radius:99px;font-size:13px;color:#fff}}
.f{{background:var(--card);border:1px solid var(--line);border-left-width:5px;border-radius:8px;padding:12px 16px;margin:10px 0}}
.f h3{{margin:0 0 4px;font-size:15px}} code{{font:13px ui-monospace,monospace;background:var(--line);padding:1px 5px;border-radius:4px;word-break:break-all}}
.critical{{--c:#b3002d}}.high{{--c:#d9372b}}.medium{{--c:#c98a00}}.low{{--c:#1a7fa3}}.info{{--c:#6b7385}}
.f{{border-left-color:var(--c)}} .chips span,.grade{{background:var(--c)}}
.tag{{font-size:12px;font-weight:700;color:var(--c);text-transform:uppercase;margin-right:8px}}
</style></head><body><main>
<h1>MCPGuard report</h1><div class="mut">Target: <code>{target}</code></div>
<div class="top"><div class="grade {gcls}">{grade}</div>
<div><div><b>Risk score {score}/100</b> &middot; {total} findings</div><div class="chips">{chips}</div></div></div>
{body}
<p class="mut">Generated by MCPGuard. Static findings are heuristics: review each before acting.</p>
</main></body></html>"""


def to_html(findings, target: str) -> str:
    s = summary(findings)
    e = html.escape
    chips = "".join(f'<span class="{k}">{k} {v}</span>' for k, v in s["counts"].items() if v)
    body = []
    for f in sort_findings(findings):
        body.append(
            f'<div class="f {f.severity}"><h3><span class="tag">{e(f.severity)}</span>{e(f.title)} '
            f'<span class="mut">{e(f.rule_id)}</span></h3>'
            f'<div>at <code>{e(f.location)}</code>' + (f' &middot; <code>{e(f.evidence)}</code>' if f.evidence else "") + "</div>"
            f'<div>{e(f.description)}</div>'
            + (f'<div class="mut">OWASP: {e(f.owasp)}</div>' if f.owasp else "")
            + (f'<div><b>Fix:</b> {e(f.fix)}</div>' if f.fix else "") + "</div>")
    if not body:
        body.append('<div class="f info"><h3>No findings</h3></div>')
    worst = next((k for k in SEVERITIES if s["counts"][k]), "info")
    return _HTML.format(target=e(target), grade=s["grade"], gcls=worst, score=s["score"], total=s["total"],
                        chips=chips, body="\n".join(body))
