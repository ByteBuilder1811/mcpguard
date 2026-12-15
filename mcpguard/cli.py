"""Command line interface."""
from __future__ import annotations

import argparse
import os
import shlex
import sys
from pathlib import Path

from . import __version__
from .config_checks import ServerSpec, check_config, discover_configs
from .live import audit_cross_server, run_live
from .models import SEVERITIES, Finding, at_least, dedupe
from .report import to_console, to_html, to_json, to_sarif
from .rugpull import diff_tools, load_baseline, make_snapshot, save_baseline
from .static_checks import scan_path


def run_scan(target: Path, live=False, cmd=None, active=False, timeout=10.0, baseline=None, save=None,
             include_tests=False, inherit_env=False, pass_env=()):
    """baseline: dict from load_baseline(); save: path to write a new baseline to."""
    findings, specs = [], []
    configs = discover_configs(target)
    root = target if target.is_dir() else target.parent
    for c in configs:
        f, s = check_config(c, target)
        findings += f
        specs += s
    findings += scan_path(target, skip_secret_files=set(configs), include_tests=include_tests)

    to_run = list(specs) if live else []
    if cmd:
        to_run.append(ServerSpec("--cmd", shlex.split(cmd), {}, None, str(root)))
    snapshots = {}
    server_tools = {}
    for spec in to_run:
        if not spec.argv:
            continue
        tools: list = []
        findings += run_live(spec.argv, spec.env, spec.cwd, active, timeout, label=spec.name, tools_out=tools,
                             inherit_env=inherit_env, pass_env=pass_env)
        if not tools:
            continue
        snapshots[spec.name] = make_snapshot(tools)
        server_tools[spec.name] = tools
        if baseline is not None:
            if spec.name in baseline:
                findings += diff_tools(baseline[spec.name], tools, spec.name)
            else:
                findings.append(Finding("MCPG-RUG-004", "Server missing from baseline", "info",
                                        "No snapshot exists for this server, so changes cannot be detected.",
                                        spec.name, "", "", "Create a baseline with --save-baseline."))
    if len(server_tools) > 1:
        findings += audit_cross_server(server_tools)
    if save:
        save_baseline(save, snapshots)
    return dedupe(findings)


def build_parser():
    p = argparse.ArgumentParser(prog="mcpguard", description="Security scanner for MCP servers and agent configs.")
    p.add_argument("--version", action="version", version=f"mcpguard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a directory, MCP config file or source file")
    s.add_argument("path", help="project directory or file")
    s.add_argument("--live", action="store_true",
                   help="launch stdio servers found in configs and audit their advertised tools (EXECUTES THEM)")
    s.add_argument("--cmd", help="launch this command as an MCP stdio server and audit it (EXECUTES IT)")
    s.add_argument("--active", action="store_true",
                   help="also call read-only-looking tools with a canary and inspect their output")
    s.add_argument("--include-tests", action="store_true",
                   help="also scan test/fixture/docs/example paths (skipped by default to cut noise)")
    s.add_argument("--inherit-env", action="store_true",
                   help="give launched servers your full environment (default: minimal env + throwaway HOME)")
    s.add_argument("--pass-env", action="append", default=[], metavar="VAR",
                   help="pass one environment variable through to launched servers (repeatable)")
    s.add_argument("--save-baseline", metavar="FILE",
                   help="with --live/--cmd: snapshot the advertised tools so later scans can detect rug pulls")
    s.add_argument("--baseline", metavar="FILE",
                   help="with --live/--cmd: compare advertised tools to a saved snapshot and flag changes")
    s.add_argument("--timeout", type=float, default=10.0, help="seconds to wait for each server reply")
    s.add_argument("--format", choices=["console", "json", "html", "sarif"], default="console")
    s.add_argument("--output", "-o", help="write the report to this file")
    s.add_argument("--fail-on", choices=SEVERITIES[:4] + ["none"], default="high",
                   help="exit 1 if any finding is at least this severe (default: high)")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.path)
    if not target.exists():
        print(f"error: {target} does not exist", file=sys.stderr)
        return 2
    if (args.live or args.cmd) and not os.environ.get("MCPGUARD_NO_WARN"):
        print("note: live mode executes the target server; use a container/VM for untrusted code.", file=sys.stderr)

    if (args.baseline or args.save_baseline) and not (args.live or args.cmd):
        print("error: --baseline/--save-baseline need --live or --cmd", file=sys.stderr)
        return 2
    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as e:
            print(f"error: cannot read baseline: {e}", file=sys.stderr)
            return 2

    findings = run_scan(target, args.live, args.cmd, args.active, args.timeout, baseline, args.save_baseline,
                        args.include_tests, args.inherit_env, tuple(args.pass_env))
    render = {"console": to_console, "json": to_json, "html": to_html, "sarif": to_sarif}[args.format]
    text = render(findings, str(target))
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"report written to {args.output}")
    else:
        print(text)
    return 1 if any(at_least(f.severity, args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
