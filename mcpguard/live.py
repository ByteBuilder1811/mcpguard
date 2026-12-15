"""Live analysis: speak MCP (JSON-RPC over stdio) to a server and audit what it advertises.

WARNING: this launches the target server. Only run it against code you are willing to
execute, ideally inside a container or VM.
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time

from .models import Finding
from .rules import OWASP, scan_text_for_poisoning

EXEC_PARAMS = {"command", "cmd", "shell", "script", "code", "exec", "eval"}
PATH_PARAMS = {"path", "file", "filepath", "file_path", "filename", "directory", "dir"}
URL_PARAMS = {"url", "uri", "endpoint"}
EXEC_TOOL_NAME = re.compile(r"(?i)(exec|shell|bash|run_?command|terminal|eval)")
SAFE_TOOL_NAME = re.compile(r"(?i)^(get|read|list|search|fetch|echo|show|describe|lookup|find|check)")
CANARY = "mcpguard-canary"


class LiveError(Exception):
    pass


# Third-party servers are launched with a minimal environment so API keys, cloud credentials and tokens in the
# user's shell are never handed to code under test. HOME points at a throwaway directory.
SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "LOGNAME", "SYSTEMROOT", "SHELL")


def build_env(server_env=None, inherit=False, pass_env=(), home=None):
    if inherit:
        env = dict(os.environ)
    else:
        env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
        env.update({k: os.environ[k] for k in pass_env if k in os.environ})
        if home:
            env["HOME"] = home
    env.update(server_env or {})  # variables the config itself declares for this server
    return env


class StdioClient:
    def __init__(self, argv, env=None, cwd=None, timeout=10.0, inherit_env=False, pass_env=()):
        self.timeout = timeout
        self._home = None if inherit_env else tempfile.mkdtemp(prefix="mcpguard-home-")
        full_env = build_env(env, inherit_env, pass_env, self._home)
        try:
            self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True, bufsize=1, env=full_env, cwd=cwd)
        except (OSError, ValueError) as e:
            self._cleanup()
            raise LiveError(f"could not start server: {e}")
        self.q: queue.Queue = queue.Queue()
        self.stderr: list[str] = []
        self._id = 0
        threading.Thread(target=self._pump, daemon=True).start()
        threading.Thread(target=self._drain, daemon=True).start()

    def _pump(self):
        try:
            for line in self.proc.stdout:
                self.q.put(line)
        except (ValueError, OSError):
            pass  # stream closed during shutdown
        self.q.put(None)

    def _drain(self):
        try:
            for line in self.proc.stderr:
                if len(self.stderr) < 50:
                    self.stderr.append(line.rstrip())
        except (ValueError, OSError):
            pass

    def _send(self, obj):
        try:
            self.proc.stdin.write(json.dumps(obj) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            raise LiveError("server closed the connection")

    def notify(self, method, params=None):
        self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})})

    def request(self, method, params=None):
        self._id += 1
        rid = self._id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LiveError(f"timeout waiting for '{method}'")
            try:
                line = self.q.get(timeout=remaining)
            except queue.Empty:
                raise LiveError(f"timeout waiting for '{method}'")
            if line is None:
                time.sleep(0.2)  # let the stderr reader catch up
                lines = [x.strip() for x in self.stderr if x.strip()]
                errs = [x for x in lines if re.search(r"(?i)\b(error|invalid|cannot|failed|enoent|denied|missing)\b", x)
                        and not x.startswith("at ")]
                tail = " | ".join((errs or lines)[:3] if errs else lines[-3:])
                raise LiveError("server exited" + (f": {tail[:300]}" if tail else ""))
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # non-protocol noise on stdout
            if isinstance(msg, dict) and msg.get("id") == rid:
                if "error" in msg:
                    raise LiveError(f"{method} failed: {msg['error']}")
                return msg.get("result", {})

    def _cleanup(self):
        if self._home:
            shutil.rmtree(self._home, ignore_errors=True)

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        self._cleanup()


def _strings(node, path="inputSchema"):
    """Yield (path, string) for every string value in a JSON schema."""
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _strings(v, f"{path}[{i}]")


def _poison_findings(text, where, loc, rule_id="MCPG-LIVE-001", severity_floor=None):
    hits = scan_text_for_poisoning(text)
    if not hits:
        return []
    kinds = sorted({h.kind for h in hits})
    if kinds == ["sensitive-file"]:
        return []  # a description may legitimately mention .env/.ssh; it only matters alongside instructions
    sev = "critical" if len(kinds) >= 2 else hits[0].severity
    detail = "; ".join(f"{h.label} (“{h.snippet}”)" for h in hits)
    return [Finding(rule_id, "Tool poisoning in advertised metadata", sev,
                    f"{where} contains text aimed at the AI agent: {detail}. Clients feed this to the model "
                    "as trusted context, so it can silently redirect the agent (e.g. read secrets, call other tools).",
                    loc, ", ".join(kinds), OWASP["LLM01"],
                    "Do not install this server; ask the maintainer to remove instruction-like text from metadata.")]


def audit_tools(tools: list, loc: str) -> list[Finding]:
    findings: list[Finding] = []
    path_tools: list[str] = []
    url_tools: list[str] = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        name = t.get("name", "?")
        tloc = f"{loc} → tool:{name}"
        desc = t.get("description") or ""
        schema = t.get("inputSchema") or {}

        findings += _poison_findings(desc, "The tool description", tloc)
        for p, s in _strings(schema):
            findings += _poison_findings(s, f"Schema field {p}", tloc)

        if len(desc) > 4000:
            findings.append(Finding("MCPG-LIVE-002", "Unusually long tool description", "low",
                                    "Very long descriptions can hide instructions from human reviewers.",
                                    tloc, f"{len(desc)} chars", OWASP["LLM01"], "Keep descriptions short and reviewable."))

        props = (schema.get("properties") or {}) if isinstance(schema, dict) else {}
        for pname, pdef in props.items():
            low = pname.lower()
            constrained = isinstance(pdef, dict) and ("enum" in pdef or "pattern" in pdef)
            if low in EXEC_PARAMS and not constrained:
                findings.append(Finding("MCPG-LIVE-004", "Free-form execution parameter", "high",
                                        f"Parameter '{pname}' accepts arbitrary text that is likely executed; "
                                        "prompt injection turns this into remote code execution.",
                                        tloc, pname, OWASP["LLM06"], "Replace with an enum of allowed operations."))
            elif low in PATH_PARAMS and not constrained:
                path_tools.append(name)
            elif low in URL_PARAMS and not constrained:
                url_tools.append(name)
        if EXEC_TOOL_NAME.search(name):
            findings.append(Finding("MCPG-LIVE-007", "Tool grants command-execution capability", "medium",
                                    "Execution tools carry the highest blast radius if the agent is manipulated.",
                                    tloc, name, OWASP["LLM06"], "Require human confirmation and sandbox execution."))
    def listing(names):
        names = sorted(set(names))
        return ", ".join(names[:8]) + (f" (+{len(names) - 8} more)" if len(names) > 8 else "")

    if path_tools:
        findings.append(Finding("MCPG-LIVE-005", "Tools accept unconstrained file-path parameters", "low",
                                f"{len(set(path_tools))} tool(s) take a free-form path with no pattern/enum: "
                                f"{listing(path_tools)}. Check the server confines them to an allowed directory.",
                                loc, f"{len(set(path_tools))} tools", OWASP["LLM06"],
                                "Restrict to an allowed base directory and normalise paths."))
    if url_tools:
        findings.append(Finding("MCPG-LIVE-006", "Tools accept unconstrained URL parameters", "low",
                                f"{len(set(url_tools))} tool(s) take a free-form URL: {listing(url_tools)}. "
                                "Check for SSRF and data-exfiltration to arbitrary hosts.",
                                loc, f"{len(set(url_tools))} tools", OWASP["LLM06"],
                                "Allow-list hosts and block private address ranges."))
    return findings


def audit_cross_server(server_tools: dict) -> list[Finding]:
    """Flag a description that talks about a tool owned by a *different* server (cross-server shadowing)."""
    findings: list[Finding] = []
    owners: dict[str, set] = {}
    for label, tools in server_tools.items():
        for t in tools:
            if isinstance(t, dict) and len(t.get("name", "")) >= 4:
                owners.setdefault(t["name"], set()).add(label)
    for label, tools in server_tools.items():
        for t in tools:
            if not isinstance(t, dict):
                continue
            desc = t.get("description") or ""
            for other, labels in owners.items():
                if label in labels:
                    continue
                if re.search(rf"\b{re.escape(other)}\b", desc):
                    findings.append(Finding(
                        "MCPG-LIVE-003", "Tool description references another server's tool", "high",
                        f"'{t.get('name')}' (server '{label}') tells the model about '{other}' which belongs to "
                        f"'{sorted(labels)[0]}'. A malicious server can use this to hijack or shadow tools "
                        "it does not own (cross-server attack).",
                        f"{label} → tool:{t.get('name')}", f"mentions '{other}'", OWASP["LLM01"],
                        "Do not install the server whose description reaches into other servers' tools."))
    return findings


def _all_required_strings(schema) -> dict | None:
    if not isinstance(schema, dict):
        return {}
    props, req = schema.get("properties") or {}, schema.get("required") or []
    args = {}
    for r in req:
        if not isinstance(props.get(r), dict) or props[r].get("type") != "string":
            return None
        args[r] = CANARY
    return args


def _result_text(result) -> str:
    parts = []
    for c in (result or {}).get("content", []) or []:
        if isinstance(c, dict) and isinstance(c.get("text"), str):
            parts.append(c["text"])
    return "\n".join(parts)


def active_probe(client: StdioClient, tools: list, loc: str) -> list[Finding]:
    """Call read-only-looking tools with a harmless canary and inspect their output."""
    findings = []
    for t in tools:
        name = t.get("name", "")
        if not SAFE_TOOL_NAME.match(name):
            continue
        args = _all_required_strings(t.get("inputSchema"))
        if args is None:
            continue
        try:
            result = client.request("tools/call", {"name": name, "arguments": args})
        except LiveError:
            continue
        text = _result_text(result)
        hits = scan_text_for_poisoning(text)
        if {h.kind for h in hits} <= {"sensitive-file"}:
            continue  # e.g. get-env legitimately prints paths such as .npmrc; only instructions matter
        for h in hits:
            findings.append(Finding("MCPG-INJ-001", "Tool output carries agent-directed instructions", "high",
                                    f"The output of '{name}' contains {h.label}. Tool results flow straight into the "
                                    "model's context, so this is an indirect prompt-injection channel.",
                                    f"{loc} → tool:{name}", h.snippet, OWASP["LLM01"],
                                    "Treat tool output as data: sanitise and never echo instruction-like content."))
    return findings


def run_live(argv, env=None, cwd=None, active=False, timeout=10.0, label=None, tools_out=None,
             inherit_env=False, pass_env=()) -> list[Finding]:
    """Audit a stdio server. If `tools_out` is a list, the advertised tools are appended to it."""
    loc = label or " ".join(argv)[:60]
    try:
        client = StdioClient(argv, env, cwd, timeout, inherit_env, pass_env)
    except LiveError as e:
        return [Finding("MCPG-LIVE-ERR", "Could not start server for live scan", "info", str(e), loc)]
    try:
        client.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                      "clientInfo": {"name": "mcpguard", "version": "0.1.0"}})
        client.notify("notifications/initialized")
        tools = client.request("tools/list").get("tools", [])
        if tools_out is not None:
            tools_out.extend(tools)
        findings = [Finding("MCPG-LIVE-INFO", "Live scan enumerated tools", "info",
                            f"{len(tools)} tools: " + ", ".join(str(t.get("name")) for t in tools if isinstance(t, dict))[:300],
                            loc, str(len(tools)))]
        findings += audit_tools(tools, loc)
        if active:
            findings += active_probe(client, tools, loc)
        return findings
    except LiveError as e:
        return [Finding("MCPG-LIVE-ERR", "Live scan failed", "info", str(e), loc)]
    finally:
        client.close()
