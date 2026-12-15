"""Audit MCP client configuration files (claude_desktop_config.json, .cursor/mcp.json, ...)."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .models import Finding
from .rules import OWASP, SKIP_DIRS, find_secrets, looks_placeholder, mask

CONFIG_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json",
                "cline_mcp_settings.json", "mcp_settings.json"}
SENSITIVE_KEY = re.compile(r"(?i)(key|token|secret|passw(or)?d|credential|auth)")
SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass
class ServerSpec:
    name: str
    argv: list | None = None
    env: dict = field(default_factory=dict)
    url: str | None = None
    cwd: str | None = None
    source: str = ""


def discover_configs(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if _servers(_load(target)) else []
    found = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for n in filenames:
            p = Path(dirpath) / n
            if n in CONFIG_NAMES and _servers(_load(p)):
                found.append(p)
    return found


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _servers(data) -> dict:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        return mcp["servers"]
    return {}


def _package_pinned(command: str, args: list) -> bool | None:
    """True/False for npx/uvx/bunx/pipx style launchers, None if not applicable."""
    base = os.path.basename(command).lower()
    pkg = next((a for a in args if isinstance(a, str) and not a.startswith("-")), None)
    if base in ("npx", "bunx", "pnpx") and pkg:
        return bool(re.search(r".@[\w.^~<>=-]+$", pkg)) and not pkg.endswith("@latest")
    if base in ("uvx", "pipx") and pkg:
        return "==" in pkg or ("@" in pkg and not pkg.endswith("@latest"))
    return None


def check_config(path: Path, root: Path | None = None) -> tuple[list[Finding], list[ServerSpec]]:
    findings: list[Finding] = []
    specs: list[ServerSpec] = []
    data = _load(path)
    rel = str(path.relative_to(root)) if root and root.is_dir() else path.name

    for name, cfg in _servers(data).items():
        if not isinstance(cfg, dict):
            continue
        loc = f"{rel} → {name}"
        command = cfg.get("command") if isinstance(cfg.get("command"), str) else None
        args = [a for a in cfg.get("args", []) if isinstance(a, str)] if isinstance(cfg.get("args"), list) else []
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        url = cfg.get("url") if isinstance(cfg.get("url"), str) else None
        specs.append(ServerSpec(name, ([command] + args) if command else None,
                                {k: str(v) for k, v in env.items()}, url, str(path.parent), str(path)))

        def add(rule_id, title, sev, desc, evidence, owasp, fix):
            findings.append(Finding(rule_id, title, sev, desc, loc, evidence, OWASP[owasp], fix))

        # remote transport
        if url:
            u = urlparse(url)
            if u.scheme == "http" and (u.hostname or "") not in LOCAL_HOSTS:
                add("MCPG-CFG-001", "Unencrypted remote MCP endpoint", "high",
                    "Tool calls and results travel in clear text and can be read or modified in transit.",
                    url, "LLM03", "Use https:// and verify the server's identity.")
            if re.search(r"(?i)[?&](token|key|api_key|apikey|secret|access_token)=[^&]+", url):
                add("MCPG-CFG-002", "Credential embedded in MCP URL", "high",
                    "Secrets in URLs leak into logs, proxies and shell history.",
                    re.sub(r"=[^&]+", "=…", u.query), "LLM02", "Send credentials in an Authorization header instead.")
            if u.username or u.password:
                add("MCPG-CFG-002", "Credential embedded in MCP URL", "high",
                    "Basic-auth credentials in the URL leak into logs and history.",
                    f"{u.scheme}://{u.hostname}", "LLM02", "Use header-based authentication.")

        if command:
            base = os.path.basename(command).lower()
            joined = " ".join(args)
            if base in SHELLS and any(a in ("-c", "/c", "-Command") for a in args):
                add("MCPG-CFG-003", "Server launched through a shell string", "high",
                    "Launching via 'sh -c' obscures what really runs and enables injection.",
                    f"{command} {joined}"[:120], "LLM06", "Invoke the program directly with an argument list.")
            if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh", joined):
                add("MCPG-CFG-004", "Pipe-to-shell installer in launch command", "critical",
                    "Downloads and executes remote code every time the server starts.",
                    joined[:120], "LLM03", "Install a pinned, verified package once instead.")
            pinned = _package_pinned(command, args)
            if pinned is False:
                add("MCPG-CFG-005", "Unpinned package launched on every start", "medium",
                    "The latest published version is fetched and executed each run, so a compromised or "
                    "typosquatted release runs with your permissions immediately.",
                    f"{command} {joined}"[:120], "LLM03",
                    "Pin an exact version (pkg@1.2.3 / pkg==1.2.3) and verify its provenance.")
            for a in args:
                if a in ("/", "~", "$HOME", "C:\\", "C:/") or re.fullmatch(r"/(Users|home)/[^/]+/?", a):
                    add("MCPG-CFG-006", "Overly broad filesystem scope", "high",
                        "The server is given a root or entire home directory, so one injected prompt can read "
                        "SSH keys, browser data and secrets.",
                        a, "LLM06", "Scope the server to a single project directory.")

        # secrets in env
        for k, v in env.items():
            v = str(v)
            if looks_placeholder(v) or len(v) < 8:
                continue
            if SENSITIVE_KEY.search(k) or find_secrets(v):
                add("MCPG-CFG-007", "Plaintext secret in MCP config env", "high",
                    "The credential sits in a config file that is often synced, backed up or committed.",
                    f"{k}={mask(v)}", "LLM02", "Reference an OS keychain/secret manager or an environment variable.")
    return findings, specs
