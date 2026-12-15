"""Second demo: FastMCP-style tools, some vulnerable and some safe.

MCPGuard's reachability analysis should flag the `vuln_*` tools and leave the `safe_*` ones alone.
Never deploy this file.
"""
import os
import shlex
import sqlite3
import subprocess
from pathlib import Path

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("flow-demo")
BASE = Path("/srv/data").resolve()
ALLOWED = {"uptime", "date"}
db = sqlite3.connect("app.db")


def build_command(name):
    return f"ls -la {name}"


@mcp.tool()
def vuln_shell(command: str) -> str:
    """Run a command."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def vuln_indirect(folder: str) -> str:
    """Interprocedural: tainted value built into a command in a helper."""
    cmd = build_command(folder)
    return os.popen(cmd).read()


@mcp.tool()
def vuln_file(name: str) -> str:
    """Path traversal: name can be ../../etc/passwd."""
    return (BASE / name).read_text()


@mcp.tool()
def vuln_sql(user: str) -> list:
    """SQL injection."""
    return db.execute(f"SELECT * FROM users WHERE name = '{user}'").fetchall()


@mcp.tool()
def vuln_fetch(url: str) -> str:
    """SSRF / exfiltration."""
    return requests.get(url).text


@mcp.tool()
def safe_allowlist(cmd: str) -> str:
    """Validated against an allow-list."""
    if cmd not in ALLOWED:
        raise ValueError("not allowed")
    return subprocess.run([cmd], capture_output=True, text=True).stdout


@mcp.tool()
def safe_quoted(folder: str) -> str:
    """Quoted for the shell."""
    return subprocess.run(f"ls {shlex.quote(folder)}", shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def safe_sql(user: str) -> list:
    """Bound parameters."""
    return db.execute("SELECT * FROM users WHERE name = ?", (user,)).fetchall()


@mcp.tool()
def safe_path(name: str) -> str:
    """Containment check after resolving."""
    target = (BASE / name).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("outside base directory")
    return target.read_text()


@mcp.tool()
def safe_numeric(n: str) -> str:
    """Coerced to int before use."""
    return subprocess.run(["head", "-n", str(int(n)), "/etc/hosts"], capture_output=True, text=True).stdout
