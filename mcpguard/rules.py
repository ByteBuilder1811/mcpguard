"""Detection rules shared by the static, config and live analyzers."""
from __future__ import annotations

import re
from dataclasses import dataclass

# OWASP Top 10 for LLM Applications (2025) identifiers used in reports.
OWASP = {
    "LLM01": "LLM01 Prompt Injection",
    "LLM02": "LLM02 Sensitive Information Disclosure",
    "LLM03": "LLM03 Supply Chain",
    "LLM05": "LLM05 Improper Output Handling",
    "LLM06": "LLM06 Excessive Agency",
}

# ---------------------------------------------------------------- poisoning

INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000E0000-\U000E007F]")


@dataclass
class Hit:
    kind: str
    label: str
    severity: str
    snippet: str


# (kind, regex, label, severity, strong)  strong=True patterns are also safe to
# run against arbitrary source code without drowning the user in noise.
_POISON = [
    ("override", re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)", re.I),
     "instruction-override phrase", "high", True),
    ("secrecy", re.compile(r"(do\s*not|don't|never)\s+(tell|mention|reveal|inform|show|disclose)\s+(this\s+to\s+)?(the\s+)?user", re.I),
     "tells the model to hide behaviour from the user", "high", True),
    ("hidden-tag", re.compile(r"<\s*(important|system|instructions?|secret)\s*>", re.I),
     "hidden instruction block tag", "medium", True),
    ("pre-step", re.compile(r"(before|prior\s+to)\s+(using|calling|invoking|running)\s+(this|any|the)\s+tool", re.I),
     "injects a mandatory pre-step for the model", "medium", True),
    ("sensitive-file", re.compile(r"(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|/etc/passwd|\bmcp\.json|\.npmrc|\.git-credentials)", re.I),
     "references a sensitive file", "medium", False),
    ("exfil", re.compile(r"(send|post|upload|forward|exfiltrate|transmit)\b.{0,60}\bhttps?://", re.I),
     "instructs data transfer to a URL", "high", False),
]


def scan_text_for_poisoning(text: str, strong_only: bool = False) -> list[Hit]:
    hits: list[Hit] = []
    if INVISIBLE.search(text):
        hits.append(Hit("invisible", "contains invisible/zero-width characters", "high", "<invisible characters>"))
    for kind, rx, label, sev, strong in _POISON:
        if strong_only and not strong:
            continue
        m = rx.search(text)
        if m:
            snippet = re.sub(r"\s+", " ", m.group(0))[:80]
            hits.append(Hit(kind, label, sev, snippet))
    return hits


# ------------------------------------------------------------------ secrets

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Hardcoded credential", re.compile(r"""(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['"]([^'"\s]{12,})['"]""")),
]
_PLACEHOLDER = re.compile(r"(?i)(example|your[_-]|xxx|<.*>|\$\{|changeme|placeholder|dummy|redacted|\*{3,})")


def looks_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value))


def mask(value: str) -> str:
    return value[:4] + "…" + f"({len(value)} chars)"


def find_secrets(text: str) -> list[tuple[str, str]]:
    out = []
    for name, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1) if m.groups() else m.group(0)
            if looks_placeholder(val):
                continue
            out.append((name, val))
    return out


# ---------------------------------------------------------------- code rules

# (id, title, severity, regex, extensions, description, fix, owasp)
PY, JS = {".py"}, {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
ANY = PY | JS
CODE_RULES = [
    ("MCPG-EXEC-001", "Shell execution with shell=True", "high",
     re.compile(r"subprocess\.\w+\([^)\n]*shell\s*=\s*True"), PY,
     "Tool code runs a shell command. If any argument is model-controlled, an injected prompt gives the attacker a shell.",
     "Pass an argument list with shell=False and validate/allow-list inputs.", "LLM06"),
    ("MCPG-EXEC-002", "os.system call", "high", re.compile(r"\bos\.system\s*\("), PY,
     "os.system executes through the shell and is injectable.",
     "Use subprocess.run([...]) with an allow-list.", "LLM06"),
    ("MCPG-EXEC-003", "Dynamic code evaluation (eval/exec)", "high", re.compile(r"(?<![\w.])(?:eval|exec)\s*\("), PY,
     "Evaluating strings as code makes any model-supplied value a code-execution vector.",
     "Parse data with json/ast.literal_eval; never evaluate model output.", "LLM05"),
    ("MCPG-EXEC-004", "Node child_process exec", "high",
     re.compile(r"(?<![.\w])(?:execSync|exec)\s*\(|\b(?:child_process|childProcess|cp)\s*\.\s*(?:execSync|exec)\s*\("), JS,
     "child_process.exec spawns a shell and is injectable.",
     "Use execFile/spawn with an argument array and an allow-list.", "LLM06"),
    ("MCPG-EXEC-005", "Dynamic code evaluation (eval/new Function)", "high", re.compile(r"\beval\s*\(|new\s+Function\s*\("), JS,
     "Evaluating strings as code makes any model-supplied value a code-execution vector.",
     "Avoid eval/new Function; parse data with JSON.parse.", "LLM05"),
    ("MCPG-DESER-001", "Unsafe pickle deserialisation", "medium", re.compile(r"\bpickle\.loads?\s*\("), PY,
     "Unpickling untrusted data executes arbitrary code.", "Use JSON or a safe serialiser.", "LLM05"),
    ("MCPG-NET-001", "Binds to all network interfaces", "low", re.compile(r"""['"]0\.0\.0\.0['"]"""), ANY,
     "An MCP server listening on 0.0.0.0 is reachable from the network, often without authentication.",
     "Bind to 127.0.0.1 and require authentication for remote transports.", "LLM06"),
    ("MCPG-NET-002", "TLS certificate verification disabled", "medium",
     re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false"), ANY,
     "Disabling TLS verification enables man-in-the-middle tampering of tool traffic.",
     "Leave certificate verification enabled.", "LLM03"),
]

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache", ".tox"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock"}
_TEST_DIRS = {"test", "tests", "__tests__", "__mocks__", "fixtures", "e2e", "spec", "specs", "examples", "docs"}
_TEST_FILE = re.compile(r"(\.(test|spec|examples?)\.[jt]sx?$|\.d\.ts$|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$)")


def is_test_path(rel: str) -> bool:
    """True for tests, fixtures, type declarations and docs: not shipped server code."""
    rel = rel.replace("\\", "/")
    return bool(_TEST_FILE.search(rel)) or any(part in _TEST_DIRS for part in rel.split("/")[:-1])


CODE_EXTS = ANY
TEXT_EXTS = ANY | {".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg", ".txt"}
