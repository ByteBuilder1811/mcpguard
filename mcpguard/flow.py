"""Reachability analysis: does model-controlled tool input reach a dangerous call?

Python only (uses the stdlib `ast`). Tool parameters are treated as tainted sources; taint is
propagated through assignments, f-strings, concatenation, containers and calls to functions in the
same file (interprocedural, depth-limited). Reaching a sink without passing a recognised
sanitiser or allow-list guard produces a finding with the full trace.

This is a heuristic, intraprocedural-plus analysis: it will miss flows through other modules,
classes' attributes and dynamic dispatch, and it can still be wrong. It is meant to rank the
regex hits, not replace review.
"""
from __future__ import annotations

import ast
import re

from .models import Finding
from .rules import OWASP

TOOL_DECORATORS = {"tool", "call_tool"}
REGISTER_CALLS = {"add_tool", "from_function"}
SKIP_PARAMS = {"self", "cls", "ctx", "context", "session", "request"}
SANITIZERS = {"quote", "basename", "escape", "int", "float", "bool", "len", "isinstance", "secure_filename",
              "urlquote", "sanitize", "NamedTemporaryFile", "mkstemp", "mkdtemp", "TemporaryDirectory", "gettempdir"}
MAX_DEPTH = 4
MAX_TRACE = 7

SUBPROCESS = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
SHELL_FUNCS = {"os.system", "os.popen", "asyncio.create_subprocess_shell", "commands.getoutput"}
EVAL_FUNCS = {"eval", "exec", "compile"}
DESER_FUNCS = {"pickle.loads", "pickle.load", "marshal.loads", "yaml.load", "yaml.unsafe_load", "dill.loads", "cloudpickle.loads"}
PATH_READ = {"open", "os.listdir", "os.scandir", "os.walk"}
PATH_WRITE = {"os.remove", "os.unlink", "os.rmdir", "os.rename", "os.replace", "os.makedirs", "os.mkdir",
              "shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copyfile", "shutil.copytree"}
PATH_METHODS_READ = {"read_text", "read_bytes", "iterdir", "glob", "rglob"}
PATH_METHODS_WRITE = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch"}
HTTP_ROOTS = {"requests", "httpx", "urllib", "aiohttp"}  # generic names like `client` are too ambiguous
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "request", "urlopen", "fetch"}
SQL_METHODS = {"execute", "executemany", "executescript"}
DB_RECEIVER = re.compile(r"(?i)(^|[._])(cur|cursor|conn|connection|db|database|engine|session|sql|con)$")
VALIDATOR = re.compile(r"^(assert|validate|check|ensure|verify|require|sanitize|is_?allowed|is_?permitted|authorize)", re.I)
SAFE_ANNOTATION = re.compile(r"^(Optional\[)?(int|float|bool)\]?( \| None)?$")


def _terminates(body) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break))


def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _guard(test):
    """Return (names, positive) if `test` looks like a validation check, else None."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        g = _guard(test.operand)
        return (g[0], not g[1]) if g else None
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn)):
        return _names(test.left), isinstance(test.ops[0], ast.In)
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.func.attr in {
            "startswith", "is_relative_to", "isalnum", "isdigit", "isidentifier", "fullmatch", "match", "isalpha"}:
        return _names(test), True
    if isinstance(test, ast.BoolOp):
        parts = [_guard(v) for v in test.values]
        if all(parts):
            pos = {p[1] for p in parts}
            if len(pos) == 1:
                return set().union(*(p[0] for p in parts)), pos.pop()
    return None


class Analyzer:
    def __init__(self, tree: ast.Module, rel: str):
        self.rel, self.tree = rel, tree
        self.findings: dict = {}
        self.funcs: dict = {}
        self.aliases: dict = {}
        self._summary: dict = {}
        self._stack: list = []
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.funcs.setdefault(n.name, n)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    self.aliases[(a.asname or a.name).split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.aliases[a.asname or a.name] = f"{n.module}.{a.name}"

    # ----------------------------------------------------------- naming
    def resolve(self, node) -> str | None:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value)
            return f"{base}.{node.attr}" if base else f"?.{node.attr}"
        return None

    # ---------------------------------------------------------- entry
    def tool_functions(self):
        registered = set()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call):
                name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
                if name in REGISTER_CALLS:
                    registered |= {a.id for a in n.args if isinstance(a, ast.Name)}
        for fn in self.funcs.values():
            decs = [d.func if isinstance(d, ast.Call) else d for d in fn.decorator_list]
            if fn.name in registered or any(
                    (d.attr if isinstance(d, ast.Attribute) else getattr(d, "id", "")) in TOOL_DECORATORS for d in decs):
                yield fn

    @staticmethod
    def _params(fn):
        a = fn.args
        allargs = a.posonlyargs + a.args + a.kwonlyargs + ([a.vararg] if a.vararg else []) + ([a.kwarg] if a.kwarg else [])
        out = []
        for p in allargs:
            ann = ast.unparse(p.annotation) if p.annotation else ""
            if p.arg in SKIP_PARAMS or "Context" in ann or "Literal[" in ann or SAFE_ANNOTATION.match(ann):
                continue  # framework objects and non-free-text types cannot carry an injection
            out.append(p.arg)
        return out

    def run(self):
        for fn in self.tool_functions():
            taint = {p: (f"tool '{fn.name}' parameter '{p}'",) for p in self._params(fn)}
            self.analyze(fn, taint, 0)
        return list(self.findings.values())

    # --------------------------------------------------------- analysis
    def analyze(self, fn, tainted: dict, depth):
        key = (fn.name, frozenset(tainted))
        if key in self._summary:
            return self._summary[key]
        if depth > MAX_DEPTH or fn.name in self._stack:
            return None
        self._stack.append(fn.name)
        env = dict(tainted)
        ret = [None]
        self._block(fn.body, env, depth, ret)
        self._stack.pop()
        self._summary[key] = ret[0]
        return ret[0]

    @staticmethod
    def _merge(*envs):
        out = {}
        for e in envs:
            for k, v in e.items():
                if v is not None and out.get(k) is None:
                    out[k] = v
                else:
                    out.setdefault(k, v)
        return out

    def _block(self, stmts, env, depth, ret):
        for s in stmts:
            self._stmt(s, env, depth, ret)

    def _own_exprs(self, s):
        if isinstance(s, (ast.Expr, ast.Assign, ast.AugAssign, ast.Return, ast.AnnAssign)):
            return [s.value] if getattr(s, "value", None) is not None else []
        if isinstance(s, (ast.If, ast.While, ast.Assert)):
            return [s.test]
        if isinstance(s, (ast.For, ast.AsyncFor)):
            return [s.iter]
        if isinstance(s, (ast.With, ast.AsyncWith)):
            return [i.context_expr for i in s.items]
        if isinstance(s, ast.Raise):
            return [s.exc] if s.exc else []
        return []

    def _stmt(self, s, env, depth, ret):
        for e in self._own_exprs(s):
            for call in (n for n in ast.walk(e) if isinstance(n, ast.Call)):
                self._sink(call, env, depth)
                if self._callee(call)[0] is not None:
                    self._call_taint(call, env, depth)  # analyse same-file callees even if result unused

        if isinstance(s, ast.Assign):
            t = self.taint(s.value, env, depth)
            for tgt in s.targets:
                self._bind(tgt, t, env, s.lineno)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self._bind(s.target, self.taint(s.value, env, depth), env, s.lineno)
        elif isinstance(s, ast.AugAssign):
            t = self.taint(s.value, env, depth) or self.taint(s.target, env, depth)
            self._bind(s.target, t, env, s.lineno)
        elif isinstance(s, ast.Return) and s.value is not None:
            t = self.taint(s.value, env, depth)
            if t and ret[0] is None:
                ret[0] = t
        elif isinstance(s, ast.Expr) and isinstance(s.value, (ast.Call, ast.Await)):
            call = s.value.value if isinstance(s.value, ast.Await) else s.value
            if isinstance(call, ast.Call) and VALIDATOR.match((self.resolve(call.func) or "").rsplit(".", 1)[-1]):
                for a in call.args:  # `validate_path(p)` as a statement: p is validated if it returns
                    for n in _names(a):
                        env[n] = None
        elif isinstance(s, ast.Assert):
            g = _guard(s.test)
            if g and g[1]:
                for n in g[0]:
                    env[n] = None
        elif isinstance(s, ast.If):
            g = _guard(s.test)
            body_env, else_env = dict(env), dict(env)
            if g and g[1]:
                for n in g[0]:
                    body_env[n] = None
            self._block(s.body, body_env, depth, ret)
            self._block(s.orelse, else_env, depth, ret)
            if _terminates(s.body):  # only the else path falls through
                merged = else_env
                if g and not g[1]:  # `if not valid(x): raise` -> x is validated afterwards
                    for n in g[0]:
                        merged[n] = None
            else:
                merged = self._merge(body_env, else_env)
            env.clear()
            env.update(merged)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self._bind(s.target, self.taint(s.iter, env, depth), env, s.lineno)
            for _ in range(2):
                self._block(s.body, env, depth, ret)
            self._block(s.orelse, env, depth, ret)
        elif isinstance(s, ast.While):
            for _ in range(2):
                self._block(s.body, env, depth, ret)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, self.taint(item.context_expr, env, depth), env, s.lineno)
            self._block(s.body, env, depth, ret)
        elif isinstance(s, ast.Try):
            pre = dict(env)
            self._block(s.body, env, depth, ret)
            branches = [env]
            for h in s.handlers:
                he = dict(pre)
                self._block(h.body, he, depth, ret)
                branches.append(he)
            merged = self._merge(*branches)
            env.clear()
            env.update(merged)
            self._block(s.orelse, env, depth, ret)
            self._block(s.finalbody, env, depth, ret)

    def _bind(self, target, t, env, line):
        if isinstance(target, ast.Name):
            env[target.id] = (t + (f"`{target.id}` (line {line})",))[-MAX_TRACE:] if t else None
        elif isinstance(target, (ast.Tuple, ast.List)):
            for el in target.elts:
                self._bind(el, t, env, line)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, t, env, line)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            base = target
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name) and t:
                env[base.id] = env.get(base.id) or t

    # ------------------------------------------------------------ taint
    def taint(self, e, env, depth):
        if e is None or isinstance(e, ast.Constant):
            return None
        if isinstance(e, ast.Name):
            return env.get(e.id)
        if isinstance(e, ast.JoinedStr):
            return self._any(e.values, env, depth)
        if isinstance(e, ast.FormattedValue):
            return self.taint(e.value, env, depth)
        if isinstance(e, ast.BinOp):
            return self._any([e.left, e.right], env, depth)
        if isinstance(e, ast.BoolOp):
            return self._any(e.values, env, depth)
        if isinstance(e, ast.IfExp):
            return self._any([e.body, e.orelse], env, depth)
        if isinstance(e, (ast.Attribute, ast.Subscript, ast.Starred, ast.Await)):
            return self.taint(e.value, env, depth)
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return self._any(e.elts, env, depth)
        if isinstance(e, ast.Dict):
            return self._any([v for v in e.values if v is not None], env, depth)
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._comp(e, [e.elt], env, depth)
        if isinstance(e, ast.DictComp):
            return self._comp(e, [e.key, e.value], env, depth)
        if isinstance(e, ast.Call):
            return self._call_taint(e, env, depth)
        return None

    def _any(self, nodes, env, depth):
        for n in nodes:
            t = self.taint(n, env, depth)
            if t:
                return t
        return None

    def _comp(self, node, elts, env, depth):
        local = dict(env)
        for g in node.generators:
            self._bind(g.target, self.taint(g.iter, local, depth), local, getattr(g.iter, "lineno", 0))
        return self._any(elts, local, depth)

    def _callee(self, call):
        f = call.func
        if isinstance(f, ast.Name) and f.id in self.funcs:
            return self.funcs[f.id], False
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls") \
                and f.attr in self.funcs:
            return self.funcs[f.attr], True
        return None, False

    def _call_taint(self, call, env, depth):
        name = self.resolve(call.func) or ""
        last = name.rsplit(".", 1)[-1]
        if last in SANITIZERS:
            return None
        fn, is_method = self._callee(call)
        args = list(call.args) + [k.value for k in call.keywords]
        if fn is not None:
            params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
            if is_method and params:
                params = params[1:]
            tainted = {}
            for p, a in zip(params, call.args):
                t = self.taint(a, env, depth)
                if t:
                    tainted[p] = (t + (f"passed to {fn.name}() (line {call.lineno})",))[-MAX_TRACE:]
            for k in call.keywords:
                t = self.taint(k.value, env, depth)
                if t and k.arg:
                    tainted[k.arg] = (t + (f"passed to {fn.name}() (line {call.lineno})",))[-MAX_TRACE:]
            return self.analyze(fn, tainted, depth + 1) if tainted else None
        # unknown call: receiver or any argument taints the result
        recv = self.taint(call.func.value, env, depth) if isinstance(call.func, ast.Attribute) else None
        return recv or self._any(args, env, depth)

    # ------------------------------------------------------------ sinks
    def _emit(self, rule, title, sev, call, trace, owasp, what):
        key = (rule, call.lineno)
        if key in self.findings:
            return
        sink = f"{(self.resolve(call.func) or 'call').replace('?.', '.')}() at line {call.lineno}"
        path = " → ".join(list(trace)[-MAX_TRACE:] + [sink])
        self.findings[key] = Finding(
            rule, title, sev,
            f"Model-controlled tool input reaches {what} with no recognised validation. Flow: {path}. "
            "A prompt-injected agent can steer this call.",
            f"{self.rel}:{call.lineno}", path[-160:], OWASP[owasp],
            "Validate against an allow-list, avoid building commands/queries from strings, and sandbox the call.")

    def _sink(self, call, env, depth):
        name = self.resolve(call.func) or ""
        last = name.rsplit(".", 1)[-1]
        first = call.args[0] if call.args else None
        t0 = self.taint(first, env, depth) if first is not None else None
        kw = {k.arg: k.value for k in call.keywords if k.arg}

        # command execution
        is_sub = name.startswith("subprocess.") and last in SUBPROCESS
        if is_sub or name in SHELL_FUNCS:
            shell = name in SHELL_FUNCS or (isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True) \
                or (isinstance(kw.get("shell"), ast.Name))
            cmd = first if first is not None else kw.get("args")
            if cmd is not None:
                if isinstance(cmd, (ast.List, ast.Tuple)) and not shell:
                    head = self.taint(cmd.elts[0], env, depth) if cmd.elts else None
                    rest = self._any(cmd.elts[1:], env, depth)
                    if head:
                        self._emit("MCPG-FLOW-001", "Tool input chooses the executable", "high", call, head, "LLM06",
                                   "the program being executed")
                    elif rest:
                        self._emit("MCPG-FLOW-001", "Tool input reaches command arguments", "medium", call, rest,
                                   "LLM06", "arguments of an executed command (argument injection)")
                else:
                    t = self.taint(cmd, env, depth)
                    if t:
                        self._emit("MCPG-FLOW-001", "Tool input reaches a shell command",
                                   "critical" if shell else "high", call, t, "LLM06", "command execution")
            return

        if name in EVAL_FUNCS and t0:
            return self._emit("MCPG-FLOW-002", "Tool input reaches eval/exec", "critical", call, t0, "LLM05",
                              "dynamic code evaluation")
        if name in DESER_FUNCS and t0:
            return self._emit("MCPG-FLOW-003", "Tool input reaches unsafe deserialisation", "high", call, t0,
                              "LLM05", "an unsafe deserialiser")
        if last in SQL_METHODS and t0 and isinstance(call.func, ast.Attribute) \
                and DB_RECEIVER.search((self.resolve(call.func.value) or "").replace("?.", ".")):
            return self._emit("MCPG-FLOW-006", "Tool input reaches a SQL query string", "high", call, t0, "LLM05",
                              "SQL text (injection) instead of bound parameters")
        if name in PATH_WRITE and t0:
            return self._emit("MCPG-FLOW-004", "Tool input chooses a path that is modified or deleted", "high", call,
                              t0, "LLM06", "a filesystem write/delete path")
        if name in PATH_READ and t0:
            write = name == "open" and any(isinstance(m, ast.Constant) and isinstance(m.value, str)
                                           and set(m.value) & set("wax+")
                                           for m in list(call.args[1:2]) + [kw.get("mode")] if m is not None)
            return self._emit("MCPG-FLOW-004", "Tool input chooses a file path", "high" if write else "medium",
                              call, t0, "LLM06", "a filesystem path (traversal)")
        if isinstance(call.func, ast.Attribute) and last in PATH_METHODS_READ | PATH_METHODS_WRITE:
            recv = self.taint(call.func.value, env, depth)
            if recv:
                sev = "high" if last in PATH_METHODS_WRITE else "medium"
                return self._emit("MCPG-FLOW-004", "Tool input chooses a file path", sev, call, recv, "LLM06",
                                  "a filesystem path (traversal)")
        if last in HTTP_METHODS and (set(name.split(".")[:-1]) & HTTP_ROOTS) and isinstance(call.func, ast.Attribute):
            url = first if first is not None else kw.get("url")
            t = self.taint(url, env, depth) if url is not None else None
            if t:
                self._emit("MCPG-FLOW-005", "Tool input chooses an outbound URL", "medium", call, t, "LLM06",
                           "an outbound HTTP request (SSRF / exfiltration)")


def analyze_source(text: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    return Analyzer(tree, rel).run()
