# Corpus scan: 20 public MCP server repositories

**Method:** shallow-cloned 20 popular public MCP server / SDK repositories (`scripts/repos.txt`) and ran
`mcpguard scan` (static + config checks, tests/fixtures/docs excluded). Nothing was installed or executed.

**Read this first:** these are *heuristic hits that need human review*, not confirmed vulnerabilities.
Manual sampling of the results showed that most `child_process` hits are fixed-string commands in build or
release scripts (not model-controlled), most "secret" hits are mock or placeholder values, and the
"pre-step" hits are mostly legitimate usage hints in tool docs. No individual project is named here on purpose.

| Rule | Finding | Severity | Repos affected | % |
|---|---|---|---|---|
| MCPG-NET-001 | Binds to all network interfaces | low | 10 | 50.0% |
| MCPG-EXEC-004 | Node child_process exec | high | 7 | 35.0% |
| MCPG-POISON-001 | Possible tool poisoning: injects a mandatory pre-step for the model | medium | 5 | 25.0% |
| MCPG-EXEC-001 | Shell execution with shell=True | high | 3 | 15.0% |
| MCPG-CFG-005 | Unpinned package launched on every start | medium | 3 | 15.0% |
| MCPG-EXEC-003 | Dynamic code evaluation (eval/exec) | high | 3 | 15.0% |
| MCPG-SEC-001 | Hardcoded secret: Hardcoded credential | high | 3 | 15.0% |
| MCPG-FLOW-004 | Tool input chooses a file path | medium | 2 | 10.0% |
| MCPG-EXEC-002 | os.system call | high | 1 | 5.0% |
| MCPG-DESER-001 | Unsafe pickle deserialisation | medium | 1 | 5.0% |
| MCPG-FLOW-006 | Tool input reaches a SQL query string | high | 1 | 5.0% |

## What this does show

- A large share of servers ship at least one code-execution surface (`child_process`, `shell=True`, `eval`/`exec`).
  Whether it is reachable from model input is the question a reviewer, or MCPGuard's live parameter checks, must answer.
- Half bind to `0.0.0.0` somewhere, which is only safe with authentication in front.
- The first run reported 18 of 20 repos with a high finding; tightening the rules (ignoring tests, `.d.ts`, `RegExp.exec`)
  removed most of that. Precision work on the remaining rules is the main item on the roadmap.

## Reachability pass (Python and TypeScript/JavaScript)

Running the taint analysis over the same clones: **7 flow findings in 2 of 20 repos**, all Python (SQL and file-path
flows in tools whose purpose is to run a query or touch a workspace, so read them as "this tool accepts model-chosen
SQL/paths, check it is sandboxed or read-only", not as proven exploits). The TypeScript analyzer traced
**286 tool handlers** across 13 repos and reported **no** flows to command execution, eval, files, URLs or SQL.

What that does and does not mean:

- Regex alone flagged `child_process` in 7 repos and `eval`/`exec`/`shell=True` in 6; the reachability pass found no
  model-controlled path to those calls in the handlers it could follow. That is a real reduction in noise, not a clean bill of health.
- Absence of a flow finding means "not shown reachable", never "unreachable": exec calls behind socket handlers,
  plugin entry points, other modules, or handler styles the analyzer does not recognise are invisible to it. Three repos
  in the corpus registered tools in a way it did not recognise at all (0 handlers found).
- The first TS run produced two false positives (a call guarded by an `assertPermitted(...)` validator, and a code
  sample in an `*.examples.ts` file). Both were fixed and are covered by tests; earlier Python false positives (a memcached
  `client.get(key)` treated as HTTP, a non-SQL `.execute()`, temp-file names) likewise.
