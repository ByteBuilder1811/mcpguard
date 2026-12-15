# Live scan of 21 real MCP servers

**Method:** each server was launched over stdio from the npm registry at a pinned version (`scripts/live_servers.txt`),
in MCPGuard's sandboxed environment (minimal env, throwaway HOME, dummy tokens only, an empty scratch directory as the
only filesystem root) and audited with `mcpguard scan --cmd ... --active`. Reproduce with
`python3 scripts/live_corpus.py scripts/live_servers.txt OUTDIR --active`.

| Server | Tools | Result | Findings |
|---|---|---|---|
| filesystem | 16 | enumerated | path params |
| memory | 9 | enumerated | none |
| sequential-thinking | 1 | enumerated | none |
| everything | 16 | enumerated | URL params |
| github | 26 | enumerated | path params |
| playwright | 25 | enumerated | exec param, exec tool, path params, URL params |
| context7 | 2 | enumerated | none |
| notion | 24 | enumerated | none |
| kubernetes | 23 | enumerated | exec param×3, exec tool, path params |
| executeautomation-playwright | 33 | enumerated | exec param, exec tool, path params, URL params |
| firecrawl | 39 | enumerated | exec param×2, path params, URL params |
| brave-search | 2 | enumerated | none |
| slack | 8 | enumerated | none |
| figma | 2 | enumerated | none |
| postgres | 1 | enumerated | none |
| sentry | 79 | enumerated | path params, URL params |
| desktop-commander | 25 | enumerated | exec param×2, long description×2, path params |
| chrome-devtools | 37 | enumerated | exec tool, path params, URL params |
| mongodb | 31 | enumerated | none |
| supabase | 37 | enumerated | exec tool |
| stripe | 0 | start-up needs network/credentials | none |

**Totals:** 20 of 21 servers enumerated, 436 tools, 31 low-to-high findings.
Stripe starts but does not complete the MCP handshake without a real key and network access; MCPGuard timed out cleanly.
Python (`uvx`) servers were not tested because `uv` is not installed on the test machine.

## What the findings are

- **Execution surfaces (14):** tools that take a free-form `command`, `code` or `script` parameter, or are named like
  an executor (`start_process`, `exec_in_pod`, `kubectl_generic`, `browser_run_code_unsafe`, `evaluate_script`,
  `execute_sql`). These are accurate and expected: the tools exist to do that. The finding says "this is the blast radius
  if the agent is manipulated", not "this is a bug".
- **Unconstrained path / URL parameters (15, one per server):** low severity, aggregated per server.
- **Overlong descriptions (2):** two tools in one server with descriptions over 4,000 characters.
- **Tool poisoning: 0. Instruction-carrying tool output: 0.** None of the 436 tool definitions, and none of the outputs of
  the read-only tools that were probed, contained agent-directed instructions. That is the expected result for popular,
  well-maintained servers, but it also means **detection of real-world malicious servers is only validated on synthetic
  examples** (the bundled vulnerable demo and the unit tests). There is no public set of confirmed-malicious MCP servers
  that I could safely test against.

## Bugs this testing found and fixed

| Problem found on real servers | Fix |
|---|---|
| "Description mentions another tool" fired 194 times, all legitimate siblings within one server | Rule now only fires **across servers** (a description reaching into another server's tools), where the real attack is |
| Path/URL parameter findings: one per tool (65 in total) | One aggregated finding per server |
| A description mentioning `.env` flagged as poisoning; a `get-env` tool printing an `.npmrc` path flagged as output injection | A sensitive-file mention alone is no longer enough; it needs an instruction pattern alongside |
| Long-description threshold (1,500) hit 18 tools | Raised to 4,000 |
| Server crashes reported only the last stack-trace line | Error message now surfaces the actual error line |
| Launched servers inherited the user's whole environment (API keys, cloud credentials) | Minimal environment and throwaway HOME by default; `--pass-env VAR` / `--inherit-env` to opt in |
| A user app-state JSON file produced poisoning hits in the static scan | JSON is only scanned for poisoning if it looks tool/config related |

Findings went from 293 to 31 on the same servers with no loss of the execution-surface findings.

## Config audit on real files

MCPGuard was run on the author's own Claude Desktop config and Claude Code state file (read-only, secrets masked).
The Claude Desktop config had no findings. Beyond that, a four-server config built from real servers
(`memory`, `sequential-thinking`, `filesystem`, `context7`) was scanned end-to-end with `--live --active`: all four
enumerated (28 tools) and the multi-server cross-reference check raised no false positives.
