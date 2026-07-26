# MCP Auth Auditor

Auth posture auditor for Model Context Protocol (MCP) servers — the third
tool in a small MCP-security portfolio alongside
[StateFuzz](https://github.com/joychopda/StateFuzz) (multi-turn session-state
bugs) and [supply-chain-hunter](https://github.com/joychopda/supply-chain-hunter)
(malicious-package detection). This one covers a different, well-documented
gap: **missing authentication, static/unscoped API keys, and scope-escalation
bugs** in deployed MCP servers.

## The gap this fills

VIPER-MCP (arXiv 2605.21392 — university researchers, static + dynamic
analysis of 39,884 open-source MCP server repos) found 106 confirmed
zero-day vulnerabilities with 67 CVE IDs assigned. Separately, Astrix's
credential audit of 5,200+ deployed MCP servers (October 2025) found 53%
rely on static API keys/PATs, only 8.5% use OAuth, and 79% pass keys via
environment variables. Neither the "no auth at all" gap nor the "one
unscoped static key for every tool" gap has a simple, runnable-in-CI tool
that checks for it. This does.

*(Correcting an earlier mix-up in the source research for this project: the
40%-zero-auth / 53%-static-key figures are not from VIPER-MCP itself — they
trace to Astrix's separate credential audit. Attributed correctly above.)*

## Three tiers

- **Tier 1 — static analysis.** Parses manifests, walks source with an
  AST guard-stack analysis, scans for hardcoded secrets. Zero risk, no
  consent needed, works on any repo including third-party ones you don't
  control.
- **Tier 2 — consented live probing.** Connects to a real MCP endpoint and
  attempts actual auth-bypass/scope-escalation calls. **Requires
  `--i-own-this-server` or `--scope-file`** — this tool will not run active
  probes against a target you haven't attested you have permission to test,
  the same authorization gate nuclei/zap use for active scanning.
- **Tier 3 — ecosystem sweep.** Batch-runs Tier 1 across a crawled
  marketplace dataset and reports **aggregate statistics only** — see
  "Scope & honesty" below for why per-server verdicts are not the default.

## Architecture

```
auditor/
├── cli.py                       # `authaudit scan|sweep`
├── core/
│   ├── models.py                # Finding/ServerReport/SweepReport, confidence-tiered scoring
│   ├── manifest_parser.py       # declared transport/auth-lib extraction
│   ├── guard_engine.py          # AST guard-stack walk -> tool entry points + their guards
│   ├── heuristics.py            # editable token dictionaries (guard/capability classification)
│   ├── secret_scanner.py        # known-shape key patterns + entropy heuristic
│   ├── static_scan.py           # Tier 1 orchestration
│   ├── live_scan.py             # Tier 2 orchestration
│   └── transport.py             # vendored from StateFuzz (same MCP handshake need)
├── checks/
│   ├── static/                  # missing_auth_guard, hardcoded_secret, unscoped_key,
│   │                            # weak_auth_scheme, env_gated_auth_bypass
│   └── live/                    # zero_auth_probe, garbage_token_probe, token_replay_probe,
│                                 # scope_escalation_probe, capability_drift_probe
├── ingest/marketplace.py        # Tier 3: pluggable ingester (CSV/JSON of repo_url+package_json)
├── reporters/                   # terminal.py, json_report.py
└── mock_server.py                # deliberately-vulnerable target used by tests/
```

Self-registering `@register_static` / `@register_live` decorators mirror the
`@register` plugin pattern in StateFuzz's `fuzzer/plugins/` and
supply-chain-hunter's `hunter/rules/` — new checks/probes are one new file,
no other code changes.

## Install & run

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"

# Tier 1: static analysis on any repo, no consent needed
authaudit scan ./path/to/mcp-server --format json

# Tier 2: live probing — only against a target you own/control
authaudit scan http://localhost:8080/mcp --tier live \
  --i-own-this-server --tool my_tool --arguments '{}'

# Tier 3: aggregate stats across a crawled marketplace dataset
authaudit sweep --input marketplace.json --format terminal

# CI gate: non-zero exit on findings at/above --fail-on (default HIGH)
authaudit scan ./target --fail-on HIGH
```

Key flags: `--tier static|live`, `--fail-on SEVERITY`, `--format
terminal|json`, `--out PATH`. Live-only: `--transport http|stdio`, `--tool`,
`--header KEY=VALUE` (repeatable), `--valid-header` (enables
`token_replay_probe`), `--low-priv-header` + `--escalation-tool` (enables
`scope_escalation_probe`).

```bash
docker build -t auth-auditor .
docker run --rm -v "$(pwd)/target-repo:/scan" auth-auditor scan /scan
```

## Real scan results

Ran Tier 1 against the official MCP reference server implementations
([modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers),
Python-based ones — `fetch`, `git`, `time`). Full JSON reports are in
[`examples/`](examples/). Headline result, and it's a genuine finding, not a
tool artifact: **all three reference servers' `list_tools`/`call_tool`
handlers carry no auth guard at all.** The reference implementation defers
trust entirely to the host process (Claude Desktop, etc.) — correct for a
purely local stdio invocation, but a real gap the moment anyone forks one of
these and exposes it over HTTP without adding their own auth layer. That's
exactly the shape of bug VIPER-MCP's dataset describes at scale.

```
$ authaudit scan modelcontextprotocol/servers/src/fetch --format terminal
HARDENED  .../src/fetch  risk=9  tiers=static  entry_points=2 (unguarded=2)
    ▸ MEDIUM   Tool handler 'list_tools' has no auth guard (missing_auth_guard, conf 0.55)
        handler reaches: no dangerous capability detected
    ▸ MEDIUM   Tool handler 'call_tool' has no auth guard (missing_auth_guard, conf 0.55)
        handler reaches: no dangerous capability detected
```

Also ran Tier 3 against a 4-record sample built from the reference repo's
npm-based servers (`memory`, `everything`, `sequentialthinking`,
`filesystem`) — see [`examples/scan_sweep.json`](examples/scan_sweep.json).
All 4 report `clean`, and that result is itself a limitation worth stating
plainly: the crawl format Tier 3 accepts is `package.json` metadata only, no
source, so on these JS-based servers Tier 1 could only run manifest/secret
checks with zero entry points to analyze — a true "nothing found" would look
identical to "nothing to look at" here. Static analysis on JS/TS source
(rather than just its manifest) is the natural next step, same gap
supply-chain-hunter documents for its own npm parser.

## Scope & honesty

* **This does not claim 100% coverage, and neither should you when citing
  it.** VIPER-MCP itself — university researchers, months of work —
  reports a 4.6% false-positive / 7.7% false-negative rate. Findings here
  carry an explicit `confidence` score and roll up into a `risk_score` +
  verdict (`critical`/`at_risk`/`hardened`/`clean`), not a boolean
  pass/fail — treat every finding as "worth a human look," not a proven
  exploit, unless it came from Tier 2 (a real, confirmed live probe).
* **Entry-point detection is heuristic.** It recognizes the reference `mcp`
  SDK's decorator shapes (`@server.call_tool()`, `@app.tool()`) and common
  hand-rolled dispatch names (`call_tool`, `handle_call_tool`). A server
  using an unrecognized dispatch pattern will show `entry_points_total: 0`
  and a note, not a false "clean" — check the `notes` field before trusting
  a clean result.
* **Capability detection under-counts library-mediated operations.** It
  flags direct calls like `subprocess.run`/`open(..., "w")` but misses the
  same risk reached through a library call (e.g. GitPython's
  `repo.index.commit(...)` instead of a raw filesystem write) — confirmed
  against the real `git` reference server above, where actual
  file-mutating capability wasn't tagged. Severity for an "unguarded, no
  dangerous capability detected" finding is deliberately lower (MEDIUM, not
  CRITICAL) specifically because this gap exists.
* **Transport detection (`manifest_parser._guess_transport_from_source`) is
  noisy.** It's a keyword-frequency fallback, not a real transport parse,
  and can mis-tag a server whose whole purpose involves HTTP (e.g. an HTTP
  *fetch* tool) as itself using HTTP *transport*. Treat `declared_transport`
  in a report as a hint, not a fact.
* **Static analysis is Python-only for v1** — same explicit limitation
  supply-chain-hunter documents for its own npm parser. A JS/TS AST walker
  is the natural extension (`guard_engine.py`'s interface doesn't change,
  only a new source-language visitor is needed).
* **Tier 3 is aggregate-stats-only by design, not a missing feature.**
  Naming individual vulnerable public servers without a disclosure process
  in place is a real harm. `SweepReport.to_dict()` drops per-server
  identity unless `--include-per-server` is explicitly passed — turn that
  on only once a responsible-disclosure workflow exists for whatever you
  find.
* **Tier 2 requires an explicit ownership attestation before any live
  probe runs** (`--i-own-this-server` / `--scope-file`), checked in
  `cli.py` before a transport is even constructed. This is a policy gate,
  not a technical one — nothing stops a user from lying about ownership,
  same as every other active-scanning tool.

## Tests

```bash
pytest tests/ -v
```

`tests/fixtures/vulnerable_server` and `tests/fixtures/clean_server` are
synthetic ground-truth servers with known bugs/known-clean guards, asserted
against directly. `tests/test_live_probes_e2e.py` spins up
`auditor/mock_server.py` (real zero-auth and presence-only-auth bugs) via
`aiohttp.test_utils.TestServer` and runs every live probe against it over
actual HTTP — same "prove it against a real bug over real traffic" bar
StateFuzz and supply-chain-hunter each hold themselves to.

```bash
ruff check . && ruff format --check . && mypy
```

## Roadmap

- JS/TS static analysis (currently Python-only)
- Library-mediated capability detection (beyond direct stdlib/subprocess calls)
- A real MCP transport parse for `manifest_parser` instead of the keyword-frequency fallback
- Per-server Tier 3 reporting, gated on a documented responsible-disclosure workflow

## Status

Actively developed. See `git log` for current state and history.
