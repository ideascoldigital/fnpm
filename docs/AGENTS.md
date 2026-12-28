# Using fnpm from scripts, CI and AI agents

fnpm can be driven without a terminal. Three things make that work:

- **`--json`**: the result is one JSON document on stdout. Progress, warnings
  and the wrapped package manager's own output go to stderr.
- **`--yes` / no TTY**: fnpm never prompts. It decides by the risk policy and
  **blocks** anything above it. `--yes` removes prompts; it does not accept risk.
- **Stable exit codes**: `0` ok, `2` blocked by a security policy, `1` any
  other failure.

## The review loop

```bash
# 1. Audit without installing
fnpm add sharp@^0.35.6 --dry-run --json

# 2. Read summary.blocking and, for each package, findings[].file/line/context.
#    Decide whether the behaviour is legitimate.

# 3. Record the decision, pinned to the reviewed version
fnpm allow detect-libc@2.1.2 --reason "fixed getconf/ldd --version call to detect glibc vs musl"

# 4. Install. Still audited; the reviewed exception no longer blocks.
fnpm add sharp@^0.35.6 --yes --json
```

When a run is blocked, `next_steps` in the report lists these commands with
the actual package names filled in.

Never use `--no-audit` to get past a block: it skips the scan entirely and the
report then contains no packages to review.

## MCP server

Agents that speak the Model Context Protocol can use `fnpm mcp` instead of
the CLI: the same loop as tools (`audit_package`, `allow_package`,
`add_package`, `scan_installed`, …), each returning this report as
structured content. Register it with `claude mcp add fnpm -- fnpm mcp`. A
policy block comes back as a normal result (`isError: false`,
`decision: "blocked"`). See [MCP.md](MCP.md).

## Claude Code plugin

`/plugin marketplace add ideascoldigital/fnpm` then `/plugin install fnpm@fnpm`
installs the MCP server, a `fnpm` skill with this loop, and a `PreToolUse`
hook that denies direct `npm install` / `pnpm add` / `yarn add` / `bun add`
(and `fnpm --no-audit`) with the fnpm command to run instead, and asks the
user before `fnpm allow`. See [CLAUDE_CODE.md](CLAUDE_CODE.md).

## Flags

| Flag | Commands | Effect |
|------|----------|--------|
| `--json` | all (global) | JSON result on stdout; implies non-interactive |
| `--yes`, `-y` | all (global) | never prompt; decide by policy |
| `--max-risk <level>` | `add`, `scan` | highest risk accepted without review: `safe`, `low` (default), `medium`, `high`, `critical` |
| `--cache` | `run -r` | restore unchanged tasks from the local cache (and the remote one, `FNPM_REMOTE_CACHE_URL`); tasks report `cache: hit/miss` and `cache_source: local/remote` |
| `--dry-run` | `add`, `run -r` | `add`: audit only, install nothing; `run -r`: print the task plan, run nothing |
| `--no-audit` | `add` | skip the audit (recorded as a warning) |

In a monorepo, `fnpm graph --json` and `fnpm run <script> -r --json` (or
`--filter`, `--affected`) return the workspace graph and one result per task,
plus the git `changes` behind an `--affected` or `[ref]` selection; see
[MONOREPO.md](MONOREPO.md#json---json). A failed task exits `1`, and its
`output_tail` holds the last lines it printed.

In a monorepo, `fnpm add <pkg> --filter <member>` (or from inside the member)
adds to that workspace package and reports it in `targets`; workspace packages
are linked, never fetched. `fnpm new <dir> [--from <scaffolder>] --json`
creates a workspace package (an audited `create-*` scaffolder, like `fnpm dlx`);
see [MONOREPO.md](MONOREPO.md#changing-the-workspace-fnpm-add--remove-in-a-package-fnpm-new).

In a monorepo, `fnpm scan -r` (or `--filter`, `--affected`) audits what each
workspace package depends on and adds a `workspace` array to the report: per
package, `dependencies`, `scanned`, `blocking` and `not_installed`; see
[MONOREPO.md](MONOREPO.md#auditing-a-monorepo-fnpm-scan--r).

`fnpm scan` exits with `2` only when `--max-risk` is given explicitly, so it can
gate CI without changing the default behaviour.

## `fnpm allow`

```bash
fnpm allow <pkg>@<exact-version> --reason "<why it is safe>"
fnpm allow <pkg> --any-version --reason "..."   # every version (avoid)
fnpm allow --list [--json]
fnpm allow <pkg>[@<version>] --remove
```

Exceptions live in `.fnpm/config.json` under `allow`. A reason is required and
the version must be exact unless `--any-version` is passed, so a new release of
the package gets reviewed again. Allowed packages are still scanned and appear
in every report with `allowed.reason`; they just stop counting toward
`summary.blocking`.

## Report schema (`fnpm/v1`)

```jsonc
{
  "schema": "fnpm/v1",
  "command": "add",                // add | install | scan | allow
  "ok": false,
  "decision": "blocked",           // installed | audited | blocked | failed
  "reason": "1 package(s) exceed the 'low' risk policy: detect-libc@2.1.2. …",
  "policy": {
    "max_risk": "low",
    "interactive": false,
    "minimum_release_age_minutes": 1440,
    "allow_builds": []
  },
  "requested": ["sharp@^0.35.6"],
  "packages": [                    // requested first, then by risk score
    {
      "name": "detect-libc",
      "version": "2.1.2",
      "requested": false,
      "risk_level": "medium",      // safe | low | medium | high | critical
      "risk_score": 35,
      "allowed": null,             // { "reason", "version" } when covered by fnpm allow
      "install_scripts": {},       // preinstall / install / postinstall, when present
      "findings": [
        {
          "rule": "command_execution",
          "severity": "critical",  // info | warning | critical
          "description": "Command execution method 'exec' detected",
          "file": "lib/detect-libc.js",   // path inside the package
          "line": 21,
          "snippet": "childProcess.exec",
          "context": [             // 2 lines either side, each cut to 240 chars
            { "line": 19, "text": "  if (!commandOut) {" },
            { "line": 21, "text": "    childProcess.exec(command, (err, out) => {" }
          ]
        }
      ],
      "behavioral_chains": []      // multi-step attack patterns, when detected
    }
  ],
  "summary": {
    "scanned": 4,
    "by_risk": { "medium": 1, "safe": 3 },
    "blocking": ["detect-libc@2.1.2"],   // above max_risk, no exception
    "allowed": []                        // above max_risk, covered by fnpm allow
  },
  "warnings": [],
  "next_steps": ["…", "fnpm allow detect-libc@2.1.2 --reason \"…\"", "…"]
}
```

Fields are only ever added within `fnpm/v1`. Optional fields are omitted when
empty.

`fnpm install --json` does not audit the lockfile's packages. Its report covers
the supply-chain gate (release age, exotic specifiers). Run `fnpm scan --json`
afterwards to audit what landed in `node_modules`.

`fnpm adapt <pkg> --json` prints its own document under the same schema:

```jsonc
{
  "schema": "fnpm/v1",
  "command": "adapt",
  "ok": true,
  "package": "axios",
  "adapter_dir": "src/adapters",
  "files_scanned": 12,
  "importing_files": ["src/api.ts"],
  "usage": { "default_called": false, "default_members": ["get"], "named_members": [] },
  "generated": {                      // null when no usage was found
    "port": "src/adapters/axios/axios.port.ts",   // null in JavaScript projects
    "adapter": "src/adapters/axios/axios.adapter.ts",
    "index": "src/adapters/axios/index.ts"
  },
  "ai_review": null,                  // or { "status": "ok" | "skipped", "model", "suggestions" | "error" }
  "next_steps": ["Read … they mirror the package API one-to-one", "Reshape … toward the project's domain …", "Point the files in importing_files at …"]
}
```

On failure it prints `{ "schema", "command": "adapt", "ok": false, "package",
"error" }` and exits 1. It never overwrites: if any target file exists (for
example a barrel from `fnpm add --adapter`), nothing is written.

## What each package manager enforces

`minimum_release_age` (default 1440 minutes) refuses versions published too
recently. Enforcement depends on the package manager:

| Manager | Whole dependency tree | How |
|---------|----------------------|-----|
| npm | yes | `--before=<now - age>` |
| pnpm ≥ 10.16 | yes | `--config.minimum-release-age=<minutes>` |
| bun ≥ 1.3 | yes | `--minimum-release-age=<seconds>` |
| yarn, deno, older pnpm/bun | named packages only | fnpm resolves each requested spec against the registry |

When only named packages are covered, fnpm says so in `warnings`. An exact pin
that is too new (`pkg@1.2.3`) is always refused with a clear message. A range
resolves to the newest version that is old enough.

The audit sandbox installs with the same cutoff, so the version that gets
audited is the version that gets installed.

## Known limits

- Transitive packages are audited at the version the sandbox resolves for
  their name, which can differ from the version pinned in an existing lockfile.
- The AST analyzer reports `exec`, `execSync`, `execFile`, `execFileSync`,
  `spawn`, `spawnSync` and `fork` as `command_execution` only when the receiver
  traces back to `child_process`: a `require('child_process')` /
  `require('node:child_process')` binding, an inline require, destructuring, or
  an ESM import (named, namespace or default). A module loaded with a computed
  name (`require(name)`) is treated the same way. `.exec()` on anything else, for
  example `(/re/).exec(s)`, `obj.re.exec(s)` or a parameter, is not reported.
  What remains:
  - The symbol table ignores scopes. In a file that loads `child_process`, a
    name bound to the module anywhere is treated as the module everywhere, so a
    regex that reuses that name in another function (common in minified
    bundles) is still reported as `command_execution`. Record it with
    `fnpm allow`.
  - When `child_process` reaches the call through a function parameter, an
    object property or a return value, the call is reported only as an `info`
    `possible_command_execution` finding (and only in files that load
    `child_process` or a module with a computed name), which does not change
    the risk level. The file's `child_process_import` warning still counts.
  - `.spawn()` / `.spawnSync()` on a receiver that cannot be resolved are still
    reported as `command_execution`, as before.
- Files that `oxc` cannot fully parse (syntax errors, Flow annotations,
  unsupported syntax) are analysed by the line-based fallback in
  `src/security.rs` and get an `info` `unparseable_source` finding (no risk
  weight) that names the first syntax error. When the parser gives up, the
  whole fallback runs. When it recovers, the AST findings are kept and the
  fallback only adds `command_execution`, `eval_usage`, `dynamic_function` and
  `child_process_import`-type findings on lines the AST did not already report,
  because a recovered tree can silently lack code (an invalid character at the
  top level ends the program there). What remains:
  - The fallback works line by line on text. It follows direct
    `child_process` bindings (`const cp = require(...)`, destructuring, ESM
    imports, `const run = cp.exec`) but not scopes, parameters or properties,
    and it does not see comments or strings: a `child_process` call written in
    a string or comment is still reported, one split across lines is not.
  - Its findings use the fallback's own rule ids (`system_command_execution`,
    `eval_usage`, `dynamic_function_creation`, `external_http_request`, ...),
    not the AST's (`command_execution`, `dynamic_function`). A resolved
    `child_process` call is `critical` and a receiver-less `exec(` / `spawn(`
    is a `warning`; `.exec()` on anything else is not reported.
