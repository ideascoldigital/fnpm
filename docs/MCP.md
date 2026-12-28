# fnpm MCP server

`fnpm mcp` serves fnpm's audited install workflow to AI agents over the
[Model Context Protocol](https://modelcontextprotocol.io) on stdio. Agents
get structured tools instead of parsing CLI output, and the same policy as
the CLI applies: nothing above `max_risk` is installed without a reviewed
exception, and there is no tool to skip the audit.

## Register it

Claude Code:

```bash
claude mcp add fnpm -- fnpm mcp
```

Project-scoped, checked into the repository as `.mcp.json`:

```json
{
  "mcpServers": {
    "fnpm": {
      "command": "fnpm",
      "args": ["mcp"]
    }
  }
}
```

The Claude Code plugin registers the server for you, together with a skill
and an install hook: see [CLAUDE_CODE.md](CLAUDE_CODE.md).

Any MCP client that launches stdio servers works the same way: command
`fnpm`, argument `mcp`. The server works on the directory it was started in;
every tool also accepts a `cwd` argument to target another project.

## Tools

| Tool | Arguments | Does |
|------|-----------|------|
| `audit_package` | `packages` (required), `max_risk`, `cwd` | Audit without installing (`fnpm add --dry-run`) |
| `add_package` | `packages` (required), `dev`, `max_risk`, `filter`, `workspace_root`, `cwd` | Audit, then install; in a monorepo, into the selected workspace packages (workspace packages are linked, never fetched; adds `targets`) |
| `install` | `cwd` | Install package.json/lockfile through the supply-chain gate |
| `scan_installed` | `prod_only`, `depth` (0-5), `max_risk`, `recursive`, `filter`, `affected`, `base`, `head`, `cwd` | Audit what is in `node_modules`; in a monorepo, what each selected workspace package depends on (adds `workspace`) |
| `allow_package` | `package` as `name@exact-version` (required), `reason` (required), `cwd` | Record a reviewed exception |
| `list_allowed` | `cwd` | List reviewed exceptions |
| `adapt_package` | `package` (required), `cwd` | Generate a port + adapter from the project's usage of a package (`fnpm adapt`); never overwrites |
| `create_package` | `dir` (required), `from`, `name`, `with`, `scaffolder_args`, `no_install`, `dry_run`, `cwd` | Monorepo: create a workspace package, empty or from an audited `create-*` scaffolder (`fnpm new`) |
| `workspace_graph` | `filter`, `affected`, `base`, `head`, `cwd` | Monorepo packages, internal dependencies and build order (`fnpm graph`; adds `unlisted`) |
| `run_script` | `script` (required), `filter`, `affected`, `base`, `head`, `dry_run`, `cache`, `with_deps` (scripts), `only`, `concurrency` (1-256), `parallel`, `keep_going`, `cwd` | Run a package.json script over the workspace packages, dependencies first (`fnpm run -r`) |
| `package_age` | `package` (required), `spec` (default `latest`), `cwd` | Publish age of a version vs `minimum_release_age` |

`max_risk` is one of `safe`, `low` (default), `medium`, `high`, `critical`.

Every project tool returns the [`fnpm/v1` report](AGENTS.md#report-schema-fnpmv1)
as `structuredContent`, with the same JSON as text content for clients that
only read text. Findings include the rule, the file and line inside the
package, a snippet and the surrounding source lines.

`adapt_package` returns the [`fnpm adapt --json` document](AGENTS.md#report-schema-fnpmv1)
(usage, generated paths, `importing_files`, `next_steps`). The generated code
mirrors the package API one-to-one; `next_steps` tells the agent to review it
and reshape it toward the project's domain, which is the agent's job, not an
extra model's. If any target file exists, nothing is written and the result is
`isError: true` with `ok: false` and the conflict in `error`.

`workspace_graph` and `run_script` return the [monorepo reports](MONOREPO.md#json---json).
Without `filter` or `affected`, `run_script` covers every package that defines
the script. `filter` takes pnpm selectors (`web...`, `...@acme/ui`, `./apps/*`,
`!docs`, `[origin/main]`), each passed as one `--filter=` argument; `base` and
`head` must be git refs (never option-like). A failed task makes the result
`isError: true`, and the task's `output_tail` holds the last lines it printed.
`with_deps: ["build"]` first builds the packages each task depends on;
the repository's `turbo.json` / `nx.json` `dependsOn` is followed unless
`only: true` ([task dependencies](MONOREPO.md#task-dependencies---with-deps-turbojson-nxjson)).
`run_script` runs the project's own scripts with full access (its
`destructiveHint` is true): agents should run what the user asked for, try
`dry_run` first, and never start a script that does not end (dev servers,
watchers). It installs nothing.

`package_age` returns `{ package, spec, outcome, version, age_minutes,
required_minutes, reason }` with `outcome` = `ok`, `too_new` or `unknown`.

## Blocked is not an error

| fnpm outcome | MCP result |
|--------------|------------|
| Installed, or audited with nothing blocking | `isError: false`, `decision: installed` / `audited` |
| Refused by policy (risk, release age, exotic specifier) | `isError: false`, `decision: blocked`, `reason` and `summary.blocking` say why |
| fnpm or the package manager failed | `isError: true`, the report if there is one, plus the last 40 lines of stderr |
| Invalid arguments, unknown tool | JSON-RPC error `-32602` |

A blocked result is the tool working as intended. The agent should read the
findings of each package in `summary.blocking`, call `allow_package` only for
packages it judged safe (with a reason that says what the code does), and
call `add_package` again. The server's `instructions` (sent on `initialize`)
tell the model exactly this.

## Protocol details

- JSON-RPC 2.0, one message per line on stdin/stdout. Logs go to stderr.
- Protocol versions: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`.
  The client's version is echoed when supported; otherwise `2025-06-18` is
  offered.
- Methods: `initialize`, `ping`, `tools/list`, `tools/call`. Notifications
  (including `notifications/initialized`) are accepted and never answered.
  Batches (JSON arrays) are accepted.
- Errors: `-32700` parse error, `-32600` invalid request, `-32601` unknown
  method, `-32602` invalid params or unknown tool.
- Each tool call runs `fnpm <command> --json --yes` as a child process with
  stdin closed. Calls are isolated from each other and can never prompt.
- Package specs starting with `-`, or containing whitespace or control
  characters, are rejected before anything runs, so arguments cannot be
  smuggled in as CLI flags. Specs are passed after `--`.
- No async runtime and no extra dependencies: the server is written with
  `serde_json` only.
