# CLAUDE.md

Project context for Claude Code and other LLM agents.

## Project Overview

FNPM ("F*ck NPM") is a unified package manager interface built in Rust. It wraps npm, yarn, pnpm, bun, and deno behind a single CLI while providing three-layer security auditing against supply chain attacks.

For full details see `README.md` and `llms.txt`.

## Build & Validation Commands

```bash
make fmt          # Format code
make clippy       # Run linter (must pass with zero warnings)
make test         # Run all tests
make dev          # fmt + clippy + test (standard workflow)
make build        # Debug build
make build-release # Release build
make install      # Install binary locally
```

Always run `make fmt`, `make clippy`, and `make test` before finishing any task.

## Key Source Files

| File | Purpose |
|------|---------|
| `src/main.rs` | CLI entry point and command routing |
| `src/lib.rs` | Library root, re-exports modules |
| `src/config.rs` | Configuration management (`.fnpm/config.json`, incl. `allow` exceptions) |
| `src/output.rs` | `--json` / `--yes` modes, `say!` macro, `Blocked` error and exit codes |
| `src/report.rs` | `fnpm/v1` JSON report and the `--max-risk` policy |
| `src/release_age.rs` | `minimum_release_age`: native PM flags + npm range resolution |
| `src/mcp.rs` | `fnpm mcp`: stdio MCP server; tools run `fnpm … --json --yes` as child processes (incl. `workspace_graph` / `run_script` / `create_package` for monorepos) |
| `src/agent_hook.rs` | `fnpm hook claude-code` (hidden): Claude Code PreToolUse hook; shell-command classifier that denies direct PM installs |
| `plugins/fnpm/` | Claude Code plugin (MCP server, `fnpm` skill, hook); marketplace in `.claude-plugin/marketplace.json` |
| `src/security.rs` | Security scanner: install scripts, source code analysis, behavioral chains |
| `src/ast_security_analyzer.rs` | AST-based JavaScript analysis using `oxc` (symbol table, variable tracking) |
| `src/adapt.rs` | `fnpm adapt`: AST usage scan → anti-corruption layer (port + adapter) generation |
| `src/ai_review.rs` | Optional local Ollama review of generated layers (advisory only; `--ai` flag or `ai.enabled` config) |
| `src/workspace.rs` | Monorepo graph: discovers members from `pnpm-workspace.yaml` / `package.json` `workspaces` / `deno.json` / `nx.json` (Nx integrated), edges, pnpm-style `--filter` selectors |
| `src/nx_workspace.rs` | Nx integrated workspaces: `project.json` projects (via git), edges from source imports (oxc) + root `tsconfig.base.json` `paths` + `implicitDependencies`, external deps per project; `fnpm run` asks the repo's own Nx for inferred targets (`nx graph --file`) and runs `nx run p:t --excludeTaskDependencies --outputStyle=static` |
| `src/affected.rs` | Packages changed since a git ref (merge base → working tree or `--head`); root manifest/config changes affect every package |
| `src/lockfile_diff.rs` | Per-package impact of a `pnpm-lock.yaml` / `package-lock.json` change (walks each importer's resolved tree; falls back to every package) |
| `src/task_cache.rs` | `--cache`: SHA-256 task keys (package files via git, deps' hashes, root files, env), outputs = files the task wrote (snapshot diff), entries outside the repo |
| `src/remote_cache.rs` | Remote cache client (Turborepo API, env-only config incl. `TURBO_*` fallback); never fails a run. Artifact format (DEFLATE via `flate2`, verified before inflating, bounded) + SHA-256/HMAC trailer live in `task_cache.rs` (`pack`/`unpack`) |
| `src/task_pipeline.rs` | Task dependencies across scripts: `--with-deps` plus `dependsOn` read (never written) from `turbo.json` / `nx.json` / `project.json` / `package.json` `nx` (JSONC tolerated) |
| `src/workspace_deps.rs` | `fnpm add/remove` aimed at workspace members (`--filter`, cwd member, `-w`): registry packages via the PM from the member's dir, workspace packages linked in package.json (order/indent kept); `fnpm new` helpers (scaffolder naming, scope, coverage) |
| `src/workspace_audit.rs` | `fnpm scan -r/--filter/--affected`: each member's dependencies resolved Node-style from its own dir (hoisted, nested, pnpm store), workspace packages skipped, one audit per installed copy |
| `src/task_runner.rs` | Runs a script over workspace packages in topological order with bounded concurrency |
| `src/workspace_cli.rs` | `fnpm run -r/--filter` and `fnpm graph` commands (human + `fnpm/v1` JSON) |
| `src/detector.rs` | Package manager detection via lockfiles |
| `src/hooks.rs` | Shell hook system for intercepting package manager commands |
| `src/ui.rs` | Live audit view for intercepted executors (IdeasCol logo-dot loader + step rail); plain lines off-TTY |
| `src/exec_intercept.rs` | Executor interception (npx, pnpx, bunx, dx, `<pm> dlx`): what an invocation fetches, real-binary lookup |
| `src/package_manager.rs` | Trait definition for package managers |
| `src/package_managers/` | Individual implementations (npm, yarn, pnpm, bun, deno) |
| `src/doctor.rs` | System diagnostics |

## Security Architecture

Three-layer protection runs **before** package installation:

1. **Install scripts** — scans `preinstall`, `install`, `postinstall` for suspicious commands
2. **Source code** — AST analysis (`analyze_source` returns findings plus a `ParseStatus`). Files `oxc` cannot fully parse go through the line-based fallback (`regex_findings` in `src/security.rs`) and get an `Info` `unparseable_source` finding: the whole fallback when the parser gives up, and only the AST-equivalent rules on lines the AST did not report when it recovered (a recovered tree can lack code). See `docs/AGENTS.md`, Known limits
3. **Transitive dependencies** — recursive scanning of the dependency tree

### AST Security Analyzer

The `SecurityVisitor` in `src/ast_security_analyzer.rs` builds a **symbol table** (`tracked_vars: HashMap<String, VarKind>`) in a first pass over the whole file, so declaration order does not matter. A binding can only be upgraded to a riskier kind, never downgraded (the table ignores scopes):

- `VarKind::Regex` — `/pattern/`, `new RegExp(...)`, `RegExp(...)`, `RegExp.prototype`
- `VarKind::ChildProcess` — the `child_process` module: `require('child_process')` / `node:` / `__require` / `createRequire(...)(...)`, ESM default or namespace imports, `await import()`
- `VarKind::ChildProcessMethod(name)` — a function taken from it: `const { exec } = require(...)`, `import { exec } from ...`
- `VarKind::Require` — a `require`-like function (`createRequire(...)`, aliases of `require`)
- `VarKind::DynamicModule` — a module loaded with a computed specifier (`require(name)`)

`exec`/`execSync`/`execFile`/`execFileSync`/`spawn`/`spawnSync`/`fork` are reported as `command_execution` only when the callee resolves to `child_process`; `regex.exec()` and other unknown receivers are not (in files that load `child_process`, an unresolved receiver becomes an `Info` finding that adds no risk).

## Machine Interface

fnpm must stay drivable by scripts and agents (see `docs/AGENTS.md`):

- In JSON mode stdout carries exactly one JSON document. Human output goes through `say!` (stdout normally, stderr in JSON mode); wrapped package-manager commands use `.stdout(output::child_stdout())`.
- Never prompt unless `output::is_interactive()`. Unattended runs block above policy, they never accept.
- Security refusals return `output::blocked(...)` so the process exits with code 2.
- Every command that installs must pass `enforce_supply_chain_gate` and append the args it returns.

## Testing

```bash
cargo test --lib ast_security_analyzer   # AST analyzer unit tests
cargo test --test security_tests         # Security integration tests
cargo test --test integration_tests      # CLI integration tests
cargo test --test agent_mode_tests       # --json / --yes / exit codes / fnpm allow
cargo test --test mcp_tests              # fnpm mcp over stdio
cargo test --test agent_hook_tests       # fnpm hook claude-code stdin/stdout contract
cargo test --test workspace_tests        # fnpm graph / fnpm run -r / --affected / --cache (+ in-process remote server) / add --filter / new on a real npm workspace + git; Nx integrated fixture (fake nx on unix)
cargo test --all-features                # Everything
```

## Conventions

- **Language**: All code, comments, and documentation must be in English.
- **Primary language**: Rust.
- **Dependencies**: Avoid adding new dependencies without clear justification.
- **Platforms**: Maintain compatibility with macOS, Linux, and Windows.
- **Tests**: Add or update tests when behavior changes.

## Skills & Commands

- `skills/fnpm-dev/SKILL.md` — standard development workflow
- `skills/fnpm-security/SKILL.md` — security audit workflow
- `plugins/fnpm/skills/fnpm/SKILL.md` — user-facing skill shipped in the Claude Code plugin: how an agent installs packages *with* fnpm (not for developing fnpm). Keep it in sync with the CLI flags and the `fnpm/v1` report
- `commands/dev-check.md` — checklist for standard changes
- `commands/security-check.md` — security review checklist
- `commands/release-smoke.md` — pre-release smoke tests

## Documentation

All docs live in `docs/`. Key files:

- `docs/SECURITY.md` — security system architecture
- `docs/TRANSITIVE_SECURITY.md` — transitive dependency scanning
- `docs/HOOKS.md` — hook system details
- `docs/AST_ANALYSIS_GUIDE.md` — AST analysis guide
- `docs/CLAUDE_CODE.md` — Claude Code plugin, install hook rules
- `docs/MONOREPO.md` — monorepo graph and runner; its design rules (read, never write) apply to every monorepo feature
