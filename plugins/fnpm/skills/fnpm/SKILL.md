---
name: fnpm
description: Use before installing, adding, upgrading or auditing JavaScript/TypeScript packages with npm, pnpm, yarn, bun or deno - e.g. about to run `npm install`, add a dependency, fix a "Cannot find module" error, bump a version, set up a fresh clone, or check node_modules for malicious code. Routes every install through fnpm's supply-chain audit and explains how to read its report and what to do when it blocks a package.
---

# Installing JavaScript packages with fnpm

fnpm wraps npm/pnpm/yarn/bun/deno and audits packages (install scripts, source
code, dependency tree) **before** anything is installed. Never call the package
manager directly to install, add or update packages: no `npm install`,
`pnpm add`, `yarn add`, `bun add`, `npm ci`, `npm update`. Running scripts
(`npm run`, `npm test`, `pnpm exec`) is fine.

## Which interface

1. **MCP tools** (server `fnpm`), when available. Always pass `cwd` = the
   project's absolute path.

   | Tool | Use |
   |------|-----|
   | `audit_package` | audit `packages` without installing |
   | `add_package` | audit, then install (`dev: true` for devDependencies; monorepo: `filter: ["web"]` for one package, `workspace_root: true` for the root) |
   | `install` | install package.json / lockfile through the supply-chain gate |
   | `scan_installed` | audit what is already in node_modules (`recursive: true` in a monorepo) |
   | `package_age` | publish age of a version vs `minimum_release_age` |
   | `list_allowed` | reviewed exceptions |
   | `allow_package` | record a reviewed exception (only with the user's OK, see below) |
   | `adapt_package` | generate a port + adapter for a dependency (see the `fnpm-adapt` skill) |
   | `create_package` | monorepo: new workspace package (`dir`, `from: "vite"` for an audited create-* scaffolder, `with` to link packages; `dry_run` first) |
   | `workspace_graph` | monorepo packages, dependencies, build order (`affected` for what changed) |
   | `run_script` | run a package.json script over the workspace, dependencies first (`dry_run` first; `cache`; `with_deps: ["build"]` to build dependencies first) |

2. **CLI** otherwise. Always add `--json --yes`: one JSON document on stdout,
   progress on stderr, never a prompt.

   ```bash
   fnpm add zod --dry-run --json --yes     # audit only
   fnpm add zod -D --json --yes            # audit + install (-D dev, -g global)
   fnpm install --json --yes               # install from package.json/lockfile
   fnpm scan --json                        # audit node_modules (--prod-only, --depth 0-5)
   fnpm scan -r --json                     # monorepo: every workspace package (--filter / --affected)
   fnpm add zod --filter web --json --yes  # monorepo: into one workspace package (or run it inside the member)
   fnpm new apps/admin --from vite --json --yes -- --template react-ts  # monorepo: new package
   # Nx integrated workspace (nx.json + project.json, no `workspaces`): graph/run/scan work per project,
   # tasks run with the repo's Nx; dependencies go to the root (`fnpm add` without --filter), new projects via `nx g`
   fnpm remove zod                         # uninstall
   ```

If fnpm fails with `No configuration found. Run 'fnpm setup' first`, run
`fnpm setup <pm> --no-hooks`, picking `<pm>` from the lockfile
(`package-lock.json` npm, `pnpm-lock.yaml` pnpm, `yarn.lock` yarn,
`bun.lock`/`bun.lockb` bun, `deno.lock` deno; npm if none). `fnpm install`
works without it.

## Reading the result

Exit code: `0` ok, `2` **blocked by policy**, `1` other error (read stderr).

The `fnpm/v1` report (stdout, or the MCP tool's structured content):

- `decision`: `installed`, `audited` (dry run, nothing blocking), `blocked`, `failed`
- `reason`: one-line explanation
- `summary.blocking`: `name@version` above `policy.max_risk` (default `low`) with no exception
- `packages[]`: `risk_level`, `risk_score`, `install_scripts`, `findings[]`
  (`rule`, `severity`, `description`, `file`, `line`, `snippet`, `context`), `behavioral_chains`
- `warnings`, `next_steps`: read them; `next_steps` has the exact follow-up commands

An MCP result with `decision: "blocked"` has `isError: false`: the tool worked.

## When it is blocked (exit 2)

Stop and report to the user. For each package in `summary.blocking` show the
risk level and every finding as `rule` at `file:line` with the `snippet`, plus
your own reading of what the code does (for example: "runs `ldd --version` to
detect musl; no network, no file writes"). Then ask what to do.

Only after the user explicitly approves a specific package and version:

```bash
fnpm allow detect-libc@2.1.2 --reason "<what the flagged code does and why it is acceptable>"
fnpm add sharp --json --yes   # audited again; the exception stops it blocking
```

Never, without the user's explicit approval:

- `fnpm allow` / `allow_package`, or editing `allow`, `security_audit`,
  `minimum_release_age` or `block_exotic_subdeps` in `.fnpm/config.json`
- `--any-version` (future releases would skip review)
- raising `--max-risk` or `max_risk` above `low`
- `--no-audit`, installing with npm/pnpm/yarn/bun directly, or any other
  workaround. A block is the tool working, not an error to route around.

## Other refusals

- **Too new** (`minimum_release_age`, default 1440 minutes): versions
  published more recently are refused. Pick an older version, or a range
  (`pkg@^1.2.0` resolves to the newest version old enough). `package_age`
  tells how old a version is. Do not lower the setting yourself.
- **Exotic specifier** (`git+…`, `github:…`, URLs, `file:`): blocked by
  `block_exotic_subdeps`. Use a registry version, or ask the user.
- **Lifecycle scripts are skipped.** fnpm installs with install scripts
  disabled. If a package needs its build step (esbuild, sharp, native
  addons), tell the user; they can list it in `allow_builds` in
  `.fnpm/config.json`.

## Existing installs

`fnpm install` does not audit the lockfile's packages. After it, or when
asked whether a project is safe, run `fnpm scan --json` (or
`scan_installed`). `scan` exits 2 only when `--max-risk` is given, so read
`summary.blocking` and `packages[].risk_level` rather than the exit code.

## One-off executables

`fnpm dlx <cmd> [args]` audits the package the executor would fetch (release
age, dependency audit, risk policy) before running it, and exits 2 when it
refuses, including for git, URL and tarball specs. In a shell with fnpm's
hooks on `PATH` (`fnpm setup`), `npx`, `pnpx`, `bunx`, `dx`, `pnpm dlx`,
`yarn dlx` and `bun x` are audited the same way. Without the hooks they run
unaudited: use `fnpm dlx` instead, or a devDependency added with
`fnpm add -D` and run with `npm exec` / `pnpm exec`.
