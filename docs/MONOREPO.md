# Monorepos

fnpm runs a script across the packages of a monorepo in dependency order,
with nothing added to the repository: no devDependency, no config file, no
generated code. It reads the workspace layout the repository already declares
and runs each package's own scripts with the project's own package manager.
It also changes the workspace when asked to: dependencies of one package
(`fnpm add --filter`) and new packages (`fnpm new`), written the way the
package manager writes them.
Upgrading is replacing the fnpm binary; removing fnpm leaves the repository
working exactly as before (`pnpm -r run build` still does the same job).

```bash
fnpm graph                       # packages, their workspace dependencies, build order
fnpm run build -r                # build every package, dependencies first
fnpm run test --filter web...    # web and everything it depends on
fnpm run lint -r --parallel      # no ordering, everything at once
fnpm run build -r --dry-run      # print the plan, run nothing
fnpm run test --affected         # only what changed since main, and what depends on it
fnpm run build -r --cache        # restore unchanged packages from the local cache
fnpm run test --filter web --with-deps build   # build web's dependencies, then test web
fnpm scan -r --max-risk medium   # audit what every package depends on, as installed
fnpm add zod --filter web        # audited, then added to web's package.json
fnpm add @acme/ui --filter web   # a workspace package: linked (workspace:*), never fetched
fnpm new apps/admin --from vite --with @acme/ui   # a new package, scaffolded and linked
```

None of these need `fnpm setup`.

## Where the workspace comes from

fnpm walks up from the current directory to the first directory that declares
members, so the commands work from inside any package:

| File | Field | Package manager |
|------|-------|-----------------|
| `pnpm-workspace.yaml` | `packages` | pnpm |
| `package.json` | `workspaces` (array, or yarn's `{ "packages": [...] }`) | npm, yarn, bun |
| `deno.json` | `workspace` (array, or `{ "members": [...] }`) | deno |
| `nx.json` (none of the above) | every directory with a `project.json` | the root lockfile's (Nx runs the tasks) |

Patterns support `*`, `**`, `?`, `{a,b}` and `!` exclusions. Wildcards never
enter `node_modules` or hidden directories. A matched directory is a member
when it has a `package.json` (or, for deno, a `deno.json`). Members are
identified by `name`; two members with the same name are an error.

Tasks are the member's `scripts` (and deno `tasks`). An edge A → B means B is a
workspace package named in A's `dependencies`, `devDependencies`,
`peerDependencies` or `optionalDependencies`, whatever the specifier
(`workspace:*`, a range, `*`), except `npm:` aliases, which install from the
registry.

### Nx integrated workspaces

An Nx "integrated" repository has one root `package.json` without
`workspaces`, a root `nx.json`, and a `project.json` per project. fnpm reads it
the way Nx builds its project graph, without running Nx:

- **Projects**: every directory with a `project.json` that git tracks (or
  would: ignored files and `node_modules` never count). The name is the
  `project.json` `name`, else the `package.json` `name`, else the path.
- **Edges**: from the project's source files (`.ts`, `.tsx`, `.js`, `.mjs`,
  ... parsed with oxc: static and dynamic `import`, re-exports, `require`,
  `import x = require()`): a `compilerOptions.paths` alias of the root
  `tsconfig.base.json` (else `tsconfig.json`; exact keys first, then the
  wildcard with the longest prefix), a relative path into another project,
  or another project's `package.json` name. Also a workspace package named
  in the project's `package.json`, and `implicitDependencies` (`"*"`, globs,
  and `"!name"` to drop an edge).
- **External dependencies**: the third-party packages a project imports that
  the root (or its own) `package.json` declares, in `external_dependencies`.
  `fnpm scan --filter` / `--affected` audits those for the project.
- **Tasks**: the `project.json` targets and `package.json` scripts, plus, for
  `fnpm run`, the targets Nx plugins infer (`@nx/jest/plugin` → `test`, ...),
  which fnpm asks the workspace's own Nx for (`nx graph --file` to a temporary
  file outside the repository). Each task runs
  `nx run <project>:<target> --excludeTaskDependencies --outputStyle=static`:
  fnpm orders the tasks (graph, `targetDefaults` / `dependsOn`), so Nx runs
  only the one task, and prints its whole log for fnpm to relay and cache.
  Nx must be installed (`node_modules/.bin/nx`); a dry run or a listing
  without it uses the statically known targets, with a warning.

```bash
fnpm graph                          # projects, import edges, order
fnpm run -r build --affected        # nx run <p>:build for each affected project
fnpm scan --affected                # audit what the affected projects import
```

Dependencies stay in the root `package.json`: `fnpm add` / `remove` work as in
a single project from any directory, `--filter` is refused, and `fnpm new`
points to an Nx generator (`npx nx g @nx/js:library libs/<name>`), since a
project is the `project.json` Nx writes.

The package manager that runs the scripts is, in order: `package_manager` in
the root `.fnpm/config.json`, the root `package.json` `packageManager` field,
the root lockfile, then the kind of workspace file (npm by default). Each task
runs `<pm> run <script>` (`deno task <script>`) in the package's directory.

## `fnpm run -r` / `--filter`

`-r` (`--recursive`, `--all`) selects every member; `--filter` (`-F`) selects
some, with pnpm's syntax, and implies `-r`. Repeat it to combine selectors:

| Selector | Selects |
|----------|---------|
| `web`, `@acme/*` | packages by name (globs allowed) |
| `./apps`, `./apps/*`, `{packages/ui}`, `.` | packages in or under a directory, relative to the current directory |
| `web...` | `web` and everything it depends on |
| `...ui` | `ui` and everything that depends on it |
| `web^...` / `...^ui` | the same without the package itself |
| `[main]`, `...[origin/main]` | packages changed since a git ref (and, with `...`, their dependents); see below |
| `{apps}[main]`, `@acme/*[main]` | the changed ones among those |
| `!docs` | removes what it matches (alone: everything except it) |

A selector that matches nothing is an error, so a typo does not silently run
nothing.

**Order.** A task waits for the same script in every package it depends on,
directly or through packages that do not define the script (`web → ui → utils`
with no `build` in `ui`: `web` still waits for `utils`). Only selected packages
are awaited: `--filter web` builds `web` alone; `--filter web...` builds its
dependencies first. A dependency cycle is an error; `--parallel` ignores the
order (useful for `lint` or `test`).

**Concurrency.** Independent tasks run at the same time, up to `--concurrency`
(default: the number of CPUs). Their output is relayed line by line, prefixed
with the package name. `--concurrency 1` runs one task at a time with the
terminal attached, so colours, progress bars and prompts behave as when the
script is run by hand.

**Failures.** After a failure no new task starts (running ones finish) and the
tasks that depend on it are skipped; `--no-bail` keeps starting independent
tasks. The command exits `1` when any task failed and prints a summary.

Packages that do not define the script are listed as skipped; when no selected
package defines it, the command fails. `fnpm run -r` without a script lists the
scripts of every selected package.

## Task dependencies: `--with-deps`, `turbo.json`, `nx.json`

The order above only relates one script to itself. Often a task needs
*another* script to have run in its dependencies: `web`'s tests import `ui`
from its `dist/`, so `ui` must be **built** (not tested) first.

```bash
fnpm run test --filter web --with-deps build
#   utils:build → @acme/ui:build (in dependency order), then web:test
fnpm run test --affected --with-deps build --cache   # CI: unchanged builds come from the cache
cd apps/web && fnpm run test --with-deps build       # alone: the package in the current directory
```

`--with-deps <script>` (repeatable or comma-separated) runs that script in
every workspace package each task depends on, selected or not, and orders
those tasks among themselves the same way. It is Turborepo's
`"dependsOn": ["^build"]` and Nx's `{ "dependencies": true }`, without a
config file. It cannot be combined with `--parallel`.

**Existing `turbo.json` / `nx.json`.** When the repository already has them,
fnpm follows their `dependsOn`, so moving from (or alongside) Turborepo or Nx
needs no rewrite. The files are read, never written, and nothing else in
them is used (`outputs`, `inputs`, `env`, `cache` and executors are ignored:
scripts stay in `package.json` and the cache works as described below).

| Source | Read |
|--------|------|
| `turbo.json` (root) | `tasks` (or v1 `pipeline`): `"build"` and `"web#build"` entries |
| `turbo.json` in a package | its `tasks`, for that package (replace the root entry) |
| `nx.json` | `targetDefaults` (keys may be globs, `"test*"`) |
| `project.json` / `package.json` `nx.targets` in a package | each target's `dependsOn`, for that package |

| `dependsOn` entry | Meaning |
|-------------------|---------|
| `"^build"`, Nx `{ "target": "build", "dependencies": true }` | `build` in every package this one depends on |
| `"build"`, Nx `{ "target": "build" }` | `build` in the same package first |
| `"ui#build"`, Nx `{ "target": "build", "projects": ["ui"] }` | `build` in that package |

Comments and trailing commas are accepted. A file fnpm cannot parse is a
warning, never a failure. Root tasks (`//#check`) and Turborepo 1 `$ENV`
entries are ignored. `--only` (Turborepo's flag) ignores these files for one
run; `--parallel` ignores them too, with a warning.

When a plan runs more than one script, tasks are shown as `package:script`
(`@acme/ui:build`). Two tasks of the same package never run at the same time,
so they cannot step on each other's files and the cache can tell which one
wrote what. Each task has its own cache entry.

## Affected packages: `--affected` and `[ref]`

`--affected` runs only what a change can break: the packages with a changed
file since `--base`, and every package that depends on them. It is the pnpm
selector `...[<base>]`, and works on `fnpm run` (it implies `-r`) and
`fnpm graph`. Other `--filter` selectors narrow it (`--affected --filter
./apps` = the affected apps).

```bash
fnpm run test --affected                       # vs main (or master)
fnpm run lint --affected --base origin/develop
fnpm run build --filter "...[origin/main]..."  # affected + what they need built
```

**What counts as changed.** The files between the merge base of `--base` and
the head. The head is the working tree by default: commits on the branch, plus
staged, unstaged and untracked (not ignored) files. `--head <ref>` compares
with a commit instead and ignores the working tree. Renames count for both the
old and the new path. A file belongs to the deepest package whose directory
contains it; files outside every package do not change any package, except
the root files every package builds with, which change **every** package:
the root `package.json`, `pnpm-workspace.yaml`, `nx.json`, `yarn.lock`, `bun.lock(b)`,
`.npmrc`, `.yarnrc.yml`, `.pnpmfile.cjs`, `.nvmrc`, `.node-version`,
`.tool-versions`, `bunfig.toml`, `deno.json(c)`, `deno.lock` and
`tsconfig*.json`. This errs on the side of running more: a missed package is
worse than an extra one.

**Lockfiles are compared per package.** A changed `pnpm-lock.yaml` (lockfile
v5, v6 and v9) or `package-lock.json` / `npm-shrinkwrap.json` (lockfile v2
and v3) does not affect everything: fnpm compares the file at the merge base
with the head and walks each workspace package's resolved dependency tree. A
package is affected when its own lockfile entry changed or when any package
it resolves to, directly or transitively, has a different entry (version,
integrity, dependencies). npm's `node_modules` lookup is followed, so a
nested copy shadows the hoisted one. A bump of a library used by one package
affects that package and its dependents only.

It still affects every package when the change cannot be narrowed down: a
lockfile that is new or was removed, one that does not parse, a change outside
the per-package sections (pnpm `settings`, `overrides`, `catalogs`,
`patchedDependencies`; a different `lockfileVersion`), npm lockfile v1, and
any change to the root's own dependencies, since tooling there (TypeScript,
linters, test runners) is used by every package. `yarn.lock` and `bun.lock`
have no per-package sections, so they always affect everything.

**Default base.** Without `--base`: on GitHub Actions the pull request's target
branch (`GITHUB_BASE_REF`, tried as `origin/<branch>` then `<branch>`), else
`main`, `origin/main`, `master`, `origin/master`, the first that exists.

**Nothing affected** is a successful no-op (exit 0, `tasks: []`), unlike a
`--filter` name that matches nothing, which is an error.

**In CI**, `--affected` alone does not build the unchanged dependencies of an
affected package. When a task needs them built (a `build` or a `test` that
imports `dist/`), select them too with `--filter "...[origin/main]..."`.
History is needed to find the merge base: with `actions/checkout`, set
`fetch-depth: 0`.

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- run: fnpm run build --filter "...[origin/${{ github.base_ref }}]..."
- run: fnpm run test --affected
```

## Task cache: `--cache`

With `--cache`, a task whose inputs did not change since a successful run is
not run again: fnpm restores the files it produced and replays its output.
Caching is opt-in per run, so a `dev` server or a `deploy` is never skipped
by accident.

```bash
fnpm run build -r --cache
fnpm run build -r --cache --dry-run    # which tasks would come from the cache
```

**The key** is a SHA-256 of:

- the package's files: everything git sees in its directory (tracked, or
  untracked and not ignored), other workspace packages inside it excluded;
- the same hash for every workspace package it depends on, directly or not,
  so a change in `utils` re-runs `ui` and `web`;
- the root files every package builds with (lockfiles, root `package.json`,
  `tsconfig*.json`, `.npmrc`, `.nvmrc`, ...; see the affected list above);
- the script and its command, the package manager, `node --version`, the OS
  and the CPU architecture;
- build-time environment variables: `NODE_ENV`, `BABEL_ENV` and anything
  starting with `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`,
  `PUBLIC_`, `EXPO_PUBLIC_`, `GATSBY_` or `VUE_APP_` (values are hashed, never
  stored).

**The outputs** need no configuration: they are the files the task created or
modified inside its package directory, found by comparing the directory
before and after it ran (`node_modules`, `.git`, `.turbo`, `.nx`, `.fnpm` and
`.next/cache` are left out). Only successful tasks are stored. On a hit the
files are copied back over whatever is there; files the task would have
deleted are not removed.

**Where.** Entries live outside the repository, in `FNPM_CACHE_DIR` or the
user cache directory: `~/Library/Caches/fnpm/tasks` (macOS),
`$XDG_CACHE_HOME/fnpm/tasks` or `~/.cache/fnpm/tasks` (Linux),
`%LOCALAPPDATA%\fnpm\tasks` (Windows). Entries not used for 7 days are
removed at the end of a cached run; deleting the directory is always safe.

**Keep outputs gitignored.** An output that git does not ignore (an
untracked `dist/` without a `.gitignore` entry) is also an input, so the
first cached run and the next one have different keys; it settles after one
extra run, but it is better to ignore build outputs.

With `--cache` and `--concurrency 1`, the task's output is piped (to record
it) instead of attached to the terminal. Outside a git repository the cache
is turned off with a warning and the tasks run normally.

**In CI**, persist the directory between runs, keyed by the lockfile:

```yaml
- uses: actions/cache@v4
  with:
    path: ~/.cache/fnpm/tasks
    key: fnpm-${{ runner.os }}-${{ hashFiles('pnpm-lock.yaml') }}
    restore-keys: fnpm-${{ runner.os }}-
- run: fnpm run build --filter "...[origin/${{ github.base_ref }}]..." --cache
```

Combined with `...[ref]...`, the unchanged dependencies of affected packages
come from the cache instead of being rebuilt.

### Remote cache

With a server configured, `--cache` also shares entries between machines:
a local miss is looked up on the server, and every task stored locally is
uploaded. Teammates and CI then restore what someone else already built.

fnpm speaks the **Turborepo remote cache API** (`GET` / `HEAD` / `PUT
<url>/v8/artifacts/<hash>`, `Authorization: Bearer <token>`, `?teamId=` /
`?slug=`), so any compatible server works: Vercel, the self-hosted
`turborepo-remote-cache` (S3, GCS, Azure, local disk), or any HTTP server
that stores `PUT` bodies and serves them back on `GET`. Nothing is installed
in the repository. It is configured only by environment variables, so tokens
never land in git; the `TURBO_*` variables are read when the `FNPM_*` ones
are not set:

| Variable | Fallback | Meaning |
|----------|----------|---------|
| `FNPM_REMOTE_CACHE_URL` | `TURBO_API` | Server base URL (e.g. `https://cache.example.com`, `https://vercel.com/api`) |
| `FNPM_REMOTE_CACHE_TOKEN` | `TURBO_TOKEN` | Bearer token |
| `FNPM_REMOTE_CACHE_TEAM` | `TURBO_TEAM` | Team: `team_…` is sent as `teamId`, anything else as `slug` |
| `FNPM_REMOTE_CACHE_READ_ONLY` | `TURBO_REMOTE_CACHE_READ_ONLY` | `1`: download only, never upload |
| `FNPM_REMOTE_CACHE_SIGNATURE_KEY` | `TURBO_REMOTE_CACHE_SIGNATURE_KEY` | Sign uploads and accept only entries signed with this key |

```yaml
# CI: everyone reads; only main writes.
env:
  FNPM_REMOTE_CACHE_URL: https://cache.example.com
  FNPM_REMOTE_CACHE_TOKEN: ${{ secrets.FNPM_CACHE_TOKEN }}
  FNPM_REMOTE_CACHE_SIGNATURE_KEY: ${{ secrets.FNPM_CACHE_KEY }}
  FNPM_REMOTE_CACHE_READ_ONLY: ${{ github.ref != 'refs/heads/main' && '1' || '' }}
steps:
  - run: fnpm run build --filter "...[origin/${{ github.base_ref }}]..." --cache
```

**Integrity and signatures.** Restoring an artifact writes files into the
repository, so whoever can write to the cache can change what a build
produces. Every artifact carries a trailer bound to its cache key: a
SHA-256 (detects corruption and an artifact served under another key) or,
with `FNPM_REMOTE_CACHE_SIGNATURE_KEY`, an HMAC-SHA256 with that key. With a
key set, fnpm uploads signed artifacts and refuses any entry that is unsigned
or signed with another key; without one, it refuses signed entries it cannot
verify. A refused entry is a warning and the task runs. Use a signature key
whenever more than one person or machine can write to the server, and give
pull requests from forks a read-only setup without the token's write access.
Paths inside artifacts are validated (no `..`, no absolute paths) before
anything is written.

**Failures never fail the run.** If the server cannot be reached, or
refuses the token, fnpm warns once and continues with the local cache. A
server that refuses uploads (`401` / `403` on `PUT`) turns the rest of the
run read-only. Artifacts over 1 GiB are not transferred.

**Artifacts are compressed** with DEFLATE (pure Rust, nothing to install).
The signature or hash covers the compressed bytes, so an artifact is
verified before it is decompressed, and decompression stops at 4 GiB.
Artifacts written by another fnpm format version are refused (a warning;
the task runs and uploads a fresh one).

## Auditing a monorepo: `fnpm scan -r`

A plain `fnpm scan` reads the `package.json` of the current directory, so at
a monorepo root it only sees the root's own (mostly tooling) dependencies. With
a workspace selection it audits what each selected package depends on:

```bash
fnpm scan -r                          # every workspace package, plus the root's dependencies
fnpm scan --filter web...             # web and the workspace packages it uses
fnpm scan --affected --max-risk low   # CI: packages changed since main; exit 2 above policy
cd apps/web && fnpm scan --filter .   # just this package
```

- Each member's `dependencies`, `optionalDependencies` and (unless
  `--prod-only`) `devDependencies` are resolved the way Node resolves them,
  from the member's directory upwards to the workspace root. Hoisted copies
  (npm, yarn, bun), per-member copies and pnpm's symlinked store all work,
  and two versions of one package used by different members are two audits
  (`left@1.0.0`, `left@2.0.0`).
- Workspace packages are never audited as third-party code: a dependency that
  is a member, uses `workspace:` / `link:` / `file:` / `portal:`, or resolves
  outside any `node_modules`, is the project's own.
- Every installed copy is audited once, however many members reach it.
  `--depth` (default: `transitive_scan_depth`, at most 5) bounds how far each
  member's tree is followed.
- The root's own dependencies join `-r`, and `--affected` only when a root
  file changed (which affects every package).
- Exceptions (`fnpm allow`) and the policy come from the root's
  `.fnpm/config.json`; without one, the defaults apply (no `fnpm setup`
  needed). Nothing is written to the repository unless `--save-report` asks
  for a JSON (and Markdown) file.

The JSON report is the usual `fnpm scan --json` document (one entry per audited
`name@version`) plus `workspace`, one entry per selected package:

```json
"workspace": [
  { "name": "web", "path": "apps/web", "dependencies": 12, "scanned": 184,
    "blocking": ["evil@6.6.6"], "not_installed": ["left-pad"] }
]
```

`dependencies` counts the third-party packages it declares, `scanned` the
installed packages it reaches, `blocking` those above `--max-risk` (default
`low`) without a reviewed exception, and `not_installed` declared packages
missing from `node_modules` (also a warning: run `fnpm install` first). As with
`fnpm scan`, the run exits `2` only when `--max-risk` is given explicitly.

## Changing the workspace: `fnpm add` / `remove` in a package, `fnpm new`

### Dependencies of one package

In a monorepo, a dependency belongs to the package that uses it. `fnpm add`
and `fnpm remove` aim at workspace packages the same way pnpm does:

```bash
cd apps/web && fnpm add zod           # the member you are in
fnpm add zod --filter web             # from anywhere (pnpm selectors, repeatable)
fnpm add -D vitest --filter "./packages/*"
fnpm add @acme/ui --filter web        # link a workspace package
fnpm add typescript -D -w             # the root's own package.json (--workspace-root)
fnpm remove zod --filter web
```

- **Registry packages** are audited once, exactly like a plain `fnpm add`
  (same policy, `--dry-run`, `--max-risk`, exit `2` when blocked), then the
  package manager adds them **from the member's directory**: `npm install`,
  `pnpm add`, `yarn add`, `bun add` run there and update that member's
  `package.json` and the root lockfile, as they would by hand. Lifecycle
  scripts stay blocked and `minimum_release_age` applies.
- **Workspace packages** are never resolved by the package manager, which
  could fetch a registry package with the same name (dependency confusion).
  fnpm writes the link into the member's `package.json` (`workspace:*` for
  pnpm, bun and Yarn Berry; `*` for npm and Yarn 1, which link a workspace
  package whose version satisfies it), keeping the file's key order and
  indentation, then installs. A version range for a workspace package is
  an error; `workspace:^` and the like are kept as given.
- Without `--filter`, the target is the member the current directory is in;
  at the root, the root itself (pnpm then asks for `-w`, as it does by hand).
- `remove` runs in each selected member that declares the package, and fails
  when none does.
- Config (`.fnpm/config.json`: exceptions, `allow_builds`, release age) comes
  from the workspace root, or the defaults: members need no setup of their own.
- The shell hooks understand the same targets: `pnpm add zod --filter web`,
  `npm i zod -w web` and `pnpm add -w zod` go to the right package instead of
  reading `web` as a package to install.

`fnpm add --json` reports the changed members in `targets`:

```json
"targets": [ { "name": "web", "path": "apps/web", "linked": ["@acme/ui"] } ]
```

### New packages: `fnpm new`

```bash
fnpm new packages/utils                         # package.json: name, version 0.0.0, private
fnpm new apps/admin --from vite -- --template react-ts
fnpm new apps/site --from astro --with @acme/ui,@acme/utils --name @acme/site
fnpm new apps/admin --from next-app --dry-run   # the plan, nothing created
```

1. **Checks first, writes nothing until they pass:** the directory is new
   (or empty) and inside the root, a workspace pattern includes it (otherwise
   the error names the file and the pattern to add, e.g. `"services/*"`), the
   name is valid and free, and every `--with` package exists.
2. **Scaffolds**, with `--from`: `npm init`'s naming (`vite` runs
   `create-vite`, `@scope/app` runs `@scope/create-app`, a version can be
   pinned: `vite@6`), run by the package manager's executor (`npx`,
   `pnpm dlx`, `yarn dlx`, `bunx`, `deno run -A npm:`) with the directory and
   the arguments after `--`. The scaffolder is **audited before it runs**,
   like `fnpm dlx`: above the policy it is blocked and nothing is downloaded
   (review it, then `fnpm allow`). Without `--from`, fnpm writes a minimal
   `package.json`.
3. **Fits it into the workspace:** sets the name (default: the directory
   name, under the scope more than half of the members share: `@acme/admin`),
   removes the lockfile and `node_modules` a scaffolder may have created
   inside it (the root owns them), and links the `--with` packages.
4. **Installs** at the root through the supply-chain gate, unless
   `--no-install`.

The result is plain code that does not depend on fnpm: there is nothing to
migrate later. `fnpm new --json` prints `{ name, path, scaffolder, linked,
removed, installed, dry_run, next_steps }`.

### Directories the workspace does not include

A package someone created without updating the workspace file is silently
not a member: `fnpm graph` points them out (`unlisted` in its JSON), found
with git, so ignored directories and `node_modules` never count, and
directories inside a member (fixtures, templates) are left out:

```text
Not in the workspace: this directory has a package.json but no pattern in pnpm-workspace.yaml includes it (apps/*, packages/*), so it is not a workspace package: services/api
```

## MCP

`fnpm mcp` exposes the same commands to agents ([MCP.md](MCP.md)):
`scan_installed` takes `recursive`, `filter` and `affected` too (`fnpm scan -r`).
`add_package` takes `filter` and `workspace_root` (`fnpm add --filter`), and
`create_package` is `fnpm new` (`dir`, `from`, `name`, `with`,
`scaffolder_args`, `no_install`, `dry_run`).
`workspace_graph` is `fnpm graph`, `run_script` is `fnpm run <script> -r`
(or `--filter` / `--affected` when given), both with `filter`, `affected`,
`base` and `head`; `run_script` adds `dry_run`, `cache`, `with_deps`, `only`,
`concurrency`, `parallel` and `keep_going`. They return the reports below as
`structuredContent`; a failed task makes the call `isError: true`.

## JSON (`--json`)

`fnpm graph --json`:

```json
{
  "schema": "fnpm/v1",
  "command": "graph",
  "ok": true,
  "root": "/repo",
  "source": "pnpm-workspace",
  "package_manager": "pnpm",
  "packages": [
    {
      "name": "@acme/ui",
      "version": "1.0.0",
      "path": "packages/ui",
      "scripts": { "build": "tsc" },
      "dependencies": ["@acme/utils"],
      "dependents": ["web"]
    }
  ],
  "order": ["@acme/utils", "@acme/ui", "web"],
  "warnings": []
}
```

`order` is empty when the graph has a cycle (named in `warnings`). `source` is
`pnpm-workspace`, `package-json`, `deno-json` or `nx-json`. Without `--filter` or
`--affected`, `unlisted` lists directories with a `package.json` that no
workspace pattern includes (in an Nx workspace: that has no `project.json`;
omitted when there are none). In an Nx workspace each package also has
`external_dependencies` (the third-party packages it imports) and its
scripts are `nx run <project>:<target>`.

`fnpm run build -r --json` (scripts' output goes to stderr, prefixed):

```json
{
  "schema": "fnpm/v1",
  "command": "run",
  "ok": false,
  "script": "build",
  "root": "/repo",
  "package_manager": "pnpm",
  "concurrency": 8,
  "dry_run": false,
  "tasks": [
    { "package": "@acme/ui", "script": "build", "path": "packages/ui", "command": "tsc", "depends_on": [],
      "status": "failed", "exit_code": 2, "duration_ms": 1830, "error": "exited with code 2",
      "output_tail": ["src/button.tsx(4,7): error TS2322: Type 'string' is not assignable to type 'number'."] },
    { "package": "web", "script": "build", "path": "apps/web", "command": "vite build", "depends_on": ["@acme/ui"],
      "status": "skipped", "duration_ms": 0, "error": "a task it depends on did not succeed" }
  ],
  "missing_script": ["docs"],
  "summary": { "total": 2, "success": 0, "failed": 1, "skipped": 1 },
  "duration_ms": 1852,
  "warnings": []
}
```

In an Nx workspace the report adds `"runner": "nx"` (`package_manager` stays
the one that installs).

Each task has its `script`; `depends_on` names packages, or `package:script`
when the plan runs more than one script, and then the report adds
`"task_dependencies": ["turbo.json"]` (or `nx.json`, `--with-deps`): where
the rules came from.

`status` is `success`, `failed`, `skipped`, or `planned` with `--dry-run`.
A failed task carries `output_tail`: the last 50 lines it printed (stdout and
stderr in order), so the report alone says why it failed. In JSON mode tasks
always run with piped output, even with `--concurrency 1`.
With `--cache`, each task adds `"cache": "hit"` (restored) or `"miss"` (ran;
stored if it succeeded), its `cache_key`, and for a hit `"cache_source":
"local"` or `"remote"`; `summary.cached` counts the hits and
`summary.cached_remote` those downloaded. With `--dry-run --cache`, `cache` predicts whether the task would be
restored.

With `--affected` or a `[ref]` selector, both reports add `changes`, one entry
per ref:

```json
"changes": [
  {
    "base": "main",
    "merge_base": "5f70e501c4…",
    "head": null,
    "changed_files": ["packages/ui/src/button.tsx"],
    "changed_packages": ["@acme/ui"],
    "global_changes": [],
    "lockfiles": [
      { "file": "pnpm-lock.yaml", "packages": ["@acme/utils"] }
    ]
  }
]
```

`head` is `null` for the working tree. `changed_files` are relative to the
workspace root (files outside it are left out). A non-empty `global_changes`
means every package was affected. `lockfiles` lists each changed lockfile with
the packages whose resolved dependencies changed; when it could not be
narrowed down, `affects_all_because` says why and the file is also in
`global_changes`.
Tasks are listed in the order they were planned (dependencies first).

## Design rules

These keep monorepo support upgradable; new features follow them too:

- **Read, never write.** fnpm does not add files to the repository to make the
  graph, the runner or the cache work. Anything configurable later (cache
  inputs and outputs) will be optional data in `.fnpm/config.json` or the root
  `package.json`, versioned and tolerant of unknown keys. The only writes are
  the changes a command was asked for (`fnpm add`, `fnpm remove`, `fnpm new`),
  in the format the package manager would write them.
- **Scripts stay the source of truth.** fnpm runs `<pm> run <script>`; there
  are no executors or plugins, so the repository never depends on fnpm. In an
  Nx workspace the targets are Nx's, so Nx runs them (`nx run`), one task at
  a time in fnpm's order.
  Other tools' files (`turbo.json`, `nx.json`) are read for what they say
  about order, never required and never written.
- **Same answer as the package manager.** Selectors follow pnpm's syntax and
  the order follows the dependency graph the package manager links.

## Roadmap

1. ~~Workspace graph and topological runner~~ (this page)
2. ~~`--affected --base <ref>` and `[ref]` selectors~~
3. ~~Local task cache (`--cache`)~~
4. ~~Remote cache over HTTP (Turborepo API, signed artifacts)~~
5. ~~Task dependencies across scripts (`--with-deps`, `turbo.json` / `nx.json` `dependsOn`)~~
6. ~~Supply-chain audit per workspace package (`fnpm scan -r` / `--filter` / `--affected`)~~
7. ~~Changing the workspace (`fnpm add/remove --filter`, `fnpm new`, unlisted directories)~~
8. ~~Nx integrated workspaces (`project.json` projects, import edges, `nx run` delegation)~~

## Known limits

- The cache only captures outputs inside the task's package directory; a task
  that writes elsewhere (`../../dist/apps/web`) is not restored completely.
  Undeclared inputs outside the package and the root files (a sibling
  directory read by a script, an environment variable not in the list above)
  are not in the key.

- Deno members are read from `deno.json` only (not `deno.jsonc`), and edges come
  from `package.json` dependencies only (not deno `imports`).
- Members outside the root (`../shared`) are ignored.
- From `turbo.json` / `nx.json` only `dependsOn` is used; root tasks
  (`//#task`), Nx `params`, `nx.json` `namedInputs` and project names that
  match no workspace package are ignored.
- `--affected` works at package granularity: any changed file in a package
  (a README too) affects it.
- A dependency that only one package imports but that is installed by
  another (hoisting, phantom dependencies) is not followed: fnpm walks what
  each package declares.
- An edge is created by name; a range the workspace version does not satisfy
  (which the package manager would install from the registry) still counts.
- Nx integrated workspaces: edges come from what the source imports
  statically (a computed `require(name)` is not followed), and only
  `tsconfig.base.json` / `tsconfig.json` `paths` at the root are read (not
  `extends`, nor per-project `tsconfig`). `.nxignore`, projects that Nx
  infers from a `package.json` alone, and targets inferred by plugins
  (outside `fnpm run`) are not seen. A change to the root lockfile affects
  every project (it is not narrowed to the projects that import what
  changed).
- `fnpm new` does not edit `pnpm-workspace.yaml` or `workspaces`: when no
  pattern covers the directory, it says which one to add and stops.
- Scaffolders run unattended in JSON / `--yes` mode (stdin closed): pass the
  arguments that make them non-interactive after `--`. A scaffolder that
  initializes its own git repository inside the new package is not undone.
- Linking a workspace package is not supported for deno (import members by
  name).
