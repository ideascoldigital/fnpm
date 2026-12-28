# fnpm in Claude Code

The `fnpm` Claude Code plugin makes the agent install JavaScript packages
through fnpm's audit instead of calling npm, pnpm, yarn, bun or deno directly.
It bundles four things:

| Part | What it does |
|------|--------------|
| MCP server | Runs `fnpm mcp`: the tools `audit_package`, `add_package`, `install`, `scan_installed`, `allow_package`, `list_allowed`, `adapt_package`, `create_package`, `workspace_graph`, `run_script`, `package_age` ([MCP.md](MCP.md)) |
| Skill `fnpm` | Teaches the loop: audit, read the `fnpm/v1` report, stop and show the findings on a block, install |
| Skill `fnpm-adapt` | Wraps a dependency in an anti-corruption layer: `adapt_package` generates the port + adapter, then Claude reviews and reshapes them toward your domain (no Ollama needed) |
| `PreToolUse` hook | Denies direct installs in Bash and names the fnpm command to run instead; asks you before a security exception is recorded |

The plugin calls the `fnpm` binary, so fnpm must be installed and on `PATH`,
in a version that has the hook: `fnpm hook claude-code < /dev/null` must exit 0
without printing anything.

## Install

In Claude Code:

```text
/plugin marketplace add ideascoldigital/fnpm
/plugin install fnpm@fnpm
```

From a terminal:

```bash
claude plugin marketplace add ideascoldigital/fnpm
claude plugin install fnpm@fnpm                  # --scope project to share it via .claude/settings.json
```

The marketplace is named `fnpm` and lives in this repository
(`.claude-plugin/marketplace.json`, plugin in `plugins/fnpm/`). Restart Claude
Code after installing. The MCP tools then show up as
`mcp__plugin_fnpm_fnpm__<tool>`.

## The hook

On every Bash call Claude Code runs `fnpm hook claude-code`, which reads the
pending tool call as JSON on stdin and prints a decision, or nothing.

**Denied**, with the fnpm replacement in the message:

| Command | Suggested instead |
|---------|-------------------|
| `npm install/i/add <pkg>` (and npm's aliases such as `isntall`), `pnpm add`, `pnpm install <pkg>`, `yarn add`, `yarn global add`, `bun add/a`, `bun install <pkg>`, `deno add`, `deno install <pkg>` | `fnpm add <pkg> [-D] [-g] --json --yes`, keeping the workspace package: `pnpm --filter web add x`, `npm i x -w web`, `yarn workspace web add x` → `fnpm add x --filter web --json --yes`; `pnpm add -w x` → `fnpm add x -w --json --yes` |
| `npm install`, `pnpm install`, `yarn`, `yarn install`, `bun install`, `deno install` with no package | `fnpm install --json --yes`, then `fnpm scan --json` |
| `npm ci`/`cit`/`clean-install`, `--frozen-lockfile`, `--immutable`, `bun ci` | same; **allowed when `CI` is set**, so pipelines keep `npm ci` |
| `npm update/up/upgrade`, `pnpm update/up`, `yarn upgrade/up`, `bun update` | `fnpm add <pkg>@latest --json --yes` for named packages, otherwise `fnpm update --yes` + `fnpm scan --json` |
| `fnpm add/install … --no-audit` | the same command without `--no-audit` |

**Asked** (Claude Code shows you a confirmation): `fnpm allow <pkg> …` and the
MCP tool `allow_package`. Recording an exception is the one step that lets a
flagged package through, so it needs a person. `fnpm allow --list` and
`--remove` are not asked.

How commands are read:

- The command line is split like a shell would: `&&`, `||`, `;`, `|`, `&`,
  newlines, `( )`, `$( )` and backticks. `cd web && npm i zod` is denied.
- Quoted text is one word, so `echo "npm install x"`, `git commit -m "…npm i…"`
  and `grep 'pnpm add' -r .` pass. Comments, redirection targets and
  here-document bodies are ignored.
- Leading `VAR=value`, `sudo`, `env`, `command`, `exec`, `time`, `nohup`,
  `nice`, `timeout`, `xargs` and `corepack` are looked through, as are paths
  (`/usr/local/bin/npm`) and Windows names (`npm.cmd`).
- `bash -c '…'`, `sh -c '…'` and `eval '…'` are followed, three levels deep.
- Global options before the subcommand are understood:
  `pnpm --filter web add x`, `npm -w web i x`, `yarn workspace web add x`.
- Not denied: `npm run`, `npm test`, `npm exec`, `npx`, `pnpm dlx`, `yarn dlx`,
  `bunx`, any `--help`/`--version`, and anything that is not
  npm/pnpm/yarn/bun/deno. One-off executables are audited elsewhere:
  `fnpm dlx` always audits, and in a shell with fnpm's hooks on `PATH`
  (`fnpm setup`) so do `npx`, `pnpx`, `bunx`, `dx`, `<pm> dlx` and `bun x`
  (see [HOOKS.md](HOOKS.md)). Without the hooks those run unaudited.

The hook is a guardrail against habit, not a sandbox. It cannot see installs
hidden in a script (`./setup.sh`, `make install`), a variable (`$PM add x`),
another program (`node -e`, `docker run … npm i`), more than three levels of
`sh -c`, or `npm audit fix`. It fails open: input it cannot read gets no
decision, and the process always exits 0.

## Turning it off

- For a session or a machine: start Claude Code with `FNPM_CLAUDE_HOOK=off`
  in its environment, or put it in the `env` block of a Claude Code settings
  file. The agent cannot turn the hook off from its own Bash commands: the
  hook runs in Claude Code's environment, not the command's.
- The whole plugin: `/plugin disable fnpm@fnpm` (or `claude plugin disable fnpm@fnpm`).
- A single install you really want unaudited: run it yourself in a terminal.

## Manual setup (without the plugin)

MCP server only:

```bash
claude mcp add fnpm -- fnpm mcp
```

The skills: copy `plugins/fnpm/skills/fnpm/` (and `plugins/fnpm/skills/fnpm-adapt/`)
to `.claude/skills/` in a project, or `~/.claude/skills/` for all projects.

The hook, in `.claude/settings.json` (or `~/.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "fnpm hook claude-code", "timeout": 10 }]
      },
      {
        "matcher": "mcp__.*fnpm.*__allow_package",
        "hooks": [{ "type": "command", "command": "fnpm hook claude-code", "timeout": 10 }]
      }
    ]
  }
}
```

The second matcher covers both `mcp__fnpm__allow_package` (server added with
`claude mcp add`) and `mcp__plugin_fnpm_fnpm__allow_package` (plugin).

## Hook contract

Input: Claude Code's `PreToolUse` payload on stdin (`tool_name`,
`tool_input.command` for Bash, `tool_input.package`/`reason` for
`allow_package`). Output: nothing, or one line

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"fnpm: `npm i zod` was not run: … Use `fnpm add zod --json --yes` …"}}
```

with `permissionDecision` `deny` or `ask`. Exit code is always 0. The
classifier lives in `src/agent_hook.rs`; tests in `tests/agent_hook_tests.rs`.

## Other MCP clients

Any client that launches stdio servers can use the same server: command
`fnpm`, argument `mcp` (see [MCP.md](MCP.md) for the JSON form). The hook is
Claude Code specific. For agents without hooks, put the rules from the skill
(install only through fnpm, stop on `blocked`, never `fnpm allow` without the
user) in the agent's instructions file, for example `AGENTS.md`.
