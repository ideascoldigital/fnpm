//! `fnpm hook claude-code`: a Claude Code `PreToolUse` hook.
//!
//! Claude Code writes the pending tool call as JSON on stdin. When the call is
//! a Bash command that installs JavaScript packages with a package manager
//! directly (`npm install foo`, `pnpm add foo`, `cd web && yarn add foo`, ...),
//! the hook denies it and tells the agent which fnpm command to run instead,
//! so the install goes through fnpm's audit. Recording a security exception
//! (`fnpm allow`, or the MCP tool `allow_package`) is turned into a
//! confirmation prompt for the user.
//!
//! The hook is a guardrail against habit, not a sandbox: it reads the command
//! line with a small shell tokenizer and cannot see installs hidden in
//! scripts, variables or other programs. It fails open: unreadable input or
//! an unknown tool produces no decision.
//!
//! Output contract: nothing on stdout means "no opinion" (the normal
//! permission flow applies); otherwise exactly one JSON object
//! `{"hookSpecificOutput": {"hookEventName": "PreToolUse",
//! "permissionDecision": "deny" | "ask", "permissionDecisionReason": "..."}}`.
//! The process always exits 0.

use serde_json::{json, Value};

/// Environment variable that turns the hook off: `off`, `0`, `false`, `no`.
pub const DISABLE_ENV: &str = "FNPM_CLAUDE_HOOK";

/// How deep `bash -c "..."` / `eval "..."` are followed.
const MAX_DEPTH: usize = 3;
/// Longest command echoed back in a reason.
const MAX_ECHO: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Deny,
    Ask,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Decision::Deny => "deny",
            Decision::Ask => "ask",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub reason: String,
}

/// Settings that come from the environment, passed explicitly so the
/// classifier stays pure.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Running in CI: lockfile-exact installs (`npm ci`, `--frozen-lockfile`)
    /// belong to the pipeline and are not denied.
    pub ci: bool,
}

impl Options {
    pub fn from_env() -> Self {
        Self {
            ci: std::env::var("CI").map(|v| truthy(&v)).unwrap_or(false),
        }
    }
}

fn truthy(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    !v.is_empty() && !matches!(v.as_str(), "0" | "false" | "no" | "off")
}

/// Is the hook disabled by [`DISABLE_ENV`]?
pub fn disabled_by_env() -> bool {
    std::env::var(DISABLE_ENV)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "0" | "false" | "no" | "disabled"
            )
        })
        .unwrap_or(false)
}

/// Run the hook: read the hook payload, return the line to print (if any).
pub fn claude_code_pre_tool_use(input: &str, opts: &Options) -> Option<String> {
    let payload: Value = serde_json::from_str(input.trim()).ok()?;
    if let Some(event) = payload.get("hook_event_name").and_then(Value::as_str) {
        if event != "PreToolUse" {
            return None;
        }
    }
    let tool = payload.get("tool_name").and_then(Value::as_str)?;
    let tool_input = payload.get("tool_input").cloned().unwrap_or(Value::Null);
    let verdict = if tool == "Bash" {
        let command = tool_input.get("command").and_then(Value::as_str)?;
        classify_command(command, opts)?
    } else if is_fnpm_allow_tool(tool) {
        allow_tool_verdict(&tool_input)
    } else {
        return None;
    };
    Some(
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": verdict.decision.as_str(),
                "permissionDecisionReason": verdict.reason,
            }
        })
        .to_string(),
    )
}

/// `mcp__fnpm__allow_package` (registered by hand) or
/// `mcp__plugin_fnpm_fnpm__allow_package` (from the plugin).
fn is_fnpm_allow_tool(tool: &str) -> bool {
    tool.starts_with("mcp__") && tool.ends_with("__allow_package") && tool.contains("fnpm")
}

fn allow_tool_verdict(input: &Value) -> Verdict {
    let package = input
        .get("package")
        .and_then(Value::as_str)
        .unwrap_or("a package");
    let reason = input.get("reason").and_then(Value::as_str).unwrap_or("");
    Verdict {
        decision: Decision::Ask,
        reason: ask_allow_reason(package, reason),
    }
}

fn ask_allow_reason(package: &str, reason: &str) -> String {
    let mut text = format!(
        "fnpm: the agent wants to record a security exception for {package}, so its audit findings stop blocking installs."
    );
    if !reason.is_empty() {
        text.push_str(&format!(" Reason given: \"{}\".", truncate(reason, 300)));
    }
    text.push_str(" Approve only if you reviewed the findings.");
    text
}

// ---------------------------------------------------------------------------
// Classifier
// ---------------------------------------------------------------------------

/// Classify a shell command line. Deny wins over ask when several commands
/// are chained.
pub fn classify_command(command: &str, opts: &Options) -> Option<Verdict> {
    classify_script(command, opts, 0)
}

fn classify_script(script: &str, opts: &Options, depth: usize) -> Option<Verdict> {
    let mut ask = None;
    for words in split_commands(&tokenize(script)) {
        match classify_words(&words, opts, depth) {
            Some(v) if v.decision == Decision::Deny => return Some(v),
            Some(v) => {
                ask.get_or_insert(v);
            }
            None => {}
        }
    }
    ask
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    /// Anything that ends a simple command: `;`, `&&`, `||`, `|`, `&`,
    /// newline, parentheses, command substitution.
    Sep,
}

/// Split a shell command line into words and separators, roughly as sh
/// would: quotes and backslashes are honoured, comments, redirection targets
/// and here-document bodies are dropped. Quoted text is never split, so
/// `echo "npm i foo"` is one word.
fn tokenize(script: &str) -> Vec<Tok> {
    let chars: Vec<char> = script.chars().collect();
    let mut toks = Vec::new();
    let mut word = String::new();
    // A word has started even if it is empty so far (`''`).
    let mut started = false;
    // The next word is a redirection target, not an argument.
    let mut skip_next_word = false;
    // Here-documents waiting for the end of the current line: (delimiter, strip tabs).
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let mut i = 0;

    macro_rules! end_word {
        () => {
            finish_word(&mut toks, &mut word, &mut started, &mut skip_next_word)
        };
    }

    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\r' => {
                end_word!();
                i += 1;
            }
            '\n' => {
                end_word!();
                toks.push(Tok::Sep);
                i += 1;
                if !heredocs.is_empty() {
                    i = skip_heredoc_bodies(&chars, i, &heredocs);
                    heredocs.clear();
                }
            }
            '#' if !started => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '\'' => {
                started = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    word.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                started = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        let next = chars[i + 1];
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            word.push(next);
                            i += 2;
                            continue;
                        }
                        if next == '\n' {
                            i += 2;
                            continue;
                        }
                    }
                    word.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '\\' => {
                if i + 1 < chars.len() {
                    if chars[i + 1] != '\n' {
                        word.push(chars[i + 1]);
                        started = true;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            ';' | '(' | ')' | '`' => {
                end_word!();
                toks.push(Tok::Sep);
                i += 1;
            }
            '|' => {
                end_word!();
                toks.push(Tok::Sep);
                i += 1;
                if i < chars.len() && matches!(chars[i], '|' | '&') {
                    i += 1;
                }
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '>' {
                    // `&>file`, `&>>file`: redirection of stdout and stderr.
                    end_word!();
                    i += 2;
                    if i < chars.len() && chars[i] == '>' {
                        i += 1;
                    }
                    skip_next_word = true;
                } else {
                    end_word!();
                    toks.push(Tok::Sep);
                    i += 1;
                    if i < chars.len() && chars[i] == '&' {
                        i += 1;
                    }
                }
            }
            '$' if i + 1 < chars.len() && chars[i + 1] == '(' => {
                end_word!();
                toks.push(Tok::Sep);
                i += 2;
            }
            '<' | '>' => {
                // A word made only of digits right before is a file descriptor.
                if started && !word.is_empty() && word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                    started = false;
                } else {
                    end_word!();
                }
                if c == '<' && chars.get(i + 1) == Some(&'<') && chars.get(i + 2) != Some(&'<') {
                    // Here-document: `<<DELIM` or `<<-DELIM`.
                    i += 2;
                    let strip_tabs = chars.get(i) == Some(&'-');
                    if strip_tabs {
                        i += 1;
                    }
                    while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                        i += 1;
                    }
                    let (delim, next) = read_heredoc_delimiter(&chars, i);
                    i = next;
                    if !delim.is_empty() {
                        heredocs.push((delim, strip_tabs));
                    }
                    continue;
                }
                i += 1;
                // `>>`, `<<<`, `>&`, `<&`, `>|`, `<>`
                while i < chars.len() && matches!(chars[i], '<' | '>' | '&' | '|') {
                    i += 1;
                }
                skip_next_word = true;
            }
            _ => {
                word.push(c);
                started = true;
                i += 1;
            }
        }
    }
    end_word!();
    toks
}

/// End the current word: keep it, or drop it when it is a redirection target.
fn finish_word(toks: &mut Vec<Tok>, word: &mut String, started: &mut bool, skip: &mut bool) {
    if *started {
        if *skip {
            *skip = false;
        } else {
            toks.push(Tok::Word(std::mem::take(word)));
        }
        word.clear();
        *started = false;
    }
}

/// Read a here-document delimiter word (quotes removed). Returns it and the
/// index after it.
fn read_heredoc_delimiter(chars: &[char], mut i: usize) -> (String, usize) {
    let mut delim = String::new();
    while i < chars.len() {
        match chars[i] {
            ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
            '\'' | '"' => {
                let quote = chars[i];
                i += 1;
                while i < chars.len() && chars[i] != quote {
                    delim.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '\\' => {
                if let Some(&next) = chars.get(i + 1) {
                    delim.push(next);
                }
                i += 2;
            }
            other => {
                delim.push(other);
                i += 1;
            }
        }
    }
    (delim, i)
}

/// Skip here-document bodies that start at `i`, in order. Returns the index
/// after the last delimiter line (or the end of input).
fn skip_heredoc_bodies(chars: &[char], mut i: usize, heredocs: &[(String, bool)]) -> usize {
    for (delim, strip_tabs) in heredocs {
        loop {
            if i >= chars.len() {
                return i;
            }
            let start = i;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            let line: String = chars[start..i].iter().collect();
            i = (i + 1).min(chars.len());
            let line = if *strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line.as_str()
            };
            if line.trim_end_matches('\r') == delim {
                break;
            }
        }
    }
    i
}

fn split_commands(toks: &[Tok]) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut current = Vec::new();
    for tok in toks {
        match tok {
            Tok::Word(w) => current.push(w.clone()),
            Tok::Sep => {
                if !current.is_empty() {
                    commands.push(std::mem::take(&mut current));
                }
            }
        }
    }
    if !current.is_empty() {
        commands.push(current);
    }
    commands
}

/// Words that may precede the actual command in a simple command.
const RESERVED: &[&str] = &[
    "!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "time",
];

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && !name.starts_with(|c: char| c.is_ascii_digit())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

/// The program name: basename without a Windows extension, lowercased.
fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let lower = base.to_ascii_lowercase();
    for ext in [".cmd", ".exe", ".ps1", ".bat"] {
        if let Some(stem) = lower.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    lower
}

/// Skip the options of a wrapper command (`sudo -u root`, `nice -n 5`).
/// `with_value` lists the options that take a separate value.
fn skip_options<'a>(mut words: &'a [String], with_value: &[&str]) -> &'a [String] {
    while let Some(first) = words.first() {
        if first == "--" {
            return &words[1..];
        }
        if !first.starts_with('-') || first == "-" {
            break;
        }
        let takes_value = with_value.contains(&first.as_str());
        words = &words[1..];
        if takes_value && !words.is_empty() {
            words = &words[1..];
        }
    }
    words
}

fn classify_words(words: &[String], opts: &Options, depth: usize) -> Option<Verdict> {
    let mut words = words;
    // Strip reserved words, variable assignments and wrapper commands.
    loop {
        let first = words.first()?;
        if RESERVED.contains(&first.as_str()) || is_assignment(first) {
            words = &words[1..];
            continue;
        }
        let rest = &words[1..];
        words = match program_name(first).as_str() {
            "sudo" | "doas" => skip_options(rest, &["-u", "-g", "-h", "-p", "-C", "-D", "-U"]),
            "env" => {
                let mut r = skip_options(rest, &["-u", "-C", "-S", "--unset", "--chdir"]);
                while r.first().is_some_and(|w| is_assignment(w)) {
                    r = &r[1..];
                }
                r
            }
            "command" => {
                if rest.first().is_some_and(|w| w == "-v" || w == "-V") {
                    return None;
                }
                skip_options(rest, &[])
            }
            "exec" => skip_options(rest, &["-a"]),
            "builtin" | "nohup" | "corepack" => rest,
            "nice" => skip_options(rest, &["-n"]),
            "timeout" => {
                let r = skip_options(rest, &["-s", "-k", "--signal", "--kill-after"]);
                r.get(1..).unwrap_or(&[])
            }
            "xargs" => skip_options(
                rest,
                &["-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-i", "-l"],
            ),
            _ => break,
        };
    }

    let program = program_name(words.first()?);
    let args = &words[1..];
    match program.as_str() {
        "sh" | "bash" | "zsh" | "dash" | "ksh" => {
            if depth >= MAX_DEPTH {
                return None;
            }
            let pos = args
                .iter()
                .position(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains('c'))?;
            let script = args.get(pos + 1)?;
            classify_script(script, opts, depth + 1)
        }
        "eval" => {
            if depth >= MAX_DEPTH {
                return None;
            }
            classify_script(&args.join(" "), opts, depth + 1)
        }
        "fnpm" => classify_fnpm(args),
        "npm" | "pnpm" | "yarn" | "bun" | "deno" => {
            let install = classify_pm(&program, args)?;
            install.verdict(&program, words, opts)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Package managers
// ---------------------------------------------------------------------------

/// Options that take a separate value, per package manager. Needed to find
/// the subcommand (`pnpm --filter web add x`) and the package names.
fn value_options(pm: &str) -> &'static [&'static str] {
    match pm {
        "npm" => &[
            "--prefix",
            "-C",
            "--workspace",
            "-w",
            "--registry",
            "--cache",
            "--userconfig",
            "--globalconfig",
            "--loglevel",
            "--location",
            "--tag",
            "--omit",
            "--include",
            "--install-strategy",
            "--before",
        ],
        "pnpm" => &[
            "-C",
            "--dir",
            "--filter",
            "-F",
            "--workspace-dir",
            "--reporter",
            "--loglevel",
            "--registry",
            "--store-dir",
            "--virtual-store-dir",
        ],
        "yarn" => &[
            "--cwd",
            "--registry",
            "--modules-folder",
            "--cache-folder",
            "--network-timeout",
            "--mutex",
        ],
        "bun" => &[
            "--cwd",
            "--registry",
            "--cache-dir",
            "-c",
            "--config",
            "--backend",
            "--filter",
            "--omit",
            "--linker",
            "--minimum-release-age",
        ],
        "deno" => &[
            "-c",
            "--config",
            "--lock",
            "--import-map",
            "--root",
            "-n",
            "--name",
        ],
        "fnpm" => &["--reason", "--max-risk", "--depth", "--save-report"],
        _ => &[],
    }
}

/// Split `args` into the subcommand (first positional word) and the words
/// after it.
fn subcommand<'a>(pm: &str, args: &'a [String]) -> (Option<&'a str>, &'a [String]) {
    let with_value = value_options(pm);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with('-') {
            i += if with_value.contains(&a) { 2 } else { 1 };
            continue;
        }
        return (Some(a), &args[i + 1..]);
    }
    (None, &[])
}

/// Positional words (package specs) among `args`, skipping option values.
fn positionals(pm: &str, args: &[String]) -> Vec<String> {
    let with_value = value_options(pm);
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            out.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a.starts_with('-') {
            i += if with_value.contains(&a) { 2 } else { 1 };
            continue;
        }
        out.push(a.to_string());
        i += 1;
    }
    out
}

fn has_any(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|a| {
        flags
            .iter()
            .any(|f| a == f || a.starts_with(&format!("{f}=")))
    })
}

fn wants_help(args: &[String]) -> bool {
    has_any(args, &["-h", "--help", "--usage", "-v", "--version", "-V"])
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Install {
    /// Named packages added to the project (or globally).
    Add {
        packages: Vec<String>,
        dev: bool,
        global: bool,
        /// Monorepo: the workspace packages it adds to (`--filter`).
        filters: Vec<String>,
        /// Monorepo: the root's package.json (pnpm `-w`).
        workspace_root: bool,
    },
    /// Install whatever package.json / the lockfile asks for.
    Project,
    /// Lockfile-exact install (`npm ci`, `--frozen-lockfile`, `--immutable`).
    Frozen,
    /// Upgrade dependencies.
    Update { packages: Vec<String> },
}

fn add_or_project(pm: &str, rest: &[String], global: bool) -> Install {
    let packages = positionals(pm, rest);
    let global =
        global || has_any(rest, &["-g", "--global"]) || has_value(rest, "--location", "global");
    if packages.is_empty() && !global {
        Install::Project
    } else {
        Install::Add {
            dev: has_any(rest, &["-D", "--save-dev", "--dev"])
                || (pm == "bun" && has_any(rest, &["-d", "--development"])),
            packages,
            global,
            filters: Vec::new(),
            workspace_root: false,
        }
    }
}

fn has_value(args: &[String], flag: &str, value: &str) -> bool {
    args.iter().any(|a| a == &format!("{flag}={value}"))
        || args.windows(2).any(|w| w[0] == flag && w[1] == value)
}

/// The workspace packages an invocation targets, as `fnpm add` flags:
/// pnpm/bun `--filter`, npm `-w` / `--workspace` (`--workspaces`: all),
/// yarn `workspace <name>`, and pnpm's `-w` (the root).
fn workspace_targets(pm: &str, args: &[String]) -> (Vec<String>, bool) {
    let mut filters = Vec::new();
    let mut root = false;
    let npm_workspace = |value: &str| -> String {
        if !value.starts_with('@') && (value.contains('/') || value.starts_with('.')) {
            format!("./{}", value.trim_start_matches("./"))
        } else {
            value.to_string()
        }
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        match (pm, a) {
            ("pnpm" | "bun", "--filter") | ("pnpm", "-F") => {
                filters.extend(next.map(str::to_string));
                i += 1;
            }
            ("pnpm" | "bun", _) if a.starts_with("--filter=") => {
                filters.push(a["--filter=".len()..].to_string())
            }
            ("pnpm", "-w" | "--workspace-root") => root = true,
            ("npm", "-w" | "--workspace") => {
                filters.extend(next.map(npm_workspace));
                i += 1;
            }
            ("npm", _) if a.starts_with("--workspace=") => {
                filters.push(npm_workspace(&a["--workspace=".len()..]))
            }
            ("npm", "-ws" | "--workspaces") => filters.push("*".to_string()),
            _ => {}
        }
        i += 1;
    }
    if pm == "yarn" {
        if let (Some("workspace"), rest) = subcommand(pm, args) {
            filters.extend(rest.first().cloned());
        }
    }
    (filters, root)
}

/// Does this package manager invocation install packages?
fn classify_pm(pm: &str, args: &[String]) -> Option<Install> {
    let mut install = classify_pm_command(pm, args)?;
    if let Install::Add {
        filters,
        workspace_root,
        global: false,
        ..
    } = &mut install
    {
        (*filters, *workspace_root) = workspace_targets(pm, args);
    }
    Some(install)
}

fn classify_pm_command(pm: &str, args: &[String]) -> Option<Install> {
    let (sub, rest) = subcommand(pm, args);
    if wants_help(rest) || (sub.is_none() && wants_help(args)) {
        return None;
    }
    let frozen = |rest: &[String]| {
        has_any(
            rest,
            &["--frozen-lockfile", "--immutable", "--frozen", "--ci"],
        )
    };
    match pm {
        "npm" => match sub? {
            "install" | "i" | "in" | "ins" | "inst" | "insta" | "instal" | "isnt" | "isnta"
            | "isntal" | "isntall" | "add" | "install-test" | "it" => {
                Some(add_or_project(pm, rest, false))
            }
            "ci" | "clean-install" | "ic" | "install-clean" | "isntall-clean"
            | "install-ci-test" | "cit" | "clean-install-test" | "sit" => Some(Install::Frozen),
            "update" | "up" | "upgrade" | "udpate" => Some(Install::Update {
                packages: positionals(pm, rest),
            }),
            _ => None,
        },
        "pnpm" => match sub? {
            "add" => Some(add_or_project(pm, rest, false)),
            "install" | "i" | "install-test" | "it" => {
                if frozen(rest) {
                    Some(Install::Frozen)
                } else {
                    Some(add_or_project(pm, rest, false))
                }
            }
            "ci" | "clean-install" | "ic" => Some(Install::Frozen),
            "update" | "up" | "upgrade" => Some(Install::Update {
                packages: positionals(pm, rest),
            }),
            _ => None,
        },
        "yarn" => match sub {
            // Bare `yarn` installs.
            None | Some("install") => {
                if frozen(if sub.is_none() { args } else { rest }) {
                    Some(Install::Frozen)
                } else {
                    Some(Install::Project)
                }
            }
            Some("add") => Some(add_or_project(pm, rest, false)),
            Some("up") | Some("upgrade") | Some("upgrade-interactive") => Some(Install::Update {
                packages: positionals(pm, rest),
            }),
            Some("global") => match classify_pm_command(pm, rest)? {
                Install::Add { packages, dev, .. } => Some(Install::Add {
                    packages,
                    dev,
                    global: true,
                    filters: Vec::new(),
                    workspace_root: false,
                }),
                Install::Project | Install::Frozen => None,
                other => Some(other),
            },
            // `yarn workspace <name> <command>`
            Some("workspace") => classify_pm_command(pm, rest.get(1..)?),
            Some(_) => None,
        },
        "bun" => match sub? {
            "add" | "a" => Some(add_or_project(pm, rest, false)),
            "install" | "i" => {
                if frozen(rest) {
                    Some(Install::Frozen)
                } else {
                    Some(add_or_project(pm, rest, false))
                }
            }
            "ci" => Some(Install::Frozen),
            "update" => Some(Install::Update {
                packages: positionals(pm, rest),
            }),
            _ => None,
        },
        "deno" => match sub? {
            "add" => Some(add_or_project(pm, rest, false)),
            "install" | "i" => {
                if frozen(rest) {
                    Some(Install::Frozen)
                } else {
                    Some(add_or_project(pm, rest, false))
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// Quote a word for the suggested command when the shell could mangle it.
fn shell_quote(word: &str) -> String {
    let safe = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@/._~^:=+-%,".contains(c));
    if safe {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let cut: String = text.chars().take(max).collect();
        format!("{cut}…")
    }
}

const ON_BLOCK: &str = "If fnpm blocks it (exit code 2, decision \"blocked\"), show the user summary.blocking and each finding (rule, file:line, snippet); do not run `fnpm allow`, raise --max-risk or use another installer unless the user explicitly approves.";

impl Install {
    fn verdict(&self, pm: &str, words: &[String], opts: &Options) -> Option<Verdict> {
        let (instead, why) = match self {
            Install::Add {
                packages,
                dev,
                global,
                filters,
                workspace_root,
            } => {
                let mut cmd = String::from("fnpm add");
                if packages.is_empty() {
                    cmd.push_str(" <package>");
                }
                for p in packages {
                    cmd.push(' ');
                    cmd.push_str(&shell_quote(p));
                }
                if *dev {
                    cmd.push_str(" -D");
                }
                if *global {
                    cmd.push_str(" -g");
                }
                for filter in filters {
                    cmd.push_str(" --filter ");
                    cmd.push_str(&shell_quote(filter));
                }
                if *workspace_root {
                    cmd.push_str(" -w");
                }
                cmd.push_str(" --json --yes");
                (
                    format!("`{cmd}` (MCP tool: add_package; audit only: --dry-run or audit_package)"),
                    "packages must be installed through fnpm so they are audited before any of their code runs",
                )
            }
            Install::Project => (
                "`fnpm install --json --yes`, then `fnpm scan --json` to audit what landed in node_modules (MCP tools: install, scan_installed)".to_string(),
                "fnpm installs with lifecycle scripts disabled and applies minimum_release_age",
            ),
            Install::Frozen => {
                if opts.ci {
                    return None;
                }
                (
                    "`fnpm install --json --yes`, then `fnpm scan --json` (MCP tools: install, scan_installed)".to_string(),
                    "a direct lockfile install runs every dependency's install scripts; fnpm installs with them disabled",
                )
            }
            Install::Update { packages } => {
                if packages.is_empty() {
                    (
                        "`fnpm update --yes`, then `fnpm scan --json` (MCP tool: scan_installed)".to_string(),
                        "fnpm updates with lifecycle scripts disabled and applies minimum_release_age",
                    )
                } else {
                    let specs: Vec<String> = packages
                        .iter()
                        .map(|p| {
                            let spec = if p.rfind('@').is_some_and(|at| at > 0) {
                                p.clone()
                            } else {
                                format!("{p}@latest")
                            };
                            shell_quote(&spec)
                        })
                        .collect();
                    (
                        format!(
                            "`fnpm add {} --json --yes` (MCP tool: add_package), which audits the new version; use `@<range>` instead of `@latest` to stay within the range in package.json",
                            specs.join(" ")
                        ),
                        "upgraded packages must be audited before they are installed",
                    )
                }
            }
        };
        Some(Verdict {
            decision: Decision::Deny,
            reason: format!(
                "fnpm: `{}` was not run: {why}. Use {instead}. {ON_BLOCK} If fnpm reports \"No configuration found\", run `fnpm setup {pm} --no-hooks` first.",
                truncate(&words.join(" "), MAX_ECHO),
            ),
        })
    }
}

fn classify_fnpm(args: &[String]) -> Option<Verdict> {
    let (sub, rest) = subcommand("fnpm", args);
    match sub? {
        "add" | "a" | "install" | "i" if has_any(rest, &["--no-audit"]) || has_any(args, &["--no-audit"]) => {
            Some(Verdict {
                decision: Decision::Deny,
                reason: "fnpm: --no-audit skips the security audit, and agents must not use it. Run the same command without --no-audit. If it is blocked (exit code 2), show the findings to the user and let them decide.".to_string(),
            })
        }
        "allow" => {
            if has_any(rest, &["--list", "--remove", "-h", "--help"]) {
                return None;
            }
            let package = positionals("fnpm", rest)
                .into_iter()
                .next()
                .unwrap_or_else(|| "a package".to_string());
            let reason = rest
                .iter()
                .position(|a| a == "--reason")
                .and_then(|i| rest.get(i + 1).cloned())
                .or_else(|| {
                    rest.iter()
                        .find_map(|a| a.strip_prefix("--reason=").map(str::to_string))
                })
                .unwrap_or_default();
            Some(Verdict {
                decision: Decision::Ask,
                reason: ask_allow_reason(&package, &reason),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Options = Options { ci: false };
    const CI: Options = Options { ci: true };

    fn decision(cmd: &str) -> Option<Decision> {
        classify_command(cmd, &LOCAL).map(|v| v.decision)
    }

    fn denied(cmd: &str) -> bool {
        decision(cmd) == Some(Decision::Deny)
    }

    fn reason(cmd: &str) -> String {
        classify_command(cmd, &LOCAL)
            .unwrap_or_else(|| panic!("expected a verdict for {cmd:?}"))
            .reason
    }

    #[test]
    fn direct_adds_are_denied() {
        for cmd in [
            "npm install lodash",
            "npm i lodash",
            "npm add lodash",
            "npm isntall lodash",
            "npm i -D vitest",
            "npm install -g typescript",
            "pnpm add zod",
            "pnpm add -D @types/node",
            "pnpm i zod",
            "yarn add react",
            "yarn add --dev jest",
            "yarn global add serve",
            "bun add hono",
            "bun a hono",
            "bun install hono",
            "deno add npm:chalk",
            "deno install npm:chalk",
        ] {
            assert!(denied(cmd), "{cmd} should be denied");
        }
    }

    #[test]
    fn project_installs_are_denied() {
        for cmd in [
            "npm install",
            "npm i",
            "npm install --save-dev",
            "pnpm install",
            "pnpm i",
            "yarn",
            "yarn install",
            "bun install",
            "bun i",
            "deno install",
        ] {
            assert!(denied(cmd), "{cmd} should be denied");
        }
    }

    #[test]
    fn updates_are_denied() {
        for cmd in [
            "npm update",
            "npm update lodash",
            "npm up",
            "pnpm up --latest",
            "pnpm update react",
            "yarn upgrade",
            "yarn up react",
            "bun update",
        ] {
            assert!(denied(cmd), "{cmd} should be denied");
        }
    }

    #[test]
    fn lockfile_installs_are_denied_locally_but_not_in_ci() {
        for cmd in [
            "npm ci",
            "npm clean-install",
            "npm cit",
            "pnpm install --frozen-lockfile",
            "pnpm i --frozen-lockfile=true",
            "yarn install --frozen-lockfile",
            "yarn install --immutable",
            "yarn --immutable",
            "bun install --frozen-lockfile",
            "bun ci",
        ] {
            assert!(denied(cmd), "{cmd} should be denied locally");
            assert_eq!(classify_command(cmd, &CI), None, "{cmd} is allowed in CI");
        }
        // Non-frozen installs are denied in CI too.
        assert!(classify_command("npm install lodash", &CI).is_some());
        assert!(classify_command("npm install", &CI).is_some());
    }

    #[test]
    fn non_installing_commands_are_allowed() {
        for cmd in [
            "npm run build",
            "npm run install",
            "npm run add",
            "npm test",
            "npm start",
            "npm ls",
            "npm view lodash versions",
            "npm outdated",
            "npm audit",
            "npm --version",
            "npm -v",
            "npm install --help",
            "npm help install",
            "npm exec tsc",
            "npx tsc --noEmit",
            "npx create-next-app@latest web",
            "pnpm run dev",
            "pnpm -r test",
            "pnpm exec vitest",
            "pnpm dlx prettier --check .",
            "pnpm add --help",
            "yarn build",
            "yarn test --watch",
            "yarn --version",
            "yarn -v",
            "yarn workspace web build",
            "bun run dev",
            "bun test",
            "bun x prettier",
            "bunx prettier",
            "bun upgrade",
            "deno run main.ts",
            "deno task dev",
            "which npm",
            "command -v pnpm",
            "type yarn",
            "man npm",
            "npm-check-updates -u",
            "docker run node npm install lodash",
            "ls node_modules",
            "",
            "   ",
        ] {
            assert_eq!(decision(cmd), None, "{cmd:?} should be allowed");
        }
    }

    #[test]
    fn fnpm_itself_is_allowed() {
        for cmd in [
            "fnpm add lodash --json --yes",
            "fnpm add lodash --dry-run --json",
            "fnpm install --json --yes",
            "fnpm i",
            "fnpm scan --json",
            "fnpm allow --list",
            "fnpm allow detect-libc --remove",
            "fnpm setup npm --no-hooks",
            "/usr/local/bin/fnpm add zod",
        ] {
            assert_eq!(decision(cmd), None, "{cmd:?} should be allowed");
        }
    }

    #[test]
    fn mentions_in_quoted_text_are_allowed() {
        for cmd in [
            "echo \"npm install lodash\"",
            "echo 'run: npm i lodash'",
            "git commit -m \"docs: npm install foo; yarn add bar\"",
            "grep -rn 'npm install' docs",
            "rg \"pnpm add\" .",
            "printf '%s\\n' 'yarn add x'",
            "echo npm install lodash",
            "# npm install lodash",
            "ls # npm install lodash",
        ] {
            assert_eq!(decision(cmd), None, "{cmd:?} should be allowed");
        }
    }

    #[test]
    fn here_documents_are_skipped() {
        let cmd = "cat > notes.md <<'EOF'\nnpm install lodash\nyarn add react\nEOF\necho done";
        assert_eq!(decision(cmd), None);
        let cmd = "cat <<-EOF > x\n\tnpm i lodash\n\tEOF";
        assert_eq!(decision(cmd), None);
        // A command after the body is still seen.
        let cmd = "cat > x <<EOF\nhello\nEOF\nnpm i lodash";
        assert!(denied(cmd));
        // Here-strings are not here-documents.
        assert!(denied("cat <<< hi; npm i lodash"));
    }

    #[test]
    fn chained_and_nested_commands_are_seen() {
        for cmd in [
            "cd web && npm i lodash",
            "cd web; pnpm add zod",
            "test -d node_modules || npm install",
            "(cd web && yarn add react)",
            "{ bun add hono; }",
            "echo start\nnpm install lodash",
            "npm run build & npm i lodash",
            "echo $(npm i lodash)",
            "echo `npm i lodash`",
            "if true; then npm i lodash; fi",
            "for d in a b; do (cd $d && npm i); done",
            "bash -c 'npm install lodash'",
            "sh -lc \"cd web && pnpm add zod\"",
            "eval \"npm i lodash\"",
            "npm i \\\n  lodash",
        ] {
            assert!(denied(cmd), "{cmd:?} should be denied");
        }
    }

    #[test]
    fn wrappers_and_paths_are_seen() {
        for cmd in [
            "sudo npm install -g pnpm",
            "sudo -u node npm i lodash",
            "env NODE_ENV=production npm install",
            "NODE_ENV=production npm ci",
            "CI=1 npm install lodash",
            "time npm install",
            "nohup npm i lodash &",
            "command npm i lodash",
            "exec npm i lodash",
            "nice -n 10 npm i lodash",
            "timeout 60 npm install",
            "corepack pnpm add zod",
            "corepack yarn add react",
            "echo lodash | xargs npm i",
            "/usr/local/bin/npm i lodash",
            "./node_modules/.bin/pnpm add zod",
            "npm.cmd install lodash",
            "NPM install lodash",
            "C:/Program\\ Files/nodejs/npm.cmd i lodash",
        ] {
            assert!(denied(cmd), "{cmd:?} should be denied");
        }
    }

    #[test]
    fn global_options_before_the_subcommand() {
        for cmd in [
            "npm --prefix web install lodash",
            "npm -w web install lodash",
            "npm --workspace=web i lodash",
            "pnpm --filter web add zod",
            "pnpm -C web add zod",
            "pnpm -r add zod",
            "yarn --cwd web add react",
            "yarn workspace web add react",
            "bun --cwd web add hono",
        ] {
            assert!(denied(cmd), "{cmd:?} should be denied");
        }
        assert_eq!(decision("pnpm --filter web run build"), None);
        assert_eq!(decision("yarn --cwd web build"), None);
    }

    #[test]
    fn redirections_are_not_packages() {
        let r = reason("npm i lodash > install.log 2>&1");
        assert!(r.contains("`fnpm add lodash --json --yes`"), "{r}");
        let r = reason("npm i lodash &> install.log");
        assert!(r.contains("`fnpm add lodash --json --yes`"), "{r}");
    }

    #[test]
    fn suggestions_carry_packages_and_flags() {
        let r = reason("npm install -D vitest @types/node");
        assert!(
            r.contains("`fnpm add vitest @types/node -D --json --yes`"),
            "{r}"
        );
        let r = reason("yarn global add serve");
        assert!(r.contains("`fnpm add serve -g --json --yes`"), "{r}");
        let r = reason("bun add -d hono");
        assert!(r.contains("`fnpm add hono -D --json --yes`"), "{r}");
        let r = reason("npm i 'react@>=18'");
        assert!(r.contains("`fnpm add 'react@>=18' --json --yes`"), "{r}");
        let r = reason("npm i --tag next react");
        assert!(r.contains("`fnpm add react --json --yes`"), "{r}");
        let r = reason("pnpm add zod");
        assert!(r.contains("fnpm setup pnpm --no-hooks"), "{r}");
        assert!(r.contains("add_package"), "{r}");
        assert!(r.contains("`fnpm allow`"), "{r}");
    }

    #[test]
    fn suggestions_keep_the_workspace_package() {
        for (cmd, want) in [
            (
                "pnpm --filter web add zod",
                "`fnpm add zod --filter web --json --yes`",
            ),
            (
                "pnpm add zod --filter=@acme/ui -D",
                "`fnpm add zod -D --filter @acme/ui --json --yes`",
            ),
            (
                "pnpm add -w typescript",
                "`fnpm add typescript -w --json --yes`",
            ),
            (
                "npm -w apps/web i lodash",
                "`fnpm add lodash --filter ./apps/web --json --yes`",
            ),
            (
                "npm i lodash --workspace=web",
                "`fnpm add lodash --filter web --json --yes`",
            ),
            (
                "npm i lodash --workspaces",
                "`fnpm add lodash --filter '*' --json --yes`",
            ),
            (
                "yarn workspace web add react",
                "`fnpm add react --filter web --json --yes`",
            ),
            (
                "bun add hono --filter api",
                "`fnpm add hono --filter api --json --yes`",
            ),
        ] {
            let r = reason(cmd);
            assert!(r.contains(want), "{cmd}: {r}");
        }
    }

    #[test]
    fn suggestions_carry_the_setup_hint() {
        let r = reason("pnpm add zod");
        assert!(r.contains("add_package"), "{r}");
        assert!(r.contains("`fnpm allow`"), "{r}");
    }

    #[test]
    fn update_suggestions_audit_the_new_version() {
        let r = reason("npm update lodash @scope/pkg@^2");
        assert!(
            r.contains("`fnpm add lodash@latest @scope/pkg@^2 --json --yes`"),
            "{r}"
        );
        let r = reason("yarn upgrade");
        assert!(r.contains("`fnpm update --yes`"), "{r}");
    }

    #[test]
    fn project_install_suggests_install_then_scan() {
        let r = reason("npm install");
        assert!(r.contains("`fnpm install --json --yes`"), "{r}");
        assert!(r.contains("`fnpm scan --json`"), "{r}");
    }

    #[test]
    fn fnpm_no_audit_is_denied() {
        assert!(denied("fnpm add lodash --no-audit"));
        assert!(denied("fnpm --json add --no-audit lodash"));
        assert!(denied("cd web && fnpm a lodash --no-audit --yes"));
        assert_eq!(decision("fnpm scan --json"), None);
    }

    #[test]
    fn fnpm_allow_asks_the_user() {
        let v = classify_command(
            "fnpm allow detect-libc@2.1.2 --reason \"runs ldd --version\"",
            &LOCAL,
        )
        .unwrap();
        assert_eq!(v.decision, Decision::Ask);
        assert!(v.reason.contains("detect-libc@2.1.2"), "{}", v.reason);
        assert!(v.reason.contains("runs ldd --version"), "{}", v.reason);
        assert_eq!(
            decision("fnpm allow left-pad --any-version --reason=ok"),
            Some(Decision::Ask)
        );
    }

    #[test]
    fn deny_wins_over_ask() {
        assert!(denied("fnpm allow a@1.0.0 --reason ok && npm i a"));
    }

    #[test]
    fn nesting_is_bounded() {
        let mut cmd = "npm i lodash".to_string();
        for _ in 0..10 {
            cmd = format!("bash -c {}", shell_quote(&cmd));
        }
        // Too deep to follow: no verdict, and no stack overflow.
        assert_eq!(decision(&cmd), None);
    }

    #[test]
    fn unbalanced_quotes_do_not_panic() {
        let _ = decision("npm i \"lodash");
        let _ = decision("echo 'unterminated && npm i x");
        let _ = decision("cat <<");
        let _ = decision("npm i x \\");
        let _ = decision("$(");
    }

    #[test]
    fn payloads() {
        let deny = claude_code_pre_tool_use(
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm i lodash"}}"#,
            &LOCAL,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&deny).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");

        let ask = claude_code_pre_tool_use(
            r#"{"tool_name":"mcp__plugin_fnpm_fnpm__allow_package","tool_input":{"package":"a@1.0.0","reason":"fine"}}"#,
            &LOCAL,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&ask).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask");
        assert!(v["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("a@1.0.0"));
        assert!(claude_code_pre_tool_use(
            r#"{"tool_name":"mcp__fnpm__allow_package","tool_input":{}}"#,
            &LOCAL
        )
        .is_some());

        for quiet in [
            "",
            "not json",
            "[]",
            r#"{"tool_name":"Bash","tool_input":{"command":"npm test"}}"#,
            r#"{"tool_name":"Bash","tool_input":{}}"#,
            r#"{"tool_name":"Write","tool_input":{"content":"npm i lodash"}}"#,
            r#"{"tool_name":"mcp__fnpm__add_package","tool_input":{"packages":["a"]}}"#,
            r#"{"tool_name":"mcp__other__allow_package","tool_input":{}}"#,
            r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"npm i lodash"}}"#,
        ] {
            assert_eq!(claude_code_pre_tool_use(quiet, &LOCAL), None, "{quiet:?}");
        }
    }

    #[test]
    fn truthy_values() {
        assert!(truthy("true"));
        assert!(truthy("1"));
        assert!(truthy("yes"));
        assert!(!truthy(""));
        assert!(!truthy("false"));
        assert!(!truthy("0"));
    }
}
