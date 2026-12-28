//! `fnpm mcp`: a Model Context Protocol server over stdio.
//!
//! Newline-delimited JSON-RPC 2.0, implemented with `serde_json` only (no
//! async runtime). stdout carries protocol messages exclusively; diagnostics
//! go to stderr.
//!
//! Every tool that touches a project runs the fnpm binary itself as a child
//! process with `--json --yes`, so each call gets its own working directory,
//! output mode and warning collector, and the exact same policy as the CLI:
//! a blocked install is a normal result whose report explains why, never an
//! automatic "yes".

use crate::config::Config;
use crate::release_age::{self, ReleaseAgeOutcome};
use serde_json::{json, Map, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Protocol versions this server speaks, newest first.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// Version offered when the client asks for one we do not know.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

const RISK_LEVELS: &[&str] = &["safe", "low", "medium", "high", "critical"];
const STDERR_TAIL_LINES: usize = 40;

const INSTRUCTIONS: &str = "fnpm installs JavaScript packages through npm/pnpm/yarn/bun/deno with a supply-chain audit in front. \
Review loop: (1) audit_package to scan without installing; (2) if the result is blocked, read summary.blocking and, for each of those packages, its findings (rule, file, line, snippet, context) and decide whether the behaviour is legitimate; \
(3) only for packages you reviewed and judged safe, allow_package with name@exact-version and a concrete reason; (4) add_package to install, which is audited again. \
A blocked result is not an error: never work around it by installing with another tool or by skipping the audit. \
After install, use scan_installed to audit what the lockfile brought in. package_age tells how old a version is (minimum_release_age refuses fresh releases). \
To isolate a dependency behind the project's own interface, adapt_package generates a port + adapter from how the code uses it; then read the generated files and reshape them toward the project's domain as its next_steps say. \
In a monorepo, workspace_graph lists the workspace packages, their dependencies and the build order (affected: only what changed since a git ref, plus its dependents); \
run_script runs one of the project's own package.json scripts over them, dependencies first (dry_run to see the plan; cache to restore tasks whose inputs did not change; with_deps: [\"build\"] to build what each package depends on first, and turbo.json / nx.json dependsOn is followed unless only). \
It never installs anything and is not for scripts that never end (dev servers, watchers).";

// ---------------------------------------------------------------------------
// Child process runner
// ---------------------------------------------------------------------------

/// What a child fnpm process produced.
#[derive(Debug, Clone, Default)]
pub struct RunOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// The process could not be started at all.
    pub spawn_error: Option<String>,
}

/// Runs `fnpm <args>` in `cwd`. A trait so tests can avoid spawning.
pub trait Runner {
    fn run(&self, args: &[String], cwd: &Path) -> RunOutput;
}

/// Runs the current executable.
pub struct ProcessRunner {
    exe: PathBuf,
}

impl ProcessRunner {
    pub fn current() -> std::io::Result<Self> {
        Ok(Self {
            exe: std::env::current_exe()?,
        })
    }
}

impl Runner for ProcessRunner {
    fn run(&self, args: &[String], cwd: &Path) -> RunOutput {
        let output = Command::new(&self.exe)
            .args(args)
            .current_dir(cwd)
            .env_remove("FNPM_BYPASS_CLI")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match output {
            Ok(out) => RunOutput {
                code: out.status.code(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                spawn_error: None,
            },
            Err(e) => RunOutput {
                spawn_error: Some(e.to_string()),
                ..RunOutput::default()
            },
        }
    }
}

/// `release_age::check_release_age`, injectable for tests.
pub type AgeChecker = fn(&str, &str, u64) -> ReleaseAgeOutcome;

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub struct Server<R: Runner> {
    runner: R,
    default_cwd: PathBuf,
    age_checker: AgeChecker,
}

/// A JSON-RPC error: (code, message).
type RpcError = (i64, String);

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

fn invalid_params(message: impl Into<String>) -> RpcError {
    (INVALID_PARAMS, message.into())
}

impl<R: Runner> Server<R> {
    pub fn new(runner: R, default_cwd: PathBuf) -> Self {
        Self {
            runner,
            default_cwd,
            age_checker: release_age::check_release_age,
        }
    }

    pub fn with_age_checker(mut self, checker: AgeChecker) -> Self {
        self.age_checker = checker;
        self
    }

    /// Handle one raw input line. Returns the line to write back, if any.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(batch)) => {
                if batch.is_empty() {
                    Some(error_response(
                        Value::Null,
                        (INVALID_REQUEST, "empty batch".into()),
                    ))
                } else {
                    let replies: Vec<Value> = batch
                        .iter()
                        .filter_map(|m| self.handle_message(m))
                        .collect();
                    (!replies.is_empty()).then_some(Value::Array(replies))
                }
            }
            Ok(message) => self.handle_message(&message),
            Err(e) => Some(error_response(
                Value::Null,
                (PARSE_ERROR, format!("parse error: {e}")),
            )),
        };
        response.map(|r| r.to_string())
    }

    /// Handle one JSON-RPC message. Notifications and responses get `None`.
    pub fn handle_message(&self, message: &Value) -> Option<Value> {
        let Some(obj) = message.as_object() else {
            return Some(error_response(
                Value::Null,
                (INVALID_REQUEST, "message must be an object".into()),
            ));
        };
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // A response from the client (we never send requests) or garbage.
            return match id {
                Some(id) if !obj.contains_key("result") && !obj.contains_key("error") => Some(
                    error_response(id, (INVALID_REQUEST, "missing method".into())),
                ),
                _ => None,
            };
        };
        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        // No id: a notification. Never answered, even if unknown.
        let id = id?;

        let result = match method {
            "initialize" => Ok(self.initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => self.call_tool(&params),
            other => Err((METHOD_NOT_FOUND, format!("method not found: {other}"))),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(err) => error_response(id, err),
        })
    }

    fn initialize(&self, params: &Value) -> Value {
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        let version = requested
            .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
            .unwrap_or(DEFAULT_PROTOCOL_VERSION);
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "fnpm",
                "title": "fnpm — audited package installs",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "instructions": INSTRUCTIONS,
        })
    }

    fn call_tool(&self, params: &Value) -> Result<Value, RpcError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params("tools/call needs a tool name"))?;
        let empty = Map::new();
        let args = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(map)) => map,
            Some(_) => return Err(invalid_params("arguments must be an object")),
        };

        let cwd = resolve_cwd(args, &self.default_cwd)?;
        let fnpm_args = match name {
            "audit_package" => {
                let mut a = vec!["add".to_string(), "--dry-run".to_string()];
                push_max_risk(&mut a, args)?;
                push_packages(&mut a, args)?;
                a
            }
            "add_package" => {
                let mut a = vec!["add".to_string()];
                if opt_bool(args, "dev")? {
                    a.push("-D".to_string());
                }
                push_max_risk(&mut a, args)?;
                let filtered = push_filters(&mut a, args)?;
                if opt_bool(args, "workspace_root")? {
                    if filtered {
                        return Err(invalid_params(
                            "workspace_root and filter exclude each other",
                        ));
                    }
                    a.push("--workspace-root".to_string());
                }
                push_packages(&mut a, args)?;
                a
            }
            "create_package" => {
                let dir = required_str(args, "dir")?;
                if dir.trim().is_empty()
                    || dir.starts_with('-')
                    || dir.chars().any(char::is_control)
                {
                    return Err(invalid_params(format!("invalid dir: {dir:?}")));
                }
                let mut a = vec!["new".to_string()];
                if let Some(from) = opt_str(args, "from")? {
                    validate_package_spec(from)?;
                    a.push(format!("--from={from}"));
                }
                if let Some(name) = opt_str(args, "name")? {
                    validate_package_name(name)?;
                    a.push(format!("--name={name}"));
                }
                match args.get("with") {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(items)) => {
                        for item in items {
                            let dep = item.as_str().ok_or_else(|| {
                                invalid_params("with must be a list of package names")
                            })?;
                            validate_package_spec(dep)?;
                            a.push(format!("--with={dep}"));
                        }
                    }
                    Some(_) => return Err(invalid_params("with must be a list of package names")),
                }
                for (key, flag) in [("no_install", "--no-install"), ("dry_run", "--dry-run")] {
                    if opt_bool(args, key)? {
                        a.push(flag.to_string());
                    }
                }
                a.push(dir.to_string());
                // Scaffolder arguments go after `--`, where fnpm stops reading flags.
                let mut rest = Vec::new();
                match args.get("scaffolder_args") {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(items)) => {
                        for item in items {
                            let arg = item
                                .as_str()
                                .filter(|s| !s.chars().any(char::is_control))
                                .ok_or_else(|| {
                                    invalid_params("scaffolder_args must be a list of strings")
                                })?;
                            rest.push(arg.to_string());
                        }
                    }
                    Some(_) => {
                        return Err(invalid_params("scaffolder_args must be a list of strings"))
                    }
                }
                if !rest.is_empty() {
                    if args.get("from").is_none() {
                        return Err(invalid_params("scaffolder_args need from"));
                    }
                    a.push("--".to_string());
                    a.extend(rest);
                }
                a
            }
            "install" => vec!["install".to_string()],
            "scan_installed" => {
                let mut a = vec!["scan".to_string()];
                if opt_bool(args, "prod_only")? {
                    a.push("--prod-only".to_string());
                }
                if let Some(depth) = args.get("depth") {
                    let depth = depth
                        .as_u64()
                        .filter(|d| *d <= 5)
                        .ok_or_else(|| invalid_params("depth must be an integer from 0 to 5"))?;
                    a.push(format!("--depth={depth}"));
                }
                push_max_risk(&mut a, args)?;
                if opt_bool(args, "recursive")? {
                    a.push("--recursive".to_string());
                }
                push_selection(&mut a, args)?;
                a
            }
            "allow_package" => {
                let package = required_str(args, "package")?;
                validate_exact_spec(package)?;
                let reason = required_str(args, "reason")?.trim();
                if reason.is_empty() {
                    return Err(invalid_params(
                        "reason must say why the findings are acceptable",
                    ));
                }
                vec![
                    "allow".to_string(),
                    format!("--reason={reason}"),
                    "--".to_string(),
                    package.to_string(),
                ]
            }
            "list_allowed" => vec!["allow".to_string(), "--list".to_string()],
            "adapt_package" => {
                let package = required_str(args, "package")?;
                validate_package_spec(package)?;
                vec!["adapt".to_string(), "--".to_string(), package.to_string()]
            }
            "package_age" => return self.package_age(args, &cwd),
            "workspace_graph" => {
                let mut a = vec!["graph".to_string()];
                push_selection(&mut a, args)?;
                a
            }
            "run_script" => {
                let script = required_str(args, "script")?;
                validate_script_name(script)?;
                let mut a = vec!["run".to_string()];
                if !push_selection(&mut a, args)? {
                    a.push("--recursive".to_string());
                }
                if let Some(n) = args.get("concurrency") {
                    let n = n
                        .as_u64()
                        .filter(|n| (1..=256).contains(n))
                        .ok_or_else(|| {
                            invalid_params("concurrency must be an integer from 1 to 256")
                        })?;
                    a.push(format!("--concurrency={n}"));
                }
                push_with_deps(&mut a, args)?;
                for (key, flag) in [
                    ("parallel", "--parallel"),
                    ("keep_going", "--no-bail"),
                    ("dry_run", "--dry-run"),
                    ("cache", "--cache"),
                    ("only", "--only"),
                ] {
                    if opt_bool(args, key)? {
                        a.push(flag.to_string());
                    }
                }
                a.push("--".to_string());
                a.push(script.to_string());
                a
            }
            other => return Err(invalid_params(format!("unknown tool: {other}"))),
        };

        let mut full = fnpm_args;
        full.push("--json".to_string());
        full.push("--yes".to_string());
        // Global flags must come before `--`, which ends option parsing.
        if let Some(pos) = full.iter().position(|a| a == "--") {
            let tail = full.split_off(pos);
            let (flags, rest): (Vec<String>, Vec<String>) = tail
                .into_iter()
                .partition(|a| a == "--json" || a == "--yes");
            full.extend(flags);
            full.extend(rest);
        }

        Ok(tool_result_from_run(self.runner.run(&full, &cwd)))
    }

    fn package_age(&self, args: &Map<String, Value>, cwd: &Path) -> Result<Value, RpcError> {
        let package = required_str(args, "package")?;
        validate_package_name(package)?;
        let spec = match args.get("spec") {
            None | Some(Value::Null) => "latest",
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim(),
            Some(_) => return Err(invalid_params("spec must be a non-empty string")),
        };
        let config = Config::load_from_dir(cwd).unwrap_or_else(|_| Config::new(String::new()));
        let required = config.get_minimum_release_age_minutes();

        let mut report = json!({
            "package": package,
            "spec": spec,
            "required_minutes": required,
        });
        let outcome = if required == 0 {
            ReleaseAgeOutcome::Unknown {
                reason: "minimum_release_age is disabled for this project".to_string(),
            }
        } else {
            (self.age_checker)(package, spec, required)
        };
        match outcome {
            ReleaseAgeOutcome::Ok {
                version,
                age_minutes,
            } => {
                report["outcome"] = json!("ok");
                report["version"] = json!(version);
                report["age_minutes"] = json!(age_minutes);
            }
            ReleaseAgeOutcome::TooNew(v) => {
                report["outcome"] = json!("too_new");
                report["version"] = json!(v.version);
                report["age_minutes"] = json!(v.age_minutes);
                let mut reason = format!(
                    "{}@{} is {} min old; minimum_release_age is {} min",
                    v.package, v.version, v.age_minutes, v.required_minutes
                );
                if !release_age::is_exact_version(spec) {
                    reason.push_str(
                        ". With npm, pnpm >= 10.16 or bun >= 1.3 an install of this range picks the newest version that is old enough; Yarn and Deno refuse it",
                    );
                }
                report["reason"] = json!(reason);
            }
            ReleaseAgeOutcome::Unknown { reason } => {
                report["outcome"] = json!("unknown");
                report["reason"] = json!(reason);
            }
        }
        Ok(json!({
            "content": [{ "type": "text", "text": report.to_string() }],
            "structuredContent": report,
            "isError": false,
        }))
    }
}

fn error_response(id: Value, (code, message): RpcError) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Turn a child fnpm run into a `tools/call` result. Exit 0 and exit 2
/// (blocked by policy) are normal results; anything else is a tool error.
pub fn tool_result_from_run(run: RunOutput) -> Value {
    if let Some(err) = run.spawn_error {
        return tool_error(format!("could not start fnpm: {err}"), "");
    }
    let report = serde_json::from_str::<Value>(run.stdout.trim()).ok();
    let normal_exit = matches!(run.code, Some(0) | Some(2));

    match (report, normal_exit) {
        (Some(report), true) => json!({
            "content": [{ "type": "text", "text": report.to_string() }],
            "structuredContent": report,
            "isError": false,
        }),
        (Some(report), false) => {
            let tail = stderr_tail(&run.stderr);
            let reason = report
                .get("reason")
                .or_else(|| report.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("fnpm failed")
                .to_string();
            json!({
                "content": [
                    { "type": "text", "text": report.to_string() },
                    { "type": "text", "text": format!("fnpm failed: {reason}\n\nstderr (last lines):\n{tail}") },
                ],
                "structuredContent": report,
                "isError": true,
            })
        }
        (None, _) => tool_error(
            format!(
                "fnpm exited with {} and printed no JSON report",
                run.code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "a signal".to_string())
            ),
            &run.stderr,
        ),
    }
}

fn tool_error(message: String, stderr: &str) -> Value {
    let tail = stderr_tail(stderr);
    let text = if tail.is_empty() {
        message
    } else {
        format!("{message}\n\nstderr (last lines):\n{tail}")
    };
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

fn stderr_tail(stderr: &str) -> String {
    let clean = strip_ansi(stderr);
    let lines: Vec<&str> = clean.lines().collect();
    let start = lines.len().saturating_sub(STDERR_TAIL_LINES);
    lines[start..].join("\n")
}

/// Drop ANSI colour codes so the text is readable by a model.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Argument validation
// ---------------------------------------------------------------------------

fn resolve_cwd(args: &Map<String, Value>, default: &Path) -> Result<PathBuf, RpcError> {
    let path = match args.get("cwd") {
        None | Some(Value::Null) => default.to_path_buf(),
        Some(Value::String(s)) if !s.is_empty() => {
            let p = Path::new(s);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                default.join(p)
            }
        }
        Some(_) => return Err(invalid_params("cwd must be a non-empty string")),
    };
    if !path.is_dir() {
        return Err(invalid_params(format!(
            "cwd is not a directory: {}",
            path.display()
        )));
    }
    Ok(path)
}

fn required_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, RpcError> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_params(format!("'{key}' is required and must be a string")))
}

fn opt_bool(args: &Map<String, Value>, key: &str) -> Result<bool, RpcError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(invalid_params(format!("'{key}' must be a boolean"))),
    }
}

fn opt_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, RpcError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(invalid_params(format!("'{key}' must be a string"))),
    }
}

/// Append the workspace selection (`filter`, `affected`, `base`, `head`).
/// Returns whether it narrows the packages (else a run covers them all).
fn push_selection(out: &mut Vec<String>, args: &Map<String, Value>) -> Result<bool, RpcError> {
    let mut narrowed = push_filters(out, args)?;
    let affected = opt_bool(args, "affected")?;
    if affected {
        out.push("--affected".to_string());
        narrowed = true;
    }
    if let Some(base) = opt_str(args, "base")? {
        if !affected {
            return Err(invalid_params("base needs affected: true"));
        }
        validate_git_ref(base)?;
        out.push(format!("--base={base}"));
    }
    if let Some(head) = opt_str(args, "head")? {
        validate_git_ref(head)?;
        out.push(format!("--head={head}"));
    }
    Ok(narrowed)
}

/// `filter`: one `--filter=<selector>` per entry. Returns whether any was given.
fn push_filters(out: &mut Vec<String>, args: &Map<String, Value>) -> Result<bool, RpcError> {
    let mut narrowed = false;
    match args.get("filter") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let selector = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                    .ok_or_else(|| {
                        invalid_params("filter must be a list of non-empty selectors")
                    })?;
                // One argument, so a selector can never be read as a flag.
                out.push(format!("--filter={selector}"));
                narrowed = true;
            }
        }
        Some(_) => return Err(invalid_params("filter must be a list of selectors")),
    }
    Ok(narrowed)
}

/// `with_deps`: one `--with-deps=<script>` per name.
fn push_with_deps(out: &mut Vec<String>, args: &Map<String, Value>) -> Result<(), RpcError> {
    let bad = || invalid_params("with_deps must be a list of script names");
    match args.get("with_deps") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(items)) => {
            for item in items {
                // A comma would split into two names (the flag takes lists).
                let name = item.as_str().filter(|n| !n.contains(',')).ok_or_else(bad)?;
                validate_script_name(name)?;
                out.push(format!("--with-deps={name}"));
            }
            Ok(())
        }
        Some(_) => Err(bad()),
    }
}

fn validate_git_ref(reference: &str) -> Result<(), RpcError> {
    if reference.is_empty()
        || reference.starts_with('-')
        || reference
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid_params(format!("invalid git ref: {reference:?}")));
    }
    Ok(())
}

fn validate_script_name(script: &str) -> Result<(), RpcError> {
    if script.trim().is_empty()
        || script.starts_with('-')
        || script.len() > 200
        || script.chars().any(char::is_control)
    {
        return Err(invalid_params(format!(
            "script must be a package.json script name, got {script:?}"
        )));
    }
    Ok(())
}

fn push_max_risk(out: &mut Vec<String>, args: &Map<String, Value>) -> Result<(), RpcError> {
    match args.get("max_risk") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(level)) if RISK_LEVELS.contains(&level.as_str()) => {
            out.push(format!("--max-risk={level}"));
            Ok(())
        }
        Some(_) => Err(invalid_params(format!(
            "max_risk must be one of: {}",
            RISK_LEVELS.join(", ")
        ))),
    }
}

/// Append `-- <packages...>` after validating each spec.
fn push_packages(out: &mut Vec<String>, args: &Map<String, Value>) -> Result<(), RpcError> {
    let list = args
        .get("packages")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| invalid_params("'packages' must be a non-empty array of strings"))?;
    let mut specs = Vec::with_capacity(list.len());
    for item in list {
        let spec = item
            .as_str()
            .ok_or_else(|| invalid_params("every entry of 'packages' must be a string"))?;
        validate_package_spec(spec)?;
        specs.push(spec.to_string());
    }
    out.push("--".to_string());
    out.extend(specs);
    Ok(())
}

/// A package spec as the CLI accepts it: never empty, never a flag, no
/// whitespace or control characters.
fn validate_package_spec(spec: &str) -> Result<(), RpcError> {
    if spec.is_empty() {
        return Err(invalid_params("package specs must not be empty"));
    }
    if spec.starts_with('-') {
        return Err(invalid_params(format!(
            "'{spec}' looks like a flag, not a package"
        )));
    }
    if spec.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid_params(format!(
            "'{spec}' contains whitespace or control characters"
        )));
    }
    Ok(())
}

fn validate_package_name(name: &str) -> Result<(), RpcError> {
    validate_package_spec(name)?;
    if split_spec(name).1.is_some() {
        return Err(invalid_params(
            "package must be a bare name; pass the version or range as 'spec'",
        ));
    }
    Ok(())
}

/// `name@1.2.3` / `@scope/name@1.2.3` with an exact version.
fn validate_exact_spec(spec: &str) -> Result<(), RpcError> {
    validate_package_spec(spec)?;
    match split_spec(spec) {
        (_, Some(version)) if release_age::is_exact_version(version) => Ok(()),
        _ => Err(invalid_params(format!(
            "'{spec}' must pin the exact reviewed version, e.g. detect-libc@2.1.2"
        ))),
    }
}

fn split_spec(spec: &str) -> (&str, Option<&str>) {
    let search_from = usize::from(spec.starts_with('@'));
    match spec[search_from..].find('@') {
        Some(i) => {
            let at = search_from + i;
            let version = &spec[at + 1..];
            (&spec[..at], (!version.is_empty()).then_some(version))
        }
        None => (spec, None),
    }
}

// ---------------------------------------------------------------------------
// Tool catalogue
// ---------------------------------------------------------------------------

fn cwd_schema() -> Value {
    json!({
        "type": "string",
        "description": "Project directory (with package.json and .fnpm/config.json). Defaults to the directory the server was started in."
    })
}

fn max_risk_schema(default_note: &str) -> Value {
    json!({
        "type": "string",
        "enum": RISK_LEVELS,
        "description": format!("Highest risk level accepted without review. {default_note}")
    })
}

fn selection_schema() -> Map<String, Value> {
    let mut props = Map::new();
    props.insert("filter".into(), json!({
        "type": "array",
        "items": { "type": "string" },
        "description": "pnpm-style selectors, each one a package set: name or glob (@scope/*), ./dir, {dir}, name... (with its dependencies), ...name (with its dependents), ^ (excluding itself), !name (exclude), [ref] (changed since a git ref)."
    }));
    props.insert("affected".into(), json!({
        "type": "boolean",
        "description": "Only packages changed since base (merge base to the working tree, or to head) and the packages that depend on them. Root manifests, config and lockfile changes are taken into account."
    }));
    props.insert("base".into(), json!({
        "type": "string",
        "description": "Git ref affected compares with. Default: the PR target on GitHub Actions, else main/master. Needs affected: true."
    }));
    props.insert(
        "head".into(),
        json!({
            "type": "string",
            "description": "Compare with this commit instead of the working tree."
        }),
    );
    props.insert("cwd".into(), json!({
        "type": "string",
        "description": "Any directory inside the monorepo. Defaults to the directory the server was started in."
    }));
    props
}

fn scan_installed_properties() -> Map<String, Value> {
    let mut props = selection_schema();
    props.insert(
        "prod_only".into(),
        json!({ "type": "boolean", "description": "Skip devDependencies." }),
    );
    props.insert("depth".into(), json!({ "type": "integer", "minimum": 0, "maximum": 5, "description": "Transitive depth (default: project config)." }));
    props.insert(
        "max_risk".into(),
        max_risk_schema("Default: low (only affects summary.blocking)."),
    );
    props.insert("recursive".into(), json!({ "type": "boolean", "description": "Monorepo: audit the dependencies of every workspace package (and the root's)." }));
    props.insert("cwd".into(), cwd_schema());
    props
}

fn run_script_properties() -> Map<String, Value> {
    let mut props = selection_schema();
    props.insert("script".into(), json!({ "type": "string", "description": "Script name from package.json, e.g. build, test, lint." }));
    props.insert("dry_run".into(), json!({ "type": "boolean", "description": "Plan only: list the tasks in order (with cache, predict hits) without running anything." }));
    props.insert("cache".into(), json!({ "type": "boolean", "description": "Restore tasks whose inputs did not change (outputs and log) from the local cache, or the remote one when FNPM_REMOTE_CACHE_URL is set, and cache successful ones." }));
    props.insert("concurrency".into(), json!({ "type": "integer", "minimum": 1, "maximum": 256, "description": "Tasks at the same time. Default: number of CPUs." }));
    props.insert("parallel".into(), json!({ "type": "boolean", "description": "Ignore the dependency order and start every task at once." }));
    props.insert("with_deps".into(), json!({ "type": "array", "items": { "type": "string" }, "description": "Scripts to run first in the packages each task depends on, e.g. [\"build\"] so tests run against built dependencies (like dependsOn: [\"^build\"]). Not with parallel." }));
    props.insert("only".into(), json!({ "type": "boolean", "description": "Ignore the task dependencies (dependsOn) of the repository's turbo.json / nx.json, which are otherwise followed." }));
    props.insert("keep_going".into(), json!({ "type": "boolean", "description": "Keep running independent tasks after a failure." }));
    props
}

fn packages_schema() -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "items": { "type": "string" },
        "description": "Package specs as you would type them: name, name@version, name@^range, @scope/name@version."
    })
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "audit_package",
            "title": "Audit packages without installing",
            "description": "Scan packages and their dependency tree (install scripts, source code, behavioural chains) without installing anything. Returns an fnpm/v1 report: decision 'audited' when nothing exceeds max_risk, 'blocked' when summary.blocking lists packages to review. Each finding has rule, file, line, snippet and surrounding source lines.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "packages": packages_schema(),
                    "max_risk": max_risk_schema("Default: low."),
                    "cwd": cwd_schema()
                },
                "required": ["packages"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": true }
        },
        {
            "name": "add_package",
            "title": "Audit and install packages",
            "description": "Audit, then install packages with the project's package manager (lifecycle scripts blocked, minimum_release_age enforced). Never prompts: if anything exceeds max_risk without a reviewed exception the result is decision 'blocked' and nothing is installed. Review the findings and use allow_package for packages you judged safe; do not install them by other means.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "packages": packages_schema(),
                    "dev": { "type": "boolean", "description": "Save as a devDependency." },
                    "max_risk": max_risk_schema("Default: low."),
                    "filter": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Monorepo: the workspace packages to add to, as pnpm-style selectors (name, @scope/*, ./dir). Default: the member cwd is in, or the project at cwd. Workspace packages named in packages are linked (workspace:* / *), never fetched from the registry."
                    },
                    "workspace_root": { "type": "boolean", "description": "Monorepo: add to the root package.json, even when cwd is inside a member." },
                    "cwd": cwd_schema()
                },
                "required": ["packages"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
        },
        {
            "name": "install",
            "title": "Install the project's dependencies",
            "description": "Install what package.json/lockfile declare, through the supply-chain gate (exotic specifiers refused, minimum_release_age, lifecycle scripts blocked). Lockfile packages are not source-audited by this call: run scan_installed afterwards.",
            "inputSchema": {
                "type": "object",
                "properties": { "cwd": cwd_schema() },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true }
        },
        {
            "name": "scan_installed",
            "title": "Audit installed dependencies",
            "description": "Audit what is in node_modules. decision 'audited'; summary.blocking lists packages above max_risk without a reviewed exception. In a monorepo, recursive (every workspace package and the root), filter or affected audit what each selected workspace package depends on, resolved from its own directory; the result adds workspace: per package, how many dependencies it declares and reaches, which of them block, and not_installed.",
            "inputSchema": {
                "type": "object",
                "properties": scan_installed_properties(),
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "allow_package",
            "title": "Record a reviewed exception",
            "description": "After reviewing a package's findings and judging them legitimate, record that decision so they stop blocking installs. Pin the exact version you reviewed; a new release must be reviewed again. The reason is stored in .fnpm/config.json for humans to audit.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "package": { "type": "string", "description": "name@exact-version as it appears in the report, e.g. detect-libc@2.1.2." },
                    "reason": { "type": "string", "minLength": 1, "description": "Why the findings are safe, citing what the code does (e.g. 'RegExp.exec on a literal, not child_process')." },
                    "cwd": cwd_schema()
                },
                "required": ["package", "reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "list_allowed",
            "title": "List reviewed exceptions",
            "description": "List the exceptions recorded with allow_package (package, version, reason, added_at).",
            "inputSchema": {
                "type": "object",
                "properties": { "cwd": cwd_schema() },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "adapt_package",
            "title": "Generate an anti-corruption layer for a dependency",
            "description": "Scan how the project's source files use a package (AST, no install needed) and write a port (interface with only the members used; TypeScript projects) plus an adapter backed by the package into adapter_dir (default src/adapters). Never overwrites: if any target file exists, nothing is written and isError is true with the conflict in error. The result lists usage, generated paths and importing_files. The generated code mirrors the package API one-to-one: follow next_steps to read it and reshape it toward the project's domain (domain names, cohesion, the project's own types), then point importing_files at the adapter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "package": { "type": "string", "description": "Package name as imported, e.g. axios or @scope/name. A version suffix is ignored." },
                    "cwd": cwd_schema()
                },
                "required": ["package"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
        },
        {
            "name": "create_package",
            "title": "Add a package to the monorepo",
            "description": "Create a workspace package (fnpm new): an empty one (package.json with name, version 0.0.0, private) or, with from, the output of a create-* scaffolder (npm init naming: vite runs create-vite), which is audited before it runs and blocked above the risk policy. Checks first that dir is free and covered by the workspace patterns, and that name is free. Names it like its siblings (shared scope) unless name is given, links the with packages, removes lockfiles/node_modules the scaffolder left in it, and installs at the root. Returns { name, path, scaffolder, linked, removed, installed }. Scaffolders run unattended (stdin closed): pass the arguments that make them non-interactive in scaffolder_args.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dir": { "type": "string", "description": "Directory of the new package, relative to cwd, e.g. apps/admin." },
                    "from": { "type": "string", "description": "Scaffolder: vite, next-app, astro, @scope/app... (create-* added like npm init); a version may be pinned (vite@6)." },
                    "name": { "type": "string", "description": "Package name. Default: the directory name under the scope most workspace packages share." },
                    "with": { "type": "array", "items": { "type": "string" }, "description": "Workspace packages it depends on (linked)." },
                    "scaffolder_args": { "type": "array", "items": { "type": "string" }, "description": "Arguments for the scaffolder, e.g. [\"--template\", \"react-ts\"]. Needs from." },
                    "no_install": { "type": "boolean", "description": "Skip the install at the root." },
                    "dry_run": { "type": "boolean", "description": "Report the plan; create nothing." },
                    "cwd": cwd_schema()
                },
                "required": ["dir"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
        },
        {
            "name": "workspace_graph",
            "title": "Show the monorepo's packages and build order",
            "description": "Read the monorepo's workspace (pnpm-workspace.yaml, package.json workspaces, deno.json, or the project.json files of an Nx integrated workspace) without changing anything. Returns an fnpm/v1 graph report: packages (name, path, version, scripts, internal dependencies and dependents), order (dependencies first; empty with a warning when there is a cycle) and, with affected or [ref] selectors, changes (changed files, changed packages and why).",
            "inputSchema": {
                "type": "object",
                "properties": selection_schema(),
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "run_script",
            "title": "Run a script across the monorepo",
            "description": "Run one of the project's own package.json scripts in the workspace packages, dependencies first, with bounded concurrency (fnpm run -r / --filter). Without filter or affected: every package that defines the script. Returns an fnpm/v1 run report: tasks (package, status, exit_code, duration_ms, cache hit/miss, output_tail with the last lines a failed task printed), missing_script and summary. A failed task makes isError true; tasks after it are skipped unless keep_going. Use dry_run to see the plan, and which tasks the cache would restore, before running. Scripts are project code with full access: run only what the user asked for, and never scripts that do not end (dev servers, watchers).",
            "inputSchema": {
                "type": "object",
                "properties": run_script_properties(),
                "required": ["script"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true }
        },
        {
            "name": "package_age",
            "title": "Check how old a package version is",
            "description": "Resolve a spec (dist-tag, exact version or range) on the npm registry and compare its publish date with the project's minimum_release_age. outcome: ok, too_new or unknown.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "package": { "type": "string", "description": "Bare package name, e.g. vite or @scope/name." },
                    "spec": { "type": "string", "description": "Dist-tag, version or range. Default: latest." },
                    "cwd": cwd_schema()
                },
                "required": ["package"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": true }
        }
    ])
}

// ---------------------------------------------------------------------------
// stdio loop
// ---------------------------------------------------------------------------

/// Serve MCP on stdin/stdout until stdin closes.
pub fn serve() -> anyhow::Result<()> {
    let server = Server::new(ProcessRunner::current()?, std::env::current_dir()?);
    eprintln!(
        "fnpm mcp {} ready on stdio (protocol {})",
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PROTOCOL_VERSION
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        if let Some(reply) = server.handle_line(&line) {
            let mut out = stdout.lock();
            writeln!(out, "{reply}")?;
            out.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Records every invocation and answers with a canned output.
    struct FakeRunner {
        calls: RefCell<Vec<(Vec<String>, PathBuf)>>,
        output: RunOutput,
    }

    impl FakeRunner {
        fn answering(code: i32, stdout: &str, stderr: &str) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                output: RunOutput {
                    code: Some(code),
                    stdout: stdout.to_string(),
                    stderr: stderr.to_string(),
                    spawn_error: None,
                },
            }
        }
    }

    impl Runner for &FakeRunner {
        fn run(&self, args: &[String], cwd: &Path) -> RunOutput {
            self.calls
                .borrow_mut()
                .push((args.to_vec(), cwd.to_path_buf()));
            self.output.clone()
        }
    }

    fn server(runner: &FakeRunner) -> Server<&FakeRunner> {
        Server::new(runner, std::env::temp_dir())
    }

    fn request(method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
    }

    fn call(name: &str, arguments: Value) -> Value {
        request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }

    fn error_code(reply: &Value) -> i64 {
        reply["error"]["code"].as_i64().expect("expected an error")
    }

    const BLOCKED: &str = r#"{"schema":"fnpm/v1","command":"add","ok":false,"decision":"blocked","reason":"1 package(s) exceed","summary":{"blocking":["detect-libc@2.1.2"]}}"#;

    #[test]
    fn initialize_echoes_supported_version() {
        let fake = FakeRunner::answering(0, "", "");
        let reply = server(&fake)
            .handle_message(&request(
                "initialize",
                json!({ "protocolVersion": "2025-03-26" }),
            ))
            .unwrap();
        assert_eq!(reply["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(reply["result"]["serverInfo"]["name"], "fnpm");
        assert!(reply["result"]["capabilities"]["tools"].is_object());
        assert!(reply["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("allow_package"));
    }

    #[test]
    fn initialize_offers_default_for_unknown_version() {
        let fake = FakeRunner::answering(0, "", "");
        let reply = server(&fake)
            .handle_message(&request(
                "initialize",
                json!({ "protocolVersion": "1999-01-01" }),
            ))
            .unwrap();
        assert_eq!(reply["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
    }

    #[test]
    fn notifications_get_no_response() {
        let fake = FakeRunner::answering(0, "", "");
        let s = server(&fake);
        assert!(s
            .handle_message(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .is_none());
        assert!(s
            .handle_message(&json!({ "jsonrpc": "2.0", "method": "whatever/unknown" }))
            .is_none());
        // Client responses are ignored too.
        assert!(s
            .handle_message(&json!({ "jsonrpc": "2.0", "id": 5, "result": {} }))
            .is_none());
    }

    #[test]
    fn ping_and_unknown_method() {
        let fake = FakeRunner::answering(0, "", "");
        let s = server(&fake);
        let pong = s.handle_message(&request("ping", Value::Null)).unwrap();
        assert_eq!(pong["result"], json!({}));
        let reply = s
            .handle_message(&request("resources/list", Value::Null))
            .unwrap();
        assert_eq!(error_code(&reply), METHOD_NOT_FOUND);
    }

    #[test]
    fn parse_errors_and_batches() {
        let fake = FakeRunner::answering(0, "", "");
        let s = server(&fake);
        let reply: Value = serde_json::from_str(&s.handle_line("{not json").unwrap()).unwrap();
        assert_eq!(error_code(&reply), PARSE_ERROR);
        assert!(reply["id"].is_null());
        assert!(s.handle_line("   ").is_none());

        let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#;
        let reply: Value = serde_json::from_str(&s.handle_line(batch).unwrap()).unwrap();
        assert_eq!(reply.as_array().unwrap().len(), 1);
    }

    #[test]
    fn tools_list_has_schemas_and_annotations() {
        let fake = FakeRunner::answering(0, "", "");
        let reply = server(&fake)
            .handle_message(&request("tools/list", Value::Null))
            .unwrap();
        let tools = reply["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "audit_package",
                "add_package",
                "install",
                "scan_installed",
                "allow_package",
                "list_allowed",
                "adapt_package",
                "create_package",
                "workspace_graph",
                "run_script",
                "package_age"
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{}", tool["name"]);
            assert!(tool["annotations"]["readOnlyHint"].is_boolean());
            assert!(!tool["description"].as_str().unwrap().is_empty());
        }
        // No way to skip the audit over MCP.
        let add = tools.iter().find(|t| t["name"] == "add_package").unwrap();
        assert!(add["inputSchema"]["properties"].get("no_audit").is_none());
    }

    #[test]
    fn adapt_runs_fnpm_adapt_with_json() {
        let ok = r#"{"schema":"fnpm/v1","command":"adapt","ok":true,"package":"axios","generated":{"index":"src/adapters/axios/index.ts"},"next_steps":["Read ..."]}"#;
        let fake = FakeRunner::answering(0, ok, "");
        let reply = server(&fake)
            .handle_message(&call("adapt_package", json!({ "package": "axios" })))
            .unwrap();
        assert_eq!(
            fake.calls.borrow()[0].0,
            vec!["adapt", "--json", "--yes", "--", "axios"]
        );
        assert_eq!(reply["result"]["isError"], false);
        assert_eq!(reply["result"]["structuredContent"]["command"], "adapt");
    }

    #[test]
    fn adapt_refusal_is_a_tool_error_naming_the_conflict() {
        let refused = r#"{"schema":"fnpm/v1","command":"adapt","ok":false,"package":"axios","error":"src/adapters/axios/index.ts already exists"}"#;
        let fake = FakeRunner::answering(1, refused, "");
        let reply = server(&fake)
            .handle_message(&call("adapt_package", json!({ "package": "axios" })))
            .unwrap();
        assert_eq!(reply["result"]["isError"], true);
        let text = reply["result"]["content"][1]["text"].as_str().unwrap();
        assert!(text.contains("index.ts already exists"), "{text}");
    }

    #[test]
    fn adapt_validates_the_package() {
        let fake = FakeRunner::answering(0, "", "");
        let s = server(&fake);
        for bad in [
            json!({}),
            json!({ "package": "--ai" }),
            json!({ "package": "a b" }),
        ] {
            let reply = s.handle_message(&call("adapt_package", bad)).unwrap();
            assert_eq!(error_code(&reply), INVALID_PARAMS);
        }
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn audit_builds_dry_run_command_with_flags_before_separator() {
        let fake = FakeRunner::answering(2, BLOCKED, "");
        let reply = server(&fake)
            .handle_message(&call(
                "audit_package",
                json!({ "packages": ["sharp@^0.35.6", "@scope/x"], "max_risk": "medium" }),
            ))
            .unwrap();
        let calls = fake.calls.borrow();
        assert_eq!(
            calls[0].0,
            vec![
                "add",
                "--dry-run",
                "--max-risk=medium",
                "--json",
                "--yes",
                "--",
                "sharp@^0.35.6",
                "@scope/x"
            ]
        );
        // Blocked is a normal result, not a tool error.
        assert_eq!(reply["result"]["isError"], false);
        assert_eq!(reply["result"]["structuredContent"]["decision"], "blocked");
    }

    const RUN_REPORT: &str = r#"{"schema":"fnpm/v1","command":"run","ok":true,"script":"build","tasks":[],"summary":{"total":0}}"#;

    fn args_of(fake: &FakeRunner, n: usize) -> Vec<String> {
        fake.calls.borrow()[n].0.clone()
    }

    #[test]
    fn workspace_graph_passes_the_selection_as_single_arguments() {
        let fake =
            FakeRunner::answering(0, r#"{"schema":"fnpm/v1","command":"graph","ok":true}"#, "");
        let srv = server(&fake);
        let reply = srv
            .handle_message(&call("workspace_graph", json!({})))
            .unwrap();
        assert_eq!(reply["result"]["isError"], false);
        assert_eq!(args_of(&fake, 0), vec!["graph", "--json", "--yes"]);

        srv.handle_message(&call(
            "workspace_graph",
            json!({ "filter": ["web...", "!@acme/docs", "[origin/main]"], "affected": true, "base": "origin/main", "head": "HEAD~1" }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 1),
            vec![
                "graph",
                "--filter=web...",
                "--filter=!@acme/docs",
                "--filter=[origin/main]",
                "--affected",
                "--base=origin/main",
                "--head=HEAD~1",
                "--json",
                "--yes"
            ]
        );
    }

    #[test]
    fn scan_installed_takes_a_workspace_selection() {
        let fake = FakeRunner::answering(0, RUN_REPORT, "");
        let srv = server(&fake);
        srv.handle_message(&call("scan_installed", json!({})))
            .unwrap();
        assert_eq!(args_of(&fake, 0), vec!["scan", "--json", "--yes"]);
        srv.handle_message(&call(
            "scan_installed",
            json!({ "recursive": true, "affected": true, "base": "origin/main", "max_risk": "medium", "prod_only": true }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 1),
            vec![
                "scan",
                "--prod-only",
                "--max-risk=medium",
                "--recursive",
                "--affected",
                "--base=origin/main",
                "--json",
                "--yes"
            ]
        );
        let reply = srv
            .handle_message(&call(
                "scan_installed",
                json!({ "filter": ["-x"], "head": "--p" }),
            ))
            .unwrap();
        assert_eq!(error_code(&reply), INVALID_PARAMS);
    }

    #[test]
    fn add_package_targets_workspace_packages() {
        let fake = FakeRunner::answering(0, RUN_REPORT, "");
        let srv = server(&fake);
        srv.handle_message(&call(
            "add_package",
            json!({ "packages": ["zod", "@acme/ui"], "filter": ["web", "./apps/*"], "dev": true }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 0),
            vec![
                "add",
                "-D",
                "--filter=web",
                "--filter=./apps/*",
                "--json",
                "--yes",
                "--",
                "zod",
                "@acme/ui"
            ]
        );
        srv.handle_message(&call(
            "add_package",
            json!({ "packages": ["typescript"], "workspace_root": true }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 1),
            vec![
                "add",
                "--workspace-root",
                "--json",
                "--yes",
                "--",
                "typescript"
            ]
        );
        let reply = srv
            .handle_message(&call(
                "add_package",
                json!({ "packages": ["x"], "filter": ["web"], "workspace_root": true }),
            ))
            .unwrap();
        assert_eq!(error_code(&reply), INVALID_PARAMS);
    }

    #[test]
    fn create_package_builds_fnpm_new() {
        let fake = FakeRunner::answering(0, RUN_REPORT, "");
        let srv = server(&fake);
        srv.handle_message(&call(
            "create_package",
            json!({
                "dir": "apps/admin",
                "from": "vite",
                "name": "@acme/admin",
                "with": ["@acme/ui"],
                "scaffolder_args": ["--template", "react-ts"],
                "dry_run": true
            }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 0),
            vec![
                "new",
                "--from=vite",
                "--name=@acme/admin",
                "--with=@acme/ui",
                "--dry-run",
                "apps/admin",
                "--json",
                "--yes",
                "--",
                "--template",
                "react-ts"
            ]
        );
        for bad in [
            json!({}),
            json!({ "dir": "--help" }),
            json!({ "dir": "apps/x", "from": "-e" }),
            json!({ "dir": "apps/x", "name": "x@1" }),
            json!({ "dir": "apps/x", "with": "ui" }),
            json!({ "dir": "apps/x", "scaffolder_args": ["--x"] }),
        ] {
            let reply = srv
                .handle_message(&call("create_package", bad.clone()))
                .unwrap();
            assert_eq!(error_code(&reply), INVALID_PARAMS, "{bad}");
        }
    }

    #[test]
    fn run_script_defaults_to_every_package_and_ends_options() {
        let fake = FakeRunner::answering(0, RUN_REPORT, "");
        let srv = server(&fake);
        srv.handle_message(&call("run_script", json!({ "script": "build" })))
            .unwrap();
        assert_eq!(
            args_of(&fake, 0),
            vec!["run", "--recursive", "--json", "--yes", "--", "build"]
        );

        srv.handle_message(&call(
            "run_script",
            json!({
                "script": "test",
                "affected": true,
                "cache": true,
                "dry_run": true,
                "keep_going": true,
                "with_deps": ["build", "codegen"],
                "only": false,
                "parallel": true,
                "concurrency": 4
            }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 1),
            vec![
                "run",
                "--affected",
                "--concurrency=4",
                "--with-deps=build",
                "--with-deps=codegen",
                "--parallel",
                "--no-bail",
                "--dry-run",
                "--cache",
                "--json",
                "--yes",
                "--",
                "test"
            ]
        );

        // A filter narrows the run: no --recursive.
        srv.handle_message(&call(
            "run_script",
            json!({ "script": "lint", "filter": ["./apps/*"] }),
        ))
        .unwrap();
        assert_eq!(
            args_of(&fake, 2),
            vec!["run", "--filter=./apps/*", "--json", "--yes", "--", "lint"]
        );
    }

    #[test]
    fn failed_run_is_a_tool_error_with_its_report() {
        let failed = r#"{"schema":"fnpm/v1","command":"run","ok":false,"script":"build","tasks":[{"package":"ui","status":"failed","exit_code":1,"output_tail":["error TS2322"]}]}"#;
        let fake = FakeRunner::answering(1, failed, "ui | error TS2322\n");
        let reply = server(&fake)
            .handle_message(&call("run_script", json!({ "script": "build" })))
            .unwrap();
        assert_eq!(reply["result"]["isError"], true);
        assert_eq!(
            reply["result"]["structuredContent"]["tasks"][0]["output_tail"][0],
            "error TS2322"
        );
    }

    #[test]
    fn workspace_arguments_are_validated_before_spawning() {
        let fake = FakeRunner::answering(0, RUN_REPORT, "");
        let srv = server(&fake);
        let bad = [
            ("run_script", json!({})),
            ("run_script", json!({ "script": "" })),
            ("run_script", json!({ "script": "--help" })),
            ("run_script", json!({ "script": "build\nrm" })),
            ("run_script", json!({ "script": "build", "concurrency": 0 })),
            (
                "run_script",
                json!({ "script": "build", "concurrency": "4" }),
            ),
            ("run_script", json!({ "script": "build", "cache": "yes" })),
            (
                "run_script",
                json!({ "script": "test", "with_deps": "build" }),
            ),
            (
                "run_script",
                json!({ "script": "test", "with_deps": ["a,b"] }),
            ),
            (
                "run_script",
                json!({ "script": "test", "with_deps": ["--all"] }),
            ),
            ("workspace_graph", json!({ "filter": "web" })),
            ("workspace_graph", json!({ "filter": [""] })),
            ("workspace_graph", json!({ "filter": [1] })),
            ("workspace_graph", json!({ "base": "main" })),
            (
                "workspace_graph",
                json!({ "affected": true, "base": "--output=/tmp/x" }),
            ),
            ("workspace_graph", json!({ "head": "-p" })),
            ("workspace_graph", json!({ "head": "a b" })),
        ];
        for (tool, arguments) in bad {
            let reply = srv.handle_message(&call(tool, arguments.clone())).unwrap();
            assert_eq!(error_code(&reply), INVALID_PARAMS, "{tool} {arguments}");
        }
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn flag_smuggling_is_rejected_before_spawning() {
        let fake = FakeRunner::answering(0, "{}", "");
        let s = server(&fake);
        for bad in ["--no-audit", "-g", "", "left pad", "a\nb"] {
            let reply = s
                .handle_message(&call("add_package", json!({ "packages": [bad] })))
                .unwrap();
            assert_eq!(error_code(&reply), INVALID_PARAMS, "accepted {bad:?}");
        }
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn invalid_params_are_reported() {
        let fake = FakeRunner::answering(0, "{}", "");
        let s = server(&fake);
        let cases = [
            call("add_package", json!({})),
            call("add_package", json!({ "packages": [] })),
            call(
                "add_package",
                json!({ "packages": ["x"], "max_risk": "spicy" }),
            ),
            call("add_package", json!({ "packages": ["x"], "dev": "yes" })),
            call("scan_installed", json!({ "depth": 9 })),
            call(
                "allow_package",
                json!({ "package": "detect-libc", "reason": "ok" }),
            ),
            call(
                "allow_package",
                json!({ "package": "detect-libc@^2.1.0", "reason": "ok" }),
            ),
            call(
                "allow_package",
                json!({ "package": "detect-libc@2.1.2", "reason": "  " }),
            ),
            call("install", json!({ "cwd": "/definitely/not/here" })),
            call("nope", json!({})),
            request("tools/call", json!({ "arguments": {} })),
            request("tools/call", json!({ "name": "install", "arguments": [1] })),
        ];
        for case in cases {
            let reply = s.handle_message(&case).unwrap();
            assert_eq!(error_code(&reply), INVALID_PARAMS, "{case}");
        }
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn allow_passes_reason_as_one_argument() {
        let fake = FakeRunner::answering(0, r#"{"schema":"fnpm/v1","ok":true}"#, "");
        server(&fake)
            .handle_message(&call(
                "allow_package",
                json!({ "package": "@scope/pkg@1.2.3", "reason": "--looks like a flag but is text" }),
            ))
            .unwrap();
        assert_eq!(
            fake.calls.borrow()[0].0,
            vec![
                "allow",
                "--reason=--looks like a flag but is text",
                "--json",
                "--yes",
                "--",
                "@scope/pkg@1.2.3"
            ]
        );
    }

    #[test]
    fn cwd_is_resolved_and_passed() {
        let dir = tempfile::TempDir::new().unwrap();
        let fake = FakeRunner::answering(0, r#"{"ok":true}"#, "");
        server(&fake)
            .handle_message(&call(
                "install",
                json!({ "cwd": dir.path().to_string_lossy() }),
            ))
            .unwrap();
        assert_eq!(fake.calls.borrow()[0].1, dir.path());
        assert_eq!(fake.calls.borrow()[0].0, vec!["install", "--json", "--yes"]);
    }

    #[test]
    fn failures_are_tool_errors_with_stderr_tail() {
        let fake = FakeRunner::answering(1, "", "\u{1b}[31mError:\u{1b}[0m No configuration found");
        let reply = server(&fake)
            .handle_message(&call("list_allowed", json!({})))
            .unwrap();
        assert_eq!(reply["result"]["isError"], true);
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Error: No configuration found"), "{text}");
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn failed_report_keeps_structured_content() {
        let failed =
            r#"{"schema":"fnpm/v1","ok":false,"decision":"failed","reason":"npm exploded"}"#;
        let result = tool_result_from_run(RunOutput {
            code: Some(1),
            stdout: failed.to_string(),
            stderr: "boom".to_string(),
            spawn_error: None,
        });
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["decision"], "failed");
        assert!(result["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains("npm exploded"));
    }

    #[test]
    fn spawn_failure_is_a_tool_error() {
        let result = tool_result_from_run(RunOutput {
            spawn_error: Some("no such file".to_string()),
            ..RunOutput::default()
        });
        assert_eq!(result["isError"], true);
    }

    fn fake_age(package: &str, spec: &str, required: u64) -> ReleaseAgeOutcome {
        assert_eq!((package, spec, required), ("vite", "^8.4.0", 1440));
        ReleaseAgeOutcome::TooNew(release_age::ReleaseAgeViolation {
            package: package.to_string(),
            version: "8.4.6".to_string(),
            age_minutes: 900,
            required_minutes: required,
        })
    }

    #[test]
    fn package_age_reports_too_new_without_spawning() {
        let fake = FakeRunner::answering(0, "", "");
        let s = server(&fake).with_age_checker(fake_age);
        let reply = s
            .handle_message(&call(
                "package_age",
                json!({ "package": "vite", "spec": "^8.4.0" }),
            ))
            .unwrap();
        let report = &reply["result"]["structuredContent"];
        assert_eq!(report["outcome"], "too_new");
        assert_eq!(report["version"], "8.4.6");
        assert_eq!(report["required_minutes"], 1440);
        assert!(fake.calls.borrow().is_empty());

        let bad = s
            .handle_message(&call("package_age", json!({ "package": "vite@8.4.6" })))
            .unwrap();
        assert_eq!(error_code(&bad), INVALID_PARAMS);
    }

    #[test]
    fn package_age_honours_project_config() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".fnpm")).unwrap();
        std::fs::write(
            dir.path().join(".fnpm/config.json"),
            r#"{"package_manager":"npm","global_cache_path":"/tmp/x","minimum_release_age_minutes":0}"#,
        )
        .unwrap();
        let fake = FakeRunner::answering(0, "", "");
        let reply = server(&fake)
            .with_age_checker(|_, _, _| panic!("must not query the registry when disabled"))
            .handle_message(&call(
                "package_age",
                json!({ "package": "vite", "cwd": dir.path().to_string_lossy() }),
            ))
            .unwrap();
        let report = &reply["result"]["structuredContent"];
        assert_eq!(report["outcome"], "unknown");
        assert_eq!(report["required_minutes"], 0);
    }

    #[test]
    fn split_spec_handles_scopes() {
        assert_eq!(split_spec("a@1.0.0"), ("a", Some("1.0.0")));
        assert_eq!(split_spec("@s/a@1.0.0"), ("@s/a", Some("1.0.0")));
        assert_eq!(split_spec("@s/a"), ("@s/a", None));
        assert_eq!(split_spec("a@"), ("a", None));
    }

    #[test]
    fn strip_ansi_removes_colour_codes() {
        assert_eq!(strip_ansi("\u{1b}[1;31mred\u{1b}[0m text"), "red text");
    }
}
