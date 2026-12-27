//! Run one script across workspace packages, in dependency order.
//!
//! A task is `(package, script)`. It waits for the same script in every
//! workspace package it depends on, directly or through packages that do not
//! define the script, so `build` in `web` starts once `build` in `ui` and
//! `utils` succeeded. Independent tasks run at the same time, up to
//! `concurrency`. Each task runs the project's own package manager
//! (`pnpm run build` in the package directory), so the result is the same as
//! running it by hand.

use anyhow::{bail, Result};
use colored::Colorize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::output;
use crate::remote_cache::RemoteCache;
use crate::task_cache::{self, LogLine};
use crate::workspace::{topological_sort, Workspace};

#[derive(Debug, Clone)]
pub struct Task {
    pub package: String,
    pub path: String,
    pub dir: PathBuf,
    /// The script body, for display.
    pub command: String,
    /// Indexes (into the plan) of the tasks this one waits for.
    pub depends_on: Vec<usize>,
    /// The script name.
    pub script: String,
    /// Cache key, when the run uses the cache.
    pub cache_key: Option<String>,
    /// Other workspace packages inside this one's directory (relative to it),
    /// left out of its inputs and outputs.
    pub nested: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheStatus {
    /// Restored from the cache instead of running.
    Hit,
    /// Ran (and, when it succeeded, was stored).
    Miss,
}

/// Where a cache hit came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheSource {
    Local,
    Remote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    /// `--dry-run`: would run.
    Planned,
    Success,
    Failed,
    /// Not run: a task it depends on failed, or the run stopped early.
    Skipped,
}

#[derive(Debug, Clone)]
pub struct TaskOutcome {
    pub status: TaskStatus,
    pub exit_code: Option<i32>,
    pub duration: Duration,
    pub error: Option<String>,
    /// Set when the task had a cache key.
    pub cache: Option<CacheStatus>,
    /// For a hit: the local or the remote cache.
    pub cache_source: Option<CacheSource>,
    /// In JSON mode, the last lines a failed task printed (stdout and
    /// stderr, in order), so a report alone says why it failed.
    pub output_tail: Vec<String>,
}

/// Lines of a failed task's output kept in the JSON report.
pub const OUTPUT_TAIL_LINES: usize = 50;

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub concurrency: usize,
    /// Stop starting tasks after the first failure (the default).
    pub bail: bool,
    /// Restore and store tasks that have a `cache_key`.
    pub cache: bool,
    /// Also download from / upload to this server.
    pub remote: Option<Arc<RemoteCache>>,
}

/// Plan `script` over `selected` packages. Packages without the script are
/// left out (and returned as the second value).
pub fn plan(
    ws: &Workspace,
    selected: &BTreeSet<String>,
    script: &str,
    parallel: bool,
) -> Result<(Vec<Task>, Vec<String>)> {
    let mut missing = Vec::new();
    let mut with_script = Vec::new();
    for name in selected {
        let Some(pkg) = ws.get(name) else { continue };
        if pkg.scripts.contains_key(script) {
            with_script.push(pkg);
        } else {
            missing.push(name.clone());
        }
    }

    // Each task depends on the tasks of its transitive dependencies; going
    // through the whole graph keeps the order right when a package in the
    // middle has no such script.
    let names: BTreeSet<&str> = with_script.iter().map(|p| p.name.as_str()).collect();
    let mut nodes = Vec::new();
    for pkg in &with_script {
        let closure = ws.dependency_closure(&pkg.name);
        if !parallel && closure.contains(&pkg.name) {
            bail!(
                "{} depends on itself through the workspace graph; run with --parallel to ignore the order",
                pkg.name
            );
        }
        let deps: Vec<String> = if parallel {
            Vec::new()
        } else {
            closure
                .into_iter()
                .filter(|d| names.contains(d.as_str()))
                .collect()
        };
        nodes.push((pkg.name.clone(), deps));
    }
    let order = topological_sort(&nodes)?;

    let position = |name: &str| order.iter().position(|n| n == name);
    let mut tasks = Vec::with_capacity(order.len());
    for name in &order {
        let pkg = ws.get(name).expect("planned package exists");
        let deps = &nodes.iter().find(|(n, _)| n == name).expect("node").1;
        let mut depends_on: Vec<usize> = deps.iter().filter_map(|d| position(d)).collect();
        depends_on.sort_unstable();
        tasks.push(Task {
            package: pkg.name.clone(),
            path: pkg.path.clone(),
            dir: pkg.dir.clone(),
            command: pkg.scripts[script].clone(),
            depends_on,
            script: script.to_string(),
            cache_key: None,
            nested: ws.nested_paths(name),
        });
    }
    Ok((tasks, missing))
}

/// The arguments that run `script` with `manager`.
pub fn run_args(manager: &str, script: &str) -> Vec<String> {
    let verb = if manager == "deno" { "task" } else { "run" };
    vec![verb.to_string(), script.to_string()]
}

/// Run the plan with `binary` (the package manager executable). Returns one
/// outcome per task, in plan order.
pub fn execute(
    tasks: &[Task],
    binary: &str,
    args: &[String],
    opts: &RunOptions,
) -> Vec<TaskOutcome> {
    let concurrency = opts.concurrency.max(1);
    // One task at a time keeps the terminal: the child inherits it, so
    // colours, progress bars and prompts behave as when run by hand. The
    // cache needs the output, and so does a JSON report (for the failed
    // tasks' output_tail), so they always pipe.
    let inherit = concurrency == 1 && !opts.cache && !output::is_json();
    let force_color = !output::is_json()
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("FORCE_COLOR").is_none()
        && !inherit;
    let width = tasks.iter().map(|t| t.package.len()).max().unwrap_or(0);

    let mut state: Vec<Option<TaskOutcome>> = vec![None; tasks.len()];
    let mut started = vec![false; tasks.len()];
    let mut running = 0usize;
    let mut stop = false;
    let (tx, rx) = mpsc::channel::<(usize, TaskOutcome)>();

    loop {
        // Skip what can no longer run, in plan order so it propagates.
        for i in 0..tasks.len() {
            if started[i] {
                continue;
            }
            let blocked = tasks[i].depends_on.iter().any(|&d| {
                matches!(
                    state[d].as_ref().map(|o| o.status),
                    Some(TaskStatus::Failed | TaskStatus::Skipped)
                )
            });
            if blocked {
                started[i] = true;
                state[i] = Some(skipped("a task it depends on did not succeed"));
            }
        }

        if !stop {
            for i in 0..tasks.len() {
                if running >= concurrency {
                    break;
                }
                let ready = !started[i]
                    && tasks[i].depends_on.iter().all(|&d| {
                        matches!(
                            state[d].as_ref().map(|o| o.status),
                            Some(TaskStatus::Success)
                        )
                    });
                if !ready {
                    continue;
                }
                started[i] = true;
                running += 1;
                let task = tasks[i].clone();
                let binary = binary.to_string();
                let args = args.to_vec();
                let tx = tx.clone();
                let prefix = if concurrency == 1 {
                    String::new()
                } else {
                    prefix(&task.package, width, i)
                };
                let cache = opts.cache;
                let remote = opts.remote.clone();
                thread::spawn(move || {
                    let run = RunContext {
                        binary: &binary,
                        args: &args,
                        inherit,
                        force_color,
                        prefix: &prefix,
                        cache,
                        remote: remote.as_deref(),
                    };
                    let outcome = run_one(&task, &run);
                    let _ = tx.send((i, outcome));
                });
            }
        }

        if running == 0 {
            break;
        }
        let Ok((i, outcome)) = rx.recv() else { break };
        running -= 1;
        if outcome.status == TaskStatus::Failed && opts.bail {
            stop = true;
        }
        state[i] = Some(outcome);
    }

    state
        .into_iter()
        .map(|s| s.unwrap_or_else(|| skipped("the run stopped after a failure")))
        .collect()
}

fn skipped(reason: &str) -> TaskOutcome {
    TaskOutcome {
        status: TaskStatus::Skipped,
        exit_code: None,
        duration: Duration::ZERO,
        error: Some(reason.to_string()),
        cache: None,
        cache_source: None,
        output_tail: Vec::new(),
    }
}

struct RunContext<'a> {
    binary: &'a str,
    args: &'a [String],
    inherit: bool,
    force_color: bool,
    prefix: &'a str,
    cache: bool,
    remote: Option<&'a RemoteCache>,
}

/// Restore `task` from the cache: its outputs, then its log. `None` when
/// there is no usable entry.
fn replay(
    task: &Task,
    key: &str,
    prefix: &str,
    remote: Option<&RemoteCache>,
) -> Option<TaskOutcome> {
    let start = Instant::now();
    let (hit, source) = match task_cache::lookup(key) {
        Some(hit) => (hit, CacheSource::Local),
        None => {
            let remote = remote?;
            let artifact = remote.fetch(key)?;
            if let Err(e) = task_cache::unpack(key, &artifact, remote.signing_key()) {
                output::warn(format!(
                    "{}: remote cache entry rejected ({e}), running it",
                    task.package
                ));
                return None;
            }
            (task_cache::lookup(key)?, CacheSource::Remote)
        }
    };
    if let Err(e) = hit.restore(&task.dir) {
        output::warn(format!(
            "{}: cache entry not restored ({e}), running it",
            task.package
        ));
        return None;
    }
    crate::say!(
        "{} {} {} {}",
        "▶".cyan().bold(),
        task.package.bright_white().bold(),
        task.command.dimmed(),
        match source {
            CacheSource::Local => "(cached)".green(),
            CacheSource::Remote => "(cached, remote)".green(),
        }
    );
    for (is_err, line) in hit.log() {
        print_line(prefix, is_err, &line);
    }
    Some(TaskOutcome {
        status: TaskStatus::Success,
        exit_code: Some(0),
        duration: start.elapsed(),
        error: None,
        cache: Some(CacheStatus::Hit),
        cache_source: Some(source),
        output_tail: Vec::new(),
    })
}

const PALETTE: [colored::Color; 6] = [
    colored::Color::Cyan,
    colored::Color::Magenta,
    colored::Color::Yellow,
    colored::Color::Green,
    colored::Color::Blue,
    colored::Color::BrightRed,
];

fn prefix(name: &str, width: usize, i: usize) -> String {
    format!("{name:<width$} |")
        .color(PALETTE[i % PALETTE.len()])
        .to_string()
}

fn run_one(task: &Task, run: &RunContext) -> TaskOutcome {
    let key = task.cache_key.as_deref().filter(|_| run.cache);
    if let Some(key) = key {
        if let Some(outcome) = replay(task, key, run.prefix, run.remote) {
            return outcome;
        }
    }
    let mut outcome = run_task(task, run, key.is_some());
    if let Some(key) = key {
        outcome.0.cache = Some(CacheStatus::Miss);
        if outcome.0.status == TaskStatus::Success {
            if let Some((before, started)) = outcome.2 {
                let after = task_cache::snapshot(&task.dir, &task.nested);
                let meta = task_cache::Meta {
                    version: task_cache::CACHE_VERSION.to_string(),
                    package: task.package.clone(),
                    script: task.script.clone(),
                    command: task.command.clone(),
                    created: chrono::Utc::now().to_rfc3339(),
                    duration_ms: outcome.0.duration.as_millis() as u64,
                    files: task_cache::changed_files(&before, &after, started),
                };
                match task_cache::store(key, &task.dir, &meta, &outcome.1) {
                    Ok(()) => {
                        if let Some(remote) = run.remote.filter(|r| !r.read_only) {
                            let uploaded =
                                task_cache::pack(key, remote.signing_key()).and_then(|artifact| {
                                    remote.upload(key, artifact, meta.duration_ms)
                                });
                            if let Err(e) = uploaded {
                                output::warn(format!(
                                    "{}: not uploaded to the remote cache ({e})",
                                    task.package
                                ));
                            }
                        }
                    }
                    Err(e) => output::warn(format!("{}: not cached ({e})", task.package)),
                }
            }
        }
    }
    outcome.0
}

type Captured = (
    TaskOutcome,
    Vec<LogLine>,
    Option<(task_cache::Snapshot, SystemTime)>,
);

/// Run the task's script. With `capture`, also return its output and a
/// snapshot of its directory taken just before it started.
fn run_task(task: &Task, run: &RunContext, capture: bool) -> Captured {
    let (binary, args, inherit, force_color, prefix) = (
        run.binary,
        run.args,
        run.inherit,
        run.force_color,
        run.prefix,
    );
    let before = capture.then(|| {
        let snap = task_cache::snapshot(&task.dir, &task.nested);
        (snap, SystemTime::now())
    });
    let log: Arc<Mutex<Vec<LogLine>>> = Arc::new(Mutex::new(Vec::new()));
    // The cache keeps the whole log; a JSON report only the failure's tail.
    let record = capture || output::is_json();
    let keep = (!capture).then_some(OUTPUT_TAIL_LINES);
    let start = Instant::now();
    crate::say!(
        "{} {} {}",
        "▶".cyan().bold(),
        task.package.bright_white().bold(),
        task.command.dimmed()
    );
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .current_dir(&task.dir)
        .env("FNPM_HOOK_ACTIVE", "1")
        .stdin(Stdio::null());
    if force_color {
        cmd.env("FORCE_COLOR", "1");
    }
    if inherit {
        cmd.stdout(output::child_stdout()).stderr(Stdio::inherit());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let outcome = TaskOutcome {
                status: TaskStatus::Failed,
                exit_code: None,
                duration: start.elapsed(),
                error: Some(format!("cannot start {binary}: {e}")),
                cache: None,
                cache_source: None,
                output_tail: Vec::new(),
            };
            return (outcome, Vec::new(), None);
        }
    };
    let readers: Vec<_> = [
        child
            .stdout
            .take()
            .map(|s| (Box::new(s) as Box<dyn Read + Send>, false)),
        child
            .stderr
            .take()
            .map(|s| (Box::new(s) as Box<dyn Read + Send>, true)),
    ]
    .into_iter()
    .flatten()
    .map(|(stream, is_err)| {
        let prefix = prefix.to_string();
        let sink = record.then(|| Arc::clone(&log));
        thread::spawn(move || relay(stream, &prefix, is_err, sink, keep))
    })
    .collect();
    let status = child.wait();
    for reader in readers {
        let _ = reader.join();
    }

    let duration = start.elapsed();
    let outcome = match status {
        Ok(status) if status.success() => TaskOutcome {
            status: TaskStatus::Success,
            exit_code: status.code(),
            duration,
            error: None,
            cache: None,
            cache_source: None,
            output_tail: Vec::new(),
        },
        Ok(status) => TaskOutcome {
            status: TaskStatus::Failed,
            exit_code: status.code(),
            duration,
            error: Some(match status.code() {
                Some(code) => format!("exited with code {code}"),
                None => "terminated by a signal".to_string(),
            }),
            cache: None,
            cache_source: None,
            output_tail: Vec::new(),
        },
        Err(e) => TaskOutcome {
            status: TaskStatus::Failed,
            exit_code: None,
            duration,
            error: Some(e.to_string()),
            cache: None,
            cache_source: None,
            output_tail: Vec::new(),
        },
    };
    let mut outcome = outcome;
    let mut lines = std::mem::take(&mut *log.lock().unwrap_or_else(|e| e.into_inner()));
    if outcome.status == TaskStatus::Failed && output::is_json() {
        let from = lines.len().saturating_sub(OUTPUT_TAIL_LINES);
        outcome.output_tail = lines[from..].iter().map(|(_, l)| l.clone()).collect();
    }
    if !capture {
        lines.clear();
    }
    (outcome, lines, before)
}

/// Print one line of a task's output, prefixed with the package when tasks
/// run side by side. stdout goes where fnpm's human output goes (stderr in
/// JSON mode).
fn print_line(prefix: &str, is_err: bool, text: &str) {
    let line = if prefix.is_empty() {
        text.to_string()
    } else {
        format!("{prefix} {text}")
    };
    if is_err || output::is_json() {
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    } else {
        let _ = writeln!(std::io::stdout().lock(), "{line}");
    }
}

/// Copy a child's stream line by line; with a `sink`, also record it
/// (only about the last `keep` lines, when given).
fn relay(
    stream: Box<dyn Read + Send>,
    prefix: &str,
    is_err: bool,
    sink: Option<Arc<Mutex<Vec<LogLine>>>>,
    keep: Option<usize>,
) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let text = String::from_utf8_lossy(&line);
                let text = text.trim_end_matches(['\n', '\r']);
                print_line(prefix, is_err, text);
                if let Some(sink) = &sink {
                    if let Ok(mut log) = sink.lock() {
                        log.push((is_err, text.to_string()));
                        if let Some(keep) = keep.filter(|&k| log.len() > 2 * k) {
                            let excess = log.len() - keep;
                            log.drain(..excess);
                        }
                    }
                }
            }
        }
    }
}

/// Which package manager runs the workspace's scripts: fnpm's config at the
/// root, then `packageManager` in the root `package.json`, then the root
/// lockfile, then the kind of workspace file. Defaults to npm.
pub fn detect_manager(ws: &Workspace) -> String {
    if let Ok(config) = crate::config::Config::load_from(&ws.root) {
        let pm = config.get_package_manager();
        if !pm.is_empty() {
            return pm.to_string();
        }
    }
    if let Some(pm) = package_manager_field(&ws.root) {
        return pm;
    }
    let lockfiles = [
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
        ("deno.lock", "deno"),
        ("package-lock.json", "npm"),
    ];
    for (file, pm) in lockfiles {
        if ws.root.join(file).is_file() {
            return pm.to_string();
        }
    }
    match ws.source {
        crate::workspace::WorkspaceSource::PnpmWorkspace => "pnpm".to_string(),
        crate::workspace::WorkspaceSource::DenoJson => "deno".to_string(),
        crate::workspace::WorkspaceSource::PackageJson => "npm".to_string(),
    }
}

/// `"packageManager": "pnpm@9.1.0"` → `pnpm`.
fn package_manager_field(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("package.json")).ok()?;
    let manifest: serde_json::Value = serde_json::from_str(&text).ok()?;
    let field = manifest.get("packageManager")?.as_str()?;
    let name = field.split('@').next()?.trim();
    matches!(name, "npm" | "pnpm" | "yarn" | "bun" | "deno").then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// web → ui → utils, where ui has no `build` script; docs is unrelated.
    fn monorepo() -> (TempDir, Workspace) {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write(root, "package.json", r#"{"workspaces":["*"]}"#);
        write(
            root,
            "web/package.json",
            r#"{"name":"web","scripts":{"build":"b"},"dependencies":{"ui":"*"}}"#,
        );
        write(
            root,
            "ui/package.json",
            r#"{"name":"ui","scripts":{"test":"t"},"dependencies":{"utils":"*"}}"#,
        );
        write(
            root,
            "utils/package.json",
            r#"{"name":"utils","scripts":{"build":"b"}}"#,
        );
        write(
            root,
            "docs/package.json",
            r#"{"name":"docs","scripts":{"build":"b"}}"#,
        );
        let ws = Workspace::find(root).unwrap().unwrap();
        (dir, ws)
    }

    fn all(ws: &Workspace) -> BTreeSet<String> {
        ws.packages.iter().map(|p| p.name.clone()).collect()
    }

    #[test]
    fn plans_through_packages_without_the_script() {
        let (_dir, ws) = monorepo();
        let (tasks, missing) = plan(&ws, &all(&ws), "build", false).unwrap();
        let order: Vec<&str> = tasks.iter().map(|t| t.package.as_str()).collect();
        assert_eq!(order, vec!["docs", "utils", "web"]);
        assert_eq!(missing, vec!["ui"]);
        let web = &tasks[2];
        assert_eq!(web.depends_on, vec![1], "web waits for utils through ui");
        assert!(tasks[0].depends_on.is_empty());
    }

    #[test]
    fn parallel_drops_the_order() {
        let (_dir, ws) = monorepo();
        let (tasks, _) = plan(&ws, &all(&ws), "build", true).unwrap();
        assert!(tasks.iter().all(|t| t.depends_on.is_empty()));
    }

    #[test]
    fn unselected_dependencies_are_not_awaited() {
        let (_dir, ws) = monorepo();
        let only_web: BTreeSet<String> = ["web".to_string()].into();
        let (tasks, _) = plan(&ws, &only_web, "build", false).unwrap();
        assert_eq!(tasks.len(), 1);
        assert!(tasks[0].depends_on.is_empty());
    }

    #[test]
    fn deno_uses_task() {
        assert_eq!(run_args("deno", "build"), vec!["task", "build"]);
        assert_eq!(run_args("pnpm", "build"), vec!["run", "build"]);
    }

    #[test]
    fn detects_the_manager_from_the_root() {
        let (dir, ws) = monorepo();
        assert_eq!(detect_manager(&ws), "npm");
        write(dir.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        assert_eq!(detect_manager(&ws), "pnpm");
        write(
            dir.path(),
            "package.json",
            r#"{"workspaces":["*"],"packageManager":"yarn@4.1.0"}"#,
        );
        assert_eq!(detect_manager(&ws), "yarn");
    }

    #[cfg(unix)]
    fn task(name: &str, dir: &Path, deps: Vec<usize>) -> Task {
        Task {
            package: name.to_string(),
            path: name.to_string(),
            dir: dir.to_path_buf(),
            command: String::new(),
            depends_on: deps,
            script: "build".to_string(),
            cache_key: None,
            nested: Vec::new(),
        }
    }

    /// `sh -c <script>` stands in for the package manager: `args[0]` is the
    /// script, so each task runs its own file.
    #[cfg(unix)]
    fn sh_plan(dir: &Path, scripts: &[(&str, &str, Vec<usize>)]) -> Vec<Task> {
        scripts
            .iter()
            .map(|(name, body, deps)| {
                let pkg = dir.join(name);
                fs::create_dir_all(&pkg).unwrap();
                fs::write(pkg.join("run.sh"), body).unwrap();
                task(name, &pkg, deps.clone())
            })
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn failures_skip_dependents_and_stop_the_run() {
        let dir = TempDir::new().unwrap();
        let tasks = sh_plan(
            dir.path(),
            &[
                ("a", "exit 3", vec![]),
                ("b", "echo b", vec![0]),
                ("c", "sleep 0.2", vec![]),
                ("d", "echo d", vec![]),
            ],
        );
        let opts = RunOptions {
            concurrency: 2,
            bail: true,
            cache: false,
            remote: None,
        };
        let out = execute(&tasks, "sh", &["run.sh".to_string()], &opts);
        assert_eq!(out[0].status, TaskStatus::Failed);
        assert_eq!(out[0].exit_code, Some(3));
        assert_eq!(out[1].status, TaskStatus::Skipped);
        assert_eq!(out[2].status, TaskStatus::Success, "already running");
        assert_eq!(
            out[3].status,
            TaskStatus::Skipped,
            "not started after the failure"
        );

        let opts = RunOptions {
            bail: false,
            ..opts
        };
        let out = execute(&tasks, "sh", &["run.sh".to_string()], &opts);
        assert_eq!(out[1].status, TaskStatus::Skipped);
        assert_eq!(out[3].status, TaskStatus::Success, "--no-bail keeps going");
    }

    #[cfg(unix)]
    #[test]
    fn dependencies_finish_before_dependents_start() {
        let dir = TempDir::new().unwrap();
        let marker = dir.path().join("lib-done");
        let tasks = sh_plan(
            dir.path(),
            &[
                (
                    "lib",
                    &format!("sleep 0.3; touch {}", marker.display()),
                    vec![],
                ),
                ("app", &format!("test -f {}", marker.display()), vec![0]),
            ],
        );
        let opts = RunOptions {
            concurrency: 4,
            bail: true,
            cache: false,
            remote: None,
        };
        let out = execute(&tasks, "sh", &["run.sh".to_string()], &opts);
        assert!(
            out.iter().all(|o| o.status == TaskStatus::Success),
            "{out:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn cached_tasks_restore_outputs_without_running() {
        let cache = TempDir::new().unwrap();
        std::env::set_var("FNPM_CACHE_DIR", cache.path());
        let dir = TempDir::new().unwrap();
        let count = dir.path().join("count");
        let mut tasks = sh_plan(
            dir.path(),
            &[(
                "lib",
                &format!(
                    "echo building; mkdir -p dist; echo out > dist/a.txt; echo run >> {}",
                    count.display()
                ),
                vec![],
            )],
        );
        tasks[0].cache_key = Some("ef".repeat(32));
        let opts = RunOptions {
            concurrency: 1,
            bail: true,
            cache: true,
            remote: None,
        };
        let args = ["run.sh".to_string()];

        let first = execute(&tasks, "sh", &args, &opts);
        assert_eq!(first[0].status, TaskStatus::Success);
        assert_eq!(first[0].cache, Some(CacheStatus::Miss));

        fs::remove_dir_all(dir.path().join("lib/dist")).unwrap();
        let second = execute(&tasks, "sh", &args, &opts);
        assert_eq!(second[0].status, TaskStatus::Success);
        assert_eq!(second[0].cache, Some(CacheStatus::Hit));
        assert_eq!(
            fs::read_to_string(dir.path().join("lib/dist/a.txt")).unwrap(),
            "out\n"
        );
        assert_eq!(
            fs::read_to_string(&count).unwrap(),
            "run\n",
            "the second run came from the cache"
        );

        // Without --cache the key is ignored and the task runs.
        let opts = RunOptions {
            cache: false,
            ..opts
        };
        let third = execute(&tasks, "sh", &args, &opts);
        assert_eq!(third[0].cache, None);
        assert_eq!(fs::read_to_string(&count).unwrap(), "run\nrun\n");
        std::env::remove_var("FNPM_CACHE_DIR");
    }
}
