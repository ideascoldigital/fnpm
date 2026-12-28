//! `fnpm run -r` / `fnpm run --filter` and `fnpm graph`: the monorepo commands.
//! Both work without `fnpm setup`: the workspace is read from the files the
//! repository already has.

use anyhow::{anyhow, Result};
use colored::Colorize;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::affected::Changes;
use crate::output;
use crate::package_managers::binary_for;
use crate::report::SCHEMA;
use crate::say;
use crate::task_pipeline::Pipeline;
use crate::task_runner::{self, RunOptions, TaskStatus};
use crate::workspace::{Workspace, WorkspacePackage, WorkspaceSource};

/// `--affected`, `--base` and `--head`.
pub struct ChangeArgs {
    pub affected: bool,
    pub base: Option<String>,
    pub head: Option<String>,
}

pub struct RunArgs {
    pub filter: Vec<String>,
    pub concurrency: Option<usize>,
    pub parallel: bool,
    pub bail: bool,
    pub dry_run: bool,
    /// `--cache`: restore unchanged tasks, store successful ones.
    pub cache: bool,
    /// `--with-deps`: scripts to run first in the packages each one depends on.
    pub with_deps: Vec<String>,
    /// `--only`: ignore the `dependsOn` of turbo.json / nx.json.
    pub only: bool,
    pub changes: ChangeArgs,
}

/// Give every task its cache key. Returns `false` (after a warning) when the
/// cache cannot be used here, e.g. outside a git repository.
fn assign_cache_keys(ws: &Workspace, tasks: &mut [task_runner::Task], manager: &str) -> bool {
    use crate::task_cache;
    let mut hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut hash_of = |name: &str| -> Result<String> {
        if let Some(h) = hashes.get(name) {
            return Ok(h.clone());
        }
        let pkg = ws
            .get(name)
            .ok_or_else(|| anyhow!("unknown package {name}"))?;
        let h = task_cache::package_hash(&pkg.dir, &ws.nested_paths(name))?;
        hashes.insert(name.to_string(), h.clone());
        Ok(h)
    };
    let global = task_cache::global_hash(&ws.root);
    let env = task_cache::build_env();
    let node = task_cache::node_version();
    let mut keys = Vec::with_capacity(tasks.len());
    for task in tasks.iter() {
        let result = (|| -> Result<String> {
            let own = hash_of(&task.package)?;
            let mut deps = BTreeMap::new();
            for dep in ws.dependency_closure(&task.package) {
                deps.insert(dep.clone(), hash_of(&dep)?);
            }
            Ok(task_cache::task_key(&task_cache::KeyInputs {
                package: &task.package,
                script: &task.script,
                command: &task.command,
                manager,
                package_hash: &own,
                dependencies: &deps,
                global_hash: &global,
                env: &env,
                node_version: &node,
            }))
        })();
        match result {
            Ok(key) => keys.push(key),
            Err(e) => {
                output::warn(format!("running without the cache: {e}"));
                return false;
            }
        }
    }
    for (task, key) in tasks.iter_mut().zip(keys) {
        task.cache_key = Some(key);
    }
    true
}

fn find_workspace(head: Option<String>) -> Result<(Workspace, std::path::PathBuf)> {
    let cwd = std::env::current_dir()?;
    let mut ws = Workspace::find(&cwd)?.ok_or_else(|| {
        anyhow!(
            "not inside a monorepo: no workspaces in package.json, pnpm-workspace.yaml or deno.json, and no nx.json"
        )
    })?;
    ws.set_head(head);
    Ok((ws, cwd))
}

/// The packages `--filter` selects, narrowed to the affected ones with
/// `--affected` (which is `...[<base>]`: changed since the base, and their
/// dependents).
fn select(
    ws: &Workspace,
    filter: &[String],
    cwd: &std::path::Path,
    changes: &ChangeArgs,
) -> Result<BTreeSet<String>> {
    let selected = ws.select(filter, cwd)?;
    if !changes.affected {
        return Ok(selected);
    }
    let base = match &changes.base {
        Some(base) => base.clone(),
        None => crate::affected::default_base(&ws.root)?,
    };
    let affected = ws.select(&[format!("...[{base}]")], cwd)?;
    Ok(selected.intersection(&affected).cloned().collect())
}

/// One line per change set the selection used, plus one per lockfile.
fn print_changes(ws: &Workspace, selected: usize) {
    for c in ws.recorded_changes() {
        let short = &c.merge_base[..c.merge_base.len().min(8)];
        let head = c.head.as_deref().unwrap_or("working tree");
        let global = if c.global_changes.is_empty() {
            String::new()
        } else {
            format!(
                "; {} changed, so every package is affected",
                c.global_changes.join(", ")
            )
        };
        say!(
            "{} {} file(s) changed between {} ({}) and {}, in {} package(s){}; {} selected",
            "fnpm:".cyan().bold(),
            c.changed_files.len(),
            c.base.bright_white(),
            short,
            head,
            c.changed_packages.len(),
            global,
            selected
        );
        for lock in &c.lockfiles {
            let effect = match &lock.affects_all_because {
                Some(why) => format!("every package ({why})"),
                None if lock.packages.is_empty() => "no package".to_string(),
                None => lock.packages.join(", "),
            };
            say!("  {} {} → {}", "lockfile".dimmed(), lock.file, effect);
        }
    }
}

fn print_json<T: Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("fnpm: could not serialize report: {e}"),
    }
}

#[derive(Serialize)]
struct TaskReport {
    package: String,
    script: String,
    path: String,
    command: String,
    depends_on: Vec<String>,
    status: TaskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// `hit` (restored) or `miss` (ran), with `--cache`.
    #[serde(skip_serializing_if = "Option::is_none")]
    cache: Option<task_runner::CacheStatus>,
    /// `local` or `remote`, for a hit.
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_source: Option<task_runner::CacheSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_key: Option<String>,
    /// Last lines a failed task printed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    output_tail: Vec<String>,
}

#[derive(Serialize, Default)]
struct RunSummary {
    total: usize,
    success: usize,
    /// Of the successful ones, restored from the cache.
    cached: usize,
    /// Of the cached ones, downloaded from the remote cache.
    cached_remote: usize,
    failed: usize,
    skipped: usize,
}

#[derive(Serialize)]
struct RunReport {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    script: String,
    root: String,
    package_manager: String,
    /// `nx` in an Nx workspace, whose tasks run with `nx run`.
    #[serde(skip_serializing_if = "Option::is_none")]
    runner: Option<&'static str>,
    concurrency: usize,
    dry_run: bool,
    tasks: Vec<TaskReport>,
    /// Selected packages that do not define the script.
    missing_script: Vec<String>,
    /// Where the rules for tasks of other scripts came from (`turbo.json`,
    /// `nx.json`, `--with-deps`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    task_dependencies: Vec<String>,
    summary: RunSummary,
    duration_ms: u64,
    /// The git changes `--affected` / `[ref]` selectors used.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    changes: Vec<Changes>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct ScriptsReport {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    root: String,
    scripts: BTreeMap<String, Vec<String>>,
}

/// In an Nx workspace, the workspace's own Nx (which runs every task) and
/// the targets it knows beyond `project.json`, added to the members. Without
/// Nx installed, only a dry run or a listing goes on, with a warning.
fn nx_runner(ws: &mut Workspace, must_run: bool) -> Result<Option<std::path::PathBuf>> {
    use crate::nx_workspace;
    if !ws.is_nx() {
        return Ok(None);
    }
    let nx = match nx_workspace::binary(&ws.root) {
        Ok(nx) => nx,
        Err(e) if must_run => return Err(e),
        Err(e) => {
            output::warn(format!("{e}; only the targets in project.json are listed"));
            return Ok(None);
        }
    };
    match nx_workspace::targets(&ws.root, &nx) {
        Ok(targets) => ws.add_tasks(&targets),
        Err(e) => output::warn(format!(
            "{e}; only the targets in project.json and package.json are known"
        )),
    }
    Ok(Some(nx))
}

pub fn run(script: Option<String>, args: RunArgs) -> Result<()> {
    let (mut ws, cwd) = find_workspace(args.changes.head.clone())?;
    let selected = select(&ws, &args.filter, &cwd, &args.changes)?;
    print_changes(&ws, selected.len());
    let nx = nx_runner(&mut ws, script.is_some() && !args.dry_run)?;

    let Some(script) = script else {
        return list_scripts(&ws, &selected);
    };

    // Nx runs an Nx workspace's tasks; the package manager runs the others.
    let manager = if ws.is_nx() {
        "nx".to_string()
    } else {
        task_runner::detect_manager(&ws)
    };
    let concurrency = args
        .concurrency
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .max(1);
    let mut pipeline = if args.only {
        Pipeline::default()
    } else {
        let (pipeline, warnings) = Pipeline::load(&ws);
        for warning in warnings {
            output::warn(warning);
        }
        pipeline
    };
    if args.parallel && !pipeline.is_empty() {
        output::warn(format!(
            "--parallel ignores the task dependencies from {}",
            pipeline.sources.join(", ")
        ));
    }
    pipeline.add_with_deps(&script, &args.with_deps);
    let (mut tasks, missing) =
        task_runner::plan(&ws, &selected, &script, args.parallel, &pipeline)?;
    let several = tasks.iter().any(|t| t.script != script);
    let cache = args.cache && !tasks.is_empty() && assign_cache_keys(&ws, &mut tasks, &manager);
    // With a change-based selection, nothing to run is a normal outcome.
    let by_changes = !ws.recorded_changes().is_empty();
    if tasks.is_empty() && by_changes {
        say!(
            "{} nothing to run: no affected package has a \"{script}\" script",
            "fnpm:".green().bold()
        );
    } else if tasks.is_empty() {
        return Err(anyhow!(
            "none of the {} selected package(s) has a \"{script}\" script",
            selected.len()
        ));
    }

    // The remote cache comes from the environment only; a bad setting
    // never stops the run.
    let remote = if cache {
        match crate::remote_cache::RemoteCache::from_env() {
            Ok(remote) => remote.map(std::sync::Arc::new),
            Err(e) => {
                output::warn(format!("remote cache not used: {e}"));
                None
            }
        }
    } else {
        None
    };

    if !tasks.is_empty() {
        let cache_note = match (&remote, cache) {
            (Some(r), _) => format!(
                ", cache {} + remote {}{}{}",
                crate::task_cache::cache_dir().display(),
                r.url(),
                if r.read_only { " (read-only)" } else { "" },
                if r.is_signed() { " (signed)" } else { "" }
            ),
            (None, true) => format!(", cache {}", crate::task_cache::cache_dir().display()),
            (None, false) => String::new(),
        };
        let scope = if several {
            format!(
                "{} task(s), with the tasks it depends on ({})",
                tasks.len(),
                pipeline.sources.join(", ")
            )
        } else {
            format!("{} package(s)", tasks.len())
        };
        say!(
            "{} {} in {} with {} (concurrency {}{})",
            "fnpm:".cyan().bold(),
            script.bright_white().bold(),
            scope,
            manager.bright_white(),
            concurrency,
            cache_note
        );
    }
    if !missing.is_empty() {
        say!(
            "  {} {}",
            "no such script, skipped:".dimmed(),
            missing.join(", ").dimmed()
        );
    }

    let start = Instant::now();
    let outcomes = if args.dry_run {
        // Where each task's entry is: local, remote (HEAD), or nowhere.
        let predicted: Vec<Option<task_runner::CacheSource>> = tasks
            .iter()
            .map(|task| {
                let key = task.cache_key.as_deref().filter(|_| cache)?;
                if crate::task_cache::lookup(key).is_some() {
                    Some(task_runner::CacheSource::Local)
                } else if remote.as_ref().is_some_and(|r| r.exists(key)) {
                    Some(task_runner::CacheSource::Remote)
                } else {
                    None
                }
            })
            .collect();
        for (task, source) in tasks.iter().zip(&predicted) {
            let waits: Vec<&str> = task
                .depends_on
                .iter()
                .map(|&d| tasks[d].label.as_str())
                .collect();
            let after = if waits.is_empty() {
                String::new()
            } else {
                format!("  (after {})", waits.join(", "))
            };
            let note = match source {
                Some(task_runner::CacheSource::Local) => " (cached)",
                Some(task_runner::CacheSource::Remote) => " (cached, remote)",
                None => "",
            };
            say!(
                "  {} {} {}{}{}",
                "•".cyan(),
                task.label.bright_white(),
                task.command.dimmed(),
                after.dimmed(),
                note.green()
            );
        }
        tasks
            .iter()
            .zip(predicted)
            .map(|(task, source)| task_runner::TaskOutcome {
                status: TaskStatus::Planned,
                exit_code: None,
                duration: Duration::ZERO,
                error: None,
                cache: task.cache_key.as_ref().filter(|_| cache).map(|_| {
                    if source.is_some() {
                        task_runner::CacheStatus::Hit
                    } else {
                        task_runner::CacheStatus::Miss
                    }
                }),
                cache_source: source,
                output_tail: Vec::new(),
            })
            .collect()
    } else if tasks.is_empty() {
        Vec::new()
    } else {
        let binary = match &nx {
            Some(nx) => nx.display().to_string(),
            None => binary_for(&manager)?,
        };
        let opts = RunOptions {
            concurrency,
            bail: args.bail,
            cache,
            remote: remote.clone(),
        };
        let args_for = |t: &task_runner::Task| {
            if nx.is_some() {
                crate::nx_workspace::run_args(&t.package, &t.script)
            } else {
                task_runner::run_args(&manager, &t.script)
            }
        };
        let outcomes = task_runner::execute(&tasks, &binary, &args_for, &opts);
        if cache {
            crate::task_cache::prune(crate::task_cache::MAX_IDLE);
        }
        outcomes
    };
    let elapsed = start.elapsed();

    let mut summary = RunSummary {
        total: tasks.len(),
        ..Default::default()
    };
    for o in &outcomes {
        match o.status {
            TaskStatus::Success => {
                summary.success += 1;
                if o.cache == Some(task_runner::CacheStatus::Hit) {
                    summary.cached += 1;
                    if o.cache_source == Some(task_runner::CacheSource::Remote) {
                        summary.cached_remote += 1;
                    }
                }
            }
            TaskStatus::Failed => summary.failed += 1,
            TaskStatus::Skipped => summary.skipped += 1,
            TaskStatus::Planned => {}
        }
    }
    let failed: Vec<&str> = tasks
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| o.status == TaskStatus::Failed)
        .map(|(t, _)| t.label.as_str())
        .collect();
    let ok = failed.is_empty() && summary.skipped == 0;

    if !args.dry_run && !tasks.is_empty() {
        print_summary(&tasks, &outcomes, &summary, elapsed);
    }

    if output::is_json() {
        let report = RunReport {
            schema: SCHEMA,
            command: "run",
            ok,
            script: script.clone(),
            root: ws.root.display().to_string(),
            package_manager: if ws.is_nx() {
                task_runner::detect_manager(&ws)
            } else {
                manager.clone()
            },
            runner: ws.is_nx().then_some("nx"),
            concurrency,
            dry_run: args.dry_run,
            tasks: tasks
                .iter()
                .zip(&outcomes)
                .map(|(t, o)| TaskReport {
                    package: t.package.clone(),
                    script: t.script.clone(),
                    path: t.path.clone(),
                    command: t.command.clone(),
                    depends_on: t
                        .depends_on
                        .iter()
                        .map(|&d| tasks[d].label.clone())
                        .collect(),
                    status: o.status,
                    exit_code: o.exit_code,
                    duration_ms: o.duration.as_millis() as u64,
                    error: o.error.clone(),
                    cache: o.cache,
                    cache_source: o.cache_source,
                    cache_key: t.cache_key.clone().filter(|_| cache),
                    output_tail: o.output_tail.clone(),
                })
                .collect(),
            missing_script: missing,
            task_dependencies: pipeline.sources.clone(),
            summary,
            duration_ms: elapsed.as_millis() as u64,
            changes: ws.recorded_changes(),
            warnings: output::take_warnings(),
        };
        print_json(&report);
    }

    if !failed.is_empty() {
        return Err(anyhow!(
            "{script} failed in {} {}: {}",
            failed.len(),
            if several { "task(s)" } else { "package(s)" },
            failed.join(", ")
        ));
    }
    Ok(())
}

fn print_summary(
    tasks: &[task_runner::Task],
    outcomes: &[task_runner::TaskOutcome],
    summary: &RunSummary,
    elapsed: Duration,
) {
    say!();
    for (task, o) in tasks.iter().zip(outcomes) {
        let (mark, detail) = match o.status {
            TaskStatus::Success if o.cache == Some(task_runner::CacheStatus::Hit) => (
                "✓".green(),
                if o.cache_source == Some(task_runner::CacheSource::Remote) {
                    "cached (remote)".to_string()
                } else {
                    "cached".to_string()
                },
            ),
            TaskStatus::Success => ("✓".green(), format!("{:.1}s", o.duration.as_secs_f64())),
            TaskStatus::Failed => ("✗".red(), o.error.clone().unwrap_or_default()),
            TaskStatus::Skipped => ("○".yellow(), o.error.clone().unwrap_or_default()),
            TaskStatus::Planned => ("•".cyan(), String::new()),
        };
        say!(
            "  {} {} {}",
            mark,
            task.label.bright_white(),
            detail.dimmed()
        );
    }
    let cached = if summary.cached > 0 {
        format!(" ({} cached)", summary.cached)
    } else {
        String::new()
    };
    let line = format!(
        "{} succeeded{}, {} failed, {} skipped in {:.1}s",
        summary.success,
        cached,
        summary.failed,
        summary.skipped,
        elapsed.as_secs_f64()
    );
    if summary.failed > 0 {
        say!("{} {}", "fnpm:".red().bold(), line);
    } else {
        say!("{} {}", "fnpm:".green().bold(), line);
    }
}

fn list_scripts(ws: &Workspace, selected: &std::collections::BTreeSet<String>) -> Result<()> {
    let scripts: BTreeMap<String, Vec<String>> = selected
        .iter()
        .filter_map(|name| ws.get(name))
        .map(|p| (p.name.clone(), p.scripts.keys().cloned().collect()))
        .collect();
    if output::is_json() {
        print_json(&ScriptsReport {
            schema: SCHEMA,
            command: "run",
            ok: true,
            root: ws.root.display().to_string(),
            scripts,
        });
        return Ok(());
    }
    for (name, names) in &scripts {
        let list = if names.is_empty() {
            "(no scripts)".to_string()
        } else {
            names.join(", ")
        };
        say!("  {} {}", name.bright_cyan(), list);
    }
    Ok(())
}

#[derive(Serialize)]
struct GraphPackage<'a> {
    #[serde(flatten)]
    package: &'a WorkspacePackage,
    dependents: Vec<String>,
}

#[derive(Serialize)]
struct GraphReport<'a> {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    root: String,
    source: WorkspaceSource,
    package_manager: String,
    packages: Vec<GraphPackage<'a>>,
    /// Dependencies first; empty when the graph has a cycle (see `warnings`).
    order: Vec<String>,
    /// Directories with a package.json that no workspace pattern includes
    /// (only without `--filter` / `--affected`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unlisted: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    changes: Vec<Changes>,
    warnings: Vec<String>,
}

pub fn graph(filter: Vec<String>, changes: ChangeArgs) -> Result<()> {
    let (ws, cwd) = find_workspace(changes.head.clone())?;
    let selected = select(&ws, &filter, &cwd, &changes)?;
    let manager = task_runner::detect_manager(&ws);
    let order: Vec<String> = match ws.topological_order() {
        Ok(order) => order.into_iter().filter(|n| selected.contains(n)).collect(),
        Err(e) => {
            output::warn(e.to_string());
            Vec::new()
        }
    };
    let packages: Vec<GraphPackage> = ws
        .packages
        .iter()
        .filter(|p| selected.contains(&p.name))
        .map(|p| GraphPackage {
            package: p,
            dependents: ws.dependents(&p.name),
        })
        .collect();
    let unlisted = if filter.is_empty() && !changes.affected {
        ws.unlisted()
    } else {
        Vec::new()
    };

    if output::is_json() {
        print_json(&GraphReport {
            schema: SCHEMA,
            command: "graph",
            ok: true,
            root: ws.root.display().to_string(),
            source: ws.source,
            package_manager: manager,
            packages,
            order,
            unlisted,
            changes: ws.recorded_changes(),
            warnings: output::take_warnings(),
        });
        return Ok(());
    }

    print_changes(&ws, selected.len());
    say!(
        "{} {} ({}, {}) — {} package(s)",
        "Workspace:".green().bold(),
        ws.root.display(),
        ws.source.file_name(),
        manager,
        ws.packages.len()
    );
    let width = packages
        .iter()
        .map(|p| p.package.name.len())
        .max()
        .unwrap_or(0);
    let path_width = packages
        .iter()
        .map(|p| p.package.path.len())
        .max()
        .unwrap_or(0);
    for p in &packages {
        let deps = if p.package.dependencies.is_empty() {
            String::new()
        } else {
            format!("→ {}", p.package.dependencies.join(", "))
        };
        say!(
            "  {}  {}  {}",
            format!("{:<width$}", p.package.name).bright_cyan(),
            format!("{:<path_width$}", p.package.path).dimmed(),
            deps
        );
    }
    if !order.is_empty() {
        say!();
        say!("{} {}", "Order:".green().bold(), order.join(" → "));
    }
    if !unlisted.is_empty() && ws.is_nx() {
        say!();
        say!(
            "{} {} has a package.json but no project.json, so it is not an Nx project: {}",
            "Not in the workspace:".yellow().bold(),
            if unlisted.len() == 1 {
                "this directory"
            } else {
                "each of these directories"
            },
            unlisted.join(", ")
        );
    } else if !unlisted.is_empty() {
        say!();
        say!(
            "{} {} has a package.json but no pattern in {} includes it ({}), so it is not a workspace package: {}",
            "Not in the workspace:".yellow().bold(),
            if unlisted.len() == 1 { "this directory" } else { "each of these directories" },
            ws.source.file_name(),
            ws.patterns.join(", "),
            unlisted.join(", ")
        );
    }
    Ok(())
}

/// `fnpm scan -r` / `--filter` / `--affected`.
pub struct ScanArgs {
    pub recursive: bool,
    pub filter: Vec<String>,
    pub prod_only: bool,
    pub depth: Option<usize>,
    pub full_report: bool,
    pub save_report: Option<String>,
    pub max_risk: Option<crate::security::RiskLevel>,
    pub changes: ChangeArgs,
}

/// Packages the root `package.json` declares only in `devDependencies`.
fn root_dev_only(root: &std::path::Path) -> BTreeSet<String> {
    let Some(manifest) = std::fs::read_to_string(root.join("package.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    else {
        return BTreeSet::new();
    };
    let names = |section: &str| -> BTreeSet<String> {
        manifest
            .get(section)
            .and_then(|v| v.as_object())
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default()
    };
    let runtime: BTreeSet<String> = ["dependencies", "optionalDependencies", "peerDependencies"]
        .iter()
        .flat_map(|s| names(s))
        .collect();
    names("devDependencies")
        .into_iter()
        .filter(|n| !runtime.contains(n))
        .collect()
}

/// Audit what the selected workspace packages depend on, as installed.
/// Writes nothing into the repository unless `--save-report` asks for it.
pub fn scan(args: ScanArgs) -> Result<()> {
    use crate::config::Config;
    use crate::report::{self, Decision, ReportContext};
    use crate::security::{RiskLevel, SecurityScanner};
    use crate::workspace_audit::{self, Member};

    let (ws, cwd) = find_workspace(args.changes.head.clone())?;
    let selected = select(&ws, &args.filter, &cwd, &args.changes)?;
    print_changes(&ws, selected.len());

    // Works before `fnpm setup`: defaults, plus the root's exceptions if any.
    let config = Config::load_from(&ws.root).unwrap_or_else(|_| Config::new(String::new()));
    let depth = args
        .depth
        .unwrap_or_else(|| config.get_transitive_scan_depth())
        .min(5);
    let policy = args.max_risk.unwrap_or(RiskLevel::Low);
    // An Nx project's imports of what only the root's devDependencies
    // declare are tooling (tests, builds): left out with --prod-only.
    let dev_only = root_dev_only(&ws.root);

    let mut members: Vec<Member> = selected
        .iter()
        .filter_map(|name| ws.get(name))
        .map(|p| Member {
            name: p.name.clone(),
            path: p.path.clone(),
            dir: p.dir.clone(),
            imports: p
                .external_dependencies
                .iter()
                .filter(|d| !(args.prod_only && dev_only.contains(*d)))
                .cloned()
                .collect(),
        })
        .collect();
    // The root's own (tooling) dependencies run in CI too; with --affected,
    // only when a root file changed (which affects every package).
    let root_changed = ws
        .recorded_changes()
        .iter()
        .any(|c| !c.global_changes.is_empty());
    let with_root = args.recursive
        && args.filter.is_empty()
        && (!args.changes.affected || root_changed)
        && !members.iter().any(|m| m.path == ".");
    if with_root {
        let name = std::fs::read_to_string(ws.root.join("package.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string))
            .unwrap_or_else(|| "(root)".to_string());
        members.insert(
            0,
            Member {
                name,
                path: ".".to_string(),
                dir: ws.root.clone(),
                imports: Vec::new(),
            },
        );
    }

    say!(
        "{} auditing the installed dependencies of {} package(s) (depth {}{})",
        "fnpm:".cyan().bold(),
        members.len(),
        depth,
        if args.prod_only {
            ", no devDependencies"
        } else {
            ""
        }
    );
    let names: BTreeSet<String> = ws.packages.iter().map(|p| p.name.clone()).collect();
    let scanner = SecurityScanner::new(task_runner::detect_manager(&ws))?;
    let spinner = indicatif::ProgressBar::new_spinner();
    if output::is_json() {
        spinner.set_draw_target(indicatif::ProgressDrawTarget::hidden());
    }
    let scan = workspace_audit::scan(
        &scanner,
        &ws.root,
        &members,
        &names,
        !args.prod_only,
        depth,
        &mut |pkg| {
            spinner.set_message(format!("auditing {pkg}"));
            spinner.tick();
        },
    )?;
    spinner.finish_and_clear();
    for warning in &scan.warnings {
        output::warn(warning.clone());
    }
    let member_reports = scan.member_reports(policy, &config);
    let not_installed: usize = member_reports.iter().map(|m| m.not_installed.len()).sum();
    if not_installed > 0 {
        output::warn(format!(
            "{not_installed} declared dependenc(ies) are not installed: run fnpm install first"
        ));
    }

    if !output::is_json() {
        if !scan.result.package_audits.is_empty() {
            scanner.display_transitive_summary_with_options(&scan.result, args.full_report);
        }
        say!();
        for m in &member_reports {
            let status = if m.blocking.is_empty() {
                "✓".green().to_string()
            } else {
                format!(
                    "{} {} blocking: {}",
                    "✗".red(),
                    m.blocking.len(),
                    m.blocking.join(", ")
                )
            };
            let missing = if m.not_installed.is_empty() {
                String::new()
            } else {
                format!(", {} not installed", m.not_installed.len())
            };
            let detail = format!(
                "({}: {} declared, {} reached{})",
                m.path, m.dependencies, m.scanned, missing
            );
            say!("  {} {} {}", m.name.bright_white(), detail.dimmed(), status);
        }
    }
    if let Some(filename) = &args.save_report {
        scanner.export_transitive_to_json(&scan.result, filename)?;
        let markdown = std::path::Path::new(filename).with_extension("md");
        scanner.export_transitive_to_markdown(&scan.result, &markdown.to_string_lossy())?;
    }

    let blocking = report::blocking_packages(scan.result.package_audits.values(), policy, &config);
    if output::is_json() {
        let ctx = ReportContext {
            command: "scan",
            requested: &[],
            max_risk: policy,
            interactive: output::is_interactive(),
            config: &config,
            source_root: Some(&ws.root),
        };
        let mut report = report::build_report(
            &ctx,
            scan.result.package_audits.values(),
            Decision::Audited,
            None,
            output::take_warnings(),
        );
        report.workspace = Some(member_reports);
        report::print(&report);
    }

    // Like `fnpm scan`: risk fails the run only with an explicit policy.
    if args.max_risk.is_some() && !blocking.is_empty() {
        return Err(output::blocked(format!(
            "{} installed package(s) exceed the '{}' risk policy: {}",
            blocking.len(),
            policy.as_str(),
            blocking.join(", ")
        )));
    }
    Ok(())
}
