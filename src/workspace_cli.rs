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
    pub changes: ChangeArgs,
}

fn find_workspace(head: Option<String>) -> Result<(Workspace, std::path::PathBuf)> {
    let cwd = std::env::current_dir()?;
    let mut ws = Workspace::find(&cwd)?.ok_or_else(|| {
        anyhow!(
            "not inside a monorepo: no workspaces in package.json, pnpm-workspace.yaml or deno.json"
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
    path: String,
    command: String,
    depends_on: Vec<String>,
    status: TaskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize, Default)]
struct RunSummary {
    total: usize,
    success: usize,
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
    concurrency: usize,
    dry_run: bool,
    tasks: Vec<TaskReport>,
    /// Selected packages that do not define the script.
    missing_script: Vec<String>,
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

pub fn run(script: Option<String>, args: RunArgs) -> Result<()> {
    let (ws, cwd) = find_workspace(args.changes.head.clone())?;
    let selected = select(&ws, &args.filter, &cwd, &args.changes)?;
    print_changes(&ws, selected.len());

    let Some(script) = script else {
        return list_scripts(&ws, &selected);
    };

    let manager = task_runner::detect_manager(&ws);
    let concurrency = args
        .concurrency
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .max(1);
    let (tasks, missing) = task_runner::plan(&ws, &selected, &script, args.parallel)?;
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

    if !tasks.is_empty() {
        say!(
            "{} {} in {} package(s) with {} (concurrency {})",
            "fnpm:".cyan().bold(),
            script.bright_white().bold(),
            tasks.len(),
            manager.bright_white(),
            concurrency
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
        for task in &tasks {
            let waits: Vec<&str> = task
                .depends_on
                .iter()
                .map(|&d| tasks[d].package.as_str())
                .collect();
            let after = if waits.is_empty() {
                String::new()
            } else {
                format!("  (after {})", waits.join(", "))
            };
            say!(
                "  {} {} {}{}",
                "•".cyan(),
                task.package.bright_white(),
                task.command.dimmed(),
                after.dimmed()
            );
        }
        tasks
            .iter()
            .map(|_| task_runner::TaskOutcome {
                status: TaskStatus::Planned,
                exit_code: None,
                duration: Duration::ZERO,
                error: None,
            })
            .collect()
    } else if tasks.is_empty() {
        Vec::new()
    } else {
        let binary = binary_for(&manager)?;
        let opts = RunOptions {
            concurrency,
            bail: args.bail,
        };
        task_runner::execute(
            &tasks,
            &binary,
            &task_runner::run_args(&manager, &script),
            &opts,
        )
    };
    let elapsed = start.elapsed();

    let mut summary = RunSummary {
        total: tasks.len(),
        ..Default::default()
    };
    for o in &outcomes {
        match o.status {
            TaskStatus::Success => summary.success += 1,
            TaskStatus::Failed => summary.failed += 1,
            TaskStatus::Skipped => summary.skipped += 1,
            TaskStatus::Planned => {}
        }
    }
    let failed: Vec<&str> = tasks
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| o.status == TaskStatus::Failed)
        .map(|(t, _)| t.package.as_str())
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
            package_manager: manager.clone(),
            concurrency,
            dry_run: args.dry_run,
            tasks: tasks
                .iter()
                .zip(&outcomes)
                .map(|(t, o)| TaskReport {
                    package: t.package.clone(),
                    path: t.path.clone(),
                    command: t.command.clone(),
                    depends_on: t
                        .depends_on
                        .iter()
                        .map(|&d| tasks[d].package.clone())
                        .collect(),
                    status: o.status,
                    exit_code: o.exit_code,
                    duration_ms: o.duration.as_millis() as u64,
                    error: o.error.clone(),
                })
                .collect(),
            missing_script: missing,
            summary,
            duration_ms: elapsed.as_millis() as u64,
            changes: ws.recorded_changes(),
            warnings: output::take_warnings(),
        };
        print_json(&report);
    }

    if !failed.is_empty() {
        return Err(anyhow!(
            "{script} failed in {} package(s): {}",
            failed.len(),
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
            TaskStatus::Success => ("✓".green(), format!("{:.1}s", o.duration.as_secs_f64())),
            TaskStatus::Failed => ("✗".red(), o.error.clone().unwrap_or_default()),
            TaskStatus::Skipped => ("○".yellow(), o.error.clone().unwrap_or_default()),
            TaskStatus::Planned => ("•".cyan(), String::new()),
        };
        say!(
            "  {} {} {}",
            mark,
            task.package.bright_white(),
            detail.dimmed()
        );
    }
    let line = format!(
        "{} succeeded, {} failed, {} skipped in {:.1}s",
        summary.success,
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
    Ok(())
}
