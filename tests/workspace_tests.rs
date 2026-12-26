//! Monorepo commands end to end: `fnpm graph` and `fnpm run -r / --filter`
//! on a real npm workspace. The scripts are `node -e ...`, so no network and
//! no `fnpm setup` are needed; the tests are skipped when npm is missing.

#![allow(deprecated)]

use assert_cmd::Command;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn npm_available() -> bool {
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    std::process::Command::new(npm)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn write_json(path: &Path, value: Value) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

/// apps/web → packages/ui. `ui build` writes dist.txt after a delay;
/// `web build` fails unless it already exists, so it proves the order.
fn monorepo(ui_build: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write_json(
        &root.join("package.json"),
        json!({"name": "root", "private": true, "workspaces": ["apps/*", "packages/*"]}),
    );
    write_json(
        &root.join("packages/ui/package.json"),
        json!({"name": "@acme/ui", "version": "1.0.0", "scripts": {"build": ui_build}}),
    );
    write_json(
        &root.join("apps/web/package.json"),
        json!({
            "name": "web",
            "scripts": {
                "build": "node -e \"require('fs').readFileSync('../../packages/ui/dist.txt')\"",
                "dev": "node -e \"\""
            },
            "dependencies": {"@acme/ui": "*"}
        }),
    );
    write_json(
        &root.join("apps/docs/package.json"),
        json!({"name": "docs", "scripts": {"lint": "node -e \"\""}}),
    );
    dir
}

const SLOW_UI_BUILD: &str =
    "node -e \"setTimeout(() => require('fs').writeFileSync('dist.txt', 'ok'), 400)\"";

fn fnpm(cwd: &Path) -> Command {
    let mut cmd = Command::cargo_bin("fnpm").unwrap();
    cmd.current_dir(cwd).env("FNPM_TEST_MODE", "1");
    cmd
}

fn stdout_json(output: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout is not a single JSON document ({e}):\n{stdout}"))
}

#[test]
fn graph_lists_packages_edges_and_order() {
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(dir.path()).args(["graph", "--json"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["schema"], "fnpm/v1");
    assert_eq!(report["source"], "package-json");
    assert_eq!(report["package_manager"], "npm");
    let names: Vec<&str> = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["@acme/ui", "docs", "web"]);
    assert_eq!(report["packages"][0]["dependents"], json!(["web"]));
    assert_eq!(report["packages"][2]["dependencies"], json!(["@acme/ui"]));
    assert_eq!(report["packages"][2]["path"], "apps/web");
    assert_eq!(report["order"], json!(["@acme/ui", "docs", "web"]));
}

#[test]
fn graph_works_from_a_member_directory_with_a_filter() {
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(&dir.path().join("apps/web"))
        .args(["graph", "--json", "--filter", "...@acme/ui"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["order"], json!(["@acme/ui", "web"]));
}

#[test]
fn run_recursive_builds_dependencies_first() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(dir.path())
        .args(["run", "build", "-r", "--json", "--concurrency", "4"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["ok"], true);
    assert_eq!(report["script"], "build");
    assert_eq!(report["missing_script"], json!(["docs"]));
    let tasks = report["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0]["package"], "@acme/ui");
    assert_eq!(tasks[1]["package"], "web");
    assert_eq!(tasks[1]["depends_on"], json!(["@acme/ui"]));
    assert!(tasks.iter().all(|t| t["status"] == "success"), "{tasks:?}");
    assert_eq!(report["summary"]["success"], 2);
}

#[test]
fn run_failure_skips_dependents_and_exits_1() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let dir = monorepo("node -e \"process.exit(3)\"");
    let output = fnpm(dir.path())
        .args(["run", "build", "--all", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["tasks"][0]["status"], "failed");
    assert_eq!(report["tasks"][0]["exit_code"], 3);
    assert_eq!(report["tasks"][1]["status"], "skipped");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("build failed in 1 package(s): @acme/ui")
    );
}

#[test]
fn dry_run_prints_the_plan_without_running() {
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(dir.path())
        .args(["run", "build", "--filter", "web...", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["dry_run"], true);
    let statuses: Vec<&str> = report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["status"].as_str().unwrap())
        .collect();
    assert_eq!(statuses, vec!["planned", "planned"]);
    assert!(!dir.path().join("packages/ui/dist.txt").exists());
}

#[test]
fn filter_runs_only_the_selected_packages() {
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(dir.path())
        .args([
            "run",
            "build",
            "--filter",
            "./apps/*",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(report["tasks"][0]["package"], "web");
    assert_eq!(report["tasks"][0]["depends_on"], json!([]));
}

#[test]
fn listing_scripts_per_package() {
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(dir.path())
        .args(["run", "-r", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["scripts"]["web"], json!(["build", "dev"]));
    assert_eq!(report["scripts"]["docs"], json!(["lint"]));
}

#[test]
fn a_script_nobody_has_is_an_error() {
    let dir = monorepo(SLOW_UI_BUILD);
    fnpm(dir.path())
        .args(["run", "deploy", "-r"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("has a \"deploy\" script"));
}

#[test]
fn workspace_flags_outside_a_monorepo_are_an_error() {
    let dir = TempDir::new().unwrap();
    write_json(&dir.path().join("package.json"), json!({"name": "solo"}));
    fnpm(dir.path())
        .args(["run", "build", "-r"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("not inside a monorepo"));
    fnpm(dir.path())
        .args(["run", "build", "--dry-run"])
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "need --recursive, --filter or --affected",
        ));
}

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

/// The monorepo committed on `main`, then on a `feature` branch.
fn git_monorepo() -> Option<TempDir> {
    git_monorepo_with(SLOW_UI_BUILD)
}

fn git_monorepo_with(ui_build: &str) -> Option<TempDir> {
    if std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("git not found, skipping");
        return None;
    }
    let dir = monorepo(ui_build);
    let root = dir.path();
    fs::write(root.join(".gitignore"), "dist.txt\nruns.log\n").unwrap();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "init"]);
    git(root, &["checkout", "-q", "-b", "feature"]);
    Some(dir)
}

fn planned(report: &Value) -> Vec<String> {
    report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["package"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn affected_runs_changed_packages_and_their_dependents() {
    let Some(dir) = git_monorepo() else { return };
    fs::write(dir.path().join("packages/ui/index.js"), "export {}\n").unwrap();
    let output = fnpm(dir.path())
        .env_remove("GITHUB_BASE_REF")
        .args(["run", "build", "--affected", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(planned(&report), vec!["@acme/ui", "web"]);
    let changes = &report["changes"][0];
    assert_eq!(changes["base"], "main");
    assert_eq!(changes["head"], Value::Null);
    assert_eq!(changes["changed_packages"], json!(["@acme/ui"]));
    assert_eq!(changes["changed_files"], json!(["packages/ui/index.js"]));
}

#[test]
fn affected_with_nothing_changed_is_a_successful_no_op() {
    let Some(dir) = git_monorepo() else { return };
    let output = fnpm(dir.path())
        .args(["run", "build", "--affected", "--base", "main", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["ok"], true);
    assert_eq!(report["tasks"], json!([]));
}

#[test]
fn affected_combines_with_filters_and_head() {
    let Some(dir) = git_monorepo() else { return };
    fs::write(dir.path().join("apps/web/main.js"), "\n").unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-q", "-m", "web"]);
    // Uncommitted: ignored with --head HEAD.
    fs::write(dir.path().join("apps/docs/wip.md"), "\n").unwrap();

    let output = fnpm(dir.path())
        .args([
            "graph",
            "--affected",
            "--base",
            "main",
            "--head",
            "HEAD",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["order"], json!(["web"]));

    // `--filter` narrows the affected set.
    let output = fnpm(dir.path())
        .args([
            "graph",
            "--affected",
            "--base",
            "main",
            "--filter",
            "docs",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(stdout_json(&output)["order"], json!(["docs"]));
}

#[test]
fn ref_selector_with_dependencies_builds_what_ci_needs() {
    let Some(dir) = git_monorepo() else { return };
    fs::write(dir.path().join("apps/web/main.js"), "\n").unwrap();
    let output = fnpm(dir.path())
        .args([
            "run",
            "build",
            "--filter",
            "[main]...",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(planned(&stdout_json(&output)), vec!["@acme/ui", "web"]);
}

#[test]
fn a_root_lockfile_change_affects_everything() {
    let Some(dir) = git_monorepo() else { return };
    fs::write(dir.path().join("package-lock.json"), "{}\n").unwrap();
    let output = fnpm(dir.path())
        .args(["graph", "--affected", "--base", "main", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["order"], json!(["@acme/ui", "docs", "web"]));
    assert_eq!(
        report["changes"][0]["global_changes"],
        json!(["package-lock.json"])
    );
}

#[test]
fn affected_errors_are_clear() {
    let Some(dir) = git_monorepo() else { return };
    fnpm(dir.path())
        .args(["graph", "--affected", "--base", "nope"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("unknown git ref \"nope\""));
    fnpm(dir.path())
        .args(["graph", "--base", "main"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("--affected"));
}

#[test]
fn a_lockfile_change_affects_only_the_packages_it_resolves_for() {
    let Some(dir) = git_monorepo() else { return };
    let lock = |loose_envify: &str| {
        json!({
            "name": "root",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {"name": "root", "workspaces": ["apps/*", "packages/*"]},
                "apps/web": {"name": "web", "dependencies": {"@acme/ui": "*"}},
                "apps/docs": {"name": "docs"},
                "packages/ui": {"name": "@acme/ui", "version": "1.0.0", "dependencies": {"react": "^18"}},
                "node_modules/@acme/ui": {"resolved": "packages/ui", "link": true},
                "node_modules/react": {"version": "18.2.0", "dependencies": {"loose-envify": "^1.1.0"}},
                "node_modules/loose-envify": {"version": loose_envify}
            }
        })
    };
    write_json(&dir.path().join("package-lock.json"), lock("1.4.0"));
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-q", "-m", "lockfile"]);
    git(dir.path(), &["branch", "-f", "main"]);

    // Only a transitive dependency of ui moves.
    write_json(&dir.path().join("package-lock.json"), lock("1.4.1"));
    let output = fnpm(dir.path())
        .args(["graph", "--affected", "--base", "main", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    // ui through the lockfile, web because it depends on ui; docs untouched.
    assert_eq!(report["order"], json!(["@acme/ui", "web"]));
    let changes = &report["changes"][0];
    assert_eq!(changes["global_changes"], json!([]));
    assert_eq!(changes["changed_packages"], json!([]));
    assert_eq!(
        changes["lockfiles"],
        json!([{"file": "package-lock.json", "packages": ["@acme/ui"]}])
    );
}

/// `ui build` records each real run in runs.log, then writes dist.txt.
const COUNTED_UI_BUILD: &str = "node -e \"require('fs').appendFileSync('../../runs.log', 'ui '); require('fs').writeFileSync('dist.txt', 'ok')\"";

fn cached_build(dir: &Path, cache: &Path) -> Value {
    let output = fnpm(dir)
        .env("FNPM_CACHE_DIR", cache)
        .args(["run", "build", "-r", "--cache", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    stdout_json(&output)
}

fn cache_statuses(report: &Value) -> Vec<String> {
    report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            format!(
                "{}:{}",
                t["package"].as_str().unwrap(),
                t["cache"].as_str().unwrap()
            )
        })
        .collect()
}

#[test]
fn cache_restores_unchanged_tasks_and_reruns_changed_ones() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let Some(dir) = git_monorepo_with(COUNTED_UI_BUILD) else {
        return;
    };
    let cache = TempDir::new().unwrap();
    let runs = || fs::read_to_string(dir.path().join("runs.log")).unwrap_or_default();

    let first = cached_build(dir.path(), cache.path());
    assert_eq!(cache_statuses(&first), vec!["@acme/ui:miss", "web:miss"]);
    assert_eq!(runs(), "ui ");

    // Outputs are restored from the cache, and the script does not run.
    fs::remove_file(dir.path().join("packages/ui/dist.txt")).unwrap();
    let second = cached_build(dir.path(), cache.path());
    assert_eq!(cache_statuses(&second), vec!["@acme/ui:hit", "web:hit"]);
    assert_eq!(second["summary"]["cached"], 2);
    assert_eq!(runs(), "ui ");
    assert_eq!(
        fs::read_to_string(dir.path().join("packages/ui/dist.txt")).unwrap(),
        "ok"
    );

    // A change in ui invalidates ui and web (which depends on it).
    fs::write(dir.path().join("packages/ui/index.js"), "export {}\n").unwrap();
    let third = cached_build(dir.path(), cache.path());
    assert_eq!(cache_statuses(&third), vec!["@acme/ui:miss", "web:miss"]);
    assert_eq!(runs(), "ui ui ");

    // A change in web only invalidates web.
    fs::write(dir.path().join("apps/web/main.js"), "\n").unwrap();
    let fourth = cached_build(dir.path(), cache.path());
    assert_eq!(cache_statuses(&fourth), vec!["@acme/ui:hit", "web:miss"]);
    assert_eq!(runs(), "ui ui ");

    // --dry-run predicts the hits.
    let output = fnpm(dir.path())
        .env("FNPM_CACHE_DIR", cache.path())
        .args(["run", "build", "-r", "--cache", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        cache_statuses(&stdout_json(&output)),
        vec!["@acme/ui:hit", "web:hit"]
    );
}

#[test]
fn failed_tasks_are_not_cached() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let Some(dir) = git_monorepo_with("node -e \"process.exit(1)\"") else {
        return;
    };
    let cache = TempDir::new().unwrap();
    for _ in 0..2 {
        let output = fnpm(dir.path())
            .env("FNPM_CACHE_DIR", cache.path())
            .args(["run", "build", "-r", "--cache", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(stdout_json(&output)["tasks"][0]["cache"], "miss");
    }
}

#[test]
fn cache_outside_git_warns_and_runs() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let dir = monorepo(COUNTED_UI_BUILD);
    let cache = TempDir::new().unwrap();
    let output = fnpm(dir.path())
        .env("FNPM_CACHE_DIR", cache.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .args(["run", "build", "-r", "--cache", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["tasks"][0]["cache"], Value::Null);
    assert!(report["warnings"][0]
        .as_str()
        .unwrap()
        .contains("running without the cache"));
}
