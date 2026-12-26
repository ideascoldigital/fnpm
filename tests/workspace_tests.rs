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
        .stderr(predicates::str::contains("need --recursive or --filter"));
}
