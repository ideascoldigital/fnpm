//! `fnpm hook claude-code`: the stdin -> stdout contract Claude Code relies on.
//! A decision is one JSON object on stdout; no decision is empty stdout. The
//! process always exits 0. No network, no project needed.

#![allow(deprecated)]

use assert_cmd::Command;
use serde_json::{json, Value};

fn hook(payload: &str) -> std::process::Output {
    Command::cargo_bin("fnpm")
        .unwrap()
        .args(["hook", "claude-code"])
        .env_remove("CI")
        .env_remove("FNPM_CLAUDE_HOOK")
        .env_remove("FNPM_BYPASS_CLI")
        .write_stdin(payload)
        .output()
        .unwrap()
}

fn bash(command: &str) -> String {
    json!({
        "session_id": "test",
        "transcript_path": "/tmp/transcript.jsonl",
        "cwd": "/tmp/project",
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command, "description": "test" },
        "tool_use_id": "toolu_test"
    })
    .to_string()
}

fn decision(output: &std::process::Output) -> Value {
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}):\n{stdout}"));
    assert_eq!(value["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    value["hookSpecificOutput"].clone()
}

fn assert_silent(output: &std::process::Output) {
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stdout.is_empty(),
        "expected no decision, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn direct_install_is_denied_with_an_fnpm_command() {
    let out = decision(&hook(&bash("cd web && npm install -D vitest")));
    assert_eq!(out["permissionDecision"], "deny");
    let reason = out["permissionDecisionReason"].as_str().unwrap();
    assert!(
        reason.contains("fnpm add vitest -D --json --yes"),
        "{reason}"
    );
}

#[test]
fn ordinary_commands_get_no_decision() {
    for command in [
        "npm test",
        "npm run build",
        "fnpm add zod --json --yes",
        "git commit -m \"npm install zod\"",
    ] {
        assert_silent(&hook(&bash(command)));
    }
}

#[test]
fn fnpm_allow_asks_for_confirmation() {
    let out = decision(&hook(&bash(
        "fnpm allow detect-libc@2.1.2 --reason \"ldd --version only\"",
    )));
    assert_eq!(out["permissionDecision"], "ask");

    let mcp = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__plugin_fnpm_fnpm__allow_package",
        "tool_input": { "package": "detect-libc@2.1.2", "reason": "ldd --version only" }
    })
    .to_string();
    let out = decision(&hook(&mcp));
    assert_eq!(out["permissionDecision"], "ask");
    assert!(out["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("detect-libc@2.1.2"));
}

#[test]
fn malformed_or_foreign_input_fails_open() {
    for payload in [
        "",
        "{",
        "null",
        r#"{"tool_name":"Read","tool_input":{"file_path":"package.json"}}"#,
    ] {
        assert_silent(&hook(payload));
    }
}

#[test]
fn ci_allows_lockfile_installs() {
    let output = Command::cargo_bin("fnpm")
        .unwrap()
        .args(["hook", "claude-code"])
        .env("CI", "true")
        .env_remove("FNPM_CLAUDE_HOOK")
        .write_stdin(bash("npm ci"))
        .output()
        .unwrap();
    assert_silent(&output);
    // Without CI the same command is denied.
    assert_eq!(
        decision(&hook(&bash("npm ci")))["permissionDecision"],
        "deny"
    );
}

#[test]
fn env_var_disables_the_hook() {
    let output = Command::cargo_bin("fnpm")
        .unwrap()
        .args(["hook", "claude-code"])
        .env_remove("CI")
        .env("FNPM_CLAUDE_HOOK", "off")
        .write_stdin(bash("npm install lodash"))
        .output()
        .unwrap();
    assert_silent(&output);
}

#[test]
fn hook_command_is_hidden_from_help() {
    let output = Command::cargo_bin("fnpm")
        .unwrap()
        .arg("--help")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("claude-code"));
}
