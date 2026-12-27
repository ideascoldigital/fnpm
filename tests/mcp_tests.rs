//! `fnpm mcp` end to end over stdio. No network: allow/list touch only the
//! config, and the install is refused by the supply-chain gate before any
//! package manager runs.

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use tempfile::TempDir;

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn start(dir: &TempDir) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fnpm"))
            .arg("mcp")
            .current_dir(dir.path())
            .env("FNPM_TEST_MODE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fnpm mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("not a JSON-RPC line ({e}): {line:?}"));
        assert_eq!(reply["id"], id, "reply to the wrong request: {reply}");
        reply
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let reply = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        assert!(reply.get("error").is_none(), "protocol error: {reply}");
        reply["result"].clone()
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn project(package_json: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("package.json"), package_json).unwrap();
    fs::create_dir_all(dir.path().join(".fnpm")).unwrap();
    fs::write(
        dir.path().join(".fnpm/config.json"),
        r#"{"package_manager":"npm","global_cache_path":"/tmp/fnpm-test-cache"}"#,
    )
    .unwrap();
    dir
}

#[test]
fn handshake_list_allow_and_blocked_install() {
    let dir = project(
        r#"{"name":"t","version":"1.0.0","dependencies":{"evil":"git+https://example.com/evil.git"}}"#,
    );
    let mut client = McpClient::start(&dir);

    let init = client.request(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" }
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "fnpm");
    client.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    let tools = client.request("tools/list", json!({}));
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for expected in ["audit_package", "add_package", "install", "allow_package"] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}");
    }

    // allow_package writes the reviewed exception to the project's config.
    let allowed = client.call(
        "allow_package",
        json!({ "package": "detect-libc@2.1.2", "reason": "fixed ldd --version call" }),
    );
    assert_eq!(allowed["isError"], false, "{allowed}");
    assert_eq!(allowed["structuredContent"]["added"]["version"], "2.1.2");
    let config: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join(".fnpm/config.json")).unwrap())
            .unwrap();
    assert_eq!(config["allow"][0]["package"], "detect-libc");
    assert_eq!(config["allow"][0]["reason"], "fixed ldd --version call");

    let listed = client.call("list_allowed", json!({}));
    assert_eq!(
        listed["structuredContent"]["allow"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // A policy block is a normal result that explains itself.
    let install = client.call("install", json!({}));
    assert_eq!(install["isError"], false, "{install}");
    let report = &install["structuredContent"];
    assert_eq!(report["decision"], "blocked");
    assert!(report["reason"]
        .as_str()
        .unwrap()
        .contains("block_exotic_subdeps"));
    assert!(!dir.path().join("node_modules").exists());
}

#[test]
fn bad_arguments_are_protocol_errors() {
    let dir = project(r#"{"name":"t","version":"1.0.0"}"#);
    let mut client = McpClient::start(&dir);
    let reply = client.request(
        "tools/call",
        json!({ "name": "add_package", "arguments": { "packages": ["--no-audit"] } }),
    );
    assert_eq!(reply["error"]["code"], -32602);

    let reply = client.request("nonexistent/method", json!({}));
    assert_eq!(reply["error"]["code"], -32601);
}

#[test]
fn cwd_argument_targets_another_project() {
    let server_dir = project(r#"{"name":"server","version":"1.0.0"}"#);
    let other = project(r#"{"name":"other","version":"1.0.0"}"#);
    let mut client = McpClient::start(&server_dir);

    let result = client.call(
        "allow_package",
        json!({
            "package": "@scope/pkg@1.0.0",
            "reason": "reviewed",
            "cwd": other.path().to_string_lossy()
        }),
    );
    assert_eq!(result["isError"], false, "{result}");
    let other_config = fs::read_to_string(other.path().join(".fnpm/config.json")).unwrap();
    assert!(other_config.contains("@scope/pkg"));
    let server_config = fs::read_to_string(server_dir.path().join(".fnpm/config.json")).unwrap();
    assert!(!server_config.contains("@scope/pkg"));
}

#[test]
fn adapt_package_generates_the_layer_and_says_what_to_review() {
    let dir = project(r#"{"name":"t","version":"1.0.0"}"#);
    fs::write(dir.path().join("tsconfig.json"), "{}").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/api.ts"),
        "import axios from 'axios';\nexport const f = () => axios.get('/x');\n",
    )
    .unwrap();
    let mut client = McpClient::start(&dir);

    let result = client.call("adapt_package", json!({ "package": "axios" }));
    assert_eq!(result["isError"], false, "{result}");
    let doc = &result["structuredContent"];
    assert_eq!(doc["command"], "adapt");
    assert_eq!(doc["usage"]["default_members"], json!(["get"]));
    let port = doc["generated"]["port"].as_str().unwrap();
    assert!(dir.path().join(port).exists());
    let steps = doc["next_steps"].as_array().unwrap();
    assert!(steps.iter().any(|s| s.as_str().unwrap().contains("domain")));

    // A second run must not overwrite what the agent may already have edited.
    let again = client.call("adapt_package", json!({ "package": "axios" }));
    assert_eq!(again["isError"], true, "{again}");
    assert_eq!(again["structuredContent"]["ok"], false);
}

fn npm_available() -> bool {
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    Command::new(npm)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A two-package npm workspace: `app` depends on `lib`; `app`'s test fails.
fn workspace() -> TempDir {
    let dir = project(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    let write = |rel: &str, body: Value| {
        let path = dir.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body.to_string()).unwrap();
    };
    write(
        "packages/lib/package.json",
        json!({"name": "lib", "version": "1.0.0", "scripts": {
            "build": "node -e \"require('fs').writeFileSync('out.txt', 'lib')\"",
            "test": "node -e \"\""
        }}),
    );
    write(
        "packages/app/package.json",
        json!({"name": "app", "version": "1.0.0", "dependencies": {"lib": "1.0.0"}, "scripts": {
            "build": "node -e \"require('fs').readFileSync('../lib/out.txt')\"",
            "test": "node -e \"console.log('running app tests'); console.error('expected 2, got 3'); process.exit(3)\""
        }}),
    );
    dir
}

#[test]
fn workspace_graph_and_run_script_over_stdio() {
    if !npm_available() {
        eprintln!("npm not found; skipping");
        return;
    }
    let dir = workspace();
    let mut client = McpClient::start(&dir);
    client.request("initialize", json!({ "protocolVersion": "2025-06-18" }));

    let graph = client.call("workspace_graph", json!({}));
    assert_eq!(graph["isError"], false, "{graph}");
    let report = &graph["structuredContent"];
    assert_eq!(report["command"], "graph");
    assert_eq!(report["order"], json!(["lib", "app"]));

    // The plan, then the real run: lib builds before app reads its output.
    let plan = client.call("run_script", json!({ "script": "build", "dry_run": true }));
    assert_eq!(plan["structuredContent"]["dry_run"], true, "{plan}");
    assert!(!dir.path().join("packages/lib/out.txt").exists());
    let built = client.call("run_script", json!({ "script": "build" }));
    assert_eq!(built["isError"], false, "{built}");
    assert_eq!(built["structuredContent"]["summary"]["success"], 2);
    assert!(dir.path().join("packages/lib/out.txt").exists());

    // A failing task: tool error, and its output is in the report.
    let tested = client.call("run_script", json!({ "script": "test", "filter": ["app"] }));
    assert_eq!(tested["isError"], true, "{tested}");
    let tasks = tested["structuredContent"]["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0]["status"], "failed");
    assert_eq!(tasks[0]["exit_code"], 3);
    let tail: Vec<&str> = tasks[0]["output_tail"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(tail.contains(&"expected 2, got 3"), "{tail:?}");
}
