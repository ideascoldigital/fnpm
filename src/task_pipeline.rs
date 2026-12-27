//! Which other tasks a task waits for, beyond the same script in the
//! packages it depends on: `test` in `web` after `build` in `ui` and `utils`.
//!
//! The rules come from `--with-deps <script>` and, when the repository
//! already has them, from the `dependsOn` of `turbo.json` and `nx.json` (plus
//! per-package `turbo.json`, `project.json` and the `nx` field of
//! `package.json`). Those files are read, never written, and only
//! `dependsOn` is used: scripts stay in `package.json`, so a repository can
//! drop fnpm, Turborepo or Nx without rewriting anything.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::workspace::{glob_segment, Workspace};

/// One `dependsOn` entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dep {
    /// `^build`: that script in every workspace package this one depends on.
    Upstream(String),
    /// `build`: that script in the same package.
    Same(String),
    /// `pkg#build` (Turborepo) or `{ "projects": ["pkg"] }` (Nx).
    Package(String, String),
}

/// The task dependency rules of a workspace.
#[derive(Debug, Default)]
pub struct Pipeline {
    /// Where the rules came from: `turbo.json`, `nx.json`, `--with-deps`...
    pub sources: Vec<String>,
    /// By script name (Nx `targetDefaults` keys may be globs).
    root: Vec<(String, BTreeSet<Dep>)>,
    /// By package and script; replaces the root rule for that task.
    per_package: BTreeMap<(String, String), BTreeSet<Dep>>,
    /// Added by `--with-deps`, on top of any rule.
    extra: BTreeMap<String, BTreeSet<Dep>>,
}

impl Pipeline {
    pub fn is_empty(&self) -> bool {
        self.root.is_empty() && self.per_package.is_empty() && self.extra.is_empty()
    }

    /// What the task `script` in `package` waits for.
    pub fn deps(&self, package: &str, script: &str) -> BTreeSet<Dep> {
        let mut deps = match self
            .per_package
            .get(&(package.to_string(), script.to_string()))
        {
            Some(deps) => deps.clone(),
            None => self
                .root
                .iter()
                .find(|(pattern, _)| pattern == script)
                .or_else(|| {
                    self.root
                        .iter()
                        .find(|(pattern, _)| pattern.contains('*') && glob_segment(pattern, script))
                })
                .map(|(_, deps)| deps.clone())
                .unwrap_or_default(),
        };
        if let Some(extra) = self.extra.get(script) {
            deps.extend(extra.iter().cloned());
        }
        deps
    }

    /// `--with-deps <scripts>` on `requested`: before it, and before each
    /// other, those scripts run in the packages it depends on.
    pub fn add_with_deps(&mut self, requested: &str, scripts: &[String]) {
        if scripts.is_empty() {
            return;
        }
        for script in scripts {
            let upstream = Dep::Upstream(script.clone());
            self.extra
                .entry(requested.to_string())
                .or_default()
                .insert(upstream.clone());
            self.extra
                .entry(script.clone())
                .or_default()
                .insert(upstream);
        }
        self.sources.push("--with-deps".to_string());
    }

    /// The rules in `turbo.json` / `nx.json`, if the repository has them.
    /// Problems are warnings: a file fnpm cannot read never stops a run.
    pub fn load(ws: &Workspace) -> (Self, Vec<String>) {
        let mut pipeline = Self::default();
        let mut warnings = Vec::new();
        pipeline.load_turbo(ws, &mut warnings);
        pipeline.load_nx(ws, &mut warnings);
        (pipeline, warnings)
    }

    fn add_root(&mut self, script: &str, deps: BTreeSet<Dep>) {
        match self.root.iter_mut().find(|(s, _)| s == script) {
            Some((_, existing)) => existing.extend(deps),
            None => self.root.push((script.to_string(), deps)),
        }
    }

    fn add_package(&mut self, package: &str, script: &str, deps: BTreeSet<Dep>) {
        self.per_package
            .entry((package.to_string(), script.to_string()))
            .or_default()
            .extend(deps);
    }

    fn load_turbo(&mut self, ws: &Workspace, warnings: &mut Vec<String>) {
        let mut found = false;
        if let Some(config) = read_jsonc(&ws.root.join("turbo.json"), warnings) {
            found = true;
            for (key, task) in turbo_tasks(&config) {
                let deps = turbo_deps(task, warnings);
                match key.split_once('#') {
                    Some(("//", _)) => warnings.push(format!(
                        "turbo.json: root task {key:?} ignored (fnpm runs workspace packages' scripts)"
                    )),
                    Some((package, script)) => self.add_package(package, script, deps),
                    None => self.add_root(key, deps),
                }
            }
        }
        for pkg in &ws.packages {
            if pkg.dir == ws.root {
                continue;
            }
            let Some(config) = read_jsonc(&pkg.dir.join("turbo.json"), warnings) else {
                continue;
            };
            found = true;
            for (script, task) in turbo_tasks(&config) {
                if !script.contains('#') {
                    let deps = turbo_deps(task, warnings);
                    self.add_package(&pkg.name, script, deps);
                }
            }
        }
        if found {
            self.sources.push("turbo.json".to_string());
        }
    }

    fn load_nx(&mut self, ws: &Workspace, warnings: &mut Vec<String>) {
        // Nx project names can differ from package names (project.json).
        let mut projects: BTreeMap<String, String> = BTreeMap::new();
        let mut targets: Vec<(String, Value)> = Vec::new();
        for pkg in &ws.packages {
            projects.insert(pkg.name.clone(), pkg.name.clone());
            if let Some(project) = read_jsonc(&pkg.dir.join("project.json"), warnings) {
                if let Some(name) = project.get("name").and_then(Value::as_str) {
                    projects.insert(name.to_string(), pkg.name.clone());
                }
                if let Some(t) = project.get("targets") {
                    targets.push((pkg.name.clone(), t.clone()));
                }
            }
            if let Some(manifest) = read_jsonc(&pkg.dir.join("package.json"), warnings) {
                if let Some(t) = manifest.get("nx").and_then(|nx| nx.get("targets")) {
                    targets.push((pkg.name.clone(), t.clone()));
                }
            }
        }

        let mut found = false;
        if let Some(config) = read_jsonc(&ws.root.join("nx.json"), warnings) {
            found = true;
            if let Some(defaults) = config.get("targetDefaults").and_then(Value::as_object) {
                for (script, target) in defaults {
                    let deps = nx_deps(target, &projects, ws);
                    self.add_root(script, deps);
                }
            }
        }
        for (package, targets) in targets {
            let Some(targets) = targets.as_object() else {
                continue;
            };
            for (script, target) in targets {
                if target.get("dependsOn").is_some() {
                    let deps = nx_deps(target, &projects, ws);
                    self.add_package(&package, script, deps);
                    found = true;
                }
            }
        }
        if found {
            self.sources.push("nx.json".to_string());
        }
    }
}

/// `tasks` (Turborepo 2) or `pipeline` (Turborepo 1).
fn turbo_tasks(config: &Value) -> Vec<(&str, &Value)> {
    config
        .get("tasks")
        .or_else(|| config.get("pipeline"))
        .and_then(Value::as_object)
        .map(|tasks| tasks.iter().map(|(k, v)| (k.as_str(), v)).collect())
        .unwrap_or_default()
}

fn turbo_deps(task: &Value, warnings: &mut Vec<String>) -> BTreeSet<Dep> {
    let mut deps = BTreeSet::new();
    let entries = task.get("dependsOn").and_then(Value::as_array);
    for entry in entries.into_iter().flatten().filter_map(Value::as_str) {
        if let Some(script) = entry.strip_prefix('^') {
            deps.insert(Dep::Upstream(script.to_string()));
        } else if entry.starts_with('$') {
            // Turborepo 1 environment dependencies: inputs, not tasks.
        } else if let Some((package, script)) = entry.split_once('#') {
            if package == "//" {
                warnings.push(format!("turbo.json: root task {entry:?} ignored"));
            } else {
                deps.insert(Dep::Package(package.to_string(), script.to_string()));
            }
        } else {
            deps.insert(Dep::Same(entry.to_string()));
        }
    }
    deps
}

fn nx_deps(target: &Value, projects: &BTreeMap<String, String>, ws: &Workspace) -> BTreeSet<Dep> {
    let mut deps = BTreeSet::new();
    let entries = target.get("dependsOn").and_then(Value::as_array);
    for entry in entries.into_iter().flatten() {
        if let Some(entry) = entry.as_str() {
            match entry.strip_prefix('^') {
                Some(script) => deps.insert(Dep::Upstream(script.to_string())),
                None => deps.insert(Dep::Same(entry.to_string())),
            };
            continue;
        }
        let Some(script) = entry.get("target").and_then(Value::as_str) else {
            continue;
        };
        let upstream = entry.get("dependencies").and_then(Value::as_bool) == Some(true)
            || entry.get("projects").and_then(Value::as_str) == Some("dependencies");
        if upstream {
            deps.insert(Dep::Upstream(script.to_string()));
            continue;
        }
        let names: Vec<&str> = match entry.get("projects") {
            None => vec!["self"],
            Some(Value::String(p)) => vec![p.as_str()],
            Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
            Some(_) => Vec::new(),
        };
        for name in names {
            if name == "self" {
                deps.insert(Dep::Same(script.to_string()));
            } else if name.contains('*') {
                for (project, package) in projects {
                    if glob_segment(name, project) && ws.get(package).is_some() {
                        deps.insert(Dep::Package(package.clone(), script.to_string()));
                    }
                }
            } else if let Some(package) = projects.get(name) {
                deps.insert(Dep::Package(package.clone(), script.to_string()));
            }
        }
    }
    deps
}

/// Parse a JSON file that may have comments and trailing commas, as
/// `turbo.json` and Nx files may. A missing file is `None`; an unreadable
/// one is a warning and `None`.
fn read_jsonc(path: &Path, warnings: &mut Vec<String>) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    match serde_json::from_str(&strip_jsonc(&text)) {
        Ok(value) => Some(value),
        Err(e) => {
            warnings.push(format!("{} ignored: {e}", path.display()));
            None
        }
    }
}

/// Remove `//` and `/* */` comments and trailing commas outside strings.
pub fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 1;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match (c, chars.get(i + 1)) {
            ('"', _) => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
            }
            (',', _) => {
                // Drop a comma followed (after blanks and comments) by `}` or `]`.
                if !matches!(next_significant(&chars, i + 1), Some('}' | ']')) {
                    out.push(',');
                }
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The first character at or after `i` that is not blank or in a comment.
fn next_significant(chars: &[char], mut i: usize) -> Option<char> {
    while i < chars.len() {
        match (chars[i], chars.get(i + 1)) {
            (c, _) if c.is_whitespace() => i += 1,
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    i += 1;
                }
                i += 2;
            }
            (c, _) => return Some(c),
        }
    }
    None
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

    fn workspace(files: &[(&str, &str)]) -> (TempDir, Workspace) {
        let dir = TempDir::new().unwrap();
        write(dir.path(), "package.json", r#"{"workspaces":["*"]}"#);
        write(dir.path(), "web/package.json", r#"{"name":"web"}"#);
        write(dir.path(), "ui/package.json", r#"{"name":"ui"}"#);
        for (rel, content) in files {
            write(dir.path(), rel, content);
        }
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        (dir, ws)
    }

    fn up(s: &str) -> Dep {
        Dep::Upstream(s.into())
    }

    #[test]
    fn jsonc_comments_and_trailing_commas() {
        let text = r#"{
            // a comment with "quotes"
            "a": "http://x/*y*/", /* block */
            "b": [1, 2, ],
            "c": { "d": "e", // trailing
            },
        }"#;
        let value: Value = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(value["a"], "http://x/*y*/");
        assert_eq!(value["b"], serde_json::json!([1, 2]));
        assert_eq!(value["c"]["d"], "e");
        assert_eq!(strip_jsonc(r#"{"s": "a\"//b"}"#), r#"{"s": "a\"//b"}"#);
    }

    #[test]
    fn turbo_tasks_and_package_overrides() {
        let (_dir, ws) = workspace(&[
            (
                "turbo.json",
                r#"{
                  // Turborepo 2
                  "tasks": {
                    "build": { "dependsOn": ["^build"], "outputs": ["dist/**"] },
                    "test": { "dependsOn": ["build", "$CI"] },
                    "web#deploy": { "dependsOn": ["ui#build", "//#check"] },
                    "//#check": {},
                  }
                }"#,
            ),
            (
                "ui/turbo.json",
                r#"{ "extends": ["//"], "tasks": { "test": { "dependsOn": ["^lint"] } } }"#,
            ),
        ]);
        let (p, warnings) = Pipeline::load(&ws);
        assert_eq!(p.sources, vec!["turbo.json"]);
        assert_eq!(p.deps("web", "build"), [up("build")].into());
        assert_eq!(p.deps("web", "test"), [Dep::Same("build".into())].into());
        assert_eq!(p.deps("ui", "test"), [up("lint")].into(), "package wins");
        assert_eq!(
            p.deps("web", "deploy"),
            [Dep::Package("ui".into(), "build".into())].into()
        );
        assert!(p.deps("web", "lint").is_empty());
        assert_eq!(warnings.len(), 2, "{warnings:?}");
    }

    #[test]
    fn turbo_v1_pipeline() {
        let (_dir, ws) = workspace(&[(
            "turbo.json",
            r#"{"pipeline": {"build": {"dependsOn": ["^build"]}}}"#,
        )]);
        let (p, _) = Pipeline::load(&ws);
        assert_eq!(p.deps("ui", "build"), [up("build")].into());
    }

    #[test]
    fn nx_target_defaults_and_project_targets() {
        let (_dir, ws) = workspace(&[
            (
                "nx.json",
                r#"{"targetDefaults": {
                    "build": { "dependsOn": ["^build"], "cache": true },
                    "e2e": { "dependsOn": [{ "target": "build", "projects": ["ui-lib"] }, { "target": "serve" }] },
                    "test*": { "dependsOn": [{ "target": "build", "dependencies": true }] },
                    "lint": { "dependsOn": [{ "target": "build", "projects": "dependencies" }] }
                }}"#,
            ),
            ("ui/project.json", r#"{"name": "ui-lib", "targets": {}}"#),
            (
                "web/package.json",
                r#"{"name":"web","nx":{"targets":{"build":{"dependsOn":["codegen","^build"]}}}}"#,
            ),
        ]);
        let (p, _) = Pipeline::load(&ws);
        assert_eq!(p.sources, vec!["nx.json"]);
        assert_eq!(p.deps("ui", "build"), [up("build")].into());
        assert_eq!(
            p.deps("web", "build"),
            [up("build"), Dep::Same("codegen".into())].into()
        );
        assert_eq!(
            p.deps("web", "e2e"),
            [
                Dep::Package("ui".into(), "build".into()),
                Dep::Same("serve".into())
            ]
            .into()
        );
        assert_eq!(p.deps("web", "test:unit"), [up("build")].into(), "glob key");
        assert_eq!(p.deps("web", "lint"), [up("build")].into());
    }

    #[test]
    fn with_deps_adds_on_top_and_orders_itself() {
        let (_dir, ws) = workspace(&[]);
        let (mut p, _) = Pipeline::load(&ws);
        assert!(p.is_empty());
        p.add_with_deps("test", &["build".into(), "codegen".into()]);
        assert_eq!(p.deps("web", "test"), [up("build"), up("codegen")].into());
        assert_eq!(p.deps("web", "build"), [up("build")].into());
        assert_eq!(p.sources, vec!["--with-deps"]);
    }

    #[test]
    fn broken_files_are_warnings() {
        let (_dir, ws) = workspace(&[("turbo.json", "{ nope")]);
        let (p, warnings) = Pipeline::load(&ws);
        assert!(p.is_empty());
        assert!(warnings[0].contains("turbo.json ignored"), "{warnings:?}");
    }
}
