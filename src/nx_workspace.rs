//! Nx "integrated" workspaces: a root `nx.json`, one root `package.json`
//! without `workspaces`, and projects declared by `project.json` files.
//!
//! The project graph is read from what the repository already has, like Nx
//! builds it, without running Nx:
//!
//! - a project is a directory with a `project.json` (its `name`, else the
//!   `name` of its `package.json`, else its path)
//! - an edge A → B comes from A's source importing B: through a
//!   `compilerOptions.paths` alias of the root `tsconfig.base.json` (or
//!   `tsconfig.json`), a relative path into B's directory, or B's
//!   `package.json` name; from a workspace package named in A's
//!   `package.json`; and from A's `implicitDependencies` (`"*"` and
//!   `"!name"` included)
//! - the third-party packages a project imports, when the root (or its own)
//!   `package.json` declares them, are its external dependencies: what
//!   `fnpm scan --filter` audits for it
//!
//! Targets inferred by Nx plugins are not in `project.json`, so `fnpm run`
//! asks the workspace's own Nx for the full list (`nx graph --file`) and runs
//! each task with `nx run <project>:<target> --excludeTaskDependencies`,
//! in fnpm's order.

use anyhow::{anyhow, bail, Context, Result};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{walk, Visit};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::task_pipeline::strip_jsonc;

pub const PROJECT_FILE: &str = "project.json";

/// Files whose imports make edges.
const SOURCE_EXTENSIONS: [&str; 8] = ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

/// Dependency sections of a `package.json`.
const SECTIONS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];

/// Is `dir` the root of an Nx workspace?
pub fn is_root(dir: &Path) -> bool {
    dir.join("nx.json").is_file()
}

/// Read a JSON file that may have comments; `None` when it is missing.
pub fn read_jsonc(path: &Path) -> Result<Option<Value>> {
    let Ok(text) = fs::read_to_string(path) else {
        return Ok(None);
    };
    serde_json::from_str(&strip_jsonc(&text))
        .map(Some)
        .with_context(|| format!("cannot parse {}", path.display()))
}

/// Root-relative files under `root` that git tracks or would track
/// (ignored files left out), or `None` outside a git repository.
fn git_files(root: &Path, pathspecs: &[&str]) -> Option<Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
        ])
        .args(pathspecs)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&output.stdout)
            .split('\0')
            .filter(|f| !f.is_empty())
            // A deleted file is still in the index until it is staged.
            .filter(|f| root.join(f).is_file())
            .map(str::to_string)
            .collect(),
    )
}

/// Hidden directories and `node_modules` never hold projects or sources.
fn skipped(segment: &str) -> bool {
    segment.starts_with('.') || segment == "node_modules"
}

/// Every file under `root` (relative, `/`-separated) when git cannot list
/// them, without hidden directories and `node_modules`.
fn walk_files(root: &Path, rel: &mut Vec<String>, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(rel.iter().fold(root.to_path_buf(), |d, s| d.join(s))) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && !skipped(&name) {
            rel.push(name);
            walk_files(root, rel, out);
            rel.pop();
        } else if kind.is_file() {
            let mut path = rel.clone();
            path.push(name);
            out.push(path.join("/"));
        }
    }
}

fn workspace_files(root: &Path, pathspecs: &[&str]) -> Vec<String> {
    match git_files(root, pathspecs) {
        Some(files) => files,
        None => {
            let mut out = Vec::new();
            walk_files(root, &mut Vec::new(), &mut out);
            out
        }
    }
}

/// The directories with a `project.json`, as root-relative segments
/// (empty for a project at the root), sorted.
pub fn project_dirs(root: &Path) -> Vec<Vec<String>> {
    let files = workspace_files(root, &[":(glob)**/project.json"]);
    let mut dirs = BTreeSet::new();
    for file in files {
        let segs: Vec<String> = file.split('/').map(str::to_string).collect();
        let Some((last, dir)) = segs.split_last() else {
            continue;
        };
        if last == PROJECT_FILE && !dir.iter().any(|s| skipped(s)) {
            dirs.insert(dir.to_vec());
        }
    }
    dirs.into_iter().collect()
}

/// What `project.json` says about a project.
#[derive(Debug, Default)]
pub struct ProjectFile {
    pub name: Option<String>,
    pub targets: Vec<String>,
}

pub fn read_project(dir: &Path) -> Result<Option<ProjectFile>> {
    let Some(project) = read_jsonc(&dir.join(PROJECT_FILE))? else {
        return Ok(None);
    };
    Ok(Some(ProjectFile {
        name: project
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string),
        targets: project
            .get("targets")
            .and_then(Value::as_object)
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default(),
    }))
}

/// How a task of an Nx project is run (and shown).
pub fn task_command(project: &str, target: &str) -> String {
    format!("nx run {project}:{target}")
}

/// One project, as the edge resolution needs it.
pub struct Project<'a> {
    pub name: &'a str,
    /// Root-relative, `/`-separated; `.` for the root.
    pub path: &'a str,
    pub dir: &'a Path,
}

/// What a project depends on.
#[derive(Debug, Default, PartialEq)]
pub struct Edges {
    /// Other projects, sorted.
    pub projects: Vec<String>,
    /// Third-party packages it imports or declares, sorted.
    pub external: Vec<String>,
}

/// The edges of every project (same order as `projects`).
pub fn resolve_edges(root: &Path, projects: &[Project]) -> Vec<Edges> {
    let resolver = Resolver::new(root, projects);
    let mut files: Vec<Vec<String>> = vec![Vec::new(); projects.len()];
    let patterns: Vec<String> = SOURCE_EXTENSIONS
        .iter()
        .map(|ext| format!(":(glob)**/*.{ext}"))
        .collect();
    let pathspecs: Vec<&str> = patterns.iter().map(String::as_str).collect();
    for file in workspace_files(root, &pathspecs) {
        let segs: Vec<&str> = file.split('/').collect();
        if segs.iter().any(|s| skipped(s)) || !has_source_extension(&file) {
            continue;
        }
        if let Some(i) = resolver.owner(&file) {
            files[i].push(file);
        }
    }

    let mut out = Vec::with_capacity(projects.len());
    for (i, project) in projects.iter().enumerate() {
        let mut internal = BTreeSet::new();
        let mut external = BTreeSet::new();
        let manifest = read_jsonc(&project.dir.join("package.json")).ok().flatten();
        let own_declared = declared(manifest.as_ref());
        for name in &own_declared {
            match resolver.by_package_name.get(name) {
                Some(&j) => {
                    internal.insert(j);
                }
                None => {
                    external.insert(name.clone());
                }
            }
        }
        for file in &files[i] {
            let Ok(text) = fs::read_to_string(root.join(file)) else {
                continue;
            };
            for specifier in imports(&text, file) {
                match resolver.resolve(file, &specifier) {
                    Some(Resolved::Project(j)) => {
                        internal.insert(j);
                    }
                    // Builtins and undeclared names are not installed packages.
                    Some(Resolved::Package(name))
                        if resolver.root_declared.contains(&name)
                            || own_declared.contains(&name) =>
                    {
                        external.insert(name);
                    }
                    _ => {}
                }
            }
        }
        internal.remove(&i);
        let mut names: BTreeSet<String> = internal
            .into_iter()
            .map(|j| projects[j].name.to_string())
            .collect();
        apply_implicit(project, projects, &mut names);
        out.push(Edges {
            projects: names.into_iter().collect(),
            external: external.into_iter().collect(),
        });
    }
    out
}

/// `implicitDependencies`: names (globs allowed), `"*"` for every project,
/// `"!name"` to drop an edge the sources made.
fn apply_implicit(project: &Project, projects: &[Project], names: &mut BTreeSet<String>) {
    let Ok(Some(file)) = read_jsonc(&project.dir.join(PROJECT_FILE)) else {
        return;
    };
    let Some(list) = file.get("implicitDependencies").and_then(Value::as_array) else {
        return;
    };
    for entry in list.iter().filter_map(Value::as_str) {
        let (remove, pattern) = match entry.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        for other in projects {
            if other.name == project.name || !crate::workspace::glob_segment(pattern, other.name) {
                continue;
            }
            if remove {
                names.remove(other.name);
            } else {
                names.insert(other.name.to_string());
            }
        }
    }
}

fn has_source_extension(file: &str) -> bool {
    file.rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.ends_with(".d") && SOURCE_EXTENSIONS.contains(&ext))
}

/// Package names a manifest declares, in any dependency section.
fn declared(manifest: Option<&Value>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Some(manifest) = manifest else {
        return names;
    };
    for section in SECTIONS {
        if let Some(deps) = manifest.get(section).and_then(Value::as_object) {
            for (name, spec) in deps {
                if !spec.as_str().is_some_and(|s| s.starts_with("npm:")) {
                    names.insert(name.clone());
                }
            }
        }
    }
    names
}

/// The package a bare specifier names: `@scope/name/sub` → `@scope/name`.
fn package_of(specifier: &str) -> Option<String> {
    let mut parts = specifier.split('/');
    let first = parts.next()?;
    if first.is_empty() || first.starts_with('.') || first.contains(':') {
        return None;
    }
    if first.starts_with('@') {
        let second = parts.next().filter(|s| !s.is_empty())?;
        Some(format!("{first}/{second}"))
    } else {
        Some(first.to_string())
    }
}

enum Resolved {
    Project(usize),
    Package(String),
}

struct Resolver {
    /// Project directories as segments, by index (empty for the root).
    dirs: Vec<Vec<String>>,
    /// `paths` aliases: (pattern, targets), targets root-relative.
    aliases: Vec<(String, Vec<String>)>,
    by_package_name: BTreeMap<String, usize>,
    root_declared: BTreeSet<String>,
}

impl Resolver {
    fn new(root: &Path, projects: &[Project]) -> Self {
        let dirs = projects
            .iter()
            .map(|p| {
                p.path
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .map(str::to_string)
                    .collect()
            })
            .collect();
        let mut by_package_name = BTreeMap::new();
        for (i, p) in projects.iter().enumerate() {
            let name = read_jsonc(&p.dir.join("package.json"))
                .ok()
                .flatten()
                .and_then(|m| m.get("name").and_then(Value::as_str).map(str::to_string));
            if let Some(name) = name {
                by_package_name.insert(name, i);
            }
        }
        let root_manifest = read_jsonc(&root.join("package.json")).ok().flatten();
        Resolver {
            dirs,
            aliases: tsconfig_aliases(root),
            by_package_name,
            root_declared: declared(root_manifest.as_ref()),
        }
    }

    /// The project that contains `rel` (the deepest), other than a root
    /// project when a deeper one does.
    fn owner(&self, rel: &str) -> Option<usize> {
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        self.dirs
            .iter()
            .enumerate()
            .filter(|(_, dir)| {
                dir.len() <= segs.len() && dir.iter().zip(&segs).all(|(a, b)| a == b)
            })
            .max_by_key(|(_, dir)| dir.len())
            .map(|(i, _)| i)
    }

    fn resolve(&self, from: &str, specifier: &str) -> Option<Resolved> {
        if specifier.starts_with("./") || specifier.starts_with("../") || specifier == ".." {
            let dir = from.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let joined = normalize(&format!("{dir}/{specifier}"))?;
            return self.owner(&joined).map(Resolved::Project);
        }
        if let Some(target) = self.alias_target(specifier) {
            return self.owner(&target).map(Resolved::Project);
        }
        let package = package_of(specifier)?;
        match self.by_package_name.get(&package) {
            Some(&i) => Some(Resolved::Project(i)),
            None => Some(Resolved::Package(package)),
        }
    }

    /// The root-relative path a `paths` alias maps `specifier` to: an exact
    /// key first, else the wildcard key with the longest prefix.
    fn alias_target(&self, specifier: &str) -> Option<String> {
        if let Some((_, targets)) = self.aliases.iter().find(|(k, _)| k == specifier) {
            return targets.first().cloned();
        }
        let mut best: Option<(usize, String)> = None;
        for (key, targets) in &self.aliases {
            let Some((prefix, suffix)) = key.split_once('*') else {
                continue;
            };
            let Some(middle) = specifier
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_suffix(suffix))
            else {
                continue;
            };
            if best.as_ref().is_some_and(|(len, _)| *len >= prefix.len()) {
                continue;
            }
            if let Some(target) = targets.first() {
                best = Some((prefix.len(), target.replacen('*', middle, 1)));
            }
        }
        best.map(|(_, t)| t)
    }
}

/// `a/./b/../c` → `a/c`; `None` when it leaves the root.
fn normalize(path: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            s => out.push(s),
        }
    }
    Some(out.join("/"))
}

/// `compilerOptions.paths` of the root `tsconfig.base.json` (else
/// `tsconfig.json`), with targets made root-relative.
fn tsconfig_aliases(root: &Path) -> Vec<(String, Vec<String>)> {
    let config = ["tsconfig.base.json", "tsconfig.json"]
        .iter()
        .find_map(|f| read_jsonc(&root.join(f)).ok().flatten());
    let Some(options) = config.as_ref().and_then(|c| c.get("compilerOptions")) else {
        return Vec::new();
    };
    let base = options
        .get("baseUrl")
        .and_then(Value::as_str)
        .unwrap_or(".");
    let Some(paths) = options.get("paths").and_then(Value::as_object) else {
        return Vec::new();
    };
    paths
        .iter()
        .map(|(key, targets)| {
            let targets = targets
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .filter_map(|t| normalize(&format!("{base}/{t}")))
                        .collect()
                })
                .unwrap_or_default();
            (key.clone(), targets)
        })
        .collect()
}

/// The module specifiers a source file names: static and dynamic imports,
/// re-exports, `require("...")` and TypeScript `import x = require("...")`.
/// A file the parser gives up on yields what it recovered.
pub fn imports(text: &str, path: &str) -> BTreeSet<String> {
    let allocator = Allocator::default();
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let source_type = match ext {
        "ts" | "mts" | "cts" => SourceType::ts(),
        "tsx" => SourceType::tsx(),
        "jsx" => SourceType::jsx(),
        "mjs" => SourceType::mjs(),
        "cjs" => SourceType::cjs(),
        _ => SourceType::unambiguous(),
    };
    let options = ParseOptions {
        allow_return_outside_function: true,
        ..ParseOptions::default()
    };
    let parsed = Parser::new(&allocator, text, source_type)
        .with_options(options)
        .parse();
    let mut collector = Imports::default();
    collector.visit_program(&parsed.program);
    collector.found
}

#[derive(Default)]
struct Imports {
    found: BTreeSet<String>,
}

impl Imports {
    /// `None` is a string with a lone surrogate, which names no module.
    fn add(&mut self, specifier: Option<&str>) {
        if let Some(s) = specifier {
            self.found.insert(s.to_string());
        }
    }

    fn add_expression(&mut self, expr: &Expression) {
        match expr.get_inner_expression() {
            Expression::StringLiteral(s) => {
                self.add(s.value.as_str());
            }
            Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
                if let Some(q) = t.quasis.first() {
                    if let Some(cooked) = &q.value.cooked {
                        self.add(cooked.as_str());
                    }
                }
            }
            _ => {}
        }
    }
}

impl<'a> Visit<'a> for Imports {
    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        self.add(decl.source.value.as_str());
        walk::walk_import_declaration(self, decl);
    }

    fn visit_export_from_declaration(&mut self, decl: &ExportFromDeclaration<'a>) {
        self.add(decl.source.value.as_str());
        walk::walk_export_from_declaration(self, decl);
    }

    fn visit_export_all_declaration(&mut self, decl: &ExportAllDeclaration<'a>) {
        self.add(decl.source.value.as_str());
        walk::walk_export_all_declaration(self, decl);
    }

    fn visit_import_expression(&mut self, expr: &ImportExpression<'a>) {
        self.add_expression(&expr.source);
        walk::walk_import_expression(self, expr);
    }

    fn visit_call_expression(&mut self, expr: &CallExpression<'a>) {
        let is_require = match &expr.callee {
            Expression::Identifier(id) => id.name == "require",
            // require.resolve("x") points at a module too.
            Expression::StaticMemberExpression(m) => {
                matches!(&m.object, Expression::Identifier(id) if id.name == "require")
                    && m.property.name == "resolve"
            }
            _ => false,
        };
        if is_require {
            if let Some(arg) = expr.arguments.first().and_then(|a| a.as_expression()) {
                self.add_expression(arg);
            }
        }
        walk::walk_call_expression(self, expr);
    }

    fn visit_ts_import_equals_declaration(&mut self, decl: &TSImportEqualsDeclaration<'a>) {
        if let TSModuleReference::ExternalModuleReference(ext) = &decl.module_reference {
            self.add(ext.expression.value.as_str());
        }
        walk::walk_ts_import_equals_declaration(self, decl);
    }
}

// ------------------------------------------------------------------ running

/// The workspace's own Nx: `node_modules/.bin/nx` at the root.
pub fn binary(root: &Path) -> Result<PathBuf> {
    let name = if cfg!(windows) { "nx.cmd" } else { "nx" };
    let path = root.join("node_modules").join(".bin").join(name);
    if path.is_file() {
        Ok(path)
    } else {
        bail!(
            "this Nx workspace runs its targets with Nx, which is not installed here ({} is missing): run fnpm install first",
            Path::new("node_modules").join(".bin").join(name).display()
        )
    }
}

/// Every project's targets, as the workspace's Nx resolves them (inferred
/// plugin targets included), from `nx graph --file`. The graph goes to a
/// temporary file outside the repository.
pub fn targets(root: &Path, nx: &Path) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let file = std::env::temp_dir().join(format!(
        "fnpm-nx-graph-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let output = Command::new(nx)
        .arg("graph")
        .arg(format!("--file={}", file.display()))
        .current_dir(root)
        .env("FNPM_HOOK_ACTIVE", "1")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot start {}", nx.display()))?;
    let text = fs::read_to_string(&file);
    let _ = fs::remove_file(&file);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let why = [stderr.trim(), stdout.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
            .unwrap_or("no output")
            .trim()
            .to_string();
        bail!("nx graph failed: {why}");
    }
    let text = text.map_err(|e| anyhow!("nx graph wrote no file: {e}"))?;
    parse_graph_targets(&text)
}

/// `{"graph": {"nodes": {"<project>": {"data": {"targets": {...}}}}}}`.
pub fn parse_graph_targets(text: &str) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let graph: Value = serde_json::from_str(text).context("cannot parse the Nx project graph")?;
    let nodes = graph
        .get("graph")
        .and_then(|g| g.get("nodes"))
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("the Nx project graph has no nodes"))?;
    Ok(nodes
        .iter()
        .map(|(name, node)| {
            let targets = node
                .get("data")
                .and_then(|d| d.get("targets"))
                .and_then(Value::as_object)
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();
            (name.clone(), targets)
        })
        .collect())
}

/// The arguments that run one task. fnpm orders the tasks, so Nx must not
/// run the task's dependencies again; `static` output prints the task's
/// whole log (no terminal UI, nothing kept back in a file), which fnpm
/// relays, prefixes and caches like any script's.
pub fn run_args(project: &str, target: &str) -> Vec<String> {
    vec![
        "run".to_string(),
        format!("{project}:{target}"),
        "--excludeTaskDependencies".to_string(),
        "--outputStyle=static".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[test]
    fn collects_every_kind_of_import() {
        let source = r#"
            import a from "a";
            import type { B } from "@scope/b/types";
            export { c } from "./c";
            export * from "d";
            const e = require("e");
            const f = await import("f");
            const g = import(`g`);
            import h = require("h");
            require.resolve("i");
            const dynamic = require(name);
        "#;
        let found: Vec<String> = imports(source, "x.ts").into_iter().collect();
        assert_eq!(
            found,
            vec!["./c", "@scope/b/types", "a", "d", "e", "f", "g", "h", "i"]
        );
    }

    #[test]
    fn package_names_from_specifiers() {
        assert_eq!(package_of("lodash/fp").as_deref(), Some("lodash"));
        assert_eq!(
            package_of("@nestjs/core/x").as_deref(),
            Some("@nestjs/core")
        );
        assert_eq!(package_of("node:fs"), None);
        assert_eq!(package_of("@scope"), None);
        assert_eq!(normalize("a/./b/../c").as_deref(), Some("a/c"));
        assert_eq!(normalize("../x"), None);
        assert!(has_source_extension("src/a.ts"));
        assert!(!has_source_extension("src/a.d.ts"));
        assert!(!has_source_extension("README.md"));
    }

    #[test]
    fn edges_from_aliases_relative_paths_packages_and_implicit() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write(root, "nx.json", "{}");
        write(
            root,
            "package.json",
            r#"{"name":"@acme/source","dependencies":{"express":"^4","lodash":"^4"},"devDependencies":{"jest":"^29"}}"#,
        );
        write(
            root,
            "tsconfig.base.json",
            r#"{
                // comments are allowed
                "compilerOptions": {"paths": {
                    "@acme/utils": ["libs/utils/src/index.ts"],
                    "@acme/feature/*": ["libs/features/*/src/index.ts"],
                }}
            }"#,
        );
        write(root, "apps/api/project.json", r#"{"name":"api"}"#);
        write(
            root,
            "apps/api/src/main.ts",
            "import express from 'express';\nimport { u } from '@acme/utils';\nimport { f } from '@acme/feature/auth';\nimport './local';\nimport 'node:fs';\nimport 'not-declared';",
        );
        write(root, "apps/api/src/local.ts", "export {}");
        write(
            root,
            "apps/api-e2e/project.json",
            r#"{"name":"api-e2e","implicitDependencies":["api"]}"#,
        );
        write(root, "apps/api-e2e/src/a.spec.ts", "import 'jest';");
        write(root, "libs/utils/project.json", r#"{"name":"utils"}"#);
        write(
            root,
            "libs/utils/package.json",
            r#"{"name":"@acme/utils-pkg"}"#,
        );
        write(
            root,
            "libs/utils/src/index.ts",
            "import _ from 'lodash/fp'; export const u = 1;",
        );
        write(
            root,
            "libs/features/auth/project.json",
            r#"{"name":"auth"}"#,
        );
        write(
            root,
            "libs/features/auth/src/index.ts",
            "export * from '../../../utils/src/index';\nconst x = require('@acme/utils-pkg');",
        );
        write(
            root,
            "tools/project.json",
            r#"{"name":"tools","implicitDependencies":["*","!auth"]}"#,
        );

        let dirs = project_dirs(root);
        let paths: Vec<String> = dirs.iter().map(|d| d.join("/")).collect();
        assert_eq!(
            paths,
            vec![
                "apps/api",
                "apps/api-e2e",
                "libs/features/auth",
                "libs/utils",
                "tools"
            ]
        );
        let names = ["api", "api-e2e", "auth", "utils", "tools"];
        let full: Vec<PathBuf> = paths.iter().map(|p| root.join(p)).collect();
        let projects: Vec<Project> = names
            .iter()
            .zip(&paths)
            .zip(&full)
            .map(|((name, path), dir)| Project { name, path, dir })
            .collect();
        let edges = resolve_edges(root, &projects);
        assert_eq!(edges[0].projects, vec!["auth", "utils"]);
        assert_eq!(edges[0].external, vec!["express"]);
        assert_eq!(edges[1].projects, vec!["api"]);
        assert_eq!(edges[1].external, vec!["jest"]);
        assert_eq!(edges[2].projects, vec!["utils"]);
        assert!(edges[3].projects.is_empty());
        assert_eq!(edges[3].external, vec!["lodash"]);
        assert_eq!(edges[4].projects, vec!["api", "api-e2e", "utils"]);
    }

    #[test]
    fn reads_targets_from_an_nx_graph_file() {
        let text = r#"{"graph":{"nodes":{
            "api":{"name":"api","type":"app","data":{"root":"apps/api","targets":{"build":{},"serve":{}}}},
            "utils":{"name":"utils","type":"lib","data":{"root":"libs/utils"}}
        },"dependencies":{}}}"#;
        let targets = parse_graph_targets(text).unwrap();
        assert_eq!(
            targets["api"].iter().collect::<Vec<_>>(),
            vec!["build", "serve"]
        );
        assert!(targets["utils"].is_empty());
        assert!(parse_graph_targets("{}").is_err());
        assert_eq!(
            run_args("api", "build"),
            vec![
                "run",
                "api:build",
                "--excludeTaskDependencies",
                "--outputStyle=static"
            ]
        );
    }
}
