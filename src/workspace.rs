//! Monorepo workspaces: discovery, the package graph and `--filter` selectors.
//!
//! fnpm reads the layout the repository already declares and adds nothing to
//! it, so there is no fnpm-specific file to migrate when fnpm is upgraded:
//!
//! - `packages` in `pnpm-workspace.yaml` (pnpm)
//! - `workspaces` in the root `package.json` (npm, yarn, bun): an array, or
//!   `{ "packages": [...] }` (yarn classic)
//! - `workspace` in the root `deno.json` (deno): an array, or `{ "members": [...] }`
//! - a root `nx.json` without any of those (an Nx "integrated" workspace):
//!   every directory with a `project.json` is a member (see `nx_workspace`)
//!
//! Every member's `scripts` (or deno `tasks`, or Nx targets) are its tasks.
//! An edge A → B means A depends on B: B is a workspace package named in any
//! of A's dependency sections (in an Nx workspace, also one A's source
//! imports, or one of its `implicitDependencies`). See `docs/MONOREPO.md`.

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::affected::{self, Changes};
use crate::nx_workspace;

/// Dependency sections that create an edge between two workspace packages.
const DEPENDENCY_SECTIONS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];

/// Directories a wildcard never descends into.
const SKIPPED_DIRS: [&str; 1] = ["node_modules"];

/// Where the workspace layout was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspaceSource {
    PnpmWorkspace,
    PackageJson,
    DenoJson,
    NxJson,
}

impl WorkspaceSource {
    pub fn file_name(self) -> &'static str {
        match self {
            WorkspaceSource::PnpmWorkspace => "pnpm-workspace.yaml",
            WorkspaceSource::PackageJson => "package.json",
            WorkspaceSource::DenoJson => "deno.json",
            WorkspaceSource::NxJson => "nx.json",
        }
    }
}

/// One member of the workspace.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspacePackage {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Directory relative to the workspace root, `/`-separated (`.` for the root).
    pub path: String,
    /// Absolute directory.
    #[serde(skip)]
    pub dir: PathBuf,
    pub scripts: BTreeMap<String, String>,
    /// Workspace packages this one depends on, by name, sorted.
    pub dependencies: Vec<String>,
    /// Nx workspaces only: the third-party packages its source imports (or
    /// its own `package.json` declares), sorted. They are installed at the
    /// root, and `fnpm scan --filter` audits them for this project.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub external_dependencies: Vec<String>,
}

#[derive(Debug)]
pub struct Workspace {
    pub root: PathBuf,
    pub source: WorkspaceSource,
    /// Sorted by name.
    pub packages: Vec<WorkspacePackage>,
    /// The member patterns the workspace file declares, as written.
    pub patterns: Vec<String>,
    index: HashMap<String, usize>,
    /// What `[ref]` selectors compare with: a commit, or `None` for the
    /// working tree.
    head: Option<String>,
    /// Changes computed for `[ref]` selectors, by ref.
    changes: RefCell<BTreeMap<String, Changes>>,
}

impl Workspace {
    /// Find the workspace that contains `start`: the nearest ancestor (or
    /// `start` itself) that declares workspace members. `None` when the
    /// directory is not inside a monorepo.
    pub fn find(start: &Path) -> Result<Option<Workspace>> {
        let start = fs::canonicalize(start)
            .with_context(|| format!("cannot resolve {}", start.display()))?;
        for dir in start.ancestors() {
            if let Some((source, patterns)) = declared_members(dir)? {
                return Workspace::load(dir, source, &patterns).map(Some);
            }
        }
        Ok(None)
    }

    /// Build the workspace rooted at `root` from its member patterns.
    pub fn load(root: &Path, source: WorkspaceSource, patterns: &[String]) -> Result<Workspace> {
        let mut dirs = BTreeSet::new();
        if source == WorkspaceSource::NxJson {
            dirs.extend(nx_workspace::project_dirs(root));
        }
        let mut excluded = Vec::new();
        for pattern in patterns.iter().flat_map(|p| expand_braces(p)) {
            if source == WorkspaceSource::NxJson {
                break;
            }
            if let Some(negated) = pattern.strip_prefix('!') {
                excluded.push(segments(negated));
                continue;
            }
            let segs = segments(&pattern);
            let mut found = BTreeSet::new();
            expand(root, Vec::new(), &segs, &mut found);
            dirs.extend(found);
        }
        dirs.retain(|rel: &Vec<String>| !excluded.iter().any(|ex| match_path(ex, rel)));

        let mut packages = Vec::new();
        for rel in dirs {
            let dir = rel.iter().fold(root.to_path_buf(), |d, s| d.join(s));
            if let Some(pkg) = read_member(&dir, &rel, source)? {
                packages.push(pkg);
            }
        }
        packages.sort_by(|a, b| a.name.cmp(&b.name));

        let mut index = HashMap::new();
        for (i, pkg) in packages.iter().enumerate() {
            if let Some(prev) = index.insert(pkg.name.clone(), i) {
                bail!(
                    "two workspace packages are named {}: {} and {}",
                    pkg.name,
                    packages[prev].path,
                    pkg.path
                );
            }
        }

        // Resolve edges now that every name is known.
        if source == WorkspaceSource::NxJson {
            let projects: Vec<nx_workspace::Project> = packages
                .iter()
                .map(|p| nx_workspace::Project {
                    name: &p.name,
                    path: &p.path,
                    dir: &p.dir,
                })
                .collect();
            let edges = nx_workspace::resolve_edges(root, &projects);
            for (pkg, edges) in packages.iter_mut().zip(edges) {
                pkg.dependencies = edges.projects;
                pkg.external_dependencies = edges.external;
            }
        } else {
            let names: BTreeSet<String> = index.keys().cloned().collect();
            for pkg in &mut packages {
                let manifest = read_json(&pkg.dir.join("package.json"))?;
                pkg.dependencies = internal_dependencies(manifest.as_ref(), &pkg.name, &names);
            }
        }

        Ok(Workspace {
            root: root.to_path_buf(),
            source,
            packages,
            patterns: patterns.to_vec(),
            index,
            head: None,
            changes: RefCell::new(BTreeMap::new()),
        })
    }

    /// Compare `[ref]` selectors with `head` (a commit) instead of the
    /// working tree.
    pub fn set_head(&mut self, head: Option<String>) {
        self.head = head;
        self.changes.borrow_mut().clear();
    }

    /// What changed since `base` (cached per ref).
    pub fn changes_since(&self, base: &str) -> Result<Changes> {
        if let Some(c) = self.changes.borrow().get(base) {
            return Ok(c.clone());
        }
        let c = affected::changes(self, base, self.head.as_deref())?;
        self.changes
            .borrow_mut()
            .insert(base.to_string(), c.clone());
        Ok(c)
    }

    /// Every change set the selectors used so far, by ref.
    pub fn recorded_changes(&self) -> Vec<Changes> {
        self.changes.borrow().values().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Option<&WorkspacePackage> {
        self.index.get(name).map(|&i| &self.packages[i])
    }

    /// An Nx workspace: targets run with `nx run`, dependencies live in the
    /// root `package.json`.
    pub fn is_nx(&self) -> bool {
        self.source == WorkspaceSource::NxJson
    }

    /// Add tasks to members (by name) that discovery did not see, such as
    /// the targets Nx plugins infer. Unknown names are ignored.
    pub fn add_tasks(&mut self, tasks: &BTreeMap<String, BTreeSet<String>>) {
        for (name, targets) in tasks {
            let Some(&i) = self.index.get(name) else {
                continue;
            };
            let pkg = &mut self.packages[i];
            for target in targets {
                if !pkg.scripts.contains_key(target) {
                    pkg.scripts
                        .insert(target.clone(), nx_workspace::task_command(name, target));
                }
            }
        }
    }

    /// Would a package in `rel` (relative to the root, `/`-separated) be a
    /// member? The same rules as discovery: a pattern includes it, no `!`
    /// pattern excludes it, and wildcards never match hidden directories or
    /// `node_modules`.
    pub fn covers(&self, rel: &str) -> bool {
        let path = path_segments(rel);
        // An Nx project is whatever has a project.json, written by Nx.
        if self.is_nx()
            || path.is_empty()
            || path
                .iter()
                .any(|seg| seg == ".." || SKIPPED_DIRS.contains(&seg.as_str()))
        {
            return false;
        }
        let mut included = false;
        for pattern in self.patterns.iter().flat_map(|p| expand_braces(p)) {
            if let Some(negated) = pattern.strip_prefix('!') {
                if match_path(&segments(negated), &path) {
                    return false;
                }
            } else if match_literal_or_visible(&segments(&pattern), &path) {
                included = true;
            }
        }
        included
    }

    /// The member whose directory contains `dir` (the deepest one), other
    /// than a member at the root.
    pub fn member_containing(&self, dir: &Path) -> Option<&WorkspacePackage> {
        let dir = fs::canonicalize(dir).ok()?;
        let root = fs::canonicalize(&self.root).ok()?;
        self.packages
            .iter()
            .filter(|p| p.path != ".")
            .filter(|p| dir.starts_with(root.join(&p.path)))
            .max_by_key(|p| p.path.len())
    }

    /// Directories with a manifest (`package.json`, or `deno.json` in a deno
    /// workspace) that no member pattern includes: usually a package someone
    /// added without updating the workspace file. Found with git, so ignored
    /// files and `node_modules` never count; directories inside a member
    /// (fixtures, templates) are left out. Empty outside a git repository.
    pub fn unlisted(&self) -> Vec<String> {
        let mut args = vec![
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            ":(glob)**/package.json",
        ];
        if self.source == WorkspaceSource::DenoJson {
            args.push(":(glob)**/deno.json");
        }
        let Ok(output) = std::process::Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(&args)
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        let members: Vec<&str> = self.packages.iter().map(|p| p.path.as_str()).collect();
        let mut dirs = BTreeSet::new();
        for file in String::from_utf8_lossy(&output.stdout).split('\0') {
            let Some((dir, _)) = file.rsplit_once('/') else {
                continue; // the root's own manifest
            };
            let segs = path_segments(dir);
            if segs
                .iter()
                .any(|s| s.starts_with('.') || SKIPPED_DIRS.contains(&s.as_str()))
            {
                continue;
            }
            // A member at the root would contain everything, so it does not count.
            let inside_member = members
                .iter()
                .filter(|m| **m != ".")
                .any(|m| dir == *m || dir.starts_with(&format!("{m}/")));
            if !inside_member && self.root.join(dir).is_dir() {
                dirs.insert(segs.join("/"));
            }
        }
        dirs.into_iter().collect()
    }

    /// Other packages inside `name`'s directory, as paths relative to it
    /// (every other package for a root member).
    pub fn nested_paths(&self, name: &str) -> Vec<String> {
        let Some(pkg) = self.get(name) else {
            return Vec::new();
        };
        self.packages
            .iter()
            .filter(|p| p.name != pkg.name)
            .filter_map(|p| {
                if pkg.path == "." {
                    Some(p.path.clone())
                } else {
                    p.path
                        .strip_prefix(&format!("{}/", pkg.path))
                        .map(str::to_string)
                }
            })
            .collect()
    }

    /// Names of the packages that depend directly on `name`, sorted.
    pub fn dependents(&self, name: &str) -> Vec<String> {
        self.packages
            .iter()
            .filter(|p| p.dependencies.iter().any(|d| d == name))
            .map(|p| p.name.clone())
            .collect()
    }

    /// Every package `name` depends on, directly or not (without `name`
    /// itself, unless it sits on a cycle).
    pub fn dependency_closure(&self, name: &str) -> BTreeSet<String> {
        self.closure(name, |pkg| pkg.dependencies.clone())
    }

    /// Every package that depends on `name`, directly or not.
    pub fn dependent_closure(&self, name: &str) -> BTreeSet<String> {
        self.closure(name, |pkg| self.dependents(&pkg.name))
    }

    fn closure(
        &self,
        name: &str,
        next: impl Fn(&WorkspacePackage) -> Vec<String>,
    ) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut stack = self.get(name).map(&next).unwrap_or_default();
        while let Some(current) = stack.pop() {
            if seen.insert(current.clone()) {
                if let Some(pkg) = self.get(&current) {
                    stack.extend(next(pkg));
                }
            }
        }
        seen
    }

    /// Packages in dependency order (dependencies first; ties by name), or
    /// an error naming the packages on a cycle.
    pub fn topological_order(&self) -> Result<Vec<String>> {
        let nodes: Vec<(String, Vec<String>)> = self
            .packages
            .iter()
            .map(|p| (p.name.clone(), p.dependencies.clone()))
            .collect();
        topological_sort(&nodes)
    }

    /// Resolve `--filter` selectors (pnpm syntax) to package names. With no
    /// selector, or only exclusions, the start set is every package.
    ///
    /// - `name`, `@scope/*`: packages by name (globs allowed)
    /// - `./apps/web`, `{apps}`: packages in or under a directory (relative to `cwd`)
    /// - `name...` adds its dependencies, `...name` its dependents; `name^...`
    ///   and `...^name` select only those, without the package itself
    /// - `[ref]` packages changed since a git ref (`...[main]`: and their
    ///   dependents); `name[ref]` / `{dir}[ref]`: only those among them
    /// - `!selector` removes what it matches
    pub fn select(&self, filters: &[String], cwd: &Path) -> Result<BTreeSet<String>> {
        let mut included = BTreeSet::new();
        let mut excluded = BTreeSet::new();
        let mut any_include = false;
        for raw in filters {
            let selector = Selector::parse(raw)?;
            let matched = self.matching(&selector, cwd)?;
            // Nothing changed is an answer, not a typo.
            if matched.is_empty() && !selector.exclude && selector.since.is_none() {
                bail!("no workspace package matches --filter {raw}");
            }
            if selector.exclude {
                excluded.extend(matched);
            } else {
                any_include = true;
                included.extend(matched);
            }
        }
        if !any_include {
            included = self.packages.iter().map(|p| p.name.clone()).collect();
        }
        Ok(included.difference(&excluded).cloned().collect())
    }

    fn matching(&self, selector: &Selector, cwd: &Path) -> Result<BTreeSet<String>> {
        let mut seeds: Vec<&WorkspacePackage> = match &selector.target {
            Target::All => self.packages.iter().collect(),
            Target::Name(pattern) => self
                .packages
                .iter()
                .filter(|p| glob_segment(pattern, &p.name))
                .collect(),
            Target::Path(path) => {
                let pattern = self.root_relative(cwd, path)?;
                self.packages
                    .iter()
                    .filter(|p| {
                        let segs = path_segments(&p.path);
                        (0..=segs.len()).any(|n| match_path(&pattern, &segs[..n]))
                    })
                    .collect()
            }
        };
        if let Some(base) = &selector.since {
            let changed = self.changes_since(base)?.packages(self);
            seeds.retain(|p| changed.contains(&p.name));
        }
        let mut out = BTreeSet::new();
        for pkg in seeds {
            if selector.include_self {
                out.insert(pkg.name.clone());
            }
            if selector.with_dependencies {
                out.extend(self.dependency_closure(&pkg.name));
            }
            if selector.with_dependents {
                out.extend(self.dependent_closure(&pkg.name));
            }
        }
        Ok(out)
    }

    /// A path selector, relative to `cwd`, as segments relative to the root.
    fn root_relative(&self, cwd: &Path, path: &str) -> Result<Vec<String>> {
        let cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        let base = cwd.strip_prefix(&self.root).map_err(|_| {
            anyhow!(
                "path filter {path}: the current directory is outside the workspace {}",
                self.root.display()
            )
        })?;
        let mut segs: Vec<String> = Vec::new();
        let joined = base.join(path);
        for component in joined.components() {
            match component {
                Component::Normal(s) => segs.push(s.to_string_lossy().into_owned()),
                Component::ParentDir => {
                    if segs.pop().is_none() {
                        bail!("path filter {path} points outside the workspace");
                    }
                }
                _ => {}
            }
        }
        Ok(segs)
    }
}

/// Topologically sort `(name, dependencies)` pairs (dependencies outside the
/// list are ignored). Ready nodes are taken in name order, so the result is
/// stable.
pub fn topological_sort(nodes: &[(String, Vec<String>)]) -> Result<Vec<String>> {
    let known: BTreeSet<&str> = nodes.iter().map(|(n, _)| n.as_str()).collect();
    let mut pending: BTreeMap<&str, BTreeSet<&str>> = nodes
        .iter()
        .map(|(n, deps)| {
            let deps = deps
                .iter()
                .map(String::as_str)
                .filter(|d| known.contains(d) && *d != n)
                .collect();
            (n.as_str(), deps)
        })
        .collect();
    let mut order = Vec::with_capacity(nodes.len());
    loop {
        let ready: Vec<&str> = pending
            .iter()
            .filter(|(_, deps)| deps.is_empty())
            .map(|(n, _)| *n)
            .collect();
        if ready.is_empty() {
            break;
        }
        for name in ready {
            pending.remove(name);
            for deps in pending.values_mut() {
                deps.remove(name);
            }
            order.push(name.to_string());
        }
    }
    if !pending.is_empty() {
        let cycle: Vec<&str> = pending.keys().copied().collect();
        bail!(
            "cyclic workspace dependencies between: {}",
            cycle.join(", ")
        );
    }
    Ok(order)
}

#[derive(Debug, PartialEq)]
enum Target {
    /// Only a `[ref]` was given.
    All,
    Name(String),
    Path(String),
}

#[derive(Debug, PartialEq)]
struct Selector {
    target: Target,
    /// `[ref]`: keep only packages changed since this git ref.
    since: Option<String>,
    include_self: bool,
    with_dependencies: bool,
    with_dependents: bool,
    exclude: bool,
}

impl Selector {
    fn parse(raw: &str) -> Result<Selector> {
        let mut s = raw.trim();
        let exclude = match s.strip_prefix('!') {
            Some(rest) => {
                s = rest;
                true
            }
            None => false,
        };
        let mut include_self = true;
        let mut with_dependents = false;
        let mut with_dependencies = false;
        if let Some(rest) = s.strip_prefix("...") {
            with_dependents = true;
            s = rest;
            if let Some(rest) = s.strip_prefix('^') {
                include_self = false;
                s = rest;
            }
        }
        if let Some(rest) = s.strip_suffix("...") {
            with_dependencies = true;
            s = rest;
            if let Some(rest) = s.strip_suffix('^') {
                include_self = false;
                s = rest;
            }
        }
        let mut since = None;
        if let Some(open) = s.rfind('[').filter(|_| s.ends_with(']')) {
            let reference = &s[open + 1..s.len() - 1];
            if reference.is_empty() {
                bail!("empty git ref in --filter selector: {raw:?}");
            }
            since = Some(reference.to_string());
            s = &s[..open];
        }
        if s.is_empty() && since.is_none() {
            bail!("empty --filter selector: {raw:?}");
        }
        let target = if s.is_empty() {
            Target::All
        } else if let Some(inner) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
            Target::Path(inner.to_string())
        } else if s == "." || s == ".." || s.starts_with("./") || s.starts_with("../") {
            Target::Path(s.to_string())
        } else {
            Target::Name(s.to_string())
        };
        Ok(Selector {
            target,
            since,
            include_self,
            with_dependencies,
            with_dependents,
            exclude,
        })
    }
}

/// The member patterns `dir` declares, if it is a workspace root.
fn declared_members(dir: &Path) -> Result<Option<(WorkspaceSource, Vec<String>)>> {
    let pnpm = dir.join("pnpm-workspace.yaml");
    if pnpm.is_file() {
        let text = fs::read_to_string(&pnpm)?;
        let doc: serde_yaml::Value = serde_yaml::from_str(&text)
            .with_context(|| format!("cannot parse {}", pnpm.display()))?;
        if let Some(list) = doc.get("packages").and_then(|v| v.as_sequence()) {
            let patterns = list
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            return Ok(Some((WorkspaceSource::PnpmWorkspace, patterns)));
        }
    }

    if let Some(manifest) = read_json(&dir.join("package.json"))? {
        let list = match manifest.get("workspaces") {
            Some(serde_json::Value::Array(list)) => Some(list),
            Some(serde_json::Value::Object(obj)) => obj.get("packages").and_then(|v| v.as_array()),
            _ => None,
        };
        if let Some(list) = list {
            return Ok(Some((WorkspaceSource::PackageJson, strings(list))));
        }
    }

    if let Some(deno) = read_json(&dir.join("deno.json"))? {
        let list = match deno.get("workspace") {
            Some(serde_json::Value::Array(list)) => Some(list),
            Some(serde_json::Value::Object(obj)) => obj.get("members").and_then(|v| v.as_array()),
            _ => None,
        };
        if let Some(list) = list {
            return Ok(Some((WorkspaceSource::DenoJson, strings(list))));
        }
    }

    // Nx without package-manager workspaces: projects are project.json files.
    if nx_workspace::is_root(dir) {
        return Ok(Some((
            WorkspaceSource::NxJson,
            vec![format!("**/{}", nx_workspace::PROJECT_FILE)],
        )));
    }
    Ok(None)
}

fn strings(list: &[serde_json::Value]) -> Vec<String> {
    list.iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn read_json(path: &Path) -> Result<Option<serde_json::Value>> {
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)?;
    let value =
        serde_json::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
    Ok(Some(value))
}

/// Read the member in `dir`, or `None` when it has no manifest.
fn read_member(
    dir: &Path,
    rel: &[String],
    source: WorkspaceSource,
) -> Result<Option<WorkspacePackage>> {
    let manifest = read_json(&dir.join("package.json"))?;
    let deno = if source == WorkspaceSource::DenoJson {
        read_json(&dir.join("deno.json"))?
    } else {
        None
    };
    let project = if source == WorkspaceSource::NxJson {
        nx_workspace::read_project(dir)?
    } else {
        None
    };
    if source == WorkspaceSource::NxJson && project.is_none() {
        return Ok(None);
    }
    if manifest.is_none() && deno.is_none() && project.is_none() {
        return Ok(None);
    }
    let path = if rel.is_empty() {
        ".".to_string()
    } else {
        rel.join("/")
    };
    let field = |key: &str| {
        deno.as_ref()
            .and_then(|d| d.get(key))
            .or_else(|| manifest.as_ref().and_then(|m| m.get(key)))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let name = project
        .as_ref()
        .and_then(|p| p.name.clone())
        .or_else(|| field("name"))
        .unwrap_or_else(|| path.clone());
    let version = field("version");

    let mut scripts = BTreeMap::new();
    if let Some(obj) = manifest
        .as_ref()
        .and_then(|m| m.get("scripts"))
        .and_then(|s| s.as_object())
    {
        for (k, v) in obj {
            if let Some(cmd) = v.as_str() {
                scripts.insert(k.clone(), cmd.to_string());
            }
        }
    }
    if let Some(obj) = deno
        .as_ref()
        .and_then(|d| d.get("tasks"))
        .and_then(|t| t.as_object())
    {
        for (k, v) in obj {
            // A deno task is a string or `{ "command": "...", ... }`.
            let cmd = v
                .as_str()
                .or_else(|| v.get("command").and_then(|c| c.as_str()))
                .unwrap_or("");
            scripts.insert(k.clone(), cmd.to_string());
        }
    }
    if let Some(project) = &project {
        // Nx runs package.json scripts as targets too, all through `nx run`.
        for target in project.targets.iter().chain(scripts.clone().keys()) {
            scripts.insert(target.clone(), nx_workspace::task_command(&name, target));
        }
    }

    Ok(Some(WorkspacePackage {
        name,
        version,
        path,
        dir: dir.to_path_buf(),
        scripts,
        dependencies: Vec::new(),
        external_dependencies: Vec::new(),
    }))
}

fn internal_dependencies(
    manifest: Option<&serde_json::Value>,
    own: &str,
    names: &BTreeSet<String>,
) -> Vec<String> {
    let mut deps = BTreeSet::new();
    let Some(manifest) = manifest else {
        return Vec::new();
    };
    for section in DEPENDENCY_SECTIONS {
        let Some(obj) = manifest.get(section).and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, spec) in obj {
            // `"foo": "npm:other@1"` installs `other` from the registry, not
            // the workspace package `foo`.
            if spec.as_str().is_some_and(|s| s.starts_with("npm:")) {
                continue;
            }
            if name != own && names.contains(name) {
                deps.insert(name.clone());
            }
        }
    }
    deps.into_iter().collect()
}

/// Split a pattern into path segments, dropping `.` and empty segments and
/// a trailing `package.json`.
fn segments(pattern: &str) -> Vec<String> {
    let mut segs = path_segments(pattern);
    if segs.last().is_some_and(|s| s == "package.json") {
        segs.pop();
    }
    segs
}

fn path_segments(path: &str) -> Vec<String> {
    path.split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect()
}

/// Expand the first `{a,b}` group of a pattern, recursively.
fn expand_braces(pattern: &str) -> Vec<String> {
    let Some(open) = pattern.find('{') else {
        return vec![pattern.to_string()];
    };
    let Some(close) = pattern[open..].find('}').map(|i| open + i) else {
        return vec![pattern.to_string()];
    };
    let (head, tail) = (&pattern[..open], &pattern[close + 1..]);
    pattern[open + 1..close]
        .split(',')
        .flat_map(|alt| expand_braces(&format!("{head}{alt}{tail}")))
        .collect()
}

fn has_wildcard(seg: &str) -> bool {
    seg.contains(['*', '?', '['])
}

/// Collect the directories under `dir` that match `segs`, as segment paths
/// relative to the root.
fn expand(dir: &Path, rel: Vec<String>, segs: &[String], out: &mut BTreeSet<Vec<String>>) {
    let Some((first, rest)) = segs.split_first() else {
        out.insert(rel);
        return;
    };
    if first == "**" {
        expand(dir, rel.clone(), rest, out);
        for child in child_dirs(dir) {
            let mut next = rel.clone();
            next.push(child.clone());
            expand(&dir.join(&child), next, segs, out);
        }
    } else if has_wildcard(first) {
        for child in child_dirs(dir) {
            if glob_segment(first, &child) {
                let mut next = rel.clone();
                next.push(child.clone());
                expand(&dir.join(&child), next, rest, out);
            }
        }
    } else if first == ".." {
        // Members outside the root are not supported; ignore the pattern.
    } else if dir.join(first).is_dir() {
        let mut next = rel;
        next.push(first.clone());
        expand(&dir.join(first), next, rest, out);
    }
}

/// Sub-directories a wildcard may enter: no hidden ones, no `node_modules`.
fn child_dirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| !n.starts_with('.') && !SKIPPED_DIRS.contains(&n.as_str()))
        .collect();
    names.sort();
    names
}

/// [`match_path`], except that a wildcard segment never matches a hidden
/// directory (discovery does not enter them).
fn match_literal_or_visible(pattern: &[String], path: &[String]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((first, rest)) if first == "**" => (0..=path.len()).any(|skip| {
            path[..skip].iter().all(|s| !s.starts_with('.'))
                && match_literal_or_visible(rest, &path[skip..])
        }),
        Some((first, rest)) => match path.split_first() {
            Some((head, tail)) => {
                let visible = !has_wildcard(first) || !head.starts_with('.');
                visible && glob_segment(first, head) && match_literal_or_visible(rest, tail)
            }
            None => false,
        },
    }
}

/// Does a segment pattern list (with `**`) match a path?
fn match_path(pattern: &[String], path: &[String]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((first, rest)) if first == "**" => {
            (0..=path.len()).any(|skip| match_path(rest, &path[skip..]))
        }
        Some((first, rest)) => match path.split_first() {
            Some((head, tail)) => glob_segment(first, head) && match_path(rest, tail),
            None => false,
        },
    }
}

/// Match one name against a glob with `*` (any run, `/` included, so
/// `@scope/*` works on package names) and `?` (one character).
pub fn glob_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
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

    /// apps/web → packages/ui → packages/utils; apps/api → packages/utils.
    fn monorepo() -> TempDir {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*","!packages/ignored"]}"#,
        );
        write(
            root,
            "apps/web/package.json",
            r#"{"name":"web","scripts":{"build":"vite build","dev":"vite"},"dependencies":{"@acme/ui":"workspace:*","react":"^18"}}"#,
        );
        write(
            root,
            "apps/api/package.json",
            r#"{"name":"api","scripts":{"build":"tsc"},"devDependencies":{"@acme/utils":"*"}}"#,
        );
        write(
            root,
            "packages/ui/package.json",
            r#"{"name":"@acme/ui","version":"1.0.0","scripts":{"build":"tsc"},"dependencies":{"@acme/utils":"workspace:^"}}"#,
        );
        write(
            root,
            "packages/utils/package.json",
            r#"{"name":"@acme/utils","version":"1.0.0","scripts":{"build":"tsc","test":"vitest"}}"#,
        );
        write(
            root,
            "packages/ignored/package.json",
            r#"{"name":"ignored"}"#,
        );
        write(root, "packages/no-manifest/README.md", "nothing here");
        write(
            root,
            "apps/web/node_modules/dep/package.json",
            r#"{"name":"dep"}"#,
        );
        dir
    }

    fn names(set: &BTreeSet<String>) -> Vec<&str> {
        set.iter().map(String::as_str).collect()
    }

    #[test]
    fn finds_members_from_package_json_workspaces() {
        let dir = monorepo();
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        assert_eq!(ws.source, WorkspaceSource::PackageJson);
        let found: Vec<(&str, &str)> = ws
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.path.as_str()))
            .collect();
        assert_eq!(
            found,
            vec![
                ("@acme/ui", "packages/ui"),
                ("@acme/utils", "packages/utils"),
                ("api", "apps/api"),
                ("web", "apps/web"),
            ]
        );
        assert_eq!(ws.get("web").unwrap().dependencies, vec!["@acme/ui"]);
        assert_eq!(ws.get("api").unwrap().dependencies, vec!["@acme/utils"]);
        assert_eq!(
            ws.get("@acme/ui").unwrap().version.as_deref(),
            Some("1.0.0")
        );
    }

    #[test]
    fn finds_the_root_from_a_member_directory() {
        let dir = monorepo();
        let ws = Workspace::find(&dir.path().join("apps/web/node_modules"))
            .unwrap()
            .unwrap();
        assert_eq!(ws.root, fs::canonicalize(dir.path()).unwrap());
    }

    #[test]
    fn a_plain_project_is_not_a_workspace() {
        let dir = TempDir::new().unwrap();
        write(dir.path(), "package.json", r#"{"name":"solo"}"#);
        // The walk continues to the real ancestors of the temp dir, which
        // are not workspaces either.
        assert!(Workspace::find(dir.path()).unwrap().is_none());
    }

    #[test]
    fn reads_pnpm_workspace_yaml_and_yarn_object_form() {
        let dir = TempDir::new().unwrap();
        write(
            dir.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - 'libs/**'\n  - '!**/fixtures/**'\n",
        );
        write(dir.path(), "libs/a/package.json", r#"{"name":"a"}"#);
        write(dir.path(), "libs/nested/b/package.json", r#"{"name":"b"}"#);
        write(
            dir.path(),
            "libs/a/fixtures/c/package.json",
            r#"{"name":"c"}"#,
        );
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        assert_eq!(ws.source, WorkspaceSource::PnpmWorkspace);
        let found: Vec<&str> = ws.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(found, vec!["a", "b"]);

        let yarn = TempDir::new().unwrap();
        write(
            yarn.path(),
            "package.json",
            r#"{"workspaces":{"packages":["{apps,libs}/*"]}}"#,
        );
        write(yarn.path(), "apps/x/package.json", r#"{"name":"x"}"#);
        write(yarn.path(), "libs/y/package.json", r#"{"name":"y"}"#);
        let ws = Workspace::find(yarn.path()).unwrap().unwrap();
        let found: Vec<&str> = ws.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(found, vec!["x", "y"]);
    }

    #[test]
    fn reads_deno_workspace_tasks() {
        let dir = TempDir::new().unwrap();
        write(dir.path(), "deno.json", r#"{"workspace":["./add"]}"#);
        write(
            dir.path(),
            "add/deno.json",
            r#"{"name":"@math/add","version":"0.1.0","tasks":{"test":"deno test","check":{"command":"deno check mod.ts"}}}"#,
        );
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        let pkg = ws.get("@math/add").unwrap();
        assert_eq!(pkg.scripts["test"], "deno test");
        assert_eq!(pkg.scripts["check"], "deno check mod.ts");
    }

    #[test]
    fn duplicate_names_are_an_error() {
        let dir = TempDir::new().unwrap();
        write(dir.path(), "package.json", r#"{"workspaces":["*"]}"#);
        write(dir.path(), "a/package.json", r#"{"name":"same"}"#);
        write(dir.path(), "b/package.json", r#"{"name":"same"}"#);
        let err = Workspace::find(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("two workspace packages are named same"),
            "{err}"
        );
    }

    #[test]
    fn npm_aliases_are_not_workspace_edges() {
        let names: BTreeSet<String> = ["ui".to_string()].into();
        let manifest = serde_json::json!({"dependencies": {"ui": "npm:other-ui@1"}});
        assert!(internal_dependencies(Some(&manifest), "app", &names).is_empty());
    }

    #[test]
    fn orders_dependencies_first() {
        let dir = monorepo();
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        assert_eq!(
            ws.topological_order().unwrap(),
            vec!["@acme/utils", "@acme/ui", "api", "web"]
        );
    }

    #[test]
    fn reports_cycles() {
        let nodes = vec![
            ("a".to_string(), vec!["b".to_string()]),
            ("b".to_string(), vec!["a".to_string()]),
            ("c".to_string(), vec![]),
        ];
        let err = topological_sort(&nodes).unwrap_err().to_string();
        assert!(err.contains("between: a, b"), "{err}");
    }

    #[test]
    fn closures_follow_the_graph() {
        let dir = monorepo();
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        assert_eq!(
            names(&ws.dependency_closure("web")),
            vec!["@acme/ui", "@acme/utils"]
        );
        assert_eq!(
            names(&ws.dependent_closure("@acme/utils")),
            vec!["@acme/ui", "api", "web"]
        );
    }

    #[test]
    fn filters_use_pnpm_syntax() {
        let dir = monorepo();
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        let root = dir.path();
        let sel = |f: &[&str]| {
            let filters: Vec<String> = f.iter().map(|s| s.to_string()).collect();
            ws.select(&filters, root).unwrap()
        };
        assert_eq!(names(&sel(&[])).len(), 4);
        assert_eq!(names(&sel(&["web"])), vec!["web"]);
        assert_eq!(names(&sel(&["@acme/*"])), vec!["@acme/ui", "@acme/utils"]);
        assert_eq!(
            names(&sel(&["web..."])),
            vec!["@acme/ui", "@acme/utils", "web"]
        );
        assert_eq!(names(&sel(&["web^..."])), vec!["@acme/ui", "@acme/utils"]);
        assert_eq!(names(&sel(&["...@acme/ui"])), vec!["@acme/ui", "web"]);
        assert_eq!(names(&sel(&["...^@acme/ui"])), vec!["web"]);
        assert_eq!(names(&sel(&["./apps"])), vec!["api", "web"]);
        assert_eq!(names(&sel(&["{packages/ui}"])), vec!["@acme/ui"]);
        assert_eq!(names(&sel(&["./apps/*"])), vec!["api", "web"]);
        assert_eq!(
            names(&sel(&["!api"])),
            vec!["@acme/ui", "@acme/utils", "web"]
        );
        assert_eq!(
            names(&sel(&["web...", "!@acme/utils"])),
            vec!["@acme/ui", "web"]
        );
    }

    #[test]
    fn path_filters_are_relative_to_the_current_directory() {
        let dir = monorepo();
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        let cwd = dir.path().join("apps/web");
        let picked = ws.select(&[".".to_string()], &cwd).unwrap();
        assert_eq!(names(&picked), vec!["web"]);
        let picked = ws.select(&["../api".to_string()], &cwd).unwrap();
        assert_eq!(names(&picked), vec!["api"]);
    }

    #[test]
    fn unmatched_filters_are_errors() {
        let dir = monorepo();
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        let err = ws
            .select(&["nope".to_string()], dir.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no workspace package matches --filter nope"));
    }

    #[test]
    fn parses_selectors() {
        let s = Selector::parse("!...^@a/b...").unwrap();
        assert!(s.exclude && s.with_dependents && s.with_dependencies && !s.include_self);
        assert_eq!(s.target, Target::Name("@a/b".to_string()));
        assert!(Selector::parse("...").is_err());

        let s = Selector::parse("...[origin/main]").unwrap();
        assert_eq!(s.target, Target::All);
        assert_eq!(s.since.as_deref(), Some("origin/main"));
        assert!(s.with_dependents && s.include_self && !s.with_dependencies);

        let s = Selector::parse("{apps}[main]...").unwrap();
        assert_eq!(s.target, Target::Path("apps".to_string()));
        assert_eq!(s.since.as_deref(), Some("main"));
        assert!(s.with_dependencies);

        let s = Selector::parse("@acme/*[HEAD~2]").unwrap();
        assert_eq!(s.target, Target::Name("@acme/*".to_string()));
        assert_eq!(s.since.as_deref(), Some("HEAD~2"));

        assert!(Selector::parse("[]").is_err());
    }

    #[test]
    fn globs() {
        assert!(glob_segment("*", "anything"));
        assert!(glob_segment("@acme/*", "@acme/ui"));
        assert!(!glob_segment("@acme/*", "@other/ui"));
        assert!(glob_segment("a?c", "abc"));
        assert!(glob_segment("*-utils", "string-utils"));
        assert!(!glob_segment("ab", "abc"));
        assert_eq!(expand_braces("{a,b}/{x,y}").len(), 4);
        assert!(match_path(
            &segments("**/fixtures/**"),
            &segments("libs/a/fixtures/c")
        ));
        assert!(!match_path(&segments("libs/*"), &segments("libs/a/b")));
    }
}
