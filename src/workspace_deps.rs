//! Changing a monorepo's packages: `fnpm add` / `fnpm remove` aimed at
//! workspace members (`--filter`, or run from inside a member) and
//! `fnpm new`, which adds a package to the workspace.
//!
//! The package manager does the work from the member's directory, exactly as
//! it would by hand, so its own rules (hoisting, lockfile, `workspace:`
//! protocol) apply. fnpm writes only what the user asked for: a dependency
//! between two workspace packages, or the new package itself. Links to
//! workspace packages are written directly instead of being resolved by the
//! package manager, which could fetch a registry package with the same name.

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::workspace::Workspace;

/// A workspace package a dependency change goes to.
#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub name: String,
    /// Relative to the workspace root (`.` for the root).
    pub path: String,
    #[serde(skip)]
    pub dir: PathBuf,
    /// Workspace packages linked into its package.json by this command.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked: Vec<String>,
}

/// The members `--filter` selects, or, without a filter, the member the
/// current directory is in. `None` when the change is not a workspace one:
/// outside a monorepo, or at its root without a filter.
pub fn targets(ws: &Workspace, filter: &[String], cwd: &Path) -> Result<Option<Vec<Target>>> {
    let to_target = |p: &crate::workspace::WorkspacePackage| Target {
        name: p.name.clone(),
        path: p.path.clone(),
        dir: p.dir.clone(),
        linked: Vec::new(),
    };
    if filter.is_empty() {
        return Ok(ws.member_containing(cwd).map(|p| vec![to_target(p)]));
    }
    let selected = ws.select(filter, cwd)?;
    if selected.is_empty() {
        bail!("--filter selected no workspace package");
    }
    Ok(Some(
        selected
            .iter()
            .filter_map(|name| ws.get(name))
            .map(to_target)
            .collect(),
    ))
}

/// Split `name@spec` / `@scope/name@spec`.
pub fn split_spec(raw: &str) -> (String, Option<String>) {
    let (scope, rest) = match raw.strip_prefix('@') {
        Some(rest) => ("@", rest),
        None => ("", raw),
    };
    match rest.split_once('@') {
        Some((name, spec)) if !spec.is_empty() => {
            (format!("{scope}{name}"), Some(spec.to_string()))
        }
        _ => (raw.trim_end_matches('@').to_string(), None),
    }
}

/// Requested packages split into registry ones (audited, then added by the
/// package manager) and workspace ones (linked): `(name, explicit spec)`.
pub fn split_requested(
    ws: &Workspace,
    packages: &[String],
) -> (Vec<String>, Vec<(String, Option<String>)>) {
    let mut registry = Vec::new();
    let mut workspace = Vec::new();
    for raw in packages {
        let (name, spec) = split_spec(raw);
        if ws.get(&name).is_some() {
            workspace.push((name, spec));
        } else {
            registry.push(raw.clone());
        }
    }
    (registry, workspace)
}

/// The range that links a workspace package: the `workspace:` protocol
/// where the package manager has it, `*` for npm and Yarn 1 (which link a
/// workspace package whose version satisfies the range).
pub fn link_range(manager: &str, yarn_classic: bool) -> Result<&'static str> {
    match manager {
        "pnpm" | "bun" => Ok("workspace:*"),
        "yarn" if yarn_classic => Ok("*"),
        "yarn" => Ok("workspace:*"),
        "npm" => Ok("*"),
        other => Err(anyhow!(
            "linking workspace packages is not supported with {other}: import the member by name"
        )),
    }
}

/// What a link writes for one dependency: the explicit spec if one was
/// given and it is a workspace one, else the manager's default range.
pub fn link_spec(explicit: Option<&str>, default: &str) -> Result<String> {
    match explicit {
        None => Ok(default.to_string()),
        Some(spec) if spec.starts_with("workspace:") || spec == "*" => Ok(spec.to_string()),
        Some(spec) => Err(anyhow!(
            "{spec} is a version range; a workspace package is linked with {default} (or a workspace: range)"
        )),
    }
}

const DEPENDENCY_SECTIONS: [&str; 2] = ["dependencies", "devDependencies"];

/// Write `deps` into `section` (`dependencies` or `devDependencies`) of the
/// manifest at `path`, moving them out of the other section, keeping every
/// other key where it is and the file's indentation. Returns the names whose
/// entry changed.
pub fn write_dependencies(
    path: &Path,
    section: &str,
    deps: &[(String, String)],
) -> Result<Vec<String>> {
    let (mut manifest, indent, newline) = read_manifest(path)?;
    let obj = manifest
        .as_object_mut()
        .ok_or_else(|| anyhow!("{} is not a JSON object", path.display()))?;
    let mut changed = Vec::new();
    for other in DEPENDENCY_SECTIONS.iter().filter(|s| **s != section) {
        if let Some(map) = obj.get_mut(*other).and_then(|v| v.as_object_mut()) {
            for (name, _) in deps {
                if map.remove(name).is_some() {
                    changed.push(name.clone());
                }
            }
        }
    }
    let entry = obj
        .entry(section.to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let map = entry
        .as_object_mut()
        .ok_or_else(|| anyhow!("{section} in {} is not an object", path.display()))?;
    for (name, spec) in deps {
        if map.get(name).and_then(|v| v.as_str()) != Some(spec.as_str()) {
            map.insert(name.clone(), serde_json::Value::String(spec.clone()));
            if !changed.contains(name) {
                changed.push(name.clone());
            }
        }
    }
    // Package managers keep dependency sections sorted.
    let sorted: BTreeMap<String, serde_json::Value> = std::mem::take(map).into_iter().collect();
    map.extend(sorted);
    if !changed.is_empty() {
        write_manifest(path, &manifest, &indent, newline)?;
    }
    Ok(changed)
}

/// Set the manifest's `name`, keeping its position (first when it had none).
pub fn write_name(path: &Path, name: &str) -> Result<()> {
    let (mut manifest, indent, newline) = read_manifest(path)?;
    let obj = manifest
        .as_object_mut()
        .ok_or_else(|| anyhow!("{} is not a JSON object", path.display()))?;
    if obj.get("name").and_then(|v| v.as_str()) == Some(name) {
        return Ok(());
    }
    if obj.contains_key("name") {
        obj.insert("name".to_string(), name.into());
    } else {
        let rest = std::mem::take(obj);
        obj.insert("name".to_string(), name.into());
        obj.extend(rest);
    }
    write_manifest(path, &manifest, &indent, newline)
}

fn read_manifest(path: &Path) -> Result<(serde_json::Value, String, bool)> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
    Ok((value, detect_indent(&text), text.ends_with('\n')))
}

fn write_manifest(
    path: &Path,
    value: &serde_json::Value,
    indent: &str,
    newline: bool,
) -> Result<()> {
    let mut out = Vec::new();
    if indent.is_empty() {
        serde_json::to_writer(&mut out, value)?;
    } else {
        let formatter = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
        let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
        value.serialize(&mut ser)?;
    }
    if newline {
        out.push(b'\n');
    }
    fs::write(path, out).with_context(|| format!("cannot write {}", path.display()))
}

/// The indentation of the first indented line (two spaces by default);
/// empty for a manifest written on one line, which stays on one line.
fn detect_indent(text: &str) -> String {
    if !text.trim().contains('\n') {
        return String::new();
    }
    text.lines()
        .skip(1)
        .find_map(|line| {
            let indent: String = line
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            (!indent.is_empty()).then_some(indent)
        })
        .unwrap_or_else(|| "  ".to_string())
}

/// The package `fnpm new --from <x>` runs, with `npm init`'s rule:
/// `vite` → `create-vite`, `@scope` → `@scope/create`,
/// `@scope/app` → `@scope/create-app`; a version is kept.
pub fn scaffolder_package(from: &str) -> String {
    let (name, version) = split_spec(from);
    let version = version.map(|v| format!("@{v}")).unwrap_or_default();
    let name = if let Some(scope) = name.strip_prefix('@') {
        match scope.split_once('/') {
            None => format!("@{scope}/create"),
            Some((scope, pkg)) if pkg.starts_with("create") => format!("@{scope}/{pkg}"),
            Some((scope, pkg)) => format!("@{scope}/create-{pkg}"),
        }
    } else if name.starts_with("create-") {
        name
    } else {
        format!("create-{name}")
    };
    format!("{name}{version}")
}

/// The directory `dir` (as typed, relative to `cwd`) as a path relative to
/// the workspace root, `/`-separated. Must be inside the root and not the
/// root itself.
pub fn relative_dir(ws: &Workspace, cwd: &Path, dir: &str) -> Result<String> {
    let root = fs::canonicalize(&ws.root)?;
    let base = fs::canonicalize(cwd)?;
    let mut path = PathBuf::new();
    for component in base.join(dir).components() {
        match component {
            Component::ParentDir => {
                path.pop();
            }
            Component::CurDir => {}
            other => path.push(other.as_os_str()),
        }
    }
    let rel = path
        .strip_prefix(&root)
        .map_err(|_| anyhow!("{dir} is outside the workspace root {}", root.display()))?;
    let segs: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if segs.is_empty() {
        bail!("{dir} is the workspace root: give the new package its own directory");
    }
    Ok(segs.join("/"))
}

/// The name a new package in `rel` gets without `--name`: its directory
/// name, under the scope most members share (when more than half do).
pub fn default_name(ws: &Workspace, rel: &str) -> String {
    let base = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    let mut scopes: BTreeMap<&str, usize> = BTreeMap::new();
    for p in &ws.packages {
        if let Some((scope, _)) = p.name.strip_prefix('@').and_then(|n| n.split_once('/')) {
            *scopes.entry(scope).or_default() += 1;
        }
    }
    match scopes.into_iter().max_by_key(|(_, n)| *n) {
        Some((scope, n)) if n * 2 > ws.packages.len() => format!("@{scope}/{base}"),
        _ => base,
    }
}

/// npm's rules for a new package name: at most 214 characters, lowercase,
/// URL-safe, not starting with `.` or `_`, optionally `@scope/name`.
pub fn validate_name(name: &str) -> Result<()> {
    let bad = |why: &str| Err(anyhow!("invalid package name {name:?}: {why}"));
    if name.is_empty() || name.len() > 214 {
        return bad("it must have 1 to 214 characters");
    }
    let parts: Vec<&str> = match name.strip_prefix('@') {
        Some(rest) => match rest.split_once('/') {
            Some((scope, pkg)) => vec![scope, pkg],
            None => return bad("a scoped name is @scope/name"),
        },
        None => vec![name],
    };
    for part in parts {
        if part.is_empty() || part.starts_with('.') || part.starts_with('_') {
            return bad("each part must be non-empty and not start with . or _");
        }
        if !part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-._~".contains(c))
        {
            return bad("use lowercase letters, digits, -, ., _ and ~");
        }
    }
    Ok(())
}

/// Files a scaffolder leaves in a new member that belong to the workspace
/// root instead: its own lockfile and `node_modules`.
pub const MEMBER_LEFTOVERS: [&str; 6] = [
    "node_modules",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];

/// `path` without Windows' verbatim prefix (`\\?\C:\x` → `C:\x`), which
/// `fs::canonicalize` adds and child processes such as npm do not expect.
/// UNC paths and every other platform are left unchanged.
pub fn plain_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if cfg!(windows) && !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
}

/// Is `dir` missing or an empty directory?
pub fn is_free(dir: &Path) -> bool {
    match fs::read_dir(dir) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => !dir.exists(),
    }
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

    fn workspace(names: &[(&str, &str)]) -> (TempDir, Workspace) {
        let dir = TempDir::new().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        );
        for (path, name) in names {
            write(
                dir.path(),
                &format!("{path}/package.json"),
                &format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
            );
        }
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        (dir, ws)
    }

    #[test]
    fn plain_paths_drop_only_the_windows_verbatim_prefix() {
        let verbatim = Path::new(r"\\?\C:\repo\apps");
        let unc = Path::new(r"\\?\UNC\server\share");
        if cfg!(windows) {
            assert_eq!(plain_path(verbatim), PathBuf::from(r"C:\repo\apps"));
        } else {
            assert_eq!(plain_path(verbatim), verbatim.to_path_buf());
        }
        assert_eq!(plain_path(unc), unc.to_path_buf());
        assert_eq!(
            plain_path(Path::new("/repo/apps")),
            PathBuf::from("/repo/apps")
        );
    }

    #[test]
    fn scaffolder_names_follow_npm_init() {
        assert_eq!(scaffolder_package("vite"), "create-vite");
        assert_eq!(scaffolder_package("vite@5"), "create-vite@5");
        assert_eq!(scaffolder_package("create-next-app"), "create-next-app");
        assert_eq!(scaffolder_package("@acme"), "@acme/create");
        assert_eq!(scaffolder_package("@acme/app@2"), "@acme/create-app@2");
        assert_eq!(scaffolder_package("@acme/create-app"), "@acme/create-app");
    }

    #[test]
    fn specs_split_scoped_names() {
        assert_eq!(split_spec("lodash"), ("lodash".into(), None));
        assert_eq!(
            split_spec("lodash@^4"),
            ("lodash".into(), Some("^4".into()))
        );
        assert_eq!(split_spec("@acme/ui"), ("@acme/ui".into(), None));
        assert_eq!(
            split_spec("@acme/ui@workspace:*"),
            ("@acme/ui".into(), Some("workspace:*".into()))
        );
    }

    #[test]
    fn links_use_each_managers_protocol() {
        assert_eq!(link_range("pnpm", false).unwrap(), "workspace:*");
        assert_eq!(link_range("yarn", false).unwrap(), "workspace:*");
        assert_eq!(link_range("yarn", true).unwrap(), "*");
        assert_eq!(link_range("npm", false).unwrap(), "*");
        assert!(link_range("deno", false).is_err());
        assert_eq!(link_spec(Some("workspace:^"), "*").unwrap(), "workspace:^");
        assert!(link_spec(Some("^1.0.0"), "workspace:*").is_err());
    }

    #[test]
    fn requested_workspace_packages_are_linked_not_fetched() {
        let (_dir, ws) = workspace(&[("packages/ui", "@acme/ui"), ("apps/web", "web")]);
        let (registry, linked) = split_requested(
            &ws,
            &["zod@3".into(), "@acme/ui".into(), "web@workspace:^".into()],
        );
        assert_eq!(registry, vec!["zod@3"]);
        assert_eq!(
            linked,
            vec![
                ("@acme/ui".to_string(), None),
                ("web".to_string(), Some("workspace:^".to_string()))
            ]
        );
    }

    #[test]
    fn writing_dependencies_keeps_order_and_indentation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("package.json");
        fs::write(
            &path,
            "{\n    \"name\": \"web\",\n    \"scripts\": {\"z\": \"1\", \"a\": \"2\"},\n    \"devDependencies\": {\"@acme/ui\": \"*\"},\n    \"private\": true\n}\n",
        )
        .unwrap();
        let changed = write_dependencies(
            &path,
            "dependencies",
            &[
                ("@acme/ui".to_string(), "workspace:*".to_string()),
                ("@acme/a".to_string(), "workspace:*".to_string()),
            ],
        )
        .unwrap();
        assert_eq!(changed, vec!["@acme/ui", "@acme/a"]);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("}\n"));
        assert!(text.contains("\n    \"name\": \"web\""), "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            vec![
                "name",
                "scripts",
                "devDependencies",
                "private",
                "dependencies"
            ]
        );
        let scripts: Vec<&String> = value["scripts"].as_object().unwrap().keys().collect();
        assert_eq!(scripts, vec!["z", "a"], "other objects keep their order");
        let deps: Vec<&String> = value["dependencies"].as_object().unwrap().keys().collect();
        assert_eq!(deps, vec!["@acme/a", "@acme/ui"]);
        assert_eq!(value["devDependencies"], serde_json::json!({}));
        // Writing the same thing again changes nothing.
        let again = write_dependencies(
            &path,
            "dependencies",
            &[("@acme/ui".to_string(), "workspace:*".to_string())],
        )
        .unwrap();
        assert!(again.is_empty());
    }

    #[test]
    fn names_are_set_in_place_or_first() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("package.json");
        fs::write(&path, "{\n  \"private\": true,\n  \"name\": \"x\"\n}").unwrap();
        write_name(&path, "@acme/admin").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "{\n  \"private\": true,\n  \"name\": \"@acme/admin\"\n}"
        );
        fs::write(&path, "{\"version\":\"0.0.0\"}").unwrap();
        write_name(&path, "admin").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "{\"name\":\"admin\",\"version\":\"0.0.0\"}",
            "a one-line manifest stays on one line"
        );
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["name", "version"]);
    }

    #[test]
    fn new_package_names_follow_the_workspace_scope() {
        let (_dir, ws) = workspace(&[
            ("packages/ui", "@acme/ui"),
            ("packages/utils", "@acme/utils"),
            ("apps/web", "web"),
        ]);
        assert_eq!(default_name(&ws, "apps/Admin"), "@acme/admin");
        let (_dir, ws) = workspace(&[("packages/ui", "@acme/ui"), ("apps/web", "web")]);
        assert_eq!(default_name(&ws, "apps/admin"), "admin");
    }

    #[test]
    fn package_names_are_validated() {
        for ok in ["admin", "@acme/admin", "a-b.c_d~e", "x1"] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "Admin", "@acme", "@acme/", ".x", "_x", "a b", "a/b", "@a/b/c",
        ] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn directories_resolve_inside_the_root() {
        let (dir, ws) = workspace(&[("apps/web", "web")]);
        let web = dir.path().join("apps/web");
        assert_eq!(
            relative_dir(&ws, dir.path(), "apps/admin").unwrap(),
            "apps/admin"
        );
        assert_eq!(relative_dir(&ws, &web, "../admin").unwrap(), "apps/admin");
        assert_eq!(relative_dir(&ws, &web, "./ui/").unwrap(), "apps/web/ui");
        assert!(relative_dir(&ws, dir.path(), ".").is_err());
        assert!(relative_dir(&ws, dir.path(), "../elsewhere").is_err());
    }

    #[test]
    fn targets_come_from_filters_or_the_current_member() {
        let (dir, ws) = workspace(&[("packages/ui", "@acme/ui"), ("apps/web", "web")]);
        let web = dir.path().join("apps/web");
        fs::create_dir_all(web.join("src")).unwrap();
        let here = targets(&ws, &[], &web.join("src")).unwrap().unwrap();
        assert_eq!(here.len(), 1);
        assert_eq!(here[0].name, "web");
        assert!(targets(&ws, &[], dir.path()).unwrap().is_none());
        let filtered = targets(&ws, &["./packages/*".into()], dir.path())
            .unwrap()
            .unwrap();
        assert_eq!(filtered[0].name, "@acme/ui");
        assert!(targets(&ws, &["nope".into()], dir.path()).is_err());
    }

    #[test]
    fn coverage_follows_the_member_patterns() {
        let (dir, ws) = workspace(&[("apps/web", "web")]);
        assert!(ws.covers("apps/admin"));
        assert!(!ws.covers("services/api"));
        assert!(!ws.covers("apps/.hidden"));
        assert!(!ws.covers("apps/admin/nested"));
        write(
            dir.path(),
            "package.json",
            r#"{"workspaces":["apps/**","!apps/legacy"]}"#,
        );
        let ws = Workspace::find(dir.path()).unwrap().unwrap();
        assert!(ws.covers("apps/a/b"));
        assert!(!ws.covers("apps/legacy"));
    }
}
