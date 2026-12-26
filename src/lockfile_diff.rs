//! Which workspace packages a lockfile change touches.
//!
//! A changed `pnpm-lock.yaml` or `package-lock.json` does not have to affect
//! every package: comparing the old and the new lockfile, an importer (a
//! workspace package) is affected when its own entry changed, or when any
//! package it resolves to, directly or transitively, has a different entry.
//!
//! Anything this cannot answer precisely falls back to "every package":
//! an unknown format, a change outside the per-package sections (overrides,
//! settings, catalogs, patches, lockfile version) and a change in the root
//! importer, whose dependencies (TypeScript, linters, test runners) every
//! package may use.

use anyhow::{anyhow, Result};
use serde_json::Value as Json;
use serde_yaml::Value as Yaml;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// The lockfiles that can be compared per importer.
pub fn is_supported(file: &str) -> bool {
    matches!(
        file,
        "pnpm-lock.yaml" | "package-lock.json" | "npm-shrinkwrap.json"
    )
}

#[derive(Debug, PartialEq)]
pub enum Impact {
    /// Importer paths (relative to the lockfile's directory, `/`-separated,
    /// never the root) whose resolved dependencies changed.
    Importers(BTreeSet<String>),
    /// Every package: why.
    Everything(String),
}

/// Compare two versions of `file`.
pub fn impact(file: &str, old: &str, new: &str) -> Impact {
    let result = if file == "pnpm-lock.yaml" {
        pnpm_impact(old, new)
    } else {
        npm_impact(old, new)
    };
    result.unwrap_or_else(|e| Impact::Everything(format!("{file}: {e}")))
}

fn finish(file: &str, importers: BTreeSet<String>, root: &str) -> Result<Impact> {
    if importers.contains(root) {
        return Ok(Impact::Everything(format!(
            "{file}: the root's dependencies changed"
        )));
    }
    Ok(Impact::Importers(importers))
}

// ---------------------------------------------------------------- pnpm

/// The sections that hold per-package data; any other top-level change
/// (settings, overrides, catalogs, patchedDependencies, lockfileVersion...)
/// can change every package. `time` only records publish dates.
const PNPM_SECTIONS: [&str; 4] = ["importers", "packages", "snapshots", "time"];
const PNPM_IMPORTER_DEPS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];
const PNPM_NODE_DEPS: [&str; 2] = ["dependencies", "optionalDependencies"];

struct PnpmLock {
    root: Yaml,
}

impl PnpmLock {
    fn parse(text: &str) -> Result<PnpmLock> {
        let root: Yaml = serde_yaml::from_str(text).map_err(|e| anyhow!("cannot parse: {e}"))?;
        if !root.is_mapping() {
            return Err(anyhow!("not a pnpm lockfile"));
        }
        Ok(PnpmLock { root })
    }

    fn section(&self, name: &str) -> Option<&serde_yaml::Mapping> {
        self.root.get(name).and_then(|v| v.as_mapping())
    }

    fn entry(&self, section: &str, key: &str) -> Option<&Yaml> {
        self.section(section).and_then(|m| m.get(key))
    }

    fn importers(&self) -> BTreeMap<String, &Yaml> {
        self.section("importers")
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.as_str()?.to_string(), v)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn has_node(&self, key: &str) -> bool {
        self.entry("snapshots", key).is_some() || self.entry("packages", key).is_some()
    }

    /// The `(name, version)` pairs an importer or node depends on.
    fn deps(entry: &Yaml, sections: &[&str]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for section in sections {
            let Some(map) = entry.get(*section).and_then(|v| v.as_mapping()) else {
                continue;
            };
            for (name, spec) in map {
                let Some(name) = name.as_str() else { continue };
                // v6+: `{ specifier, version }`; v5: the version itself.
                let version = spec
                    .get("version")
                    .and_then(|v| v.as_str())
                    .or_else(|| spec.as_str());
                if let Some(version) = version {
                    out.push((name.to_string(), version.to_string()));
                }
            }
        }
        out
    }

    /// The entry holding a node's own dependencies: its snapshot (v9) or its
    /// package (v5/v6).
    fn node_entry(&self, key: &str) -> Option<&Yaml> {
        self.entry("snapshots", key)
            .or_else(|| self.entry("packages", key))
    }
}

fn strip_peers(key: &str) -> &str {
    key.split('(').next().unwrap_or(key)
}

/// The lockfile keys a resolved dependency may have, across lockfile
/// versions: v9 `name@1.0.0(peer@2)`, v6 `/name@1.0.0(peer@2)`, v5
/// `/name/1.0.0`. Aliases (`version: other@1.0.0`) name their target.
/// Workspace links have none.
fn pnpm_candidates(name: &str, version: &str) -> Vec<String> {
    if version.starts_with("link:") {
        return Vec::new();
    }
    if version.starts_with('/') {
        return vec![version.to_string()];
    }
    let base = strip_peers(version);
    if base.get(1..).is_some_and(|rest| rest.contains('@')) {
        return vec![version.to_string(), format!("/{version}")];
    }
    vec![
        format!("{name}@{version}"),
        format!("/{name}@{version}"),
        format!("/{name}/{version}"),
    ]
}

fn pnpm_impact(old: &str, new: &str) -> Result<Impact> {
    let old = PnpmLock::parse(old)?;
    let new = PnpmLock::parse(new)?;

    // Top-level settings that apply to everything.
    let keys: BTreeSet<String> = [&old, &new]
        .iter()
        .filter_map(|l| l.root.as_mapping())
        .flat_map(|m| m.keys().filter_map(|k| k.as_str().map(str::to_string)))
        .collect();
    for key in keys {
        if !PNPM_SECTIONS.contains(&key.as_str()) && old.root.get(&key) != new.root.get(&key) {
            return Ok(Impact::Everything(format!("pnpm-lock.yaml: {key} changed")));
        }
    }

    let old_importers = old.importers();
    let new_importers = new.importers();
    let paths: BTreeSet<&String> = old_importers.keys().chain(new_importers.keys()).collect();

    // A node is dirty when any of its entries differs between the two files.
    let mut dirty_cache: BTreeMap<String, bool> = BTreeMap::new();
    let mut is_dirty = |key: &str| -> bool {
        if let Some(&d) = dirty_cache.get(key) {
            return d;
        }
        let base = strip_peers(key);
        let d = old.entry("snapshots", key) != new.entry("snapshots", key)
            || old.entry("packages", key) != new.entry("packages", key)
            || old.entry("packages", base) != new.entry("packages", base);
        dirty_cache.insert(key.to_string(), d);
        d
    };

    let mut affected = BTreeSet::new();
    for path in paths {
        let (before, after) = (old_importers.get(path), new_importers.get(path));
        if before != after {
            affected.insert(path.clone());
            continue;
        }
        let Some(entry) = after else { continue };

        let mut queue: VecDeque<(String, String)> =
            PnpmLock::deps(entry, &PNPM_IMPORTER_DEPS).into();
        let mut seen: HashSet<String> = HashSet::new();
        let mut hit = false;
        while let Some((name, version)) = queue.pop_front() {
            let candidates = pnpm_candidates(&name, &version);
            if candidates.is_empty() {
                continue; // workspace link: covered by the workspace graph
            }
            let Some(key) = candidates
                .iter()
                .find(|k| old.has_node(k) || new.has_node(k))
            else {
                // A resolution the lockfile does not describe: be safe.
                hit = true;
                break;
            };
            if !seen.insert(key.clone()) {
                continue;
            }
            if is_dirty(key) {
                hit = true;
                break;
            }
            for lock in [&old, &new] {
                if let Some(node) = lock.node_entry(key) {
                    queue.extend(PnpmLock::deps(node, &PNPM_NODE_DEPS));
                }
            }
        }
        if hit {
            affected.insert(path.clone());
        }
    }
    finish("pnpm-lock.yaml", affected, ".")
}

// ----------------------------------------------------------------- npm

const NPM_IMPORTER_DEPS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];
const NPM_NODE_DEPS: [&str; 3] = ["dependencies", "optionalDependencies", "peerDependencies"];

fn npm_packages(lock: &Json) -> Result<&serde_json::Map<String, Json>> {
    lock.get("packages")
        .and_then(|p| p.as_object())
        .ok_or_else(|| anyhow!("lockfileVersion 1 is not compared per package"))
}

/// Where npm finds `name` for the package installed at `from`: the nearest
/// `node_modules/<name>` walking up from it.
fn npm_resolve(packages: &serde_json::Map<String, Json>, from: &str, name: &str) -> Option<String> {
    let mut dir = from.to_string();
    loop {
        let candidate = if dir.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{dir}/node_modules/{name}")
        };
        if packages.contains_key(&candidate) {
            return Some(candidate);
        }
        if dir.is_empty() {
            return None;
        }
        dir = match dir.rfind('/') {
            Some(i) => dir[..i].to_string(),
            None => String::new(),
        };
    }
}

fn npm_dep_names(entry: &Json, sections: &[&str]) -> Vec<String> {
    sections
        .iter()
        .filter_map(|s| entry.get(*s).and_then(|d| d.as_object()))
        .flat_map(|d| d.keys().cloned())
        .collect()
}

fn npm_impact(old: &str, new: &str) -> Result<Impact> {
    let old: Json = serde_json::from_str(old).map_err(|e| anyhow!("cannot parse: {e}"))?;
    let new: Json = serde_json::from_str(new).map_err(|e| anyhow!("cannot parse: {e}"))?;
    if old.get("lockfileVersion") != new.get("lockfileVersion") {
        return Ok(Impact::Everything(
            "package-lock.json: lockfileVersion changed".to_string(),
        ));
    }
    let (old_pkgs, new_pkgs) = (npm_packages(&old)?, npm_packages(&new)?);

    // Importers: the root ("") and every workspace package, i.e. the
    // entries that are not installed copies under node_modules.
    let importers: BTreeSet<&String> = old_pkgs
        .keys()
        .chain(new_pkgs.keys())
        .filter(|k| !k.starts_with("node_modules/") && !k.contains("/node_modules/"))
        .collect();

    let dirty = |key: &str| old_pkgs.get(key) != new_pkgs.get(key);

    let mut affected = BTreeSet::new();
    for path in importers {
        if dirty(path) {
            affected.insert(path.clone());
            continue;
        }
        let mut queue: VecDeque<(String, String)> = VecDeque::new(); // (from, name)
        for lock in [old_pkgs, new_pkgs] {
            if let Some(entry) = lock.get(path.as_str()) {
                for name in npm_dep_names(entry, &NPM_IMPORTER_DEPS) {
                    queue.push_back((path.clone(), name));
                }
            }
        }
        let mut seen: HashSet<String> = HashSet::new();
        let mut hit = false;
        'walk: while let Some((from, name)) = queue.pop_front() {
            for lock in [old_pkgs, new_pkgs] {
                let Some(key) = npm_resolve(lock, &from, &name) else {
                    continue; // not installed (optional or peer)
                };
                if !seen.insert(key.clone()) {
                    continue;
                }
                if dirty(&key) {
                    hit = true;
                    break 'walk;
                }
                let Some(entry) = lock.get(&key) else {
                    continue;
                };
                // A link points at a workspace package: the graph covers it.
                if entry.get("link").and_then(|l| l.as_bool()) == Some(true) {
                    continue;
                }
                for dep in npm_dep_names(entry, &NPM_NODE_DEPS) {
                    queue.push_back((key.clone(), dep));
                }
            }
        }
        if hit {
            affected.insert(path.clone());
        }
    }
    finish("package-lock.json", affected, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn importers(list: &[&str]) -> Impact {
        Impact::Importers(list.iter().map(|s| s.to_string()).collect())
    }

    const PNPM_V9: &str = r#"
lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
importers:
  .:
    devDependencies:
      typescript:
        specifier: ^5
        version: 5.4.0
  apps/web:
    dependencies:
      '@acme/ui':
        specifier: workspace:*
        version: link:../../packages/ui
      react-dom:
        specifier: ^18
        version: 18.2.0(react@18.2.0)
  packages/ui:
    dependencies:
      react:
        specifier: ^18
        version: 18.2.0
  packages/utils:
    dependencies:
      lodash:
        specifier: ^4
        version: 4.17.21
packages:
  typescript@5.4.0:
    resolution: {integrity: sha512-ts}
  react@18.2.0:
    resolution: {integrity: sha512-react}
  react-dom@18.2.0:
    resolution: {integrity: sha512-dom}
  loose-envify@1.4.0:
    resolution: {integrity: sha512-le}
  lodash@4.17.21:
    resolution: {integrity: sha512-lodash}
snapshots:
  typescript@5.4.0: {}
  react@18.2.0:
    dependencies:
      loose-envify: 1.4.0
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
  loose-envify@1.4.0: {}
  lodash@4.17.21: {}
"#;

    #[test]
    fn pnpm_unchanged_lockfile_affects_nothing() {
        assert_eq!(impact("pnpm-lock.yaml", PNPM_V9, PNPM_V9), importers(&[]));
    }

    #[test]
    fn pnpm_transitive_bump_affects_only_its_dependents() {
        // loose-envify 1.4.0 → 1.4.1, reached by react (ui) and react-dom (web).
        let new = PNPM_V9
            .replace("loose-envify: 1.4.0", "loose-envify: 1.4.1")
            .replace("loose-envify@1.4.0:", "loose-envify@1.4.1:");
        assert_eq!(
            impact("pnpm-lock.yaml", PNPM_V9, &new),
            importers(&["apps/web", "packages/ui"])
        );
    }

    #[test]
    fn pnpm_direct_bump_affects_its_importer() {
        let new = PNPM_V9
            .replace("version: 4.17.21", "version: 4.17.22")
            .replace("lodash@4.17.21", "lodash@4.17.22");
        assert_eq!(
            impact("pnpm-lock.yaml", PNPM_V9, &new),
            importers(&["packages/utils"])
        );
    }

    #[test]
    fn pnpm_integrity_change_counts() {
        let new = PNPM_V9.replace("sha512-lodash", "sha512-other");
        assert_eq!(
            impact("pnpm-lock.yaml", PNPM_V9, &new),
            importers(&["packages/utils"])
        );
    }

    #[test]
    fn pnpm_root_or_settings_changes_affect_everything() {
        let new = PNPM_V9
            .replace("version: 5.4.0", "version: 5.5.0")
            .replace("typescript@5.4.0", "typescript@5.5.0");
        assert!(matches!(
            impact("pnpm-lock.yaml", PNPM_V9, &new),
            Impact::Everything(r) if r.contains("root")
        ));
        let new = PNPM_V9.replace("autoInstallPeers: true", "autoInstallPeers: false");
        assert!(matches!(
            impact("pnpm-lock.yaml", PNPM_V9, &new),
            Impact::Everything(r) if r.contains("settings changed")
        ));
        assert!(matches!(
            impact("pnpm-lock.yaml", PNPM_V9, "{{{"),
            Impact::Everything(_)
        ));
    }

    #[test]
    fn pnpm_v6_and_v5_keys() {
        let v6 = r#"
lockfileVersion: '6.0'
importers:
  a:
    dependencies:
      react:
        specifier: ^18
        version: 18.2.0
  b:
    dependencies:
      left-pad:
        specifier: ^1
        version: 1.3.0
packages:
  /react@18.2.0:
    resolution: {integrity: sha512-react}
    dependencies:
      loose-envify: 1.4.0
  /loose-envify@1.4.0:
    resolution: {integrity: sha512-le}
  /left-pad@1.3.0:
    resolution: {integrity: sha512-lp}
"#;
        let new = v6.replace("sha512-le", "sha512-le2");
        assert_eq!(impact("pnpm-lock.yaml", v6, &new), importers(&["a"]));

        let v5 = r#"
lockfileVersion: 5.4
importers:
  a:
    specifiers:
      react: ^18
    dependencies:
      react: 18.2.0
  b:
    specifiers: {}
packages:
  /react/18.2.0:
    resolution: {integrity: sha512-react}
"#;
        let new = v5.replace("sha512-react", "sha512-x");
        assert_eq!(impact("pnpm-lock.yaml", v5, &new), importers(&["a"]));
    }

    #[test]
    fn pnpm_aliases_resolve_to_their_target() {
        assert_eq!(
            pnpm_candidates("sw", "string-width@4.2.3"),
            vec!["string-width@4.2.3", "/string-width@4.2.3"]
        );
        assert_eq!(
            pnpm_candidates("dom", "18.2.0(react@18.2.0)")[0],
            "dom@18.2.0(react@18.2.0)"
        );
        assert!(pnpm_candidates("ui", "link:../ui").is_empty());
    }

    const NPM_V3: &str = r#"{
  "name": "root",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "root", "workspaces": ["apps/*", "packages/*"], "devDependencies": {"typescript": "^5"}},
    "apps/web": {"name": "web", "dependencies": {"@acme/ui": "*", "react-dom": "^18"}},
    "packages/ui": {"name": "@acme/ui", "dependencies": {"react": "^18"}},
    "packages/utils": {"name": "@acme/utils", "dependencies": {"lodash": "^4"}},
    "node_modules/@acme/ui": {"resolved": "packages/ui", "link": true},
    "node_modules/typescript": {"version": "5.4.0", "integrity": "sha512-ts"},
    "node_modules/react": {"version": "18.2.0", "dependencies": {"loose-envify": "^1.1.0"}},
    "node_modules/react-dom": {"version": "18.2.0", "dependencies": {"react": "^18"}},
    "node_modules/loose-envify": {"version": "1.4.0"},
    "node_modules/lodash": {"version": "4.17.21"},
    "packages/utils/node_modules/lodash": {"version": "3.10.1"}
  }
}"#;

    #[test]
    fn npm_unchanged_lockfile_affects_nothing() {
        assert_eq!(impact("package-lock.json", NPM_V3, NPM_V3), importers(&[]));
    }

    #[test]
    fn npm_transitive_bump_affects_only_its_dependents() {
        let new = NPM_V3.replace(
            r#""node_modules/loose-envify": {"version": "1.4.0"}"#,
            r#""node_modules/loose-envify": {"version": "1.4.1"}"#,
        );
        assert_eq!(
            impact("package-lock.json", NPM_V3, &new),
            importers(&["apps/web", "packages/ui"])
        );
    }

    #[test]
    fn npm_nested_copies_win_over_hoisted_ones() {
        // utils resolves its own nested lodash, so a bump of the hoisted one
        // does not touch it (and nobody else uses lodash).
        let new = NPM_V3.replace(
            r#""node_modules/lodash": {"version": "4.17.21"}"#,
            r#""node_modules/lodash": {"version": "4.17.22"}"#,
        );
        assert_eq!(impact("package-lock.json", NPM_V3, &new), importers(&[]));
        let new = NPM_V3.replace("3.10.1", "3.10.2");
        assert_eq!(
            impact("package-lock.json", NPM_V3, &new),
            importers(&["packages/utils"])
        );
    }

    #[test]
    fn npm_root_and_version_changes_affect_everything() {
        let new = NPM_V3.replace(r#""version": "5.4.0""#, r#""version": "5.5.0""#);
        assert!(matches!(
            impact("package-lock.json", NPM_V3, &new),
            Impact::Everything(r) if r.contains("root")
        ));
        let new = NPM_V3.replace(r#""lockfileVersion": 3"#, r#""lockfileVersion": 2"#);
        assert!(matches!(
            impact("package-lock.json", NPM_V3, &new),
            Impact::Everything(_)
        ));
        let v1 = r#"{"lockfileVersion": 1, "dependencies": {}}"#;
        assert!(matches!(
            impact("package-lock.json", v1, v1),
            Impact::Everything(r) if r.contains("lockfileVersion 1")
        ));
    }
}
