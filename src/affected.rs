//! Packages changed since a git ref: the `[ref]` `--filter` selector and
//! `--affected`.
//!
//! The changed files are those between the merge base of `<ref>` and the
//! head and the head itself: by default the working tree (committed, staged,
//! unstaged and untracked changes), or a commit with `--head`. A file belongs
//! to the workspace package whose directory contains it (the deepest one).
//! A change to a root file that every package builds with (the lockfile, the
//! root `package.json`, `nx.json`, `tsconfig*.json`, ...) changes every package, except
//! `pnpm-lock.yaml` and `package-lock.json`, which are compared per package
//! (see `lockfile_diff`).

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::lockfile_diff::{self, Impact};
use crate::workspace::{glob_segment, Workspace};

/// Root files that every package depends on.
const GLOBAL_FILES: [&str; 21] = [
    "package.json",
    "pnpm-workspace.yaml",
    "nx.json",
    "pnpm-lock.yaml",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "bunfig.toml",
    "deno.json",
    "deno.jsonc",
    "deno.lock",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pnpmfile.cjs",
    ".nvmrc",
    ".node-version",
    ".tool-versions",
    "tsconfig*.json",
];

#[derive(Debug, Clone, Serialize)]
pub struct Changes {
    /// The ref as given (`main`, `origin/main`, a sha).
    pub base: String,
    /// The commit the changes are counted from.
    pub merge_base: String,
    /// The compared commit; `None` = the working tree.
    pub head: Option<String>,
    /// Changed files inside the workspace, relative to its root.
    pub changed_files: Vec<String>,
    /// Packages with a changed file, sorted.
    pub changed_packages: Vec<String>,
    /// Changed root files that change every package.
    pub global_changes: Vec<String>,
    /// Changed lockfiles compared per package.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lockfiles: Vec<LockfileImpact>,
}

/// What a changed lockfile did to the workspace packages.
#[derive(Debug, Clone, Serialize)]
pub struct LockfileImpact {
    pub file: String,
    /// Packages whose resolved dependencies changed.
    pub packages: Vec<String>,
    /// Set when the change could not be narrowed down: every package is
    /// affected, and this says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affects_all_because: Option<String>,
}

impl Changes {
    /// The packages the changes touch: every package when a global file
    /// changed.
    pub fn packages(&self, ws: &Workspace) -> BTreeSet<String> {
        if self.global_changes.is_empty() {
            self.changed_packages
                .iter()
                .chain(self.lockfiles.iter().flat_map(|l| l.packages.iter()))
                .cloned()
                .collect()
        } else {
            ws.packages.iter().map(|p| p.name.clone()).collect()
        }
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .context("cannot run git (is it installed?)")
}

fn git_ok(dir: &Path, args: &[&str]) -> Result<Option<String>> {
    let out = git(dir, args)?;
    Ok(out
        .status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

/// NUL-separated output of a git command, or its error.
fn git_files(dir: &Path, args: &[&str]) -> Result<Vec<String>> {
    let out = git(dir, args)?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

fn verify_commit(dir: &Path, reference: &str) -> Result<Option<String>> {
    git_ok(
        dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{reference}^{{commit}}"),
        ],
    )
}

/// The ref `--affected` compares with when `--base` is not given: the pull
/// request's target branch on GitHub Actions (`GITHUB_BASE_REF`), else
/// `main` or `master`, local or on `origin`.
pub fn default_base(root: &Path) -> Result<String> {
    let mut candidates = Vec::new();
    if let Ok(target) = std::env::var("GITHUB_BASE_REF") {
        if !target.is_empty() {
            candidates.push(format!("origin/{target}"));
            candidates.push(target);
        }
    }
    for branch in ["main", "master"] {
        candidates.push(branch.to_string());
        candidates.push(format!("origin/{branch}"));
    }
    for candidate in &candidates {
        if verify_commit(root, candidate)?.is_some() {
            return Ok(candidate.clone());
        }
    }
    Err(anyhow!(
        "--affected: no main or master branch to compare with; pass --base <ref>"
    ))
}

/// Compute what changed in `ws` since `base`.
pub fn changes(ws: &Workspace, base: &str, head: Option<&str>) -> Result<Changes> {
    let toplevel = git_ok(&ws.root, &["rev-parse", "--show-toplevel"])?
        .ok_or_else(|| anyhow!("{} is not in a git repository", ws.root.display()))?;
    let toplevel = PathBuf::from(toplevel);
    let toplevel = std::fs::canonicalize(&toplevel).unwrap_or(toplevel);

    // A ref is a git argument: one that looks like an option (git refuses
    // such names anyway) could smuggle a flag into `git diff`.
    for reference in std::iter::once(base).chain(head) {
        if reference.is_empty() || reference.starts_with('-') {
            bail!("invalid git ref {reference:?}");
        }
    }
    if verify_commit(&toplevel, base)?.is_none() {
        bail!("unknown git ref {base:?}");
    }
    let head_ref = head.unwrap_or("HEAD");
    if verify_commit(&toplevel, head_ref)?.is_none() {
        bail!("unknown git ref {head_ref:?}");
    }
    let merge_base = git_ok(&toplevel, &["merge-base", base, head_ref])?.ok_or_else(|| {
        anyhow!(
            "{base} and {head_ref} have no common commit; in a shallow clone, fetch the history (actions/checkout: fetch-depth: 0)"
        )
    })?;

    let mut files: BTreeSet<String> = BTreeSet::new();
    match head {
        Some(head) => files.extend(git_files(
            &toplevel,
            &[
                "diff",
                "--name-only",
                "--no-renames",
                "-z",
                &merge_base,
                head,
            ],
        )?),
        None => {
            files.extend(git_files(
                &toplevel,
                &["diff", "--name-only", "--no-renames", "-z", &merge_base],
            )?);
            files.extend(git_files(
                &toplevel,
                &["ls-files", "--others", "--exclude-standard", "-z"],
            )?);
        }
    }

    let mut changed_files = Vec::new();
    let mut changed_packages = BTreeSet::new();
    let mut global_changes = Vec::new();
    let mut lockfiles = Vec::new();
    for file in files {
        let Some(rel) = relative_to_root(&toplevel, &ws.root, &file) else {
            continue;
        };
        if lockfile_diff::is_supported(&rel) {
            let lockfile = lockfile_impact(ws, &rel, &file, &toplevel, &merge_base, head);
            if lockfile.affects_all_because.is_some() {
                global_changes.push(rel.clone());
            }
            lockfiles.push(lockfile);
        } else if is_global(&rel) {
            // A root file never belongs to a member below the root, so a
            // global file changes everything even when the root is a member.
            global_changes.push(rel.clone());
        }
        if let Some(name) = owner(ws, &rel) {
            changed_packages.insert(name);
        }
        changed_files.push(rel);
    }

    Ok(Changes {
        base: base.to_string(),
        merge_base,
        head: head.map(str::to_string),
        changed_files,
        changed_packages: changed_packages.into_iter().collect(),
        global_changes,
        lockfiles,
    })
}

/// Compare a changed lockfile at the merge base with the head.
fn lockfile_impact(
    ws: &Workspace,
    rel: &str,
    git_path: &str,
    toplevel: &Path,
    merge_base: &str,
    head: Option<&str>,
) -> LockfileImpact {
    let everything = |why: String| LockfileImpact {
        file: rel.to_string(),
        packages: Vec::new(),
        affects_all_because: Some(why),
    };
    let Some(old) = git_show(toplevel, merge_base, git_path) else {
        return everything(format!("{rel} is new"));
    };
    let new = match head {
        Some(head) => git_show(toplevel, head, git_path),
        None => std::fs::read_to_string(ws.root.join(rel)).ok(),
    };
    let Some(new) = new else {
        return everything(format!("{rel} was removed"));
    };
    match lockfile_diff::impact(rel, &old, &new) {
        Impact::Everything(why) => everything(why),
        Impact::Importers(paths) => LockfileImpact {
            file: rel.to_string(),
            // Importers that are no longer workspace packages are left out.
            packages: ws
                .packages
                .iter()
                .filter(|p| paths.contains(&p.path))
                .map(|p| p.name.clone())
                .collect(),
            affects_all_because: None,
        },
    }
}

/// A file's content at a commit, or `None` when it does not exist there.
fn git_show(toplevel: &Path, commit: &str, git_path: &str) -> Option<String> {
    let out = git(toplevel, &["show", &format!("{commit}:{git_path}")]).ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `file` (relative to the git top level) relative to the workspace root,
/// `/`-separated; `None` when it is outside the workspace.
fn relative_to_root(toplevel: &Path, root: &Path, file: &str) -> Option<String> {
    let abs = toplevel.join(file);
    let rel = abs.strip_prefix(root).ok()?;
    let segs: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    (!segs.is_empty()).then(|| segs.join("/"))
}

/// The package whose directory contains `rel` (the deepest one).
fn owner(ws: &Workspace, rel: &str) -> Option<String> {
    ws.packages
        .iter()
        .filter(|p| p.path == "." || rel.starts_with(&format!("{}/", p.path)))
        .max_by_key(|p| if p.path == "." { 0 } else { p.path.len() })
        .map(|p| p.name.clone())
}

/// A root-level file every package builds with.
pub fn is_global(rel: &str) -> bool {
    !rel.contains('/') && GLOBAL_FILES.iter().any(|g| glob_segment(g, rel))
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

    fn run(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    fn git_available() -> bool {
        Command::new("git").arg("--version").output().is_ok()
    }

    /// web → ui → utils, api → utils, committed on `main`, then a `feature`
    /// branch is checked out.
    fn repo() -> TempDir {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"private":true,"workspaces":["apps/*","packages/*"]}"#,
        );
        write(
            root,
            "apps/web/package.json",
            r#"{"name":"web","dependencies":{"ui":"*"}}"#,
        );
        write(
            root,
            "apps/api/package.json",
            r#"{"name":"api","dependencies":{"utils":"*"}}"#,
        );
        write(
            root,
            "packages/ui/package.json",
            r#"{"name":"ui","dependencies":{"utils":"*"}}"#,
        );
        write(root, "packages/utils/package.json", r#"{"name":"utils"}"#);
        write(root, "packages/utils/index.js", "module.exports = 1;\n");
        write(root, "README.md", "# repo\n");
        run(root, &["init", "-q", "-b", "main"]);
        run(root, &["config", "user.email", "test@example.com"]);
        run(root, &["config", "user.name", "test"]);
        run(root, &["config", "commit.gpgsign", "false"]);
        run(root, &["add", "-A"]);
        run(root, &["commit", "-q", "-m", "init"]);
        run(root, &["checkout", "-q", "-b", "feature"]);
        dir
    }

    fn ws(dir: &TempDir) -> Workspace {
        Workspace::find(dir.path()).unwrap().unwrap()
    }

    #[test]
    fn nothing_changed() {
        if !git_available() {
            return;
        }
        let dir = repo();
        let ws = ws(&dir);
        let c = changes(&ws, "main", None).unwrap();
        assert!(c.changed_files.is_empty());
        assert!(c.packages(&ws).is_empty());
    }

    #[test]
    fn working_tree_and_untracked_changes_count() {
        if !git_available() {
            return;
        }
        let dir = repo();
        write(dir.path(), "packages/ui/new.js", "export {}\n");
        write(dir.path(), "README.md", "# changed\n");
        let ws = ws(&dir);
        let c = changes(&ws, "main", None).unwrap();
        assert_eq!(c.changed_packages, vec!["ui"]);
        assert!(c.global_changes.is_empty(), "README is not global");
        assert_eq!(c.changed_files, vec!["README.md", "packages/ui/new.js"]);
    }

    #[test]
    fn committed_changes_with_head() {
        if !git_available() {
            return;
        }
        let dir = repo();
        write(dir.path(), "apps/api/server.js", "\n");
        run(dir.path(), &["add", "-A"]);
        run(dir.path(), &["commit", "-q", "-m", "api"]);
        // Uncommitted change, ignored when comparing commits.
        write(dir.path(), "packages/ui/wip.js", "\n");
        let ws = ws(&dir);
        let c = changes(&ws, "main", Some("HEAD")).unwrap();
        assert_eq!(c.changed_packages, vec!["api"]);
        assert_eq!(c.head.as_deref(), Some("HEAD"));
    }

    #[test]
    fn lockfile_changes_change_everything() {
        if !git_available() {
            return;
        }
        let dir = repo();
        write(dir.path(), "package-lock.json", "{}\n");
        let ws = ws(&dir);
        let c = changes(&ws, "main", None).unwrap();
        assert_eq!(c.global_changes, vec!["package-lock.json"]);
        assert_eq!(c.packages(&ws).len(), 4);
    }

    #[test]
    fn unknown_refs_are_errors() {
        if !git_available() {
            return;
        }
        let dir = repo();
        let err = changes(&ws(&dir), "nope", None).unwrap_err().to_string();
        assert!(err.contains("unknown git ref \"nope\""), "{err}");
        for bad in ["--output=/tmp/x", "-p", ""] {
            let err = changes(&ws(&dir), "main", Some(bad))
                .unwrap_err()
                .to_string();
            assert!(err.contains("invalid git ref"), "{bad}: {err}");
            let err = changes(&ws(&dir), bad, None).unwrap_err().to_string();
            assert!(err.contains("invalid git ref"), "{bad}: {err}");
        }
    }

    #[test]
    fn default_base_finds_main() {
        if !git_available() {
            return;
        }
        let dir = repo();
        std::env::remove_var("GITHUB_BASE_REF");
        assert_eq!(default_base(dir.path()).unwrap(), "main");
    }

    #[test]
    fn global_files() {
        assert!(is_global("pnpm-lock.yaml"));
        assert!(is_global("tsconfig.base.json"));
        assert!(!is_global("README.md"));
        assert!(!is_global("docs/package.json"));
    }
}
