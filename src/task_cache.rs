//! Local task cache for `fnpm run --cache`.
//!
//! A task's key is a SHA-256 of everything that can change its result: the
//! package's files (tracked, or untracked and not ignored by git), the input
//! hashes of the workspace packages it depends on, the root files every
//! package builds with (lockfile, `tsconfig*.json`, ...), the script, the
//! package manager, the Node.js version, the platform and the build-time
//! environment variables (`NODE_ENV`, `VITE_*`, `NEXT_PUBLIC_*`, ...).
//!
//! A task's outputs need no configuration: they are the files it created or
//! modified inside its package directory, found by comparing a snapshot taken
//! before and after it ran. A successful task stores them with its output
//! log; on a hit fnpm restores the files and replays the log instead of
//! running it.
//!
//! The cache lives outside the repository (see [`cache_dir`]); nothing is
//! written into the project except the restored outputs. See
//! `docs/MONOREPO.md`.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

/// Bumped whenever the key or the entry layout changes, so old entries are
/// never misread.
pub const CACHE_VERSION: &str = "fnpm-task-cache/1";

/// Entries not used for this long are removed.
pub const MAX_IDLE: Duration = Duration::from_secs(7 * 24 * 3600);

/// Environment variables that build tools inline into their output.
const ENV_NAMES: [&str; 2] = ["NODE_ENV", "BABEL_ENV"];
const ENV_PREFIXES: [&str; 8] = [
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "NUXT_PUBLIC_",
    "PUBLIC_",
    "EXPO_PUBLIC_",
    "GATSBY_",
    "VUE_APP_",
];

/// Never part of a task's outputs: dependencies, VCS data and tool caches
/// that are large and machine-specific.
const SKIPPED_DIRS: [&str; 5] = ["node_modules", ".git", ".turbo", ".nx", ".fnpm"];
const SKIPPED_PATHS: [&str; 1] = [".next/cache"];

/// Where entries are stored: `FNPM_CACHE_DIR`, else the platform's user cache
/// directory (`~/Library/Caches/fnpm/tasks`, `$XDG_CACHE_HOME/fnpm/tasks` or
/// `~/.cache/fnpm/tasks`, `%LOCALAPPDATA%\fnpm\tasks`).
pub fn cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("FNPM_CACHE_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = || {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    };
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join("AppData").join("Local"))
    } else if cfg!(target_os = "macos") {
        home().join("Library").join("Caches")
    } else {
        std::env::var_os("XDG_CACHE_HOME")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".cache"))
    };
    base.join("fnpm").join("tasks")
}

fn hex(digest: impl AsRef<[u8]>) -> String {
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Feed a length-prefixed field, so `("ab", "c")` and `("a", "bc")` differ.
fn field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Hash the file at `path` (named `name` in the hash) into `hasher`.
fn hash_file(hasher: &mut Sha256, name: &str, path: &Path) {
    field(hasher, name.as_bytes());
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = fs::read_link(path).unwrap_or_default();
            field(hasher, b"link");
            field(hasher, target.to_string_lossy().as_bytes());
        }
        Ok(meta) if meta.is_file() => match fs::read(path) {
            Ok(content) => {
                field(hasher, b"file");
                field(hasher, &content);
            }
            Err(_) => field(hasher, b"unreadable"),
        },
        Ok(_) => field(hasher, b"other"),
        Err(_) => field(hasher, b"missing"),
    }
}

/// The input hash of a package: every file git sees in `dir` (tracked, or
/// untracked and not ignored), except those under `nested` (other
/// workspace packages inside it, relative to `dir`). Fails outside git.
pub fn package_hash(dir: &Path, nested: &[String]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["ls-files", "-co", "--exclude-standard", "-z"])
        .output()
        .context("cannot run git")?;
    if !out.status.success() {
        bail!(
            "the cache needs a git repository ({})",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut files: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .filter(|f| !nested.iter().any(|n| f.starts_with(&format!("{n}/"))))
        .collect();
    files.sort();
    files.dedup();
    let mut hasher = Sha256::new();
    for file in &files {
        hash_file(&mut hasher, file, &dir.join(file));
    }
    Ok(hex(hasher.finalize()))
}

/// The hash of the root files every package builds with.
pub fn global_hash(root: &Path) -> String {
    let mut names: Vec<String> = fs::read_dir(root)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| crate::affected::is_global(n))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let mut hasher = Sha256::new();
    for name in &names {
        hash_file(&mut hasher, name, &root.join(name));
    }
    hex(hasher.finalize())
}

/// The build-time environment variables, as sorted `(name, value)` pairs.
pub fn build_env() -> BTreeMap<String, String> {
    std::env::vars()
        .filter(|(k, _)| {
            ENV_NAMES.contains(&k.as_str()) || ENV_PREFIXES.iter().any(|p| k.starts_with(p))
        })
        .collect()
}

/// `node --version`, or `none`.
pub fn node_version() -> String {
    Command::new(if cfg!(windows) { "node.exe" } else { "node" })
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "none".to_string())
}

/// Everything that makes up a task's key.
#[derive(Debug, Clone)]
pub struct KeyInputs<'a> {
    pub package: &'a str,
    pub script: &'a str,
    pub command: &'a str,
    pub manager: &'a str,
    pub package_hash: &'a str,
    /// `(name, input hash)` of every workspace package it depends on.
    pub dependencies: &'a BTreeMap<String, String>,
    pub global_hash: &'a str,
    pub env: &'a BTreeMap<String, String>,
    pub node_version: &'a str,
}

pub fn task_key(inputs: &KeyInputs) -> String {
    let mut h = Sha256::new();
    for part in [
        CACHE_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH,
        inputs.node_version,
        inputs.manager,
        inputs.package,
        inputs.script,
        inputs.command,
        inputs.package_hash,
        inputs.global_hash,
    ] {
        field(&mut h, part.as_bytes());
    }
    for (name, hash) in inputs.dependencies {
        field(&mut h, name.as_bytes());
        field(&mut h, hash.as_bytes());
    }
    field(&mut h, b"env");
    for (name, value) in inputs.env {
        field(&mut h, name.as_bytes());
        field(&mut h, value.as_bytes());
    }
    hex(h.finalize())
}

// ------------------------------------------------------------- outputs

/// `(size, modified)` of every file under a package directory.
pub type Snapshot = HashMap<String, (u64, Option<SystemTime>)>;

/// Snapshot `dir`, leaving out `nested` packages and [`SKIPPED_DIRS`].
pub fn snapshot(dir: &Path, nested: &[String]) -> Snapshot {
    let mut out = Snapshot::new();
    walk(dir, "", nested, &mut out);
    out
}

fn walk(dir: &Path, rel: &str, nested: &[String], out: &mut Snapshot) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if SKIPPED_DIRS.contains(&name.as_str())
                || SKIPPED_PATHS.contains(&path.as_str())
                || nested.contains(&path)
            {
                continue;
            }
            walk(&entry.path(), &path, nested, out);
        } else if kind.is_file() {
            if let Ok(meta) = entry.metadata() {
                out.insert(path, (meta.len(), meta.modified().ok()));
            }
        }
    }
}

/// Files that are new in `after`, changed size or modification time, or were
/// written at or after `started` (a rewrite within the clock's resolution).
pub fn changed_files(before: &Snapshot, after: &Snapshot, started: SystemTime) -> Vec<String> {
    let mut files: Vec<String> = after
        .iter()
        .filter(|(path, now)| {
            before.get(*path) != Some(*now) || now.1.is_some_and(|m| m >= started)
        })
        .map(|(path, _)| path.clone())
        .collect();
    files.sort();
    files
}

// ------------------------------------------------------------- entries

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub version: String,
    pub package: String,
    pub script: String,
    pub command: String,
    pub created: String,
    pub duration_ms: u64,
    /// Output files, relative to the package directory.
    pub files: Vec<String>,
}

/// One line of a task's output: `true` for stderr.
pub type LogLine = (bool, String);

fn entry_dir(key: &str) -> PathBuf {
    cache_dir().join(&key[..2.min(key.len())]).join(key)
}

/// A relative path with only normal components (no `..`, no root).
fn safe_relative(rel: &str) -> Option<PathBuf> {
    let path = Path::new(rel);
    path.components()
        .all(|c| matches!(c, Component::Normal(_)))
        .then(|| path.to_path_buf())
}

/// A cache hit: an entry that can be restored.
#[derive(Debug)]
pub struct Hit {
    dir: PathBuf,
    pub meta: Meta,
}

/// Look `key` up.
pub fn lookup(key: &str) -> Option<Hit> {
    let dir = entry_dir(key);
    let meta: Meta = serde_json::from_str(&fs::read_to_string(dir.join("meta.json")).ok()?).ok()?;
    (meta.version == CACHE_VERSION).then_some(Hit { dir, meta })
}

impl Hit {
    /// The stored output, line by line.
    pub fn log(&self) -> Vec<LogLine> {
        fs::read_to_string(self.dir.join("output.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let (stream, text) = line.split_at(line.len().min(2));
                match stream {
                    "o " => Some((false, text.to_string())),
                    "e " => Some((true, text.to_string())),
                    _ => None,
                }
            })
            .collect()
    }

    /// Copy the outputs back into `package_dir`; returns how many files.
    pub fn restore(&self, package_dir: &Path) -> Result<usize> {
        let files_dir = self.dir.join("files");
        for rel in &self.meta.files {
            let rel_path =
                safe_relative(rel).ok_or_else(|| anyhow!("unsafe path in cache entry: {rel}"))?;
            let dest = package_dir.join(&rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            // Replace rather than write through: the destination may be a
            // read-only file or a hard link shared with something else.
            let _ = fs::remove_file(&dest);
            fs::copy(files_dir.join(&rel_path), &dest)
                .with_context(|| format!("cannot restore {}", dest.display()))?;
        }
        // Mark it used, for pruning.
        let _ = fs::write(self.dir.join("last_used"), b"");
        Ok(self.meta.files.len())
    }
}

/// Store a successful task's outputs and log under `key`. Concurrent stores
/// of the same key are harmless: the first one wins.
pub fn store(key: &str, package_dir: &Path, meta: &Meta, log: &[LogLine]) -> Result<()> {
    let final_dir = entry_dir(key);
    if final_dir.join("meta.json").is_file() {
        return Ok(());
    }
    let shard = final_dir
        .parent()
        .ok_or_else(|| anyhow!("bad cache path"))?
        .to_path_buf();
    fs::create_dir_all(&shard)?;
    let tmp = shard.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let files_dir = tmp.join("files");
        fs::create_dir_all(&files_dir)?;
        for rel in &meta.files {
            let rel_path =
                safe_relative(rel).ok_or_else(|| anyhow!("unsafe output path: {rel}"))?;
            let dest = files_dir.join(&rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(package_dir.join(&rel_path), &dest)
                .with_context(|| format!("cannot cache {rel}"))?;
        }
        let mut text = String::new();
        for (is_err, line) in log {
            text.push_str(if *is_err { "e " } else { "o " });
            text.push_str(line);
            text.push('\n');
        }
        fs::write(tmp.join("output.log"), text)?;
        // meta.json last: an entry without it is never read.
        fs::write(tmp.join("meta.json"), serde_json::to_vec_pretty(meta)?)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&tmp);
        return Err(e);
    }
    if fs::rename(&tmp, &final_dir).is_err() {
        // Someone stored it first.
        let _ = fs::remove_dir_all(&tmp);
    }
    Ok(())
}

/// Remove entries not used for `max_idle`, and abandoned temporary
/// directories. Returns how many entries were removed.
pub fn prune(max_idle: Duration) -> usize {
    let now = SystemTime::now();
    let idle = |path: &Path, limit: Duration| {
        fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > limit)
    };
    let mut removed = 0;
    let Ok(shards) = fs::read_dir(cache_dir()) else {
        return 0;
    };
    for shard in shards.flatten().filter(|s| s.path().is_dir()) {
        let Ok(entries) = fs::read_dir(shard.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let stale = if name.starts_with(".tmp-") {
                idle(&path, Duration::from_secs(3600))
            } else {
                let last_used = path.join("last_used");
                let marker = if last_used.exists() {
                    last_used
                } else {
                    path.join("meta.json")
                };
                idle(&marker, max_idle)
            };
            if stale && fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use tempfile::TempDir;

    fn inputs<'a>(
        deps: &'a BTreeMap<String, String>,
        env: &'a BTreeMap<String, String>,
        package_hash: &'a str,
    ) -> KeyInputs<'a> {
        KeyInputs {
            package: "ui",
            script: "build",
            command: "tsc",
            manager: "pnpm",
            package_hash,
            dependencies: deps,
            global_hash: "g",
            env,
            node_version: "v20.0.0",
        }
    }

    #[test]
    fn keys_change_with_every_input() {
        let deps = BTreeMap::new();
        let env = BTreeMap::new();
        let base = task_key(&inputs(&deps, &env, "p1"));
        assert_eq!(base, task_key(&inputs(&deps, &env, "p1")), "stable");
        assert_ne!(base, task_key(&inputs(&deps, &env, "p2")));

        let deps2: BTreeMap<String, String> = [("utils".to_string(), "h".to_string())].into();
        assert_ne!(base, task_key(&inputs(&deps2, &env, "p1")));

        let env2: BTreeMap<String, String> =
            [("NODE_ENV".to_string(), "production".to_string())].into();
        assert_ne!(base, task_key(&inputs(&deps, &env2, "p1")));

        let mut other = inputs(&deps, &env, "p1");
        other.command = "tsc -b";
        assert_ne!(base, task_key(&other));
        assert_eq!(base.len(), 64);
    }

    fn git_repo() -> Option<TempDir> {
        let dir = TempDir::new().unwrap();
        let ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir.path())
            .status()
            .is_ok_and(|s| s.success());
        ok.then_some(dir)
    }

    #[test]
    fn package_hash_follows_content_and_ignores_ignored_and_nested() {
        let Some(dir) = git_repo() else { return };
        let root = dir.path();
        fs::write(root.join(".gitignore"), "dist/\n").unwrap();
        fs::write(root.join("index.js"), "1").unwrap();
        let h1 = package_hash(root, &[]).unwrap();

        fs::create_dir_all(root.join("dist")).unwrap();
        fs::write(root.join("dist/out.js"), "built").unwrap();
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested/x.js"), "x").unwrap();
        assert_eq!(
            h1,
            package_hash(root, &["nested".to_string()]).unwrap(),
            "ignored outputs and nested packages are not inputs"
        );

        fs::write(root.join("index.js"), "2").unwrap();
        assert_ne!(h1, package_hash(root, &["nested".to_string()]).unwrap());
    }

    #[test]
    fn snapshots_find_what_a_task_wrote() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(root.join("src.js"), "src").unwrap();
        fs::create_dir_all(root.join("node_modules/dep")).unwrap();
        fs::create_dir_all(root.join("nested")).unwrap();
        let before = snapshot(root, &["nested".to_string()]);
        let started = SystemTime::now();
        std::thread::sleep(Duration::from_millis(20));

        fs::create_dir_all(root.join("dist")).unwrap();
        fs::write(root.join("dist/out.js"), "built").unwrap();
        fs::write(root.join("node_modules/dep/x.js"), "x").unwrap();
        fs::write(root.join("nested/y.js"), "y").unwrap();
        fs::create_dir_all(root.join(".next/cache")).unwrap();
        fs::write(root.join(".next/cache/big"), "z").unwrap();
        fs::write(root.join(".next/page.html"), "p").unwrap();
        let after = snapshot(root, &["nested".to_string()]);

        assert_eq!(
            changed_files(&before, &after, started),
            vec![".next/page.html", "dist/out.js"]
        );
    }

    #[test]
    #[serial]
    fn store_lookup_restore_and_prune() {
        let cache = TempDir::new().unwrap();
        std::env::set_var("FNPM_CACHE_DIR", cache.path());
        let pkg = TempDir::new().unwrap();
        fs::create_dir_all(pkg.path().join("dist")).unwrap();
        fs::write(pkg.path().join("dist/out.js"), "built").unwrap();
        let meta = Meta {
            version: CACHE_VERSION.to_string(),
            package: "ui".into(),
            script: "build".into(),
            command: "tsc".into(),
            created: "now".into(),
            duration_ms: 5,
            files: vec!["dist/out.js".into()],
        };
        let key = "ab".repeat(32);
        let log = vec![(false, "built ok".to_string()), (true, "warn".to_string())];
        store(&key, pkg.path(), &meta, &log).unwrap();
        // A second store of the same key is a no-op.
        store(&key, pkg.path(), &meta, &log).unwrap();

        let target = TempDir::new().unwrap();
        let hit = lookup(&key).expect("hit");
        assert_eq!(hit.log(), log);
        assert_eq!(hit.restore(target.path()).unwrap(), 1);
        assert_eq!(
            fs::read_to_string(target.path().join("dist/out.js")).unwrap(),
            "built"
        );
        assert!(lookup(&"cd".repeat(32)).is_none());

        assert_eq!(prune(MAX_IDLE), 0, "just used");
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(prune(Duration::ZERO), 1);
        assert!(lookup(&key).is_none());
        std::env::remove_var("FNPM_CACHE_DIR");
    }

    #[test]
    fn unsafe_paths_are_refused() {
        assert!(safe_relative("dist/a.js").is_some());
        assert!(safe_relative("../etc/passwd").is_none());
        assert!(safe_relative("/etc/passwd").is_none());
    }
}
