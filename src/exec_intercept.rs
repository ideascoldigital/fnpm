//! Intercept package executors: `npx`, `pnpx`, `bunx`, `dx` and their
//! subcommand forms (`npm exec`/`npm x`, `pnpm dlx`, `yarn dlx`, `bun x`,
//! `deno x`, `deno run npm:<pkg>`).
//!
//! Executors download a package and run its code in one step, so they skip
//! every check `fnpm add` does. The shell hooks route them to
//! `fnpm intercept <tool> <args...>`: this module works out which packages
//! the invocation will fetch, so they can be audited first, and finds the real
//! binary to run afterwards with the arguments untouched.

use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};

/// Standalone executor binaries fnpm installs a hook for, whatever the
/// project's package manager is.
pub const EXECUTORS: &[&str] = &["npx", "pnpx", "bunx", "dx"];

/// Marker written into every hook fnpm generates. Used to skip our own hooks
/// when looking for the real binary on PATH.
pub const HOOK_MARKER: &str = "FNPM Hook";

/// What an executor invocation is about to fetch and run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExecPlan {
    /// npm registry specs (`name`, `name@range`, `@scope/name@tag`) to audit.
    pub packages: Vec<String>,
    /// Specs fnpm cannot audit from the registry: git repos, URLs, tarballs.
    pub remote: Vec<String>,
    /// Specs from another registry (JSR) the npm scanner cannot read.
    pub jsr: Vec<String>,
    /// The executor runs an already-installed project binary when there is
    /// one (npx, bunx), so a package found in `node_modules` is not fetched.
    pub prefers_local: bool,
}

impl ExecPlan {
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty() && self.remote.is_empty() && self.jsr.is_empty()
    }
}

/// How a spec given to an executor will be resolved.
#[derive(Debug, PartialEq, Eq)]
enum SpecKind {
    /// From the npm registry (the `npm:` prefix already stripped).
    Registry(String),
    /// From JSR (`jsr:@scope/name`).
    Jsr,
    /// A path on disk: nothing is downloaded.
    Local,
    /// Git, GitHub shorthand, URL or tarball: downloaded, not from the registry.
    Remote,
}

fn classify(spec: &str) -> SpecKind {
    if let Some(rest) = spec.strip_prefix("npm:") {
        return classify(rest);
    }
    if spec.starts_with("jsr:") {
        return SpecKind::Jsr;
    }
    if spec.starts_with('.')
        || spec.starts_with('/')
        || spec.starts_with('~')
        || spec.starts_with("file:")
        || is_windows_path(spec)
    {
        return SpecKind::Local;
    }
    let remote_prefixes = ["git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:"];
    if spec.contains("://") || remote_prefixes.iter().any(|p| spec.starts_with(p)) {
        return SpecKind::Remote;
    }
    let name = package_name(spec);
    // `user/repo` (no leading @) is npm's GitHub shorthand.
    if !name.starts_with('@') && name.contains('/') {
        return SpecKind::Remote;
    }
    if name.ends_with(".tgz") || name.ends_with(".tar.gz") {
        return SpecKind::Remote;
    }
    SpecKind::Registry(spec.to_string())
}

fn is_windows_path(spec: &str) -> bool {
    let bytes = spec.as_bytes();
    bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// `name` from `name@range` / `@scope/name@range`.
pub fn package_name(spec: &str) -> &str {
    let spec = spec.strip_prefix("npm:").unwrap_or(spec);
    let search_from = usize::from(spec.starts_with('@'));
    match spec[search_from..].find('@') {
        Some(i) => &spec[..search_from + i],
        None => spec,
    }
}

/// Does the spec pin a version, range or tag (`foo@1`, `@a/b@next`)?
fn has_version(spec: &str) -> bool {
    let spec = spec.strip_prefix("npm:").unwrap_or(spec);
    package_name(spec).len() < spec.len()
}

/// Flag tables for one executor's argument parser.
struct Flags {
    /// Flags whose value is a package to fetch (`-p foo`, `--package=foo`).
    package: &'static [&'static str],
    /// Other flags that take a separate value, so it is not read as the command.
    value: &'static [&'static str],
}

struct Parsed {
    flag_packages: Vec<String>,
    command: Option<String>,
}

/// Walk `args` up to the first positional (the command / package spec).
fn parse(args: &[String], flags: &Flags) -> Parsed {
    let mut flag_packages = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            return Parsed {
                flag_packages,
                command: iter.next().cloned(),
            };
        }
        if !arg.starts_with('-') || arg == "-" {
            return Parsed {
                flag_packages,
                command: Some(arg.clone()),
            };
        }
        if let Some((key, value)) = arg.split_once('=') {
            if flags.package.contains(&key) {
                flag_packages.push(value.to_string());
            }
            continue;
        }
        if flags.package.contains(&arg.as_str()) {
            if let Some(value) = iter.next() {
                flag_packages.push(value.clone());
            }
        } else if flags.value.contains(&arg.as_str()) {
            iter.next();
        }
    }
    Parsed {
        flag_packages,
        command: None,
    }
}

const NPM_EXEC: Flags = Flags {
    package: &["-p", "--package"],
    value: &[
        "-c",
        "--call",
        "-w",
        "--workspace",
        "--prefix",
        "--registry",
        "--cache",
        "--userconfig",
        "--loglevel",
        "--script-shell",
    ],
};

const PNPM_DLX: Flags = Flags {
    package: &["--package"],
    value: &["--allow-build", "--reporter", "-C", "--dir"],
};

const YARN_DLX: Flags = Flags {
    package: &["-p", "--package"],
    value: &[],
};

const BUNX: Flags = Flags {
    package: &["-p", "--package"],
    value: &["--cwd"],
};

const DENO: Flags = Flags {
    package: &[],
    value: &[
        "-c",
        "--config",
        "--import-map",
        "--cert",
        "--location",
        "--seed",
        "--preload",
        "--require",
        "--ext",
    ],
};

/// Packages an executor fetches: the `--package` values when given (the
/// command is then a binary inside them), otherwise the command itself.
fn plan_from(parsed: Parsed, prefers_local: bool) -> ExecPlan {
    let specs = if parsed.flag_packages.is_empty() {
        parsed.command.into_iter().collect()
    } else {
        parsed.flag_packages
    };
    plan_for_specs(&specs, prefers_local)
}

/// Sort specs into what can be audited and what cannot.
pub fn plan_for_specs(specs: &[String], prefers_local: bool) -> ExecPlan {
    let mut plan = ExecPlan {
        prefers_local,
        ..ExecPlan::default()
    };
    for spec in specs {
        match classify(spec) {
            SpecKind::Registry(spec) => plan.packages.push(spec),
            SpecKind::Jsr => plan.jsr.push(spec.clone()),
            SpecKind::Remote => plan.remote.push(spec.clone()),
            SpecKind::Local => {}
        }
    }
    plan
}

/// Work out what `tool args...` will download. `None` means the invocation
/// fetches nothing (another subcommand, `--help`, a local script).
pub fn plan(tool: &str, args: &[String]) -> Option<ExecPlan> {
    let sub = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or_default();
    let plan = match (tool, sub) {
        ("npx", _) => plan_npm_exec(args),
        ("npm", Some("exec" | "x")) => plan_npm_exec(rest),
        ("pnpx", _) => plan_from(parse(args, &PNPM_DLX), false),
        ("pnpm", Some("dlx")) => plan_from(parse(rest, &PNPM_DLX), false),
        ("yarn", Some("dlx")) => plan_from(parse(rest, &YARN_DLX), false),
        ("bunx", _) => plan_from(parse(args, &BUNX), true),
        ("bun", Some("x")) => plan_from(parse(rest, &BUNX), true),
        ("dx", _) => plan_deno_x(args),
        ("deno", Some("x")) => plan_deno_x(rest),
        ("deno", Some("run")) => plan_deno_run(rest),
        _ => return None,
    };
    (!plan.is_empty()).then_some(plan)
}

fn plan_npm_exec(args: &[String]) -> ExecPlan {
    let parsed = parse(args, &NPM_EXEC);
    // `npx -c "<cmd>"` without --package only runs project binaries.
    let has_call = args
        .iter()
        .any(|a| a == "-c" || a == "--call" || a.starts_with("--call="));
    if has_call && parsed.flag_packages.is_empty() {
        return ExecPlan::default();
    }
    plan_from(parsed, true)
}

/// `dx <pkg>` / `deno x <pkg>`: a bare name means an npm package.
fn plan_deno_x(args: &[String]) -> ExecPlan {
    plan_from(parse(args, &DENO), false)
}

/// `deno run <script>`: only `npm:` / `jsr:` specifiers fetch packages;
/// files and URLs run under Deno's own permission model.
fn plan_deno_run(args: &[String]) -> ExecPlan {
    match parse(args, &DENO).command {
        Some(script) if script.starts_with("npm:") || script.starts_with("jsr:") => {
            plan_for_specs(&[script], false)
        }
        _ => ExecPlan::default(),
    }
}

/// The package manager whose sandbox install audits packages for `tool`.
pub fn audit_manager(tool: &str, configured: &str) -> String {
    let own = match tool {
        "npx" | "npm" => "npm",
        "pnpx" | "pnpm" => "pnpm",
        "yarn" => "yarn",
        "bunx" | "bun" => "bun",
        _ => "",
    };
    if !own.is_empty() {
        return own.to_string();
    }
    match configured {
        "npm" | "pnpm" | "yarn" | "bun" => configured.to_string(),
        _ => "npm".to_string(),
    }
}

/// Turn `<manager> dlx ...` into the command that really runs it, the same
/// way `fnpm dlx` does: npm and bun have no `dlx` subcommand (`npx`,
/// `bunx`), deno runs `deno run`, and Yarn 1 falls back to `npx`.
pub fn resolve_dlx(tool: &str, args: &[String], yarn_classic: bool) -> (String, Vec<String>) {
    let rest = || args.get(1..).unwrap_or_default().to_vec();
    if args.first().map(String::as_str) != Some("dlx") {
        return (tool.to_string(), args.to_vec());
    }
    match tool {
        "npm" => ("npx".to_string(), rest()),
        "bun" => ("bunx".to_string(), rest()),
        "yarn" if yarn_classic => ("npx".to_string(), rest()),
        "deno" => {
            let mut run = vec!["run".to_string()];
            run.extend(rest());
            ("deno".to_string(), run)
        }
        _ => (tool.to_string(), args.to_vec()),
    }
}

/// The invocation `fnpm dlx <command> <args>` hands to `manager`'s executor
/// (see each manager's `execute`), as `(tool, args)` for [`plan`].
pub fn dlx_invocation(manager: &str, command: &str, args: &[String]) -> (String, Vec<String>) {
    let mut full = vec!["dlx".to_string(), command.to_string()];
    full.extend(args.iter().cloned());
    // fnpm dlx with yarn uses `yarn dlx` (Berry) or `npx` (Yarn 1); both
    // read `-p/--package` and the command the same way.
    resolve_dlx(manager, &full, false)
}

/// Is a registry spec without a version already installed in the project?
/// The executor will then run that copy instead of fetching one.
pub fn is_installed_locally(spec: &str, project_root: &Path) -> bool {
    if has_version(spec) {
        return false;
    }
    let name = package_name(spec);
    let modules = project_root.join("node_modules");
    let mut package_dir = modules.clone();
    for segment in name.split('/') {
        package_dir.push(segment);
    }
    package_dir.join("package.json").is_file() || bin_exists(&modules.join(".bin"), name)
}

fn bin_exists(bin_dir: &Path, name: &str) -> bool {
    if name.contains('/') {
        return false;
    }
    if cfg!(windows) {
        ["cmd", "exe", "ps1"]
            .iter()
            .any(|ext| bin_dir.join(format!("{name}.{ext}")).is_file())
    } else {
        bin_dir.join(name).is_file()
    }
}

/// The nearest directory at or above `start` with a `package.json`, else `start`.
pub fn project_root(start: &Path) -> PathBuf {
    start
        .ancestors()
        .find(|dir| dir.join("package.json").is_file())
        .unwrap_or(start)
        .to_path_buf()
}

/// Find the real `tool` on PATH, skipping fnpm's own hooks.
pub fn find_real_binary(tool: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    find_real_binary_in(tool, std::env::split_paths(&path))
        .ok_or_else(|| anyhow!("could not find the real `{tool}` on PATH (outside .fnpm)"))
}

fn find_real_binary_in(tool: &str, dirs: impl Iterator<Item = PathBuf>) -> Option<PathBuf> {
    let names: Vec<String> = if cfg!(windows) {
        ["exe", "cmd", "bat"]
            .iter()
            .map(|ext| format!("{tool}.{ext}"))
            .collect()
    } else {
        vec![tool.to_string()]
    };
    for dir in dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() && is_executable(&candidate) && !is_fnpm_hook(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: &Path) -> bool {
    true
}

/// Hooks carry [`HOOK_MARKER`] in their first lines.
fn is_fnpm_hook(path: &Path) -> bool {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = Vec::with_capacity(512);
    if file.take(512).read_to_end(&mut head).is_err() {
        return false;
    }
    String::from_utf8_lossy(&head).contains(HOOK_MARKER)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn packages(tool: &str, list: &[&str]) -> Vec<String> {
        plan(tool, &args(list))
            .map(|p| p.packages)
            .unwrap_or_default()
    }

    #[test]
    fn npx_audits_the_command_package() {
        assert_eq!(packages("npx", &["cowsay", "hi"]), vec!["cowsay"]);
        assert_eq!(
            packages("npx", &["-y", "create-vite@5", "app"]),
            vec!["create-vite@5"]
        );
        assert_eq!(
            packages("npx", &["--yes", "@angular/cli@next", "new"]),
            vec!["@angular/cli@next"]
        );
    }

    #[test]
    fn npx_package_flags_replace_the_command() {
        assert_eq!(
            packages("npx", &["-p", "typescript@5", "-p", "ts-node", "tsc", "-v"]),
            vec!["typescript@5", "ts-node"]
        );
        assert_eq!(
            packages("npx", &["--package=yo", "yo", "webapp"]),
            vec!["yo"]
        );
    }

    #[test]
    fn npx_value_flags_are_not_the_command() {
        assert_eq!(
            packages("npx", &["--registry", "https://r.example", "cowsay"]),
            vec!["cowsay"]
        );
        assert_eq!(packages("npx", &["-w", "web", "eslint"]), vec!["eslint"]);
    }

    #[test]
    fn npx_call_without_package_fetches_nothing() {
        assert!(plan("npx", &args(&["-c", "eslint ."])).is_none());
        assert_eq!(
            packages("npx", &["-p", "eslint", "-c", "eslint ."]),
            vec!["eslint"]
        );
    }

    #[test]
    fn npx_help_and_version_fetch_nothing() {
        assert!(plan("npx", &args(&["--help"])).is_none());
        assert!(plan("npx", &args(&["--version"])).is_none());
        assert!(plan("npx", &[]).is_none());
    }

    #[test]
    fn npm_exec_and_x() {
        assert_eq!(packages("npm", &["exec", "cowsay"]), vec!["cowsay"]);
        assert_eq!(
            packages("npm", &["x", "--", "cowsay", "-f"]),
            vec!["cowsay"]
        );
        assert_eq!(
            packages("npm", &["exec", "--package=foo", "--", "bar"]),
            vec!["foo"]
        );
        assert!(plan("npm", &args(&["install", "cowsay"])).is_none());
    }

    #[test]
    fn pnpm_dlx_and_pnpx() {
        assert_eq!(packages("pnpx", &["create-vite"]), vec!["create-vite"]);
        assert_eq!(
            packages("pnpm", &["dlx", "--package=yo", "--package", "gen", "yo"]),
            vec!["yo", "gen"]
        );
        let plan = plan("pnpm", &args(&["dlx", "cowsay"])).unwrap();
        assert!(!plan.prefers_local, "pnpm dlx always downloads");
        // pnpm exec only runs project binaries.
        assert!(super::plan("pnpm", &args(&["exec", "eslint"])).is_none());
    }

    #[test]
    fn yarn_dlx() {
        assert_eq!(
            packages("yarn", &["dlx", "-q", "create-react-app", "app"]),
            vec!["create-react-app"]
        );
        assert_eq!(packages("yarn", &["dlx", "-p", "yo", "yo"]), vec!["yo"]);
        assert!(plan("yarn", &args(&["add", "react"])).is_none());
    }

    #[test]
    fn bunx_and_bun_x() {
        assert_eq!(packages("bunx", &["--bun", "vite"]), vec!["vite"]);
        assert_eq!(packages("bun", &["x", "cowsay", "hi"]), vec!["cowsay"]);
        assert!(plan("bunx", &args(&["vite"])).unwrap().prefers_local);
        assert!(plan("bun", &args(&["run", "dev"])).is_none());
    }

    #[test]
    fn deno_executors_strip_the_npm_prefix() {
        assert_eq!(packages("dx", &["npm:create-vite"]), vec!["create-vite"]);
        assert_eq!(packages("dx", &["-A", "cowsay"]), vec!["cowsay"]);
        assert_eq!(
            packages("deno", &["x", "npm:@scope/cli@2"]),
            vec!["@scope/cli@2"]
        );
        assert_eq!(
            packages("deno", &["run", "-A", "npm:cowsay@1", "hi"]),
            vec!["cowsay@1"]
        );
        assert_eq!(
            packages("deno", &["run", "--config", "deno.json", "npm:vite"]),
            vec!["vite"]
        );
    }

    #[test]
    fn deno_run_of_files_and_urls_is_not_intercepted() {
        assert!(plan("deno", &args(&["run", "main.ts"])).is_none());
        assert!(plan("deno", &args(&["run", "-A", "https://x.dev/a.ts"])).is_none());
        assert!(plan("deno", &args(&["task", "dev"])).is_none());
    }

    #[test]
    fn jsr_specs_are_reported_apart() {
        let plan = plan("dx", &args(&["jsr:@std/http/file-server"])).unwrap();
        assert!(plan.packages.is_empty());
        assert_eq!(plan.jsr, vec!["jsr:@std/http/file-server"]);
    }

    #[test]
    fn remote_and_local_specs() {
        let plan = plan("npx", &args(&["github:user/repo"])).unwrap();
        assert_eq!(plan.remote, vec!["github:user/repo"]);
        let plan = super::plan("npx", &args(&["user/repo"])).unwrap();
        assert_eq!(plan.remote, vec!["user/repo"]);
        let plan = super::plan("npx", &args(&["https://example.com/x.tgz"])).unwrap();
        assert_eq!(plan.remote, vec!["https://example.com/x.tgz"]);
        assert!(super::plan("npx", &args(&["./tools/cli"])).is_none());
        assert!(super::plan("npx", &args(&["/abs/cli"])).is_none());
    }

    #[test]
    fn dlx_subcommands_map_to_the_real_executor() {
        let (tool, rest) = resolve_dlx("npm", &args(&["dlx", "cowsay"]), false);
        assert_eq!((tool.as_str(), rest), ("npx", args(&["cowsay"])));
        let (tool, rest) = resolve_dlx("bun", &args(&["dlx", "vite"]), false);
        assert_eq!((tool.as_str(), rest), ("bunx", args(&["vite"])));
        let (tool, rest) = resolve_dlx("deno", &args(&["dlx", "npm:vite"]), false);
        assert_eq!((tool.as_str(), rest), ("deno", args(&["run", "npm:vite"])));
        let (tool, rest) = resolve_dlx("yarn", &args(&["dlx", "yo"]), true);
        assert_eq!((tool.as_str(), rest), ("npx", args(&["yo"])));
        let (tool, rest) = resolve_dlx("yarn", &args(&["dlx", "yo"]), false);
        assert_eq!((tool.as_str(), rest), ("yarn", args(&["dlx", "yo"])));
        let (tool, rest) = resolve_dlx("pnpm", &args(&["dlx", "yo"]), false);
        assert_eq!((tool.as_str(), rest), ("pnpm", args(&["dlx", "yo"])));
        let (tool, rest) = resolve_dlx("npm", &args(&["exec", "yo"]), false);
        assert_eq!((tool.as_str(), rest), ("npm", args(&["exec", "yo"])));
    }

    #[test]
    fn fnpm_dlx_is_planned_like_the_manager_runs_it() {
        let (tool, rest) = dlx_invocation("pnpm", "--package=yo", &args(&["yo"]));
        assert_eq!(plan(&tool, &rest).unwrap().packages, vec!["yo"]);
        let (tool, rest) = dlx_invocation("deno", "npm:cowsay", &[]);
        assert_eq!(plan(&tool, &rest).unwrap().packages, vec!["cowsay"]);
        let (tool, rest) = dlx_invocation("npm", "cowsay", &args(&["hi"]));
        assert!(plan(&tool, &rest).unwrap().prefers_local);
    }

    #[test]
    fn unknown_tools_are_not_planned() {
        assert!(plan("cargo", &args(&["run"])).is_none());
    }

    #[test]
    fn package_name_and_version() {
        assert_eq!(package_name("foo"), "foo");
        assert_eq!(package_name("foo@1.2.3"), "foo");
        assert_eq!(package_name("@scope/foo"), "@scope/foo");
        assert_eq!(package_name("@scope/foo@next"), "@scope/foo");
        assert_eq!(package_name("npm:foo@1"), "foo");
        assert!(!has_version("@scope/foo"));
        assert!(has_version("@scope/foo@1"));
        assert!(has_version("foo@latest"));
    }

    #[test]
    fn audit_manager_follows_the_tool() {
        assert_eq!(audit_manager("npx", "pnpm"), "npm");
        assert_eq!(audit_manager("bunx", "npm"), "bun");
        assert_eq!(audit_manager("pnpm", "npm"), "pnpm");
        assert_eq!(audit_manager("dx", "pnpm"), "pnpm");
        assert_eq!(audit_manager("dx", "deno"), "npm");
    }

    #[test]
    fn local_install_detection() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("node_modules/@scope/cli")).unwrap();
        std::fs::write(root.join("node_modules/@scope/cli/package.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("node_modules/.bin")).unwrap();
        let bin = if cfg!(windows) { "tsc.cmd" } else { "tsc" };
        std::fs::write(root.join("node_modules/.bin").join(bin), "").unwrap();

        assert!(is_installed_locally("@scope/cli", root));
        assert!(is_installed_locally("tsc", root));
        assert!(
            !is_installed_locally("@scope/cli@2", root),
            "a version means a fetch"
        );
        assert!(!is_installed_locally("cowsay", root));
    }

    #[test]
    fn project_root_finds_package_json() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        let nested = root.join("src/deep");
        std::fs::create_dir_all(&nested).unwrap();
        assert_eq!(project_root(&nested), root);
    }

    #[cfg(unix)]
    #[test]
    fn real_binary_skips_fnpm_hooks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let hooks = dir.path().join("hooks");
        let real = dir.path().join("real");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::create_dir_all(&real).unwrap();
        let hook = hooks.join("npx");
        std::fs::write(&hook, format!("#!/bin/bash\n# {HOOK_MARKER} for npx\n")).unwrap();
        let real_npx = real.join("npx");
        std::fs::write(&real_npx, "#!/bin/sh\necho real\n").unwrap();
        for file in [&hook, &real_npx] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let found = find_real_binary_in("npx", vec![hooks.clone(), real.clone()].into_iter());
        assert_eq!(found, Some(real_npx));
        assert_eq!(find_real_binary_in("npx", vec![hooks].into_iter()), None);
    }
}
