use anyhow::{anyhow, Result};
use colored::Colorize;
use std::path::Path;
use std::process::Command;

use crate::config::Config;
use crate::output;
use crate::package_managers::{BunManager, DenoManager, NpmManager, PnpmManager, YarnManager};
use crate::release_age::{self, ReleaseAgeOutcome};
use crate::security;
use chrono::Utc;

/// Print a warning that lifecycle scripts (preinstall/install/postinstall) were
/// skipped, and tell the user how to run them manually if they trust the deps.
///
/// `manager` is the underlying tool name (e.g. "npm", "yarn", "pnpm", "bun")
/// so the printed instructions match what the user is actually using.
pub fn print_lifecycle_scripts_warning(manager: &str) {
    let rebuild_cmd = match manager {
        "pnpm" => "pnpm rebuild",
        "yarn" => "yarn rebuild",
        "bun" => "bun pm trust --all",
        _ => "npm rebuild",
    };

    eprintln!();
    eprintln!(
        "{} lifecycle scripts (preinstall/install/postinstall) were {} for security.",
        "fnpm:".yellow().bold(),
        "skipped".yellow().bold()
    );
    eprintln!(
        "  Supply chain attacks usually run inside these scripts. fnpm blocks them by default."
    );
    eprintln!(
        "  To allow a specific package to run its build scripts, add it to {} in {}:",
        "allow_builds".bright_white(),
        ".fnpm/config.json".bright_white()
    );
    eprintln!("    {}", r#""allow_builds": ["esbuild", "sharp"]"#.dimmed());
    eprintln!("  Or run the build step manually for every dependency you trust:");
    eprintln!("    {}", rebuild_cmd.bright_white().bold());
    eprintln!();
}

/// Run the supply-chain pre-install gate: exotic-specifier scan over the
/// project's `package.json` and `minimum_release_age` checks. Returns Err if
/// any check is violated; otherwise the extra arguments the caller must pass
/// to `manager` (run as `binary`) so it enforces the release age itself.
pub fn enforce_supply_chain_gate(
    config: &Config,
    packages: &[String],
    manager: &str,
    binary: &str,
) -> Result<Vec<String>> {
    if !config.is_security_audit_enabled() {
        return Ok(Vec::new());
    }

    security::print_protections_banner(
        config.get_minimum_release_age_minutes(),
        config.is_block_exotic_subdeps(),
        config.get_allow_builds(),
    );

    // 1) block_exotic_subdeps: the packages asked for by name...
    check_requested_specifiers(config, packages)?;

    // ...and the dependencies already declared in package.json
    if config.is_block_exotic_subdeps() {
        let path = Path::new("package.json");
        if path.exists() {
            let violations = security::check_exotic_subdeps(path)?;
            if !violations.is_empty() {
                eprintln!(
                    "{} {} exotic dependency specifier(s) detected:",
                    "fnpm:".red().bold(),
                    violations.len()
                );
                for v in &violations {
                    eprintln!(
                        "  • {} → {}",
                        v.package.bright_white(),
                        v.specifier.yellow()
                    );
                }
                return Err(output::blocked(
                    "install blocked by block_exotic_subdeps. Pin to a semver range or disable the protection in .fnpm/config.json.",
                ));
            }
        }
    }

    // 2) minimum_release_age: native flags for the whole tree when the
    //    manager supports them, plus an explicit check of requested packages.
    let min_age = config.get_minimum_release_age_minutes();
    if min_age == 0 {
        return Ok(Vec::new());
    }
    let native = release_age_args(config, manager, binary);
    check_requested_packages(packages, min_age, native.is_some())?;

    match native {
        Some(args) => Ok(args),
        None => {
            output::warn(format!(
                "minimum_release_age only covers the packages you name: {}",
                no_native_age_reason(manager)
            ));
            Ok(Vec::new())
        }
    }
}

/// Refuse requested packages whose specifier is a git/URL/file/GitHub source
/// (`github:user/repo`, `evil@git+https://...`). Call it before auditing, so
/// fnpm never even downloads them into the sandbox.
pub fn check_requested_specifiers(config: &Config, packages: &[String]) -> Result<()> {
    if !config.is_security_audit_enabled() || !config.is_block_exotic_subdeps() {
        return Ok(());
    }
    let exotic = exotic_requested(packages);
    if exotic.is_empty() {
        return Ok(());
    }
    Err(output::blocked(format!(
        "install blocked by block_exotic_subdeps: {} is not a registry package. Use a semver range from the registry or disable the protection in .fnpm/config.json.",
        exotic.join(", ")
    )))
}

fn exotic_requested(packages: &[String]) -> Vec<String> {
    packages
        .iter()
        .filter(|raw| {
            let (_, spec) = split_package_spec(raw);
            security::is_exotic_specifier(raw) || security::is_exotic_specifier(&spec)
        })
        .cloned()
        .collect()
}

/// Native flags that make `manager` reject versions younger than the
/// configured `minimum_release_age` across the whole dependency tree.
/// `None` = not supported by this manager (or by the installed version).
pub fn release_age_args(config: &Config, manager: &str, binary: &str) -> Option<Vec<String>> {
    if !config.is_security_audit_enabled() {
        return Some(Vec::new());
    }
    let min_age = config.get_minimum_release_age_minutes();
    if min_age == 0 {
        return Some(Vec::new());
    }
    // npm needs no version probe; only pnpm and bun gate on their version.
    let version = match manager {
        "pnpm" | "bun" => release_age::detect_tool_version(binary),
        _ => None,
    };
    release_age::native_release_age_args(manager, version.as_ref(), min_age, Utc::now())
}

/// Check `minimum_release_age` for packages an executor (npx, bunx...) is
/// about to fetch. Executors take no release-age flags, so each requested
/// spec is resolved here the way the executor will resolve it.
pub fn check_executor_release_age(config: &Config, packages: &[String]) -> Result<()> {
    if !config.is_security_audit_enabled() {
        return Ok(());
    }
    let min_age = config.get_minimum_release_age_minutes();
    if min_age == 0 {
        return Ok(());
    }
    check_requested_packages(packages, min_age, false)
}

fn no_native_age_reason(manager: &str) -> &'static str {
    match manager {
        "pnpm" => "transitive dependencies are not filtered by age (needs pnpm >= 10.16)",
        "bun" => "transitive dependencies are not filtered by age (needs bun >= 1.3)",
        "yarn" => "Yarn cannot filter transitive dependencies by age",
        "deno" => "Deno cannot filter transitive dependencies by age",
        _ => "this package manager cannot filter transitive dependencies by age",
    }
}

/// Check the packages the user asked for by name. With native support the
/// manager already picks the newest version that is old enough for ranges
/// and dist-tags, so only exact pins (which cannot be downgraded) are checked
/// here, to give a readable error instead of a resolver failure.
fn check_requested_packages(packages: &[String], min_age: u64, native: bool) -> Result<()> {
    for raw in packages {
        let (name, spec) = split_package_spec(raw);
        if native && !release_age::is_exact_version(&spec) {
            continue;
        }
        match release_age::check_release_age(&name, &spec, min_age) {
            ReleaseAgeOutcome::TooNew(v) => {
                return Err(output::blocked(format!(
                    "install blocked: {}@{} is {} min old (minimum_release_age = {} min). Pin an older version, wait, or lower the threshold in .fnpm/config.json.",
                    v.package, v.version, v.age_minutes, v.required_minutes
                )));
            }
            ReleaseAgeOutcome::Ok { .. } => {}
            ReleaseAgeOutcome::Unknown { reason } => {
                output::warn(format!(
                    "could not verify the release age of {raw}: {reason}"
                ));
            }
        }
    }
    Ok(())
}

pub fn split_package_spec(raw: &str) -> (String, String) {
    // Handles "foo", "foo@1.2.3", "@scope/foo", "@scope/foo@1.2.3".
    if let Some(rest) = raw.strip_prefix('@') {
        if let Some((scope_name, version)) = rest.split_once('@') {
            return (format!("@{}", scope_name), version.to_string());
        }
        return (raw.to_string(), "latest".to_string());
    }
    if let Some((name, version)) = raw.split_once('@') {
        return (name.to_string(), version.to_string());
    }
    (raw.to_string(), "latest".to_string())
}

/// Run `<manager> rebuild <pkg>` for every package in `allow_builds`. Called
/// after a `--ignore-scripts` install so the allow-listed native builds still
/// happen, while everything else stays blocked.
pub fn run_allowed_builds(manager: &str, allow_builds: &[String]) -> Result<()> {
    if allow_builds.is_empty() {
        return Ok(());
    }

    let rebuild_args: Vec<&str> = match manager {
        "npm" | "yarn" | "pnpm" => vec!["rebuild"],
        "bun" => vec!["pm", "trust"],
        _ => return Ok(()),
    };

    eprintln!(
        "{} running build scripts for {} allow-listed package(s)...",
        "fnpm:".cyan().bold(),
        allow_builds.len()
    );

    for pkg in allow_builds {
        let mut cmd = Command::new(manager);
        cmd.args(&rebuild_args)
            .arg(pkg)
            .stdout(output::child_stdout())
            .env("FNPM_HOOK_ACTIVE", "1");
        let status = cmd.status()?;
        if !status.success() {
            eprintln!(
                "{} failed to rebuild {}",
                "fnpm:".red().bold(),
                pkg.bright_white()
            );
        } else {
            eprintln!("  {} {}", "✓".green(), pkg.bright_white());
        }
    }
    Ok(())
}

/// The program name to start a Node tool installed as a shim (`npm`, `npx`):
/// `npm.cmd` on Windows, where `Command` does not find the bare name.
pub fn node_tool(tool: &str) -> String {
    if cfg!(windows) {
        format!("{tool}.cmd")
    } else {
        tool.to_string()
    }
}

/// Build the `npm` command used to refresh `package-lock.json` without
/// installing dependencies. `--ignore-scripts` blocks lifecycle scripts
/// (incl. `prepare` for git deps), and `FNPM_HOOK_ACTIVE=1` prevents the
/// shell hook from re-entering fnpm if the user has it sourced.
///
/// `extra_args` carries the release-age cutoff (`--before=...`) so a lockfile
/// refresh cannot resolve versions the real install would have refused.
pub fn build_lockfile_update_command(extra_args: &[String]) -> Command {
    let mut cmd = Command::new(node_tool("npm"));
    cmd.args(["install", "--package-lock-only", "--ignore-scripts"])
        .args(extra_args)
        .env("FNPM_HOOK_ACTIVE", "1");
    cmd
}

pub trait LockFileManager {
    #[allow(dead_code)]
    fn get_lockfile_command(&self) -> (&str, Vec<&str>);

    fn update_lockfiles(&self) -> Result<()> {
        let config = Config::load_or_default();
        let age_args = release_age_args(&config, "npm", "npm").unwrap_or_default();
        let status = build_lockfile_update_command(&age_args)
            .stdout(output::child_stdout())
            .status()?;

        if !status.success() {
            return Err(anyhow!("Failed to update package-lock.json"));
        }

        Ok(())
    }
}

pub trait PackageManager: LockFileManager + std::fmt::Debug {
    fn install(&self, package: Option<String>) -> Result<()>;
    fn add(&self, packages: Vec<String>, dev: bool, global: bool) -> Result<()>;
    fn remove(&self, packages: Vec<String>) -> Result<()>;
    fn run(&self, script: String) -> Result<()>;
    fn list(&self, package: Option<String>) -> Result<()>;
    fn update(&self, package: Option<String>) -> Result<()>;
    fn clean(&self) -> Result<()>;
    fn execute(&self, command: String, args: Vec<String>) -> Result<()>;
}

pub fn create_package_manager(
    name: &str,
    cache_path: Option<String>,
) -> Result<Box<dyn PackageManager>> {
    match name {
        "npm" => Ok(Box::new(NpmManager::new(cache_path.unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            format!("{}/{}/.fnpm/cache", home, ".local/share")
        })))),
        "yarn" => Ok(Box::new(YarnManager::new())),
        "pnpm" => Ok(Box::new(PnpmManager::new())),
        "bun" => Ok(Box::new(BunManager::new())),
        "deno" => Ok(Box::new(DenoManager::new())),
        _ => Err(anyhow!("Unsupported package manager: {}", name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn test_build_lockfile_update_command_program_is_npm() {
        let cmd = build_lockfile_update_command(&[]);
        assert_eq!(cmd.get_program(), OsStr::new(&node_tool("npm")));
    }

    #[test]
    fn test_build_lockfile_update_command_uses_install_subcommand() {
        let cmd = build_lockfile_update_command(&[]);
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(
            args.first().copied(),
            Some(OsStr::new("install")),
            "first arg must be `install`, got {:?}",
            args
        );
    }

    #[test]
    fn test_build_lockfile_update_command_uses_package_lock_only() {
        let cmd = build_lockfile_update_command(&[]);
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert!(
            args.iter().any(|a| *a == OsStr::new("--package-lock-only")),
            "expected --package-lock-only in args, got {:?}",
            args
        );
    }

    #[test]
    fn test_build_lockfile_update_command_enforces_ignore_scripts() {
        // Critical security guarantee: refreshing the lockfile must NEVER
        // execute lifecycle scripts (preinstall/install/postinstall, or
        // `prepare` on git dependencies). Regression here would let a
        // malicious dep run code during a transparent lockfile sync.
        let cmd = build_lockfile_update_command(&[]);
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert!(
            args.iter().any(|a| *a == OsStr::new("--ignore-scripts")),
            "expected --ignore-scripts in args, got {:?}",
            args
        );
    }

    #[test]
    fn test_exotic_requested_packages_are_detected() {
        let raw = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            exotic_requested(&raw(&[
                "lodash",
                "lodash@^4.17.21",
                "@scope/pkg",
                "@scope/pkg@1.0.0",
                "npm:left-pad@1.3.0",
                "github:evil/repo",
                "evil/repo",
                "evil@git+https://example.com/evil.git",
                "https://example.com/evil.tgz",
                "git@github.com:evil/repo.git",
            ])),
            raw(&[
                "github:evil/repo",
                "evil/repo",
                "evil@git+https://example.com/evil.git",
                "https://example.com/evil.tgz",
                "git@github.com:evil/repo.git",
            ])
        );
    }

    #[test]
    fn test_exotic_requested_respects_config() {
        let mut config = Config::new("npm".to_string());
        let pkgs = vec!["github:evil/repo".to_string()];
        assert!(output::is_blocked(
            &check_requested_specifiers(&config, &pkgs).unwrap_err()
        ));
        config.block_exotic_subdeps = false;
        assert!(check_requested_specifiers(&config, &pkgs).is_ok());
    }

    #[test]
    fn test_build_lockfile_update_command_forwards_release_age_cutoff() {
        // A lockfile refresh must apply the same `--before` cutoff as the real
        // install, or it could resolve versions minimum_release_age refuses.
        let cutoff = vec!["--before=2026-12-23T20:00:00Z".to_string()];
        let cmd = build_lockfile_update_command(&cutoff);
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert!(
            args.contains(&OsStr::new("--before=2026-12-23T20:00:00Z")),
            "expected the cutoff in args, got {:?}",
            args
        );
    }

    #[test]
    fn test_build_lockfile_update_command_marks_hook_active() {
        // Prevents the shell hook from intercepting this `npm` call and
        // recursing back into fnpm when the user has sourced .fnpm/setup.sh.
        let cmd = build_lockfile_update_command(&[]);
        let hook_env = cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("FNPM_HOOK_ACTIVE"));
        let (_, value) = hook_env.expect("FNPM_HOOK_ACTIVE env must be set");
        assert_eq!(value, Some(OsStr::new("1")));
    }

    #[test]
    fn test_build_lockfile_update_command_does_not_install_modules() {
        // Sanity guard: no bare `install` without `--package-lock-only` —
        // we must never trigger a real install from this code path.
        let cmd = build_lockfile_update_command(&[]);
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert!(
            !args.iter().any(|a| *a == OsStr::new("--no-package-lock")),
            "must not disable lockfile writing"
        );
        assert!(
            args.iter().any(|a| *a == OsStr::new("--package-lock-only")),
            "lockfile-only flag is required"
        );
    }

    #[test]
    fn test_create_package_manager_npm() {
        let result = create_package_manager("npm", Some("/tmp/cache".to_string()));
        assert!(result.is_ok());
    }

    #[test]
    fn test_create_package_manager_yarn() {
        let result = create_package_manager("yarn", None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_create_package_manager_pnpm() {
        let result = create_package_manager("pnpm", None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_create_package_manager_bun() {
        let result = create_package_manager("bun", None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_create_package_manager_deno() {
        let result = create_package_manager("deno", None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_create_package_manager_unsupported() {
        let result = create_package_manager("unsupported", None);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Unsupported package manager"));
    }
}
