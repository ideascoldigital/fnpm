//! Machine-readable reports (`--json`) and the risk policy that decides
//! whether an install may proceed.
//!
//! The JSON schema is versioned (`schema: "fnpm/v1"`); fields are only ever
//! added within a version. Every finding carries the file, line, snippet and
//! surrounding source lines, so a reviewer (human or LLM) can tell a real
//! `child_process.exec()` from a harmless `regex.exec()` without re-running
//! anything.

use crate::config::{AllowEntry, Config};
use crate::security::{IssueSeverity, PackageAudit, RiskLevel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "fnpm/v1";

/// Lines of source shown before and after each finding.
const CONTEXT_RADIUS: usize = 2;
/// Longest source line kept in a report (minified files have huge lines).
const MAX_LINE_CHARS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Audit passed (or risks were accepted) and the install ran.
    Installed,
    /// Audit ran, nothing was installed (`--dry-run`, or `fnpm scan`).
    Audited,
    /// A security policy refused the install.
    Blocked,
    /// fnpm or the package manager failed.
    Failed,
}

#[derive(Debug, Serialize)]
pub struct CommandReport {
    pub schema: &'static str,
    pub command: String,
    pub ok: bool,
    pub decision: Decision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub policy: PolicyReport,
    pub requested: Vec<String>,
    pub packages: Vec<PackageReport>,
    pub summary: Summary,
    /// `fnpm scan -r` / `--filter` / `--affected`: what each workspace
    /// package reaches and which of those block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<Vec<crate::workspace_audit::MemberReport>>,
    /// `fnpm add` in a monorepo: the workspace packages it changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<crate::workspace_deps::Target>>,
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PolicyReport {
    pub max_risk: &'static str,
    pub interactive: bool,
    pub minimum_release_age_minutes: u64,
    pub allow_builds: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub scanned: usize,
    pub by_risk: BTreeMap<&'static str, usize>,
    /// Packages above `max_risk` and not covered by `fnpm allow`.
    pub blocking: Vec<String>,
    /// Packages above `max_risk` that a reviewed exception lets through.
    pub allowed: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PackageReport {
    pub name: String,
    pub version: Option<String>,
    /// Asked for by name (as opposed to a transitive dependency).
    pub requested: bool,
    pub risk_level: &'static str,
    pub risk_score: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed: Option<AllowedReport>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub install_scripts: BTreeMap<&'static str, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub script_patterns: Vec<String>,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub behavioral_chains: Vec<ChainReport>,
}

#[derive(Debug, Serialize)]
pub struct AllowedReport {
    pub reason: String,
    pub version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    /// Stable identifier, e.g. `command_execution`.
    pub rule: String,
    pub severity: &'static str,
    pub description: String,
    /// Path inside the package, e.g. `dist/index.js`.
    pub file: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<ContextLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextLine {
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub kind: String,
    pub severity: &'static str,
    pub description: String,
    pub evidence: Vec<String>,
    pub risk_score: u32,
}

/// Packages that exceed `max_risk` and have no reviewed exception.
pub fn blocking_packages<'a>(
    audits: impl IntoIterator<Item = &'a PackageAudit>,
    max_risk: RiskLevel,
    config: &Config,
) -> Vec<String> {
    audits
        .into_iter()
        .filter(|a| a.risk_level > max_risk)
        .filter(|a| {
            config
                .find_allow(&a.package_name, a.version.as_deref())
                .is_none()
        })
        .map(display_name)
        .collect()
}

fn display_name(audit: &PackageAudit) -> String {
    match &audit.version {
        Some(v) => format!("{}@{}", audit.package_name, v),
        None => audit.package_name.clone(),
    }
}

/// Inputs to [`build_report`] besides the audits themselves.
pub struct ReportContext<'a> {
    pub command: &'a str,
    pub requested: &'a [String],
    pub max_risk: RiskLevel,
    pub interactive: bool,
    pub config: &'a Config,
    /// Directory that relative finding paths are resolved against when
    /// reading source context (the audit sandbox, or the project).
    pub source_root: Option<&'a Path>,
}

pub fn build_report<'a>(
    ctx: &ReportContext<'_>,
    audits: impl IntoIterator<Item = &'a PackageAudit>,
    decision: Decision,
    reason: Option<String>,
    warnings: Vec<String>,
) -> CommandReport {
    let requested_names: Vec<&str> = ctx
        .requested
        .iter()
        .map(|r| crate::adapter::package_name_from_spec(r))
        .collect();

    let mut summary = Summary::default();
    let mut packages: Vec<PackageReport> = Vec::new();

    for audit in audits {
        summary.scanned += 1;
        *summary
            .by_risk
            .entry(audit.risk_level.as_str())
            .or_insert(0) += 1;

        let allow = ctx
            .config
            .find_allow(&audit.package_name, audit.version.as_deref());
        if audit.risk_level > ctx.max_risk {
            match allow {
                Some(_) => summary.allowed.push(display_name(audit)),
                None => summary.blocking.push(display_name(audit)),
            }
        }

        let requested = requested_names.contains(&audit.package_name.as_str());
        packages.push(package_report(audit, requested, allow, ctx.source_root));
    }

    // Requested packages first, then the riskiest.
    packages.sort_by(|a, b| {
        b.requested
            .cmp(&a.requested)
            .then(b.risk_score.cmp(&a.risk_score))
            .then(a.name.cmp(&b.name))
    });
    summary.blocking.sort();
    summary.allowed.sort();

    let next_steps = next_steps(decision, &summary, ctx);
    let ok = matches!(decision, Decision::Installed | Decision::Audited)
        && (decision == Decision::Installed || summary.blocking.is_empty());

    CommandReport {
        schema: SCHEMA,
        command: ctx.command.to_string(),
        ok,
        decision,
        reason,
        policy: PolicyReport {
            max_risk: ctx.max_risk.as_str(),
            interactive: ctx.interactive,
            minimum_release_age_minutes: ctx.config.get_minimum_release_age_minutes(),
            allow_builds: ctx.config.get_allow_builds().to_vec(),
        },
        requested: ctx.requested.to_vec(),
        packages,
        summary,
        workspace: None,
        targets: None,
        warnings,
        next_steps,
    }
}

fn next_steps(decision: Decision, summary: &Summary, ctx: &ReportContext<'_>) -> Vec<String> {
    let mut steps = Vec::new();
    if !summary.blocking.is_empty() && decision != Decision::Installed {
        steps.push(
            "Review the findings of each package in summary.blocking: open the file/line/context and decide whether the behaviour is legitimate.".to_string(),
        );
        for pkg in &summary.blocking {
            steps.push(format!(
                "If {pkg} is acceptable: fnpm allow {pkg} --reason \"<why the findings are safe>\""
            ));
        }
        steps.push(format!(
            "Then re-run: fnpm {} {} --yes --json",
            ctx.command,
            ctx.requested.join(" ")
        ));
    }
    steps
}

fn package_report(
    audit: &PackageAudit,
    requested: bool,
    allow: Option<&AllowEntry>,
    source_root: Option<&Path>,
) -> PackageReport {
    let mut install_scripts = BTreeMap::new();
    for (name, script) in [
        ("preinstall", &audit.preinstall),
        ("install", &audit.install),
        ("postinstall", &audit.postinstall),
    ] {
        if let Some(s) = script {
            install_scripts.insert(name, s.clone());
        }
    }

    let findings = audit
        .source_code_issues
        .iter()
        .map(|issue| {
            let source = resolve_source(&issue.file_path, source_root);
            Finding {
                rule: rule_id(&issue.issue_type),
                severity: severity_str(&issue.severity),
                description: issue.description.clone(),
                file: package_relative_path(&issue.file_path, &audit.package_name),
                line: issue.line_number,
                snippet: issue.code_snippet.clone(),
                context: if issue.context.is_empty() {
                    source
                        .map(|p| read_context(&p, issue.line_number, CONTEXT_RADIUS))
                        .unwrap_or_default()
                } else {
                    issue.context.clone()
                },
            }
        })
        .collect();

    PackageReport {
        name: audit.package_name.clone(),
        version: audit.version.clone(),
        requested,
        risk_level: audit.risk_level.as_str(),
        risk_score: audit.risk_score,
        allowed: allow.map(|a| AllowedReport {
            reason: a.reason.clone(),
            version: a.version.clone(),
        }),
        install_scripts,
        script_patterns: audit.suspicious_patterns.clone(),
        findings,
        behavioral_chains: audit
            .behavioral_chains
            .iter()
            .map(|c| ChainReport {
                kind: rule_id(&format!("{:?}", c.chain_type)),
                severity: severity_str(&c.severity),
                description: c.description.clone(),
                evidence: c.evidence.clone(),
                risk_score: c.risk_score,
            })
            .collect(),
    }
}

fn severity_str(severity: &IssueSeverity) -> &'static str {
    match severity {
        IssueSeverity::Info => "info",
        IssueSeverity::Warning => "warning",
        IssueSeverity::Critical => "critical",
    }
}

/// `"Command execution"`, `"eval() usage"`, `"DataExfiltration"` ->
/// `command_execution`, `eval_usage`, `data_exfiltration`.
pub fn rule_id(issue_type: &str) -> String {
    let mut out = String::new();
    let mut prev_lower = false;
    for c in issue_type.chars() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && prev_lower {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        } else {
            if !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
            prev_lower = false;
        }
    }
    out.trim_matches('_').to_string()
}

/// Path of `file_path` inside its package: drops the sandbox/project prefix
/// up to `node_modules/<package>/`.
pub fn package_relative_path(file_path: &str, package_name: &str) -> String {
    let normalized = file_path.replace('\\', "/");
    let marker = format!("node_modules/{package_name}/");
    if let Some(idx) = normalized.rfind(&marker) {
        return normalized[idx + marker.len()..].to_string();
    }
    normalized
}

fn resolve_source(file_path: &str, root: Option<&Path>) -> Option<PathBuf> {
    let path = Path::new(file_path);
    if path.is_absolute() {
        return path.exists().then(|| path.to_path_buf());
    }
    let joined = root?.join(path);
    joined.exists().then_some(joined)
}

/// Lines `line - radius ..= line + radius` of `path` (1-based), each cut to
/// `MAX_LINE_CHARS` characters.
pub fn read_context(path: &Path, line: usize, radius: usize) -> Vec<ContextLine> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<String> = content.lines().map(String::from).collect();
    context_window(&lines, line, radius)
}

/// [`CONTEXT_RADIUS`] lines around `line` from an already-read file.
pub fn context_from_lines(lines: &[String], line: usize) -> Vec<ContextLine> {
    context_window(lines, line, CONTEXT_RADIUS)
}

fn context_window(lines: &[String], line: usize, radius: usize) -> Vec<ContextLine> {
    if line == 0 || lines.is_empty() {
        return Vec::new();
    }
    let first = line.saturating_sub(radius).max(1);
    let last = (line + radius).min(lines.len());
    (first..=last)
        .map(|n| ContextLine {
            line: n,
            text: truncate_chars(&lines[n - 1], MAX_LINE_CHARS),
        })
        .collect()
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let cut: String = text.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// Print `report` as the single JSON document on stdout.
pub fn print(report: &CommandReport) {
    match serde_json::to_string_pretty(report) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("fnpm: could not serialize report: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{RiskLevel, SourceCodeIssue};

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
            risk_score: 0,
        }
    }

    fn config_with_allow(package: &str, version: Option<&str>) -> Config {
        let mut c = Config::new("npm".to_string());
        c.add_allow(AllowEntry {
            package: package.to_string(),
            version: version.map(String::from),
            reason: "regex.exec false positive".to_string(),
            added_at: String::new(),
        });
        c
    }

    #[test]
    fn policy_blocks_only_above_max_risk() {
        let config = Config::new("npm".to_string());
        let audits = [
            audit("safe-pkg", "1.0.0", RiskLevel::Safe),
            audit("low-pkg", "1.0.0", RiskLevel::Low),
            audit("medium-pkg", "1.0.0", RiskLevel::Medium),
            audit("critical-pkg", "1.0.0", RiskLevel::Critical),
        ];
        assert_eq!(
            blocking_packages(&audits, RiskLevel::Low, &config),
            vec!["medium-pkg@1.0.0", "critical-pkg@1.0.0"]
        );
        assert_eq!(
            blocking_packages(&audits, RiskLevel::High, &config),
            vec!["critical-pkg@1.0.0"]
        );
        assert!(blocking_packages(&audits, RiskLevel::Critical, &config).is_empty());
    }

    #[test]
    fn allow_entry_lifts_block_for_that_version_only() {
        let config = config_with_allow("ultrahtml", Some("1.7.0"));
        let ok = [audit("ultrahtml", "1.7.0", RiskLevel::High)];
        let newer = [audit("ultrahtml", "1.7.1", RiskLevel::High)];
        assert!(blocking_packages(&ok, RiskLevel::Low, &config).is_empty());
        assert_eq!(
            blocking_packages(&newer, RiskLevel::Low, &config),
            vec!["ultrahtml@1.7.1"]
        );
    }

    #[test]
    fn report_lists_blocking_and_allowed_with_next_steps() {
        let config = config_with_allow("ultrahtml", Some("1.7.0"));
        let audits = [
            audit("astro", "7.5.3", RiskLevel::Critical),
            audit("ultrahtml", "1.7.0", RiskLevel::High),
            audit("left-pad", "1.3.0", RiskLevel::Safe),
        ];
        let requested = vec!["astro@^7.5.3".to_string()];
        let ctx = ReportContext {
            command: "add",
            requested: &requested,
            max_risk: RiskLevel::Low,
            interactive: false,
            config: &config,
            source_root: None,
        };
        let r = build_report(&ctx, &audits, Decision::Blocked, Some("x".into()), vec![]);
        assert!(!r.ok);
        assert_eq!(r.summary.blocking, vec!["astro@7.5.3"]);
        assert_eq!(r.summary.allowed, vec!["ultrahtml@1.7.0"]);
        assert_eq!(r.summary.scanned, 3);
        assert_eq!(r.packages[0].name, "astro");
        assert!(r.packages[0].requested);
        assert!(r
            .packages
            .iter()
            .find(|p| p.name == "ultrahtml")
            .unwrap()
            .allowed
            .is_some());
        assert!(r
            .next_steps
            .iter()
            .any(|s| s.contains("fnpm allow astro@7.5.3")));

        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["schema"], "fnpm/v1");
        assert_eq!(json["decision"], "blocked");
        assert_eq!(json["policy"]["max_risk"], "low");
    }

    #[test]
    fn dry_run_with_blocking_packages_is_not_ok() {
        let config = Config::new("npm".to_string());
        let audits = [audit("evil", "1.0.0", RiskLevel::High)];
        let ctx = ReportContext {
            command: "add",
            requested: &[],
            max_risk: RiskLevel::Low,
            interactive: false,
            config: &config,
            source_root: None,
        };
        assert!(!build_report(&ctx, &audits, Decision::Audited, None, vec![]).ok);
        let clean = [audit("fine", "1.0.0", RiskLevel::Safe)];
        assert!(build_report(&ctx, &clean, Decision::Audited, None, vec![]).ok);
    }

    #[test]
    fn findings_carry_relative_path_and_context() {
        let dir = tempfile::TempDir::new().unwrap();
        let pkg_dir = dir.path().join("node_modules/@scope/pkg/dist");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let file = pkg_dir.join("index.js");
        std::fs::write(&file, "a\nb\nconst r = /x/.exec(s);\nd\ne\nf\n").unwrap();

        let mut a = audit("@scope/pkg", "1.0.0", RiskLevel::Medium);
        a.source_code_issues.push(SourceCodeIssue {
            file_path: file.to_string_lossy().to_string(),
            line_number: 3,
            issue_type: "command_execution".to_string(),
            description: "exec call".to_string(),
            severity: IssueSeverity::Warning,
            code_snippet: Some("exec".to_string()),
            context: Vec::new(),
        });
        let report = package_report(&a, true, None, None);
        let f = &report.findings[0];
        assert_eq!(f.file, "dist/index.js");
        assert_eq!(f.rule, "command_execution");
        assert_eq!(f.severity, "warning");
        let lines: Vec<usize> = f.context.iter().map(|c| c.line).collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5]);
        assert_eq!(f.context[2].text, "const r = /x/.exec(s);");
    }

    #[test]
    fn rule_ids_are_snake_case() {
        assert_eq!(rule_id("Command execution"), "command_execution");
        assert_eq!(rule_id("eval() usage"), "eval_usage");
        assert_eq!(rule_id("DataExfiltration"), "data_exfiltration");
        assert_eq!(rule_id("command_execution"), "command_execution");
    }

    #[test]
    fn context_truncates_huge_minified_lines() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("min.js");
        std::fs::write(&file, "x".repeat(10_000)).unwrap();
        let ctx = read_context(&file, 1, 2);
        assert_eq!(ctx.len(), 1);
        assert_eq!(ctx[0].text.chars().count(), MAX_LINE_CHARS + 1);
    }

    #[test]
    fn relative_path_falls_back_to_input() {
        assert_eq!(package_relative_path("index.js", "pkg"), "index.js");
        assert_eq!(
            package_relative_path("/tmp/a/node_modules/pkg/lib/x.js", "pkg"),
            "lib/x.js"
        );
    }
}
