//! `minimum_release_age`: refuse package versions that reached the registry
//! too recently. Freshly published versions are the main vehicle of
//! supply-chain attacks (a hijacked maintainer account publishes, the bad
//! version gets pulled within hours, and is unpublished a day later).
//!
//! Enforcement happens in two layers:
//!
//! 1. **Native, whole tree.** npm (`--before`), pnpm >= 10.16
//!    (`minimumReleaseAge`, minutes) and bun >= 1.3 (`--minimum-release-age`,
//!    seconds) can filter every version they resolve, transitive ones
//!    included. [`native_release_age_args`] builds those flags.
//! 2. **Explicit packages.** For managers without native support (Yarn,
//!    Deno), and for exact pins everywhere, fnpm resolves each requested
//!    spec against the registry itself ([`evaluate_release_age`]).

use anyhow::Result;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use semver::{Version, VersionReq};
use serde_json::Value;
use std::process::Command;

/// A requested package whose resolved version is younger than allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAgeViolation {
    pub package: String,
    pub version: String,
    pub age_minutes: u64,
    pub required_minutes: u64,
}

/// Result of checking one requested package spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseAgeOutcome {
    /// The version that would be installed is old enough.
    Ok { version: String, age_minutes: u64 },
    /// The version that would be installed is too new.
    TooNew(ReleaseAgeViolation),
    /// fnpm could not determine the publish date (offline, unknown spec...).
    Unknown { reason: String },
}

/// Flags that make `manager` itself reject versions newer than
/// `min_age_minutes`, for the whole dependency tree.
///
/// Returns `None` when the manager (or the installed version of it) has no
/// native support; the caller must then warn that transitive dependencies
/// are not covered. Returns `Some(vec![])` when the check is disabled.
pub fn native_release_age_args(
    manager: &str,
    manager_version: Option<&Version>,
    min_age_minutes: u64,
    now: DateTime<Utc>,
) -> Option<Vec<String>> {
    if min_age_minutes == 0 {
        return Some(Vec::new());
    }
    let at_least = |min: Version| manager_version.is_some_and(|v| *v >= min);

    match manager {
        // `--before` has been supported since npm 6.
        "npm" => {
            let cutoff = now - Duration::minutes(min_age_minutes as i64);
            Some(vec![format!(
                "--before={}",
                cutoff.to_rfc3339_opts(SecondsFormat::Secs, true)
            )])
        }
        // pnpm silently ignores unknown settings, so the version gate matters:
        // on an older pnpm the protection would be off without anyone noticing.
        "pnpm" if at_least(Version::new(10, 16, 0)) => Some(vec![format!(
            "--config.minimum-release-age={}",
            min_age_minutes
        )]),
        // bun takes seconds, not minutes.
        "bun" if at_least(Version::new(1, 3, 0)) => Some(vec![format!(
            "--minimum-release-age={}",
            min_age_minutes * 60
        )]),
        _ => None,
    }
}

/// Run `<binary> --version` and parse the first semver-looking token
/// (`10.24.0`, `v24.11.1`, `deno 2.9.7 (stable...)`).
pub fn detect_tool_version(binary: &str) -> Option<Version> {
    let output = Command::new(binary)
        .arg("--version")
        .env("FNPM_HOOK_ACTIVE", "1")
        .output()
        .ok()?;
    parse_tool_version(&String::from_utf8_lossy(&output.stdout))
}

fn parse_tool_version(text: &str) -> Option<Version> {
    text.split_whitespace()
        .map(|t| t.trim_start_matches('v'))
        .find_map(|t| Version::parse(t).ok())
}

/// Is `spec` an exact version (`1.2.3`, `=1.2.3`, `v1.2.3`)?
pub fn is_exact_version(spec: &str) -> bool {
    let s = spec.trim().trim_start_matches('=').trim_start_matches('v');
    Version::parse(s).is_ok()
}

/// Decide whether the version `spec` resolves to in `packument` (the registry
/// document of the package) is old enough. Pure: no network, no clock.
pub fn evaluate_release_age(
    package: &str,
    spec: &str,
    packument: &Value,
    min_age_minutes: u64,
    now: DateTime<Utc>,
) -> ReleaseAgeOutcome {
    let Some(version) = resolve_spec(packument, spec) else {
        return ReleaseAgeOutcome::Unknown {
            reason: format!("could not resolve {package}@{spec} on the registry"),
        };
    };

    let published = packument
        .get("time")
        .and_then(|t| t.get(&version))
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok());
    let Some(published) = published else {
        return ReleaseAgeOutcome::Unknown {
            reason: format!("registry has no publish date for {package}@{version}"),
        };
    };

    let age_minutes = (now.timestamp() - published.timestamp()).max(0) as u64 / 60;
    if age_minutes < min_age_minutes {
        ReleaseAgeOutcome::TooNew(ReleaseAgeViolation {
            package: package.to_string(),
            version,
            age_minutes,
            required_minutes: min_age_minutes,
        })
    } else {
        ReleaseAgeOutcome::Ok {
            version,
            age_minutes,
        }
    }
}

/// Fetch `package` from the npm registry and evaluate `spec` against it.
pub fn check_release_age(package: &str, spec: &str, min_age_minutes: u64) -> ReleaseAgeOutcome {
    if min_age_minutes == 0 {
        return ReleaseAgeOutcome::Unknown {
            reason: "minimum_release_age is disabled".to_string(),
        };
    }
    match fetch_packument(package) {
        Ok(doc) => evaluate_release_age(package, spec, &doc, min_age_minutes, Utc::now()),
        Err(e) => ReleaseAgeOutcome::Unknown {
            reason: format!("registry lookup for {package} failed: {e}"),
        },
    }
}

fn fetch_packument(package: &str) -> Result<Value> {
    // Scoped names keep their `@` but the slash must be encoded.
    let url = format!(
        "https://registry.npmjs.org/{}",
        package.replacen('/', "%2F", 1)
    );
    let resp = reqwest::blocking::Client::new()
        .get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send()?
        .error_for_status()?;
    Ok(resp.json()?)
}

/// Resolve `spec` (dist-tag, exact version or npm range) to the concrete
/// version the package manager would pick: the highest matching one.
pub fn resolve_spec(packument: &Value, spec: &str) -> Option<String> {
    let spec = spec.trim();
    let spec = if spec.is_empty() { "latest" } else { spec };

    if let Some(tagged) = packument
        .get("dist-tags")
        .and_then(|t| t.get(spec))
        .and_then(|v| v.as_str())
    {
        return Some(tagged.to_string());
    }

    let versions: Vec<Version> = packument
        .get("versions")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().filter_map(|k| Version::parse(k).ok()).collect())
        .unwrap_or_default();

    if is_exact_version(spec) {
        let wanted = Version::parse(spec.trim_start_matches('=').trim_start_matches('v')).ok()?;
        return versions.contains(&wanted).then(|| wanted.to_string());
    }

    let alternatives = parse_npm_range(spec)?;
    versions
        .into_iter()
        .filter(|v| alternatives.iter().any(|req| req.matches(v)))
        .max()
        .map(|v| v.to_string())
}

/// Translate an npm range into `semver` requirements (one per `||` branch).
///
/// The `semver` crate follows Cargo's rules, which differ from npm in two
/// places handled here: a bare `1.2.3` means `=1.2.3` in npm (not `^1.2.3`),
/// and a bare partial `1.2` means `1.2.x` (not `^1.2`). Comparators are
/// space-separated in npm and comma-separated in Cargo.
pub fn parse_npm_range(spec: &str) -> Option<Vec<VersionReq>> {
    spec.split("||")
        .map(|branch| parse_comparator_set(branch.trim()))
        .collect()
}

fn parse_comparator_set(set: &str) -> Option<VersionReq> {
    if set.is_empty() || set == "*" || set.eq_ignore_ascii_case("x") {
        return Some(VersionReq::STAR);
    }

    // Hyphen range: `1.2.3 - 2.3.4`
    if let Some((low, high)) = set.split_once(" - ") {
        return VersionReq::parse(&format!(
            ">={}, <={}",
            low.trim().trim_start_matches('v'),
            high.trim().trim_start_matches('v')
        ))
        .ok();
    }

    // Re-attach operators written with a space: `>= 1.2.3`
    let mut comparators: Vec<String> = Vec::new();
    let mut pending_op = String::new();
    for token in set.split_whitespace() {
        if token.chars().all(|c| "<>=~^".contains(c)) {
            pending_op.push_str(token);
            continue;
        }
        comparators.push(normalize_comparator(&format!("{pending_op}{token}")));
        pending_op.clear();
    }
    if comparators.is_empty() {
        return None;
    }
    VersionReq::parse(&comparators.join(", ")).ok()
}

fn normalize_comparator(token: &str) -> String {
    let op_len = token
        .find(|c: char| !"<>=~^".contains(c))
        .unwrap_or(token.len());
    let (op, rest) = token.split_at(op_len);
    let rest = rest.trim_start_matches('v');
    let wildcard = rest.replace(['x', 'X'], "*");

    if !op.is_empty() {
        return format!("{op}{wildcard}");
    }
    let parts = wildcard.split('.').count();
    if wildcard.contains('*') || parts >= 3 {
        // Bare full version is exact in npm; bare wildcard stays a wildcard.
        if wildcard.contains('*') {
            wildcard
        } else {
            format!("={wildcard}")
        }
    } else {
        // Bare partial: `1` -> `1.*`, `1.2` -> `1.2.*`
        format!("{wildcard}.*")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-24T20:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn packument() -> Value {
        json!({
            "dist-tags": { "latest": "1.4.1", "next": "2.0.0-beta.1" },
            "versions": {
                "1.3.0": {}, "1.4.0": {}, "1.4.1": {}, "2.0.0-beta.1": {}
            },
            "time": {
                "1.3.0": "2025-01-23T14:13:01.275Z",
                "1.4.0": "2026-08-27T08:46:12.636Z",
                "1.4.1": "2026-12-24T09:41:46.912Z",
                "2.0.0-beta.1": "2026-12-24T19:00:00.000Z"
            }
        })
    }

    fn resolve(spec: &str) -> Option<String> {
        resolve_spec(&packument(), spec)
    }

    #[test]
    fn resolves_dist_tags_and_exact_versions() {
        assert_eq!(resolve("latest").as_deref(), Some("1.4.1"));
        assert_eq!(resolve("").as_deref(), Some("1.4.1"));
        assert_eq!(resolve("next").as_deref(), Some("2.0.0-beta.1"));
        assert_eq!(resolve("1.3.0").as_deref(), Some("1.3.0"));
        assert_eq!(resolve("=1.4.0").as_deref(), Some("1.4.0"));
        assert_eq!(resolve("9.9.9"), None);
    }

    #[test]
    fn resolves_npm_ranges_to_highest_match() {
        // The bug fixed here: ranges used to fall through to "unknown" and pass.
        assert_eq!(resolve("^1.3.0").as_deref(), Some("1.4.1"));
        assert_eq!(resolve("~1.3.0").as_deref(), Some("1.3.0"));
        assert_eq!(resolve(">=1.3.0 <1.4.1").as_deref(), Some("1.4.0"));
        assert_eq!(resolve(">= 1.3.0 < 1.4.1").as_deref(), Some("1.4.0"));
        assert_eq!(resolve("1.3.0 - 1.4.0").as_deref(), Some("1.4.0"));
        assert_eq!(resolve("1.x").as_deref(), Some("1.4.1"));
        assert_eq!(resolve("1.3").as_deref(), Some("1.3.0"));
        assert_eq!(resolve("1").as_deref(), Some("1.4.1"));
        assert_eq!(resolve("*").as_deref(), Some("1.4.1"));
        assert_eq!(resolve("^0.1.0 || ~1.3.0").as_deref(), Some("1.3.0"));
        assert_eq!(resolve("^3.0.0"), None);
    }

    #[test]
    fn ranges_skip_prereleases() {
        assert_eq!(resolve(">=1.0.0").as_deref(), Some("1.4.1"));
    }

    #[test]
    fn range_resolving_to_fresh_version_is_too_new() {
        let out = evaluate_release_age("pkg", "^1.3.0", &packument(), 1440, now());
        match out {
            ReleaseAgeOutcome::TooNew(v) => {
                assert_eq!(v.version, "1.4.1");
                assert!(v.age_minutes < 1440);
                assert_eq!(v.required_minutes, 1440);
            }
            other => panic!("expected TooNew, got {other:?}"),
        }
    }

    #[test]
    fn old_enough_version_passes() {
        let out = evaluate_release_age("pkg", "~1.3.0", &packument(), 1440, now());
        assert!(matches!(out, ReleaseAgeOutcome::Ok { ref version, .. } if version == "1.3.0"));
    }

    #[test]
    fn unresolvable_spec_is_unknown_not_ok() {
        let out = evaluate_release_age("pkg", "^9.0.0", &packument(), 1440, now());
        assert!(matches!(out, ReleaseAgeOutcome::Unknown { .. }));
    }

    #[test]
    fn disabled_check_never_touches_network() {
        assert!(matches!(
            check_release_age("left-pad", "latest", 0),
            ReleaseAgeOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn npm_gets_before_cutoff() {
        let args = native_release_age_args("npm", None, 1440, now()).unwrap();
        assert_eq!(args, vec!["--before=2026-12-23T20:00:00Z".to_string()]);
    }

    #[test]
    fn pnpm_needs_10_16_and_uses_minutes() {
        let new = Version::new(10, 24, 0);
        let old = Version::new(10, 15, 9);
        assert_eq!(
            native_release_age_args("pnpm", Some(&new), 1440, now()).unwrap(),
            vec!["--config.minimum-release-age=1440".to_string()]
        );
        assert!(native_release_age_args("pnpm", Some(&old), 1440, now()).is_none());
        assert!(native_release_age_args("pnpm", None, 1440, now()).is_none());
    }

    #[test]
    fn bun_needs_1_3_and_uses_seconds() {
        let new = Version::new(1, 5, 0);
        assert_eq!(
            native_release_age_args("bun", Some(&new), 1440, now()).unwrap(),
            vec!["--minimum-release-age=86400".to_string()]
        );
        assert!(
            native_release_age_args("bun", Some(&Version::new(1, 2, 9)), 1440, now()).is_none()
        );
    }

    #[test]
    fn yarn_and_deno_have_no_native_support() {
        let v = Version::new(4, 0, 0);
        assert!(native_release_age_args("yarn", Some(&v), 1440, now()).is_none());
        assert!(native_release_age_args("deno", Some(&v), 1440, now()).is_none());
    }

    #[test]
    fn disabled_check_adds_no_flags() {
        assert_eq!(
            native_release_age_args("npm", None, 0, now()),
            Some(Vec::new())
        );
        assert_eq!(
            native_release_age_args("yarn", None, 0, now()),
            Some(Vec::new())
        );
    }

    #[test]
    fn parses_tool_versions() {
        assert_eq!(
            parse_tool_version("10.24.0\n"),
            Some(Version::new(10, 24, 0))
        );
        assert_eq!(
            parse_tool_version("v24.11.1"),
            Some(Version::new(24, 11, 1))
        );
        assert_eq!(
            parse_tool_version("deno 2.9.7 (stable, release, aarch64-apple-darwin)"),
            Some(Version::new(2, 9, 7))
        );
        assert_eq!(parse_tool_version("garbage"), None);
    }

    #[test]
    fn exact_version_detection() {
        assert!(is_exact_version("1.2.3"));
        assert!(is_exact_version("=1.2.3"));
        assert!(is_exact_version("1.2.3-rc.1"));
        assert!(!is_exact_version("^1.2.3"));
        assert!(!is_exact_version("latest"));
        assert!(!is_exact_version("1.2"));
    }
}
