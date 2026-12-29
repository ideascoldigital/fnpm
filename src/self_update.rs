//! `fnpm self-update`: replace the running binary with the latest release.
//!
//! Everything happens in the foreground, so a failure is reported: the
//! release is read from the GitHub API as JSON, the platform's asset is
//! downloaded next to the binary, checked against the SHA-256 digest GitHub
//! publishes for it, run once (`--version`), and only then moved over the
//! old binary.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

const LATEST_RELEASE: &str = "https://api.github.com/repos/ideascoldigital/fnpm/releases/latest";

/// The release asset for a platform (`std::env::consts` names).
pub fn asset_name(os: &str, arch: &str) -> Option<String> {
    let os = match os {
        "macos" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        _ => return None,
    };
    let arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return None,
    };
    let ext = if os == "windows" { ".exe" } else { "" };
    Some(format!("fnpm-{os}-{arch}{ext}"))
}

/// What to download.
#[derive(Debug, PartialEq)]
pub struct Release {
    pub tag: String,
    pub url: String,
    /// Lowercase hex SHA-256, when GitHub published one.
    pub sha256: Option<String>,
}

/// Pick `asset` from a GitHub release document.
pub fn parse_release(json: &Value, asset: &str) -> Result<Release> {
    let tag = json
        .get("tag_name")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("the latest release has no tag"))?;
    let assets = json
        .get("assets")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let found = assets
        .iter()
        .find(|a| a.get("name").and_then(Value::as_str) == Some(asset))
        .ok_or_else(|| {
            let names: Vec<&str> = assets
                .iter()
                .filter_map(|a| a.get("name").and_then(Value::as_str))
                .collect();
            anyhow!(
                "release {tag} has no {asset} (it has: {})",
                if names.is_empty() {
                    "nothing".to_string()
                } else {
                    names.join(", ")
                }
            )
        })?;
    let url = found
        .get("browser_download_url")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("{asset} in {tag} has no download URL"))?;
    let sha256 = found
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(str::to_ascii_lowercase);
    Ok(Release {
        tag: tag.to_string(),
        url: url.to_string(),
        sha256,
    })
}

/// Same version, ignoring a leading `v`.
pub fn is_current(current: &str, tag: &str) -> bool {
    current.trim_start_matches('v') == tag.trim_start_matches('v')
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn client(timeout: u64) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout))
        .user_agent("fnpm")
        .build()
        .context("cannot create an HTTP client")
}

/// The binary to replace: the running one, with symlinks resolved.
fn current_binary() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("cannot find the running fnpm binary")?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Update to the latest release. `current` is this binary's version.
pub fn run(current: &str) -> Result<()> {
    use colored::Colorize;

    let asset = asset_name(std::env::consts::OS, std::env::consts::ARCH).ok_or_else(|| {
        anyhow!(
            "no fnpm release is built for {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;

    println!("{} {}", "Current version:".green().bold(), current);
    let response = client(15)?
        .get(LATEST_RELEASE)
        .header("Accept", "application/vnd.github+json")
        .send()
        .context("cannot reach the GitHub API")?;
    if !response.status().is_success() {
        bail!(
            "the GitHub API answered {} for the latest release{}",
            response.status(),
            if response.status().as_u16() == 403 {
                " (rate limit? try again later)"
            } else {
                ""
            }
        );
    }
    let json: Value = response.json().context("cannot read the latest release")?;
    let release = parse_release(&json, &asset)?;
    println!("{} {}", "Latest version: ".green().bold(), release.tag);

    if is_current(current, &release.tag) {
        println!("{}", "✓ Already up to date".green().bold());
        return Ok(());
    }

    let target = current_binary()?;
    println!("📥 Downloading {}", release.url);
    let response = client(300)?
        .get(&release.url)
        .send()
        .with_context(|| format!("cannot download {}", release.url))?;
    if !response.status().is_success() {
        bail!("downloading {} answered {}", release.url, response.status());
    }
    let bytes = response
        .bytes()
        .with_context(|| format!("cannot download {}", release.url))?;

    match &release.sha256 {
        Some(expected) => {
            let actual = sha256_hex(&bytes);
            if &actual != expected {
                bail!(
                    "{asset} does not match the release's SHA-256 (expected {expected}, got {actual}); nothing was replaced"
                );
            }
            println!("{} sha256 {}", "✓".green().bold(), &actual[..16]);
        }
        None => crate::output::warn(format!(
            "release {} publishes no SHA-256 for {asset}; installing without checking it",
            release.tag
        )),
    }

    let staged = sibling(&target, ".new");
    std::fs::write(&staged, &bytes).with_context(|| {
        format!(
            "cannot write next to {} (install it somewhere you can write, or rerun with the needed permissions)",
            target.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
    }

    // The new binary must start before it replaces the one that works.
    let check = std::process::Command::new(&staged)
        .arg("--version")
        .env("FNPM_TEST_MODE", "1")
        .output();
    match check {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = std::fs::remove_file(&staged);
            bail!(
                "the downloaded binary does not run ({}); nothing was replaced",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => {
            let _ = std::fs::remove_file(&staged);
            bail!("the downloaded binary does not run ({e}); nothing was replaced");
        }
    }

    replace(&staged, &target)?;
    println!();
    println!(
        "{} {}",
        "✅ FNPM updated to".green().bold(),
        release.tag.bright_white().bold()
    );
    println!("   {}", target.display());
    Ok(())
}

/// Move `staged` over `target`. A running binary can be renamed over on
/// Unix; Windows needs the old one moved aside first.
fn replace(staged: &Path, target: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let old = sibling(target, ".old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(target, &old)
            .with_context(|| format!("cannot move {} aside", target.display()))?;
        if let Err(e) = std::fs::rename(staged, target) {
            let _ = std::fs::rename(&old, target);
            return Err(e).with_context(|| format!("cannot replace {}", target.display()));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(staged, target).with_context(|| {
            let _ = std::fs::remove_file(staged);
            format!("cannot replace {}", target.display())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn asset_names_follow_the_release_files() {
        assert_eq!(
            asset_name("macos", "aarch64").as_deref(),
            Some("fnpm-macos-arm64")
        );
        assert_eq!(
            asset_name("macos", "x86_64").as_deref(),
            Some("fnpm-macos-amd64")
        );
        assert_eq!(
            asset_name("linux", "x86_64").as_deref(),
            Some("fnpm-linux-amd64")
        );
        assert_eq!(
            asset_name("windows", "x86_64").as_deref(),
            Some("fnpm-windows-amd64.exe")
        );
        assert_eq!(asset_name("freebsd", "x86_64"), None);
    }

    /// The API sends one line of JSON; the tag must come from the field,
    /// not from the last quoted string (the old shell script's bug).
    #[test]
    fn parses_a_compact_release_document() {
        let text = r#"{"tag_name":"v0.5.0","assets":[{"name":"fnpm-linux-amd64","browser_download_url":"https://x/l","digest":"sha256:AB12"},{"name":"fnpm-macos-arm64","browser_download_url":"https://x/m"}],"mentions_count":1}"#;
        let json: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            parse_release(&json, "fnpm-linux-amd64").unwrap(),
            Release {
                tag: "v0.5.0".into(),
                url: "https://x/l".into(),
                sha256: Some("ab12".into()),
            }
        );
        assert_eq!(
            parse_release(&json, "fnpm-macos-arm64").unwrap().sha256,
            None
        );
        let err = parse_release(&json, "fnpm-windows-amd64.exe")
            .unwrap_err()
            .to_string();
        assert!(err.contains("fnpm-linux-amd64, fnpm-macos-arm64"), "{err}");
        assert!(parse_release(&json!({"assets": []}), "x").is_err());
    }

    #[test]
    fn versions_and_digests() {
        assert!(is_current("0.5.0", "v0.5.0"));
        assert!(!is_current("0.4.0", "v0.5.0"));
        assert!(!is_current("dev-abc123", "v0.5.0"));
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sibling(Path::new("/bin/fnpm"), ".new"),
            PathBuf::from("/bin/fnpm.new")
        );
    }
}
