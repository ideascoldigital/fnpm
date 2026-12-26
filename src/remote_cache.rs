//! Remote task cache over HTTP, for `fnpm run --cache`.
//!
//! It speaks the Turborepo remote cache API, so any server that implements it
//! works (Vercel, self-hosted `turborepo-remote-cache`, S3-backed servers),
//! as does any HTTP server that serves `GET` / `HEAD` / `PUT` on
//! `<url>/v8/artifacts/<hash>`:
//!
//! - `GET  /v8/artifacts/<hash>` → 200 with the artifact, 404 when missing
//! - `HEAD /v8/artifacts/<hash>` → 200 / 404
//! - `PUT  /v8/artifacts/<hash>` with the artifact (`x-artifact-duration`)
//!
//! `?teamId=` / `?slug=` and `Authorization: Bearer <token>` are sent when
//! configured. Configuration comes only from the environment, so tokens never
//! land in the repository. The artifact format and its integrity / signature
//! trailer are in `task_cache` (`pack` / `unpack`).
//!
//! A remote cache never fails a run: when the server cannot be reached, or
//! refuses the token, fnpm warns once and goes on with the local cache.

use anyhow::{anyhow, bail, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::output;

/// Artifacts larger than this are neither uploaded nor downloaded.
pub const MAX_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug)]
pub struct RemoteCache {
    client: reqwest::blocking::Client,
    base: String,
    token: Option<String>,
    /// `("teamId", "team_...")` or `("slug", "my-team")`.
    team: Option<(&'static str, String)>,
    /// Download only (pull requests from forks, developer machines).
    pub read_only: bool,
    signing_key: Option<Vec<u8>>,
    /// Set after a connection or authentication failure: the rest of the run
    /// does not touch the server again.
    broken: AtomicBool,
    /// Set when the server refused an upload.
    uploads_refused: AtomicBool,
}

fn env(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| std::env::var(n).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Percent-encode everything but RFC 3986 unreserved characters.
fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn truthy(value: Option<String>) -> bool {
    value.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

impl RemoteCache {
    /// The remote cache the environment configures, if any:
    ///
    /// | Variable | Fallback |
    /// |---|---|
    /// | `FNPM_REMOTE_CACHE_URL` | `TURBO_API` |
    /// | `FNPM_REMOTE_CACHE_TOKEN` | `TURBO_TOKEN` |
    /// | `FNPM_REMOTE_CACHE_TEAM` | `TURBO_TEAM` |
    /// | `FNPM_REMOTE_CACHE_READ_ONLY` | `TURBO_REMOTE_CACHE_READ_ONLY` |
    /// | `FNPM_REMOTE_CACHE_SIGNATURE_KEY` | `TURBO_REMOTE_CACHE_SIGNATURE_KEY` |
    pub fn from_env() -> Result<Option<RemoteCache>> {
        let Some(url) = env(&["FNPM_REMOTE_CACHE_URL", "TURBO_API"]) else {
            return Ok(None);
        };
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            bail!("remote cache URL must start with http:// or https://: {url}");
        }
        let team = env(&["FNPM_REMOTE_CACHE_TEAM", "TURBO_TEAM"]).map(|t| {
            if t.starts_with("team_") {
                ("teamId", t)
            } else {
                ("slug", t)
            }
        });
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("fnpm/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Some(RemoteCache {
            client,
            base: url.trim_end_matches('/').to_string(),
            token: env(&["FNPM_REMOTE_CACHE_TOKEN", "TURBO_TOKEN"]),
            team,
            read_only: truthy(env(&[
                "FNPM_REMOTE_CACHE_READ_ONLY",
                "TURBO_REMOTE_CACHE_READ_ONLY",
            ])),
            signing_key: env(&[
                "FNPM_REMOTE_CACHE_SIGNATURE_KEY",
                "TURBO_REMOTE_CACHE_SIGNATURE_KEY",
            ])
            .map(String::into_bytes),
            broken: AtomicBool::new(false),
            uploads_refused: AtomicBool::new(false),
        }))
    }

    /// The server's address, for messages (never the token).
    pub fn url(&self) -> &str {
        &self.base
    }

    pub fn signing_key(&self) -> Option<&[u8]> {
        self.signing_key.as_deref()
    }

    pub fn is_signed(&self) -> bool {
        self.signing_key.is_some()
    }

    fn usable(&self) -> bool {
        !self.broken.load(Ordering::Relaxed)
    }

    /// Stop using the server for this run, with one warning.
    fn give_up(&self, why: impl std::fmt::Display) {
        if !self.broken.swap(true, Ordering::Relaxed) {
            output::warn(format!(
                "remote cache {} disabled for this run: {why}",
                self.base
            ));
        }
    }

    fn request(&self, method: reqwest::Method, key: &str) -> reqwest::blocking::RequestBuilder {
        let mut url = format!("{}/v8/artifacts/{key}", self.base);
        if let Some((param, team)) = &self.team {
            url.push_str(&format!("?{param}={}", percent_encode(team)));
        }
        let mut req = self.client.request(method, url);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        req
    }

    /// Download the artifact for `key`; `None` when the server does not have
    /// it or cannot be used.
    pub fn fetch(&self, key: &str) -> Option<Vec<u8>> {
        if !self.usable() {
            return None;
        }
        let response = match self.request(reqwest::Method::GET, key).send() {
            Ok(r) => r,
            Err(e) => {
                self.give_up(e);
                return None;
            }
        };
        match response.status().as_u16() {
            200 => {}
            404 => return None,
            401 | 403 => {
                self.give_up(format!("{} (check the token)", response.status()));
                return None;
            }
            _ => {
                self.give_up(response.status());
                return None;
            }
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_ARTIFACT_BYTES)
        {
            output::warn(format!("remote cache entry {key} is too large, skipped"));
            return None;
        }
        // Bounded even when the server sends no Content-Length.
        let mut body = Vec::new();
        let read = std::io::Read::read_to_end(
            &mut std::io::Read::take(response, MAX_ARTIFACT_BYTES + 1),
            &mut body,
        );
        match read {
            Ok(_) if body.len() as u64 > MAX_ARTIFACT_BYTES => {
                output::warn(format!("remote cache entry {key} is too large, skipped"));
                None
            }
            Ok(_) => Some(body),
            Err(e) => {
                self.give_up(e);
                None
            }
        }
    }

    /// Does the server have `key`? (`--dry-run`.)
    pub fn exists(&self, key: &str) -> bool {
        if !self.usable() {
            return false;
        }
        match self.request(reqwest::Method::HEAD, key).send() {
            Ok(r) if r.status().is_success() => true,
            Ok(r) if r.status().as_u16() == 404 => false,
            Ok(r) => {
                self.give_up(r.status());
                false
            }
            Err(e) => {
                self.give_up(e);
                false
            }
        }
    }

    /// Upload an artifact. Does nothing when read-only.
    pub fn upload(&self, key: &str, artifact: Vec<u8>, duration_ms: u64) -> Result<()> {
        if self.read_only || !self.usable() || self.uploads_refused.load(Ordering::Relaxed) {
            return Ok(());
        }
        if artifact.len() as u64 > MAX_ARTIFACT_BYTES {
            return Err(anyhow!(
                "artifact too large to upload ({} bytes)",
                artifact.len()
            ));
        }
        let response = self
            .request(reqwest::Method::PUT, key)
            .header("Content-Type", "application/octet-stream")
            .header("x-artifact-duration", duration_ms.to_string())
            .body(artifact)
            .send();
        match response {
            Ok(r) if r.status().is_success() => Ok(()),
            Ok(r) if matches!(r.status().as_u16(), 401 | 403) => {
                if !self.uploads_refused.swap(true, Ordering::Relaxed) {
                    output::warn(format!(
                        "remote cache {} refused uploads ({}); reading only for this run",
                        self.base,
                        r.status()
                    ));
                }
                Ok(())
            }
            Ok(r) => Err(anyhow!("upload failed: {}", r.status())),
            Err(e) => {
                self.give_up(&e);
                Err(anyhow!("upload failed: {e}"))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_server {
    //! A minimal in-process remote cache server for tests.

    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    pub struct State {
        pub artifacts: HashMap<String, Vec<u8>>,
        /// `METHOD path?query` of every request.
        pub requests: Vec<String>,
    }

    /// Serve on a random local port; returns the base URL and the state.
    pub fn serve(token: Option<&str>) -> (String, Arc<Mutex<State>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let shared = Arc::clone(&state);
        let token = token.map(str::to_string);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                let (mut length, mut auth) = (0usize, None);
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                        break;
                    }
                    let (name, value) = header.split_once(':').unwrap_or((&header, ""));
                    match name.trim().to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().unwrap_or(0),
                        "authorization" => auth = Some(value.trim().to_string()),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                let key = target
                    .split('?')
                    .next()
                    .unwrap_or("")
                    .trim_start_matches("/v8/artifacts/")
                    .to_string();
                let mut state = shared.lock().unwrap();
                state.requests.push(format!("{method} {target}"));
                let authorized = match &token {
                    Some(t) => auth.as_deref() == Some(&format!("Bearer {t}")),
                    None => true,
                };
                let (status, payload) = if !authorized {
                    ("401 Unauthorized", Vec::new())
                } else {
                    match method.as_str() {
                        "PUT" => {
                            state.artifacts.insert(key, body);
                            ("202 Accepted", Vec::new())
                        }
                        "GET" | "HEAD" => match state.artifacts.get(&key) {
                            Some(a) if method == "GET" => ("200 OK", a.clone()),
                            Some(_) => ("200 OK", Vec::new()),
                            None => ("404 Not Found", Vec::new()),
                        },
                        _ => ("405 Method Not Allowed", Vec::new()),
                    }
                };
                drop(state);
                let mut stream = stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(&payload);
            }
        });
        (url, state)
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::serve;
    use super::*;
    use serial_test::serial;

    const VARS: [&str; 10] = [
        "FNPM_REMOTE_CACHE_URL",
        "FNPM_REMOTE_CACHE_TOKEN",
        "FNPM_REMOTE_CACHE_TEAM",
        "FNPM_REMOTE_CACHE_READ_ONLY",
        "FNPM_REMOTE_CACHE_SIGNATURE_KEY",
        "TURBO_API",
        "TURBO_TOKEN",
        "TURBO_TEAM",
        "TURBO_REMOTE_CACHE_READ_ONLY",
        "TURBO_REMOTE_CACHE_SIGNATURE_KEY",
    ];

    fn clear() {
        for v in VARS {
            std::env::remove_var(v);
        }
    }

    #[test]
    #[serial]
    fn configured_only_by_the_environment() {
        clear();
        assert!(RemoteCache::from_env().unwrap().is_none());

        std::env::set_var("TURBO_API", "https://cache.example.com/");
        std::env::set_var("TURBO_TEAM", "team_123");
        std::env::set_var("FNPM_REMOTE_CACHE_READ_ONLY", "true");
        let remote = RemoteCache::from_env().unwrap().unwrap();
        assert_eq!(remote.url(), "https://cache.example.com");
        assert_eq!(remote.team, Some(("teamId", "team_123".to_string())));
        assert!(remote.read_only);

        std::env::set_var("FNPM_REMOTE_CACHE_URL", "ftp://nope");
        assert!(RemoteCache::from_env().is_err());
        clear();
    }

    #[test]
    #[serial]
    fn round_trip_with_token_and_team() {
        clear();
        let (url, state) = serve(Some("secret"));
        std::env::set_var("FNPM_REMOTE_CACHE_URL", &url);
        std::env::set_var("FNPM_REMOTE_CACHE_TOKEN", "secret");
        std::env::set_var("FNPM_REMOTE_CACHE_TEAM", "acme co");
        let remote = RemoteCache::from_env().unwrap().unwrap();

        assert!(remote.fetch("aa").is_none(), "miss");
        assert!(!remote.exists("aa"));
        remote.upload("aa", b"artifact".to_vec(), 12).unwrap();
        assert!(remote.exists("aa"));
        assert_eq!(remote.fetch("aa").unwrap(), b"artifact");
        let requests = state.lock().unwrap().requests.clone();
        assert!(
            requests.contains(&"PUT /v8/artifacts/aa?slug=acme%20co".to_string()),
            "{requests:?}"
        );
        clear();
    }

    #[test]
    #[serial]
    fn a_wrong_token_disables_the_remote_without_failing() {
        clear();
        let (url, _state) = serve(Some("secret"));
        std::env::set_var("FNPM_REMOTE_CACHE_URL", &url);
        std::env::set_var("FNPM_REMOTE_CACHE_TOKEN", "wrong");
        let remote = RemoteCache::from_env().unwrap().unwrap();
        assert!(remote.fetch("aa").is_none());
        assert!(!remote.usable(), "gave up after a 401");
        clear();
    }

    #[test]
    #[serial]
    fn an_unreachable_server_is_given_up_once() {
        clear();
        // Nothing listens on port 9 (discard) on test machines.
        std::env::set_var("FNPM_REMOTE_CACHE_URL", "http://127.0.0.1:9");
        let remote = RemoteCache::from_env().unwrap().unwrap();
        assert!(remote.fetch("aa").is_none());
        assert!(!remote.usable());
        assert!(remote.upload("aa", vec![1], 1).is_ok(), "no-op once broken");
        clear();
    }

    #[test]
    #[serial]
    fn read_only_never_uploads() {
        clear();
        let (url, state) = serve(None);
        std::env::set_var("FNPM_REMOTE_CACHE_URL", &url);
        std::env::set_var("FNPM_REMOTE_CACHE_READ_ONLY", "1");
        let remote = RemoteCache::from_env().unwrap().unwrap();
        remote.upload("aa", b"x".to_vec(), 1).unwrap();
        assert!(state.lock().unwrap().artifacts.is_empty());
        clear();
    }
}
