//! Process-wide output mode, so fnpm can be driven by scripts and agents.
//!
//! - **JSON mode** (`--json`): the command's result is a single JSON document
//!   on stdout. Everything meant for humans (progress, warnings, and the
//!   wrapped package manager's own output) goes to stderr instead.
//! - **Non-interactive** (`--yes`, `--json`, or stdin is not a terminal):
//!   fnpm never prompts. Decisions follow the risk policy and anything above
//!   it is blocked, never silently accepted.

use std::io::IsTerminal;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static JSON: AtomicBool = AtomicBool::new(false);
static ASSUME_YES: AtomicBool = AtomicBool::new(false);
static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Print a human-facing line: stdout normally, stderr in JSON mode so the
/// JSON document on stdout stays parseable.
#[macro_export]
macro_rules! say {
    () => {
        if $crate::output::is_json() { eprintln!() } else { println!() }
    };
    ($($arg:tt)*) => {
        if $crate::output::is_json() { eprintln!($($arg)*) } else { println!($($arg)*) }
    };
}

pub fn set_json(enabled: bool) {
    JSON.store(enabled, Ordering::Relaxed);
}

pub fn is_json() -> bool {
    JSON.load(Ordering::Relaxed)
}

pub fn set_assume_yes(enabled: bool) {
    ASSUME_YES.store(enabled, Ordering::Relaxed);
}

/// May fnpm ask the user a question right now?
pub fn is_interactive() -> bool {
    !is_json() && !ASSUME_YES.load(Ordering::Relaxed) && std::io::stdin().is_terminal()
}

/// Where a wrapped package manager's stdout should go: inherited normally,
/// redirected to stderr in JSON mode.
pub fn child_stdout() -> Stdio {
    if is_json() {
        Stdio::from(std::io::stderr())
    } else {
        Stdio::inherit()
    }
}

/// Record a warning for the JSON report and print it to stderr.
pub fn warn(message: impl Into<String>) {
    let message = message.into();
    let line = format!(
        "{} {}",
        colored::Colorize::bold(colored::Colorize::yellow("fnpm:")),
        message
    );
    // A live audit view is on screen: print above it instead of through it.
    if !crate::ui::print_above(&line) {
        eprintln!("{line}");
    }
    if let Ok(mut warnings) = WARNINGS.lock() {
        warnings.push(message);
    }
}

/// How many warnings were recorded so far (not drained).
pub fn warning_count() -> usize {
    WARNINGS.lock().map(|w| w.len()).unwrap_or_default()
}

/// Take every warning recorded so far (for the JSON report).
pub fn take_warnings() -> Vec<String> {
    WARNINGS
        .lock()
        .map(|mut w| std::mem::take(&mut *w))
        .unwrap_or_default()
}

/// A command refused to proceed because of a security policy (risk level,
/// release age, exotic specifier). Distinct from ordinary failures so the
/// process can exit with code 2 and the JSON report can say "blocked".
#[derive(Debug)]
pub struct Blocked(pub String);

impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Blocked {}

/// Build an `anyhow::Error` that carries [`Blocked`].
pub fn blocked(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Blocked(message.into()))
}

/// Was `err` caused by a security block?
pub fn is_blocked(err: &anyhow::Error) -> bool {
    err.downcast_ref::<Blocked>().is_some()
}

static BLOCK_SHOWN: AtomicBool = AtomicBool::new(false);

/// The refusal was already drawn for the user (the audit view), so the
/// final `Error:` line would only repeat it. The exit code is unchanged.
pub fn mark_block_shown() {
    BLOCK_SHOWN.store(true, Ordering::Relaxed);
}

pub fn block_shown() -> bool {
    BLOCK_SHOWN.load(Ordering::Relaxed)
}

/// Exit codes, stable for scripts and agents.
pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_BLOCKED: i32 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_errors_are_recognised() {
        let err = blocked("too new");
        assert!(is_blocked(&err));
        assert_eq!(err.to_string(), "too new");
        assert!(!is_blocked(&anyhow::anyhow!("network down")));
    }

    #[test]
    fn blocked_survives_context() {
        let err = blocked("too new").context("while adding left-pad");
        assert!(is_blocked(&err));
    }

    #[test]
    #[serial_test::serial]
    fn json_mode_is_never_interactive() {
        set_json(true);
        assert!(!is_interactive());
        set_json(false);
    }

    #[test]
    #[serial_test::serial]
    fn warnings_are_collected_and_drained() {
        let _ = take_warnings();
        warn("first");
        warn("second");
        assert_eq!(take_warnings(), vec!["first", "second"]);
        assert!(take_warnings().is_empty());
    }
}
