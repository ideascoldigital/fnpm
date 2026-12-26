//! Terminal view for intercepted executors (`npx`, `bunx`, `fnpm dlx`...).
//!
//! On an interactive terminal it draws a live view on stderr: an IdeasCol
//! banner whose three logo dots (yellow, blue, red) are the loading
//! indicator, and below it a rail with one row per audit step. Anywhere else
//! (pipes, CI, `NO_COLOR`, `TERM=dumb`, narrow terminals, `--json`) it prints
//! plain `fnpm:` lines as each step finishes, with no escape codes.
//!
//! The view only ever writes to stderr, so the executed tool's stdout stays
//! clean.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::security::RiskLevel;

/// Box interior width; the view needs `WIDTH + 6` columns to draw live.
const WIDTH: usize = 66;
const FRAME: Duration = Duration::from_millis(110);

/// One logo dot lights every this many frames.
const DOT_FRAMES: usize = 3;

#[derive(Clone, Copy)]
struct Color {
    rgb: (u8, u8, u8),
    ansi256: u8,
}

const YELLOW: Color = Color {
    rgb: (255, 228, 92),
    ansi256: 221,
};
const BLUE: Color = Color {
    rgb: (91, 124, 255),
    ansi256: 69,
};
const RED: Color = Color {
    rgb: (255, 92, 92),
    ansi256: 203,
};
const TEAL: Color = Color {
    rgb: (62, 193, 165),
    ansi256: 79,
};
const GRAY: Color = Color {
    rgb: (139, 147, 161),
    ansi256: 245,
};
const LINE: Color = Color {
    rgb: (88, 96, 112),
    ansi256: 240,
};
const OK: Color = Color {
    rgb: (74, 222, 128),
    ansi256: 78,
};
const FAIL: Color = Color {
    rgb: (248, 113, 113),
    ansi256: 210,
};
const WARN: Color = Color {
    rgb: (251, 191, 36),
    ansi256: 214,
};

/// The IdeasCol logo dots, in order.
const LOGO: [Color; 3] = [YELLOW, BLUE, RED];

fn truecolor() -> bool {
    std::env::var("COLORTERM")
        .map(|v| v.contains("truecolor") || v.contains("24bit"))
        .unwrap_or(false)
}

fn paint(color: Color, text: &str) -> String {
    if truecolor() {
        let (r, g, b) = color.rgb;
        format!("\x1b[38;2;{r};{g};{b}m{text}\x1b[0m")
    } else {
        format!("\x1b[38;5;{}m{text}\x1b[0m", color.ansi256)
    }
}

fn bold(text: &str) -> String {
    format!("\x1b[1m{text}\x1b[0m")
}

fn dim(color: Color, text: &str) -> String {
    format!("\x1b[2m{}", paint(color, text))
}

/// Visible width, ignoring escape codes.
fn width(text: &str) -> usize {
    console::measure_text_width(text)
}

fn pad(text: &str, to: usize) -> String {
    format!("{text}{}", " ".repeat(to.saturating_sub(width(text))))
}

fn cut(text: &str, max: usize) -> String {
    console::truncate_str(text, max, "…").into_owned()
}

/// Break `text` into lines of at most `max` columns, at spaces.
fn wrap(text: &str, max: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let line = lines.last_mut().unwrap();
        if !line.is_empty() && width(line) + 1 + width(word) > max {
            lines.push(cut(word, max));
        } else {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&cut(word, max));
        }
    }
    lines
}

/// Draw live, or print plain lines?
fn live_enabled() -> bool {
    let stderr = std::io::stderr();
    if !stderr.is_terminal() || crate::output::is_json() {
        return false;
    }
    let off = |var: &str| std::env::var_os(var).is_some();
    if off("NO_COLOR") || off("CI") || std::env::var("TERM").is_ok_and(|t| t == "dumb") {
        return false;
    }
    console::Term::stderr()
        .size_checked()
        .is_some_and(|(_, cols)| cols as usize >= WIDTH + 6)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepState {
    Pending,
    Running,
    Ok,
    Warn,
    Fail,
}

struct Step {
    label: &'static str,
    state: StepState,
    detail: String,
}

struct State {
    command: String,
    steps: Vec<Step>,
    frame: usize,
    /// Lines of the live region currently on screen.
    drawn: usize,
    running: bool,
}

impl State {
    fn dots(&self) -> String {
        let lit = (self.frame / DOT_FRAMES) % LOGO.len();
        LOGO.iter()
            .enumerate()
            .map(|(i, &color)| {
                if !self.running || i == lit {
                    paint(color, "●")
                } else {
                    dim(color, "●")
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn lines(&self) -> Vec<String> {
        let border = |s: &str| paint(LINE, s);
        let wordmark = format!(
            "{}{}{}",
            paint(GRAY, "I D E A S C "),
            paint(TEAL, "O"),
            paint(GRAY, " L")
        );
        let prefix = format!(
            "{}  {} {} ",
            self.dots(),
            bold("fnpm"),
            paint(GRAY, "intercepted")
        );
        let room = WIDTH - width(&prefix) - width(&wordmark) - 2;
        let head = format!("{prefix}{}", bold(&cut(&self.command, room)));
        let gap = WIDTH.saturating_sub(width(&head) + width(&wordmark));
        let head = format!("{head}{}{wordmark}", " ".repeat(gap));

        let mut out = vec![
            border(&format!("╭{}╮", "─".repeat(WIDTH + 2))),
            format!("{} {} {}", border("│"), pad(&head, WIDTH), border("│")),
            format!(
                "{} {} {}",
                border("│"),
                pad(&paint(GRAY, "Nothing runs until the audit is done."), WIDTH),
                border("│")
            ),
            border(&format!("╰─┬{}╯", "─".repeat(WIDTH))),
        ];
        let lit = LOGO[(self.frame / DOT_FRAMES) % LOGO.len()];
        for step in &self.steps {
            let (mark, color, detail_color) = match step.state {
                StepState::Pending => ("○", GRAY, GRAY),
                StepState::Running => ("●", lit, GRAY),
                StepState::Ok => ("◇", OK, GRAY),
                StepState::Warn => ("▲", WARN, WARN),
                StepState::Fail => ("▲", FAIL, FAIL),
            };
            out.push(format!("  {}  {}", paint(color, mark), step.label));
            let detail = cut(&step.detail, WIDTH - 4);
            out.push(format!(
                "  {}  {}",
                paint(LINE, "│"),
                paint(detail_color, &detail)
            ));
        }
        out
    }
}

/// A finding to show when the audit blocks.
pub struct Finding {
    pub risk: RiskLevel,
    pub what: String,
    pub package: String,
}

/// The view of one intercepted executor run. Dropping it stops the animation.
pub struct AuditView {
    live: bool,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    ticker: Option<JoinHandle<()>>,
    started: Instant,
    settled: bool,
}

/// The live view on screen, so warnings can be printed above it.
static ACTIVE: Mutex<Option<Arc<Mutex<State>>>> = Mutex::new(None);

impl AuditView {
    /// Show the banner for `command` with `steps` pending.
    pub fn start(command: &str, steps: &[&'static str]) -> Self {
        let state = Arc::new(Mutex::new(State {
            command: command.to_string(),
            steps: steps
                .iter()
                .map(|label| Step {
                    label,
                    state: StepState::Pending,
                    detail: String::new(),
                })
                .collect(),
            frame: 0,
            drawn: 0,
            running: true,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let live = live_enabled();
        let mut ticker = None;
        if live {
            if let Ok(mut active) = ACTIVE.lock() {
                *active = Some(state.clone());
            }
            redraw(&mut state.lock().unwrap());
            let (state, stop) = (state.clone(), stop.clone());
            ticker = Some(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(FRAME);
                    if let Ok(mut s) = state.lock() {
                        s.frame += 1;
                        redraw(&mut s);
                    }
                }
            }));
        } else {
            eprintln!("fnpm: intercepted {command}, auditing before it runs");
        }
        Self {
            live,
            state,
            stop,
            ticker,
            started: Instant::now(),
            settled: false,
        }
    }

    pub fn running(&self, step: usize, detail: impl Into<String>) {
        self.set(step, StepState::Running, detail.into(), false);
    }

    pub fn done(&self, step: usize, state: StepState, detail: impl Into<String>) {
        self.set(step, state, detail.into(), true);
    }

    fn set(&self, index: usize, state: StepState, detail: String, finished: bool) {
        let mut s = self.state.lock().unwrap();
        if let Some(step) = s.steps.get_mut(index) {
            if finished && !self.live {
                let mark = match state {
                    StepState::Ok => "✔",
                    StepState::Warn => "!",
                    StepState::Fail => "✖",
                    _ => "·",
                };
                eprintln!("fnpm: {mark} {}: {detail}", step.label.to_lowercase());
            }
            step.state = state;
            step.detail = detail;
        }
        if self.live {
            redraw(&mut s);
        }
    }

    /// Seconds since the view started, for the verdict.
    pub fn elapsed(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// Stop the animation and leave the final frame on screen.
    fn settle(&mut self) {
        if std::mem::replace(&mut self.settled, true) {
            return;
        }
        self.stop.store(true, Ordering::Relaxed);
        if let Some(ticker) = self.ticker.take() {
            let _ = ticker.join();
        }
        if self.live {
            if let Ok(mut active) = ACTIVE.lock() {
                *active = None;
            }
            let mut s = self.state.lock().unwrap();
            s.running = false;
            redraw(&mut s);
            s.drawn = 0; // the region is now ordinary scrollback
        }
    }

    /// Audit passed: close the rail and announce the hand-over.
    pub fn passed(mut self, packages: usize, worst: RiskLevel, tool_command: &str) {
        self.settle();
        let secs = self.elapsed();
        if self.live {
            eprintln!(
                "  {}  {} {}",
                paint(LINE, "└"),
                bold(&paint(OK, "Audit passed")),
                paint(
                    GRAY,
                    &format!(
                        "· {packages} packages · risk {} · {secs:.1}s",
                        meter_plain(worst)
                    )
                )
            );
            eprintln!(
                "     {}",
                paint(GRAY, &format!("→ running {}", cut(tool_command, WIDTH - 8)))
            );
        } else {
            eprintln!(
                "fnpm: audit passed ({packages} packages, risk {}, {secs:.1}s), running {tool_command}",
                worst.as_str()
            );
        }
    }

    /// Audit refused: list the findings and how to allow them.
    pub fn blocked(mut self, headline: &str, findings: &[Finding], hints: &[String]) {
        self.settle();
        if self.live {
            eprintln!("  {}  {}", paint(FAIL, "■"), bold(&paint(FAIL, headline)));
            for f in findings.iter().take(3) {
                let risk = paint(risk_color(f.risk), &format!("{:<8}", f.risk.as_str()));
                let what = cut(&f.what, WIDTH - 14 - width(&f.package).min(24));
                eprintln!(
                    "  {}  {risk} {what} {}",
                    paint(LINE, "│"),
                    paint(GRAY, &format!("· {}", cut(&f.package, 24)))
                );
            }
            if findings.len() > 3 {
                eprintln!(
                    "  {}  {}",
                    paint(LINE, "│"),
                    paint(GRAY, &format!("+{} more", findings.len() - 3))
                );
            }
            let lines: Vec<String> = hints.iter().flat_map(|h| wrap(h, WIDTH - 2)).collect();
            for (i, line) in lines.iter().enumerate() {
                let rail = if i + 1 == lines.len() { "└" } else { "│" };
                eprintln!("  {}  {}", paint(LINE, rail), paint(GRAY, line));
            }
        } else {
            eprintln!("fnpm: ✖ {headline}");
            for f in findings {
                eprintln!("fnpm:   {} {} ({})", f.risk.as_str(), f.what, f.package);
            }
            for hint in hints {
                eprintln!("fnpm:   {hint}");
            }
        }
    }

    /// Stop drawing before a prompt; the caller reports the outcome.
    pub fn pause(mut self) {
        self.settle();
    }
}

impl Drop for AuditView {
    fn drop(&mut self) {
        self.settle();
    }
}

fn risk_color(risk: RiskLevel) -> Color {
    match risk {
        RiskLevel::Safe | RiskLevel::Low => OK,
        RiskLevel::Medium => WARN,
        RiskLevel::High | RiskLevel::Critical => FAIL,
    }
}

/// `▰▰▱▱▱ low`: one filled block per risk level.
pub fn meter_plain(risk: RiskLevel) -> String {
    let filled = risk as usize + 1;
    format!(
        "{}{} {}",
        "▰".repeat(filled),
        "▱".repeat(5 - filled),
        risk.as_str()
    )
}

/// Redraw the live region in place.
fn redraw(state: &mut State) {
    let lines = state.lines();
    let mut err = std::io::stderr().lock();
    if state.drawn > 0 {
        let _ = write!(err, "\x1b[{}A", state.drawn);
    }
    let _ = write!(err, "\r\x1b[J{}\n", lines.join("\n"));
    let _ = err.flush();
    state.drawn = lines.len();
}

/// Print `line` above the live view, if one is on screen. Returns false
/// when there is none, so the caller prints it itself.
pub fn print_above(line: &str) -> bool {
    let Ok(active) = ACTIVE.try_lock() else {
        return false;
    };
    let Some(state) = active.as_ref() else {
        return false;
    };
    let Ok(mut s) = state.lock() else {
        return false;
    };
    let mut err = std::io::stderr().lock();
    if s.drawn > 0 {
        let _ = write!(err, "\x1b[{}A\r\x1b[J", s.drawn);
    }
    let _ = writeln!(err, "{line}");
    drop(err);
    s.drawn = 0;
    redraw(&mut s);
    true
}

/// A one-line note in the view's style, for runs with nothing to audit.
pub fn note(message: &str) {
    if live_enabled() {
        let dots = LOGO
            .iter()
            .map(|&c| paint(c, "●"))
            .collect::<Vec<_>>()
            .join(" ");
        eprintln!("{dots}  {} {}", bold("fnpm"), paint(GRAY, message));
    } else {
        eprintln!("fnpm: {message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(running: bool) -> State {
        State {
            command: "npx create-vite@5 my-app".to_string(),
            steps: vec![
                Step {
                    label: "Release age",
                    state: StepState::Ok,
                    detail: "ok".into(),
                },
                Step {
                    label: "Dependency audit",
                    state: StepState::Running,
                    detail: "3 scanned".into(),
                },
                Step {
                    label: "Risk policy",
                    state: StepState::Pending,
                    detail: String::new(),
                },
            ],
            frame: 0,
            drawn: 0,
            running,
        }
    }

    #[test]
    fn every_line_fits_the_box() {
        let mut s = state(true);
        s.command =
            "npx some-extremely-long-package-name-that-goes-on@1.2.3 --with --many --flags".into();
        for line in s.lines() {
            assert!(
                width(&line) <= WIDTH + 4,
                "too wide ({}): {line}",
                width(&line)
            );
        }
    }

    #[test]
    fn banner_shows_logo_dots_and_wordmark() {
        let plain: Vec<String> = state(true)
            .lines()
            .iter()
            .map(|l| console::strip_ansi_codes(l).into_owned())
            .collect();
        assert!(plain[1].contains("● ● ●  fnpm intercepted npx create-vite@5 my-app"));
        assert!(plain[1].contains("I D E A S C O L"));
        assert!(plain[3].starts_with("╰─┬"));
        assert!(plain[4].contains("◇  Release age"));
        assert!(plain[6].contains("●  Dependency audit"));
        assert!(plain[8].contains("○  Risk policy"));
    }

    #[test]
    fn only_one_dot_is_lit_while_running() {
        let running = state(true).dots();
        assert_eq!(running.matches("\x1b[2m").count(), 2, "two dots dimmed");
        let settled = state(false).dots();
        assert_eq!(settled.matches("\x1b[2m").count(), 0, "all lit when done");
    }

    #[test]
    fn hints_wrap_at_spaces() {
        let lines = wrap(
            "install blocked: cowsay@1.6.0 is too new, pin an older version",
            24,
        );
        assert!(lines.iter().all(|l| width(l) <= 24), "{lines:?}");
        assert_eq!(
            lines.join(" "),
            "install blocked: cowsay@1.6.0 is too new, pin an older version"
        );
    }

    #[test]
    fn meter_fills_one_block_per_level() {
        assert_eq!(meter_plain(RiskLevel::Safe), "▰▱▱▱▱ safe");
        assert_eq!(meter_plain(RiskLevel::Low), "▰▰▱▱▱ low");
        assert_eq!(meter_plain(RiskLevel::Critical), "▰▰▰▰▰ critical");
    }
}
