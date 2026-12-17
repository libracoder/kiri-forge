//! The live view of a build in a terminal: the ledger.
//!
//! [`Plain`](super::Plain) prints a build as BuildKit's `--progress=plain`
//! does, one line after another, and scripts read that. A person watching a
//! terminal is shown this instead: every step of the Dockerfile on a row of
//! its own from the start, a mark and a timer on each, one bar for the whole
//! build, and at the end what was built.
//!
//! Housekeeping (reading the Dockerfile and `.dockerignore`, looking an image
//! up, sending the files, the export) has no row unless it has something to
//! say: it took a second or more, it sent an unusual amount, or it failed.
//!
//! [`Ledger`] turns [`Event`]s into lines and knows nothing of terminals, so
//! it is tested as text. [`Live`] redraws those lines in place on stderr.

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::progress::Event;

/// A housekeeping row is shown once it has run this long.
const SLOW: f64 = 1.0;
/// A context this big is worth a row: it is usually a missing `.dockerignore`.
const BIG_CONTEXT: u64 = 256 << 20;
/// The lines of a failed step's output that are kept to show.
const TAIL: usize = 12;
const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Running,
    Cached,
    Done,
    Failed,
}

#[derive(Debug)]
struct Row {
    vertex: usize,
    /// Where the row stands: housekeeping before the steps, the steps by
    /// stage and by their number in it, housekeeping after them.
    order: (u8, usize, usize, usize),
    /// The stage's name, empty in a Dockerfile of one unnamed stage.
    stage: String,
    what: String,
    /// Housekeeping: shown only when slow, big or failed.
    internal: bool,
    state: State,
    started: Option<Instant>,
    seconds: f64,
    /// The last line the step printed, and its last few for a failure.
    last: String,
    tail: Vec<String>,
    note: String,
    error: String,
}

/// A build as rows of text.
#[derive(Debug)]
pub struct Ledger {
    title: String,
    platform: String,
    began: Instant,
    rows: Vec<Row>,
    image: String,
    named: String,
    color: bool,
    /// The layers being downloaded: bytes arrived, bytes to fetch, layers,
    /// and bytes a second.
    pull: Option<(u64, u64, u64, f64)>,
    /// The built image's size and its number of layers.
    built: Option<(u64, usize)>,
}

/// `[build 2/4] WORKDIR /src` as its stage, its number in the stage, its
/// instruction and whether it is housekeeping.
fn split(name: &str) -> (String, usize, String, bool) {
    if let Some(rest) = name.strip_prefix("[internal] ") {
        return (String::new(), 0, rest.to_owned(), true);
    }
    if let Some((tag, what)) = name.strip_prefix('[').and_then(|n| n.split_once("] ")) {
        let (stage, count) = tag.rsplit_once(' ').unwrap_or(("", tag));
        if let Some(index) = count.split_once('/').and_then(|(i, _)| i.parse().ok()) {
            return (stage.to_owned(), index, short(what), false);
        }
    }
    (String::new(), 0, name.to_owned(), true)
}

/// `FROM docker.io/library/golang:1.25@sha256:...` as `FROM golang:1.25`.
fn short(what: &str) -> String {
    let Some(image) = what.strip_prefix("FROM ") else { return what.to_owned() };
    let image = image.split('@').next().unwrap_or(image);
    let image = image.strip_prefix("docker.io/library/").or_else(|| image.strip_prefix("docker.io/")).unwrap_or(image);
    format!("FROM {image}")
}

/// A time as a person reads it: `31 ms`, `4.1s`, `1m 05s`.
fn time(seconds: f64) -> String {
    if seconds < 0.995 {
        format!("{} ms", (seconds * 1000.0).round().max(1.0) as u64)
    } else if seconds < 60.0 {
        format!("{seconds:.1}s")
    } else {
        let s = seconds.round() as u64;
        format!("{}m {:02}s", s / 60, s % 60)
    }
}

/// A step's own timer, always in seconds so the column lines up.
fn timer(seconds: f64) -> String {
    if seconds < 60.0 { format!("{seconds:.1}s") } else { time(seconds) }
}

fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.0} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} kB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

/// `text` in at most `max` columns, cut in the middle.
fn fit(text: &str, max: usize) -> String {
    let n = text.chars().count();
    if n <= max {
        return text.to_owned();
    }
    if max <= 1 {
        return "…".repeat(max);
    }
    let head = (max - 1).div_ceil(2);
    let tail = max - 1 - head;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(n - tail).collect();
    format!("{start}…{end}")
}

/// A line of a step's output without the terminal's own codes in it.
fn clean(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // An escape sequence ends at its first letter.
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if c == '\t' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out.trim_end().to_owned()
}

impl Ledger {
    /// `title` is the image's tag, or what stands for it when it has none.
    pub fn new(title: &str, platform: &str, color: bool) -> Ledger {
        Ledger { title: title.to_owned(), platform: platform.to_owned(), began: Instant::now(), rows: Vec::new(), image: String::new(), named: String::new(), color, pull: None, built: None }
    }

    fn row(&mut self, vertex: usize, name: &str) -> &mut Row {
        if let Some(i) = self.rows.iter().position(|r| r.vertex == vertex) {
            return &mut self.rows[i];
        }
        let (stage, index, what, internal) = split(name);
        let seq = self.rows.len();
        let order = if internal {
            // Before the first step, or after them all (the export).
            (if self.rows.iter().any(|r| !r.internal && r.state != State::Pending) { 2 } else { 0 }, 0, 0, seq)
        } else {
            // Stages are announced last first (the target, then what it reads),
            // so a stage met later stands before the ones met earlier.
            let rank = self.rows.iter().filter(|r| !r.internal).find(|r| r.stage == stage).map_or(usize::MAX - seq, |r| r.order.1);
            (1, rank, index, seq)
        };
        self.rows.push(Row { vertex, order, stage, what, internal, state: State::Pending, started: None, seconds: 0.0, last: String::new(), tail: Vec::new(), note: String::new(), error: String::new() });
        self.rows.sort_by_key(|r| r.order);
        let at = self.rows.iter().position(|r| r.vertex == vertex).unwrap_or(0);
        &mut self.rows[at]
    }

    /// The download as the registry client reports it; `None` when nothing
    /// is being fetched.
    pub fn set_pull(&mut self, pull: Option<(u64, u64, u64, f64)>) {
        self.pull = pull;
    }

    /// The finished image's size in bytes and its number of layers.
    pub fn set_built(&mut self, bytes: u64, layers: usize) {
        self.built = Some((bytes, layers));
    }

    fn find(&mut self, vertex: usize) -> Option<&mut Row> {
        self.rows.iter_mut().find(|r| r.vertex == vertex)
    }

    pub fn event(&mut self, e: &Event<'_>) {
        match *e {
            Event::Announce { vertex, name } => {
                self.row(vertex, name);
            }
            Event::Start { vertex, name } => {
                let r = self.row(vertex, name);
                if r.state == State::Pending {
                    r.state = State::Running;
                    r.started = Some(Instant::now());
                }
            }
            Event::Cached { vertex } => {
                if let Some(r) = self.find(vertex) {
                    r.state = State::Cached;
                }
            }
            Event::Done { vertex, seconds } => {
                if let Some(r) = self.find(vertex)
                    && r.state != State::Cached
                    && r.state != State::Failed
                {
                    r.state = State::Done;
                    r.seconds = seconds;
                }
            }
            Event::Error { vertex, message } => {
                if let Some(r) = self.find(vertex) {
                    r.seconds = r.started.map_or(0.0, |s| s.elapsed().as_secs_f64());
                    r.state = State::Failed;
                    r.error = clean(message.lines().next().unwrap_or_default());
                }
            }
            Event::Log { vertex, data, .. } => {
                if let Some(r) = self.find(vertex) {
                    for line in String::from_utf8_lossy(data).split(['\n', '\r']) {
                        let line = clean(line);
                        if line.is_empty() {
                            continue;
                        }
                        r.tail.push(line.clone());
                        if r.tail.len() > TAIL {
                            r.tail.remove(0);
                        }
                        r.last = line;
                    }
                }
            }
            Event::Status { vertex, text } => {
                if let Some(id) = text.strip_prefix("writing image ") {
                    self.image = id.trim_end_matches(" done").to_owned();
                } else if let Some(name) = text.strip_prefix("naming to ") {
                    if self.named.is_empty() {
                        let name = name.trim_end_matches(" done");
                        self.named = name.strip_prefix("docker.io/library/").unwrap_or(name).to_owned();
                    }
                } else if let Some(n) = text.strip_prefix("transferring context: ").and_then(|t| t.trim_end_matches(" done").strip_suffix('B')).and_then(|n| n.parse::<u64>().ok())
                    && n >= BIG_CONTEXT
                    && let Some(r) = self.find(vertex)
                {
                    r.note = format!("sending {} of files: is a .dockerignore missing?", size(n));
                }
            }
            Event::Warning { .. } => {}
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color { format!("\u{1b}[{code}m{text}\u{1b}[0m") } else { text.to_owned() }
    }
    fn dim(&self, t: &str) -> String {
        self.paint("2", t)
    }
    fn gold(&self, t: &str) -> String {
        self.paint("38;5;220", t)
    }
    fn green(&self, t: &str) -> String {
        self.paint("32", t)
    }
    fn red(&self, t: &str) -> String {
        self.paint("31", t)
    }
    fn bold(&self, t: &str) -> String {
        self.paint("1", t)
    }

    fn seconds_of(&self, r: &Row, now: Instant) -> f64 {
        match r.state {
            State::Running => r.started.map_or(0.0, |s| now.saturating_duration_since(s).as_secs_f64()),
            _ => r.seconds,
        }
    }

    fn shown(&self, r: &Row, now: Instant) -> bool {
        !r.internal || r.state == State::Failed || !r.note.is_empty() || (r.state == State::Running && self.seconds_of(r, now) >= SLOW)
    }

    fn steps(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(|r| !r.internal)
    }

    fn name(&self) -> &str {
        if self.named.is_empty() { &self.title } else { &self.named }
    }

    /// `left`, then `right` at the right edge of `width` columns. `plain` is
    /// what `left` measures as, without its colour codes.
    fn edge(left: &str, plain: usize, right: &str, right_plain: usize, width: usize) -> String {
        let gap = width.saturating_sub(plain + right_plain).max(1);
        format!("{left}{}{right}", " ".repeat(gap))
    }

    fn header(&self, right: &str, width: usize) -> String {
        let tail = fit(&format!("{} · {}", self.title, self.platform), width.saturating_sub(16 + right.chars().count()));
        let plain = 14 + tail.chars().count();
        let left = format!("{} {}  {}", self.gold("◆"), self.bold("Kiri Forge"), tail);
        Ledger::edge(&left, plain, &self.dim(right), right.chars().count(), width)
    }

    /// One row, and under it the last line a running step printed.
    fn row_lines(&self, r: &Row, now: Instant, width: usize, stage_w: usize, spin: usize, out: &mut Vec<String>) {
        let secs = self.seconds_of(r, now);
        let (mark, clock) = match r.state {
            State::Pending => (self.dim("·"), String::new()),
            State::Running => (self.gold(SPIN[spin % SPIN.len()]), timer(secs)),
            State::Cached => (self.green("✓"), "cached".to_owned()),
            State::Done => (self.green("✓"), timer(secs)),
            State::Failed => (self.red("✗"), timer(secs)),
        };
        let pad = if stage_w == 0 { 0 } else { stage_w + 1 };
        let room = width.saturating_sub(4 + pad + clock.chars().count() + 2);
        let what = fit(&r.what, room.max(8));
        let stage = if stage_w == 0 { String::new() } else { format!("{:<stage_w$} ", fit(&r.stage, stage_w)) };
        let plain = 4 + pad + what.chars().count();
        let text = match r.state {
            State::Pending => self.dim(&what),
            _ => what.clone(),
        };
        let left = format!("  {mark} {}{text}", self.dim(&stage));
        let clock_painted = match r.state {
            State::Running => self.gold(&clock),
            State::Failed => self.red(&clock),
            _ => self.dim(&clock),
        };
        out.push(Ledger::edge(&left, plain, &clock_painted, clock.chars().count(), width));
        let indent = " ".repeat(4 + pad);
        let under = width.saturating_sub(indent.chars().count() + 2);
        if !r.note.is_empty() {
            out.push(format!("{indent}{}", self.gold(&fit(&r.note, under + 2))));
        }
        match r.state {
            State::Running if !r.last.is_empty() => out.push(self.dim(&format!("{indent}│ {}", fit(&r.last, under)))),
            State::Failed => {
                for l in &r.tail {
                    out.push(format!("{indent}{} {}", self.red("│"), fit(l, under)));
                }
                if !r.error.is_empty() && r.tail.last() != Some(&r.error) {
                    out.push(format!("{indent}{} {}", self.red("│"), self.dim(&fit(&r.error, under))));
                }
            }
            _ => {}
        }
    }

    fn stage_width(&self) -> usize {
        self.steps().map(|r| r.stage.chars().count()).max().unwrap_or(0).min(12)
    }

    /// The view while the build runs, in `width` columns and no more than
    /// `height` lines: finished rows fold into one when it would not fit.
    pub fn lines(&self, now: Instant, width: usize, height: usize) -> Vec<String> {
        let width = width.clamp(40, 160);
        let elapsed = now.saturating_duration_since(self.began);
        let spin = (elapsed.as_millis() / 100) as usize;
        let total = self.steps().count();
        let done = self.steps().filter(|r| matches!(r.state, State::Cached | State::Done)).count();
        let mut out = vec![self.header(&timer(elapsed.as_secs_f64()), width)];
        let cells = width.saturating_sub(24).clamp(10, 52);
        if let Some(full) = (cells * done).checked_div(total) {
            let count = format!("{done} of {total} steps");
            out.push(format!("  {}{}  {}", self.gold(&"━".repeat(full)), self.dim(&"━".repeat(cells - full)), self.dim(&count)));
        }
        out.push(String::new());
        if let Some((got, of, layers, rate)) = self.pull
            && of > 0
            && got < of
        {
            let cells = 20usize;
            let full = (cells as u64 * got / of) as usize;
            let speed = if rate > 0.0 { format!("  {}/s", size(rate as u64)) } else { String::new() };
            let word = if layers == 1 { "layer" } else { "layers" };
            out.push(format!("  {} pulling {layers} {word}  {}{}  {} / {}{}", self.gold(SPIN[spin % SPIN.len()]), self.gold(&"█".repeat(full)), self.dim(&"░".repeat(cells - full)), size(got), size(of), self.dim(&speed)));
        }
        let stage_w = self.stage_width();
        let shown: Vec<&Row> = self.rows.iter().filter(|r| self.shown(r, now)).collect();
        // Each shown row renders once: the fold below used to render them
        // all again for every row it folded.
        let rendered: Vec<Vec<String>> = shown
            .iter()
            .map(|r| {
                let mut lines = Vec::new();
                self.row_lines(r, now, width, stage_w, spin, &mut lines);
                lines
            })
            .collect();
        let foldable: Vec<usize> = shown
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r.state, State::Cached | State::Done))
            .map(|(i, _)| i)
            .collect();
        let mut body_lines: usize = rendered.iter().map(Vec::len).sum();
        let mut folded = 0usize;
        while folded < foldable.len()
            && out.len() + body_lines + usize::from(folded > 0) >= height.max(8)
        {
            body_lines -= rendered[foldable[folded]].len();
            folded += 1;
        }
        if folded > 0 {
            out.push(format!("  {} {}", self.green("✓"), self.dim(&format!("{folded} earlier steps done"))));
        }
        let mut skipped = foldable[..folded].iter();
        let mut next = skipped.next();
        for (i, lines) in rendered.into_iter().enumerate() {
            if next == Some(&i) {
                next = skipped.next();
                continue;
            }
            out.extend(lines);
        }
        out
    }

    /// The view left on the screen when the build has ended.
    pub fn finished(&self, now: Instant, width: usize, ok: bool) -> Vec<String> {
        let width = width.clamp(40, 160);
        let total_secs = now.saturating_duration_since(self.began).as_secs_f64();
        let mut out = vec![self.header("", width), String::new()];
        let stage_w = self.stage_width();
        let steps = self.steps().count();
        // A base image already in the store is a row that ran nothing.
        let all_cached = ok && steps > 0 && self.steps().all(|r| r.state == State::Cached || (r.state == State::Done && r.what.starts_with("FROM ") && r.seconds < 0.05));
        if all_cached {
            let text = format!("{steps} steps, all cached");
            out.push(Ledger::edge(&format!("  {} {text}", self.green("✓")), 4 + text.chars().count(), "", 0, width));
        } else {
            for r in self.rows.iter().filter(|r| self.shown(r, now)) {
                let mut r2 = Vec::new();
                self.row_lines(r, now, width, stage_w, 0, &mut r2);
                if !ok && r.state == State::Pending {
                    let line = r2.remove(0);
                    out.push(format!("{}{}", line.trim_end(), self.dim("  not reached")));
                } else {
                    out.append(&mut r2);
                }
            }
        }
        out.push(String::new());
        if ok {
            let head = if all_cached { "Up to date:" } else { "Built" };
            out.push(format!("  {} {} {}", self.green(&format!("✓ {head}")), self.bold(self.name()), self.green(&format!("in {}", time(total_secs)))));
            let mut facts = Vec::new();
            let mut slowest = None;
            if let Some((bytes, layers)) = self.built {
                facts.push(format!("{} · {layers} {}", size(bytes), if layers == 1 { "layer" } else { "layers" }));
            }
            if let Some(id) = self.image.strip_prefix("sha256:") {
                facts.push(format!("sha256:{}", &id[..id.len().min(12)]));
            }
            if let Some(slow) = self.steps().filter(|r| r.state == State::Done).max_by(|a, b| a.seconds.total_cmp(&b.seconds))
                && slow.seconds >= 0.5
            {
                let room = width.saturating_sub(28 + timer(slow.seconds).chars().count());
                slowest = Some(format!("slowest step: {} ({})", fit(&slow.what, room.max(12)), timer(slow.seconds)));
            }
            if !facts.is_empty() {
                out.push(format!("    {}", self.dim(&fit(&facts.join(" · "), width.saturating_sub(5)))));
            }
            if let Some(s) = slowest {
                out.push(format!("    {}", self.dim(&s)));
            }
        } else {
            out.push(format!("  {}", self.red(&format!("✗ Build failed after {}", time(total_secs)))));
            let kept = self.steps().filter(|r| matches!(r.state, State::Cached | State::Done)).count();
            if let Some(failed) = self.steps().find(|r| r.state == State::Failed)
                && kept > 0
            {
                let _ = failed;
                let note = if kept == 1 { "1 step is cached: the next build starts again at the step that failed".to_owned() } else { format!("{kept} steps are cached: the next build starts again at the step that failed") };
                out.push(format!("    {}", self.dim(&fit(&note, width.saturating_sub(5)))));
            }
        }
        out
    }
}

/// The terminal's size in columns and lines, 80 by 24 when it will not say.
fn terminal_size() -> (usize, usize) {
    // SAFETY: winsize is plain data, and the ioctl writes it before it is read.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: fd 2 is stderr and ws is valid writable storage for TIOCGWINSZ.
    let ok = unsafe { libc::ioctl(2, libc::TIOCGWINSZ, &mut ws) } == 0;
    if ok && ws.ws_col > 0 && ws.ws_row > 0 { (usize::from(ws.ws_col), usize::from(ws.ws_row)) } else { (80, 24) }
}

struct Screen {
    ledger: Ledger,
    /// The lines of the last frame, to go back over.
    drawn: usize,
    /// When the download was last measured, what had arrived, and the speed.
    pulled: (Instant, u64, f64),
}

impl Screen {
    fn draw(&mut self, lines: &[String]) {
        let mut s = String::new();
        if self.drawn > 0 {
            s.push_str(&format!("\u{1b}[{}F", self.drawn));
        }
        for l in lines {
            s.push_str("\u{1b}[2K");
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("\u{1b}[J");
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(s.as_bytes());
        let _ = err.flush();
        self.drawn = lines.len();
    }

    /// Reads the download's progress, and its speed over the last half second.
    fn measure_pull(&mut self) {
        let (got, of, layers) = crate::registry::PULL.snapshot();
        let (at, before, mut rate) = self.pulled;
        let since = at.elapsed().as_secs_f64();
        if since >= 0.5 {
            rate = got.saturating_sub(before) as f64 / since;
            self.pulled = (Instant::now(), got, rate);
        }
        self.ledger.set_pull((of > 0 && got < of).then_some((got, of, layers, rate)));
    }

    fn frame(&mut self) {
        self.measure_pull();
        let (w, h) = terminal_size();
        let lines = self.ledger.lines(Instant::now(), w.saturating_sub(1), h.saturating_sub(1));
        self.draw(&lines);
    }
}

/// A [`Ledger`] kept on the screen: redrawn at each event and ten times a
/// second in between, so the timers run while a step is quiet.
pub struct Live {
    screen: Arc<Mutex<Screen>>,
    stop: Arc<AtomicBool>,
    ticker: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Live")
    }
}

impl Live {
    pub fn start(ledger: Ledger) -> Live {
        let screen = Arc::new(Mutex::new(Screen { ledger, drawn: 0, pulled: (Instant::now(), 0, 0.0) }));
        let stop = Arc::new(AtomicBool::new(false));
        // The cursor is hidden while the view is redrawn, and shown again by
        // `finish` or, if the build is abandoned, by `Drop`.
        let _ = std::io::stderr().write_all(b"\x1b[?25l");
        let (s2, stop2) = (Arc::clone(&screen), Arc::clone(&stop));
        let ticker = std::thread::Builder::new()
            .name("kiri-forge-ledger".into())
            .spawn(move || {
                while !stop2.load(Ordering::Acquire) {
                    // Woken at once by `halt`, so ending a build does not wait.
                    std::thread::park_timeout(Duration::from_millis(100));
                    if stop2.load(Ordering::Acquire) {
                        break;
                    }
                    s2.lock().unwrap_or_else(|e| e.into_inner()).frame();
                }
            })
            .ok();
        Live { screen, stop, ticker }
    }

    pub fn event(&self, e: &Event<'_>) {
        let mut s = self.screen.lock().unwrap_or_else(|e| e.into_inner());
        s.ledger.event(e);
        s.frame();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.ticker.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }

    /// Stops redrawing and leaves the last view: what was built, or where
    /// the build failed.
    pub fn finish(mut self, ok: bool, built: Option<(u64, usize)>) {
        self.halt();
        let mut s = self.screen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((bytes, layers)) = built {
            s.ledger.set_built(bytes, layers);
        }
        let (w, _) = terminal_size();
        let lines = s.ledger.finished(Instant::now(), w.saturating_sub(1), ok);
        s.draw(&lines);
        let _ = std::io::stderr().write_all(b"\x1b[?25h");
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if self.ticker.is_some() {
            self.halt();
            let _ = std::io::stderr().write_all(b"\x1b[?25h");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::Stream;

    fn go_build(l: &mut Ledger) {
        // As the driver announces them: the target stage first, and each
        // stage's steps last first.
        for (v, name) in [(8, "[stage-1 1/1] COPY --from=build /kfg-test /kfg-test"), (7, "[build 4/4] RUN CGO_ENABLED=0 go build -o /kfg-test ."), (6, "[build 3/4] COPY . ."), (5, "[build 2/4] WORKDIR /src"), (4, "[build 1/4] FROM docker.io/library/golang:1.25@sha256:699337d620559a59")] {
            l.event(&Event::Announce { vertex: v, name });
        }
        for (v, name, secs) in [(1, "[internal] load build definition from Dockerfile", 0.0), (2, "[internal] load metadata for docker.io/library/golang:1.25", 0.8), (3, "[internal] load .dockerignore", 0.0)] {
            l.event(&Event::Start { vertex: v, name });
            l.event(&Event::Done { vertex: v, seconds: secs });
        }
        l.event(&Event::Start { vertex: 4, name: "[build 1/4] FROM docker.io/library/golang:1.25@sha256:699337d620559a59" });
    }

    fn text(lines: &[String]) -> String {
        lines.join("\n")
    }

    #[test]
    fn every_step_has_a_row_from_the_start_and_housekeeping_has_none() {
        let mut l = Ledger::new("kfg-test:latest", "linux/arm64", false);
        go_build(&mut l);
        let t = text(&l.lines(Instant::now(), 90, 40));
        assert!(t.starts_with("◆ Kiri Forge  kfg-test:latest · linux/arm64"), "{t}");
        assert!(t.contains("0 of 5 steps"), "{t}");
        assert!(t.contains("build   FROM golang:1.25"), "the image is named shortly: {t}");
        assert!(t.contains("· build   WORKDIR /src"), "{t}");
        assert!(t.contains("· stage-1 COPY --from=build /kfg-test /kfg-test"), "{t}");
        let at = |s: &str| t.find(s).unwrap_or_else(|| panic!("{s} is missing: {t}"));
        assert!(at("FROM golang:1.25") < at("WORKDIR /src") && at("WORKDIR /src") < at("COPY . .") && at("RUN CGO_ENABLED") < at("stage-1 COPY"), "rows stand in the Dockerfile's order: {t}");
        for hidden in ["load build definition", "load metadata", ".dockerignore", "sha256"] {
            assert!(!t.contains(hidden), "{hidden} is housekeeping: {t}");
        }
    }

    #[test]
    fn slow_big_or_failed_housekeeping_gets_a_row() {
        let mut l = Ledger::new("app", "linux/amd64", false);
        l.event(&Event::Start { vertex: 1, name: "[internal] load metadata for docker.io/library/golang:1.25" });
        l.event(&Event::Start { vertex: 2, name: "[internal] load build context" });
        l.event(&Event::Status { vertex: 2, text: "transferring context: 1288490188B" });
        l.event(&Event::Done { vertex: 2, seconds: 0.2 });
        l.event(&Event::Start { vertex: 3, name: "[internal] load .dockerignore" });
        l.event(&Event::Error { vertex: 3, message: "permission denied" });
        assert!(!text(&l.lines(Instant::now(), 90, 40)).contains("load metadata"), "not yet slow");
        let t = text(&l.lines(Instant::now() + Duration::from_secs(3), 90, 40));
        assert!(t.contains("load metadata for docker.io/library/golang:1.25"), "slow while it runs: {t}");
        assert!(t.contains("sending 1.2 GB of files: is a .dockerignore missing?"), "big: {t}");
        assert!(t.contains("✗ load .dockerignore"), "failed: {t}");
        assert!(t.contains("│ permission denied"), "{t}");
    }

    #[test]
    fn a_running_step_shows_its_last_line_and_a_finished_build_its_summary() {
        let mut l = Ledger::new("kfg-test:latest", "linux/arm64", false);
        go_build(&mut l);
        l.event(&Event::Done { vertex: 4, seconds: 2.8 });
        l.event(&Event::Start { vertex: 5, name: "[build 2/4] WORKDIR /src" });
        l.event(&Event::Done { vertex: 5, seconds: 0.1 });
        l.event(&Event::Start { vertex: 6, name: "[build 3/4] COPY . ." });
        l.event(&Event::Done { vertex: 6, seconds: 0.0 });
        l.event(&Event::Start { vertex: 7, name: "[build 4/4] RUN CGO_ENABLED=0 go build -o /kfg-test ." });
        l.event(&Event::Log { vertex: 7, stream: Stream::Stderr, data: b"go: downloading a v1\n\x1b[32mgo: downloading golang.org/x/sys v0.28.0\x1b[0m\n" });
        let t = text(&l.lines(Instant::now(), 90, 40));
        assert!(t.contains("3 of 5 steps"), "{t}");
        assert!(t.contains("│ go: downloading golang.org/x/sys v0.28.0"), "the last line, without colour codes: {t}");
        assert!(!t.contains("downloading a v1"), "only the last line: {t}");

        l.event(&Event::Done { vertex: 7, seconds: 2.9 });
        l.event(&Event::Start { vertex: 8, name: "[stage-1 1/1] COPY --from=build /kfg-test /kfg-test" });
        l.event(&Event::Done { vertex: 8, seconds: 0.0 });
        l.event(&Event::Start { vertex: 9, name: "exporting to image" });
        l.event(&Event::Status { vertex: 9, text: "writing image sha256:ed4b34bc05a3bd4ef1712476768e95e5" });
        l.event(&Event::Status { vertex: 9, text: "naming to docker.io/library/kfg-test:latest" });
        l.event(&Event::Done { vertex: 9, seconds: 0.1 });
        let t = text(&l.finished(Instant::now(), 90, true));
        assert!(t.contains("✓ Built kfg-test:latest in "), "{t}");
        assert!(t.contains("    sha256:ed4b34bc05a3\n    slowest step: RUN CGO_ENABLED=0 go build -o /kfg-test . (2.9s)"), "{t}");
        assert!(!t.contains("go: downloading"), "a finished step shows no output: {t}");
        assert!(!t.contains("exporting"), "{t}");
    }

    #[test]
    fn a_build_that_ran_nothing_is_one_row() {
        let mut l = Ledger::new("kfg-test:latest", "linux/arm64", false);
        for (v, name) in [(1, "[build 1/2] FROM docker.io/library/alpine:3.21"), (2, "[build 2/2] RUN true"), (3, "[stage-1 1/1] COPY --from=build /a /a")] {
            l.event(&Event::Start { vertex: v, name });
            l.event(&Event::Cached { vertex: v });
        }
        let t = text(&l.finished(Instant::now(), 90, true));
        assert!(t.contains("✓ 3 steps, all cached"), "{t}");
        assert!(t.contains("✓ Up to date: kfg-test:latest in "), "{t}");
        assert!(!t.contains("RUN true"), "{t}");
    }

    #[test]
    fn a_failed_step_shows_its_output_what_was_not_reached_and_what_is_kept() {
        let mut l = Ledger::new("kfg-test:latest", "linux/arm64", false);
        go_build(&mut l);
        l.event(&Event::Done { vertex: 4, seconds: 2.8 });
        l.event(&Event::Start { vertex: 5, name: "[build 2/4] WORKDIR /src" });
        l.event(&Event::Done { vertex: 5, seconds: 0.1 });
        l.event(&Event::Start { vertex: 6, name: "[build 3/4] COPY . ." });
        l.event(&Event::Cached { vertex: 6 });
        l.event(&Event::Start { vertex: 7, name: "[build 4/4] RUN CGO_ENABLED=0 go build -o /kfg-test ." });
        l.event(&Event::Log { vertex: 7, stream: Stream::Stderr, data: b"./main.go:12:2: undefined: fmt.Printn\n" });
        l.event(&Event::Error { vertex: 7, message: "process \"/bin/sh -c go build\" did not complete successfully: exit code: 1" });
        let t = text(&l.finished(Instant::now(), 100, false));
        assert!(t.contains("✗ build   RUN CGO_ENABLED=0 go build -o /kfg-test ."), "{t}");
        assert!(t.contains("│ ./main.go:12:2: undefined: fmt.Printn"), "{t}");
        assert!(t.contains("exit code: 1"), "{t}");
        assert!(t.contains("COPY --from=build /kfg-test /kfg-test  not reached"), "{t}");
        assert!(t.contains("✗ Build failed after "), "{t}");
        assert!(t.contains("3 steps are cached: the next build starts again at the step that failed"), "{t}");
    }

    #[test]
    fn rows_fit_the_width_and_fold_to_fit_the_height() {
        let mut l = Ledger::new("app", "linux/arm64", false);
        for v in 1..=30 {
            let name = format!("[{v}/30] RUN echo {}", "long ".repeat(40));
            l.event(&Event::Start { vertex: v, name: &name });
            if v < 30 {
                l.event(&Event::Done { vertex: v, seconds: 0.1 });
            }
        }
        let lines = l.lines(Instant::now(), 80, 16);
        assert!(lines.len() < 16, "{} lines", lines.len());
        assert!(lines.iter().all(|x| x.chars().count() <= 80), "{}", text(&lines));
        let t = text(&lines);
        assert!(t.contains("earlier steps done"), "{t}");
        assert!(t.contains("29 of 30 steps"), "{t}");
        assert!(t.contains('…'), "a long instruction is cut in the middle: {t}");
    }

    #[test]
    fn a_download_has_one_line_and_the_end_says_how_big_the_image_is() {
        let mut l = Ledger::new("app", "linux/arm64", false);
        l.event(&Event::Start { vertex: 1, name: "[1/2] FROM docker.io/library/golang:1.25" });
        l.set_pull(Some((118 << 20, 249 << 20, 4, (41u64 << 20) as f64)));
        let t = text(&l.lines(Instant::now(), 90, 40));
        assert!(t.contains("pulling 4 layers"), "{t}");
        assert!(t.contains("118 MB / 249 MB  41 MB/s"), "{t}");
        assert!(t.contains("█████████░░░░░░░░░░░"), "{t}");
        l.set_pull(None);
        assert!(!text(&l.lines(Instant::now(), 90, 40)).contains("pulling"), "gone when the layers are in");

        l.event(&Event::Done { vertex: 1, seconds: 2.8 });
        l.event(&Event::Start { vertex: 2, name: "[2/2] RUN true" });
        l.event(&Event::Done { vertex: 2, seconds: 0.2 });
        l.set_built(13_526_630, 3);
        let t = text(&l.finished(Instant::now(), 90, true));
        assert!(t.contains("13 MB · 3 layers"), "{t}");
    }

    #[test]
    fn colour_is_only_added_when_asked_for() {
        let mut plain = Ledger::new("app", "linux/arm64", false);
        let mut coloured = Ledger::new("app", "linux/arm64", true);
        for l in [&mut plain, &mut coloured] {
            l.event(&Event::Start { vertex: 1, name: "[1/1] RUN true" });
            l.event(&Event::Done { vertex: 1, seconds: 0.2 });
        }
        assert!(!text(&plain.finished(Instant::now(), 80, true)).contains('\u{1b}'));
        assert!(text(&coloured.finished(Instant::now(), 80, true)).contains("\u{1b}[32m"));
    }

    /// A/B: a frame of 1000 rows in 24 lines. The fold loop used to render
    /// every shown row again for each row folded (about 500k row renders).
    #[test]
    #[ignore = "benchmark: run with --ignored --nocapture"]
    fn bench_lines_of_a_thousand_rows() {
        let mut l = Ledger::new("app", "linux/arm64", false);
        for v in 1..=1000 {
            let name = format!("[{v}/1000] RUN echo {v}");
            l.event(&Event::Start { vertex: v, name: &name });
            l.event(&Event::Done { vertex: v, seconds: 0.1 });
        }
        let mut times = Vec::new();
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let lines = l.lines(Instant::now(), 120, 24);
            times.push(t.elapsed());
            std::hint::black_box(lines);
        }
        times.sort();
        eprintln!("bench Ledger::lines (1000 rows, 24 lines): {:?}", times[1]);
    }

    #[test]
    fn times_read_as_a_person_says_them() {
        assert_eq!(time(0.031), "31 ms");
        assert_eq!(time(4.06), "4.1s");
        assert_eq!(time(65.2), "1m 05s");
        assert_eq!(size(384), "384 B");
        assert_eq!(size(1_288_490_188), "1.2 GB");
        assert_eq!(fit("abcdefghij", 7), "abc…hij");
    }
}
