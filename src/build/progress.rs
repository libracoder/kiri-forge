//! What a build reports as it goes, and the plain text BuildKit's
//! `--progress=plain` prints for it, so scripts that
//! read `#N [i/n] RUN ...` and `#N CACHED` read the native builder alike.
//!
//! Notice: `source_snippet` in this file is a translation into Rust of
//! `Source.Print` in BuildKit v0.33.1 `solver/errdefs/source.go`, so it is
//! a changed version of that code and not the original. BuildKit is
//! Copyright The BuildKit Authors, licensed under the Apache License 2.0.
//! Licence texts and upstream notices are in NOTICE, section "Code ported
//! into Kiri".

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::ports::Stream;

/// One thing that happened. A vertex is one numbered line group: a step,
/// a base image, an internal load or the export.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    /// A vertex of the build's graph, said once before anything starts, as
    /// BuildKit lists the solve's vertexes when it loads them: the target's
    /// steps and what they read, last first. Some never start (a step
    /// after one that fails). Its `vertex` is the one its Start will have.
    Announce { vertex: usize, name: &'a str },
    Start { vertex: usize, name: &'a str },
    /// Answered from the step cache, nothing run.
    Cached { vertex: usize },
    Log { vertex: usize, stream: Stream, data: &'a [u8] },
    Status { vertex: usize, text: &'a str },
    Done { vertex: usize, seconds: f64 },
    Error { vertex: usize, message: &'a str },
    /// A lint warning in BuildKit's short form (`FromAsCasing: ... (line 2)`).
    /// Clients print them after the build, as buildx does; [`Plain`] prints
    /// none.
    Warning { text: &'a str },
}

/// An [`Event`] that owns its data, to be sent from the thread a stage is
/// built on to the one reporting the build.
#[derive(Debug, Clone)]
pub(crate) enum OwnedEvent {
    Announce(usize, String),
    Start(usize, String),
    Cached(usize),
    Log(usize, Stream, Vec<u8>),
    Status(usize, String),
    Done(usize, f64),
    Error(usize, String),
    Warning(String),
}

impl OwnedEvent {
    pub(crate) fn of(e: &Event<'_>) -> OwnedEvent {
        match *e {
            Event::Announce { vertex, name } => OwnedEvent::Announce(vertex, name.to_owned()),
            Event::Start { vertex, name } => OwnedEvent::Start(vertex, name.to_owned()),
            Event::Cached { vertex } => OwnedEvent::Cached(vertex),
            Event::Log { vertex, stream, data } => OwnedEvent::Log(vertex, stream, data.to_vec()),
            Event::Status { vertex, text } => OwnedEvent::Status(vertex, text.to_owned()),
            Event::Done { vertex, seconds } => OwnedEvent::Done(vertex, seconds),
            Event::Error { vertex, message } => OwnedEvent::Error(vertex, message.to_owned()),
            Event::Warning { text } => OwnedEvent::Warning(text.to_owned()),
        }
    }

    pub(crate) fn event(&self) -> Event<'_> {
        match self {
            OwnedEvent::Announce(vertex, name) => Event::Announce { vertex: *vertex, name },
            OwnedEvent::Start(vertex, name) => Event::Start { vertex: *vertex, name },
            OwnedEvent::Cached(vertex) => Event::Cached { vertex: *vertex },
            OwnedEvent::Log(vertex, stream, data) => Event::Log { vertex: *vertex, stream: *stream, data },
            OwnedEvent::Status(vertex, text) => Event::Status { vertex: *vertex, text },
            OwnedEvent::Done(vertex, seconds) => Event::Done { vertex: *vertex, seconds: *seconds },
            OwnedEvent::Error(vertex, message) => Event::Error { vertex: *vertex, message },
            OwnedEvent::Warning(text) => Event::Warning { text },
        }
    }
}

/// Renders events as BuildKit's plain progress, line by line.
///
/// Numbers go in the order vertexes start, as BuildKit's printer numbers
/// them when it first prints one. A base image reported done may turn out
/// cached when a later step runs; BuildKit's printer, which prints every
/// tick, shows such a vertex once, as CACHED. So its last line, and what
/// follows, waits here until that is known: a Cached for it, or the
/// export, a log or an error, which leave it DONE ([`Plain::finish`] at
/// the end of the events).
#[derive(Debug)]
pub struct Plain {
    started: HashMap<usize, Instant>,
    partial: Vec<u8>,
    numbers: HashMap<usize, usize>,
    /// Text held back behind base images whose last line is not known yet.
    held: VecDeque<Held>,
    resolving: Vec<usize>,
}

#[derive(Debug)]
enum Held {
    Text(String),
    /// A vertex done, maybe to be cached: its number and seconds.
    Open(usize, usize, f64),
}

impl Default for Plain {
    fn default() -> Self {
        Plain::new()
    }
}

impl Plain {
    pub fn new() -> Plain {
        Plain { started: HashMap::new(), partial: Vec::new(), numbers: HashMap::new(), held: VecDeque::new(), resolving: Vec::new() }
    }

    /// The number vertex `v` is printed with.
    fn number(&mut self, v: usize) -> usize {
        if let Some(n) = self.numbers.get(&v) {
            return *n;
        }
        let n = self.numbers.len() + 1;
        self.numbers.insert(v, n);
        n
    }

    /// The lines for one event, each ending in `\n`.
    pub fn render(&mut self, e: &Event<'_>) -> String {
        let mut out = String::new();
        match *e {
            Event::Cached { vertex } if self.held.iter().any(|h| matches!(h, Held::Open(v, ..) if *v == vertex)) => {
                for h in &mut self.held {
                    if let Held::Open(v, n, _) = *h
                        && v == vertex
                    {
                        *h = Held::Text(format!("#{n} CACHED\n\n"));
                    }
                }
                return self.release(false);
            }
            Event::Start { name, .. } if name.starts_with("exporting") => out = self.release(true),
            Event::Log { .. } | Event::Error { .. } => out = self.release(true),
            _ => {}
        }
        if let Event::Done { vertex, seconds } = *e
            && self.resolving.contains(&vertex)
        {
            self.resolving.retain(|v| *v != vertex);
            let text = self.flush(vertex);
            let n = self.number(vertex);
            self.hold(text);
            self.held.push_back(Held::Open(vertex, n, seconds));
            return out;
        }
        let text = self.render_now(e);
        if self.held.is_empty() {
            out.push_str(&text);
        } else {
            self.hold(text);
        }
        out
    }

    /// What is held back, with every open vertex DONE (`all`), or up to the
    /// first that is still open.
    fn release(&mut self, all: bool) -> String {
        let mut out = String::new();
        while let Some(h) = self.held.front() {
            match *h {
                Held::Text(ref t) => out.push_str(t),
                Held::Open(_, n, seconds) if all => out.push_str(&format!("#{n} DONE {seconds:.1}s\n\n")),
                Held::Open(..) => break,
            }
            self.held.pop_front();
        }
        out
    }

    fn hold(&mut self, text: String) {
        if text.is_empty() {
            return;
        }
        match self.held.back_mut() {
            Some(Held::Text(t)) => t.push_str(&text),
            _ => self.held.push_back(Held::Text(text)),
        }
    }

    /// Whatever is still held, at the end of the events.
    pub fn finish(&mut self) -> String {
        self.release(true)
    }

    fn render_now(&mut self, e: &Event<'_>) -> String {
        match *e {
            Event::Announce { .. } => String::new(),
            Event::Start { vertex, name } => {
                self.started.insert(vertex, Instant::now());
                let n = self.number(vertex);
                format!("#{n} {name}\n")
            }
            Event::Cached { vertex } => {
                let n = self.number(vertex);
                format!("#{n} CACHED\n\n")
            }
            Event::Log { vertex, data, .. } => {
                self.partial.extend_from_slice(data);
                let secs = self.started.get(&vertex).map_or(0.0, |t| t.elapsed().as_secs_f64());
                let vertex = self.number(vertex);
                let mut out = String::new();
                // Whole lines by index; the buffer is cut once at the end.
                let mut used = 0;
                while let Some(i) = self.partial[used..].iter().position(|b| *b == b'\n') {
                    let line = &self.partial[used..used + i];
                    out.push_str(&format!("#{vertex} {} {}\n", log_time(secs), String::from_utf8_lossy(line)));
                    used += i + 1;
                }
                self.partial.drain(..used);
                out
            }
            Event::Status { vertex, text } => {
                // A base image's resolve: it may end cached (above).
                if text.starts_with("resolve ") {
                    self.resolving.push(vertex);
                }
                let n = self.number(vertex);
                format!("#{n} {text} done\n")
            }
            Event::Done { vertex, seconds } => {
                let f = self.flush(vertex);
                let n = self.number(vertex);
                format!("{f}#{n} DONE {seconds:.1}s\n\n")
            }
            Event::Error { vertex, message } => {
                let f = self.flush(vertex);
                let n = self.number(vertex);
                format!("{f}#{n} ERROR: {message}\n\n")
            }
            Event::Warning { .. } => String::new(),
        }
    }

    /// A last log line with no newline.
    fn flush(&mut self, vertex: usize) -> String {
        if self.partial.is_empty() {
            return String::new();
        }
        let line = String::from_utf8_lossy(&self.partial).into_owned();
        self.partial.clear();
        let n = self.number(vertex);
        format!("#{n} {line}\n")
    }
}

/// What buildx prints after a build that raised lint warnings.
pub fn warnings_summary(warnings: &[String]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let n = if warnings.len() == 1 { "1 warning found".to_owned() } else { format!("{} warnings found", warnings.len()) };
    let mut s = format!("\n {n} (use docker --debug to expand):\n");
    for w in warnings {
        s.push_str(&format!(" - {w}\n"));
    }
    s
}

/// The part of the Dockerfile an error points at, as buildx prints it
/// above the error. Ported from BuildKit v0.33.1 `solver/errdefs/source.go`
/// (`Source.Print`, Apache-2.0, Copyright The BuildKit Authors). `ranges`
/// are 1-based lines.
pub fn source_snippet(data: &[u8], filename: &str, ranges: &[crate::dockerfile::Range]) -> String {
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.split('\n').collect();
    if ranges.is_empty() {
        return String::new();
    }
    let mut start = ranges.iter().map(|r| r.start.line).min().unwrap_or(0);
    let mut end = ranges.iter().map(|r| r.end.line.max(r.start.line)).max().unwrap_or(0);
    if start > lines.len() || start < 1 {
        return String::new();
    }
    end = end.min(lines.len());
    let pad = if end == start { 4 } else { 2 };
    let prepad_start = start;
    let mut p = 0;
    while p < pad {
        if start > 1 {
            start -= 1;
            p += 1;
        }
        if end != lines.len() {
            end += 1;
            p += 1;
        }
        p += 1;
    }
    let mut out = format!("{filename}:{prepad_start}\n--------------------\n");
    for i in start..=end {
        let marked = ranges.iter().any(|r| r.start.line <= i && r.end.line.max(r.start.line) >= i);
        out.push_str(&format!(" {i:3} | {} {}\n", if marked { ">>>" } else { "   " }, lines[i - 1]));
    }
    out.push_str("--------------------\n");
    out
}

/// 3 decimals under 10 s, 2 under 100 s, else 1.
fn log_time(s: f64) -> String {
    if s < 10.0 {
        format!("{s:.3}")
    } else if s < 100.0 {
        format!("{s:.2}")
    } else {
        format!("{s:.1}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A/B: 1 MB of logs in 80-byte lines through `Plain::render`. Every
    /// line used to be drained from the front of the partial buffer.
    #[test]
    #[ignore = "benchmark: run with --ignored --nocapture"]
    fn bench_plain_render_one_mb_of_lines() {
        let mut data = Vec::with_capacity(1 << 20);
        let line = [b'x'; 79];
        while data.len() < (1 << 20) {
            data.extend_from_slice(&line);
            data.push(b'\n');
        }
        let mut times = Vec::new();
        for _ in 0..3 {
            let mut p = Plain::new();
            p.render(&Event::Start {
                vertex: 1,
                name: "RUN x",
            });
            let t = std::time::Instant::now();
            let out = p.render(&Event::Log {
                vertex: 1,
                stream: Stream::Stdout,
                data: &data,
            });
            times.push(t.elapsed());
            std::hint::black_box(out);
        }
        times.sort();
        eprintln!("bench Plain::render 1 MB of 80-byte lines: {:?}", times[1]);
    }
}
