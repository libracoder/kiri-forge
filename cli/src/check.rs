//! `kiri-forge check`: parse and lint one Dockerfile.

use crate::Format;
use kiri_forge::dockerfile::{
    directives,
    instructions::{self},
    linter::{self, Linter},
    parser::{self, Range},
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// One finding, warning or error.
struct Finding {
    level: &'static str,
    rule: Option<String>,
    url: Option<String>,
    message: String,
    locations: Vec<Range>,
}

pub fn run(file: Option<PathBuf>, context: &Path, format: Format) -> ExitCode {
    let (name, data) = match read(file, context) {
        Ok(v) => v,
        Err(e) => {
            // Not eprintln!: it panics when stderr is closed.
            let _ = writeln!(std::io::stderr(), "kiri-forge: {e}");
            return ExitCode::from(2);
        }
    };
    let findings = lint(&data);
    let (out, err) = match format {
        Format::Text => text(&name, &data, &findings),
        Format::Json => (json_out(&name, &findings), String::new()),
    };
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(out.as_bytes()).and_then(|()| stdout.flush()).is_err() {
        return ExitCode::from(2);
    }
    if !err.is_empty() && std::io::stderr().write_all(err.as_bytes()).is_err() {
        return ExitCode::from(2);
    }
    if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

/// Reads at most the library's limit plus one byte, so an oversize file or
/// stream is told apart without being read whole. The name is what the
/// findings show: buildx shows `-f` as given, `stdin` for `-f -`, and
/// `Dockerfile` for the default.
fn read(file: Option<PathBuf>, context: &Path) -> Result<(String, Vec<u8>), String> {
    let limit = kiri_forge::build::MAX_DOCKERFILE as u64 + 1;
    let (name, data) = if file.as_deref() == Some(Path::new("-")) {
        let mut data = Vec::new();
        std::io::stdin().lock().take(limit).read_to_end(&mut data).map_err(|e| format!("reading stdin: {e}"))?;
        ("stdin".to_string(), data)
    } else {
        let (path, name) = match file {
            Some(p) => {
                let n = p.display().to_string();
                (p, n)
            }
            None => (context.join("Dockerfile"), "Dockerfile".to_string()),
        };
        let fail = |e: std::io::Error| format!("reading {}: {e}", path.display());
        let f = std::fs::File::open(&path).map_err(fail)?;
        if f.metadata().map_err(fail)?.is_dir() {
            return Err(format!("reading {}: is a directory", path.display()));
        }
        let mut data = Vec::new();
        f.take(limit).read_to_end(&mut data).map_err(fail)?;
        (name, data)
    };
    if data.len() > kiri_forge::build::MAX_DOCKERFILE {
        return Err(format!("failed to read dockerfile: {name} exceeds maximum allowed size of {} bytes", kiri_forge::build::MAX_DOCKERFILE));
    }
    Ok((name, data))
}

/// The same steps the converter takes before planning (src/convert/mod.rs).
fn lint(dt: &[u8]) -> Vec<Finding> {
    let error = |message: String, locations: Vec<Range>| vec![Finding { level: "error", rule: None, url: None, message, locations }];
    if dt.is_empty() {
        return error("the Dockerfile cannot be empty".into(), vec![]);
    }
    let check = directives::parse_directive("check", dt).map(|d| d.value).unwrap_or_default();
    let config = match linter::parse_lint_options(&check) {
        Ok(c) => c,
        Err(e) => return error(format!("failed to parse check options: {e}"), vec![]),
    };
    let mut lint = Linter::new(config);
    let parsed = match parser::parse(dt) {
        Ok(p) => p,
        Err(e) => return error(e.message.clone(), e.locations.iter().flatten().copied().collect()),
    };
    for w in &parsed.warnings {
        if w.url == linter::NO_EMPTY_CONTINUATION.url {
            lint.run(&linter::NO_EMPTY_CONTINUATION, vec![w.location], Some(linter::msg::no_empty_continuation()));
        }
    }
    match instructions::parse(&parsed.ast, &mut lint) {
        Ok(df) if df.stages.is_empty() => {
            return {
                let mut v = to_findings(&lint);
                v.extend(error("dockerfile contains no stages to build".into(), vec![]));
                v
            };
        }
        Ok(_) => {}
        Err(e) => {
            let mut v = to_findings(&lint);
            v.extend(error(e.message.clone(), e.locations.iter().flatten().copied().collect()));
            return v;
        }
    }
    to_findings(&lint)
}

fn to_findings(lint: &Linter) -> Vec<Finding> {
    lint.warnings
        .iter()
        .map(|w| Finding {
            level: "warning",
            rule: Some(w.rule.clone()),
            url: Some(w.url.clone()),
            message: w.message.clone(),
            locations: w.location.clone(),
        })
        .collect()
}

/// The text of `docker buildx build --check`, as (stdout, stderr).
///
/// Follows docker/buildx v0.38 `commands/build.go` `printResult`, case
/// "lint": a "Check complete, ..." line, then the warnings on stdout; an
/// error is returned by buildx and printed by its main on stderr as
/// `ERROR: <message>` plus the source box and a closing blank line, with a
/// blank line on stdout first when warnings came before it.
fn text(name: &str, data: &[u8], findings: &[Finding]) -> (String, String) {
    let src = String::from_utf8_lossy(data);
    // Split once: every finding's box reads the same lines.
    let lines: Vec<&str> = src.split('\n').collect();
    let mut warnings: Vec<&Finding> = findings.iter().filter(|f| f.level == "warning").collect();
    let error = findings.iter().find(|f| f.level == "error");
    let mut out = String::new();
    if !warnings.is_empty() {
        // Go's sort.Slice on at most a dozen items is an insertion sort, which
        // is stable; a stable sort gives the same order.
        warnings.sort_by(|a, b| compare(a, b));
        let n = warnings.len();
        let msg = if n == 1 { "1 warning has been found!".to_string() } else { format!("{n} warnings have been found!") };
        out.push_str(&format!("Check complete, {msg}\n"));
        for w in &warnings {
            out.push_str(&warning(name, &lines, w));
        }
    }
    let mut err = String::new();
    match error {
        Some(e) => {
            if !warnings.is_empty() {
                out.push('\n');
            }
            // buildx prints "ERROR: <msg>\n" then the box (if any) then "\n";
            // checked with buildx v0.38.1: no box gives "ERROR: <msg>\n\n".
            err = format!("ERROR: {}\n{}\n", e.message, source_box(name, &lines, &e.locations));
        }
        None if warnings.is_empty() => out.push_str("Check complete, no warnings found.\n"),
        None => {}
    }
    (out, err)
}

/// The order of lint.LintResults.PrintTo (moby/buildkit
/// frontend/subrequests/lint/lint.go): without a range first, by rule name;
/// otherwise by the first range's start line. Every warning here is in the
/// one file.
fn compare(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    match (a.locations.first(), b.locations.first()) {
        (None, None) => a.rule.cmp(&b.rule),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(x), Some(y)) => x.start.line.cmp(&y.start.line),
    }
}

/// `Warning.PrintTo` (same file as above).
fn warning(name: &str, lines: &[&str], f: &Finding) -> String {
    let mut s = format!("\nWARNING: {}", f.rule.as_deref().unwrap_or_default());
    if let Some(u) = f.url.as_deref().filter(|u| !u.is_empty()) {
        s.push_str(&format!(" - {u}"));
    }
    s.push_str(&format!("\n{}\n", f.message));
    s.push_str(&source_box(name, lines, &f.locations));
    s
}

/// `Source.Print` (moby/buildkit v0.33.1 solver/errdefs/source.go): the
/// ranges' lowest start to highest end, padded with context lines, `>>>` on
/// every line inside any range. Nothing is printed for no ranges or a start
/// before line 1 or past the last line.
fn source_box(name: &str, lines: &[&str], ranges: &[Range]) -> String {
    let n = lines.len();
    let Some((mut start, mut end)) = ranges.iter().map(|r| (r.start.line, r.end.line.max(r.start.line))).reduce(|a, b| (a.0.min(b.0), a.1.max(b.1))) else {
        return String::new();
    };
    if start > n || start < 1 {
        return String::new();
    }
    end = end.min(n);
    let pad = if end == start { 4 } else { 2 };
    let prepad_start = start;
    let mut p = 0;
    while p < pad {
        if start > 1 {
            start -= 1;
            p += 1;
        }
        if end != n {
            end += 1;
            p += 1;
        }
        p += 1;
    }
    let mut s = format!("{name}:{prepad_start}\n--------------------\n");
    for i in start..=end {
        let inside = ranges.iter().any(|r| r.start.line <= i && r.end.line.max(r.start.line) >= i);
        s.push_str(&format!(" {i:>3} | {} {}\n", if inside { ">>>" } else { "   " }, lines[i - 1]));
    }
    s.push_str("--------------------\n");
    s
}

fn json_out(name: &str, findings: &[Finding]) -> String {
    let list: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "level": f.level,
                "rule": f.rule,
                "url": f.url,
                "message": f.message,
                "file": name,
                "locations": f.locations.iter().map(|r| json!({"start_line": r.start.line, "end_line": r.end.line.max(r.start.line)})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut s = serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into());
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(a: usize, b: usize) -> Range {
        let mut x = Range::line(a);
        x.end.line = b;
        x
    }

    /// `source_box` on text, split the way `text()` splits it.
    fn boxed(name: &str, src: &str, ranges: &[Range]) -> String {
        let lines: Vec<&str> = src.split('\n').collect();
        source_box(name, &lines, ranges)
    }

    // Hand-run of Source.Print (BuildKit v0.33.1 solver/errdefs/source.go).
    #[test]
    fn two_locations_are_one_box_with_both_marked() {
        let src = "a\nb\nc\nd\ne\nf\ng\nh\ni\n";
        // lines 2 and 6: start 2, end 6, pad 2 -> one line each side (1..=7); only 2 and 6 marked.
        let s = boxed("F", src, &[r(2, 2), r(6, 6)]);
        let rule = "--------------------\n";
        assert_eq!(s, format!("F:2\n{rule}   1 |     a\n   2 | >>> b\n   3 |     c\n   4 |     d\n   5 |     e\n   6 | >>> f\n   7 |     g\n{rule}"));
    }

    #[test]
    fn zero_and_past_eof_print_nothing() {
        assert_eq!(boxed("F", "a\nb\n", &[r(0, 0)]), "");
        assert_eq!(boxed("F", "a\nb\n", &[r(9, 9)]), "");
        assert_eq!(boxed("F", "a\nb\n", &[]), "");
    }

    #[test]
    fn end_before_start_counts_as_one_line() {
        let s = boxed("F", "a\nb\nc\n", &[r(2, 0)]);
        assert!(s.contains(" 2 | >>> b"), "{s}");
    }
}
