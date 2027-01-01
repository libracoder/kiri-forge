//! "did you mean ...?" for unknown instructions, flags and mount options.
//!
//! Ported from BuildKit v0.33.1 `util/suggest/error.go` with the edit
//! distance of `github.com/agext/levenshtein` (Apache-2.0).
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0; agext/levenshtein is Copyright 2016 ALRUX Inc., licensed
//! under the Apache License 2.0. Licence texts and upstream notices are in
//! NOTICE, section "Code ported into Kiri".

/// The closest option within edit distance 2, or None when `val` matches
/// one exactly or none is close. Ties go to the first option, so callers
/// pass options in a fixed order (upstream iterates a map).
pub(crate) fn search(val: &str, options: &[&str], case_sensitive: bool) -> Option<String> {
    let lowered;
    let v = if case_sensitive {
        val
    } else {
        lowered = val.to_lowercase();
        &lowered
    };
    let mut best: Option<String> = None;
    let mut min = 3;
    for opt in options {
        let o = if case_sensitive { opt.to_string() } else { opt.to_lowercase() };
        if v == o {
            return None;
        }
        let d = distance(v, &o);
        if d < min {
            best = Some(if case_sensitive { o } else { match_case(&o, val) });
            min = d;
        }
    }
    best
}

/// Appends ` (did you mean X?)` to `message` when an option is close.
pub(crate) fn wrap(message: String, val: &str, options: &[&str], case_sensitive: bool) -> String {
    match search(val, options, case_sensitive) {
        Some(m) if !m.is_empty() => format!("{message} (did you mean {m}?)"),
        _ => message,
    }
}

fn match_case(val: &str, orig: &str) -> String {
    let c = crate::convert::util::casing(orig);
    if c.is_lower() {
        return val.to_lowercase();
    }
    if c.is_upper() {
        return val.to_uppercase();
    }
    val.to_string()
}

/// Levenshtein distance over characters, every edit costing 1.
fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let sub = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            cur[j] = sub.min(prev[j] + 1).min(cur[j - 1] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}
