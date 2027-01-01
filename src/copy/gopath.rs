//! Go's `path/filepath` on Unix, as BuildKit uses it: the copy rules depend
//! on exactly how Go cleans, joins and splits paths and matches wildcards.
//!
//! `clean`, `split` and `rel` are ported from the Go standard library
//! (`path/filepath`, BSD-style licence, Copyright The Go Authors); see
//! NOTICE. `match_pattern` wraps the matcher in `context::pattern`, which
//! `.dockerignore` patterns are checked with as well.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original. The
//! Go standard library is Copyright 2009 The Go Authors, licensed under a
//! BSD 3-clause licence. Licence texts and upstream notices are in NOTICE,
//! section "Code ported into Kiri".

/// `filepath.Clean`.
pub(crate) fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            x => out.push(x),
        }
    }
    let s = out.join("/");
    if rooted {
        format!("/{s}")
    } else if s.is_empty() {
        ".".into()
    } else {
        s
    }
}

/// `filepath.Join`: the non-empty elements joined with `/`, then cleaned.
pub(crate) fn join(parts: &[&str]) -> String {
    let v: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    if v.is_empty() {
        return String::new();
    }
    clean(&v.join("/"))
}

/// `filepath.Split`: everything up to and including the last `/`, and the rest.
pub(crate) fn split(p: &str) -> (&str, &str) {
    match p.rfind('/') {
        Some(i) => (&p[..=i], &p[i + 1..]),
        None => ("", p),
    }
}

/// `filepath.Dir`.
pub(crate) fn dir(p: &str) -> String {
    let (d, _) = split(p);
    clean(d)
}

/// `filepath.Base`.
pub(crate) fn base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return "/".into();
    }
    match t.rfind('/') {
        Some(i) => t[i + 1..].into(),
        None => t.into(),
    }
}

/// `filepath.Rel` for two paths that are both absolute or both relative.
pub(crate) fn rel(base: &str, targ: &str) -> Option<String> {
    let b = clean(base);
    let t = clean(targ);
    if b == t {
        return Some(".".into());
    }
    let b = if b == "." { String::new() } else { b };
    if b.starts_with('/') != t.starts_with('/') {
        return None;
    }
    let bs: Vec<&str> = b.split('/').filter(|s| !s.is_empty()).collect();
    let ts: Vec<&str> = t.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    let mut i = 0;
    while i < bs.len() && i < ts.len() && bs[i] == ts[i] {
        i += 1;
    }
    if bs[i..].contains(&"..") {
        return None;
    }
    let mut out: Vec<&str> = vec![".."; bs.len() - i];
    out.extend_from_slice(&ts[i..]);
    Some(if out.is_empty() { ".".into() } else { out.join("/") })
}

/// `filepath.ErrBadPattern`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BadPattern;

pub(crate) const BAD_PATTERN: &str = "syntax error in pattern";

/// `filepath.Match`: shell patterns where `*` and `?` never match `/`.
/// The matcher is the port in `context::pattern`, which `.dockerignore`
/// patterns are checked with too; only this module's error type stays.
pub(crate) fn match_pattern(pattern: &str, name: &str) -> Result<bool, BadPattern> {
    crate::context::go_match(pattern.as_bytes(), name.as_bytes()).map_err(|_| BadPattern)
}

/// The path split where its first wildcard component starts: the part
/// before (`join`ed) and the part from there on. Both copy and checksum
/// resolve wildcards this way.
pub(crate) fn split_wildcards(p: &str) -> (String, String) {
    let joined = join(&[p]);
    let mut p1: Vec<&str> = Vec::new();
    let mut p2: Vec<&str> = Vec::new();
    let mut found = false;
    for part in joined.split('/') {
        if !found && crate::context::gostr::contains_wildcards(part.as_bytes()) {
            found = true;
        }
        let part = if part.is_empty() { "/" } else { part };
        if found {
            p2.push(part);
        } else {
            p1.push(part);
        }
    }
    (join(&p1), join(&p2))
}

// Notice: 21 of the pattern strings in these tests are copied from
// moby/patternmatcher `patternmatcher_test.go` (Copyright 2013-2018 Docker,
// Inc., Apache License 2.0), and the match table follows Go's
// `path/filepath/match_test.go` (Copyright 2009 The Go Authors, BSD
// 3-clause). Licence texts and upstream notices are in NOTICE, section
// "Test material from other projects".
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_like_go() {
        // cases from Go's path/filepath match_test.go
        let cases: &[(&str, &str, Result<bool, BadPattern>)] = &[
            ("abc", "abc", Ok(true)),
            ("*", "abc", Ok(true)),
            ("*c", "abc", Ok(true)),
            ("a*", "a", Ok(true)),
            ("a*", "abc", Ok(true)),
            ("a*", "ab/c", Ok(false)),
            ("a*/b", "abc/b", Ok(true)),
            ("a*/b", "a/c/b", Ok(false)),
            ("a*b*c*d*e*/f", "axbxcxdxe/f", Ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/f", Ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", Ok(false)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/fff", Ok(false)),
            ("a*b?c*x", "abxbbxdbxebxczzx", Ok(true)),
            ("a*b?c*x", "abxbbxdbxebxczzy", Ok(false)),
            ("ab[c]", "abc", Ok(true)),
            ("ab[b-d]", "abc", Ok(true)),
            ("ab[e-g]", "abc", Ok(false)),
            ("ab[^c]", "abc", Ok(false)),
            ("ab[^b-d]", "abc", Ok(false)),
            ("ab[^e-g]", "abc", Ok(true)),
            ("a\\*b", "a*b", Ok(true)),
            ("a\\*b", "ab", Ok(false)),
            ("a?b", "a☺b", Ok(true)),
            ("a[^a]b", "a☺b", Ok(true)),
            ("a???b", "a☺b", Ok(false)),
            ("a[^a][^a][^a]b", "a☺b", Ok(false)),
            ("[a-ζ]*", "α", Ok(true)),
            ("*[a-ζ]", "A", Ok(false)),
            ("a?b", "a/b", Ok(false)),
            ("a*b", "a/b", Ok(false)),
            ("[\\]a]", "]", Ok(true)),
            ("[\\-]", "-", Ok(true)),
            ("[x\\-]", "x", Ok(true)),
            ("[x\\-]", "-", Ok(true)),
            ("[x\\-]", "z", Ok(false)),
            ("[\\-x]", "x", Ok(true)),
            ("[\\-x]", "-", Ok(true)),
            ("[\\-x]", "a", Ok(false)),
            ("[]a]", "]", Err(BadPattern)),
            ("[-]", "-", Err(BadPattern)),
            ("[x-]", "x", Err(BadPattern)),
            ("[x-]", "-", Err(BadPattern)),
            ("[x-]", "z", Err(BadPattern)),
            ("[-x]", "x", Err(BadPattern)),
            ("[-x]", "-", Err(BadPattern)),
            ("[-x]", "a", Err(BadPattern)),
            ("\\", "a", Err(BadPattern)),
            ("[a-b-c]", "a", Err(BadPattern)),
            ("[", "a", Err(BadPattern)),
            ("[^", "a", Err(BadPattern)),
            ("[^bc", "a", Err(BadPattern)),
            ("a[", "a", Err(BadPattern)),
            ("a[", "ab", Err(BadPattern)),
            ("a[", "x", Err(BadPattern)),
            ("a/b[", "x", Err(BadPattern)),
            ("*x", "xxx", Ok(true)),
        ];
        for (p, n, want) in cases {
            assert_eq!(match_pattern(p, n), *want, "Match({p:?}, {n:?})");
        }
    }

    #[test]
    fn rel_like_go() {
        assert_eq!(rel("/a/b", "/a/b/c/d").as_deref(), Some("c/d"));
        assert_eq!(rel("/a/b", "/a/b").as_deref(), Some("."));
        assert_eq!(rel("/a/b", "/a/x").as_deref(), Some("../x"));
        assert_eq!(rel("/", "/x").as_deref(), Some("x"));
    }
}
