//! The few Go string and path functions the context rules lean on, on
//! bytes as Go strings are: a `.dockerignore` may hold any bytes, and the
//! results must be the ones BuildKit gets, invalid UTF-8 included.
//!
//! Notice: the functions in this file are translations into Rust of the Go
//! standard library functions they name (`unicode/utf8`, `strings`,
//! `path/filepath`), so it is a changed version of that code and not the
//! original. The Go standard library is Copyright 2009 The Go Authors,
//! licensed under a BSD 3-clause licence. Licence texts and upstream
//! notices are in NOTICE, section "Code ported into Kiri".

/// Go's `utf8.DecodeRune`: an invalid or short sequence is U+FFFD, width 1.
pub(crate) fn decode_rune(b: &[u8]) -> (char, usize) {
    let Some(&b0) = b.first() else { return ('\u{FFFD}', 0) };
    if b0 < 0x80 {
        return (b0 as char, 1);
    }
    let (n, min) = match b0 {
        0xC2..=0xDF => (2, 0x80),
        0xE0..=0xEF => (3, 0x800),
        0xF0..=0xF4 => (4, 0x10000),
        _ => return ('\u{FFFD}', 1),
    };
    if b.len() < n {
        return ('\u{FFFD}', 1);
    }
    let mut v = u32::from(b0) & (0x7F >> n);
    for &c in &b[1..n] {
        if c & 0xC0 != 0x80 {
            return ('\u{FFFD}', 1);
        }
        v = (v << 6) | u32::from(c & 0x3F);
    }
    match char::from_u32(v) {
        Some(c) if v >= min && v <= 0x10FFFF => (c, n),
        _ => ('\u{FFFD}', 1),
    }
}

/// Go's `strings.TrimSpace`: Unicode white space at both ends; an invalid
/// byte is not space and stops the trim.
pub(crate) fn trim_space(mut b: &[u8]) -> &[u8] {
    loop {
        let (c, n) = decode_rune(b);
        if n == 0 || !c.is_whitespace() || (c == '\u{FFFD}' && n == 1) {
            break;
        }
        b = &b[n..];
    }
    while !b.is_empty() {
        // the last rune: step back over continuation bytes, as
        // utf8.DecodeLastRune does
        let mut start = b.len() - 1;
        let lim = b.len().saturating_sub(4);
        while start > lim && b[start] & 0xC0 == 0x80 {
            start -= 1;
        }
        let (c, n) = decode_rune(&b[start..]);
        let (c, n) = if start + n == b.len() { (c, n) } else { ('\u{FFFD}', 1) };
        if !c.is_whitespace() || (c == '\u{FFFD}' && n == 1) {
            break;
        }
        b = &b[..b.len() - n];
    }
    b
}

/// Go's `path/filepath.Clean` on Unix.
pub(crate) fn clean(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let rooted = path[0] == b'/';
    let n = path.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut r = 0;
    let mut dotdot = 0;
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if path[r] == b'/' || (path[r] == b'.' && (r + 1 == n || path[r + 1] == b'/')) {
            // an empty or `.` element
            r += 1;
        } else if path[r] == b'.' && path[r + 1] == b'.' && (r + 2 == n || path[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && path[r] != b'/' {
                out.push(path[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

/// Go's `filepath.Join` of two parts (Clean of the joined text; an empty
/// part is left out).
pub(crate) fn join(a: &[u8], b: &[u8]) -> Vec<u8> {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Vec::new(),
        (true, false) => clean(b),
        (false, true) => clean(a),
        (false, false) => {
            let mut s = a.to_vec();
            s.push(b'/');
            s.extend_from_slice(b);
            clean(&s)
        }
    }
}

/// Go's `filepath.Dir`.
pub(crate) fn dir(path: &[u8]) -> Vec<u8> {
    let i = path.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
    clean(&path[..i])
}

/// Go's `filepath.Base`.
pub(crate) fn base(path: &[u8]) -> &[u8] {
    if path.is_empty() {
        return b".";
    }
    let mut p = path;
    while p.len() > 1 && p.ends_with(b"/") {
        p = &p[..p.len() - 1];
    }
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) if p.len() > 1 => &p[i + 1..],
        _ => p,
    }
}

/// fsutil's `containsWildcards` on Linux: `*`, `?` or `[` not escaped by
/// `\`. On bytes, as the walk has them; the copy's text is checked through
/// this too.
pub(crate) fn contains_wildcards(name: &[u8]) -> bool {
    let mut i = 0;
    while i < name.len() {
        match name[i] {
            b'\\' => i += 1,
            b'*' | b'?' | b'[' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// `%s` of a Go `[]string`: `[a b c]`.
pub(crate) fn fmt_list(l: &[Vec<u8>]) -> String {
    let parts: Vec<String> = l.iter().map(|s| String::from_utf8_lossy(s).into_owned()).collect();
    format!("[{}]", parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_matches_go() {
        for (i, o) in [
            ("", "."),
            ("a//b", "a/b"),
            ("a/b/", "a/b"),
            ("./a", "a"),
            ("a/../b", "b"),
            ("../x", "../x"),
            ("..", ".."),
            ("/..", "/"),
            ("/", "/"),
            ("//d", "/d"),
            ("a/../..", ".."),
            ("../../a/..", "../.."),
            ("!/e", "!/e"),
        ] {
            assert_eq!(clean(i.as_bytes()), o.as_bytes(), "{i}");
        }
    }

    #[test]
    fn trim_space_unicode_and_invalid() {
        assert_eq!(trim_space(b"  a b\t"), b"a b");
        assert_eq!(trim_space("\u{3000}x\u{a0}".as_bytes()), b"x");
        assert_eq!(trim_space(b"\xff "), b"\xff");
        assert_eq!(trim_space(b" \xe6\x97"), b"\xe6\x97");
        assert_eq!(trim_space("\u{feff}b".as_bytes()), "\u{feff}b".as_bytes());
    }

    #[test]
    fn wildcards_are_unescaped_star_question_and_class() {
        for (name, want) in [
            ("plain", false),
            ("a*b", true),
            ("a?b", true),
            ("a[b]", true),
            ("a\\*b", false),
            ("a\\\\*b", true),
            ("a\\", false),
        ] {
            assert_eq!(contains_wildcards(name.as_bytes()), want, "{name}");
        }
    }

    #[test]
    fn dir_and_base() {
        assert_eq!(dir(b"a/b"), b"a");
        assert_eq!(dir(b"a"), b".");
        assert_eq!(dir(b"/a"), b"/");
        assert_eq!(base(b"a/b"), b"b");
        assert_eq!(base(b"a"), b"a");
        assert_eq!(base(b"/"), b"/");
    }
}
