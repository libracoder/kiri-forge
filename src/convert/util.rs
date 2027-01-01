//! Small helpers the converter leans on: Go's `path.Clean`, BuildKit's
//! working-directory rules, stop signal names and the "did you mean"
//! suggestions in error texts.
//!
//! Ported from BuildKit v0.33.1 (Apache-2.0): `util/system/path.go`
//! (`NormalizePath`, `NormalizeWorkdir`, `IsAbs`,
//! `CheckSystemDriveAndRemoveDriveLetter`, `DefaultPathEnv`),
//! from
//! github.com/moby/sys/signal (Apache-2.0) `signal.go` (`ParseSignal`) and
//! the Linux `SignalMap` of `signal_linux.go`.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0; moby/sys is the work of the Moby authors, licensed under
//! the Apache License 2.0; `clean_path` follows Go's `path.Clean` (the Go
//! standard library is Copyright 2009 The Go Authors, licensed under a BSD
//! 3-clause licence). Licence texts and upstream notices are in NOTICE,
//! section "Code ported into Kiri".

pub const DEFAULT_PATH_ENV_UNIX: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const DEFAULT_PATH_ENV_WINDOWS: &str = "c:\\Windows\\System32;c:\\Windows;C:\\Windows\\System32\\WindowsPowerShell\\v1.0";

pub fn default_path_env(os: &str) -> &'static str {
    if os == "windows" { DEFAULT_PATH_ENV_WINDOWS } else { DEFAULT_PATH_ENV_UNIX }
}

/// Go's `path.Clean` (the context walker's copy).
pub fn clean(p: &str) -> String {
    String::from_utf8_lossy(&crate::context::gostr::clean(p.as_bytes())).into_owned()
}

/// Go's `path.Join`: the non-empty elements, joined and cleaned.
pub fn join(parts: &[&str]) -> String {
    let v: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    if v.is_empty() {
        return String::new();
    }
    clean(&v.join("/"))
}

/// Go's `url.PathUnescape`: every `%XX` decoded, `None` for a bad escape.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            let hi = b.get(i + 1).copied().and_then(hex)?;
            let lo = b.get(i + 2).copied().and_then(hex)?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn to_slash(p: &str, os: &str) -> String {
    if os == "windows" { p.replace('\\', "/") } else { p.to_string() }
}

/// `CheckSystemDriveAndRemoveDriveLetter`.
pub fn remove_drive_letter(p: &str, os: &str, keep_slash: bool) -> Result<String, String> {
    if os != "windows" {
        return Ok(p.to_string());
    }
    // Go compares bytes here: a path may start inside a multi-byte
    // character, which a string slice would split.
    let b = p.as_bytes();
    if b.len() == 2 && b.get(1) == Some(&b':') {
        return Err(format!("No relative path specified in {}", super::gofmt::quote(p)));
    }
    let slash = |c: Option<&u8>| matches!(c, Some(b'/' | b'\\'));
    if slash(b.first()) && slash(b.get(1)) {
        return Err("UNC paths are not supported".into());
    }
    let clean_path = |s: &str| {
        let s = to_slash(s, os);
        let c = clean(&s);
        if keep_slash && c.len() > 1 && (s.ends_with('/') || s.ends_with('\\')) { format!("{c}/") } else { c }
    };
    match p.split_once(':') {
        None => Ok(clean_path(p)),
        Some((drive, rest)) => {
            if !drive.eq_ignore_ascii_case("c") {
                return Err("The specified path is not on the system drive (C:)".into());
            }
            Ok(clean_path(rest))
        }
    }
}

/// `system.IsAbs`.
pub fn is_abs(p: &str, os: &str) -> bool {
    let os = if os.is_empty() { "linux" } else { os };
    match remove_drive_letter(p, os, false) {
        Ok(c) => to_slash(&c, os).starts_with('/'),
        Err(_) => false,
    }
}

/// `system.NormalizePath`.
pub fn normalize_path(parent: &str, new_path: &str, os: &str, keep_slash: bool) -> Result<String, String> {
    let os = if os.is_empty() { "linux" } else { os };
    let mut new_path = to_slash(new_path, os);
    let mut parent = to_slash(parent, os);
    let orig = new_path.clone();
    if parent.is_empty() {
        parent = "/".into();
    }
    parent = remove_drive_letter(&parent, os, keep_slash).map_err(|e| format!("removing drive letter: {e}"))?;
    if !is_abs(&parent, os) {
        parent = join(&["/", &parent]);
    }
    if new_path.is_empty() {
        new_path = parent.clone();
    }
    new_path = remove_drive_letter(&new_path, os, keep_slash).map_err(|e| format!("removing drive letter: {e}"))?;
    if !is_abs(&new_path, os) {
        new_path = join(&[&parent, &new_path]);
    }
    if keep_slash {
        if orig.ends_with('/') && !new_path.ends_with('/') {
            new_path.push('/');
        } else if orig.ends_with("/.") {
            if new_path != "/" {
                new_path.push('/');
            }
            new_path.push('.');
        }
    }
    Ok(to_slash(&new_path, os))
}

/// `system.NormalizeWorkdir`: the new working dir, with the OS's separators.
pub fn normalize_workdir(current: &str, wd: &str, os: &str) -> Result<String, String> {
    let os = if os.is_empty() { "linux" } else { os };
    let wd = normalize_path(current, wd, os, false).map_err(|e| format!("normalizing working directory: {e}"))?;
    Ok(if os == "windows" { wd.replace('/', "\\") } else { wd })
}

/// `system.ToSlash`, public for the converter's Windows paths.
pub fn to_slash_os(p: &str, os: &str) -> String {
    to_slash(p, os)
}

/// The case of a string: all lowercase, all uppercase, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Casing {
    Lower,
    Upper,
    Mixed,
}

impl Casing {
    /// Whether the string is unchanged by lowercasing.
    pub fn is_lower(self) -> bool {
        matches!(self, Casing::Lower)
    }

    /// Whether the string is unchanged by uppercasing.
    pub fn is_upper(self) -> bool {
        matches!(self, Casing::Upper)
    }
}

/// The case of `s`, computed once: the lowercase check comes first, so a
/// string with no letters (digits) is [`Casing::Lower`], as the checks that
/// compared `s == s.to_lowercase() || s == s.to_uppercase()` and then took
/// the lowercase branch counted it.
pub fn casing(s: &str) -> Casing {
    if s == s.to_lowercase() {
        Casing::Lower
    } else if s == s.to_uppercase() {
        Casing::Upper
    } else {
        Casing::Mixed
    }
}

const SIGNALS: &[&str] = &[
    "ABRT", "ALRM", "BUS", "CHLD", "CLD", "CONT", "FPE", "HUP", "ILL", "INT", "IO", "IOT", "KILL", "PIPE", "POLL", "PROF", "PWR", "QUIT", "SEGV", "STKFLT", "STOP", "SYS", "TERM", "TRAP", "TSTP", "TTIN", "TTOU", "URG", "USR1",
    "USR2", "VTALRM", "WINCH", "XCPU", "XFSZ", "RTMIN", "RTMIN+1", "RTMIN+2", "RTMIN+3", "RTMIN+4", "RTMIN+5", "RTMIN+6", "RTMIN+7", "RTMIN+8", "RTMIN+9", "RTMIN+10", "RTMIN+11", "RTMIN+12", "RTMIN+13", "RTMIN+14", "RTMIN+15",
    "RTMAX-14", "RTMAX-13", "RTMAX-12", "RTMAX-11", "RTMAX-10", "RTMAX-9", "RTMAX-8", "RTMAX-7", "RTMAX-6", "RTMAX-5", "RTMAX-4", "RTMAX-3", "RTMAX-2", "RTMAX-1", "RTMAX",
];

/// `signal.ParseSignal`: a non-zero number or a known name, `SIG` optional.
pub fn check_signal(raw: &str) -> Result<(), String> {
    // strconv.Atoi
    if let Ok(n) = crate::dockerfile::go::parse_int(raw, 0) {
        return if n == 0 { Err(format!("invalid signal: {raw}")) } else { Ok(()) };
    }
    let up = raw.to_uppercase();
    let name = up.strip_prefix("SIG").unwrap_or(&up);
    if SIGNALS.contains(&name) { Ok(()) } else { Err(format!("invalid signal: {raw}")) }
}

/// `suggest.Search`, the parser's copy.
pub fn suggest(val: &str, options: &[String], case_sensitive: bool) -> Option<String> {
    let opts: Vec<&str> = options.iter().map(String::as_str).collect();
    crate::dockerfile::suggest::search(val, &opts, case_sensitive)
}

/// `suggest.WrapError`: `<err> (did you mean <match>?)` when there is one.
pub fn wrap_suggest(err: String, val: &str, options: &[String], case_sensitive: bool) -> String {
    match suggest(val, options, case_sensitive) {
        Some(m) => format!("{err} (did you mean {m}?)"),
        None => err,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_like_go() {
        for (i, o) in [("", "."), ("/", "/"), ("a/b/../c/", "a/c"), ("/a/b/../../..", "/"), ("../a", "../a"), ("a/..", "."), ("//x//y/.", "/x/y")] {
            assert_eq!(clean(i), o, "{i}");
        }
        assert_eq!(join(&["/", "a", "", "b/"]), "/a/b");
    }

    #[test]
    fn workdir_rules() {
        // an absolute path is taken as written: only relative ones are joined and cleaned
        assert_eq!(normalize_workdir("/", "/a/b/../c/", "linux").unwrap(), "/a/b/../c/");
        assert_eq!(normalize_workdir("/a/b", "../c/", "linux").unwrap(), "/a/c");
        assert_eq!(normalize_workdir("/srv", "app", "linux").unwrap(), "/srv/app");
        assert_eq!(normalize_workdir("", "x", "").unwrap(), "/x");
        assert_eq!(normalize_path("/w", "d/", "linux", true).unwrap(), "/w/d/");
        assert_eq!(normalize_path("/w", ".", "linux", true).unwrap(), "/w");
        assert_eq!(normalize_path("/w", "./", "linux", true).unwrap(), "/w/");
        assert_eq!(normalize_path("/", "x/.", "linux", true).unwrap(), "/x/.");
        assert_eq!(normalize_workdir("C:\\", "foo", "windows").unwrap(), "\\foo");
        assert_eq!(normalize_workdir("/", "D:\\x", "windows").unwrap_err(), "normalizing working directory: removing drive letter: The specified path is not on the system drive (C:)");
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("plain"), Some("plain".into()));
        assert_eq!(percent_decode("a%20b%2Fc"), Some("a b/c".into()));
        assert_eq!(percent_decode("%2"), None);
        assert_eq!(percent_decode("%zz"), None);
        // bytes that are not UTF-8 are replaced, as Go's string conversion does
        assert_eq!(percent_decode("%ff"), Some("\u{fffd}".into()));
    }

    #[test]
    fn signals() {
        assert!(check_signal("SIGKILL").is_ok());
        assert!(check_signal("quit").is_ok());
        assert!(check_signal("9").is_ok());
        assert!(check_signal("sigrtmin+3").is_ok());
        assert_eq!(check_signal("0").unwrap_err(), "invalid signal: 0");
        assert_eq!(check_signal("SIGFOO").unwrap_err(), "invalid signal: SIGFOO");
    }

    #[test]
    fn suggestions() {
        let o = vec!["one".to_string(), "build".to_string()];
        assert_eq!(wrap_suggest("x".into(), "nope", &o, true), "x (did you mean one?)");
        assert_eq!(suggest("one", &o, true), None);
        assert_eq!(suggest("BUILT", &o, false).as_deref(), Some("BUILD"));
        assert_eq!(suggest("zzzzzz", &o, true), None);
    }

    #[test]
    fn casing_is_lower_upper_or_mixed() {
        assert_eq!(casing("FROM"), Casing::Upper);
        assert_eq!(casing("from"), Casing::Lower);
        assert_eq!(casing("FrOm"), Casing::Mixed);
        // no letters: the lowercase check comes first, as it always did
        assert_eq!(casing("123"), Casing::Lower);
        assert!(casing("123").is_lower() && !casing("123").is_upper());
        assert!(!Casing::Mixed.is_lower() && !Casing::Mixed.is_upper());
    }
}
