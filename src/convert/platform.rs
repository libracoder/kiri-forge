//! Platforms as BuildKit spells them: `linux/arm/v7`, `windows(10.0.1)/amd64`.
//!
//! Ported from containerd's `platforms` package (Apache-2.0, as vendored in
//! BuildKit v0.33.1): `platforms.go` (`Parse`, `Format`, `FormatAll`,
//! `Normalize`) and `database.go` (`normalizeOS`, `normalizeArch`,
//! `isKnownOS`, `isKnownArch`). The OS and CPU the frontend runs on are
//! fixed to linux/amd64, the build platform the vectors were made with.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! containerd/platforms is Copyright The containerd Authors, licensed under
//! the Apache License 2.0. Licence texts and upstream notices are in
//! NOTICE, section "Code ported into Kiri".

/// An OCI platform. `os_features` keeps the order it was given in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: String,
    pub os_version: String,
    pub os_features: Vec<String>,
}

impl Platform {
    pub fn new(os: &str, architecture: &str, variant: &str) -> Platform {
        Platform { os: os.into(), architecture: architecture.into(), variant: variant.into(), ..Platform::default() }
    }

    /// The platform builds run on: linux/amd64.
    pub fn build_default() -> Platform {
        Platform::new("linux", "amd64", "")
    }

    /// The platform as the planner child's wire writes it.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"os": self.os, "architecture": self.architecture, "variant": self.variant, "os_version": self.os_version, "os_features": self.os_features})
    }

    /// Reads a platform written by [`Platform::to_json`]; absent fields are
    /// empty.
    pub fn from_json(v: &serde_json::Value) -> Platform {
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
        Platform {
            os: s("os"),
            architecture: s("architecture"),
            variant: s("variant"),
            os_version: s("os_version"),
            os_features: v["os_features"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(str::to_owned)).collect(),
        }
    }
}

const SPECIFIER_RE: &str = "^[A-Za-z0-9_.-]+$";
const OS_RE: &str = r"^([A-Za-z0-9_-]+)(?:\(([A-Za-z0-9_.%-]*)((?:\+[A-Za-z0-9_.%-]+)*)\))?$";

fn is_specifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// What `osRe` captures: name, version, `+feature` list (with its leading `+`).
fn split_os(part: &str) -> Option<(&str, &str, &str)> {
    let name_end = part.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).unwrap_or(part.len());
    if name_end == 0 {
        return None;
    }
    let (name, rest) = part.split_at(name_end);
    if rest.is_empty() {
        return Some((name, "", ""));
    }
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    let opt = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '%' | '-');
    let ver_end = inner.find(|c: char| !opt(c)).unwrap_or(inner.len());
    let (ver, feats) = inner.split_at(ver_end);
    // the features are one or more `+x` groups, each x non-empty
    if !feats.is_empty() {
        for f in feats.strip_prefix('+')?.split('+') {
            if f.is_empty() || !f.chars().all(opt) {
                return None;
            }
        }
    }
    Some((name, ver, feats))
}

/// `platforms.Parse`, with the error text containerd gives.
pub fn parse(specifier: &str) -> Result<Platform, String> {
    let invalid = "invalid argument";
    if specifier.contains('*') {
        return Err(format!("{}: wildcards not yet supported: {invalid}", super::gofmt::quote(specifier)));
    }
    let parts: Vec<&str> = specifier.splitn(4, '/').collect();
    let mut p = Platform::default();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some((name, ver, feats)) = split_os(part) else {
                return Err(format!(
                    "{} is an invalid OS component of {}: OSAndVersion specifier component must match {}: {invalid}",
                    super::gofmt::quote(part),
                    super::gofmt::quote(specifier),
                    super::gofmt::quote(OS_RE)
                ));
            };
            p.os = normalize_os(name);
            p.os_version = decode_os_option(ver).map_err(|e| format!("{} has an invalid OS version {}: {e}", super::gofmt::quote(specifier), super::gofmt::quote(ver)))?;
            if !feats.is_empty() {
                p.os_features = parse_os_features(&feats[1..]).map_err(|e| format!("{} has invalid OS features: {e}", super::gofmt::quote(specifier)))?;
            }
        } else if !is_specifier(part) {
            return Err(format!(
                "{} is an invalid component of {}: platform specifier component must match {}: {invalid}",
                super::gofmt::quote(part),
                super::gofmt::quote(specifier),
                super::gofmt::quote(SPECIFIER_RE)
            ));
        }
    }
    match parts.len() {
        1 => {
            if is_known_os(&p.os) {
                p.architecture = "amd64".into();
                return Ok(p);
            }
            let (arch, mut variant) = normalize_arch(parts[0], "");
            if arch == "arm" && variant == "v7" {
                variant = String::new();
            }
            if is_known_arch(&arch) {
                p.architecture = arch;
                p.variant = variant;
                p.os = "linux".into();
                return Ok(p);
            }
            Err(format!("{}: unknown operating system or architecture: {invalid}", super::gofmt::quote(specifier)))
        }
        2 => {
            let (arch, mut variant) = normalize_arch(parts[1], "");
            if arch == "arm" && variant == "v7" {
                variant = String::new();
            }
            p.architecture = arch;
            p.variant = variant;
            Ok(p)
        }
        3 => {
            let (arch, mut variant) = normalize_arch(parts[1], parts[2]);
            if arch == "arm64" && variant.is_empty() {
                variant = "v8".into();
            }
            p.architecture = arch;
            p.variant = variant;
            Ok(p)
        }
        _ => Err(format!("{}: cannot parse platform specifier: {invalid}", super::gofmt::quote(specifier))),
    }
}

fn parse_os_features(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in s.split('+') {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("empty os feature: invalid argument".into());
        }
        let f = decode_os_option(raw).map_err(|e| format!("invalid os feature {}: {e}", super::gofmt::quote(raw)))?;
        if !f.is_empty() {
            out.push(f);
        }
    }
    Ok(out)
}

/// `url.PathUnescape`, with Go's error text for a bad escape.
fn decode_os_option(v: &str) -> Result<String, String> {
    super::util::percent_decode(v).ok_or_else(|| {
        let b = v.as_bytes();
        let is_hex = |i: usize| b.get(i).is_some_and(|c| c.is_ascii_hexdigit());
        let i = (0..b.len()).find(|&i| b[i] == b'%' && !(is_hex(i + 1) && is_hex(i + 2))).unwrap_or(0);
        let end = (i + 3).min(b.len());
        format!("invalid URL escape {}", super::gofmt::quote(&v[i..end]))
    })
}

fn encode_os_option(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '%' => out.push_str("%25"),
            '+' => out.push_str("%2B"),
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '/' => out.push_str("%2F"),
            _ => out.push(c),
        }
    }
    out
}

fn join(parts: &[&str]) -> String {
    let v: Vec<&str> = parts.iter().copied().filter(|s| !s.is_empty()).collect();
    v.join("/")
}

/// `platforms.Format`: os/arch/variant.
pub fn format(p: &Platform) -> String {
    if p.os.is_empty() {
        return "unknown".into();
    }
    join(&[&p.os, &p.architecture, &p.variant])
}

/// `platforms.FormatAll`: with `(os.version+features)` after the OS.
pub fn format_all(p: &Platform) -> String {
    if p.os.is_empty() {
        return "unknown".into();
    }
    if p.os_version.is_empty() && p.os_features.is_empty() {
        return join(&[&p.os, &p.architecture, &p.variant]);
    }
    let mut os = p.os.clone();
    let osv = encode_os_option(&p.os_version);
    let mut feats = p.os_features.clone();
    feats.sort();
    let mut formatted = String::new();
    let mut prev: Option<&str> = None;
    for f in &feats {
        if f.is_empty() || prev == Some(f.as_str()) {
            continue;
        }
        prev = Some(f);
        if !formatted.is_empty() {
            formatted.push('+');
        }
        formatted.push_str(&encode_os_option(f));
    }
    if !osv.is_empty() || !formatted.is_empty() {
        os.push('(');
        os.push_str(&osv);
        if !formatted.is_empty() {
            os.push('+');
            os.push_str(&formatted);
        }
        os.push(')');
    }
    join(&[&os, &p.architecture, &p.variant])
}

/// `platforms.Normalize`.
pub fn normalize(p: &Platform) -> Platform {
    let mut out = p.clone();
    out.os = normalize_os(&p.os);
    let (a, v) = normalize_arch(&p.architecture, &p.variant);
    out.architecture = a;
    out.variant = v;
    if !out.os_features.is_empty() {
        out.os_features.sort();
        out.os_features.dedup();
    }
    out
}

fn is_known_os(os: &str) -> bool {
    matches!(
        os,
        "aix" | "android" | "darwin" | "dragonfly" | "freebsd" | "hurd" | "illumos" | "ios" | "js" | "linux" | "nacl" | "netbsd" | "openbsd" | "plan9" | "solaris" | "windows" | "zos"
    )
}

fn is_known_arch(arch: &str) -> bool {
    matches!(
        arch,
        "386" | "amd64" | "amd64p32" | "arm" | "armbe" | "arm64" | "arm64be" | "ppc64" | "ppc64le" | "loong64" | "mips" | "mipsle" | "mips64" | "mips64le" | "mips64p32" | "mips64p32le" | "ppc" | "riscv" | "riscv64" | "s390" | "s390x" | "sparc" | "sparc64" | "wasm"
    )
}

fn normalize_os(os: &str) -> String {
    if os.is_empty() {
        return "linux".into();
    }
    let os = os.to_lowercase();
    if os == "macos" { "darwin".into() } else { os }
}

fn normalize_arch(arch: &str, variant: &str) -> (String, String) {
    let arch = arch.to_lowercase();
    let mut variant = variant.to_lowercase();
    let arch = match arch.as_str() {
        "i386" => {
            variant.clear();
            "386".to_string()
        }
        "x86_64" | "x86-64" | "amd64" => {
            if variant == "v1" {
                variant.clear();
            }
            "amd64".into()
        }
        "aarch64" | "arm64" => {
            match variant.as_str() {
                "8" | "v8" | "v8.0" => variant.clear(),
                "9" | "9.0" | "v9.0" => variant = "v9".into(),
                _ => {}
            }
            "arm64".into()
        }
        "armhf" => {
            variant = "v7".into();
            "arm".into()
        }
        "armel" => {
            variant = "v6".into();
            "arm".into()
        }
        "arm" => {
            match variant.as_str() {
                "" | "7" => variant = "v7".into(),
                "5" | "6" | "8" => variant = format!("v{variant}"),
                _ => {}
            }
            "arm".into()
        }
        _ => arch,
    };
    (arch, variant)
}

// Notice: five of the inputs in these tests are copied from
// containerd/platforms `platforms_test.go` (Copyright The containerd
// Authors, Apache License 2.0). Licence texts and upstream notices are in
// NOTICE, section "Test material from other projects".
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_format() {
        let p = parse("linux/arm/v7").unwrap();
        assert_eq!((p.os.as_str(), p.architecture.as_str(), p.variant.as_str()), ("linux", "arm", "v7"));
        let p = parse("linux/arm").unwrap();
        assert_eq!(p.variant, "");
        assert_eq!(format(&normalize(&p)), "linux/arm/v7");
        let p = parse("linux/arm64").unwrap();
        assert_eq!(format(&p), "linux/arm64");
        let p = parse("linux/arm64/v8").unwrap();
        assert_eq!(format(&normalize(&p)), "linux/arm64");
        assert_eq!(format(&parse("linux/aarch64").unwrap()), "linux/arm64");
        assert_eq!(format(&parse("linux/x86_64/v1").unwrap()), "linux/amd64");
        assert_eq!(format(&parse("linux").unwrap()), "linux/amd64");
        assert_eq!(format(&parse("arm64").unwrap()), "linux/arm64");
        let w = parse("windows(10.0.17763)/amd64").unwrap();
        assert_eq!(w.os_version, "10.0.17763");
        assert_eq!(format_all(&w), "windows(10.0.17763)/amd64");
        assert_eq!(format(&w), "windows/amd64");
    }

    #[test]
    fn json_round_trips_every_field() {
        let p = Platform {
            os: "windows".into(),
            architecture: "amd64".into(),
            variant: "v2".into(),
            os_version: "10.0.17763".into(),
            os_features: vec!["win32k".into(), "x".into()],
        };
        let v = p.to_json();
        assert_eq!(v["os"], "windows");
        assert_eq!(v["os_features"], serde_json::json!(["win32k", "x"]));
        assert_eq!(Platform::from_json(&v), p);
        assert_eq!(Platform::from_json(&serde_json::json!({})), Platform::default());
    }

    #[test]
    fn parse_errors_like_containerd() {
        assert_eq!(
            parse("linux/amd64/v2/x").unwrap_err(),
            "\"linux/amd64/v2/x\": cannot parse platform specifier: invalid argument"
        );
        assert_eq!(
            parse("foo").unwrap_err(),
            "\"foo\": unknown operating system or architecture: invalid argument"
        );
        assert_eq!(
            parse("linux/a b").unwrap_err(),
            "\"a b\" is an invalid component of \"linux/a b\": platform specifier component must match \"^[A-Za-z0-9_.-]+$\": invalid argument"
        );
        assert!(parse("lin ux/amd64").unwrap_err().starts_with("\"lin ux\" is an invalid OS component of \"lin ux/amd64\""));
        assert_eq!(parse("*").unwrap_err(), "\"*\": wildcards not yet supported: invalid argument");
    }
}
