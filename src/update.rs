//! Verified self-update for standalone `kfg` / `kiri-forge` installations,
//! with install-origin detection so Homebrew, Kiri, and system-package
//! installations are never overwritten in place.

#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, BufReader, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha512};

use crate::rpc::b64;

#[cfg(all(target_os = "macos", not(target_arch = "x86_64")))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-darwin-arm64.json";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-darwin-x86_64.json";
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-linux-x86_64.json";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const DEFAULT_FEED: &str = "https://download.runkiri.com/latest-forge-linux-aarch64.json";

/// Maximum byte size accepted for the JSON release feed, `SHA256SUMS`, or `SHA256SUMS.asc` (64 KiB).
const MAX_METADATA_BYTES: usize = 64 << 10;

/// Maximum byte size accepted for a release `.tar.gz` archive or unpacked binary (256 MiB).
const MAX_ARCHIVE_BYTES: u64 = 256 << 20;

/// Maximum HTTPS redirect hops followed for feed, checksum, or archive downloads.
const MAX_REDIRECTS: usize = 5;

/// Production HTTPS hosts allowed to serve release feeds, checksums, and archives.
const ALLOWED_HTTPS_HOSTS: &[&str] = &[
    "download.runkiri.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Kiri Releases OpenPGP public key (`kiri-archive-key.asc`), fingerprint
/// `900CB63F75328B627AF5549353263AE758141A6B`.
const KIRI_ARCHIVE_KEY_ASC: &str = "\
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGrpb/UBEACY+nuXU5qBW4RnK/4rxcmSLq6NUnliE4lAOMZ3fYCW/heBwEmB
ZKInlcsXEaQSC7zFQBoC4qDEmKleUg3oTHWlXIWKwm8XtymVQ1QBG7/+/Xw/NHCf
5jsb6p3aXl3wVjUzW86owvPYZgDGCQsWHiD5udKRTmHFyhNudOXhS6N1D+N9DNUC
Ot2iOqOlj2NFoX6F7R75JjxSyUmWz2Wxpt5fd2mF8dHGFrEy1O86UlhMn8zINiO7
RZqlXa4R015fPKDzd1hIxiSsI4T2Wym+6kc+LRoQdua3xmhsdiheSvw7Gt1nerWf
bRpp8TIrJQvwCbYb/AJ03TMnpgW1E0BthYJ4kOIwanld2U5EfQ0RoTL5vOQwz7KV
1dfCuxgZ0psVXje5d7QnLQjAz/PxYuDur/7SrDk+ehoczV0IF9IDzcan+mDt1BHr
1OfIzMWhxPNaOpywdKVqrRVZk/OM36OEEJux9aPhOBx9YOsZ7DACIpati/jpt2Mu
akRMy9kYcYyL+gMe9QHWLQKXkyDh2KwSph6KCcwp4Cc4rVKcMMKlweOtlTJ4//Z6
mm/tlwPcW9TtMKzv0DhfLYy3xTcSrVJxvrAL5ozW+siALWePVBr5oExwQMLhLKrq
qygXlDHqdk15SCPgNT69ehTnWuAQNLPxyt/oYybKvUxqEE+tl0lOa9MA2wARAQAB
tDRLaXJpIFJlbGVhc2VzIChMaW51eCBwYWNrYWdlcywgZG93bmxvYWQucnVua2ly
aS5jb20piQJzBBMBCABdFiEEkAy2P3Uyi2J69VSTUyY651gUGmsFAmrpb/UbFIAA
AAAABAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkJZgGABQsJCAcCAiICBhUKCQgL
AgQWAgMBAh4HAheAAAoJEFMmOudYFBpr5YoP/2Nh02Gg2Syo1S0CBKzTZf137xRJ
iZ0whg49fEQYVp26gV9rIhrGjUmdsdaZWWOz7+HxSWDKufQaDcoorw4sj++3EEE4
n1pZGKPH5sRzaFWL9Z0cvammptM0U+nsWRjke3QdxgyJpS2/+Tr1QvkgjtZ9lTXz
CZRTLxF2wq5MzWPM4CT8I3i5FvCl447qR677/zW0Nx0ZMs4+KCV2dJ7p9qHykvdc
j8SNobE0bZefXOdVuIOaFRaICDXSPUrNjmJdpSJE9yhChN8Hg/YNc3+BzF6yDT59
Rdkgik6B9YWx2ele/xVVSARlFaG3YEO1or1kcqpbalACLN/u4Hm9DwAok2xzC3yx
qhC+BPLrsuiFqaa2aahEFg+x4DquZXM0ILwHU1h79EmseHRqwJ9De6dlm7vsc8tk
qszQLqy2/CDlj+H8hhHqApbb5sHv/dWCtUqeg0gYt7ju6ORzJH6wjGieGwmFZLC7
Jts1m3zVMwElrZ2bNd0nwJnMHmQ8ehAS7N62D3I/RrKjkjGLu/9S2xBen4NnjeFk
4c4kAUXC8aq83xSqv6d4T+uNKUq89J+EC3yKhzAdONRnjEY/7/ApaQe/6Bxr58O7
MciHs1dWfFcEQwNF3e+mmk+iUCqm1UhXdT9fgkkawn9eh7s7k5o5lYBkYj8nM2rD
RlUNm5ltpA1k26SK
=mxGY
-----END PGP PUBLIC KEY BLOCK-----
";

const KIRI_ARCHIVE_KEY_FP: [u8; 20] = [
    0x90, 0x0c, 0xb6, 0x3f, 0x75, 0x32, 0x8b, 0x62, 0x7a, 0xf5,
    0x54, 0x93, 0x53, 0x26, 0x3a, 0xe7, 0x58, 0x14, 0x1a, 0x6b,
];

/// Default macOS code-signing requirement for official `kiri-forge` binaries
/// (Apple Root CA -> Developer ID Certification Authority -> Developer ID Application,
/// Team ID `Z44N5GDT9Q`).
#[cfg(target_os = "macos")]
const KIRI_MACOS_DESIGNATED_REQ: &str = "identifier \"kiri-forge\" and anchor apple generic \
and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ \
and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ \
and certificate leaf[subject.OU] = Z44N5GDT9Q";

/// DER `DigestInfo` header for SHA-512 in RSASSA-PKCS1-v1_5 (RFC 8017 section 9.2).
const SHA512_DER_PREFIX: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// How the running `kiri-forge` / `kfg` binary was installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallKind {
    /// Standalone binary (for example `/usr/local/bin/kiri-forge` or `~/.local/bin/kiri-forge`).
    Standalone,
    /// Installed via Homebrew (`Cellar/kiri-forge`, `Cellar/forge`, or Homebrew `Cellar`).
    Homebrew,
    /// Bundled inside `Kiri.app` or managed under `~/.kiri` / `~/.kiri-dev`.
    Kiri,
    /// Installed by a Linux distribution package at `/usr/bin/kiri-forge`.
    SystemPackage,
}

impl InstallKind {
    /// Machine-readable identifier reported in `--json` output.
    pub fn as_str(self) -> &'static str {
        match self {
            InstallKind::Standalone => "standalone",
            InstallKind::Homebrew => "homebrew",
            InstallKind::Kiri => "kiri",
            InstallKind::SystemPackage => "system-package",
        }
    }

    /// Suggested upgrade command when an external manager owns this installation.
    pub fn external_upgrade_command(self) -> Option<&'static str> {
        match self {
            InstallKind::Standalone => None,
            InstallKind::Homebrew => Some("brew upgrade kiri-forge"),
            InstallKind::Kiri | InstallKind::SystemPackage => Some("kiri builder update"),
        }
    }
}

/// Resolved executable paths and detected [`InstallKind`] for the running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedInstall {
    pub kind: InstallKind,
    pub canonical_exe: PathBuf,
    pub invoked_path: Option<PathBuf>,
}

/// Release feed document at `latest-forge-<os>-<arch>.json`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ForgeRelease {
    pub version: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub notes_url: String,
    #[serde(default)]
    pub size: u64,
}

/// Result of `kfg update --check` or `kfg update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReport {
    pub current: String,
    pub latest: String,
    pub update_available: bool,
    pub updated: bool,
    pub install_kind: InstallKind,
    pub executable: PathBuf,
    pub notes: String,
    pub notes_url: String,
}

impl UpdateReport {
    /// Serialises this report as a single-line JSON value for `--json`.
    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("current".into(), json!(self.current));
        obj.insert("latest".into(), json!(self.latest));
        obj.insert("update_available".into(), json!(self.update_available));
        obj.insert("updated".into(), json!(self.updated));
        obj.insert("install_kind".into(), json!(self.install_kind.as_str()));
        obj.insert(
            "executable".into(),
            json!(self.executable.display().to_string()),
        );
        if let Some(cmd) = self.install_kind.external_upgrade_command() {
            obj.insert("upgrade_command".into(), json!(cmd));
        }
        if !self.notes.is_empty() {
            obj.insert("notes".into(), json!(self.notes));
        }
        if !self.notes_url.is_empty() {
            obj.insert("notes_url".into(), json!(self.notes_url));
        }
        Value::Object(obj)
    }

    /// Formats the human-readable message for `prog` (`kfg` or `kiri-forge`).
    pub fn format_human(&self, prog: &str) -> String {
        if self.updated {
            return format!("Updated {prog} {} -> {}.\n", self.current, self.latest);
        }
        if !self.update_available {
            return format!("{prog} {} is already up to date.\n", self.current);
        }
        match self.install_kind {
            InstallKind::Standalone => format!(
                "{prog} {} is available (current: {}). Run '{prog} update' to install it.\n",
                self.latest, self.current
            ),
            InstallKind::Homebrew => format!(
                "{prog} {} is available (current: {}). Installed with Homebrew; update with:\n  brew upgrade kiri-forge\n",
                self.latest, self.current
            ),
            InstallKind::Kiri => format!(
                "{prog} {} is available (current: {}). Managed by Kiri; update in Kiri -> Settings -> About, or run:\n  kiri builder update\n",
                self.latest, self.current
            ),
            InstallKind::SystemPackage => format!(
                "{prog} {} is available (current: {}). Installed from a system package; update kiri with apt or dnf, or run:\n  kiri builder update\n",
                self.latest, self.current
            ),
        }
    }
}

/// Errors produced while checking for or applying an update.
#[derive(Debug)]
pub enum UpdateError {
    /// Target directory is not writable by the current user (`sudo kfg update` needed).
    WritePermissionDenied { dir: PathBuf },
    /// Installation is owned by Homebrew, Kiri, or the system package manager and an update exists.
    ExternallyManaged(Box<UpdateReport>),
    /// Network, verification, or filesystem error.
    Other(io::Error),
}

impl From<io::Error> for UpdateError {
    fn from(err: io::Error) -> Self {
        UpdateError::Other(err)
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::WritePermissionDenied { dir } => {
                write!(f, "Cannot write to {}", dir.display())
            }
            UpdateError::ExternallyManaged(r) => {
                write!(f, "{}", r.format_human("kfg").trim_end())
            }
            UpdateError::Other(e) => write!(f, "{e}"),
        }
    }
}

// ---- 1. Semantic version parsing & comparison ----

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreIdent::Numeric(a), PreIdent::Numeric(b)) => a.cmp(b),
            // Per SemVer 2.0 section 11.4.3, numeric identifiers have lower precedence than non-numeric.
            (PreIdent::Numeric(_), PreIdent::AlphaNumeric(_)) => Ordering::Less,
            (PreIdent::AlphaNumeric(_), PreIdent::Numeric(_)) => Ordering::Greater,
            (PreIdent::AlphaNumeric(a), PreIdent::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed Semantic Version (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pre: Vec<PreIdent>,
}

impl Semver {
    /// Parses a SemVer string (accepting an optional leading `v`).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().strip_prefix('v').unwrap_or_else(|| raw.trim());
        if s.is_empty() {
            return None;
        }
        let (without_build, build_opt) = match s.split_once('+') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        if let Some(build) = build_opt
            && (build.is_empty()
                || !build.split('.').all(|seg| {
                    !seg.is_empty()
                        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
        {
            return None;
        }
        let (core, pre_opt) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut core_parts = core.split('.');
        let parse_num = |seg: &str| -> Option<u64> {
            if seg.is_empty() || (seg.len() > 1 && seg.starts_with('0')) {
                return None;
            }
            if !seg.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            seg.parse::<u64>().ok()
        };
        let major = parse_num(core_parts.next()?)?;
        let minor = parse_num(core_parts.next()?)?;
        let patch = parse_num(core_parts.next()?)?;
        if core_parts.next().is_some() {
            return None;
        }
        let mut pre = Vec::new();
        if let Some(p) = pre_opt {
            if p.is_empty() {
                return None;
            }
            for seg in p.split('.') {
                if seg.is_empty()
                    || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return None;
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    if seg.len() > 1 && seg.starts_with('0') {
                        return None;
                    }
                    pre.push(PreIdent::Numeric(seg.parse::<u64>().ok()?));
                } else {
                    pre.push(PreIdent::AlphaNumeric(seg.to_owned()));
                }
            }
        }
        Some(Semver {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for Semver {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            // A normal version has higher precedence than a pre-release version.
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => self.pre.cmp(&other.pre),
        }
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns `true` when both versions are valid SemVer and `candidate > current`.
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (Semver::parse(candidate), Semver::parse(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

// ---- 2. Install-origin classification ----

fn path_is_kiri_managed(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if s.contains("/Kiri.app/Contents/")
        || s.contains("/Kiri Dev.app/Contents/")
        || s.contains("/.kiri/")
        || s.contains("/.kiri-dev/")
    {
        return true;
    }
    path.ancestors().any(|anc| {
        anc.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches!(n, "Kiri.app" | "Kiri Dev.app"))
    })
}

fn path_is_homebrew(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.contains("/Cellar/kiri-forge/")
        || s.contains("/Cellar/forge/")
        || s.contains("/homebrew/Cellar/")
        || s.contains("/linuxbrew/.linuxbrew/Cellar/")
}

fn path_is_system_package(canonical_exe: &Path) -> bool {
    matches!(
        canonical_exe.to_str(),
        Some("/usr/bin/kiri-forge" | "/usr/bin/kfg")
    )
}

/// Classifies an installation from the canonical executable path and optional
/// symlink path through which the binary was invoked.
pub fn classify_install_path(canonical_exe: &Path, invoked_path: Option<&Path>) -> InstallKind {
    if path_is_kiri_managed(canonical_exe) || invoked_path.is_some_and(path_is_kiri_managed) {
        return InstallKind::Kiri;
    }
    if path_is_homebrew(canonical_exe) || invoked_path.is_some_and(path_is_homebrew) {
        return InstallKind::Homebrew;
    }
    if path_is_system_package(canonical_exe) {
        return InstallKind::SystemPackage;
    }
    InstallKind::Standalone
}

fn resolve_invoked_path(canonical_exe: &Path) -> Option<PathBuf> {
    let arg0 = std::env::args_os().next()?;
    let arg0_path = Path::new(&arg0);
    if arg0_path.components().count() > 1 {
        return std::path::absolute(arg0_path).ok();
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(arg0_path);
        if fs::canonicalize(&candidate)
            .ok()
            .is_some_and(|c| c == canonical_exe)
        {
            return Some(candidate);
        }
    }
    None
}

/// Detects the current process's canonical executable path and [`InstallKind`].
pub fn detect_install() -> io::Result<DetectedInstall> {
    let raw_exe = std::env::current_exe()?;
    let canonical_exe = fs::canonicalize(&raw_exe)?;
    let invoked_path = resolve_invoked_path(&canonical_exe).or({
        if raw_exe != canonical_exe {
            Some(raw_exe)
        } else {
            None
        }
    });
    let kind = classify_install_path(&canonical_exe, invoked_path.as_deref());
    Ok(DetectedInstall {
        kind,
        canonical_exe,
        invoked_path,
    })
}

// ---- 3. Feed URL & host allowlist validation ----

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.contains('@') {
        return false;
    }
    if let Some(v6_rest) = authority.strip_prefix("[::1]") {
        v6_rest.is_empty()
            || v6_rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    } else if let Some(v4_rest) = authority.strip_prefix("127.0.0.1") {
        v4_rest.is_empty()
            || v4_rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    } else {
        false
    }
}

fn is_file_url(url: &str) -> bool {
    url.starts_with("file:///")
}

fn is_loopback_or_file_url(url: &str) -> bool {
    is_loopback_http_url(url) || is_file_url(url)
}

fn insecure_test_feed_enabled(feed_override: Option<&str>) -> bool {
    // SAFETY: `getuid` and `geteuid` are thread-safe read-only POSIX syscalls.
    let unprivileged_same_uid = unsafe { libc::geteuid() == libc::getuid() };
    unprivileged_same_uid
        && std::env::var("KIRI_FORGE_INSECURE_TEST_FEED").as_deref() == Ok("1")
        && feed_override.is_some_and(is_loopback_or_file_url)
}

fn is_allowed_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return false,
        None => authority,
    };
    ALLOWED_HTTPS_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

fn validate_request_url(url: &str, insecure_test: bool) -> io::Result<()> {
    if is_allowed_https_url(url) {
        return Ok(());
    }
    if insecure_test && is_loopback_or_file_url(url) {
        return Ok(());
    }
    if !url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-HTTPS update URL: {url}"),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing update URL outside allowlisted hosts: {url}"),
    ))
}

fn resolve_redirect_url(current_url: &str, location: &str) -> io::Result<String> {
    if location.starts_with("https://") || location.starts_with("http://") {
        return Ok(location.to_owned());
    }
    if location.starts_with('/') {
        let (scheme, rest) = current_url
            .split_once("://")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid base URL"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        return Ok(format!("{scheme}://{authority}{location}"));
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("unsupported relative redirect Location {location:?} from {current_url}"),
    ))
}

fn open_validated_http_response(
    url: &str,
    insecure_test: bool,
) -> io::Result<ureq::http::Response<ureq::Body>> {
    validate_request_url(url, insecure_test)?;
    let agent = crate::registry::shared_verified_agent();
    let mut current = url.to_owned();
    for hop in 0..=MAX_REDIRECTS {
        validate_request_url(&current, insecure_test)?;
        let resp = agent.get(&current).call().map_err(io::Error::other)?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("HTTP {status} redirect without Location header from {current}"),
                ));
            };
            drop(resp);
            if hop == MAX_REDIRECTS {
                return Err(io::Error::other(format!(
                    "too many redirects fetching {url}"
                )));
            }
            current = resolve_redirect_url(&current, &loc)?;
            continue;
        }
        if status != 200 {
            return Err(io::Error::other(format!(
                "HTTP {status} fetching {current}"
            )));
        }
        return Ok(resp);
    }
    Err(io::Error::other(format!("too many redirects fetching {url}")))
}

fn fetch_bounded_bytes(url: &str, max_bytes: usize, insecure_test: bool) -> io::Result<Vec<u8>> {
    validate_request_url(url, insecure_test)?;
    if insecure_test
        && let Some(file_path) = url.strip_prefix("file://")
    {
        let f = File::open(file_path)?;
        let mut buf = Vec::new();
        f.take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{url} exceeds {max_bytes} bytes"),
            ));
        }
        return Ok(buf);
    }
    let mut resp = open_validated_http_response(url, insecure_test)?;
    let bytes = resp
        .body_mut()
        .with_config()
        .limit((max_bytes as u64) + 1)
        .read_to_vec()
        .map_err(io::Error::other)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{url} exceeds {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

fn stream_url_to_file_and_sha256(
    url: &str,
    out: &mut File,
    max_bytes: u64,
    insecure_test: bool,
) -> io::Result<String> {
    validate_request_url(url, insecure_test)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 << 10];
    let mut total = 0u64;

    if insecure_test
        && let Some(file_path) = url.strip_prefix("file://")
    {
        let mut src = File::open(file_path)?;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("release archive exceeds {max_bytes} bytes"),
                ));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        return Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect());
    }

    let mut resp = open_validated_http_response(url, insecure_test)?;
    let mut reader = resp
        .body_mut()
        .with_config()
        .limit(max_bytes + 1)
        .reader();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("release archive exceeds {max_bytes} bytes"),
            ));
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn release_base_and_filename(rel_url: &str, insecure_test: bool) -> io::Result<(&str, &str)> {
    validate_request_url(rel_url, insecure_test)?;
    if rel_url.contains(['?', '#', '\\']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected query or fragment in release URL: {rel_url}"),
        ));
    }
    if insecure_test
        && let Some(file_rest) = rel_url.strip_prefix("file:///")
    {
        let Some((dir_part, filename)) = file_rest.rsplit_once('/') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("release file URL missing directory: {rel_url}"),
            ));
        };
        if filename.is_empty()
            || filename == "."
            || filename == ".."
            || filename
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid release archive filename in URL: {rel_url}"),
            ));
        }
        let base_len = "file:///".len() + dir_part.len();
        return Ok((&rel_url[..base_len], filename));
    }

    let (scheme_prefix, rest) = if let Some(r) = rel_url.strip_prefix("https://") {
        ("https://", r)
    } else if insecure_test && let Some(r) = rel_url.strip_prefix("http://") {
        ("http://", r)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-HTTPS release URL: {rel_url}"),
        ));
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("release URL has no archive filename: {rel_url}"),
        ));
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("invalid authority in release URL: {rel_url}"),
        ));
    }
    let (dir_part, filename) = match path.rsplit_once('/') {
        Some((d, f)) if !d.is_empty() => (Some(d), f),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid release archive path in URL: {rel_url}"),
            ));
        }
        None if insecure_test => (None, path),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("release URL missing release folder prefix: {rel_url}"),
            ));
        }
    };
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid release archive path in URL: {rel_url}"),
        ));
    }
    let base_len = match dir_part {
        Some(d) => scheme_prefix.len() + authority.len() + 1 + d.len(),
        None => scheme_prefix.len() + authority.len(),
    };
    Ok((&rel_url[..base_len], filename))
}

/// Fetches and validates the `ForgeRelease` manifest from `KIRI_FORGE_FEED_URL`
/// or the default OS/arch feed on `download.runkiri.com`.
pub fn fetch_latest_release() -> io::Result<ForgeRelease> {
    let override_url = env_nonempty("KIRI_FORGE_FEED_URL");
    let insecure_test = insecure_test_feed_enabled(override_url.as_deref());
    let feed_url = override_url.as_deref().unwrap_or(DEFAULT_FEED);
    let body = fetch_bounded_bytes(feed_url, MAX_METADATA_BYTES, insecure_test)?;
    let mut rel: ForgeRelease = serde_json::from_slice(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{feed_url}: {e}")))?;
    rel.version = rel.version.trim().trim_start_matches('v').to_owned();
    if Semver::parse(&rel.version).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid release semver {:?}", rel.version),
        ));
    }
    let sha = rel.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid release sha256 {:?}", rel.sha256),
        ));
    }
    rel.sha256 = sha;
    let _ = release_base_and_filename(&rel.url, insecure_test)?;
    Ok(rel)
}

// ---- 4. Pure-Rust RSA-4096 PKCS#1 v1.5 SHA-512 & OpenPGP v4 verifier ----

fn limbs_from_be_512(bytes: &[u8; 512]) -> [u64; 64] {
    let mut out = [0u64; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        let off = (63 - i) * 8;
        *slot = u64::from_be_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
    }
    out
}

fn limbs_to_be_512(limbs: &[u64; 64]) -> [u8; 512] {
    let mut out = [0u8; 512];
    for (i, &limb) in limbs.iter().enumerate() {
        let off = (63 - i) * 8;
        out[off..off + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn limbs_is_zero(a: &[u64; 64]) -> bool {
    a.iter().all(|&w| w == 0)
}

fn limbs_ge(a: &[u64; 64], b: &[u64; 64]) -> bool {
    for i in (0..64).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn limbs_sub_assign(a: &mut [u64; 64], b: &[u64; 64]) {
    let mut borrow = 0u64;
    for i in 0..64 {
        let (d1, c1) = a[i].overflowing_sub(b[i]);
        let (d2, c2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = u64::from(c1) + u64::from(c2);
    }
}

fn double_mod(x: &[u64; 64], n: &[u64; 64]) -> [u64; 64] {
    let mut out = [0u64; 64];
    let mut carry = 0u64;
    for i in 0..64 {
        out[i] = (x[i] << 1) | carry;
        carry = x[i] >> 63;
    }
    if carry != 0 || limbs_ge(&out, n) {
        limbs_sub_assign(&mut out, n);
    }
    out
}

fn mont_n0_inv(n0: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

fn mont_mul(a: &[u64; 64], b: &[u64; 64], n: &[u64; 64], n0_inv: u64) -> [u64; 64] {
    let mut t = [0u64; 66];
    for &ai in a {
        let mut carry = 0u128;
        for j in 0..64 {
            let prod = u128::from(ai) * u128::from(b[j]) + u128::from(t[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t[64]) + carry;
        t[64] = sum as u64;
        t[65] = (sum >> 64) as u64;

        let m = t[0].wrapping_mul(n0_inv);
        let mut red_carry = (u128::from(t[0]) + u128::from(m) * u128::from(n[0])) >> 64;
        for j in 1..64 {
            let prod = u128::from(m) * u128::from(n[j]) + u128::from(t[j]) + red_carry;
            t[j - 1] = prod as u64;
            red_carry = prod >> 64;
        }
        let red_sum = u128::from(t[64]) + red_carry;
        t[63] = red_sum as u64;
        t[64] = t[65] + (red_sum >> 64) as u64;
        t[65] = 0;
    }
    let mut out = [0u64; 64];
    out.copy_from_slice(&t[..64]);
    if t[64] != 0 || limbs_ge(&out, n) {
        limbs_sub_assign(&mut out, n);
    }
    out
}

fn rsa_modpow_4096(base_be: &[u8; 512], exp_be: &[u8], mod_be: &[u8; 512]) -> Option<[u8; 512]> {
    if (mod_be[0] & 0x80) == 0 || (mod_be[511] & 1) == 0 {
        return None;
    }
    let idx = exp_be.iter().position(|&b| b != 0)?;
    let exp_nz = &exp_be[idx..];
    if exp_nz.len() > 512 {
        return None;
    }
    let n = limbs_from_be_512(mod_be);
    let s = limbs_from_be_512(base_be);
    if limbs_is_zero(&s) || limbs_ge(&s, &n) {
        return None;
    }
    let n0_inv = mont_n0_inv(n[0]);
    let mut r2 = [0u64; 64];
    r2[0] = 1;
    for _ in 0..(2 * 4096) {
        r2 = double_mod(&r2, &n);
    }
    let mut one = [0u64; 64];
    one[0] = 1;
    let s_mont = mont_mul(&s, &r2, &n, n0_inv);
    let mut acc = mont_mul(&one, &r2, &n, n0_inv);
    for &byte in exp_nz {
        for shift in (0..8).rev() {
            acc = mont_mul(&acc, &acc, &n, n0_inv);
            if ((byte >> shift) & 1) != 0 {
                acc = mont_mul(&acc, &s_mont, &n, n0_inv);
            }
        }
    }
    let out = mont_mul(&acc, &one, &n, n0_inv);
    Some(limbs_to_be_512(&out))
}

fn emsa_pkcs1_v15_sha512(sha512_digest: &[u8; 64]) -> [u8; 512] {
    let mut em = [0xffu8; 512];
    em[0] = 0x00;
    em[1] = 0x01;
    let t_start = 512 - SHA512_DER_PREFIX.len() - 64;
    em[t_start - 1] = 0x00;
    em[t_start..t_start + SHA512_DER_PREFIX.len()].copy_from_slice(&SHA512_DER_PREFIX);
    em[t_start + SHA512_DER_PREFIX.len()..].copy_from_slice(sha512_digest);
    em
}

fn rsa4096_pkcs1_v15_sha512_verify(
    n_be: &[u8; 512],
    e_be: &[u8],
    sha512_digest: &[u8; 64],
    sig_be: &[u8; 512],
) -> bool {
    if e_be.is_empty() || (e_be[e_be.len() - 1] & 1) == 0 || (e_be == [1]) {
        return false;
    }
    let Some(em) = rsa_modpow_4096(sig_be, e_be, n_be) else {
        return false;
    };
    let expected = emsa_pkcs1_v15_sha512(sha512_digest);
    let mut diff = 0u8;
    for (a, b) in em.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn crc24_openpgp(data: &[u8]) -> u32 {
    let mut crc = 0x00B7_04CEu32;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFBu32;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn parse_pgp_armor(text: &str, block_kind: &str) -> io::Result<Vec<u8>> {
    let begin = format!("-----BEGIN PGP {block_kind}-----");
    let end = format!("-----END PGP {block_kind}-----");
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    if !lines.any(|l| l.trim() == begin) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("missing OpenPGP armour header ({begin})"),
        ));
    }
    let mut in_headers = true;
    let mut b64_buf = String::new();
    let mut crc_b64: Option<String> = None;
    let mut saw_end = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed == end {
            saw_end = true;
            break;
        }
        if in_headers {
            if trimmed.is_empty() {
                in_headers = false;
                continue;
            }
            if trimmed.contains(':') {
                continue;
            }
            in_headers = false;
        }
        if let Some(crc) = trimmed.strip_prefix('=') {
            crc_b64 = Some(crc.trim().to_owned());
            continue;
        }
        if !trimmed.is_empty() {
            b64_buf.push_str(trimmed);
        }
    }
    if !saw_end || b64_buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("truncated OpenPGP {block_kind} block"),
        ));
    }
    let decoded = b64::decode(&b64_buf).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("invalid Base64 in OpenPGP {block_kind} block"),
        )
    })?;
    if let Some(crc_str) = crc_b64 {
        let crc_bytes = b64::decode(&crc_str)
            .filter(|b| b.len() == 3)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid OpenPGP CRC24 armour checksum",
                )
            })?;
        let want_crc = (u32::from(crc_bytes[0]) << 16)
            | (u32::from(crc_bytes[1]) << 8)
            | u32::from(crc_bytes[2]);
        if crc24_openpgp(&decoded) != want_crc {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OpenPGP CRC24 armour checksum mismatch",
            ));
        }
    }
    Ok(decoded)
}

fn parse_pgp_packet(bytes: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    let &b0 = bytes
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "empty OpenPGP packet"))?;
    if (b0 & 0x80) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid OpenPGP packet tag",
        ));
    }
    let (tag, plen, hdr) = if (b0 & 0x40) != 0 {
        let tag = b0 & 0x3f;
        let &l0 = bytes.get(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "truncated OpenPGP packet header",
            )
        })?;
        if l0 < 192 {
            (tag, usize::from(l0), 2usize)
        } else if l0 < 224 {
            let &l1 = bytes.get(2).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "truncated OpenPGP packet length",
                )
            })?;
            (
                tag,
                ((usize::from(l0) - 192) << 8) + usize::from(l1) + 192,
                3usize,
            )
        } else if l0 == 255 {
            let len_bytes: [u8; 4] =
                bytes
                    .get(2..6)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "truncated OpenPGP 4-byte length",
                        )
                    })?;
            (tag, u32::from_be_bytes(len_bytes) as usize, 6usize)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported OpenPGP partial packet length",
            ));
        }
    } else {
        let tag = (b0 >> 2) & 0x0f;
        match b0 & 0x03 {
            0 => {
                let &l = bytes.get(1).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "truncated OpenPGP old packet",
                    )
                })?;
                (tag, usize::from(l), 2usize)
            }
            1 => {
                let lb: [u8; 2] =
                    bytes
                        .get(1..3)
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "truncated OpenPGP old packet",
                            )
                        })?;
                (tag, usize::from(u16::from_be_bytes(lb)), 3usize)
            }
            2 => {
                let lb: [u8; 4] =
                    bytes
                        .get(1..5)
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "truncated OpenPGP old packet",
                            )
                        })?;
                (tag, u32::from_be_bytes(lb) as usize, 5usize)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unsupported OpenPGP indeterminate packet length",
                ));
            }
        }
    };
    let end = hdr.checked_add(plen).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP packet length overflow",
        )
    })?;
    if end > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP packet extends past armour payload",
        ));
    }
    Ok((tag, &bytes[hdr..end], &bytes[end..]))
}

fn parse_mpi(bytes: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let bits_be: [u8; 2] = bytes
        .get(..2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "truncated OpenPGP MPI"))?;
    let bits = usize::from(u16::from_be_bytes(bits_be));
    let byte_len = bits.div_ceil(8);
    let end = 2usize.checked_add(byte_len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP MPI length overflow",
        )
    })?;
    let val = bytes.get(2..end).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "truncated OpenPGP MPI body",
        )
    })?;
    Ok((val, &bytes[end..]))
}

/// Minimal SHA-1 (RFC 3174) used solely to compute the OpenPGP v4 public-key
/// packet fingerprint (`0x99 || u16be(len) || pubkey_packet`). Never used for
/// file integrity or signature digests.
fn sha1_openpgp_v4_fingerprint(pubkey_body: &[u8]) -> io::Result<[u8; 20]> {
    let mut msg = Vec::with_capacity(3 + pubkey_body.len());
    msg.push(0x99);
    let plen = u16::try_from(pubkey_body.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP public key packet too large",
        )
    })?;
    msg.extend_from_slice(&plen.to_be_bytes());
    msg.extend_from_slice(pubkey_body);

    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    Ok(out)
}

fn parse_rsa4096_pubkey_armor(
    key_asc: &str,
    expected_fp: Option<&[u8; 20]>,
) -> io::Result<([u8; 512], Vec<u8>, [u8; 20])> {
    let raw = parse_pgp_armor(key_asc, "PUBLIC KEY BLOCK")?;
    let (tag, body, _) = parse_pgp_packet(&raw)?;
    if tag != 6 || body.len() < 6 || body[0] != 4 || body[5] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP archive key is not a v4 RSA public key",
        ));
    }
    let fp = sha1_openpgp_v4_fingerprint(body)?;
    if let Some(want_fp) = expected_fp
        && &fp != want_fp
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pinned archive key fingerprint mismatch",
        ));
    }
    let (n, rest) = parse_mpi(&body[6..])?;
    let (e, rem) = parse_mpi(rest)?;
    let Ok(n_arr) = <[u8; 512]>::try_from(n) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP archive key is not RSA-4096",
        ));
    };
    if !rem.is_empty() || e.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "malformed OpenPGP RSA-4096 public key parameters",
        ));
    }
    Ok((n_arr, e.to_vec(), fp))
}

fn check_signature_subpackets(subpackets: &[u8], expected_fp: &[u8; 20]) -> io::Result<()> {
    let mut cur = subpackets;
    while !cur.is_empty() {
        let &b0 = cur.first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "truncated signature subpacket",
            )
        })?;
        let (slen, hdr) = if b0 < 192 {
            (usize::from(b0), 1usize)
        } else if b0 < 255 {
            let &b1 = cur.get(1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "truncated signature subpacket",
                )
            })?;
            (
                ((usize::from(b0) - 192) << 8) + usize::from(b1) + 192,
                2usize,
            )
        } else {
            let lb: [u8; 4] =
                cur.get(1..5)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "truncated signature subpacket",
                        )
                    })?;
            (u32::from_be_bytes(lb) as usize, 5usize)
        };
        if slen == 0 || hdr.checked_add(slen).is_none_or(|end| end > cur.len()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid OpenPGP signature subpacket length",
            ));
        }
        let sub_type = cur[hdr] & 0x7f;
        let sub_body = &cur[hdr + 1..hdr + slen];
        // Subpacket 33 (Issuer Fingerprint): if present, must match expected v4 fingerprint.
        if sub_type == 33
            && (sub_body.len() != 21 || sub_body[0] != 4 || sub_body[1..] != expected_fp[..])
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SHA256SUMS.asc issuer fingerprint does not match Kiri release key",
            ));
        }
        // Subpacket 16 (Issuer Key ID): if present, must match low 8 bytes of fingerprint.
        if sub_type == 16 && sub_body != &expected_fp[12..20] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SHA256SUMS.asc issuer key ID does not match Kiri release key",
            ));
        }
        cur = &cur[hdr + slen..];
    }
    Ok(())
}

fn verify_release_gpg_signature_with_key(
    sums: &[u8],
    sig_asc: &str,
    key_asc: &str,
    expected_fp: Option<&[u8; 20]>,
) -> io::Result<()> {
    let (n, e, fp) = parse_rsa4096_pubkey_armor(key_asc, expected_fp)?;

    let raw = parse_pgp_armor(sig_asc, "SIGNATURE")?;
    let (tag, body, rem) = parse_pgp_packet(&raw)?;
    if tag != 2 || !rem.is_empty() || body.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc does not contain a valid detached OpenPGP signature packet",
        ));
    }
    // RFC 4880 v4 binary document signature (0x00), RSA (1), SHA-512 (10).
    if body[0] != 4 || body[1] != 0x00 || body[2] != 1 || body[3] != 10 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "unsupported SHA256SUMS.asc OpenPGP signature parameters (v={}, type={}, pub={}, hash={})",
                body[0], body[1], body[2], body[3]
            ),
        ));
    }
    let hashed_len = usize::from(u16::from_be_bytes([body[4], body[5]]));
    let hashed_end = 6 + hashed_len;
    if hashed_end + 2 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "truncated hashed subpackets in SHA256SUMS.asc",
        ));
    }
    check_signature_subpackets(&body[6..hashed_end], &fp)?;
    let unhashed_len = usize::from(u16::from_be_bytes([body[hashed_end], body[hashed_end + 1]]));
    let unhashed_end = hashed_end + 2 + unhashed_len;
    if unhashed_end + 4 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "truncated unhashed subpackets in SHA256SUMS.asc",
        ));
    }
    check_signature_subpackets(&body[hashed_end + 2..unhashed_end], &fp)?;

    let left16 = &body[unhashed_end..unhashed_end + 2];
    let (sig_mpi, trailing) = parse_mpi(&body[unhashed_end + 2..])?;
    if !trailing.is_empty() || sig_mpi.is_empty() || sig_mpi.len() > 512 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "malformed RSA-4096 signature MPI in SHA256SUMS.asc",
        ));
    }
    let mut sig_padded = [0u8; 512];
    let pad = 512 - sig_mpi.len();
    sig_padded[pad..].copy_from_slice(sig_mpi);

    // OpenPGP v4 signature hash input: data || header[..hashed_end] || 0x04 || 0xff || len_be32
    let hashed_header = &body[..hashed_end];
    let header_len = u32::try_from(hashed_header.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OpenPGP signature header overflow",
        )
    })?;
    let mut hasher = Sha512::new();
    hasher.update(sums);
    hasher.update(hashed_header);
    hasher.update([0x04, 0xff]);
    hasher.update(header_len.to_be_bytes());
    let digest_ga = hasher.finalize();
    let mut digest = [0u8; 64];
    digest.copy_from_slice(&digest_ga);

    if &digest[..2] != left16 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc OpenPGP signature check failed (hash prefix mismatch)",
        ));
    }
    if !rsa4096_pkcs1_v15_sha512_verify(&n, &e, &digest, &sig_padded) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc RSA-4096 OpenPGP signature verification failed",
        ));
    }
    Ok(())
}

/// Verifies an armoured OpenPGP v4 detached RSA-4096 SHA-512 signature
/// (`SHA256SUMS.asc`) over `sums` (`SHA256SUMS`) against Kiri's pinned
/// release key (`900CB63F75328B627AF5549353263AE758141A6B`).
pub fn verify_release_gpg_signature(sums: &[u8], sig_asc: &str) -> io::Result<()> {
    verify_release_gpg_signature_with_key(
        sums,
        sig_asc,
        KIRI_ARCHIVE_KEY_ASC,
        Some(&KIRI_ARCHIVE_KEY_FP),
    )
}

/// Verifies that `SHA256SUMS` contains `filename` with `expected_sha256` and no
/// conflicting entry.
pub fn verify_sha256sums_entry(
    sums: &[u8],
    filename: &str,
    expected_sha256: &str,
) -> io::Result<()> {
    let text = std::str::from_utf8(sums)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SHA256SUMS is not valid UTF-8"))?;
    let mut matched_digest: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.len() < 66 {
            continue;
        }
        let (hex, rest) = line.split_at(64);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Some(name_part) = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .or_else(|| rest.strip_prefix('\t').map(str::trim_start))
        else {
            continue;
        };
        let entry_name = name_part.strip_prefix("./").unwrap_or(name_part);
        if entry_name == filename {
            let lower = hex.to_ascii_lowercase();
            if let Some(prev) = &matched_digest
                && prev != &lower
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("conflicting SHA256SUMS entries for {filename}"),
                ));
            }
            matched_digest = Some(lower);
        }
    }
    let Some(got) = matched_digest else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SHA256SUMS does not list {filename}"),
        ));
    };
    if !got.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SHA256SUMS digest mismatch for {filename}: expected {expected_sha256}, got {got}"
            ),
        ));
    }
    Ok(())
}

fn verify_remote_gpg_sums(rel: &ForgeRelease, insecure_test: bool) -> io::Result<()> {
    let (base, filename) = release_base_and_filename(&rel.url, insecure_test)?;
    let sums_url = format!("{base}/SHA256SUMS");
    let asc_url = format!("{base}/SHA256SUMS.asc");
    let (sums, asc_bytes) = std::thread::scope(|scope| {
        // `scope.spawn` panics when thread creation fails, which aborts the
        // process in release builds (`panic = "abort"`). Builders return an
        // io::Error instead, so any worker that cannot be started simply has
        // its fetch done on this thread as a sequential fallback.
        let sums_thread = std::thread::Builder::new()
            .name("kiri-sha256sums".into())
            .spawn_scoped(scope, || {
                fetch_bounded_bytes(&sums, MAX_METADATA_BYTES, insecure_test)
            });
        let asc_thread = std::thread::Builder::new()
            .name("kiri-sha256sums-asc".into())
            .spawn_scoped(scope, || {
                fetch_bounded_bytes(&asc_url, MAX_METADATA_BYTES, insecure_test)
            });
        let sums = match sums_thread {
            Ok(handle) => handle
                .join()
                .map_err(|_| io::Error::other("SHA256SUMS fetch thread panicked"))??,
            Err(_) => fetch_bounded_bytes(&sums, MAX_METADATA_BYTES, insecure_test)?,
        };
        let asc = match asc_thread {
            Ok(handle) => handle
                .join()
                .map_err(|_| io::Error::other("SHA256SUMS.asc fetch thread panicked"))??,
            Err(_) => fetch_bounded_bytes(&asc_url, MAX_METADATA_BYTES, insecure_test)?,
        };
        Ok::<_, io::Error>((sums, asc))
    })?;
    let asc_text = std::str::from_utf8(&asc_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SHA256SUMS.asc is not valid UTF-8",
        )
    })?;
    if insecure_test
        && let Some(test_key) = env_nonempty("KIRI_FORGE_TEST_PGP_KEY")
    {
        verify_release_gpg_signature_with_key(&sums, asc_text, &test_key, None)?;
    } else {
        verify_release_gpg_signature(&sums, asc_text)?;
    }
    verify_sha256sums_entry(&sums, filename, &rel.sha256)
}

// ---- 5. Staging, unpacking, macOS codesign, probe & atomic swap ----

struct FileGuard {
    path: PathBuf,
    armed: bool,
}

impl FileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_sibling_temp(parent_dir: &Path, middle: &str) -> Result<(PathBuf, File), UpdateError> {
    let pid = std::process::id();
    let rnd = crate::private::random_hex(8);
    let path = parent_dir.join(format!(".kiri-forge.{middle}.{pid}.{rnd}"));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(file) => Ok((path, file)),
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                || matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EROFS)) =>
        {
            Err(UpdateError::WritePermissionDenied {
                dir: parent_dir.to_path_buf(),
            })
        }
        Err(e) => Err(UpdateError::Other(e)),
    }
}

fn extract_forge_from_tgz(archive_path: &Path, out: &mut File) -> io::Result<()> {
    let file = BufReader::with_capacity(256 << 10, File::open(archive_path)?);
    let mut gz = flate2::read::GzDecoder::new(file);
    let mut found = false;
    {
        let mut archive = tar::Archive::new(&mut gz);
        for entry in archive.entries()? {
            let mut entry = entry?;
            if entry.header().entry_type() != tar::EntryType::Regular {
                continue;
            }
            let raw_path = entry.path()?;
            let clean = raw_path
                .to_str()
                .unwrap_or_default()
                .trim_start_matches("./");
            if matches!(clean, "kiri-forge" | "bin/kiri-forge") {
                let copied = io::copy(&mut (&mut entry).take(MAX_ARCHIVE_BYTES + 1), out)?;
                if copied == 0 || copied > MAX_ARCHIVE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "extracted kiri-forge binary has invalid size",
                    ));
                }
                out.sync_all()?;
                found = true;
                break;
            }
        }
    }
    // Drain the remainder of the gzip member so flate2 verifies the gzip CRC32 and ISIZE trailer.
    io::copy(&mut (&mut gz).take(MAX_ARCHIVE_BYTES + 1), &mut io::sink())?;
    if !found {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "release archive contained no regular `kiri-forge` entry",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn current_exe_signing_requirement(current_exe: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["-d", "-r", "-"])
        .arg(current_exe)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let req = text
        .lines()
        .find_map(|l| l.strip_prefix("designated => ").map(str::trim))
        .filter(|r| !r.is_empty() && r.contains("anchor "))?;
    Some(req.to_owned())
}

/// Verifies that `staged_bin` carries a strict Apple Developer ID Application
/// signature matching `current_exe` (or Kiri's Developer ID requirement when
/// `current_exe` is ad-hoc signed). No-op on non-macOS platforms.
#[cfg(target_os = "macos")]
pub fn verify_macos_codesign(staged_bin: &Path, current_exe: &Path) -> io::Result<()> {
    let req = current_exe_signing_requirement(current_exe)
        .unwrap_or_else(|| KIRI_MACOS_DESIGNATED_REQ.to_owned());
    let status = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(format!("-R={req}"))
        .arg(staged_bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "downloaded kiri-forge failed macOS Developer ID signature verification",
        ));
    }
    let detail = Command::new("/usr/bin/codesign")
        .arg("-dvvv")
        .arg(staged_bin)
        .stdin(Stdio::null())
        .output()?;
    let info = String::from_utf8_lossy(&detail.stderr);
    if !detail.status.success() || !info.lines().any(|l| l.starts_with("Authority=Developer ID Application:")) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "downloaded kiri-forge is not signed with a Developer ID Application authority",
        ));
    }
    Ok(())
}

/// No-op on non-macOS platforms (Linux releases are verified via OpenPGP-signed `SHA256SUMS`).
#[cfg(not(target_os = "macos"))]
pub fn verify_macos_codesign(_staged_bin: &Path, _current_exe: &Path) -> io::Result<()> {
    Ok(())
}

fn probe_staged_binary_version(staged_bin: &Path) -> io::Result<String> {
    let out = Command::new(staged_bin)
        .args(["version", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("downloaded kiri-forge could not be executed on this machine: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "downloaded kiri-forge failed `version --json` check",
        ));
    }
    let val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("downloaded kiri-forge returned invalid JSON from `version --json`: {e}"),
        )
    })?;
    if let Some(name) = val.get("name").and_then(Value::as_str)
        && name != "kiri-forge"
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("downloaded binary reported unexpected name {name:?}"),
        ));
    }
    let ver = val
        .get("version")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches('v'))
        .filter(|s| Semver::parse(s).is_some())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "downloaded kiri-forge did not report a valid semver in `version --json`",
            )
        })?;
    Ok(ver.to_owned())
}

fn ensure_sibling_kfg_symlink(canonical_exe: &Path, invoked_as_kfg: bool) {
    if !invoked_as_kfg {
        return;
    }
    if canonical_exe.file_name().and_then(|n| n.to_str()) != Some("kiri-forge") {
        return;
    }
    let Some(parent) = canonical_exe.parent() else {
        return;
    };
    let kfg_link = parent.join("kfg");
    if fs::symlink_metadata(&kfg_link).is_err() {
        let _ = std::os::unix::fs::symlink(Path::new("kiri-forge"), &kfg_link);
    }
}

/// Downloads, verifies, probes, and atomically installs `rel` over `canonical_exe`,
/// refusing downgrades or non-writable target directories.
pub fn install_standalone_release(
    rel: &ForgeRelease,
    current_version: &str,
    canonical_exe: &Path,
    invoked_as_kfg: bool,
) -> Result<(), UpdateError> {
    let want_ver = rel.version.trim().trim_start_matches('v');
    let Some(cand_sv) = Semver::parse(want_ver) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid target release version {want_ver:?}"),
        )
        .into());
    };
    let Some(cur_sv) = Semver::parse(current_version) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid current version {current_version:?}"),
        )
        .into());
    };
    if cand_sv <= cur_sv {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to downgrade or reinstall kiri-forge ({want_ver} is not newer than {current_version})"
            ),
        )
        .into());
    }

    let parent_dir = canonical_exe.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("executable {} has no parent directory", canonical_exe.display()),
        )
    })?;

    // 1. Pre-check write permission on parent_dir BEFORE downloading checksums or archive.
    let (temp_bin_path, mut temp_bin_file) = create_sibling_temp(parent_dir, "update")?;
    let mut temp_bin_guard = FileGuard::new(temp_bin_path.clone());

    let override_url = env_nonempty("KIRI_FORGE_FEED_URL");
    let insecure_test = insecure_test_feed_enabled(override_url.as_deref());

    // 2. Fetch and verify SHA256SUMS + SHA256SUMS.asc against Kiri's RSA-4096 OpenPGP key.
    verify_remote_gpg_sums(rel, insecure_test)?;

    // 3. Stream the .tar.gz archive to a sibling temporary file and verify SHA-256 before unpacking.
    let (pkg_path, mut pkg_file) = create_sibling_temp(parent_dir, "pkg")?;
    let pkg_guard = FileGuard::new(pkg_path.clone());
    let got_sha = stream_url_to_file_and_sha256(
        &rel.url,
        &mut pkg_file,
        MAX_ARCHIVE_BYTES,
        insecure_test,
    )?;
    drop(pkg_file);
    if !got_sha.eq_ignore_ascii_case(rel.sha256.trim()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "release archive SHA-256 mismatch: expected {}, got {got_sha}",
                rel.sha256
            ),
        )
        .into());
    }

    // 4. Unpack ONLY `kiri-forge` into the sibling staging file, chmod 0755, fsync, and close FD.
    extract_forge_from_tgz(&pkg_path, &mut temp_bin_file)?;
    drop(pkg_guard);
    temp_bin_file.set_permissions(fs::Permissions::from_mode(0o755))?;
    temp_bin_file.sync_all()?;
    drop(temp_bin_file);

    // 5. On macOS, verify strict code signature and Developer ID Application authority.
    if !insecure_test {
        verify_macos_codesign(&temp_bin_path, canonical_exe)?;
    }

    // 6. Execute `<temp_bin> version --json` to confirm OS/arch compatibility and exact version.
    let probed_version = probe_staged_binary_version(&temp_bin_path)?;
    if probed_version != want_ver {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "downloaded kiri-forge reported version {probed_version}, expected {want_ver}"
            ),
        )
        .into());
    }
    if !is_newer_version(&probed_version, current_version) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "downloaded kiri-forge version {probed_version} is not newer than {current_version}"
            ),
        )
        .into());
    }

    // 7. fsync temp binary, atomically rename over canonical_exe, fsync parent dir, ensure kfg symlink.
    File::open(&temp_bin_path)?.sync_all()?;
    fs::rename(&temp_bin_path, canonical_exe)?;
    temp_bin_guard.disarm();
    let _ = File::open(parent_dir).and_then(|d| d.sync_all());
    ensure_sibling_kfg_symlink(canonical_exe, invoked_as_kfg);
    Ok(())
}

/// Runs `kfg update` or `kfg update --check` for the current binary.
pub fn run_update(check_only: bool, invoked_as_kfg: bool) -> Result<UpdateReport, UpdateError> {
    let detected = detect_install()?;
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let rel = fetch_latest_release()?;
    let update_available = is_newer_version(&rel.version, &current);

    let mut report = UpdateReport {
        current: current.clone(),
        latest: rel.version.clone(),
        update_available,
        updated: false,
        install_kind: detected.kind,
        executable: detected.canonical_exe.clone(),
        notes: rel.notes.clone(),
        notes_url: rel.notes_url.clone(),
    };

    if check_only || !update_available {
        return Ok(report);
    }

    if detected.kind != InstallKind::Standalone {
        return Err(UpdateError::ExternallyManaged(Box::new(report)));
    }

    install_standalone_release(&rel, &current, &detected.canonical_exe, invoked_as_kfg)?;
    report.updated = true;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_V010_SHA256SUMS: &[u8] = b"\
0eaa8d5fdbb5bdc96875d7fb7dbd6733383f2fb16a24be97c17c7a0664795e75  kiri-forge-0.1.0-darwin-arm64.tar.gz\n\
42ff4b670ab44a621d1721e2125020f7f1dea1730e9f31d599f35d1bd8e55e93  kiri-forge-0.1.0-darwin-x86_64.tar.gz\n\
6ab28316c681e6692876de09eab246b9e5cd2371d9ac9fab95de0d154cb1d776  kiri-forge-0.1.0-linux-aarch64.tar.gz\n\
3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3  kiri-forge-0.1.0-linux-x86_64.tar.gz\n";

    const REAL_V010_SHA256SUMS_ASC: &str = "\
-----BEGIN PGP SIGNATURE-----

iQJPBAABCgA5FiEEkAy2P3Uyi2J69VSTUyY651gUGmsFAmsL6b8bFIAAAAAABAAO
bWFudTIsMi41KzEuMTIsMCwzAAoJEFMmOudYFBprIBwP/2oc48tsfdzDUe1oN7cI
yJPNleCbIqAIlFURmnnmimQuy4h/vmYYrqTlFZ2xxJLdaWQvRSqMSzniyxll+/+l
XJrBlfHQ7DRAyLFTYihL9U8cFYhtZ04u+qgprnMZYHMtxys0K+59YOebcS359zc3
Kyimfdspj5sMTpGvHyGLBfg+CeFNSoTlBivvwkWPg6RSEVXmRWrgOA62iWd/a5g7
TH4+dav7PkR9VDjJ/GEu6ZP178nAiUkmRcGEuuylGRLidRQYQIakPll/HyyWP2oH
3y8RqNDXT3PZsaFhRWGkfBRVDoh5Ur5QhtA14fprz0hvCHKGM+2ISWVyg76WgR3Y
b8dctw/3Tplng70BVaE886F5Zuc5l6O7/gYe17ZDjOMt77HIqRXLiJergDJ1KIGw
yBGHJExmQ5ofjtF8MbRn5Q1vR/QpOpaGleIxV8AiAApXXZUZwrBxf7ozranRd+hV
zkPDMaOLCMXV0R9f7/GNQ0iZSWTcu808I+ReTzFV0YZCodhHJu4BuIcN/iyMj5Vz
XhcqmrHCE9mPDQXYSYi3vq5WaRlhTi4Oin7EKbV+04teAyWzCFRVpIIsJXj4AvBV
bndxjROVZVw5WH1Ik2PlNiI1LJhD91mH1vqHcAqdgtLCLIDdh4Brt5BsjWvzkL2O
aZpjwjTqlQim0SoR4FehVGlZ
=HpTS
-----END PGP SIGNATURE-----
";

    #[test]
    fn verifies_real_v010_gpg_sums_and_rejects_tampering() {
        verify_release_gpg_signature(REAL_V010_SHA256SUMS, REAL_V010_SHA256SUMS_ASC).unwrap();
        verify_sha256sums_entry(
            REAL_V010_SHA256SUMS,
            "kiri-forge-0.1.0-darwin-arm64.tar.gz",
            "0eaa8d5fdbb5bdc96875d7fb7dbd6733383f2fb16a24be97c17c7a0664795e75",
        )
        .unwrap();
        verify_sha256sums_entry(
            REAL_V010_SHA256SUMS,
            "kiri-forge-0.1.0-linux-x86_64.tar.gz",
            "3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3",
        )
        .unwrap();

        // Tampered SHA256SUMS must be rejected.
        let mut tampered_sums = REAL_V010_SHA256SUMS.to_vec();
        tampered_sums[0] = b'f';
        assert_eq!(
            verify_release_gpg_signature(&tampered_sums, REAL_V010_SHA256SUMS_ASC)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        // Tampered signature payload must be rejected.
        let tampered_asc = REAL_V010_SHA256SUMS_ASC.replace("iQJPBAAB", "iQJPBAAC");
        assert_eq!(
            verify_release_gpg_signature(REAL_V010_SHA256SUMS, &tampered_asc)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        // Tampered signature byte with recomputed CRC24 (pure RSA check failure) must be rejected.
        let mut raw_sig = parse_pgp_armor(REAL_V010_SHA256SUMS_ASC, "SIGNATURE").unwrap();
        let last = raw_sig.len() - 1;
        raw_sig[last] ^= 0x01;
        let crc = crc24_openpgp(&raw_sig);
        let forged_asc = format!(
            "-----BEGIN PGP SIGNATURE-----\n\n{}\n={}\n-----END PGP SIGNATURE-----\n",
            b64::encode(&raw_sig),
            b64::encode(&[(crc >> 16) as u8, (crc >> 8) as u8, crc as u8])
        );
        assert_eq!(
            verify_release_gpg_signature(REAL_V010_SHA256SUMS, &forged_asc)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        // Wrong SHA-256 or missing filename in SHA256SUMS must fail.
        assert!(
            verify_sha256sums_entry(
                REAL_V010_SHA256SUMS,
                "kiri-forge-0.1.0-linux-x86_64.tar.gz",
                "0000000000000000000000000000000000000000000000000000000000000000",
            )
            .is_err()
        );
        assert!(
            verify_sha256sums_entry(
                REAL_V010_SHA256SUMS,
                "kiri-forge-0.1.0-freebsd-x86_64.tar.gz",
                "3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3",
            )
            .is_err()
        );
    }

    #[test]
    fn semver_ordering_and_validation() {
        assert!(is_newer_version("0.1.1", "0.1.0"));
        assert!(is_newer_version("0.2.0", "0.1.99"));
        assert!(is_newer_version("1.0.0", "0.9.9"));
        assert!(is_newer_version("0.2.0-rc.1", "0.1.0"));
        assert!(is_newer_version("0.2.0", "0.2.0-rc.1"));
        assert!(is_newer_version("0.2.0-rc.2", "0.2.0-rc.1"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
        assert!(!is_newer_version("0.1.0-rc.1", "0.1.0"));
        assert!(Semver::parse("01.0.0").is_none());
        assert!(Semver::parse("0.1").is_none());
        assert!(Semver::parse("not-a-version").is_none());
        assert!(Semver::parse("").is_none());
    }

    #[test]
    fn classifies_install_origins_and_symlinks() {
        // Homebrew Cellar on macOS (Apple silicon & Intel) and Linuxbrew.
        assert_eq!(
            classify_install_path(
                Path::new("/opt/homebrew/Cellar/forge/0.1.0/bin/kiri-forge"),
                Some(Path::new("/opt/homebrew/bin/kfg")),
            ),
            InstallKind::Homebrew
        );
        assert_eq!(
            classify_install_path(
                Path::new("/usr/local/Cellar/kiri-forge/0.1.0/bin/kiri-forge"),
                Some(Path::new("/usr/local/bin/kfg")),
            ),
            InstallKind::Homebrew
        );
        assert_eq!(
            classify_install_path(
                Path::new("/home/linuxbrew/.linuxbrew/Cellar/kiri-forge/0.1.0/bin/kiri-forge"),
                None,
            ),
            InstallKind::Homebrew
        );

        // Kiri-managed (.app bundle & ~/.kiri / ~/.kiri-dev).
        assert_eq!(
            classify_install_path(
                Path::new("/Applications/Kiri.app/Contents/Resources/kiri-forge"),
                None,
            ),
            InstallKind::Kiri
        );
        assert_eq!(
            classify_install_path(
                Path::new("/Applications/Kiri Dev.app/Contents/MacOS/kiri-forge"),
                None,
            ),
            InstallKind::Kiri
        );
        assert_eq!(
            classify_install_path(
                Path::new("/Users/alice/.kiri/forge/bin/kiri-forge"),
                Some(Path::new("/Users/alice/.kiri/bin/kfg")),
            ),
            InstallKind::Kiri
        );
        assert_eq!(
            classify_install_path(
                Path::new("/home/alice/.kiri-dev/forge/bin/kiri-forge"),
                None,
            ),
            InstallKind::Kiri
        );

        // System package (.deb / .rpm on Linux).
        assert_eq!(
            classify_install_path(
                Path::new("/usr/bin/kiri-forge"),
                Some(Path::new("/usr/bin/kfg")),
            ),
            InstallKind::SystemPackage
        );

        // Standalone (/usr/local/bin, ~/.local/bin, custom directory, kfg -> kiri-forge symlink).
        assert_eq!(
            classify_install_path(
                Path::new("/usr/local/bin/kiri-forge"),
                Some(Path::new("/usr/local/bin/kfg")),
            ),
            InstallKind::Standalone
        );
        assert_eq!(
            classify_install_path(
                Path::new("/home/alice/.local/bin/kiri-forge"),
                Some(Path::new("/home/alice/.local/bin/kfg")),
            ),
            InstallKind::Standalone
        );

        // Real filesystem symlink resolution test (`kfg -> kiri-forge`).
        let tmp = std::env::temp_dir()
            .join(format!("kiri-forge-origin-{}", crate::private::random_hex(6)));
        let cellar = tmp.join("opt/homebrew/Cellar/kiri-forge/0.1.0/bin");
        let brew_bin = tmp.join("opt/homebrew/bin");
        fs::create_dir_all(&cellar).unwrap();
        fs::create_dir_all(&brew_bin).unwrap();
        let target = cellar.join("kiri-forge");
        fs::write(&target, b"#!/bin/sh\n").unwrap();
        let link = brew_bin.join("kfg");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let resolved = fs::canonicalize(&link).unwrap();
        assert_eq!(
            classify_install_path(&resolved, Some(&link)),
            InstallKind::Homebrew
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn enforces_url_allowlist_and_https() {
        assert!(validate_request_url("https://download.runkiri.com/latest-forge-linux-x86_64.json", false).is_ok());
        assert!(validate_request_url("https://github.com/libracoder/kiri-forge/releases/download/v0.1.0/kiri-forge-0.1.0-linux-x86_64.tar.gz", false).is_ok());
        assert!(validate_request_url("https://objects.githubusercontent.com/github-production-release-asset/blob?X-Amz-Signature=abc", false).is_ok());
        assert!(validate_request_url("http://download.runkiri.com/latest-forge-linux-x86_64.json", false).is_err());
        assert!(validate_request_url("https://evil.example/latest-forge-linux-x86_64.json", false).is_err());
        assert!(validate_request_url("https://download.runkiri.com:8443/feed.json", false).is_err());
        assert!(validate_request_url("http://127.0.0.1:8080/feed.json", false).is_err());
        assert!(validate_request_url("http://127.0.0.1:8080/feed.json", true).is_ok());
        assert!(validate_request_url("http://attacker.example:8080/feed.json", true).is_err());
    }

    #[test]
    fn downgrade_and_readonly_dir_rejected_before_network() {
        let tmp = std::env::temp_dir()
            .join(format!("kiri-forge-precheck-{}", crate::private::random_hex(6)));
        let ro_dir = tmp.join("ro-bin");
        fs::create_dir_all(&ro_dir).unwrap();
        let exe_path = ro_dir.join("kiri-forge");
        fs::write(&exe_path, b"#!/bin/sh\n").unwrap();
        let canonical = fs::canonicalize(&exe_path).unwrap();

        let rel = ForgeRelease {
            version: "0.2.0".into(),
            url: "https://download.runkiri.com/forge/0.2.0/kiri-forge-0.2.0-linux-x86_64.tar.gz".into(),
            sha256: "3bb5051a9bddf91fc516876fdb2a083214b3e2b6f5f914ef2fe71161bedb5ae3".into(),
            notes: String::new(),
            notes_url: String::new(),
            size: 100,
        };

        // Downgrade (current 0.3.0 -> target 0.2.0) rejected before touching disk or network.
        let err = install_standalone_release(&rel, "0.3.0", &canonical, true).unwrap_err();
        assert!(err.to_string().contains("downgrade"), "unexpected error: {err}");

        // Equal version (0.2.0 -> 0.2.0) also rejected.
        let err = install_standalone_release(&rel, "0.2.0", &canonical, true).unwrap_err();
        assert!(err.to_string().contains("downgrade"), "unexpected error: {err}");

        // Non-writable parent directory fails with WritePermissionDenied before network fetch.
        // SAFETY: `geteuid` is a thread-safe read-only POSIX syscall.
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let err = install_standalone_release(&rel, "0.1.0", &canonical, true).unwrap_err();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                matches!(err, UpdateError::WritePermissionDenied { .. }),
                "expected WritePermissionDenied, got {err:?}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pgp_new_len_boundaries_and_truncation() {
        // One-octet: 0..=191; two-octet: 192..=8383; five-octet: 255 + u32.
        assert_eq!(pgp_new_len(&[191]).unwrap(), (191, 1));
        assert_eq!(pgp_new_len(&[192, 0]).unwrap(), (192, 2));
        assert_eq!(pgp_new_len(&[223, 0]).unwrap(), (8128, 2));
        assert_eq!(pgp_new_len(&[224, 0]).unwrap(), (8384, 2));
        assert_eq!(pgp_new_len(&[254, 255]).unwrap(), (16319, 2));
        assert_eq!(pgp_new_len(&[255, 0, 1, 0, 0]).unwrap(), (65536, 5));
        assert_eq!(
            pgp_new_len(&[255, 255, 255, 255, 255]).unwrap(),
            (u32::MAX as usize, 5)
        );
        for short in [
            &[][..],
            &[192][..],
            &[223][..],
            &[254][..],
            &[255][..],
            &[255, 0, 1, 0][..],
        ] {
            assert_eq!(
                pgp_new_len(short).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "expected truncated length error for {short:?}"
            );
        }
        // 224..=254 as the first length octet of a packet denotes a partial
        // body length, which the packet parser refuses.
        assert_eq!(
            parse_pgp_packet(&[0xc3, 224, 0, 1, 2, 3])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn resolves_redirect_locations_and_rejects_disallowed_schemes() {
        let base = "https://download.runkiri.com/forge/0.2.0/feed.json?sig=1";
        assert_eq!(
            resolve_redirect_url(base, "https://github.com/libracoder/kiri-forge/release").unwrap(),
            "https://github.com/libracoder/kiri-forge/release"
        );
        assert_eq!(
            resolve_redirect_url(base, "http://127.0.0.1:8080/feed.json").unwrap(),
            "http://127.0.0.1:8080/feed.json"
        );
        assert_eq!(
            resolve_redirect_url(base, "/forge/0.2.1/feed.json").unwrap(),
            "https://download.runkiri.com/forge/0.2.1/feed.json"
        );
        assert_eq!(
            resolve_redirect_url(base, "feed-v2.json").unwrap(),
            "https://download.runkiri.com/forge/0.2.0/feed-v2.json"
        );
        assert_eq!(
            resolve_redirect_url(base, "//objects.githubusercontent.com/asset").unwrap(),
            "https://objects.githubusercontent.com/asset"
        );
        assert_eq!(
            resolve_redirect_url(base, "").unwrap(),
            "https://download.runkiri.com/forge/0.2.0/"
        );
        for bad in [
            "ftp://download.runkiri.com/feed.json",
            "file:///etc/passwd",
            "gopher://download.runkiri.com/1/feed.json",
        ] {
            assert_eq!(
                resolve_redirect_url(base, bad).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "unexpectedly accepted Location {bad:?}"
            );
        }
    }

    #[test]
    fn verify_remote_gpg_sums_fetches_via_fallible_spawn() {
        let tmp = std::env::temp_dir()
            .join(format!("kiri-forge-gpg-sums-{}", crate::private::random_hex(6)));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("SHA256SUMS"), b"deadbeef  kiri-forge-0.2.0.tar.gz\n").unwrap();
        fs::write(tmp.join("SHA256SUMS.asc"), b"not a valid signature\n").unwrap();
        let rel = ForgeRelease {
            version: "0.2.0".into(),
            url: format!("file://{}/kiri-forge-0.2.0.tar.gz", tmp.display()),
            sha256: "deadbeef".into(),
            notes: String::new(),
            notes_url: String::new(),
            size: 10,
        };
        let err = verify_remote_gpg_sums(&rel, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let _ = fs::remove_dir_all(&tmp);
    }
}
