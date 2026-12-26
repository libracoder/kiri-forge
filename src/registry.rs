//! Pure-Rust HTTPS/HTTP OCI Distribution Spec & Docker Registry v2 client for
//! standalone `kiri-forge` builds: base image resolution, parallel layer pull
//! with on-the-fly gzip/zstd decompression and `diff_id` verification, layer
//! compression and registry push, `~/.docker/config.json` + credential helper
//! authentication, and bounded HTTP/HTTPS `GET` for `ADD <url>` and remote URL
//! build contexts.

#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::panic::{self, UnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use ureq::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout,
    RustlsConnector, ShutdownHandle, Transport,
};

use crate::cache_export::{RegistryCacheBackend, RegistryImageBackend};
use crate::ports::{
    Digest, Error, HttpReply, ImageRecord, ImageSource, LayerBlob, LayerId, LayerStore, Platform,
    ResolvedImage,
};
use crate::rpc::b64;
use crate::standalone::LocalStore;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_API: &str = "registry-1.docker.io";
const DOCKER_HUB_AUTH_KEY: &str = "https://index.docker.io/v1/";

/// Concurrent worker threads used when pulling or compressing image layers.
pub const PARALLEL_LAYERS: usize = 4;

/// How far the layers being downloaded have come, for the command's live
/// view: the compressed bytes and the layers still to fetch when a pull
/// began, and the bytes that have arrived. One for the process, as a build
/// command is one build; nothing but a display reads it.
#[derive(Debug)]
pub struct PullMeter {
    total: std::sync::atomic::AtomicU64,
    done: std::sync::atomic::AtomicU64,
    layers: std::sync::atomic::AtomicU64,
}

/// The process's [`PullMeter`].
pub static PULL: PullMeter = PullMeter { total: std::sync::atomic::AtomicU64::new(0), done: std::sync::atomic::AtomicU64::new(0), layers: std::sync::atomic::AtomicU64::new(0) };

/// The layers [`PULL`] has counted, so one asked for twice is counted once.
static PULL_COUNTED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

impl PullMeter {
    /// Layers about to be fetched: each adds its size once.
    fn expect<'a>(&self, layers: impl IntoIterator<Item = &'a LayerBlob>) {
        let mut counted = PULL_COUNTED.lock().unwrap_or_else(|e| e.into_inner());
        for l in layers {
            if counted.insert(l.diff_id.as_str().to_owned()) {
                self.total.fetch_add(l.size, Ordering::Relaxed);
                self.layers.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn arrived(&self, bytes: usize) {
        self.done.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// The bytes that have arrived, the bytes to fetch, and the layers they
    /// are in. A layer fetched again after a dropped connection is counted
    /// again, so the first is held to the second.
    pub fn snapshot(&self) -> (u64, u64, u64) {
        let total = self.total.load(Ordering::Relaxed);
        (self.done.load(Ordering::Relaxed).min(total), total, self.layers.load(Ordering::Relaxed))
    }
}

/// Counts what is read from a layer's download into [`PULL`].
struct Metered<R>(R);

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        PULL.arrived(n);
        Ok(n)
    }
}

/// Maximum decompressed size of a single image layer (64 GiB).
const MAX_LAYER_UNPACK_BYTES: u64 = 64 << 30;
/// Maximum manifest or image config JSON payload accepted from a registry (16 MiB).
pub(crate) const MAX_METADATA_BYTES: u64 = 16 << 20;
/// Maximum response body size for standalone `fetch_url` unless caller caps earlier (32 GiB).
const MAX_FETCH_BODY_BYTES: u64 = 32 << 30;
/// Maximum redirect hops followed on HTTP/HTTPS requests.
const MAX_REDIRECTS: usize = 10;
/// Per-read / per-write socket stall timeout.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Happy Eyeballs RFC 8305 connection attempt delay.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
/// Per-address TCP connect timeout.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum cached Bearer token lifetime.
const MAX_TOKEN_TTL: Duration = Duration::from_secs(3600);
/// Credential helper execution timeout.
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);

// ---- 1. Reference parsing & registry host rules ----

/// Parsed OCI / Docker registry image reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegistryRef {
    /// Canonical registry domain (`docker.io`, `ghcr.io`, `127.0.0.1:5000`, `registry:5000`).
    pub registry: String,
    /// Repository path (`library/alpine`, `owner/repo`).
    pub repository: String,
    /// Optional tag (`latest`, `3.21`), preserved even if `digest` is also present.
    pub tag: Option<String>,
    /// Optional content digest (`sha256:...`).
    pub digest: Option<Digest>,
}

impl RegistryRef {
    /// Parses a Docker or OCI image reference (`alpine`, `alpine:3.21`,
    /// `library/postgres:17`, `ghcr.io/owner/repo:tag`, `registry:5000/repo@sha256:...`,
    /// `index.docker.io/...`).
    pub fn parse(input: &str) -> Result<RegistryRef, Error> {
        let trimmed = input.trim();
        let parsed = crate::convert::reference::parse_normalized_named(trimmed)
            .map_err(|e| Error::Refused(format!("invalid image reference {input:?}: {e}")))?;

        let raw_domain = parsed.domain.to_ascii_lowercase();
        let is_hub_alias = matches!(
            raw_domain.as_str(),
            "" | "docker.io"
                | "index.docker.io"
                | "registry-1.docker.io"
                | "registry.hub.docker.com"
        );
        let registry = if is_hub_alias {
            DOCKER_HUB.to_owned()
        } else {
            canonical_host(&raw_domain).ok_or_else(|| {
                Error::Refused(format!(
                    "invalid registry host in reference {input:?}: {}",
                    parsed.domain
                ))
            })?
        };

        let repository = if registry == DOCKER_HUB && !parsed.path.contains('/') {
            format!("library/{}", parsed.path)
        } else {
            parsed.path.clone()
        };
        if repository.is_empty() {
            return Err(Error::Refused(format!(
                "empty repository in reference {input:?}"
            )));
        }

        let digest = if parsed.digest.is_empty() {
            None
        } else {
            Some(Digest::parse(&parsed.digest)?)
        };
        let tag = if !parsed.tag.is_empty() {
            Some(parsed.tag)
        } else if digest.is_none() {
            Some("latest".to_owned())
        } else {
            None
        };

        Ok(RegistryRef {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Hostname[:port] serving the OCI Distribution v2 HTTP API.
    pub fn api_host(&self) -> &str {
        if self.registry == DOCKER_HUB {
            DOCKER_HUB_API
        } else {
            &self.registry
        }
    }

    /// Manifest identifier for `/v2/<repo>/manifests/<ref>`: digest when pinned, else tag.
    pub fn manifest_ref(&self) -> &str {
        if let Some(d) = &self.digest {
            d.as_str()
        } else {
            self.tag.as_deref().unwrap_or("latest")
        }
    }

    /// Whether this reference is pinned by an immutable `@sha256:...` digest.
    pub fn is_digest(&self) -> bool {
        self.digest.is_some()
    }
}

impl fmt::Display for RegistryRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(t) = &self.tag {
            write!(f, ":{t}")?;
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

/// Validates and canonicalizes `host[:port]` or `[ipv6][:port]`.
pub fn canonical_host(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let port_ok = |p: &str| {
        !p.is_empty()
            && p.len() <= 5
            && !p.starts_with('0')
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    };
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let port = match after {
            "" => None,
            a => Some(a.strip_prefix(':')?),
        };
        (format!("[{ip}]"), port)
    } else {
        let (h, p) = s
            .rsplit_once(':')
            .map_or((s.as_str(), None), |(h, p)| (h, Some(p)));
        if h.is_empty() || h.len() > 253 || !h.split('.').all(label_ok) {
            return None;
        }
        (h.to_owned(), p)
    };
    match port {
        None => Some(host),
        Some(p) if port_ok(p) => Some(format!("{host}:{p}")),
        Some(_) => None,
    }
}

fn host_without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    }
}

fn host_ip(host: &str) -> Option<IpAddr> {
    let bare = host_without_port(host);
    if host.starts_with('[') {
        bare.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        bare.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    }
}

/// Whether `host` is a Docker Hub domain (which must always use verified HTTPS).
pub fn is_docker_hub(host: &str) -> bool {
    let name = host_without_port(host.rsplit('@').next().unwrap_or(host)).trim_end_matches('.');
    [
        "docker.io",
        "index.docker.io",
        "registry-1.docker.io",
        "registry.hub.docker.com",
        "auth.docker.io",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// Whether `host` names this machine (`localhost`, `127.0.0.0/8`, `[::1]`).
pub fn is_loopback_host(host: &str) -> bool {
    let bare = host_without_port(host);
    bare.eq_ignore_ascii_case("localhost") || host_ip(host).is_some_and(|ip| ip.is_loopback())
}

/// Whether `ip` is a private (RFC 1918), loopback, link-local, CGNAT, or IPv6 ULA address.
fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Whether `host` defaults to allowing plain-HTTP fallback / self-signed TLS
/// without explicit flags: loopback (`localhost`, `127.0.0.0/8`, `[::1]`),
/// RFC1918/private IP literals (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`),
/// or single-label internal service names with an explicit port (`registry:5000`).
pub fn is_default_insecure_host(host: &str) -> bool {
    if is_docker_hub(host) {
        return false;
    }
    let Some(canon) = canonical_host(host) else {
        return false;
    };
    if is_loopback_host(&canon) {
        return true;
    }
    if let Some(ip) = host_ip(&canon) {
        return is_private_or_local_ip(ip);
    }
    let bare = host_without_port(&canon);
    !bare.contains('.') && canon.contains(':')
}

// ---- 2. Registry configuration & TLS root certificates ----

/// Configuration for [`RegistryClient`]: insecure registry hosts/CIDRs, custom
/// TLS root certificates, and optional Docker config folder override.
#[derive(Debug, Clone, Default)]
pub struct RegistryConfig {
    /// Additional `host[:port]` entries allowed to use unverified TLS or plain HTTP.
    pub insecure_hosts: BTreeSet<String>,
    /// Allow plain-HTTP fallback / unverified TLS for any non-Hub registry on this client
    /// (for `-o type=registry,registry.insecure=true` or `--insecure-registry`).
    pub allow_insecure: bool,
    /// Disable implicit plain-HTTP / unverified-TLS fallback on loopback, private IP,
    /// and single-label internal hosts (`KIRI_FORGE_STRICT_TLS=1` or `--strict-tls`).
    pub strict_tls: bool,
    /// Optional override for `$DOCKER_CONFIG` directory containing `config.json`.
    pub docker_config_dir: Option<PathBuf>,
    /// Disables external `docker-credential-*` helper binary execution while still allowing
    /// inline `auths` entries when false is not appropriate.
    pub disable_credential_helpers: bool,
    /// Additional root CA certificates trusted by this client (for testing or private PKI).
    pub extra_roots: Vec<CertificateDer<'static>>,
    /// Per-registry custom root CA certificates keyed by canonical `host[:port]` or bare `host`.
    pub host_roots: BTreeMap<String, Vec<CertificateDer<'static>>>,
}

impl RegistryConfig {
    /// Loads default registry configuration from environment (`KIRI_FORGE_INSECURE_REGISTRIES`)
    /// and `/etc/docker/daemon.json`, `~/.docker/daemon.json`, and `~/.kiri/daemon.json`
    /// (`insecure-registries`) when present.
    pub fn from_env() -> RegistryConfig {
        let mut cfg = RegistryConfig::default();
        if let Ok(list) = std::env::var("KIRI_FORGE_INSECURE_REGISTRIES") {
            for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                cfg.add_insecure_host(item);
            }
        }
        if matches!(
            std::env::var("KIRI_FORGE_STRICT_TLS").as_deref(),
            Ok("1" | "true" | "TRUE" | "yes")
        ) {
            cfg.strict_tls = true;
        }
        cfg.add_daemon_json(Path::new("/etc/docker/daemon.json"));
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from) {
            cfg.add_daemon_json(&home.join(".docker/daemon.json"));
            cfg.add_daemon_json(&home.join(".kiri/daemon.json"));
        }
        if let Some(d) = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()) {
            cfg.add_daemon_json(&PathBuf::from(d).join("daemon.json"));
        }
        cfg
    }

    /// Loads `insecure-registries` entries from a `daemon.json` file if present.
    pub fn add_daemon_json(&mut self, path: &Path) {
        if let Ok(bytes) = fs::read(path)
            && let Ok(v) = serde_json::from_slice::<Value>(&bytes)
        {
            for item in v["insecure-registries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                self.add_insecure_host(item);
            }
        }
    }

    /// Marks `host` (`registry.lan:5000` or `http://registry.lan:5000/`) as insecure-allowed.
    pub fn add_insecure_host(&mut self, host: &str) {
        let lower = host.trim().to_ascii_lowercase();
        let bare = lower
            .strip_prefix("http://")
            .or_else(|| lower.strip_prefix("https://"))
            .unwrap_or(&lower)
            .trim_end_matches('/');
        if let Some(canon) = canonical_host(bare)
            && !is_docker_hub(&canon)
        {
            self.insecure_hosts.insert(canon);
        }
    }

    /// Adds PEM-encoded root CA certificate(s) scoped to `host` (`host[:port]` or bare `host`).
    pub fn add_host_ca_pem_bytes(&mut self, host: &str, pem: &[u8]) -> Result<(), Error> {
        let lower = host.trim().to_ascii_lowercase();
        let bare = lower
            .strip_prefix("http://")
            .or_else(|| lower.strip_prefix("https://"))
            .unwrap_or(&lower)
            .trim_end_matches('/');
        let canon = canonical_host(bare).ok_or_else(|| {
            Error::Refused(format!("invalid registry host for custom CA: {host:?}"))
        })?;
        let mut certs = Vec::new();
        for item in CertificateDer::pem_slice_iter(pem) {
            let cert = item.map_err(|e| {
                Error::Refused(format!("invalid PEM certificate for registry {canon}: {e}"))
            })?;
            certs.push(cert);
        }
        if certs.is_empty() {
            return Err(Error::Refused(format!(
                "no PEM certificates found for registry {canon}"
            )));
        }
        self.host_roots.entry(canon).or_default().extend(certs);
        Ok(())
    }

    /// Loads PEM-encoded root CA certificate(s) from `path`, scoped to `host`.
    pub fn add_host_ca_pem_file(&mut self, host: &str, path: &Path) -> Result<(), Error> {
        let pem = fs::read(path).map_err(|e| {
            Error::Io(io::Error::new(
                e.kind(),
                format!("read custom CA {}: {e}", path.display()),
            ))
        })?;
        self.add_host_ca_pem_bytes(host, &pem)
    }

    /// Whether a per-host custom CA is configured for `host` (matching `host:port` or bare `host`).
    pub fn has_host_ca(&self, host: &str) -> bool {
        let Some(canon) = canonical_host(host) else {
            return false;
        };
        if self.host_roots.contains_key(&canon) {
            return true;
        }
        let bare = host_without_port(&canon);
        bare != canon && self.host_roots.contains_key(bare)
    }

    /// Whether `host` may be contacted over unverified HTTPS or plain HTTP.
    pub fn is_insecure(&self, host: &str) -> bool {
        if is_docker_hub(host) {
            return false;
        }
        let Some(canon) = canonical_host(host) else {
            return false;
        };
        let default_insecure = !self.strict_tls
            && !self.has_host_ca(&canon)
            && is_default_insecure_host(&canon);
        self.allow_insecure || default_insecure || self.insecure_hosts.contains(&canon)
    }
}

fn guarded_certs(
    load: impl FnOnce() -> Vec<CertificateDer<'static>> + UnwindSafe,
) -> Vec<CertificateDer<'static>> {
    panic::catch_unwind(load).unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn macos_distrusted_roots() -> Vec<CertificateDer<'static>> {
    use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
    let mut seen: Vec<(Vec<u8>, bool)> = Vec::new();
    for domain in [Domain::User, Domain::Admin] {
        let ts = TrustSettings::new(domain);
        let Ok(iter) = ts.iter() else { continue };
        for cert in iter {
            let der = cert.to_der();
            if seen.iter().any(|(d, _)| *d == der) {
                continue;
            }
            let denied = matches!(
                ts.tls_trust_settings_for_certificate(&cert),
                Ok(Some(TrustSettingsForCertificate::Deny))
            );
            seen.push((der, denied));
        }
    }
    seen.into_iter()
        .filter(|(_, denied)| *denied)
        .map(|(der, _)| CertificateDer::from(der))
        .collect()
}

#[cfg(not(target_os = "macos"))]
fn macos_distrusted_roots() -> Vec<CertificateDer<'static>> {
    Vec::new()
}

fn trusted_roots() -> &'static Arc<[CertificateDer<'static>]> {
    static ROOTS: OnceLock<Arc<[CertificateDer<'static>]>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let bundled = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
        if std::env::var("KIRI_TLS_ROOTS").as_deref() == Ok("webpki") {
            return bundled.to_vec().into();
        }
        let mut roots = guarded_certs(|| rustls_native_certs::load_native_certs().certs);
        roots.extend(bundled.iter().cloned());
        let distrusted = guarded_certs(macos_distrusted_roots);
        if !distrusted.is_empty() {
            roots.retain(|c| !distrusted.contains(c));
        }
        roots.into()
    })
}

fn build_tls_config(roots: &[CertificateDer<'static>]) -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(
            roots
                .iter()
                .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
                .collect::<Vec<_>>(),
        )))
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

fn build_unverified_tls_config() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .disable_verification(true)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

// ---- 3. Happy Eyeballs (RFC 8305) TCP transport for ureq ----

fn interleave_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else {
        return Vec::new();
    };
    let (mut lead, mut other): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.iter().partition(|a| a.is_ipv6() == first.is_ipv6());
    lead.reverse();
    other.reverse();
    let mut out = Vec::with_capacity(addrs.len());
    while !lead.is_empty() || !other.is_empty() {
        out.extend(lead.pop());
        out.extend(other.pop());
    }
    out
}

fn race_connect(
    addrs: &[SocketAddr],
    delay: Duration,
    budget: Option<Duration>,
    no_delay: bool,
) -> io::Result<TcpStream> {
    let order = interleave_addrs(addrs);
    if order.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses to connect to",
        ));
    }
    let start = Instant::now();
    let end = budget.map(|b| start + b);
    let (tx, rx) = mpsc::channel::<io::Result<TcpStream>>();
    let mut next = 0usize;
    let mut running = 0usize;
    let mut next_start = start;
    let mut last_err: Option<io::Error> = None;

    loop {
        let now = Instant::now();
        if end.is_some_and(|e| now >= e) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
        }
        if next < order.len() && (running == 0 || now >= next_start) {
            let addr = order[next];
            let limit = end.map_or(ATTEMPT_TIMEOUT, |e| (e - now).min(ATTEMPT_TIMEOUT));
            let tx_one = tx.clone();
            let spawned = std::thread::Builder::new()
                .name("forge-connect".into())
                .spawn(move || {
                    let res = TcpStream::connect_timeout(&addr, limit).and_then(|s| {
                        if no_delay {
                            s.set_nodelay(true)?;
                        }
                        Ok(s)
                    });
                    let _ = tx_one.send(res);
                });
            next += 1;
            next_start = now + delay;
            match spawned {
                Ok(_) => running += 1,
                Err(e) => last_err = Some(e),
            }
            continue;
        }
        if running == 0 {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused")
            }));
        }
        let wake = if next < order.len() {
            Some(next_start)
        } else {
            end
        };
        let got = match wake {
            Some(w) => rx.recv_timeout(w.saturating_duration_since(now)),
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        match got {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                running -= 1;
                last_err = Some(e);
                next_start = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("connect channel disconnected"));
            }
        }
    }
}

#[derive(Debug)]
struct HappyConnector {
    stall: Duration,
}

impl<In: Transport> Connector<In> for HappyConnector {
    type Out = Either<In, TcpTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if chained.is_some() {
            return Ok(chained.map(Either::A));
        }
        let config = details.config;
        let budget = details.timeout.not_zero().map(|t| *t);
        let stream = race_connect(&details.addrs, ATTEMPT_DELAY, budget, config.no_delay())
            .map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    ureq::Error::Timeout(ureq::Timeout::Connect)
                } else {
                    ureq::Error::Io(e)
                }
            })?;
        let transport = TcpTransport {
            stream: Arc::new(stream),
            buffers: LazyBuffers::new(config.input_buffer_size(), config.output_buffer_size()),
            timeout_read: None,
            timeout_write: None,
            stall: self.stall,
        };
        (details.register_shutdown)(Arc::downgrade(&transport.stream) as Weak<dyn ShutdownHandle>)?;
        Ok(Some(Either::B(transport)))
    }
}

struct TcpTransport {
    stream: Arc<TcpStream>,
    buffers: LazyBuffers,
    timeout_read: Option<Duration>,
    timeout_write: Option<Duration>,
    stall: Duration,
}

impl fmt::Debug for TcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpTransport")
            .field("peer", &self.stream.peer_addr().ok())
            .finish()
    }
}

fn remaining_timeout(timeout: NextTimeout) -> Result<Option<Duration>, ureq::Error> {
    if !timeout.after.is_not_happening() && timeout.after.is_zero() {
        return Err(ureq::Error::Timeout(timeout.reason));
    }
    Ok(timeout.not_zero().map(|t| *t))
}

fn resolve_socket_timeout(
    timeout: NextTimeout,
    stall: Duration,
    stall_reason: ureq::Timeout,
) -> Result<(Duration, ureq::Timeout), ureq::Error> {
    match remaining_timeout(timeout)? {
        Some(limit) if limit <= stall => Ok((limit, timeout.reason)),
        _ => Ok((stall, stall_reason)),
    }
}

fn map_sock_err(e: io::Error, reason: ureq::Timeout) -> ureq::Error {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ureq::Error::Timeout(reason),
        _ => ureq::Error::Io(e),
    }
}

impl Transport for TcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let timeout = timeout.for_write();
        let (limit_dur, reason) = resolve_socket_timeout(timeout, self.stall, ureq::Timeout::PerWrite)?;
        let limit = Some(limit_dur);
        if limit != self.timeout_write {
            self.stream.set_write_timeout(limit)?;
            self.timeout_write = limit;
        }
        let output = &self.buffers.output()[..amount];
        (&*self.stream)
            .write_all(output)
            .map_err(|e| map_sock_err(e, reason))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = timeout.for_read();
        let (limit_dur, reason) = resolve_socket_timeout(timeout, self.stall, ureq::Timeout::PerRead)?;
        let limit = Some(limit_dur);
        if limit != self.timeout_read {
            self.stream.set_read_timeout(limit)?;
            self.timeout_read = limit;
        }
        let started = Instant::now();
        let input = self.buffers.input_append_buf();
        let amount = loop {
            match (&*self.stream).read(input) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if let Some(lim) = limit {
                        let left = lim.saturating_sub(started.elapsed());
                        if left.is_zero() {
                            return Err(ureq::Error::Timeout(reason));
                        }
                        self.stream.set_read_timeout(Some(left))?;
                        self.timeout_read = Some(left);
                    }
                }
                res => break res.map_err(|e| map_sock_err(e, reason))?,
            }
        };
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        let s = &*self.stream;
        if s.set_nonblocking(true).is_err() {
            return false;
        }
        let open = matches!(
            (&*self.stream).read(&mut [0]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock
        );
        open && s.set_nonblocking(false).is_ok()
    }
}

fn make_agent(tls: ureq::tls::TlsConfig) -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .max_idle_age(Duration::from_secs(90))
        .max_idle_connections(32)
        .max_idle_connections_per_host(PARALLEL_LAYERS * 2)
        .user_agent(concat!("kiri-forge/", env!("CARGO_PKG_VERSION")))
        .max_redirects(0)
        .tls_config(tls)
        .build();
    let chain = ()
        .chain(ConnectProxyConnector::default())
        .chain(HappyConnector {
            stall: STALL_TIMEOUT,
        })
        .chain(RustlsConnector::default());
    ureq::Agent::with_parts(
        cfg,
        chain,
        ureq::unversioned::resolver::DefaultResolver::default(),
    )
}

pub(crate) fn shared_verified_agent() -> ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT
        .get_or_init(|| make_agent(build_tls_config(trusted_roots())))
        .clone()
}

fn shared_insecure_agent() -> ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT
        .get_or_init(|| make_agent(build_unverified_tls_config()))
        .clone()
}

// ---- 4. Docker config.json & credential helper authentication ----

/// Registry credentials resolved from `config.json` or `docker-credential-<helper>`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub identity_token: String,
    pub registry_token: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("has_password", &!self.password.is_empty())
            .field("has_identity_token", &!self.identity_token.is_empty())
            .field("has_registry_token", &!self.registry_token.is_empty())
            .finish()
    }
}

impl Credentials {
    fn is_empty(&self) -> bool {
        self.username.is_empty()
            && self.password.is_empty()
            && self.identity_token.is_empty()
            && self.registry_token.is_empty()
    }

    fn basic_header(&self) -> Option<String> {
        ((!self.username.is_empty() && self.identity_token.is_empty())
            || !self.password.is_empty())
        .then(|| {
            format!(
                "Basic {}",
                b64::encode(format!("{}:{}", self.username, self.password).as_bytes())
            )
        })
    }

    fn basic_or_token_header(&self) -> Option<String> {
        if let Some(h) = self.basic_header() {
            return Some(h);
        }
        (!self.identity_token.is_empty()).then(|| {
            let user = if self.username.is_empty() {
                "<token>"
            } else {
                self.username.as_str()
            };
            format!(
                "Basic {}",
                b64::encode(format!("{user}:{}", self.identity_token).as_bytes())
            )
        })
    }

    fn fingerprint(&self) -> String {
        if self.is_empty() {
            return "-".into();
        }
        Digest::of(
            format!(
                "{}\0{}\0{}\0{}",
                self.username, self.password, self.identity_token, self.registry_token
            )
            .as_bytes(),
        )
        .to_string()
    }
}

fn decode_b64_flexible(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut s: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            o => o,
        })
        .collect();
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    b64::decode(&s)
}

/// Normalizes a server key from `~/.docker/config.json` (`auths` / `credHelpers`).
pub fn server_auth_key(server: &str) -> String {
    let s = server.trim().to_ascii_lowercase();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(&s);
    let host = s.split('/').next().unwrap_or_default();
    if host.is_empty() || is_docker_hub(host) {
        DOCKER_HUB_AUTH_KEY.to_owned()
    } else {
        canonical_host(host).unwrap_or_else(|| host.to_owned())
    }
}

fn default_docker_config_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(d));
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".docker"))
}

fn valid_helper_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn push_unique_dir(out: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dir.as_os_str().is_empty() && !out.contains(&dir) {
        out.push(dir);
    }
}

fn credential_helper_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(p) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&p) {
            push_unique_dir(&mut dirs, d);
        }
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from) {
        for rel in [
            ".docker/bin",
            ".docker/cli-plugins",
            ".kiri/bin",
            ".local/bin",
            "bin",
            ".orbstack/bin",
            ".rd/bin",
            "google-cloud-sdk/bin",
            ".nix-profile/bin",
        ] {
            push_unique_dir(&mut dirs, h.join(rel));
        }
    }
    for sys in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/Applications/Docker.app/Contents/Resources/bin",
        "/Applications/OrbStack.app/Contents/MacOS/xbin",
        "/opt/homebrew/share/google-cloud-sdk/bin",
        "/usr/local/share/google-cloud-sdk/bin",
        "/nix/var/nix/profiles/default/bin",
        "/run/current-system/sw/bin",
    ] {
        push_unique_dir(&mut dirs, PathBuf::from(sys));
    }
    #[cfg(target_os = "linux")]
    for sys in [
        "/snap/bin",
        "/mnt/c/Program Files/Docker/Docker/resources/bin",
    ] {
        push_unique_dir(&mut dirs, PathBuf::from(sys));
    }
    dirs
}

fn find_credential_helper_binary_in(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    let bin = format!("docker-credential-{name}{}", std::env::consts::EXE_SUFFIX);
    if let Some(found) = dirs
        .iter()
        .map(|d| d.join(&bin))
        .find(|p| is_executable_file(p))
    {
        return Some(found);
    }
    #[cfg(target_os = "linux")]
    if !name.ends_with(".exe") {
        let exe_bin = format!("docker-credential-{name}.exe");
        if let Some(found) = dirs
            .iter()
            .map(|d| d.join(&exe_bin))
            .find(|p| is_executable_file(p))
        {
            return Some(found);
        }
    }
    None
}

fn run_credential_helper(
    helper_bin: &Path,
    subcmd: &str,
    stdin_payload: Option<&[u8]>,
    dirs: &[PathBuf],
) -> Option<Vec<u8>> {
    let mut cmd = Command::new(helper_bin);
    cmd.arg(subcmd)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Ok(joined) = std::env::join_paths(dirs) {
        cmd.env("PATH", joined);
    }
    let mut child = cmd.spawn().ok()?;
    if let Some(payload) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(payload);
    }
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(256 << 10).read_to_end(&mut out);
        out
    });
    let deadline = Instant::now() + HELPER_TIMEOUT;
    let status = loop {
        match child.try_wait().ok()? {
            Some(s) => break s,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    };
    let out = reader.join().ok()?;
    status.success().then_some(out)
}

fn query_credential_helper_in(
    helper_bin: &Path,
    server_arg: &str,
    dirs: &[PathBuf],
) -> Option<Credentials> {
    let out = run_credential_helper(helper_bin, "get", Some(server_arg.as_bytes()), dirs)?;
    let v: Value = serde_json::from_slice(&out).ok()?;
    let username = obj_str_ci(&v, "Username").unwrap_or_default().to_owned();
    let secret = obj_str_ci(&v, "Secret")
        .filter(|s| !s.is_empty())?
        .to_owned();
    if username == "<token>" || server_arg.ends_with("/refresh-token") {
        Some(Credentials {
            username: if username == "<token>" {
                String::new()
            } else {
                username
            },
            identity_token: secret,
            ..Credentials::default()
        })
    } else if username.is_empty() {
        Some(Credentials {
            identity_token: secret,
            ..Credentials::default()
        })
    } else {
        Some(Credentials {
            username,
            password: secret,
            ..Credentials::default()
        })
    }
}

fn list_credential_helper_servers(helper_bin: &Path, dirs: &[PathBuf]) -> Option<Vec<String>> {
    let out = run_credential_helper(helper_bin, "list", None, dirs)?;
    let v: Value = serde_json::from_slice(&out).ok()?;
    Some(v.as_object()?.keys().cloned().collect())
}

fn wildcard_cred_helper_suffix_len(pattern_key: &str, want_key: &str) -> Option<usize> {
    let s = pattern_key.trim().to_ascii_lowercase();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(&s);
    let host = s.split('/').next().unwrap_or_default();
    let suffix = host.strip_prefix("*.")?;
    if suffix.is_empty() {
        return None;
    }
    let dot_suffix = format!(".{suffix}");
    (want_key.len() > dot_suffix.len() && want_key.ends_with(&dot_suffix))
        .then_some(dot_suffix.len())
}

fn is_wildcard_server_key(key: &str) -> bool {
    let s = key.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    s.starts_with("*.")
}

fn push_unique_str(out: &mut Vec<String>, s: impl Into<String>) {
    let s = s.into();
    if !s.is_empty() && !out.contains(&s) {
        out.push(s);
    }
}

type HelperListMemo = Mutex<HashMap<PathBuf, Option<Vec<String>>>>;

fn probe_helper_for_registry(
    bin: &Path,
    want_key: &str,
    raw_keys: &[&str],
    prefer_http: bool,
    dirs: &[PathBuf],
    list_memo: Option<&HelperListMemo>,
) -> Option<Credentials> {
    let mut primary = Vec::new();
    for rk in raw_keys {
        if !is_wildcard_server_key(rk) {
            push_unique_str(&mut primary, *rk);
        }
    }
    push_unique_str(&mut primary, want_key);
    if want_key == DOCKER_HUB_AUTH_KEY {
        push_unique_str(&mut primary, "https://index.docker.io/v1/access-token");
        push_unique_str(&mut primary, "https://index.docker.io/v1/refresh-token");
    } else {
        push_unique_str(&mut primary, format!("https://{want_key}"));
        if prefer_http {
            push_unique_str(&mut primary, format!("http://{want_key}"));
        }
    }

    let mut probed = BTreeSet::new();
    for key in &primary {
        probed.insert(key.clone());
        if let Some(c) = query_credential_helper_in(bin, key, dirs) {
            return Some(c);
        }
    }

    let listed = match list_memo {
        Some(memo) => {
            let cached = memo
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(bin)
                .cloned();
            match cached {
                Some(v) => v,
                None => {
                    let loaded = list_credential_helper_servers(bin, dirs);
                    memo.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(bin.to_path_buf(), loaded.clone());
                    loaded
                }
            }
        }
        None => list_credential_helper_servers(bin, dirs),
    };

    if let Some(keys) = &listed {
        for k in keys {
            if server_auth_key(k) == want_key
                && probed.insert(k.clone())
                && let Some(c) = query_credential_helper_in(bin, k, dirs)
            {
                return Some(c);
            }
        }
        if !keys.is_empty() {
            return None;
        }
    }

    // Dynamic or non-listing helpers (`ecr-login`, `gcloud`, custom scripts):
    // probe remaining standard URL variants.
    let mut secondary = Vec::new();
    if want_key == DOCKER_HUB_AUTH_KEY {
        for cand in [
            "https://index.docker.io/v1",
            "https://index.docker.io",
            "index.docker.io",
            "https://registry-1.docker.io",
            "registry-1.docker.io",
            "https://docker.io",
            "docker.io",
        ] {
            push_unique_str(&mut secondary, cand);
        }
    } else {
        push_unique_str(&mut secondary, format!("https://{want_key}/"));
        push_unique_str(&mut secondary, format!("https://{want_key}/v2/"));
        push_unique_str(&mut secondary, format!("https://{want_key}/v1/"));
        if prefer_http {
            push_unique_str(&mut secondary, format!("http://{want_key}/"));
            push_unique_str(&mut secondary, format!("http://{want_key}/v2/"));
            push_unique_str(&mut secondary, format!("http://{want_key}/v1/"));
        }
    }
    for key in secondary {
        if probed.insert(key.clone())
            && let Some(c) = query_credential_helper_in(bin, &key, dirs)
        {
            return Some(c);
        }
    }
    None
}

fn obj_str_ci<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, val)| val.as_str())
}

fn parse_inline_auth_entry(entry: &Value) -> Option<Credentials> {
    let mut creds = Credentials::default();
    if let Some(tok) = obj_str_ci(entry, "identitytoken").filter(|s| !s.is_empty()) {
        creds.identity_token = tok.to_owned();
    }
    if let Some(rtok) = obj_str_ci(entry, "registrytoken").filter(|s| !s.is_empty()) {
        creds.registry_token = rtok.to_owned();
    }
    if let Some(u) = obj_str_ci(entry, "username").filter(|s| !s.is_empty()) {
        creds.username = u.to_owned();
    }
    if let Some(p) = obj_str_ci(entry, "password").filter(|s| !s.is_empty()) {
        creds.password = p.to_owned();
    }
    if creds.username.is_empty()
        && creds.password.is_empty()
        && let Some(auth_b64) = obj_str_ci(entry, "auth").filter(|s| !s.is_empty())
        && let Some(decoded) = decode_b64_flexible(auth_b64)
        && let Ok(pair) = String::from_utf8(decoded)
        && let Some((u, p)) = pair.split_once(':')
    {
        if u == "<token>" {
            if creds.identity_token.is_empty() {
                creds.identity_token = p.to_owned();
            }
        } else {
            creds.username = u.to_owned();
            creds.password = p.to_owned();
        }
    }
    (!creds.is_empty()).then_some(creds)
}

fn read_docker_config_json(override_config_dir: Option<&Path>) -> Option<Value> {
    let config_dir = override_config_dir
        .map(Path::to_path_buf)
        .or_else(default_docker_config_dir)?;
    let raw = fs::read(config_dir.join("config.json")).ok()?;
    let raw = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    serde_json::from_slice(raw).ok()
}

fn is_safe_custom_header(name: &str, value: &str) -> bool {
    if name.is_empty()
        || name.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(
                    b,
                    b':' | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
        || value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || (b.is_ascii_control() && b != b'\t'))
    {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
    )
}

fn load_registry_http_headers(override_config_dir: Option<&Path>) -> Vec<(String, String)> {
    let Some(cfg) = read_docker_config_json(override_config_dir) else {
        return Vec::new();
    };
    let Some(map) = cfg
        .get("HttpHeaders")
        .or_else(|| cfg.get("httpHeaders"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    map.iter()
        .filter_map(|(k, v)| {
            let val = v.as_str()?;
            is_safe_custom_header(k, val).then(|| (k.clone(), val.to_owned()))
        })
        .collect()
}

fn load_registry_credentials_inner(
    registry: &str,
    override_config_dir: Option<&Path>,
    allow_helpers: bool,
    prefer_http: bool,
    list_memo: Option<&HelperListMemo>,
) -> Option<Credentials> {
    let cfg = read_docker_config_json(override_config_dir)?;
    let want_key = server_auth_key(registry);
    let auth_raw_keys: Vec<&str> = cfg["auths"]
        .as_object()
        .map(|m| {
            m.keys()
                .filter(|k| server_auth_key(k) == want_key)
                .map(String::as_str)
                .collect()
        })
        .unwrap_or_default();

    if allow_helpers {
        let mut search_dirs = Vec::new();
        if let Some(d) = override_config_dir
            .map(Path::to_path_buf)
            .or_else(default_docker_config_dir)
        {
            push_unique_dir(&mut search_dirs, d.join("bin"));
        }
        for d in credential_helper_search_dirs() {
            push_unique_dir(&mut search_dirs, d);
        }

        // 1. Per-registry `credHelpers` (exact host match first, then longest `*.domain` wildcard)
        if let Some(helpers) = cfg["credHelpers"].as_object() {
            let matched = helpers
                .iter()
                .find(|(k, _)| server_auth_key(k) == want_key)
                .or_else(|| {
                    helpers
                        .iter()
                        .filter_map(|pair| {
                            wildcard_cred_helper_suffix_len(pair.0, &want_key).map(|len| (pair, len))
                        })
                        .max_by_key(|(_, len)| *len)
                        .map(|(pair, _)| pair)
                });
            if let Some((raw_srv, helper_val)) = matched
                && let Some(helper_name) = helper_val.as_str().filter(|n| valid_helper_name(n))
                && let Some(bin) = find_credential_helper_binary_in(helper_name, &search_dirs)
            {
                let mut raws = vec![raw_srv.as_str()];
                raws.extend_from_slice(&auth_raw_keys);
                if let Some(c) = probe_helper_for_registry(
                    &bin,
                    &want_key,
                    &raws,
                    prefer_http,
                    &search_dirs,
                    list_memo,
                ) {
                    return Some(c);
                }
            }
        }

        // 2. Global `credsStore`
        if let Some(store_name) = cfg["credsStore"].as_str().filter(|n| valid_helper_name(n))
            && let Some(bin) = find_credential_helper_binary_in(store_name, &search_dirs)
            && let Some(c) = probe_helper_for_registry(
                &bin,
                &want_key,
                &auth_raw_keys,
                prefer_http,
                &search_dirs,
                list_memo,
            )
        {
            return Some(c);
        }
    }

    // 3. Inline `auths` entry
    cfg["auths"]
        .as_object()?
        .iter()
        .filter(|(k, _)| server_auth_key(k) == want_key)
        .find_map(|(_, v)| parse_inline_auth_entry(v))
}

/// Resolves registry credentials for `registry` (`docker.io`, `ghcr.io`, `127.0.0.1:5000`)
/// from `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`.
pub fn load_registry_credentials(
    registry: &str,
    override_config_dir: Option<&Path>,
) -> Option<Credentials> {
    let prefer_http = !is_docker_hub(registry) && is_default_insecure_host(registry);
    load_registry_credentials_inner(registry, override_config_dir, true, prefer_http, None)
}

// ---- 5. WWW-Authenticate challenge parser & token cache ----

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthChallenge {
    Basic,
    Bearer {
        realm: String,
        service: String,
        scope: Option<String>,
    },
}

fn split_auth_challenges(header: &str) -> Vec<&str> {
    let bytes = header.as_bytes();
    let mut slices = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = true;
            i += 1;
            continue;
        }
        if b == b',' {
            let after = header[i + 1..].trim_start();
            let tok_end = after
                .find(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | '='))
                .unwrap_or(after.len());
            let is_param = tok_end > 0 && after[tok_end..].trim_start().starts_with('=');
            if !after.is_empty() && !is_param {
                let piece = header[start..i].trim();
                if !piece.is_empty() {
                    slices.push(piece);
                }
                start = header.len() - after.len();
            }
        }
        i += 1;
    }
    let tail = header[start..].trim();
    if !tail.is_empty() {
        slices.push(tail);
    }
    slices
}

fn parse_single_www_challenge(challenge: &str) -> Option<AuthChallenge> {
    let trimmed = challenge.trim();
    if trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("basic"))
        && trimmed
            .as_bytes()
            .get(5)
            .is_none_or(u8::is_ascii_whitespace)
    {
        return Some(AuthChallenge::Basic);
    }
    let rest = trimmed
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("bearer"))
        .and_then(|_| {
            let after = &trimmed[6..];
            after
                .starts_with(char::is_whitespace)
                .then(|| after.trim_start())
        })?;

    let mut params = HashMap::new();
    let mut s = rest;
    while let Some(eq) = s.find('=') {
        let key = s[..eq]
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        let after = s[eq + 1..].trim_start();
        let (val, next) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.char_indices();
            let mut end_idx = quoted.len();
            while let Some((idx, ch)) = chars.next() {
                if ch == '\\' {
                    if let Some((_, escaped)) = chars.next() {
                        value.push(escaped);
                    }
                } else if ch == '"' {
                    end_idx = idx + 1;
                    break;
                } else {
                    value.push(ch);
                }
            }
            (value, &quoted[end_idx..])
        } else {
            match after.find(',') {
                Some(end) => (after[..end].trim().to_owned(), &after[end + 1..]),
                None => (after.trim().to_owned(), ""),
            }
        };
        if !key.is_empty() {
            params.insert(key, val);
        }
        s = next;
    }

    let realm = params.remove("realm").filter(|r| !r.is_empty())?;
    let service = params.remove("service").unwrap_or_default();
    let scope = params.remove("scope").filter(|sc| !sc.is_empty());
    Some(AuthChallenge::Bearer {
        realm,
        service,
        scope,
    })
}

/// Parses one or more `WWW-Authenticate` header values (multiple headers and/or
/// multiple comma-separated RFC 7235 challenges per header), preferring `Bearer`
/// over `Basic`.
fn parse_www_authenticate_headers<'a>(
    headers: impl IntoIterator<Item = &'a str>,
) -> Option<AuthChallenge> {
    let mut fallback_basic: Option<AuthChallenge> = None;
    for raw in headers {
        for slice in split_auth_challenges(raw) {
            match parse_single_www_challenge(slice) {
                Some(b @ AuthChallenge::Bearer { .. }) => return Some(b),
                Some(AuthChallenge::Basic) if fallback_basic.is_none() => {
                    fallback_basic = Some(AuthChallenge::Basic);
                }
                _ => {}
            }
        }
    }
    fallback_basic
}

/// Parses a single `WWW-Authenticate` header (`Bearer realm="...",service="...",scope="..."`
/// or `Basic ...`, case-insensitive).
#[cfg_attr(not(test), allow(dead_code))]
fn parse_www_authenticate(header: &str) -> Option<AuthChallenge> {
    parse_www_authenticate_headers([header])
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TokenCacheKey {
    realm: String,
    service: String,
    scope: String,
    who: String,
}

fn canonical_repo_scope(repository: &str, actions: &str) -> String {
    let mut set = BTreeSet::new();
    for a in actions.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        set.insert(a);
    }
    let joined: Vec<&str> = set.into_iter().collect();
    format!("repository:{repository}:{}", joined.join(","))
}

/// Process-wide Bearer token cache keyed by `(realm, service, scope, credentials)`.
static TOKEN_CACHE: LazyLock<Mutex<HashMap<TokenCacheKey, (String, Instant)>>> =
    LazyLock::new(Default::default);

type HostScopeKey = (String, bool);
type RealmCacheMap = HashMap<HostScopeKey, (String, String)>;
type SchemeCacheMap = HashMap<HostScopeKey, (&'static str, Instant)>;

/// Remembered `(realm, service)` per `(registry api_host, is_insecure)`.
static REALM_CACHE: LazyLock<Mutex<RealmCacheMap>> = LazyLock::new(Default::default);

/// Remembered HTTP Basic auth `(api_host, is_insecure)` pairs.
static BASIC_AUTH_HOSTS: LazyLock<Mutex<BTreeSet<HostScopeKey>>> = LazyLock::new(Default::default);

/// Remembered HTTP vs HTTPS scheme per `(api_host, is_insecure)`.
static SCHEME_CACHE: LazyLock<Mutex<SchemeCacheMap>> = LazyLock::new(Default::default);

#[derive(Deserialize)]
struct TokenReply {
    token: Option<String>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

fn effective_token_ttl(raw_secs: Option<u64>) -> Duration {
    let secs = raw_secs.filter(|&s| s > 0).unwrap_or(60);
    let capped = Duration::from_secs(secs).min(MAX_TOKEN_TTL);
    capped - capped / 10
}

// ---- 6. URL & redirect helpers ----

fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

fn is_http(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
}

fn has_uri_scheme(s: &str) -> bool {
    s.find("://").is_some_and(|i| {
        let scheme = &s[..i];
        scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    })
}

/// Resolves relative `location` against `from` per RFC 3986.
pub fn resolve_location(from: &str, location: &str) -> String {
    if has_uri_scheme(location) {
        return location.to_owned();
    }
    let base_no_query = from.split(['?', '#']).next().unwrap_or(from);
    let scheme_end = base_no_query.find("://").map_or(0, |i| i + 3);
    let scheme = &base_no_query[..scheme_end];
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}{rest}");
    }
    let origin_end = base_no_query[scheme_end..]
        .find('/')
        .map_or(base_no_query.len(), |i| scheme_end + i);
    let origin = &base_no_query[..origin_end];
    if location.starts_with('/') {
        format!("{origin}{location}")
    } else if location.starts_with('?') {
        format!("{base_no_query}{location}")
    } else {
        match base_no_query.rfind('/').filter(|&i| i >= origin.len()) {
            Some(i) => format!("{}{location}", &base_no_query[..=i]),
            None => format!("{origin}/{location}"),
        }
    }
}

fn url_host(url: &str) -> Option<String> {
    url.parse::<ureq::http::Uri>().ok()?.authority().map(|a| {
        a.as_str()
            .rsplit('@')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    })
}

fn origin_of(url: &str) -> Option<(bool, String, u16)> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    let https = match uri.scheme_str()?.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let host = uri.host()?;
    let canon = canonical_host(host).unwrap_or_else(|| host.to_ascii_lowercase());
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    Some((https, canon, port))
}

fn is_same_or_upgraded_origin(final_url: &str, initial_url: &str) -> bool {
    let (Some(f), Some(b)) = (origin_of(final_url), origin_of(initial_url)) else {
        return false;
    };
    f == b || (!b.0 && f.0 && f.1 == b.1 && (f.2 == b.2 || (b.2 == 80 && f.2 == 443)))
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

#[derive(Clone)]
struct FinalUrl(String);

fn response_final_url(resp: &ureq::http::Response<ureq::Body>) -> Option<String> {
    use ureq::ResponseExt;
    resp.extensions()
        .get::<FinalUrl>()
        .map(|u| u.0.clone())
        .or_else(|| Some(resp.get_uri().to_string()))
}

fn drain_body(mut resp: ureq::http::Response<ureq::Body>) {
    let _ = resp.body_mut().with_config().limit(64 << 10).read_to_vec();
}

fn is_stale_connection(e: &ureq::Error) -> bool {
    matches!(
        e,
        ureq::Error::Io(ioe)
            if matches!(
                ioe.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            )
    )
}

fn is_transient_dns_error(e: &ureq::Error) -> bool {
    let ureq::Error::Io(ioe) = e else {
        return false;
    };
    let msg = ioe.to_string();
    msg.contains("Try again") || msg.contains("Temporary failure in name resolution")
}

// ---- 7. Strict streaming gzip & multi-frame zstd layer decompressors ----

const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MAGIC: u32 = 0x184D_2A50;

fn is_zstd_magic(head: &[u8]) -> bool {
    match head {
        [a, b, c, d, ..] => {
            let m = u32::from_le_bytes([*a, *b, *c, *d]);
            m == ZSTD_FRAME_MAGIC || (m & 0xFFFF_FFF0) == ZSTD_SKIPPABLE_MAGIC
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressionKind {
    Gzip,
    Zstd,
    Tar,
}

fn detect_layer_compression(media_type: &str, head: &[u8]) -> Result<CompressionKind, Error> {
    let mt = media_type.split(';').next().unwrap_or(media_type).trim();
    if mt.ends_with("+gzip") || mt.ends_with(".tar.gzip") {
        if !head.starts_with(&[0x1f, 0x8b]) {
            return Err(Error::Mismatch(format!(
                "layer with mediaType {mt} does not start with gzip magic"
            )));
        }
        Ok(CompressionKind::Gzip)
    } else if mt.ends_with("+zstd") {
        if !is_zstd_magic(head) {
            return Err(Error::Mismatch(format!(
                "layer with mediaType {mt} does not start with zstd magic"
            )));
        }
        Ok(CompressionKind::Zstd)
    } else if mt.ends_with(".tar") || mt == "application/vnd.docker.image.rootfs.diff.tar" {
        Ok(CompressionKind::Tar)
    } else if head.starts_with(&[0x1f, 0x8b]) {
        Ok(CompressionKind::Gzip)
    } else if is_zstd_magic(head) {
        Ok(CompressionKind::Zstd)
    } else if mt.is_empty() || mt == "application/octet-stream" {
        Ok(CompressionKind::Tar)
    } else {
        Err(Error::Unsupported(format!("layer media type {media_type}")))
    }
}

/// Multi-member gzip decoder that strictly rejects empty streams, truncated
/// members, bad CRC32/ISIZE trailers, and trailing non-gzip bytes after the
/// final gzip member.
pub(crate) struct CheckedGz<R: BufRead> {
    dec: Option<flate2::bufread::GzDecoder<R>>,
    src: Option<R>,
    seen: bool,
}

impl<R: BufRead> CheckedGz<R> {
    pub(crate) fn new(src: R) -> Self {
        CheckedGz {
            dec: Some(flate2::bufread::GzDecoder::new(src)),
            src: None,
            seen: false,
        }
    }
}

impl<R: BufRead> Read for CheckedGz<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(dec) = &mut self.dec {
                match dec.read(buf) {
                    Ok(n) if n > 0 => {
                        self.seen = true;
                        return Ok(n);
                    }
                    Ok(_) => {
                        self.seen = true;
                        self.src = self.dec.take().map(flate2::bufread::GzDecoder::into_inner);
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("corrupt gzip layer stream: {e}"),
                        ));
                    }
                }
            }
            let Some(mut src) = self.src.take() else {
                return Ok(0);
            };
            let rest = src.fill_buf()?;
            if rest.is_empty() {
                if !self.seen {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty gzip layer stream",
                    ));
                }
                return Ok(0);
            }
            if rest.first() != Some(&0x1f) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trailing garbage bytes after gzip layer stream",
                ));
            }
            self.dec = Some(flate2::bufread::GzDecoder::new(src));
        }
    }
}

/// Multi-frame zstd decoder (`ruzstd::decoding::FrameDecoder`) supporting
/// multiple concatenated frames, skippable frames (`0x184D2A50..=0x184D2A5F`),
/// XXH64 frame content checksum verification, and trailing-byte rejection.
pub(crate) struct CheckedZstd<R: BufRead> {
    src: R,
    dec: ruzstd::decoding::FrameDecoder,
    in_frame: bool,
    seen: bool,
}

impl<R: BufRead> CheckedZstd<R> {
    pub(crate) fn new(src: R) -> Self {
        CheckedZstd {
            src,
            dec: ruzstd::decoding::FrameDecoder::new(),
            in_frame: false,
            seen: false,
        }
    }
}

impl<R: BufRead> Read for CheckedZstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use ruzstd::decoding::BlockDecodingStrategy;
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};

        if buf.is_empty() {
            return Ok(0);
        }
        let bad = |e: FrameDecoderError| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt zstd stream: {e}"),
            )
        };
        loop {
            if self.in_frame {
                while self.dec.can_collect() == 0 && !self.dec.is_finished() {
                    self.dec
                        .decode_blocks(&mut self.src, BlockDecodingStrategy::UptoBlocks(1))
                        .map_err(bad)?;
                }
                let n = self.dec.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                self.in_frame = false;
                if let (Some(want), Some(got)) = (
                    self.dec.get_checksum_from_data(),
                    self.dec.get_calculated_checksum(),
                ) && want != got
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "zstd frame content checksum mismatch",
                    ));
                }
                continue;
            }
            if self.src.fill_buf()?.is_empty() {
                if !self.seen {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty zstd layer stream",
                    ));
                }
                return Ok(0);
            }
            self.seen = true;
            match self.dec.init(&mut self.src) {
                Ok(()) => self.in_frame = true,
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skipped = io::copy(
                        &mut (&mut self.src).take(u64::from(length)),
                        &mut io::sink(),
                    )?;
                    if skipped < u64::from(length) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated zstd skippable frame",
                        ));
                    }
                }
                Err(e) => return Err(bad(e)),
            }
        }
    }
}

/// Decompresses an in-memory layer blob (`gzip`, `zstd`, or `tar`) into `out`
/// using the same strict decoders as registry pulls.
pub(crate) fn decompress_blob_slice(
    media_type: &str,
    blob: &[u8],
    out: &mut dyn Write,
) -> Result<(), Error> {
    let head = &blob[..blob.len().min(4)];
    let kind = detect_layer_compression(media_type, head)?;
    let reader = BufReader::with_capacity(256 << 10, blob);
    let mut buf = vec![0u8; 256 << 10];
    match kind {
        CompressionKind::Gzip => {
            copy_large(&mut CheckedGz::new(reader), out, &mut buf).map_err(map_decompress_io)?;
        }
        CompressionKind::Zstd => {
            copy_large(&mut CheckedZstd::new(reader), out, &mut buf).map_err(map_decompress_io)?;
        }
        CompressionKind::Tar => {
            out.write_all(blob)?;
        }
    }
    Ok(())
}

/// `io::copy` with a caller-supplied buffer: same semantics, but a 256 KiB
/// buffer turns thousands of tiny writes into a few large ones.
fn copy_large(mut src: impl Read, out: &mut dyn Write, buf: &mut [u8]) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let n = match src.read(buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        out.write_all(&buf[..n])?;
        total += n as u64;
    }
}

fn map_decompress_io(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::InvalidData {
        Error::Mismatch(e.to_string())
    } else {
        Error::Io(e)
    }
}

/// Streams a compressed (or plain tar) layer from `raw_reader` into `out`,
/// verifying:
/// 1. Exact compressed byte count == `layer.size`
/// 2. Compressed stream SHA-256 == `layer.digest`
/// 3. Valid gzip/zstd framing with zero trailing garbage bytes
/// 4. Uncompressed tar SHA-256 == `layer.diff_id`
pub(crate) fn stream_verify_and_decompress_layer(
    mut raw_reader: impl Read,
    layer: &LayerBlob,
    out: &mut dyn Write,
) -> Result<(), Error> {
    struct TransportTap<'a, R> {
        inner: R,
        io_err: &'a mut Option<io::Error>,
    }

    impl<R: Read> Read for TransportTap<'_, R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.inner.read(buf) {
                Ok(n) => Ok(n),
                Err(e) => {
                    if e.kind() != io::ErrorKind::Interrupted && self.io_err.is_none() {
                        *self.io_err = Some(io::Error::new(e.kind(), e.to_string()));
                    }
                    Err(e)
                }
            }
        }
    }

    struct CountingHasher<'a, R> {
        inner: R,
        hasher: &'a mut Sha256,
        bytes: &'a mut u64,
        max_bytes: u64,
    }

    impl<R: Read> Read for CountingHasher<'_, R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            if n > 0 {
                *self.bytes = self.bytes.saturating_add(n as u64);
                if *self.bytes > self.max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "compressed layer stream exceeds manifest size",
                    ));
                }
                self.hasher.update(&buf[..n]);
            }
            Ok(n)
        }
    }

    let mut head = [0u8; 4];
    let mut head_len = 0usize;
    while head_len < head.len() {
        match raw_reader.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }

    let kind = detect_layer_compression(&layer.media_type, &head[..head_len])?;
    let mut transport_err: Option<io::Error> = None;

    let mut compressed_hasher = Sha256::new();
    let mut compressed_bytes = 0u64;
    let max_compressed = if layer.size > 0 {
        layer.size
    } else {
        MAX_LAYER_UNPACK_BYTES
    };

    let mut uncompressed_hasher = Sha256::new();
    let mut uncompressed_bytes = 0u64;

    {
        let tap = TransportTap {
            inner: raw_reader,
            io_err: &mut transport_err,
        };
        let chained = io::Cursor::new(head[..head_len].to_vec()).chain(tap);
        let counted = CountingHasher {
            inner: chained,
            hasher: &mut compressed_hasher,
            bytes: &mut compressed_bytes,
            max_bytes: max_compressed,
        };
        let mut buf_in = BufReader::with_capacity(256 << 10, counted);
        let mut dec: Box<dyn Read + '_> = match kind {
            CompressionKind::Gzip => Box::new(CheckedGz::new(&mut buf_in)),
            CompressionKind::Zstd => Box::new(CheckedZstd::new(&mut buf_in)),
            CompressionKind::Tar => Box::new(&mut buf_in),
        };
        let mut copy_buf = vec![0u8; 256 << 10];
        loop {
            let n = match dec.read(&mut copy_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(dec);
                    drop(buf_in);
                    if let Some(orig) = transport_err.take() {
                        return Err(Error::Io(orig));
                    }
                    return Err(map_decompress_io(e));
                }
            };
            uncompressed_bytes = uncompressed_bytes.saturating_add(n as u64);
            if uncompressed_bytes > MAX_LAYER_UNPACK_BYTES {
                return Err(Error::Refused(format!(
                    "layer {} expands past {MAX_LAYER_UNPACK_BYTES} bytes",
                    layer.digest
                )));
            }
            uncompressed_hasher.update(&copy_buf[..n]);
            out.write_all(&copy_buf[..n])?;
        }
        drop(dec);
        // Ensure zero unread bytes remain on the HTTP stream.
        match buf_in.fill_buf() {
            Ok(rest) if !rest.is_empty() => {
                return Err(Error::Mismatch(format!(
                    "layer {} has trailing unread bytes after stream end",
                    layer.digest
                )));
            }
            Ok(_) => {}
            Err(e) => {
                drop(buf_in);
                if let Some(orig) = transport_err.take() {
                    return Err(Error::Io(orig));
                }
                return Err(map_decompress_io(e));
            }
        }
    }

    if layer.size > 0 && compressed_bytes != layer.size {
        return Err(Error::Mismatch(format!(
            "layer {} byte size mismatch: got {compressed_bytes}, manifest says {}",
            layer.digest, layer.size
        )));
    }
    let got_compressed = Digest::from_hash(&compressed_hasher.finalize());
    if got_compressed != layer.digest {
        return Err(Error::Mismatch(format!(
            "layer compressed digest mismatch: expected {}, got {got_compressed}",
            layer.digest
        )));
    }
    let got_diff_id = Digest::from_hash(&uncompressed_hasher.finalize());
    if got_diff_id != layer.diff_id {
        return Err(Error::Mismatch(format!(
            "layer {} uncompressed diff_id mismatch: config says {}, unpacked to {got_diff_id}",
            layer.digest, layer.diff_id
        )));
    }
    Ok(())
}

// ---- 8. Platform matching ----

fn normalize_arch_variant<'a>(arch: &str, variant: &'a str) -> &'a str {
    match (arch, variant) {
        ("arm64", "" | "8") => "v8",
        ("arm", "" | "7") => "v7",
        ("amd64", "v1") => "",
        (_, v) => v,
    }
}

/// Selects the best matching platform descriptor from an OCI Image Index or
/// Docker Manifest List `manifests` array.
pub(crate) fn select_platform_manifest<'a>(
    manifests: &'a [Value],
    want: &Platform,
) -> Option<&'a Value> {
    let is_attestation = |m: &Value| {
        m["annotations"]["vnd.docker.reference.type"].as_str() == Some("attestation-manifest")
            || m["platform"]["os"].as_str() == Some("unknown")
            || m["platform"]["architecture"].as_str() == Some("unknown")
    };

    // Pass 1: exact (os, arch, raw variant) match when caller gave a variant or manifest has identical variant.
    if let Some(exact) = manifests.iter().find(|m| {
        !is_attestation(m)
            && m["platform"]["os"].as_str() == Some(want.os.as_str())
            && m["platform"]["architecture"].as_str() == Some(want.architecture.as_str())
            && m["platform"]["variant"].as_str().unwrap_or_default() == want.variant
    }) {
        return Some(exact);
    }

    // Pass 2: normalized variant equivalence (e.g. `linux/arm64` <-> `linux/arm64/v8`).
    let want_norm = normalize_arch_variant(&want.architecture, &want.variant);
    manifests.iter().find(|m| {
        if is_attestation(m) {
            return false;
        }
        let p = &m["platform"];
        if p["os"].as_str() != Some(want.os.as_str())
            || p["architecture"].as_str() != Some(want.architecture.as_str())
        {
            return false;
        }
        let got_var = p["variant"].as_str().unwrap_or_default();
        normalize_arch_variant(&want.architecture, got_var) == want_norm
            || (want.variant.is_empty() && !got_var.is_empty())
    })
}

// ---- 9. Disk cache helpers (`<store>/registry-cache/` & `<store>/compressed/`) ----

fn write_atomic_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        crate::standalone::create_private_dir(parent)?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", crate::private::random_hex(6)));
    let tmp = path.with_file_name(tmp_name);
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    drop(f);
    fs::rename(&tmp, path)
}

#[derive(Debug, Serialize, Deserialize)]
struct OriginMeta {
    registry: String,
    repository: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedTagLayer {
    digest: String,
    media_type: String,
    size: u64,
    diff_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedTagResolution {
    root_digest: String,
    manifest_digest: String,
    config_digest: String,
    layers: Vec<CachedTagLayer>,
}

fn tag_cache_path(cache_dir: &Path, rref: &RegistryRef, platform: &Platform) -> PathBuf {
    let tag = rref.tag.as_deref().unwrap_or("");
    let dig = rref.digest.as_ref().map_or("", Digest::as_str);
    let key_str = format!(
        "{}/{}:{tag}@{dig}\n{}/{}/{}",
        rref.registry, rref.repository, platform.os, platform.architecture, platform.variant
    );
    let key_dig = Digest::of(key_str.as_bytes());
    cache_dir.join("tags").join(format!("{}.json", key_dig.hex()))
}

fn save_tag_resolution(
    cache_dir: &Path,
    rref: &RegistryRef,
    platform: &Platform,
    resolved: &ResolvedImage,
) {
    let entry = CachedTagResolution {
        root_digest: resolved.root_digest.to_string(),
        manifest_digest: resolved.manifest_digest.to_string(),
        config_digest: resolved.config_digest.to_string(),
        layers: resolved
            .layers
            .iter()
            .map(|l| CachedTagLayer {
                digest: l.digest.to_string(),
                media_type: l.media_type.clone(),
                size: l.size,
                diff_id: l.diff_id.to_string(),
            })
            .collect(),
    };
    if let Ok(bytes) = serde_json::to_vec(&entry) {
        let _ = write_atomic_file(&tag_cache_path(cache_dir, rref, platform), &bytes);
    }
}

fn load_verified_tag_resolution(
    cache_dir: &Path,
    store: &LocalStore,
    rref: &RegistryRef,
    reference: &str,
    platform: &Platform,
) -> Option<(ResolvedImage, Vec<u8>)> {
    let bytes = fs::read(tag_cache_path(cache_dir, rref, platform)).ok()?;
    let entry: CachedTagResolution = serde_json::from_slice(&bytes).ok()?;
    let root_digest = Digest::parse(&entry.root_digest).ok()?;
    let manifest_digest = Digest::parse(&entry.manifest_digest).ok()?;
    let config_digest = Digest::parse(&entry.config_digest).ok()?;
    let config_bytes = read_verified_cache_blob(cache_dir, &config_digest)?;
    let mut layers = Vec::with_capacity(entry.layers.len());
    for l in &entry.layers {
        let digest = Digest::parse(&l.digest).ok()?;
        let diff_id = Digest::parse(&l.diff_id).ok()?;
        // Only trust cached tag resolution locally when EVERY base layer is intact in `store`.
        store.find_layer(&diff_id).ok().flatten()?;
        layers.push(LayerBlob {
            digest,
            media_type: l.media_type.clone(),
            size: l.size,
            diff_id,
        });
    }
    Some((
        ResolvedImage {
            reference: reference.to_owned(),
            root_digest,
            manifest_digest,
            config_digest,
            layers,
        },
        config_bytes,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompressedLayerMeta {
    compressed_digest: String,
    compressed_size: u64,
    uncompressed_size: u64,
}

fn read_verified_cache_blob(cache_dir: &Path, digest: &Digest) -> Option<Vec<u8>> {
    let p = cache_dir.join("blobs").join(digest.hex());
    let bytes = fs::read(&p).ok()?;
    if &Digest::of(&bytes) == digest {
        Some(bytes)
    } else {
        let _ = fs::remove_file(&p);
        None
    }
}

fn write_cache_blob(cache_dir: &Path, digest: &Digest, bytes: &[u8]) {
    let p = cache_dir.join("blobs").join(digest.hex());
    if !p.is_file() {
        let _ = write_atomic_file(&p, bytes);
    }
}

fn save_origin(cache_dir: &Path, digest: &Digest, rref: &RegistryRef) {
    let p = cache_dir
        .join("origins")
        .join(format!("{}.json", digest.hex()));
    if !p.is_file()
        && let Ok(bytes) = serde_json::to_vec(&OriginMeta {
            registry: rref.registry.clone(),
            repository: rref.repository.clone(),
        })
    {
        let _ = write_atomic_file(&p, &bytes);
    }
}

fn load_origin(cache_dir: &Path, digest: &Digest) -> Option<RegistryRef> {
    let p = cache_dir
        .join("origins")
        .join(format!("{}.json", digest.hex()));
    let bytes = fs::read(p).ok()?;
    let meta: OriginMeta = serde_json::from_slice(&bytes).ok()?;
    Some(RegistryRef {
        registry: meta.registry,
        repository: meta.repository,
        tag: None,
        digest: Some(digest.clone()),
    })
}

/// Compresses a plain-tar layer in `store` with gzip (`zlib-rs`), caching
/// `<store>/compressed/<diff_id.hex()>.tgz` and its compressed digest/size.
pub fn ensure_compressed_layer(
    store: &LocalStore,
    diff_id: &Digest,
    layer_tar_path: &Path,
) -> Result<(Digest, u64, PathBuf), Error> {
    let comp_dir = store.root().join("compressed");
    crate::standalone::create_private_dir(&comp_dir)?;
    let tgz_path = comp_dir.join(format!("{}.tgz", diff_id.hex()));
    let meta_path = comp_dir.join(format!("{}.json", diff_id.hex()));

    if let (Ok(meta_bytes), Ok(tgz_stat)) = (fs::read(&meta_path), fs::metadata(&tgz_path))
        && let Ok(meta) = serde_json::from_slice::<CompressedLayerMeta>(&meta_bytes)
        && let Ok(c_digest) = Digest::parse(&meta.compressed_digest)
        && tgz_stat.len() == meta.compressed_size
    {
        return Ok((c_digest, meta.compressed_size, tgz_path));
    }

    let tmp_tgz = comp_dir.join(format!(
        "{}.{}.tgz.tmp",
        diff_id.hex(),
        crate::private::random_hex(6)
    ));

    struct HashCountWriter<W> {
        inner: W,
        hasher: Sha256,
        bytes: u64,
    }
    impl<W: Write> Write for HashCountWriter<W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.inner.write(buf)?;
            self.hasher.update(&buf[..n]);
            self.bytes += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let res = (|| -> Result<(Digest, u64, u64), Error> {
        let mut src = File::open(layer_tar_path)?;
        let out_file = File::create(&tmp_tgz)?;
        let hcw = HashCountWriter {
            inner: io::BufWriter::with_capacity(256 << 10, out_file),
            hasher: Sha256::new(),
            bytes: 0,
        };
        let mut gz = flate2::write::GzEncoder::new(hcw, flate2::Compression::default());
        let mut uncompressed_size = 0u64;
        let mut buf = vec![0u8; 256 << 10];
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            };
            uncompressed_size += n as u64;
            gz.write_all(&buf[..n])?;
        }
        let mut hcw = gz.finish()?;
        hcw.flush()?;
        let out_file = hcw
            .inner
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        drop(out_file);
        let c_digest = Digest::from_hash(&hcw.hasher.finalize());
        Ok((c_digest, hcw.bytes, uncompressed_size))
    })();

    let (c_digest, c_size, uncompressed_size) = match res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_tgz);
            return Err(e);
        }
    };

    fs::rename(&tmp_tgz, &tgz_path)?;
    let meta = CompressedLayerMeta {
        compressed_digest: c_digest.to_string(),
        compressed_size: c_size,
        uncompressed_size,
    };
    if let Ok(meta_bytes) = serde_json::to_vec(&meta) {
        let _ = write_atomic_file(&meta_path, &meta_bytes);
    }
    Ok((c_digest, c_size, tgz_path))
}

// ---- 10. RegistryClient (Pull, Push, Auth, and Standalone HTTP/HTTPS fetch) ----

#[derive(Clone, Copy)]
enum BodyMethod {
    Post,
    Put,
}

#[derive(Clone, Copy)]
enum RewindBody<'a> {
    Empty,
    Bytes(&'a [u8]),
    File(&'a Path),
}

enum StartUpload {
    Created,
    UploadUrl(String),
}

fn url_encode_component(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn form_urlencoded(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(&url_encode_component(k));
        out.push('=');
        out.push_str(&url_encode_component(v));
    }
    out.into_bytes()
}

/// Result of pushing an image manifest and its blobs to an OCI/Docker v2 registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedImage {
    /// Target reference pushed (`ghcr.io/owner/app:v1`).
    pub reference: String,
    /// Digest of the uploaded OCI manifest (`sha256:...`).
    pub manifest_digest: Digest,
    /// Byte length of the uploaded OCI manifest.
    pub manifest_size: u64,
    /// Digest of the image config JSON (`sha256:...`).
    pub config_digest: Digest,
    /// Number of blobs uploaded (excluding blobs skipped via `HEAD` dedup).
    pub uploaded_blobs: usize,
    /// Number of blobs skipped because the registry already had them.
    pub skipped_blobs: usize,
}

/// A descriptor can be pushed without local bytes if the registry already has it.
#[derive(Debug)]
pub(crate) struct PushLayer {
    pub blob: LayerBlob,
    pub path: Option<PathBuf>,
}

/// A failed registry call as an [`Error`], with the remedy named when the
/// failure is one a flag fixes: a registry that speaks plain HTTP where
/// Forge wanted TLS (rustls reads the HTTP answer as a corrupt record), or a
/// certificate from a CA the system does not trust.
fn net_error(e: impl std::fmt::Display) -> Error {
    let text = e.to_string();
    Error::Io(io::Error::other(match tls_remedy(&text) {
        Some(remedy) => format!("{text} ({remedy})"),
        None => text,
    }))
}

fn tls_remedy(text: &str) -> Option<&'static str> {
    if text.contains("InvalidContentType") {
        Some("the registry answered in plain HTTP, not TLS: if it serves only HTTP, name it with --insecure-registry <host:port>")
    } else if text.contains("UnknownIssuer") {
        Some("its certificate is not signed by a trusted CA: pass --registry-ca <host:port>=<ca.pem>")
    } else {
        None
    }
}

/// The OCI name for a layer media type that Docker's schema 2 names its own
/// way. Pushed base blobs keep their bytes and digest, but they go into an OCI
/// manifest, and a strict registry refuses an OCI manifest listing Docker
/// layer types; BuildKit renames them the same way.
pub(crate) fn oci_layer_media_type(media_type: &str) -> &str {
    match media_type {
        "application/vnd.docker.image.rootfs.diff.tar.gzip" => OCI_LAYER_GZIP,
        "application/vnd.docker.image.rootfs.diff.tar" => "application/vnd.oci.image.layer.v1.tar",
        other => other,
    }
}

pub(crate) fn prepare_push_layer(store: &LocalStore, diff_id: &Digest) -> Result<PushLayer, Error> {
    if let Some(mut blob) = store.original_layer(diff_id) {
        blob.media_type = oci_layer_media_type(&blob.media_type).to_owned();
        return Ok(PushLayer { blob, path: None });
    }
    let layer = store.lookup_layer(diff_id)?
        .ok_or_else(|| Error::NotFound(format!("layer {diff_id}")))?;
    let tar = store.layer_file(&layer)
        .ok_or_else(|| Error::NotFound(format!("layer {diff_id}")))?;
    let (digest, size, path) = ensure_compressed_layer(store, diff_id, &tar)?;
    Ok(PushLayer { blob: LayerBlob { digest, size, diff_id: diff_id.clone(), media_type: OCI_LAYER_GZIP.into() }, path: Some(path) })
}

/// Pure-Rust HTTPS/HTTP OCI Distribution Spec & Docker Registry v2 client.
#[derive(Clone)]
pub struct RegistryClient {
    config: Arc<RegistryConfig>,
    verified_agent: ureq::Agent,
    host_agents: Arc<HashMap<String, ureq::Agent>>,
    insecure_agent: ureq::Agent,
    creds_memo: Arc<Mutex<HashMap<String, Option<Credentials>>>>,
    helper_list_memo: Arc<HelperListMemo>,
    http_headers: Arc<OnceLock<Vec<(String, String)>>>,
}

impl fmt::Debug for RegistryClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryClient")
            .field("config", &self.config)
            .finish()
    }
}

impl Default for RegistryClient {
    fn default() -> Self {
        Self::new(RegistryConfig::from_env())
    }
}

impl RegistryClient {
    /// Creates a new [`RegistryClient`] with `config`.
    pub fn new(config: RegistryConfig) -> Self {
        let verified_agent = if config.extra_roots.is_empty() {
            shared_verified_agent()
        } else {
            let mut roots = trusted_roots().to_vec();
            roots.extend(config.extra_roots.iter().cloned());
            make_agent(build_tls_config(&roots))
        };
        let mut host_agents = HashMap::with_capacity(config.host_roots.len());
        for (host, extra) in &config.host_roots {
            let mut roots = trusted_roots().to_vec();
            roots.extend(config.extra_roots.iter().cloned());
            roots.extend(extra.iter().cloned());
            host_agents.insert(host.clone(), make_agent(build_tls_config(&roots)));
        }
        RegistryClient {
            config: Arc::new(config),
            verified_agent,
            host_agents: Arc::new(host_agents),
            insecure_agent: shared_insecure_agent(),
            creds_memo: Arc::new(Mutex::new(HashMap::new())),
            helper_list_memo: Arc::new(Mutex::new(HashMap::new())),
            http_headers: Arc::new(OnceLock::new()),
        }
    }

    /// Returns a reference to the client's [`RegistryConfig`].
    pub fn config(&self) -> &RegistryConfig {
        &self.config
    }

    /// Whether credentials (`credsStore`, `credHelpers`, or inline `auths`) are configured for `registry`.
    pub fn has_credentials_for(&self, registry: &str) -> bool {
        self.credentials_for(registry).is_some()
    }

    fn custom_http_headers(&self) -> &[(String, String)] {
        self.http_headers
            .get_or_init(|| load_registry_http_headers(self.config.docker_config_dir.as_deref()))
    }

    fn credentials_for(&self, registry: &str) -> Option<Credentials> {
        let key = server_auth_key(registry);
        if let Some(found) = self
            .creds_memo
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return found.clone();
        }
        let prefer_http = !is_docker_hub(registry) && self.config.is_insecure(registry);
        let loaded = load_registry_credentials_inner(
            registry,
            self.config.docker_config_dir.as_deref(),
            !self.config.disable_credential_helpers,
            prefer_http,
            Some(&self.helper_list_memo),
        );
        self.creds_memo
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert(loaded)
            .clone()
    }

    fn host_cache_key(&self, api_host: &str) -> (String, bool) {
        let canon = canonical_host(api_host).unwrap_or_else(|| api_host.to_ascii_lowercase());
        (canon, self.config.is_insecure(api_host))
    }

    fn host_agent_for(&self, host: &str) -> Option<ureq::Agent> {
        let canon = canonical_host(host)?;
        if let Some(a) = self.host_agents.get(&canon) {
            return Some(a.clone());
        }
        let bare = host_without_port(&canon);
        if bare != canon
            && let Some(a) = self.host_agents.get(bare)
        {
            return Some(a.clone());
        }
        None
    }

    fn agent_for_url(&self, url: &str, owner_host: Option<&str>) -> ureq::Agent {
        if is_https(url)
            && let Some(h) = url_host(url)
        {
            if self.config.is_insecure(&h)
                || owner_host.is_some_and(|o| {
                    self.config.is_insecure(o)
                        && !is_docker_hub(&h)
                        && ((is_loopback_host(o) && is_loopback_host(&h))
                            || canonical_host(o) == canonical_host(&h))
                })
            {
                return self.insecure_agent.clone();
            }
            if let Some(a) = self.host_agent_for(&h) {
                return a;
            }
        }
        self.verified_agent.clone()
    }

    /// Determines `https://<api_host>` vs `http://<api_host>` for `api_host`.
    /// Public hosts always use `https`. Loopback hosts probe `http` first
    /// (avoiding TLS ClientHello deadlocks against plain-HTTP local servers)
    /// and fall back to `https` if `http` fails or returns 400; non-loopback
    /// insecure/RFC1918 hosts try `https` first then fall back to `http`.
    fn base_url(&self, api_host: &str) -> String {
        if !self.config.is_insecure(api_host) {
            return format!("https://{api_host}");
        }
        let cache_key = self.host_cache_key(api_host);
        if let Some((scheme, until)) = SCHEME_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
            .copied()
            && Instant::now() < until
        {
            return format!("{scheme}://{api_host}");
        }

        let probe = |url: &str, agent: &ureq::Agent, timeout: Duration| -> Option<u16> {
            let resp = agent
                .get(url)
                .config()
                .timeout_global(Some(timeout))
                .build()
                .call()
                .ok()?;
            let status = resp.status().as_u16();
            drain_body(resp);
            Some(status)
        };

        let scheme = if is_loopback_host(&cache_key.0) {
            match probe(
                &format!("http://{api_host}/v2/"),
                &self.verified_agent,
                Duration::from_secs(3),
            ) {
                Some(status) if status != 400 && !(502..=504).contains(&status) => "http",
                _ => {
                    if probe(
                        &format!("https://{api_host}/v2/"),
                        &self.insecure_agent,
                        Duration::from_secs(3),
                    )
                    .is_some()
                    {
                        "https"
                    } else {
                        "http"
                    }
                }
            }
        } else if probe(
            &format!("https://{api_host}/v2/"),
            &self.insecure_agent,
            Duration::from_secs(3),
        )
        .is_some()
        {
            "https"
        } else if probe(
            &format!("http://{api_host}/v2/"),
            &self.verified_agent,
            Duration::from_secs(3),
        )
        .is_some_and(|st| !(502..=504).contains(&st))
        {
            "http"
        } else {
            "https"
        };

        SCHEME_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cache_key, (scheme, Instant::now() + Duration::from_secs(300)));
        format!("{scheme}://{api_host}")
    }

    fn hop_redirect(
        &self,
        owner_host: &str,
        initial_url: &str,
        current_url: &str,
        location: &str,
        keep_auth: bool,
    ) -> Result<(String, bool), ureq::Error> {
        let loc = location.trim();
        if loc.is_empty() {
            return Err(ureq::Error::Io(io::Error::other(format!(
                "{current_url} redirected without Location header"
            ))));
        }
        let next = resolve_location(current_url, loc);
        if !(is_https(&next) || is_http(&next)) {
            return Err(ureq::Error::Io(io::Error::other(format!(
                "{current_url} redirected to unsupported scheme {next}"
            ))));
        }
        if (is_https(initial_url) || is_https(current_url)) && is_http(&next) {
            let next_ok = url_host(&next).is_some_and(|h| {
                self.config.is_insecure(owner_host)
                    && (self.config.is_insecure(&h)
                        || (is_loopback_host(owner_host) && is_loopback_host(&h)))
            });
            if !next_ok {
                return Err(ureq::Error::Io(io::Error::other(format!(
                    "refusing HTTPS to HTTP downgrade redirect from {current_url} to {next}"
                ))));
            }
        }
        let same_origin = origin_of(&next).is_some() && origin_of(&next) == origin_of(initial_url);
        Ok((next, keep_auth && same_origin))
    }

    #[allow(clippy::too_many_arguments)]
    fn send_body_following(
        &self,
        method: BodyMethod,
        url: &str,
        owner_host: &str,
        auth: Option<&str>,
        send_auth_initial: bool,
        content_type: Option<&str>,
        content_length: Option<u64>,
        body: RewindBody<'_>,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        let initial = url.to_owned();
        let mut current = url.to_owned();
        let mut keep_auth = send_auth_initial;

        let dispatch = |target_url: &str, send_auth: bool| {
            let agent = self.agent_for_url(target_url, Some(owner_host));
            let mut req = match method {
                BodyMethod::Post => agent.post(target_url),
                BodyMethod::Put => agent.put(target_url),
            };
            if let Some(ct) = content_type {
                req = req.header("Content-Type", ct);
            }
            if let Some(len) = content_length {
                req = req.header("Content-Length", &len.to_string());
            }
            if send_auth {
                for (k, v) in self.custom_http_headers() {
                    if !k.eq_ignore_ascii_case("content-type") {
                        req = req.header(k.as_str(), v.as_str());
                    }
                }
            }
            if let Some(a) = auth.filter(|_| send_auth) {
                req = req.header("Authorization", a);
            }
            match body {
                RewindBody::Empty => req.send_empty(),
                RewindBody::Bytes(b) => req.send(b),
                RewindBody::File(path) => {
                    let mut f = File::open(path).map_err(ureq::Error::Io)?;
                    req.send(ureq::SendBody::from_reader(&mut f))
                }
            }
        };

        for hop in 0..=MAX_REDIRECTS {
            let mut resp = match dispatch(&current, keep_auth) {
                Err(e) if hop == 0 && is_stale_connection(&e) => dispatch(&current, keep_auth)?,
                r => r?,
            };
            let status = resp.status().as_u16();
            let loc = matches!(status, 307 | 308)
                .then(|| {
                    resp.headers()
                        .get("location")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                })
                .flatten();
            let Some(location) = loc else {
                resp.extensions_mut().insert(FinalUrl(current));
                return Ok(resp);
            };
            drain_body(resp);
            if hop == MAX_REDIRECTS {
                return Err(ureq::Error::TooManyRedirects);
            }
            (current, keep_auth) =
                self.hop_redirect(owner_host, &initial, &current, &location, keep_auth)?;
        }
        Err(ureq::Error::TooManyRedirects)
    }

    fn send_following(
        &self,
        head: bool,
        url: &str,
        owner_host: &str,
        auth: Option<&str>,
        headers: &[(&str, &str)],
        query: &[(&str, &str)],
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        let initial = url.to_owned();
        let mut current = url.to_owned();
        let mut keep_auth = true;
        for hop in 0..=MAX_REDIRECTS {
            let dispatch = |target_url: &str, send_query: bool| {
                let agent = self.agent_for_url(target_url, Some(owner_host));
                let mut req = if head {
                    agent.head(target_url)
                } else {
                    agent.get(target_url)
                };
                if send_query {
                    for (k, v) in query {
                        req = req.query(*k, *v);
                    }
                }
                for (k, v) in headers {
                    req = req.header(*k, *v);
                }
                if keep_auth {
                    for (k, v) in self.custom_http_headers() {
                        if !headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(k)) {
                            req = req.header(k.as_str(), v.as_str());
                        }
                    }
                }
                if let Some(a) = auth.filter(|_| keep_auth) {
                    req = req.header("Authorization", a);
                }
                req.call()
            };
            let mut resp = {
                let mut attempt = 0u32;
                loop {
                    match dispatch(&current, hop == 0) {
                        Ok(r) => break r,
                        Err(e) if attempt == 0 && hop == 0 && is_stale_connection(&e) => {
                            attempt += 1;
                        }
                        Err(e) if attempt < 3 && is_transient_dns_error(&e) => {
                            attempt += 1;
                            std::thread::sleep(Duration::from_millis(150 * u64::from(attempt)));
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            let status = resp.status().as_u16();
            let loc = is_redirect_status(status)
                .then(|| {
                    resp.headers()
                        .get("location")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                })
                .flatten();
            let Some(location) = loc else {
                resp.extensions_mut().insert(FinalUrl(current));
                return Ok(resp);
            };
            drain_body(resp);
            if hop == MAX_REDIRECTS {
                return Err(ureq::Error::TooManyRedirects);
            }
            (current, keep_auth) =
                self.hop_redirect(owner_host, &initial, &current, &location, keep_auth)?;
        }
        Err(ureq::Error::TooManyRedirects)
    }

    fn realm_allowed(&self, realm: &str, api_host: &str, plain_http_challenge: bool) -> bool {
        if is_https(realm) {
            return true;
        }
        if !plain_http_challenge || !is_http(realm) || !self.config.is_insecure(api_host) {
            return false;
        }
        let Some(r_host) = url_host(realm) else {
            return false;
        };
        if is_docker_hub(&r_host) {
            return false;
        }
        if is_loopback_host(api_host) && is_loopback_host(&r_host) {
            return true;
        }
        canonical_host(&r_host) == canonical_host(api_host) || self.config.is_insecure(&r_host)
    }

    fn exchange_bearer_token(
        &self,
        realm: &str,
        service: &str,
        scope: &str,
        api_host: &str,
        creds: Option<&Credentials>,
        plain_http_challenge: bool,
    ) -> Result<(String, Option<Instant>), Error> {
        if !self.realm_allowed(realm, api_host, plain_http_challenge) {
            return Err(Error::Refused(format!(
                "refusing insecure token realm {realm} for registry {api_host}"
            )));
        }
        let who = creds.map_or_else(|| "-".to_owned(), Credentials::fingerprint);
        let key = TokenCacheKey {
            realm: realm.to_owned(),
            service: service.to_owned(),
            scope: scope.to_owned(),
            who,
        };
        if let Some((tok, until)) = TOKEN_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
            && Instant::now() < until
        {
            return Ok((tok, Some(until)));
        }

        let get_with_basic = |basic_hdr: Option<String>| {
            let mut query: Vec<(&str, &str)> = Vec::new();
            if !service.is_empty() {
                query.push(("service", service));
            }
            if !scope.is_empty() {
                query.push(("scope", scope));
            }
            if let Some(c) = creds
                && !c.username.is_empty()
            {
                query.push(("account", c.username.as_str()));
            }
            self.send_following(false, realm, api_host, basic_hdr.as_deref(), &[], &query)
                .map_err(net_error)
        };

        let mut resp = if let Some(c) = creds.filter(|c| !c.identity_token.is_empty()) {
            let mut form = vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", c.identity_token.as_str()),
                ("client_id", "kiri-forge"),
            ];
            if !service.is_empty() {
                form.push(("service", service));
            }
            if !scope.is_empty() {
                form.push(("scope", scope));
            }
            let body_bytes = form_urlencoded(&form);
            let post_resp = self
                .send_body_following(
                    BodyMethod::Post,
                    realm,
                    api_host,
                    None,
                    false,
                    Some("application/x-www-form-urlencoded"),
                    Some(body_bytes.len() as u64),
                    RewindBody::Bytes(&body_bytes),
                )
                .map_err(net_error)?;
            if matches!(post_resp.status().as_u16(), 400 | 401 | 403 | 404 | 405)
                && let Some(basic_hdr) = c.basic_or_token_header()
            {
                drain_body(post_resp);
                get_with_basic(Some(basic_hdr))?
            } else {
                post_resp
            }
        } else {
            get_with_basic(creds.and_then(Credentials::basic_header))?
        };

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(1 << 20)
            .read_to_vec()
            .map_err(net_error)?;
        if status == 401 || status == 403 {
            return Err(Error::Refused(format!(
                "token exchange at {realm} denied (HTTP {status})"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(Error::Io(io::Error::other(format!(
                "token exchange at {realm} failed with HTTP {status}"
            ))));
        }
        let parsed: TokenReply = serde_json::from_slice(&body)
            .map_err(|e| Error::Io(io::Error::other(format!("invalid token JSON: {e}"))))?;
        let token = parsed
            .token
            .or(parsed.access_token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Error::Io(io::Error::other("token server returned empty token")))?;
        let header = format!("Bearer {token}");
        let ttl = effective_token_ttl(parsed.expires_in);
        let until_opt = Instant::now().checked_add(ttl);
        if let Some(until) = until_opt {
            let mut cache = TOKEN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|_, (_, exp)| Instant::now() < *exp);
            cache.insert(key, (header.clone(), until));
        }
        Ok((header, until_opt))
    }

    fn desired_scope(rref: &RegistryRef, actions: &str, challenge_scope: Option<&str>) -> String {
        let default_scope = canonical_repo_scope(&rref.repository, actions);
        let Some(cs) = challenge_scope.filter(|s| !s.is_empty()) else {
            return default_scope;
        };
        if actions.contains("push") && !cs.contains("push") {
            return default_scope;
        }
        cs.to_owned()
    }

    fn cached_auth_for(
        &self,
        rref: &RegistryRef,
        actions: &str,
        creds: Option<&Credentials>,
    ) -> Option<String> {
        if let Some(c) = creds
            && !c.registry_token.is_empty()
        {
            return Some(format!("Bearer {}", c.registry_token));
        }
        let host_key = self.host_cache_key(rref.api_host());
        if BASIC_AUTH_HOSTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&host_key)
        {
            return creds.and_then(Credentials::basic_or_token_header);
        }
        let (realm, service) = REALM_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host_key)
            .cloned()?;
        let scope = canonical_repo_scope(&rref.repository, actions);
        let who = creds.map_or_else(|| "-".to_owned(), Credentials::fingerprint);
        let key = TokenCacheKey {
            realm,
            service,
            scope,
            who,
        };
        let mut cache = TOKEN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        match cache.get(&key) {
            Some((h, until)) if Instant::now() < *until => Some(h.clone()),
            Some(_) => {
                cache.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Executes `call` with automatic OCI Registry v2 `401 WWW-Authenticate`
    /// Bearer/Basic challenge handling and token caching.
    fn authed_call(
        &self,
        rref: &RegistryRef,
        actions: &str,
        base_url: &str,
        call: impl Fn(Option<&str>) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<ureq::http::Response<ureq::Body>, Error> {
        let creds = self.credentials_for(&rref.registry);
        let host_key = self.host_cache_key(rref.api_host());
        let mut override_auth: Option<String> = None;

        for attempt in 0..2 {
            let auth = override_auth
                .clone()
                .or_else(|| self.cached_auth_for(rref, actions, creds.as_ref()));
            let resp =
                call(auth.as_deref()).map_err(net_error)?;
            let final_u = response_final_url(&resp);
            let from_registry = final_u
                .as_deref()
                .is_none_or(|u| is_same_or_upgraded_origin(u, base_url));

            if resp.status().as_u16() == 401 && attempt == 0 && from_registry {
                let plain_http = final_u.as_deref().is_some_and(is_http) || is_http(base_url);
                let challenges: Vec<String> = resp
                    .headers()
                    .get_all("www-authenticate")
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(str::to_owned))
                    .collect();
                drain_body(resp);

                let Some(challenge) =
                    parse_www_authenticate_headers(challenges.iter().map(String::as_str))
                else {
                    return Err(Error::Refused(format!(
                        "unauthorized for {rref} (missing or unsupported WWW-Authenticate challenge)"
                    )));
                };
                match challenge {
                    AuthChallenge::Basic => {
                        let basic = creds
                            .as_ref()
                            .and_then(Credentials::basic_or_token_header)
                            .ok_or_else(|| {
                                Error::NotFound(format!(
                                    "authentication required for {rref} (Basic)"
                                ))
                            })?;
                        BASIC_AUTH_HOSTS
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(host_key.clone());
                        override_auth = Some(basic);
                    }
                    AuthChallenge::Bearer {
                        realm,
                        service,
                        scope,
                    } => {
                        let requested_scope = canonical_repo_scope(&rref.repository, actions);
                        let eff_scope = Self::desired_scope(rref, actions, scope.as_deref());
                        let who = creds
                            .as_ref()
                            .map_or_else(|| "-".to_owned(), Credentials::fingerprint);
                        {
                            let mut tc = TOKEN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
                            for sc in [&eff_scope, &requested_scope] {
                                tc.remove(&TokenCacheKey {
                                    realm: realm.clone(),
                                    service: service.clone(),
                                    scope: sc.clone(),
                                    who: who.clone(),
                                });
                            }
                        }
                        let (header, until_opt) = self.exchange_bearer_token(
                            &realm,
                            &service,
                            &eff_scope,
                            rref.api_host(),
                            creds.as_ref(),
                            plain_http,
                        )?;
                        if requested_scope != eff_scope
                            && let Some(until) = until_opt
                        {
                            TOKEN_CACHE
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(
                                    TokenCacheKey {
                                        realm: realm.clone(),
                                        service: service.clone(),
                                        scope: requested_scope,
                                        who,
                                    },
                                    (header.clone(), until),
                                );
                        }
                        REALM_CACHE
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(host_key.clone(), (realm, service));
                        override_auth = Some(header);
                    }
                }
                continue;
            }
            return Ok(resp);
        }
        Err(Error::Refused(format!("unauthorized for {rref}")))
    }

    fn fetch_manifest_bytes(
        &self,
        rref: &RegistryRef,
        manifest_ref: &str,
        cache_dir: Option<&Path>,
    ) -> Result<(Vec<u8>, String), Error> {
        self.fetch_manifest_bytes_opt(rref, manifest_ref, cache_dir)?
            .ok_or_else(|| {
                Error::NotFound(format!("manifest for {rref} ({manifest_ref}) not found"))
            })
    }

    fn fetch_manifest_bytes_opt(
        &self,
        rref: &RegistryRef,
        manifest_ref: &str,
        cache_dir: Option<&Path>,
    ) -> Result<Option<(Vec<u8>, String)>, Error> {
        let pinned = Digest::parse(manifest_ref).ok();
        if let (Some(dir), Some(d)) = (cache_dir, pinned.as_ref())
            && let Some(cached) = read_verified_cache_blob(dir, d)
        {
            let v: Value = serde_json::from_slice(&cached).unwrap_or(Value::Null);
            let mt = v["mediaType"].as_str().unwrap_or_default().to_owned();
            return Ok(Some((cached, mt)));
        }

        let base = self.base_url(rref.api_host());
        let url = format!("{base}/v2/{}/manifests/{manifest_ref}", rref.repository);
        let mut resp = self.authed_call(rref, "pull", &base, |auth| {
            self.send_following(
                false,
                &url,
                rref.api_host(),
                auth,
                &[("Accept", ACCEPT_MANIFESTS)],
                &[],
            )
        })?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(MAX_METADATA_BYTES)
            .read_to_vec()
            .map_err(net_error)?;

        if status == 404 {
            return Ok(None);
        }
        if status == 401 || status == 403 {
            return Err(Error::NotFound(format!(
                "pull access denied for {rref}, repository does not exist or requires login"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(Error::Io(io::Error::other(format!(
                "GET {url} returned HTTP {status}: {}",
                String::from_utf8_lossy(&bytes[..bytes.len().min(200)])
            ))));
        }

        if let Some(want) = &pinned {
            let got = Digest::of(&bytes);
            if &got != want {
                return Err(Error::Mismatch(format!(
                    "manifest digest mismatch for {rref}: expected {want}, got {got}"
                )));
            }
        }
        if let Some(dir) = cache_dir {
            let d = pinned.unwrap_or_else(|| Digest::of(&bytes));
            write_cache_blob(dir, &d, &bytes);
            save_origin(dir, &d, rref);
        }
        Ok(Some((bytes, content_type)))
    }

    fn fetch_verified_blob_bytes(
        &self,
        rref: &RegistryRef,
        digest: &Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
        cache_dir: Option<&Path>,
    ) -> Result<Vec<u8>, Error> {
        if let Some(dir) = cache_dir
            && let Some(cached) = read_verified_cache_blob(dir, digest)
            && expected_size.is_none_or(|sz| sz == 0 || cached.len() as u64 == sz)
        {
            return Ok(cached);
        }

        if let Some(sz) = expected_size.filter(|&s| s > max_bytes) {
            return Err(Error::Refused(format!(
                "blob {digest} size {sz} exceeds {max_bytes} byte limit"
            )));
        }

        let base = self.base_url(rref.api_host());
        let url = format!("{base}/v2/{}/blobs/{digest}", rref.repository);
        let limit = expected_size
            .filter(|&s| s > 0)
            .map_or(max_bytes, |s| s.saturating_add(1).min(max_bytes));
        let mut resp = self.authed_call(rref, "pull", &base, |auth| {
            self.send_following(false, &url, rref.api_host(), auth, &[], &[])
        })?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Err(Error::NotFound(format!(
                "blob {digest} not found in {rref}"
            )));
        }
        if !(200..300).contains(&status) {
            drain_body(resp);
            return Err(Error::Io(io::Error::other(format!(
                "GET {url} returned HTTP {status}"
            ))));
        }
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(net_error)?;

        if let Some(sz) = expected_size.filter(|&s| s > 0)
            && bytes.len() as u64 != sz
        {
            return Err(Error::Mismatch(format!(
                "blob {digest} size mismatch: got {}, expected {sz}",
                bytes.len()
            )));
        }
        let got = Digest::of(&bytes);
        if &got != digest {
            return Err(Error::Mismatch(format!(
                "blob {digest} content mismatch: hashed to {got}"
            )));
        }
        if let Some(dir) = cache_dir {
            write_cache_blob(dir, digest, &bytes);
            save_origin(dir, digest, rref);
        }
        Ok(bytes)
    }

    /// Resolves `reference` for `platform`, verifies its manifest(s) and config
    /// blob SHA-256 digests, parses `rootfs.diff_ids`, and returns
    /// `(ResolvedImage, config_bytes)`.
    pub fn resolve_image(
        &self,
        reference: &str,
        platform: &Platform,
        cache_dir: Option<&Path>,
    ) -> Result<(ResolvedImage, Vec<u8>), Error> {
        let rref = RegistryRef::parse(reference)?;
        let (top_bytes, top_ct) =
            self.fetch_manifest_bytes(&rref, rref.manifest_ref(), cache_dir)?;
        let root_digest = Digest::of(&top_bytes);
        let top_val: Value = serde_json::from_slice(&top_bytes)
            .map_err(|e| Error::Refused(format!("invalid manifest JSON for {reference}: {e}")))?;

        let top_mt = top_val["mediaType"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(top_ct.as_str());

        let (manifest_digest, manifest_val) = if matches!(top_mt, OCI_INDEX | DOCKER_LIST)
            || top_val.get("manifests").and_then(Value::as_array).is_some()
        {
            let entries = top_val["manifests"].as_array().ok_or_else(|| {
                Error::Refused(format!(
                    "manifest index for {reference} has no manifests array"
                ))
            })?;
            let chosen = select_platform_manifest(entries, platform).ok_or_else(|| {
                let avail: Vec<String> = entries
                    .iter()
                    .filter_map(|m| {
                        let os = m["platform"]["os"].as_str()?;
                        let arch = m["platform"]["architecture"].as_str()?;
                        (os != "unknown").then(|| format!("{os}/{arch}"))
                    })
                    .collect();
                Error::NotFound(format!(
                    "no matching manifest for {}/{} in {reference} (available: {})",
                    platform.os,
                    platform.architecture,
                    avail.join(", ")
                ))
            })?;
            let child_digest = Digest::parse(chosen["digest"].as_str().unwrap_or_default())?;
            let (child_bytes, _) =
                self.fetch_manifest_bytes(&rref, child_digest.as_str(), cache_dir)?;
            let child_val: Value = serde_json::from_slice(&child_bytes).map_err(|e| {
                Error::Refused(format!(
                    "invalid platform manifest JSON for {reference}: {e}"
                ))
            })?;
            (child_digest, child_val)
        } else {
            let m_mt = top_val["mediaType"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or(top_ct.as_str());
            if !m_mt.is_empty() && !matches!(m_mt, OCI_MANIFEST | DOCKER_MANIFEST) {
                return Err(Error::Unsupported(format!(
                    "unsupported manifest media type {m_mt} for {reference}"
                )));
            }
            (root_digest.clone(), top_val)
        };

        let config_desc = &manifest_val["config"];
        let config_digest = Digest::parse(config_desc["digest"].as_str().unwrap_or_default())?;
        let config_size = config_desc["size"].as_u64();
        let config_bytes = self.fetch_verified_blob_bytes(
            &rref,
            &config_digest,
            config_size,
            MAX_METADATA_BYTES,
            cache_dir,
        )?;
        let config_val: Value = serde_json::from_slice(&config_bytes).map_err(|e| {
            Error::Refused(format!("invalid image config JSON for {reference}: {e}"))
        })?;

        if config_val["rootfs"]["type"].as_str() != Some("layers") {
            return Err(Error::Mismatch(format!(
                "{reference}: image config rootfs.type must be \"layers\""
            )));
        }
        let diff_ids: Vec<Digest> = match config_val["rootfs"].get("diff_ids") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| Digest::parse(v.as_str().unwrap_or_default()))
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => {
                return Err(Error::Refused(format!(
                    "{reference}: image config rootfs.diff_ids must be an array"
                )));
            }
        };

        let raw_layers: Vec<&Value> = match manifest_val.get("layers") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr.iter().collect(),
            Some(_) => {
                return Err(Error::Refused(format!(
                    "{reference}: manifest layers must be an array"
                )));
            }
        };
        if raw_layers.len() != diff_ids.len() {
            return Err(Error::Mismatch(format!(
                "{reference}: manifest lists {} layers, config has {} diff_ids",
                raw_layers.len(),
                diff_ids.len()
            )));
        }

        let mut layers = Vec::with_capacity(raw_layers.len());
        for (desc, diff_id) in raw_layers.into_iter().zip(diff_ids) {
            let digest = Digest::parse(desc["digest"].as_str().unwrap_or_default())?;
            let size = desc["size"].as_u64().ok_or_else(|| {
                Error::Refused(format!("{reference}: layer {digest} missing byte size"))
            })?;
            let media_type = desc["mediaType"]
                .as_str()
                .unwrap_or(OCI_LAYER_GZIP)
                .to_owned();
            if let Some(dir) = cache_dir {
                save_origin(dir, &digest, &rref);
            }
            layers.push(LayerBlob {
                digest,
                media_type,
                size,
                diff_id,
            });
        }

        Ok((
            ResolvedImage {
                reference: reference.to_owned(),
                root_digest,
                manifest_digest,
                config_digest,
                layers,
            },
            config_bytes,
        ))
    }

    /// The image ID of the image `reference` names for `platform` in its
    /// registry: the digest of its config, as its manifest gives it (the
    /// digest [`RegistryClient::resolve_image`] checks the config against,
    /// and the one Forge's store keys an image under). Read from the
    /// manifests alone; no blob is fetched. None when the registry has no
    /// manifest of that name (404) or its index has none for `platform`.
    pub fn image_config_digest(
        &self,
        reference: &str,
        platform: &Platform,
    ) -> Result<Option<Digest>, Error> {
        let rref = RegistryRef::parse(reference)?;
        let Some((top_bytes, top_ct)) =
            self.fetch_manifest_bytes_opt(&rref, rref.manifest_ref(), None)?
        else {
            return Ok(None);
        };
        let top_val: Value = serde_json::from_slice(&top_bytes)
            .map_err(|e| Error::Refused(format!("invalid manifest JSON for {reference}: {e}")))?;
        let top_mt = top_val["mediaType"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(top_ct.as_str());
        let manifest_val = if matches!(top_mt, OCI_INDEX | DOCKER_LIST)
            || top_val.get("manifests").and_then(Value::as_array).is_some()
        {
            let entries = top_val["manifests"].as_array().ok_or_else(|| {
                Error::Refused(format!("manifest index for {reference} has no manifests array"))
            })?;
            let Some(chosen) = select_platform_manifest(entries, platform) else {
                return Ok(None);
            };
            let child_digest = Digest::parse(chosen["digest"].as_str().unwrap_or_default())?;
            let (child_bytes, _) = self.fetch_manifest_bytes(&rref, child_digest.as_str(), None)?;
            serde_json::from_slice::<Value>(&child_bytes).map_err(|e| {
                Error::Refused(format!("invalid platform manifest JSON for {reference}: {e}"))
            })?
        } else {
            top_val
        };
        Digest::parse(manifest_val["config"]["digest"].as_str().unwrap_or_default()).map(Some)
    }

    /// Streams one layer blob from `rref`, decompressing on the fly and strictly
    /// verifying compressed SHA-256, compressed byte length, stream framing,
    /// and uncompressed `diff_id` before returning `Ok(())`.
    pub fn download_layer_to(
        &self,
        rref: &RegistryRef,
        layer: &LayerBlob,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        self.download_layer_keeping(rref, layer, &mut io::sink(), out)
    }

    /// [`Self::download_layer_to`], also writing the compressed blob to `keep`.
    fn download_layer_keeping(
        &self,
        rref: &RegistryRef,
        layer: &LayerBlob,
        keep: &mut dyn Write,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let base = self.base_url(rref.api_host());
        let url = format!("{base}/v2/{}/blobs/{}", rref.repository, layer.digest);
        let mut resp = self.authed_call(rref, "pull", &base, |auth| {
            self.send_following(false, &url, rref.api_host(), auth, &[], &[])
        })?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Err(Error::NotFound(format!(
                "layer {} not found in {rref}",
                layer.digest
            )));
        }
        if !(200..300).contains(&status) {
            drain_body(resp);
            return Err(Error::Io(io::Error::other(format!(
                "GET {url} returned HTTP {status}"
            ))));
        }
        let max_read = if layer.size > 0 {
            layer.size.saturating_add(1)
        } else {
            MAX_LAYER_UNPACK_BYTES
        };
        let reader = Metered(resp.body_mut().with_config().limit(max_read).reader());
        let reader = crate::cache_export::Tee { from: reader, keep };
        stream_verify_and_decompress_layer(reader, layer, out)
    }

    fn import_layer_with_retry(
        &self,
        store: &LocalStore,
        rref: &RegistryRef,
        layer: &LayerBlob,
        abort: Option<&AtomicBool>,
        mut tee: Option<&mut dyn Write>,
    ) -> Result<bool, Error> {
        /// Counts what reached `out` so a retry never appends to a partial copy.
        struct CountingWriter<'a> {
            inner: &'a mut dyn Write,
            bytes: u64,
        }

        impl Write for CountingWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let n = self.inner.write(buf)?;
                self.bytes += n as u64;
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.inner.flush()
            }
        }

        const MAX_LAYER_ATTEMPTS: u32 = 3;
        for attempt in 0..MAX_LAYER_ATTEMPTS {
            if abort.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Ok(false);
            }
            store.register_remote_layer(layer.diff_id.clone(), crate::cache_export::PendingRemoteLayer {
                reference: rref.to_string(), digest: layer.digest.clone(),
                media_type: layer.media_type.clone(), size: layer.size,
                backend: Arc::new(self.clone()),
            });
            let mut counted = tee
                .as_mut()
                .map(|inner| CountingWriter { inner: &mut **inner as &mut dyn Write, bytes: 0 });
            let res = match counted.as_mut() {
                Some(w) => store.materialize_layer_tee(&layer.diff_id, w),
                None => store.materialize_layer(&layer.diff_id).map(|()| false),
            };
            match res {
                Ok(teed) => return Ok(teed),
                // Retrying is only safe while nothing was copied into `out`:
                // the tee streams the tar, so a partial copy cannot be rewound.
                Err(e @ Error::Io(_))
                    if attempt + 1 < MAX_LAYER_ATTEMPTS
                        && counted.as_ref().is_none_or(|w| w.bytes == 0) =>
                {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(250 * u64::from(attempt + 1)));
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("MAX_LAYER_ATTEMPTS > 0 always returns inside loop")
    }

    /// Downloads missing layers of `image` in parallel (up to [`PARALLEL_LAYERS`]
    /// worker threads) into `store`, verifying compressed `digest` + `size` and
    /// uncompressed `diff_id` for every layer.
    pub fn pull_layers_into_store(
        &self,
        store: &LocalStore,
        rref: &RegistryRef,
        layers: &[LayerBlob],
    ) -> Result<(), Error> {
        for layer in layers {
            store.register_remote_layer(layer.diff_id.clone(), crate::cache_export::PendingRemoteLayer {
                reference: rref.to_string(), digest: layer.digest.clone(),
                media_type: layer.media_type.clone(), size: layer.size,
                backend: Arc::new(self.clone()),
            });
        }
        let mut missing: Vec<LayerBlob> = Vec::new();
        let mut seen = BTreeSet::new();
        for l in layers {
            if seen.insert(l.diff_id.clone()) && store.find_layer(&l.diff_id)?.is_none() {
                missing.push(l.clone());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        // Largest compressed layers first so slow streams begin immediately.
        missing.sort_by_key(|a| std::cmp::Reverse(a.size));
        PULL.expect(&missing);

        let next = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<Error>> = Mutex::new(None);
        let workers = PARALLEL_LAYERS.min(missing.len());

        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        if failed.load(Ordering::Relaxed) {
                            return;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(layer) = missing.get(idx) else {
                            return;
                        };
                        if let Err(e) =
                            self.import_layer_with_retry(store, rref, layer, Some(&failed), None)
                        {
                            failed.store(true, Ordering::Relaxed);
                            first_err
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .get_or_insert(e);
                            return;
                        }
                    }
                });
            }
        });

        if let Some(e) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(e);
        }
        store.flush()?;
        Ok(())
    }

    /// Resolves and pulls `reference` for `platform` completely into `store`.
    pub fn pull(
        &self,
        store: &LocalStore,
        reference: &str,
        platform: &Platform,
    ) -> Result<ResolvedImage, Error> {
        let cache_dir = store.root().join("registry-cache");
        let rref = RegistryRef::parse(reference)?;
        let (resolved, _) = self.resolve_image(reference, platform, Some(&cache_dir))?;
        self.pull_layers_into_store(store, &rref, &resolved.layers)?;
        Ok(resolved)
    }

    /// Compresses all layers of `image_id` in `store` (caching `.tgz` blobs in
    /// `<store>/compressed/`) and pushes missing layer blobs, config blob, and
    /// the OCI Image Manifest to `target_ref`.
    pub fn push_image(
        &self,
        store: &LocalStore,
        image_id: &Digest,
        target_ref: &str,
    ) -> Result<PushedImage, Error> {
        self.push_single_image_with_annotations(store, image_id, target_ref, &BTreeMap::new())
    }

    fn collect_image_push_plan(
        store: &LocalStore,
        image_id: &Digest,
        unique_layers: &mut Vec<Digest>,
        seen_diffs: &mut BTreeSet<Digest>,
    ) -> Result<(ImageRecord, Vec<Digest>), Error> {
        let rec = store
            .recorded_image(image_id)
            .ok_or_else(|| Error::NotFound(format!("image {image_id}")))?;
        let mut ordered_layers = Vec::with_capacity(rec.layers.len());
        for l in &rec.layers {
            let diff_id = store.diff_id(l)?;
            ordered_layers.push(diff_id.clone());
            if seen_diffs.insert(diff_id.clone()) {
                unique_layers.push(diff_id);
            }
        }
        Ok((rec, ordered_layers))
    }

    fn compress_unique_layers(
        store: &LocalStore,
        unique_layers: &[Digest],
    ) -> Result<HashMap<Digest, PushLayer>, Error> {
        let compressed_map: Mutex<HashMap<Digest, PushLayer>> =
            Mutex::new(HashMap::with_capacity(unique_layers.len()));
        let comp_err: Mutex<Option<Error>> = Mutex::new(None);
        let comp_idx = AtomicUsize::new(0);
        let comp_workers = PARALLEL_LAYERS.min(unique_layers.len().max(1));

        if !unique_layers.is_empty() {
            std::thread::scope(|s| {
                for _ in 0..comp_workers {
                    s.spawn(|| {
                        loop {
                            if comp_err.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                                return;
                            }
                            let i = comp_idx.fetch_add(1, Ordering::Relaxed);
                            let Some(diff_id) = unique_layers.get(i) else {
                                return;
                            };
                            match prepare_push_layer(store, diff_id) {
                                Ok(info) => {
                                    compressed_map
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .insert(diff_id.clone(), info);
                                }
                                Err(e) => {
                                    comp_err
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .get_or_insert(e);
                                    return;
                                }
                            }
                        }
                    });
                }
            });
        }
        if let Some(e) = comp_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(e);
        }
        Ok(compressed_map
            .into_inner()
            .unwrap_or_else(|p| p.into_inner()))
    }

    fn upload_image_blobs_and_build_manifest(
        &self,
        target: &RegistryRef,
        base: &str,
        plan: &ImageManifestPlan<'_>,
        compressed_map: &HashMap<Digest, PushLayer>,
        pushed_digests: &mut BTreeSet<Digest>,
    ) -> Result<(Vec<u8>, Digest, Digest, usize, usize), Error> {
        let ImageManifestPlan {
            image_id,
            rec,
            ordered_layers,
            store,
            annotations: manifest_annotations,
        } = *plan;
        let config_digest = Digest::of(&rec.config);
        if &config_digest != image_id {
            return Err(Error::Mismatch(format!(
                "recorded config digest {config_digest} differs from image id {image_id}"
            )));
        }

        enum BlobPayload<'a> {
            File(&'a Path),
            Original(&'a LayerBlob),
            Bytes(&'a [u8]),
        }
        struct BlobUploadTask<'a> {
            digest: Digest,
            size: u64,
            payload: BlobPayload<'a>,
        }

        let mut tasks: Vec<BlobUploadTask<'_>> = Vec::new();
        for diff_id in ordered_layers {
            let prepared = compressed_map.get(diff_id)
                .ok_or_else(|| Error::NotFound(format!("compressed layer for {diff_id}")))?;
            if pushed_digests.insert(prepared.blob.digest.clone()) {
                tasks.push(BlobUploadTask {
                    digest: prepared.blob.digest.clone(),
                    size: prepared.blob.size,
                    payload: match &prepared.path {
                        Some(path) => BlobPayload::File(path),
                        None => BlobPayload::Original(&prepared.blob),
                    },
                });
            }
        }
        if pushed_digests.insert(config_digest.clone()) {
            tasks.push(BlobUploadTask {
                digest: config_digest.clone(),
                size: rec.config.len() as u64,
                payload: BlobPayload::Bytes(&rec.config),
            });
        }

        let uploaded_blobs = AtomicUsize::new(0);
        let skipped_blobs = AtomicUsize::new(0);
        if !tasks.is_empty() {
            let next = AtomicUsize::new(0);
            let failed = AtomicBool::new(false);
            let first_err: Mutex<Option<Error>> = Mutex::new(None);
            let workers = PARALLEL_LAYERS.min(tasks.len());
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            if failed.load(Ordering::Relaxed) {
                                return;
                            }
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            let Some(task) = tasks.get(idx) else {
                                return;
                            };
                            let res = (|| -> Result<(), Error> {
                                if self.blob_exists(target, base, &task.digest)? {
                                    skipped_blobs.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    match task.payload {
                                        BlobPayload::File(p) => {
                                            self.upload_blob_file(
                                                target,
                                                base,
                                                &task.digest,
                                                task.size,
                                                p,
                                            )?;
                                        }
                                        BlobPayload::Original(layer) => {
                                            let path = store.original_blob(layer)?;
                                            self.upload_blob_file(target, base, &task.digest, task.size, &path)?;
                                        }
                                        BlobPayload::Bytes(b) => {
                                            self.upload_blob_bytes(target, base, &task.digest, b)?;
                                        }
                                    }
                                    uploaded_blobs.fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(())
                            })();
                            if let Err(e) = res {
                                failed.store(true, Ordering::Relaxed);
                                first_err
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .get_or_insert(e);
                                return;
                            }
                        }
                    });
                }
            });
            if let Some(e) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
                return Err(e);
            }
        }
        let uploaded_blobs = uploaded_blobs.load(Ordering::Relaxed);
        let skipped_blobs = skipped_blobs.load(Ordering::Relaxed);

        let mut layer_descriptors = Vec::with_capacity(ordered_layers.len());
        for diff_id in ordered_layers {
            let layer = &compressed_map[diff_id].blob;
            layer_descriptors.push(json!({
                "mediaType": layer.media_type,
                "digest": layer.digest.as_str(),
                "size": layer.size,
            }));
        }
        let mut manifest_json = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_digest.as_str(),
                "size": rec.config.len(),
            },
            "layers": layer_descriptors,
        });
        if !manifest_annotations.is_empty() {
            let ann: serde_json::Map<String, Value> = manifest_annotations
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            manifest_json["annotations"] = Value::Object(ann);
        }
        let manifest_bytes =
            serde_json::to_vec(&manifest_json).map_err(|e| io::Error::other(e.to_string()))?;
        let manifest_digest = Digest::of(&manifest_bytes);
        Ok((
            manifest_bytes,
            manifest_digest,
            config_digest,
            uploaded_blobs,
            skipped_blobs,
        ))
    }

    fn put_manifest_bytes(
        &self,
        target: &RegistryRef,
        base: &str,
        manifest_ref: &str,
        media_type: &str,
        manifest_bytes: &[u8],
    ) -> Result<(), Error> {
        let expected_digest = Digest::of(manifest_bytes);
        let manifest_url = format!("{base}/v2/{}/manifests/{manifest_ref}", target.repository);
        let mut put_resp = self.authed_call(target, "pull,push", base, |auth| {
            self.send_body_following(
                BodyMethod::Put,
                &manifest_url,
                target.api_host(),
                auth,
                true,
                Some(media_type),
                Some(manifest_bytes.len() as u64),
                RewindBody::Bytes(manifest_bytes),
            )
        })?;
        let status = put_resp.status().as_u16();
        if !(200..300).contains(&status) {
            let err_body = put_resp
                .body_mut()
                .with_config()
                .limit(64 << 10)
                .read_to_string()
                .unwrap_or_default();
            return Err(Error::Io(io::Error::other(format!(
                "PUT {manifest_url} failed with HTTP {status}: {err_body}"
            ))));
        }
        let header_digest = put_resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|s| Digest::parse(s).ok());
        drain_body(put_resp);
        if let Some(got_digest) = header_digest
            && got_digest != expected_digest
        {
            return Err(Error::Mismatch(format!(
                "PUT {manifest_url} returned Docker-Content-Digest {got_digest}, expected {expected_digest}"
            )));
        }
        Ok(())
    }

    fn push_single_image_with_annotations(
        &self,
        store: &LocalStore,
        image_id: &Digest,
        target_ref: &str,
        manifest_annotations: &BTreeMap<String, String>,
    ) -> Result<PushedImage, Error> {
        let target = RegistryRef::parse(target_ref)?;
        let mut unique_layers = Vec::new();
        let mut seen_diffs = BTreeSet::new();
        let (rec, ordered_layers) =
            Self::collect_image_push_plan(store, image_id, &mut unique_layers, &mut seen_diffs)?;
        let compressed_map = Self::compress_unique_layers(store, &unique_layers)?;
        let base = self.base_url(target.api_host());
        let mut pushed_digests = BTreeSet::new();
        let (manifest_bytes, manifest_digest, config_digest, uploaded_blobs, skipped_blobs) = self
            .upload_image_blobs_and_build_manifest(
                &target,
                &base,
                &ImageManifestPlan {
                    store,
                    image_id,
                    rec: &rec,
                    ordered_layers: &ordered_layers,
                    annotations: manifest_annotations,
                },
                &compressed_map,
                &mut pushed_digests,
            )?;

        if let Some(want_digest) = &target.digest
            && want_digest != &manifest_digest
        {
            return Err(Error::Mismatch(format!(
                "pushed manifest digest {manifest_digest} does not match pinned target digest {want_digest}"
            )));
        }

        self.put_manifest_bytes(
            &target,
            &base,
            target.manifest_ref(),
            OCI_MANIFEST,
            &manifest_bytes,
        )?;

        Ok(PushedImage {
            reference: target_ref.to_owned(),
            manifest_digest,
            manifest_size: manifest_bytes.len() as u64,
            config_digest,
            uploaded_blobs,
            skipped_blobs,
        })
    }

    fn blob_exists(
        &self,
        target: &RegistryRef,
        base: &str,
        digest: &Digest,
    ) -> Result<bool, Error> {
        let url = format!("{base}/v2/{}/blobs/{digest}", target.repository);
        let resp = self.authed_call(target, "pull,push", base, |auth| {
            self.send_following(true, &url, target.api_host(), auth, &[], &[])
        })?;
        let status = resp.status().as_u16();
        drain_body(resp);
        Ok(status == 200)
    }

    fn start_blob_upload(
        &self,
        target: &RegistryRef,
        base: &str,
        digest: &Digest,
    ) -> Result<StartUpload, Error> {
        let start_url = format!("{base}/v2/{}/blobs/uploads/", target.repository);
        let mut started = self.authed_call(target, "pull,push", base, |auth| {
            self.send_body_following(
                BodyMethod::Post,
                &start_url,
                target.api_host(),
                auth,
                true,
                None,
                Some(0),
                RewindBody::Empty,
            )
        })?;
        let status = started.status().as_u16();
        if !(200..300).contains(&status) {
            let body = started
                .body_mut()
                .with_config()
                .limit(64 << 10)
                .read_to_string()
                .unwrap_or_default();
            return Err(Error::Io(io::Error::other(format!(
                "POST {start_url} failed with HTTP {status}: {body}"
            ))));
        }
        if status == 201 {
            drain_body(started);
            return Ok(StartUpload::Created);
        }
        let loc = started
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .trim()
            .to_owned();
        let final_u = response_final_url(&started);
        let resolve_base = final_u.as_deref().unwrap_or(&start_url);
        drain_body(started);
        if loc.is_empty() {
            return Err(Error::Io(io::Error::other(format!(
                "POST {start_url} returned {status} without Location header"
            ))));
        }
        let resolved = resolve_location(resolve_base, &loc);
        if is_https(resolve_base)
            && is_http(&resolved)
            && !url_host(&resolved).is_some_and(|h| self.config.is_insecure(&h))
        {
            return Err(Error::Refused(format!(
                "refusing HTTPS to HTTP blob upload downgrade to {resolved}"
            )));
        }
        let sep = if resolved.contains('?') { '&' } else { '?' };
        Ok(StartUpload::UploadUrl(format!("{resolved}{sep}digest={digest}")))
    }

    fn upload_blob_file(
        &self,
        target: &RegistryRef,
        base: &str,
        digest: &Digest,
        size: u64,
        path: &Path,
    ) -> Result<(), Error> {
        let put_url = match self.start_blob_upload(target, base, digest)? {
            StartUpload::Created => return Ok(()),
            StartUpload::UploadUrl(u) => u,
        };
        let send_auth = origin_of(&put_url).is_some() && origin_of(&put_url) == origin_of(base);
        let mut resp = self.authed_call(target, "pull,push", base, |auth| {
            self.send_body_following(
                BodyMethod::Put,
                &put_url,
                target.api_host(),
                auth,
                send_auth,
                Some("application/octet-stream"),
                Some(size),
                RewindBody::File(path),
            )
        })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp
                .body_mut()
                .with_config()
                .limit(64 << 10)
                .read_to_string()
                .unwrap_or_default();
            return Err(Error::Io(io::Error::other(format!(
                "PUT {put_url} failed with HTTP {status}: {body}"
            ))));
        }
        drain_body(resp);
        Ok(())
    }

    fn upload_blob_bytes(
        &self,
        target: &RegistryRef,
        base: &str,
        digest: &Digest,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let put_url = match self.start_blob_upload(target, base, digest)? {
            StartUpload::Created => return Ok(()),
            StartUpload::UploadUrl(u) => u,
        };
        let send_auth = origin_of(&put_url).is_some() && origin_of(&put_url) == origin_of(base);
        let mut resp = self.authed_call(target, "pull,push", base, |auth| {
            self.send_body_following(
                BodyMethod::Put,
                &put_url,
                target.api_host(),
                auth,
                send_auth,
                Some("application/octet-stream"),
                Some(bytes.len() as u64),
                RewindBody::Bytes(bytes),
            )
        })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp
                .body_mut()
                .with_config()
                .limit(64 << 10)
                .read_to_string()
                .unwrap_or_default();
            return Err(Error::Io(io::Error::other(format!(
                "PUT {put_url} failed with HTTP {status}: {body}"
            ))));
        }
        drain_body(resp);
        Ok(())
    }

    /// Performs a bounded HTTP/HTTPS `GET` following up to 10 redirects for
    /// `ADD <url>` and remote URL build contexts. Writes the body to `out`
    /// only for `2xx` responses, matching BuildKit's HTTP source semantics.
    pub fn fetch_url(&self, url: &str, out: &mut dyn Write) -> Result<HttpReply, Error> {
        if !(is_https(url) || is_http(url)) {
            return Err(Error::Unsupported(format!(
                "URL fetch supports http:// and https:// only ({url})"
            )));
        }
        let saw_https = is_https(url);
        let mut current = url.to_owned();
        for hop in 0..=MAX_REDIRECTS {
            // Always validate TLS against trusted/extra roots for URL fetches (H2),
            // never reusing registry insecure bypass flags.
            let mut resp = self
                .verified_agent
                .get(&current)
                .call()
                .map_err(net_error)?;
            let status = resp.status().as_u16();
            if is_redirect_status(status)
                && let Some(loc) = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let next = resolve_location(&current, loc);
                drain_body(resp);
                if !(is_https(&next) || is_http(&next)) {
                    return Err(Error::Refused(format!(
                        "redirect from {current} to unsupported URL scheme {next}"
                    )));
                }
                if (saw_https || is_https(&current)) && is_http(&next) {
                    return Err(Error::Refused(format!(
                        "refusing HTTPS to HTTP downgrade redirect from {current} to {next}"
                    )));
                }
                if hop == MAX_REDIRECTS {
                    return Err(Error::Io(io::Error::other("stopped after 10 redirects")));
                }
                current = next;
                continue;
            }
            let last_modified = resp
                .headers()
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if (200..300).contains(&status) {
                let mut reader = resp
                    .body_mut()
                    .with_config()
                    .limit(MAX_FETCH_BODY_BYTES)
                    .reader();
                let mut buf = vec![0u8; 128 << 10];
                loop {
                    let n = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(Error::Io(e)),
                    };
                    out.write_all(&buf[..n])?;
                }
            } else {
                drain_body(resp);
            }
            return Ok(HttpReply {
                status,
                last_modified,
            });
        }
        Err(Error::Io(io::Error::other("stopped after 10 redirects")))
    }
}

struct ImageManifestPlan<'a> {
    store: &'a LocalStore,
    image_id: &'a Digest,
    rec: &'a ImageRecord,
    ordered_layers: &'a [Digest],
    annotations: &'a BTreeMap<String, String>,
}

fn extract_platform_from_config(config_bytes: &[u8]) -> serde_json::Map<String, Value> {
    let cfg_json: Value = serde_json::from_slice(config_bytes).unwrap_or(Value::Null);
    let mut platform = serde_json::Map::new();
    if let Some(os) = cfg_json["os"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("os".into(), json!(os));
    }
    if let Some(arch) = cfg_json["architecture"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("architecture".into(), json!(arch));
    }
    if let Some(var) = cfg_json["variant"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("variant".into(), json!(var));
    }
    if let Some(os_ver) = cfg_json["os.version"].as_str().filter(|s| !s.is_empty()) {
        platform.insert("os.version".into(), json!(os_ver));
    }
    if let Some(feats) = cfg_json["os.features"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        platform.insert("os.features".into(), Value::Array(feats.clone()));
    }
    platform
}

impl RegistryImageBackend for RegistryClient {
    fn push_images(
        &self,
        store: &LocalStore,
        image_ids: &[Digest],
        tags: &[String],
        per_platform_annotations: &[BTreeMap<String, String>],
    ) -> Result<Digest, Error> {
        if image_ids.is_empty() {
            return Err(Error::Refused(
                "push requires at least one built image".into(),
            ));
        }
        if tags.is_empty() {
            return Err(Error::Refused(
                "push requires at least one target reference".into(),
            ));
        }

        let mut unique_layers: Vec<Digest> = Vec::new();
        let mut seen_diffs = BTreeSet::new();
        let mut plans = Vec::with_capacity(image_ids.len());
        for id in image_ids {
            let (rec, ordered_layers) =
                Self::collect_image_push_plan(store, id, &mut unique_layers, &mut seen_diffs)?;
            plans.push((id, rec, ordered_layers));
        }
        let compressed_map = Self::compress_unique_layers(store, &unique_layers)?;

        let empty_ann = BTreeMap::new();
        let mut pushed_per_repo: HashMap<(String, String), BTreeSet<Digest>> = HashMap::new();
        let mut last_digest: Option<Digest> = None;

        for target_ref in tags {
            let target = RegistryRef::parse(target_ref)?;
            let base = self.base_url(target.api_host());
            let repo_key = (target.api_host().to_owned(), target.repository.clone());
            let pushed_digests = pushed_per_repo.entry(repo_key).or_default();

            if plans.len() == 1 {
                let (image_id, rec, ordered_layers) = &plans[0];
                let ann = per_platform_annotations.first().unwrap_or(&empty_ann);
                let (manifest_bytes, manifest_digest, _, _, _) = self
                    .upload_image_blobs_and_build_manifest(
                        &target,
                        &base,
                        &ImageManifestPlan {
                    store,
                            image_id,
                            rec,
                            ordered_layers,
                            annotations: ann,
                        },
                        &compressed_map,
                        pushed_digests,
                    )?;
                if let Some(want_digest) = &target.digest
                    && want_digest != &manifest_digest
                {
                    return Err(Error::Mismatch(format!(
                        "pushed manifest digest {manifest_digest} does not match pinned target digest {want_digest}"
                    )));
                }
                self.put_manifest_bytes(
                    &target,
                    &base,
                    target.manifest_ref(),
                    OCI_MANIFEST,
                    &manifest_bytes,
                )?;
                last_digest = Some(manifest_digest);
            } else {
                let mut platform_descs = Vec::with_capacity(plans.len());
                for (idx, (image_id, rec, ordered_layers)) in plans.iter().enumerate() {
                    let ann = per_platform_annotations.get(idx).unwrap_or(&empty_ann);
                    let (manifest_bytes, manifest_digest, _, _, _) = self
                        .upload_image_blobs_and_build_manifest(
                            &target,
                            &base,
                            &ImageManifestPlan {
                    store,
                                image_id,
                                rec,
                                ordered_layers,
                                annotations: ann,
                            },
                            &compressed_map,
                            pushed_digests,
                        )?;
                    if pushed_digests.insert(manifest_digest.clone()) {
                        self.put_manifest_bytes(
                            &target,
                            &base,
                            manifest_digest.as_str(),
                            OCI_MANIFEST,
                            &manifest_bytes,
                        )?;
                    }
                    let platform = extract_platform_from_config(&rec.config);
                    let mut desc = json!({
                        "mediaType": OCI_MANIFEST,
                        "digest": manifest_digest.as_str(),
                        "size": manifest_bytes.len(),
                    });
                    if !platform.is_empty() {
                        desc["platform"] = Value::Object(platform);
                    }
                    platform_descs.push(desc);
                }

                let index_val = json!({
                    "schemaVersion": 2,
                    "mediaType": OCI_INDEX,
                    "manifests": platform_descs,
                });
                let index_bytes =
                    serde_json::to_vec(&index_val).map_err(|e| io::Error::other(e.to_string()))?;
                let index_digest = Digest::of(&index_bytes);
                if let Some(want_digest) = &target.digest
                    && want_digest != &index_digest
                {
                    return Err(Error::Mismatch(format!(
                        "pushed index digest {index_digest} does not match pinned target digest {want_digest}"
                    )));
                }
                self.put_manifest_bytes(
                    &target,
                    &base,
                    target.manifest_ref(),
                    OCI_INDEX,
                    &index_bytes,
                )?;
                last_digest = Some(index_digest);
            }
        }

        last_digest.ok_or_else(|| Error::Refused("push requires at least one target".into()))
    }
}

impl RegistryCacheBackend for RegistryClient {
    fn fetch_manifest(&self, reference: &str) -> Result<Option<Vec<u8>>, Error> {
        let rref = RegistryRef::parse(reference)?;
        Ok(self
            .fetch_manifest_bytes_opt(&rref, rref.manifest_ref(), None)?
            .map(|(bytes, _)| bytes))
    }

    fn fetch_metadata_blob(
        &self,
        reference: &str,
        digest: &Digest,
        expected_size: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        let rref = RegistryRef::parse(reference)?;
        self.fetch_verified_blob_bytes(&rref, digest, expected_size, MAX_METADATA_BYTES, None)
    }

    fn fetch_blob(
        &self,
        reference: &str,
        digest: &Digest,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let rref = RegistryRef::parse(reference)?;
        let base = self.base_url(rref.api_host());
        let url = format!("{base}/v2/{}/blobs/{digest}", rref.repository);
        let mut resp = self.authed_call(&rref, "pull", &base, |auth| {
            self.send_following(false, &url, rref.api_host(), auth, &[], &[])
        })?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Err(Error::NotFound(format!(
                "blob {digest} not found in {rref}"
            )));
        }
        if !(200..300).contains(&status) {
            drain_body(resp);
            return Err(Error::Io(io::Error::other(format!(
                "GET {url} returned HTTP {status}"
            ))));
        }
        let mut reader = resp
            .body_mut()
            .with_config()
            .limit(MAX_LAYER_UNPACK_BYTES)
            .reader();
        let mut buf = vec![0u8; 128 << 10];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            };
            out.write_all(&buf[..n])?;
        }
        Ok(())
    }

    fn fetch_layer_decompressed(
        &self,
        reference: &str,
        digest: &Digest,
        diff_id: &Digest,
        media_type: &str,
        expected_size: u64,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let rref = RegistryRef::parse(reference)?;
        let layer = LayerBlob {
            digest: digest.clone(),
            media_type: media_type.to_owned(),
            size: expected_size,
            diff_id: diff_id.clone(),
        };
        self.download_layer_to(&rref, &layer, out)
    }

    fn fetch_layer_keeping(
        &self,
        reference: &str,
        layer: &LayerBlob,
        keep: &mut dyn Write,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let rref = RegistryRef::parse(reference)?;
        self.download_layer_keeping(&rref, layer, keep, out)
    }

    fn has_blob(&self, reference: &str, digest: &Digest) -> Result<bool, Error> {
        let rref = RegistryRef::parse(reference)?;
        let base = self.base_url(rref.api_host());
        self.blob_exists(&rref, &base, digest)
    }

    fn push_blob(
        &self,
        reference: &str,
        digest: &Digest,
        size: u64,
        _media_type: &str,
        data: &mut dyn Read,
    ) -> Result<(), Error> {
        let rref = RegistryRef::parse(reference)?;
        let base = self.base_url(rref.api_host());
        if size <= MAX_METADATA_BYTES {
            let mut buf = Vec::new();
            let mut limited = data.take(MAX_METADATA_BYTES.saturating_add(1));
            limited.read_to_end(&mut buf)?;
            if buf.len() as u64 != size {
                return Err(Error::Mismatch(format!(
                    "upload blob {digest} size mismatch: expected {size}, got {}",
                    buf.len()
                )));
            }
            return self.upload_blob_bytes(&rref, &base, digest, &buf);
        }
        let (spool, mut f) = crate::private::file(&std::env::temp_dir(), "kf-reg-push")?;
        let copied = io::copy(&mut data.take(size.saturating_add(1)), &mut f)?;
        if copied != size {
            return Err(Error::Mismatch(format!(
                "upload blob {digest} size mismatch: expected {size}, copied {copied}"
            )));
        }
        drop(f);
        self.upload_blob_file(&rref, &base, digest, size, spool.path())
    }

    fn push_blob_file(
        &self,
        reference: &str,
        digest: &Digest,
        size: u64,
        _media_type: &str,
        path: &Path,
    ) -> Result<(), Error> {
        let rref = RegistryRef::parse(reference)?;
        let base = self.base_url(rref.api_host());
        self.upload_blob_file(&rref, &base, digest, size, path)
    }

    fn push_manifest(
        &self,
        reference: &str,
        media_type: &str,
        manifest_bytes: &[u8],
    ) -> Result<(), Error> {
        let rref = RegistryRef::parse(reference)?;
        let base = self.base_url(rref.api_host());
        self.put_manifest_bytes(&rref, &base, rref.manifest_ref(), media_type, manifest_bytes)
    }
}

/// Convenience function for standalone HTTP/HTTPS URL fetching with default TLS roots.
pub fn fetch_url(url: &str, out: &mut dyn Write) -> Result<HttpReply, Error> {
    static DEFAULT_CLIENT: OnceLock<RegistryClient> = OnceLock::new();
    DEFAULT_CLIENT
        .get_or_init(RegistryClient::default)
        .fetch_url(url, out)
}

// ---- 11. RegistrySource (`ImageSource` implementation for standalone builds) ----

#[derive(Debug, Clone)]
enum InFlightOutcome {
    Stored,
    Aborted,
    Failed(String),
}

#[derive(Debug)]
struct InFlightLayer {
    leader: RegistryRef,
    outcome: Mutex<Option<InFlightOutcome>>,
    cv: Condvar,
}

/// Standalone [`ImageSource`] backed by [`RegistryClient`], caching verified
/// manifests and configs in `<store>/registry-cache/` and pre-pulling missing
/// multi-layer `FROM` images in parallel into [`LocalStore`].
#[derive(Debug)]
pub struct RegistrySource {
    client: RegistryClient,
    store: Option<Arc<LocalStore>>,
    cache_dir: Option<PathBuf>,
    always_pull: bool,
    resolved_memo: Mutex<HashMap<String, (ResolvedImage, Vec<u8>)>>,
    configs_by_digest: Mutex<HashMap<Digest, Vec<u8>>>,
    origins_by_digest: Mutex<HashMap<Digest, RegistryRef>>,
    in_flight_layers: Mutex<HashMap<Digest, Arc<InFlightLayer>>>,
}

impl RegistrySource {
    /// Creates a [`RegistrySource`] backed by `client` and optional `store`.
    pub fn new(client: RegistryClient, store: Option<Arc<LocalStore>>) -> Self {
        let cache_dir = store.as_ref().map(|s| s.root().join("registry-cache"));
        if let Some(dir) = &cache_dir {
            let _ = crate::standalone::create_private_dir(dir);
            let _ = crate::standalone::create_private_dir(&dir.join("blobs"));
            let _ = crate::standalone::create_private_dir(&dir.join("origins"));
            let _ = crate::standalone::create_private_dir(&dir.join("tags"));
        }
        RegistrySource {
            client,
            store,
            cache_dir,
            always_pull: false,
            resolved_memo: Mutex::new(HashMap::new()),
            configs_by_digest: Mutex::new(HashMap::new()),
            origins_by_digest: Mutex::new(HashMap::new()),
            in_flight_layers: Mutex::new(HashMap::new()),
        }
    }

    /// Forces remote registry manifest resolution even when a tag is cached locally (`--pull`).
    pub fn with_always_pull(mut self, always_pull: bool) -> Self {
        self.always_pull = always_pull;
        self
    }

    /// Returns a reference to the underlying [`RegistryClient`].
    pub fn client(&self) -> &RegistryClient {
        &self.client
    }

    fn origin_for(
        &self,
        image: &ResolvedImage,
        blob_digest: &Digest,
    ) -> Result<RegistryRef, Error> {
        // Prefer the image's own declared repository over any digest-keyed cache entry
        // so shared base layers across stages never point at the wrong repository.
        if !image.reference.starts_with("sha256:")
            && Digest::parse(&image.reference).is_err()
            && let Ok(r) = RegistryRef::parse(&image.reference)
        {
            return Ok(r);
        }
        if let Some(r) = self
            .origins_by_digest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(blob_digest)
            .cloned()
        {
            return Ok(r);
        }
        if let Some(dir) = &self.cache_dir
            && let Some(r) =
                load_origin(dir, blob_digest).or_else(|| load_origin(dir, &image.config_digest))
        {
            return Ok(r);
        }
        Err(Error::NotFound(format!(
            "unknown registry origin for {}",
            image.reference
        )))
    }

    /// Deduplicates in-flight downloads of `layer.diff_id` across concurrent stages
    /// so shared base image layers are pulled and verified only once per build.
    fn pull_layer_once(
        &self,
        store: &LocalStore,
        rref: &RegistryRef,
        layer: &LayerBlob,
        abort: Option<&AtomicBool>,
    ) -> Result<(), Error> {
        self.pull_layer_once_tee(store, rref, layer, abort, None)
            .map(drop)
    }

    /// [`Self::pull_layer_once`], also copying the layer into `out` while this
    /// call performs the download. Returns `true` when `out` received the
    /// layer, `false` when the layer was already stored (or another call
    /// stored it), in which case `out` is untouched and must be read back.
    fn pull_layer_once_tee(
        &self,
        store: &LocalStore,
        rref: &RegistryRef,
        layer: &LayerBlob,
        abort: Option<&AtomicBool>,
        mut tee: Option<&mut dyn Write>,
    ) -> Result<bool, Error> {
        loop {
            if abort.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Ok(false);
            }
            if store.find_layer(&layer.diff_id)?.is_some() {
                return Ok(false);
            }
            let existing = {
                let mut map = self
                    .in_flight_layers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(flight) = map.get(&layer.diff_id) {
                    Ok(Arc::clone(flight))
                } else {
                    let flight = Arc::new(InFlightLayer {
                        leader: rref.clone(),
                        outcome: Mutex::new(None),
                        cv: Condvar::new(),
                    });
                    map.insert(layer.diff_id.clone(), Arc::clone(&flight));
                    Err(flight)
                }
            };
            match existing {
                Ok(flight) => {
                    let mut guard = flight.outcome.lock().unwrap_or_else(|e| e.into_inner());
                    while guard.is_none() {
                        guard = flight.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                    }
                    match guard.as_ref() {
                        Some(InFlightOutcome::Stored) => return Ok(false),
                        Some(InFlightOutcome::Aborted) => continue,
                        Some(InFlightOutcome::Failed(msg))
                            if flight.leader.registry == rref.registry
                                && flight.leader.repository == rref.repository =>
                        {
                            return Err(Error::Io(io::Error::other(msg.clone())));
                        }
                        _ => continue,
                    }
                }
                Err(flight) => {
                    struct FlightGuard<'a> {
                        map: &'a Mutex<HashMap<Digest, Arc<InFlightLayer>>>,
                        diff_id: &'a Digest,
                        flight: &'a Arc<InFlightLayer>,
                        result: Option<InFlightOutcome>,
                    }
                    impl Drop for FlightGuard<'_> {
                        fn drop(&mut self) {
                            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
                            if map
                                .get(self.diff_id)
                                .is_some_and(|cur| Arc::ptr_eq(cur, self.flight))
                            {
                                map.remove(self.diff_id);
                            }
                            drop(map);
                            let mut out = self
                                .flight
                                .outcome
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            *out = Some(self.result.take().unwrap_or(InFlightOutcome::Aborted));
                            self.flight.cv.notify_all();
                        }
                    }

                    let mut guard = FlightGuard {
                        map: &self.in_flight_layers,
                        diff_id: &layer.diff_id,
                        flight: &flight,
                        result: None,
                    };
                    if store.find_layer(&layer.diff_id)?.is_some() {
                        guard.result = Some(InFlightOutcome::Stored);
                        return Ok(false);
                    }
                    let tee_ref: Option<&mut dyn Write> =
                        tee.as_mut().map(|w| &mut **w as &mut dyn Write);
                    match self
                        .client
                        .import_layer_with_retry(store, rref, layer, abort, tee_ref)
                    {
                        Ok(true) => {
                            guard.result = Some(InFlightOutcome::Stored);
                            return Ok(true);
                        }
                        Ok(false) => {
                            guard.result = Some(InFlightOutcome::Aborted);
                            return Ok(false);
                        }
                        Err(e) => {
                            guard.result = Some(InFlightOutcome::Failed(e.to_string()));
                            return Err(e);
                        }
                    }
                }
            }
        }
    }
}

impl ImageSource for RegistrySource {
    fn resolve(&self, reference: &str, platform: &Platform) -> Result<ResolvedImage, Error> {
        let key = format!(
            "{reference}\n{}/{}/{}",
            platform.os, platform.architecture, platform.variant
        );
        if let Some((res, _)) = self
            .resolved_memo
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(res.clone());
        }

        let rref = RegistryRef::parse(reference)?;
        let (resolved, config_bytes, from_tag_cache) = if !self.always_pull
            && let (Some(dir), Some(store)) = (self.cache_dir.as_ref(), self.store.as_ref())
            && let Some((res, cfg)) =
                load_verified_tag_resolution(dir, store, &rref, reference, platform)
        {
            (res, cfg, true)
        } else {
            let (res, cfg) =
                self.client
                    .resolve_image(reference, platform, self.cache_dir.as_deref())?;
            (res, cfg, false)
        };
        if !from_tag_cache && let Some(dir) = &self.cache_dir {
            save_tag_resolution(dir, &rref, platform, &resolved);
        }

        {
            let mut origins = self
                .origins_by_digest
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            origins.insert(resolved.config_digest.clone(), rref.clone());
            origins.insert(resolved.manifest_digest.clone(), rref.clone());
            origins.insert(resolved.root_digest.clone(), rref.clone());
            for l in &resolved.layers {
                origins.insert(l.digest.clone(), rref.clone());
            }
        }
        if let Some(store) = &self.store {
            for layer in &resolved.layers {
                store.register_remote_layer(layer.diff_id.clone(), crate::cache_export::PendingRemoteLayer {
                    reference: reference.to_owned(), digest: layer.digest.clone(),
                    media_type: layer.media_type.clone(), size: layer.size,
                    backend: Arc::new(self.client.clone()),
                });
            }
        }
        self.configs_by_digest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(resolved.config_digest.clone(), config_bytes.clone());
        self.resolved_memo
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, (resolved.clone(), config_bytes));
        Ok(resolved)
    }

    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        if let Some(cfg) = self
            .configs_by_digest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&image.config_digest)
        {
            return Ok(cfg.clone());
        }
        if let Some(dir) = &self.cache_dir
            && let Some(cfg) = read_verified_cache_blob(dir, &image.config_digest)
        {
            return Ok(cfg);
        }
        let rref = self.origin_for(image, &image.config_digest)?;
        self.client.fetch_verified_blob_bytes(
            &rref,
            &image.config_digest,
            None,
            MAX_METADATA_BYTES,
            self.cache_dir.as_deref(),
        )
    }

    fn fetch_layer(
        &self,
        image: &ResolvedImage,
        layer: &LayerBlob,
        out: &mut dyn Write,
    ) -> Result<(), Error> {
        let rref = self.origin_for(image, &layer.digest)?;

        // When attached to a `LocalStore` and `image` has additional missing layers,
        // download the remaining layers concurrently (up to `PARALLEL_LAYERS` total
        // streams) directly into `LocalStore` while streaming `layer` into `out`!
        if let Some(store) = &self.store {
            let mut siblings = Vec::new();
            let mut seen = BTreeSet::new();
            seen.insert(layer.diff_id.clone());
            for l in &image.layers {
                if seen.insert(l.diff_id.clone()) && store.find_layer(&l.diff_id)?.is_none() {
                    siblings.push(l.clone());
                }
            }
            PULL.expect(std::iter::once(layer).chain(&siblings));
            if !siblings.is_empty() {
                siblings.sort_by_key(|a| std::cmp::Reverse(a.size));
                let next = AtomicUsize::new(0);
                let failed = AtomicBool::new(false);
                let bg_err: Mutex<Option<Error>> = Mutex::new(None);
                let bg_workers = (PARALLEL_LAYERS - 1).min(siblings.len());

                let fg_res = std::thread::scope(|s| {
                    for _ in 0..bg_workers {
                        s.spawn(|| {
                            loop {
                                if failed.load(Ordering::Relaxed) {
                                    return;
                                }
                                let idx = next.fetch_add(1, Ordering::Relaxed);
                                let Some(sib) = siblings.get(idx) else {
                                    return;
                                };
                                let r =
                                    self.pull_layer_once(store, &rref, sib, Some(&failed));
                                if let Err(e) = r {
                                    failed.store(true, Ordering::Relaxed);
                                    bg_err
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .get_or_insert(e);
                                    return;
                                }
                            }
                        });
                    }
                    let res =
                        self.pull_layer_once_tee(store, &rref, layer, None, Some(&mut *out));
                    if res.is_err() {
                        failed.store(true, Ordering::Relaxed);
                    }
                    res
                });

                let teed = fg_res?;
                if let Some(e) = bg_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
                    return Err(e);
                }
                store.flush()?;
                if !teed {
                    store.read_layer(&LayerId(layer.diff_id.to_string()), out)?;
                }
                return Ok(());
            }
            let teed = self.pull_layer_once_tee(store, &rref, layer, None, Some(out))?;
            store.flush()?;
            if !teed {
                store.read_layer(&LayerId(layer.diff_id.to_string()), out)?;
            }
            return Ok(());
        }

        self.client.download_layer_to(&rref, layer, out)
    }

    fn fetch_url(&self, url: &str, out: &mut dyn Write) -> Result<HttpReply, Error> {
        self.client.fetch_url(url, out)
    }
}

#[cfg(test)]
mod tests {

    /// `--strict-tls` against a plain-HTTP registry failed with only
    /// "received corrupt message of type InvalidContentType".
    #[test]
    fn a_tls_failure_names_the_flag_that_fixes_it() {
        let plain = super::net_error("io: received corrupt message of type InvalidContentType").to_string();
        assert!(plain.contains("--insecure-registry"), "{plain}");
        let ca = super::net_error("io: invalid peer certificate: UnknownIssuer").to_string();
        assert!(ca.contains("--registry-ca"), "{ca}");
        let other = super::net_error("io: connection refused").to_string();
        assert!(!other.contains("--"), "{other}");
    }

    #[test]
    fn docker_layer_types_get_their_oci_names_in_an_oci_manifest() {
        assert_eq!(
            super::oci_layer_media_type("application/vnd.docker.image.rootfs.diff.tar.gzip"),
            "application/vnd.oci.image.layer.v1.tar+gzip"
        );
        assert_eq!(
            super::oci_layer_media_type("application/vnd.docker.image.rootfs.diff.tar"),
            "application/vnd.oci.image.layer.v1.tar"
        );
        for kept in [
            "application/vnd.oci.image.layer.v1.tar+gzip",
            "application/vnd.oci.image.layer.v1.tar+zstd",
            "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
        ] {
            assert_eq!(super::oci_layer_media_type(kept), kept);
        }
    }
    use super::*;

    #[test]
    fn parses_all_reference_forms() {
        let r = RegistryRef::parse("alpine").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(r.repository, "library/alpine");
        assert_eq!(r.manifest_ref(), "latest");

        let r = RegistryRef::parse("alpine:3.21").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.repository, "library/alpine");
        assert_eq!(r.manifest_ref(), "3.21");

        let r = RegistryRef::parse("library/postgres:17").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.repository, "library/postgres");
        assert_eq!(r.manifest_ref(), "17");

        let r = RegistryRef::parse("index.docker.io/team/service:v2").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(r.repository, "team/service");
        assert_eq!(r.manifest_ref(), "v2");

        let r = RegistryRef::parse("ghcr.io/owner/repo:tag").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.api_host(), "ghcr.io");
        assert_eq!(r.repository, "owner/repo");
        assert_eq!(r.manifest_ref(), "tag");

        let d = format!("sha256:{}", "a".repeat(64));
        let r = RegistryRef::parse(&format!("registry:5000/repo@{d}")).unwrap();
        assert_eq!(r.registry, "registry:5000");
        assert_eq!(r.repository, "repo");
        assert_eq!(r.manifest_ref(), d);
        assert!(r.is_digest());
    }

    #[test]
    fn insecure_host_rules_cover_loopback_rfc1918_and_service_ports_only() {
        for h in [
            "localhost",
            "localhost:5000",
            "127.0.0.1:5000",
            "[::1]:5000",
            "10.1.2.3:5000",
            "172.16.5.4:5000",
            "192.168.1.20:5000",
            "[fd00::1]:5000",
            "registry:5000",
        ] {
            assert!(is_default_insecure_host(h), "{h} should allow plain HTTP");
        }
        for h in [
            "docker.io",
            "registry-1.docker.io",
            "index.docker.io",
            "ghcr.io",
            "quay.io:5000",
            "evil.localhost:5000",
            "8.8.8.8:5000",
        ] {
            assert!(
                !is_default_insecure_host(h),
                "{h} must require verified HTTPS"
            );
        }
    }

    #[test]
    fn parses_www_authenticate_case_insensitively() {
        let c = parse_www_authenticate(
            r#"bearer REALM="https://auth.example.io/token", Service="reg.example.io", scope="repository:team/app:pull,push""#,
        )
        .unwrap();
        assert_eq!(
            c,
            AuthChallenge::Bearer {
                realm: "https://auth.example.io/token".into(),
                service: "reg.example.io".into(),
                scope: Some("repository:team/app:pull,push".into()),
            }
        );
        assert_eq!(
            parse_www_authenticate("BASIC realm=\"Registry\"").unwrap(),
            AuthChallenge::Basic
        );
    }

    #[test]
    fn parses_multi_header_and_multi_challenge_preferring_bearer_and_scope_order() {
        // Multi-challenge single header with comma inside quoted Basic realm (H4).
        let multi_single = r#"Basic realm="Corp, Registry", Bearer realm="https://auth.io/token", service="reg.io", scope="repository:o/a:pull""#;
        assert_eq!(
            parse_www_authenticate(multi_single).unwrap(),
            AuthChallenge::Bearer {
                realm: "https://auth.io/token".into(),
                service: "reg.io".into(),
                scope: Some("repository:o/a:pull".into()),
            }
        );

        // Multiple WWW-Authenticate headers: Bearer wins over Basic (H4).
        let c = parse_www_authenticate_headers([
            r#"Basic realm="Registry""#,
            r#"Bearer realm="https://auth2.io/tok",service="reg2.io""#,
        ])
        .unwrap();
        assert_eq!(
            c,
            AuthChallenge::Bearer {
                realm: "https://auth2.io/tok".into(),
                service: "reg2.io".into(),
                scope: None,
            }
        );

        // Canonical scope normalizes action ordering (C4).
        assert_eq!(
            canonical_repo_scope("org/app", "push,pull"),
            canonical_repo_scope("org/app", "pull,push")
        );
        assert_eq!(
            canonical_repo_scope("org/app", "push,pull"),
            "repository:org/app:pull,push"
        );

        // Cache keys isolate insecure vs verified clients on the same host (L2).
        let secure_client = RegistryClient::new(RegistryConfig::default());
        let mut insecure_cfg = RegistryConfig::default();
        insecure_cfg.add_insecure_host("example.io:5000");
        let insecure_client = RegistryClient::new(insecure_cfg);
        assert_ne!(
            secure_client.host_cache_key("example.io:5000"),
            insecure_client.host_cache_key("example.io:5000")
        );
    }

    #[test]
    fn fetch_url_uses_verified_tls_ignoring_insecure_flags_and_blocks_https_downgrade() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use rustls::{ServerConfig, ServerConnection, StreamOwned};
        use std::net::TcpListener;

        const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBbzCCARagAwIBAgIUX7xDrrcp76QqVUoIebSTzMhlfXwwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKS2lyaVRlc3RDQTAgFw0yNjExMjkwMjUwMTFaGA8yMTI2MTEw
NTAyNTAxMVowFTETMBEGA1UEAwwKS2lyaVRlc3RDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABHAuKoiimitun+dtY1EUpPWOZgxQTOvm5MuVTkqrwfesi3Z1xrIy
TI/zTCXrHNDn7DZTnJCf8Vwm215ESHiWa8yjQjBAMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQfupJbNx5X6EZrZSVSSYmq2uYMsDAK
BggqhkjOPQQDAgNHADBEAiBINEasSv6RWC/a22EGP2ISjG3uUqUks/Qli/YYEgw9
4QIgHUeJIGtZzuQt5y1a/20jTWVYuy+tt2BI2H4Hr4BKH6g=
-----END CERTIFICATE-----";
        const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBfzCCASSgAwIBAgIUJdPiAVouRe2uOyiWR59hXflutoowCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKS2lyaVRlc3RDQTAgFw0yNjExMjkwMjUwMTFaGA8yMTI2MTEw
NTAyNTAxMVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAE0entuhMa6+gxcU4XclGMSFZtMzOb+smOg2DjMBDfCqOAVukCwTdN
JCiEeYO6VDF+AOtDRUErPcnxNqutGoaphaNRME8wGgYDVR0RBBMwEYIJbG9jYWxo
b3N0hwR/AAABMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQM
MAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0kAMEYCIQCk/dvLx+nKth54dv+vSql5
HmGuQGTcGqVU9hAfDY93yQIhAOEe7EJiNW0K8MxLPgVwH4x77zHlTm+hm9P3amdH
XVaA
-----END CERTIFICATE-----";
        const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2GR3RJKDC3wgeCYA
ciJJuMy9I9o2KrI62MCVwM8eL8yhRANCAATR6e26Exrr6DFxThdyUYxIVm0zM5v6
yY6DYOMwEN8Ko4BW6QLBN00kKIR5g7pUMX4A60NFQSs9yfE2q60ahqmF
-----END PRIVATE KEY-----";

        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca_cert = CertificateDer::from_pem_slice(TEST_CA_PEM.as_bytes()).unwrap();
        let cert = CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_slice(TEST_KEY_PEM.as_bytes()).unwrap();
        let srv_cfg = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert, ca_cert.clone()], key)
                .unwrap(),
        );

        let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in http_listener.incoming().flatten() {
                let mut s = s;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil");
            }
        });

        let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for tcp in tls_listener.incoming().flatten() {
                let cfg = Arc::clone(&srv_cfg);
                std::thread::spawn(move || {
                    let Ok(conn) = ServerConnection::new(cfg) else {
                        return;
                    };
                    let mut tls = StreamOwned::new(conn, tcp);
                    let mut buf = [0u8; 2048];
                    let Ok(n) = tls.read(&mut buf) else { return };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.starts_with("GET /downgrade ") {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{http_addr}/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()
                    };
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                });
            }
        });

        // 1. Even with allow_insecure=true, fetch_url MUST enforce verified TLS (H2).
        let cfg_insecure = RegistryConfig {
            allow_insecure: true,
            ..RegistryConfig::default()
        };
        let insecure_client = RegistryClient::new(cfg_insecure);
        assert!(
            insecure_client
                .fetch_url(&format!("https://{tls_addr}/ok"), &mut Vec::new())
                .is_err(),
            "fetch_url must reject untrusted cert even when allow_insecure=true"
        );

        // 2. With cert trusted in extra_roots, /ok succeeds over TLS,
        //    while HTTPS -> HTTP downgrade redirect MUST fail with Error::Refused (H3).
        let mut root_store_cfg = RegistryConfig {
            allow_insecure: true,
            ..RegistryConfig::default()
        };
        root_store_cfg.extra_roots.push(ca_cert);
        let verified_client = RegistryClient::new(root_store_cfg);
        let mut ok_body = Vec::new();
        let reply = verified_client
            .fetch_url(&format!("https://{tls_addr}/ok"), &mut ok_body)
            .unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(ok_body, b"ok");

        let downgrade_err = verified_client
            .fetch_url(&format!("https://{tls_addr}/downgrade"), &mut Vec::new())
            .unwrap_err();
        assert!(
            matches!(downgrade_err, Error::Refused(_)),
            "expected Refused on HTTPS->HTTP downgrade, got {downgrade_err:?}"
        );
    }

    #[test]
    fn checked_gz_and_zstd_reject_trailing_garbage() {
        let payload = b"hello pure rust registry client!".repeat(100);
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        let mut out = Vec::new();
        CheckedGz::new(BufReader::new(gz.as_slice()))
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, payload);

        let mut gz_garbage = gz.clone();
        gz_garbage.extend_from_slice(b"trailing-garbage");
        assert!(
            CheckedGz::new(BufReader::new(gz_garbage.as_slice()))
                .read_to_end(&mut Vec::new())
                .is_err()
        );

        let zst1 = ruzstd::encoding::compress_to_vec(
            &payload[..400],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let zst2 = ruzstd::encoding::compress_to_vec(
            &payload[400..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let multi_zst = [zst1, zst2].concat();
        let mut zout = Vec::new();
        CheckedZstd::new(BufReader::new(multi_zst.as_slice()))
            .read_to_end(&mut zout)
            .unwrap();
        assert_eq!(zout, payload);

        let mut zst_garbage = multi_zst;
        zst_garbage.push(0xff);
        assert!(
            CheckedZstd::new(BufReader::new(zst_garbage.as_slice()))
                .read_to_end(&mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn transient_dns_error_detection_matches_eai_again_only() {
        let try_again = ureq::Error::Io(io::Error::other(
            "failed to lookup address information: Try again",
        ));
        assert!(is_transient_dns_error(&try_again));

        let temp_res = ureq::Error::Io(io::Error::other(
            "Temporary failure in name resolution",
        ));
        assert!(is_transient_dns_error(&temp_res));

        let refused = ureq::Error::Io(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert!(!is_transient_dns_error(&refused));
    }

    #[test]
    fn stream_verify_distinguishes_transport_errors_from_corrupt_gzip() {
        struct StallingReader<'a>(&'a [u8], usize);
        impl Read for StallingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.1 < self.0.len() {
                    let n = (self.0.len() - self.1).min(buf.len());
                    buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
                    self.1 += n;
                    return Ok(n);
                }
                Err(io::Error::new(io::ErrorKind::TimedOut, "simulated stall"))
            }
        }

        let payload = b"retryable layer transport error test".repeat(64);
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        let layer = LayerBlob {
            digest: Digest::of(&gz),
            media_type: OCI_LAYER_GZIP.to_owned(),
            size: gz.len() as u64,
            diff_id: Digest::of(&payload),
        };

        let mut sink = Vec::new();
        let err = stream_verify_and_decompress_layer(
            StallingReader(&gz[..gz.len() / 2], 0),
            &layer,
            &mut sink,
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Io(ioe) if ioe.kind() == io::ErrorKind::TimedOut),
            "expected Error::Io(TimedOut), got {err:?}"
        );

        let truncated_err =
            stream_verify_and_decompress_layer(&gz[..gz.len() / 2], &layer, &mut Vec::new())
                .unwrap_err();
        assert!(
            matches!(truncated_err, Error::Mismatch(_)),
            "expected Error::Mismatch on truncated EOF stream, got {truncated_err:?}"
        );
    }

    #[test]
    fn registry_source_dedups_concurrent_shared_layers_and_prefers_image_origin() {
        use std::net::TcpListener;

        let payload = b"shared base tar payload bytes across stages".repeat(128);
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        let layer = LayerBlob {
            digest: Digest::of(&gz),
            media_type: OCI_LAYER_GZIP.to_owned(),
            size: gz.len() as u64,
            diff_id: Digest::of(&payload),
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let blob_gets = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let gets_c = Arc::clone(&blob_gets);
        let stop_c = Arc::clone(&stop);
        let gz_c = gz.clone();
        let digest_path = format!("/v2/org/repo-a/blobs/{}", layer.digest);
        let srv = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if first.starts_with("GET /v2/ ") {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        } else if first.starts_with(&format!("GET {digest_path} ")) {
                            gets_c.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(80));
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gz_c.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&gz_c);
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let root = std::env::temp_dir().join(format!(
            "kf-dedup-test-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let store = Arc::new(LocalStore::open(&root).unwrap());
        let mut cfg = RegistryConfig::default();
        cfg.insecure_hosts.insert(addr.to_string());
        let src = RegistrySource::new(RegistryClient::new(cfg), Some(Arc::clone(&store)));

        // Even if origins_by_digest points to repo-other, origin_for prefers image.reference!
        src.origins_by_digest
            .lock()
            .unwrap()
            .insert(layer.digest.clone(), RegistryRef::parse(&format!("{addr}/org/repo-other:v1")).unwrap());

        let img_a = ResolvedImage {
            reference: format!("{addr}/org/repo-a:v1"),
            root_digest: Digest::of(b"root-a"),
            manifest_digest: Digest::of(b"man-a"),
            config_digest: Digest::of(b"cfg-a"),
            layers: vec![layer.clone()],
        };
        let img_digest_only = ResolvedImage {
            reference: Digest::of(b"digest-only").to_string(),
            root_digest: Digest::of(b"root-d"),
            manifest_digest: Digest::of(b"man-d"),
            config_digest: Digest::of(b"cfg-d"),
            layers: vec![layer.clone()],
        };
        assert_eq!(
            src.origin_for(&img_a, &layer.digest).unwrap().repository,
            "org/repo-a"
        );
        assert_eq!(
            src.origin_for(&img_digest_only, &layer.digest).unwrap().repository,
            "org/repo-other"
        );

        std::thread::scope(|sc| {
            for _ in 0..3 {
                sc.spawn(|| {
                    let mut out = Vec::new();
                    src.fetch_layer(&img_a, &layer, &mut out).unwrap();
                    assert_eq!(out, payload);
                });
            }
        });
        assert_eq!(blob_gets.load(Ordering::SeqCst), 1);

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&root);
    }

    /// Manual A/B benchmark of the pull path (`RegistrySource` + `LocalStore`):
    /// one 64 MiB layer through `fetch_layer`, reporting `/proc/self/io`
    /// (rchar/wchar/read_bytes/write_bytes) and wall time, median of 3 runs.
    ///
    /// `cargo test --profile fast -p kiri-forge --lib bench_pull_layer -- --ignored --nocapture`
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "manual 64 MiB pull-path benchmark"]
    fn bench_pull_layer_io() {
        use std::net::TcpListener;
        use std::os::unix::io::AsRawFd;

        fn proc_io() -> [u64; 4] {
            // rchar, wchar, read_bytes, write_bytes
            let mut v = [0u64; 4];
            let text = std::fs::read_to_string("/proc/self/io").unwrap();
            for line in text.lines() {
                let Some((k, n)) = line.split_once(':') else { continue };
                let n: u64 = n.trim().parse().unwrap();
                match k {
                    "rchar" => v[0] = n,
                    "wchar" => v[1] = n,
                    "read_bytes" => v[2] = n,
                    "write_bytes" => v[3] = n,
                    _ => {}
                }
            }
            v
        }

        let mut payload = vec![0u8; 64 << 20];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in payload.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
        }
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        let layer = LayerBlob {
            digest: Digest::of(&gz),
            media_type: OCI_LAYER_GZIP.to_owned(),
            size: gz.len() as u64,
            diff_id: Digest::of(&payload),
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let gz_c = gz.clone();
        let digest_path = format!("/v2/org/repo-bench/blobs/{}", layer.digest);
        let srv = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if first.starts_with("GET /v2/ ") {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        } else if first.starts_with(&format!("GET {digest_path} ")) {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gz_c.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&gz_c);
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });

        let base = std::env::temp_dir().join(format!(
            "kf-bench-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let mut cfg = RegistryConfig::default();
        cfg.insecure_hosts.insert(addr.to_string());
        let img = ResolvedImage {
            reference: format!("{addr}/org/repo-bench:v1"),
            root_digest: Digest::of(b"root-bench"),
            manifest_digest: Digest::of(b"man-bench"),
            config_digest: Digest::of(b"cfg-bench"),
            layers: vec![layer.clone()],
        };

        let mut rows: Vec<(Duration, [u64; 4])> = Vec::new();
        for run in 0..3 {
            let root = base.join(format!("run{run}"));
            let store = Arc::new(LocalStore::open(&root).unwrap());
            let src = RegistrySource::new(RegistryClient::new(cfg.clone()), Some(Arc::clone(&store)));
            let out_path = base.join(format!("out{run}.tar"));
            let mut out = io::BufWriter::new(File::create(&out_path).unwrap());
            let before = proc_io();
            let t0 = Instant::now();
            src.fetch_layer(&img, &layer, &mut out).unwrap();
            let dt = t0.elapsed();
            out.flush().unwrap();
            drop(out);
            // Force writeback so write_bytes reflects this run's writes.
            if let Ok(d) = File::open(&root) {
                // SAFETY: `d` is a valid open descriptor for the duration of the call.
                unsafe { libc::syncfs(d.as_raw_fd()) };
            }
            let after = proc_io();
            let delta = [
                after[0] - before[0],
                after[1] - before[1],
                after[2] - before[2],
                after[3] - before[3],
            ];
            eprintln!(
                "run {run}: {:?} rchar={} wchar={} read_bytes={} write_bytes={}",
                dt, delta[0], delta[1], delta[2], delta[3]
            );
            assert_eq!(
                fs::metadata(&out_path).unwrap().len(),
                payload.len() as u64,
                "the layer reached `out` whole"
            );
            rows.push((dt, delta));
            drop(store);
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_file(&out_path);
        }
        rows.sort_by_key(|(d, _)| *d);
        let (dt, d) = &rows[1];
        let mib = |n: u64| format!("{:.1}", n as f64 / (1 << 20) as f64);
        eprintln!(
            "MEDIAN: {dt:?} rchar={} MiB wchar={} MiB read_bytes={} MiB write_bytes={} MiB",
            mib(d[0]), mib(d[1]), mib(d[2]), mib(d[3])
        );

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pull_layer_once_retries_when_leader_aborts() {
        use std::net::TcpListener;

        let payload = b"aborted leader recovery payload".repeat(64);
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        let layer = LayerBlob {
            digest: Digest::of(&gz),
            media_type: OCI_LAYER_GZIP.to_owned(),
            size: gz.len() as u64,
            diff_id: Digest::of(&payload),
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let gz_c = gz.clone();
        let digest_path = format!("/v2/org/repo-abort/blobs/{}", layer.digest);
        let srv = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if first.starts_with("GET /v2/ ") {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else if first.starts_with(&format!("GET {digest_path} ")) {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gz_c.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&gz_c);
                        } else {
                            let _ = s.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let root = std::env::temp_dir().join(format!(
            "kf-abort-leader-test-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let store = Arc::new(LocalStore::open(&root).unwrap());
        let mut cfg = RegistryConfig::default();
        cfg.insecure_hosts.insert(addr.to_string());
        let src = RegistrySource::new(RegistryClient::new(cfg), Some(Arc::clone(&store)));
        let rref = RegistryRef::parse(&format!("{addr}/org/repo-abort:v1")).unwrap();

        // Simulate an in-flight leader that exits with `Aborted` (never storing the layer).
        let flight = Arc::new(InFlightLayer {
            leader: rref.clone(),
            outcome: Mutex::new(None),
            cv: Condvar::new(),
        });
        src.in_flight_layers
            .lock()
            .unwrap()
            .insert(layer.diff_id.clone(), Arc::clone(&flight));

        std::thread::scope(|sc| {
            let waiter = sc.spawn(|| src.pull_layer_once(&store, &rref, &layer, None));
            std::thread::sleep(Duration::from_millis(30));
            src.in_flight_layers.lock().unwrap().remove(&layer.diff_id);
            *flight.outcome.lock().unwrap() = Some(InFlightOutcome::Aborted);
            flight.cv.notify_all();
            waiter.join().unwrap().unwrap();
        });
        assert!(store.find_layer(&layer.diff_id).unwrap().is_some());

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn credential_helpers_url_variants_list_wildcards_hub_split_and_oauth_fallback() {
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "kf-cred-helper-suite-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let bin_dir = root.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let write_helper = |name: &str, script: &str| {
            let p = bin_dir.join(format!("docker-credential-{name}"));
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        };

        // Helper 1 (`mockstore`): stores `https://dhi.io` (without `auths` stub),
        // `https://listed.example.io:8443/v2/custom` (only discoverable via `list`),
        // and Docker Hub `https://index.docker.io/v1/refresh-token` with non-`<token>` Username.
        // Also verifies augmented PATH includes `bin_dir` by calling a sibling tool `helper-subtool`.
        let subtool = bin_dir.join("helper-subtool");
        fs::write(&subtool, "#!/bin/sh\nprintf 'subtool-ok'\n").unwrap();
        fs::set_permissions(&subtool, fs::Permissions::from_mode(0o755)).unwrap();

        write_helper(
            "mockstore",
            "#!/bin/sh\n\
             set -eu\n\
             [ \"$(helper-subtool)\" = \"subtool-ok\" ] || exit 1\n\
             case \"${1:-}\" in\n\
               list)\n\
                 printf '%s' '{\"https://dhi.io\":\"dhi-user\",\"https://listed.example.io:8443/v2/custom\":\"list-user\",\"https://index.docker.io/v1/refresh-token\":\"hub-sso-user\"}'\n\
                 ;;\n\
               get)\n\
                 key=$(cat)\n\
                 case \"$key\" in\n\
                   'https://dhi.io') printf '%s' '{\"Username\":\"dhi-user\",\"Secret\":\"dhi-secret\"}' ;;\n\
                   'https://listed.example.io:8443/v2/custom') printf '%s' '{\"Username\":\"list-user\",\"Secret\":\"list-secret\"}' ;;\n\
                   'https://index.docker.io/v1/refresh-token') printf '%s' '{\"Username\":\"hub-sso-user\",\"Secret\":\"oauth-refresh-jwt\"}' ;;\n\
                   *) exit 1 ;;\n\
                 esac\n\
                 ;;\n\
               *) exit 1 ;;\n\
             esac\n",
        );

        // Helper 2 (`mockwild`): dynamic non-listing helper (`list` exits 1), echoes queried server.
        write_helper(
            "mockwild",
            "#!/bin/sh\n\
             [ \"${1:-}\" = \"get\" ] || exit 1\n\
             key=$(cat)\n\
             case \"$key\" in\n\
               'https://123456.dkr.ecr.us-east-1.amazonaws.com/v2/') printf '%s' '{\"Username\":\"AWS\",\"Secret\":\"ecr-specific-tok\"}' ;;\n\
               'us-docker.pkg.dev') printf '%s' '{\"Username\":\"_json_key\",\"Secret\":\"gcp-tok\"}' ;;\n\
               *) exit 1 ;;\n\
             esac\n",
        );
        write_helper(
            "mockawsbroad",
            "#!/bin/sh\n\
             printf '%s' '{\"Username\":\"AWS\",\"Secret\":\"wrong-broad-tok\"}'\n",
        );

        // Helper 3 (`mockhubpat`): returns Docker Desktop `access-token` split key.
        write_helper(
            "mockhubpat",
            "#!/bin/sh\n\
             [ \"${1:-}\" = \"get\" ] || exit 1\n\
             key=$(cat)\n\
             if [ \"$key\" = \"https://index.docker.io/v1/access-token\" ]; then\n\
               printf '%s' '{\"Username\":\"pat-user\",\"Secret\":\"dckr_pat_123\"}'\n\
             else\n\
               exit 1\n\
             fi\n",
        );

        fs::write(
            root.join("config.json"),
            serde_json::to_vec(&json!({
                "credsStore": "mockstore",
                "credHelpers": {
                    "*.pkg.dev": "mockwild",
                    "*.amazonaws.com": "mockawsbroad",
                    "https://*.dkr.ecr.us-east-1.amazonaws.com": "mockwild",
                    "docker.io": "mockhubpat"
                },
                "auths": {
                    "inline.example.io": {},
                    "https://inline.example.io/v2/": {
                        "auth": b64::encode(b"inline-u:inline-p")
                    }
                },
                "HttpHeaders": {
                    "X-Custom-Client": "forge-test",
                    "Authorization": "Bearer must-be-filtered",
                    "Host": "evil.example.com",
                    "X-Bad-CRLF": "line1\r\nline2"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. `credsStore` resolves `https://dhi.io` even with no `auths` entry for `dhi.io`.
        let dhi = load_registry_credentials("dhi.io", Some(&root)).unwrap();
        assert_eq!(dhi.username, "dhi-user");
        assert_eq!(dhi.password, "dhi-secret");

        // 2. `credsStore` falls back to `<helper> list` for custom stored server URLs.
        let listed = load_registry_credentials("listed.example.io:8443", Some(&root)).unwrap();
        assert_eq!(listed.username, "list-user");
        assert_eq!(listed.password, "list-secret");

        // 3. `credHelpers` supports `*.domain` wildcards, enforces dot boundary, and picks longest suffix.
        let gcp = load_registry_credentials("us-docker.pkg.dev", Some(&root)).unwrap();
        assert_eq!(gcp.username, "_json_key");
        assert_eq!(gcp.password, "gcp-tok");
        assert!(load_registry_credentials("evilpkg.dev", Some(&root)).is_none());

        let ecr =
            load_registry_credentials("123456.dkr.ecr.us-east-1.amazonaws.com", Some(&root))
                .unwrap();
        assert_eq!(ecr.password, "ecr-specific-tok");

        // 4. Docker Hub `access-token` (`credHelpers`) and `refresh-token` (`credsStore` SSO).
        let hub_pat = load_registry_credentials("docker.io", Some(&root)).unwrap();
        assert_eq!(hub_pat.username, "pat-user");
        assert_eq!(hub_pat.password, "dckr_pat_123");
        assert!(hub_pat.identity_token.is_empty());

        let sso_dir = root.join("sso");
        fs::create_dir_all(sso_dir.join("bin")).unwrap();
        fs::copy(
            bin_dir.join("docker-credential-mockstore"),
            sso_dir.join("bin/docker-credential-mockstore"),
        )
        .unwrap();
        fs::copy(&subtool, sso_dir.join("bin/helper-subtool")).unwrap();
        fs::write(
            sso_dir.join("config.json"),
            b"{\"credsStore\":\"mockstore\",\"auths\":{\"https://index.docker.io/v1/\":{}}}",
        )
        .unwrap();
        let hub_sso = load_registry_credentials("index.docker.io", Some(&sso_dir)).unwrap();
        assert_eq!(hub_sso.username, "hub-sso-user");
        assert_eq!(hub_sso.identity_token, "oauth-refresh-jwt");
        assert!(hub_sso.password.is_empty());

        // 5. Multiple matching `auths` keys skip empty `{}` stub to find populated entry.
        let inl = load_registry_credentials("inline.example.io", Some(&root)).unwrap();
        assert_eq!(inl.username, "inline-u");
        assert_eq!(inl.password, "inline-p");

        // 6. `daemon.json` `insecure-registries` & `HttpHeaders` filtering + OAuth2 POST->GET fallback.
        let daemon_json = root.join("daemon.json");
        fs::write(
            &daemon_json,
            b"{\"insecure-registries\":[\"http://reg.corp.example:5000/\"]}",
        )
        .unwrap();
        let mut reg_cfg = RegistryConfig {
            docker_config_dir: Some(root.clone()),
            ..RegistryConfig::default()
        };
        reg_cfg.add_daemon_json(&daemon_json);
        assert!(reg_cfg.is_insecure("reg.corp.example:5000"));
        assert!(!reg_cfg.is_insecure("docker.io"));

        let headers = load_registry_http_headers(Some(&root));
        assert_eq!(
            headers,
            vec![("X-Custom-Client".to_owned(), "forge-test".to_owned())]
        );

        // Live Bearer server that rejects OAuth2 `POST /token` with 405 and accepts `GET /token` Basic `<token>:tok-secret`,
        // while verifying `X-Custom-Client: forge-test` arrives on registry requests.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        write_helper(
            "mocktok",
            "#!/bin/sh\nprintf '%s' '{\"Username\":\"<token>\",\"Secret\":\"tok-secret\"}'\n",
        );
        let tok_dir = root.join("tokcfg");
        fs::create_dir_all(tok_dir.join("bin")).unwrap();
        fs::copy(
            bin_dir.join("docker-credential-mocktok"),
            tok_dir.join("bin/docker-credential-mocktok"),
        )
        .unwrap();
        fs::write(
            tok_dir.join("config.json"),
            serde_json::to_vec(&json!({
                "credsStore": "mocktok",
                "HttpHeaders": { "X-Custom-Client": "forge-test" }
            }))
            .unwrap(),
        )
        .unwrap();

        let cfg_blob = br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
        let cfg_digest = Digest::of(cfg_blob);
        let man_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": { "mediaType": OCI_CONFIG, "digest": cfg_digest.as_str(), "size": cfg_blob.len() },
            "layers": []
        }))
        .unwrap();
        let saw_custom_hdr = Arc::new(AtomicBool::new(false));
        let saw_post_405 = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let saw_hdr_c = Arc::clone(&saw_custom_hdr);
        let saw_post_c = Arc::clone(&saw_post_405);
        let stop_c = Arc::clone(&stop);
        let cfg_digest_srv = cfg_digest.clone();
        let want_basic = format!("Basic {}", b64::encode(b"<token>:tok-secret"));
        let srv = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if req
                            .lines()
                            .any(|l| l.eq_ignore_ascii_case("x-custom-client: forge-test"))
                        {
                            saw_hdr_c.store(true, Ordering::SeqCst);
                        }
                        let has_bearer = req
                            .lines()
                            .any(|l| l.eq_ignore_ascii_case("authorization: Bearer issued-jwt"));
                        let has_basic = req.lines().any(|l| {
                            l.to_ascii_lowercase()
                                == format!("authorization: {}", want_basic.to_ascii_lowercase())
                        });
                        if first.starts_with("GET /v2/ ") {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else if first.starts_with("POST /token ") {
                            saw_post_c.store(true, Ordering::SeqCst);
                            let _ = s.write_all(
                                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else if first.starts_with("GET /token") {
                            if has_basic {
                                let body = b"{\"token\":\"issued-jwt\"}";
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = s.write_all(hdr.as_bytes());
                                let _ = s.write_all(body);
                            } else {
                                let _ = s.write_all(
                                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                        } else if !has_bearer {
                            let hdr = format!(
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = s.write_all(hdr.as_bytes());
                        } else if first.starts_with("GET /v2/app/manifests/v1 ") {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {OCI_MANIFEST}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                man_bytes.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&man_bytes);
                        } else if first.starts_with(&format!("GET /v2/app/blobs/{cfg_digest_srv} ")) {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                cfg_blob.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(cfg_blob);
                        } else {
                            let _ = s.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let client = RegistryClient::new(RegistryConfig {
            docker_config_dir: Some(tok_dir),
            ..RegistryConfig::default()
        });
        let (resolved, got_cfg) = client
            .resolve_image(
                &format!("{addr}/app:v1"),
                &Platform {
                    os: "linux".into(),
                    architecture: "amd64".into(),
                    variant: String::new(),
                },
                None,
            )
            .unwrap();
        assert_eq!(resolved.config_digest, cfg_digest);
        assert_eq!(got_cfg, cfg_blob);
        assert!(saw_post_405.load(Ordering::SeqCst));
        assert!(saw_custom_hdr.load(Ordering::SeqCst));

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn strict_tls_and_per_host_registry_ca_enforce_verified_https() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use rustls::{ServerConfig, ServerConnection, StreamOwned};
        use std::net::TcpListener;

        // 1. strict_tls disables default insecure fallback on private / loopback / short hosts,
        //    while still allowing explicit --insecure-registry entries.
        let mut strict = RegistryConfig {
            strict_tls: true,
            ..RegistryConfig::default()
        };
        assert!(!strict.is_insecure("127.0.0.1:5000"));
        assert!(!strict.is_insecure("10.0.0.5:5000"));
        assert!(!strict.is_insecure("docker-registry:5000"));
        strict.add_insecure_host("docker-registry:5000");
        assert!(strict.is_insecure("docker-registry:5000"));
        assert!(!strict.is_insecure("10.0.0.5:5000"));

        // 2. Invalid/empty PEM is rejected cleanly.
        assert!(strict.add_host_ca_pem_bytes("registry.internal", b"not a pem").is_err());
        assert!(strict.add_host_ca_pem_bytes("bad host!!", b"").is_err());

        // 3. Spin up a local TLS server using a private CA and verify:
        //    - strict_tls without CA fails TLS verification (no plain-HTTP fallback);
        //    - host_roots scoped to this host succeeds with verified TLS (even when strict_tls=false);
        //    - host_roots scoped to another host still fails TLS verification;
        //    - fetch_url does NOT trust registry-scoped host_roots.
        const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBbzCCARagAwIBAgIUX7xDrrcp76QqVUoIebSTzMhlfXwwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKS2lyaVRlc3RDQTAgFw0yNjExMjkwMjUwMTFaGA8yMTI2MTEw
NTAyNTAxMVowFTETMBEGA1UEAwwKS2lyaVRlc3RDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABHAuKoiimitun+dtY1EUpPWOZgxQTOvm5MuVTkqrwfesi3Z1xrIy
TI/zTCXrHNDn7DZTnJCf8Vwm215ESHiWa8yjQjBAMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQfupJbNx5X6EZrZSVSSYmq2uYMsDAK
BggqhkjOPQQDAgNHADBEAiBINEasSv6RWC/a22EGP2ISjG3uUqUks/Qli/YYEgw9
4QIgHUeJIGtZzuQt5y1a/20jTWVYuy+tt2BI2H4Hr4BKH6g=
-----END CERTIFICATE-----";
        const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBfzCCASSgAwIBAgIUJdPiAVouRe2uOyiWR59hXflutoowCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKS2lyaVRlc3RDQTAgFw0yNjExMjkwMjUwMTFaGA8yMTI2MTEw
NTAyNTAxMVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAE0entuhMa6+gxcU4XclGMSFZtMzOb+smOg2DjMBDfCqOAVukCwTdN
JCiEeYO6VDF+AOtDRUErPcnxNqutGoaphaNRME8wGgYDVR0RBBMwEYIJbG9jYWxo
b3N0hwR/AAABMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQM
MAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0kAMEYCIQCk/dvLx+nKth54dv+vSql5
HmGuQGTcGqVU9hAfDY93yQIhAOEe7EJiNW0K8MxLPgVwH4x77zHlTm+hm9P3amdH
XVaA
-----END CERTIFICATE-----";
        const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2GR3RJKDC3wgeCYA
ciJJuMy9I9o2KrI62MCVwM8eL8yhRANCAATR6e26Exrr6DFxThdyUYxIVm0zM5v6
yY6DYOMwEN8Ko4BW6QLBN00kKIR5g7pUMX4A60NFQSs9yfE2q60ahqmF
-----END PRIVATE KEY-----";

        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca_cert = CertificateDer::from_pem_slice(TEST_CA_PEM.as_bytes()).unwrap();
        let cert = CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_slice(TEST_KEY_PEM.as_bytes()).unwrap();
        let srv_cfg = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert, ca_cert], key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host_port = format!("127.0.0.1:{}", addr.port());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                        let Ok(conn) = ServerConnection::new(Arc::clone(&srv_cfg)) else {
                            continue;
                        };
                        let mut tls = StreamOwned::new(conn, tcp);
                        let mut buf = [0u8; 4096];
                        if tls.read(&mut buf).is_ok() {
                            let _ = tls.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                            );
                            let _ = tls.flush();
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // Strict TLS without custom CA must fail TLS handshake.
        let client_no_ca = RegistryClient::new(RegistryConfig {
            strict_tls: true,
            ..RegistryConfig::default()
        });
        assert_eq!(client_no_ca.base_url(&host_port), format!("https://{host_port}"));
        let res_no_ca = client_no_ca
            .agent_for_url(&format!("https://{host_port}/v2/"), Some(&host_port))
            .get(&format!("https://{host_port}/v2/"))
            .call();
        assert!(res_no_ca.is_err(), "strict TLS without CA must reject untrusted cert");

        // Adding per-host CA (even with strict_tls=false) disables default-insecure bypass
        // and verifies TLS against the custom CA.
        let mut ca_cfg = RegistryConfig::default();
        ca_cfg
            .add_host_ca_pem_bytes(&host_port, TEST_CA_PEM.as_bytes())
            .unwrap();
        assert!(!ca_cfg.is_insecure(&host_port));
        let client_with_ca = RegistryClient::new(ca_cfg);
        let ok = client_with_ca
            .agent_for_url(&format!("https://{host_port}/v2/"), Some(&host_port))
            .get(&format!("https://{host_port}/v2/"))
            .call();
        assert!(ok.is_ok(), "per-host CA must allow verified HTTPS: {ok:?}");

        // Registry-scoped host CA must NOT leak to fetch_url (`ADD https://...`).
        let mut sink = Vec::new();
        assert!(
            client_with_ca
                .fetch_url(&format!("https://{host_port}/file"), &mut sink)
                .is_err(),
            "per-host registry CA must not be trusted by fetch_url"
        );

        // Bare-host CA (without port) also matches host:port.
        let mut bare_ca_cfg = RegistryConfig {
            strict_tls: true,
            ..RegistryConfig::default()
        };
        bare_ca_cfg
            .add_host_ca_pem_bytes("127.0.0.1", TEST_CA_PEM.as_bytes())
            .unwrap();
        let client_bare_ca = RegistryClient::new(bare_ca_cfg);
        let ok_bare = client_bare_ca
            .agent_for_url(&format!("https://{host_port}/v2/"), Some(&host_port))
            .get(&format!("https://{host_port}/v2/"))
            .call();
        assert!(ok_bare.is_ok(), "bare-host CA must match host:port: {ok_bare:?}");

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    }

    /// A: two 0.4 s credential helpers, two threads, two registries.
    /// Whole-mutex `credentials_for` serializes them (~0.8 s); a
    /// double-checked memo lets both helpers run at once (~0.4 s).
    #[cfg(unix)]
    #[test]
    #[ignore = "timing benchmark: run with --ignored --nocapture"]
    fn bench_credentials_for_two_helpers_run_in_parallel() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "kf-cred-bench-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let bin_dir = root.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        for (helper, user) in [("slowone", "u-one"), ("slowtwo", "u-two")] {
            let p = bin_dir.join(format!("docker-credential-{helper}"));
            fs::write(
                &p,
                format!(
                    "#!/bin/sh\n\
                     sleep 0.4\n\
                     [ \"${{1:-}}\" = get ] || exit 1\n\
                     cat >/dev/null\n\
                     printf '%s' '{{\"Username\":\"{user}\",\"Secret\":\"pw-{user}\"}}'\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            root.join("config.json"),
            serde_json::to_vec(&json!({
                "credHelpers": { "one.test": "slowone", "two.test": "slowtwo" }
            }))
            .unwrap(),
        )
        .unwrap();

        let run_once = || {
            let client = Arc::new(RegistryClient::new(RegistryConfig {
                docker_config_dir: Some(root.clone()),
                ..RegistryConfig::default()
            }));
            let start = Instant::now();
            let workers: Vec<_> = ["one.test", "two.test"]
                .into_iter()
                .map(|reg| {
                    let client = Arc::clone(&client);
                    std::thread::spawn(move || client.credentials_for(reg))
                })
                .collect();
            let got: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            let elapsed = start.elapsed();
            assert_eq!(got[0].as_ref().unwrap().username, "u-one");
            assert_eq!(got[1].as_ref().unwrap().username, "u-two");
            elapsed
        };

        let mut runs = [run_once(), run_once(), run_once()];
        runs.sort();
        eprintln!(
            "BENCH credentials_for 2x0.4s helpers on 2 threads: median {:?} (runs {:?})",
            runs[1], runs
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// A: 32 MiB of gzip output into a write-counting sink. `io::copy` writes
    /// its 8 KiB buffer (~4096 calls); a 256 KiB read buffer cuts that ~32x.
    #[test]
    #[ignore = "timing benchmark: run with --ignored --nocapture"]
    fn bench_decompress_gzip_32mib_write_calls() {
        struct CountingWriter {
            writes: usize,
            bytes: u64,
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                self.bytes += buf.len() as u64;
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        use flate2::Compression;
        use flate2::write::GzEncoder;

        const SIZE: usize = 32 << 20;
        let mut raw = Vec::with_capacity(SIZE);
        let mut x = 0x1234_5678u32;
        while raw.len() < SIZE {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            raw.extend_from_slice(&x.to_le_bytes());
        }
        raw.truncate(SIZE);
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw).unwrap();
        let blob = enc.finish().unwrap();

        let media_type = "application/vnd.oci.image.layer.v1.tar+gzip";
        let mut samples = Vec::new();
        for _ in 0..3 {
            let mut out = CountingWriter { writes: 0, bytes: 0 };
            let start = Instant::now();
            super::decompress_blob_slice(media_type, &blob, &mut out).unwrap();
            samples.push((start.elapsed(), out.writes, out.bytes));
        }
        samples.sort_by_key(|s| s.0);
        let (median, writes, bytes) = samples[1];
        assert_eq!(bytes, SIZE as u64);
        eprintln!(
            "BENCH decompress_blob_slice gzip 32 MiB: median {median:?}, writes {writes} (runs: {}, {}, {})",
            samples[0].1, samples[1].1, samples[2].1
        );
    }
}
