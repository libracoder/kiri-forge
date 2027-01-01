use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::cache::StepCache;
use crate::cache_export::{
    CacheBuildData, CacheMode, ExportStats, ImportStats, MAX_CACHE_METADATA_BYTES,
    PendingRemoteLayer, RegistryCacheBackend, export_cache_to_registry,
    import_cache_metadata_from_registry,
};
use crate::cache_mounts::{self, MountArchive};
use crate::ports::{Digest, Error};
use crate::standalone::LocalStore;

const SERVICE: &str = "twirp/github.actions.results.api.v1.CacheService/";
const FORMAT: &str = "kiri-forge-gha-1";
const CHUNK: usize = 8 * 1024 * 1024;
const MAX_RPC_BYTES: u64 = 64 * 1024;
const MAX_ATTEMPTS: usize = 5;

#[derive(Clone, PartialEq, Eq)]
pub struct GhaOptions {
    pub scope: String,
    pub timeout: Duration,
    url: Option<String>,
    token: Option<String>,
}

impl fmt::Debug for GhaOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GhaOptions")
            .field("scope", &self.scope)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl GhaOptions {
    pub fn parse(mut attrs: BTreeMap<String, String>) -> Result<Self, String> {
        if attrs.remove("version").is_some_and(|v| v != "2") {
            return Err("type=gha supports only version=2".into());
        }
        let scope = attrs.remove("scope").unwrap_or_else(|| "buildkit".into());
        if scope.is_empty() || scope.len() > 512 {
            return Err("type=gha scope must contain 1 to 512 bytes".into());
        }
        let timeout = attrs
            .remove("timeout")
            .map(|v| parse_duration(&v))
            .transpose()?
            .unwrap_or(Duration::from_secs(600));
        let url = attrs.remove("url_v2");
        let token = attrs.remove("token");
        if !attrs.is_empty() {
            return Err("unsupported type=gha option (supported: scope, version, url_v2, token, timeout, mode, ignore-error)".into());
        }
        if let Some(url) = &url {
            validate_url(url).map_err(|_| {
                "invalid type=gha url_v2 (HTTPS required except loopback HTTP)".to_owned()
            })?;
        }
        if token
            .as_ref()
            .is_some_and(|t| t.is_empty() || !valid_token(t))
        {
            return Err("invalid type=gha token".into());
        }
        Ok(Self {
            scope,
            timeout,
            url,
            token,
        })
    }

    pub fn resolve(&self) -> Result<GhaCache, Error> {
        let url = self
            .url
            .clone()
            .or_else(|| std::env::var("ACTIONS_RESULTS_URL").ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| refused("type=gha requires url_v2 or ACTIONS_RESULTS_URL"))?;
        validate_url(&url)?;
        let token = self
            .token
            .clone()
            .or_else(|| std::env::var("ACTIONS_RUNTIME_TOKEN").ok())
            .filter(|s| !s.is_empty() && valid_token(s))
            .ok_or_else(|| refused("type=gha requires token or ACTIONS_RUNTIME_TOKEN"))?;
        Ok(GhaCache {
            scope: self.scope.clone(),
            url: url.trim_end_matches('/').to_owned(),
            token,
            timeout: self.timeout,
            agent: crate::registry::shared_verified_agent(),
            uploads: Mutex::new(HashMap::new()),
            mounts: Mutex::new(Vec::new()),
            operation_deadline: Mutex::new(None),
        })
    }
}

fn valid_token(token: &str) -> bool {
    token.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let mut rest = s;
    let mut seconds = 0.0f64;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let value: f64 = rest[..end]
            .parse()
            .map_err(|_| "invalid type=gha timeout".to_owned())?;
        rest = &rest[end..];
        let (unit, multiplier) = [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)]
            .into_iter()
            .find(|(u, _)| rest.starts_with(u))
            .ok_or_else(|| "invalid type=gha timeout (use ms, s, m, or h)".to_owned())?;
        seconds += value * multiplier;
        rest = &rest[unit.len()..];
    }
    if !seconds.is_finite() || seconds <= 0.0 || seconds > 86400.0 {
        return Err("type=gha timeout must be positive and at most 24h".into());
    }
    Ok(Duration::from_secs_f64(seconds))
}

fn refused(message: impl Into<String>) -> Error {
    Error::Refused(message.into())
}

fn validate_url(url: &str) -> Result<(), Error> {
    let uri: ureq::http::Uri = url
        .parse()
        .map_err(|_| refused("invalid GitHub cache URL"))?;
    let host = uri
        .host()
        .ok_or_else(|| refused("invalid GitHub cache URL"))?;
    let local = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
    if uri.authority().is_some_and(|a| a.as_str().contains('@'))
        || !(uri.scheme_str() == Some("https") || local && uri.scheme_str() == Some("http"))
        || url.contains('#')
    {
        return Err(refused(
            "GitHub cache URLs require HTTPS (except loopback HTTP) and no userinfo",
        ));
    }
    Ok(())
}

pub struct GhaCache {
    scope: String,
    url: String,
    token: String,
    timeout: Duration,
    agent: ureq::Agent,
    uploads: Mutex<HashMap<String, String>>,
    mounts: Mutex<Vec<MountArchive>>,
    operation_deadline: Mutex<Option<Instant>>,
}

struct Operation<'a>(&'a GhaCache);

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        *self
            .0
            .operation_deadline
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }
}

impl fmt::Debug for GhaCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GhaCache")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

struct Entry {
    key: String,
    url: String,
}

impl GhaCache {
    fn operation(&self) -> Operation<'_> {
        *self
            .operation_deadline
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Instant::now() + self.timeout);
        Operation(self)
    }

    fn deadline(&self) -> Instant {
        self.operation_deadline
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unwrap_or_else(|| Instant::now() + self.timeout)
    }

    fn prefix(&self) -> String {
        format!("{FORMAT}-{}", Digest::of(self.scope.as_bytes()).hex())
    }

    fn index_key(&self) -> String {
        format!("{}-index-", self.prefix())
    }

    fn blob_key(&self, digest: &Digest) -> String {
        format!("{}-blob-{}", self.prefix(), digest.hex())
    }

    fn remaining(&self, deadline: Instant) -> Result<Duration, Error> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| refused("GitHub cache operation timed out"))
    }

    fn retry(&self, deadline: Instant, attempt: usize, after: Option<&str>) -> Result<(), Error> {
        if attempt + 1 >= MAX_ATTEMPTS {
            return Err(refused("GitHub cache request failed after retries"));
        }
        let delay = after
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or_else(|| Duration::from_millis(100 * (1 << attempt)));
        if delay >= self.remaining(deadline)? {
            return Err(refused("GitHub cache retry exceeds operation timeout"));
        }
        std::thread::sleep(delay);
        Ok(())
    }

    fn rpc(&self, method: &str, body: &Value, deadline: Instant) -> Result<Value, Error> {
        let bytes =
            serde_json::to_vec(body).map_err(|_| refused("invalid GitHub cache request"))?;
        let url = format!("{}/{SERVICE}{method}", self.url);
        for attempt in 0..MAX_ATTEMPTS {
            let result = self
                .agent
                .post(&url)
                .header("Authorization", &format!("Bearer {}", self.token))
                .header("Content-Type", "application/json")
                .config()
                .timeout_global(Some(self.remaining(deadline)?))
                .build()
                .send(&bytes);
            let mut response = match result {
                Ok(r) => r,
                Err(_) => {
                    self.retry(deadline, attempt, None)?;
                    continue;
                }
            };
            let status = response.status().as_u16();
            if status == 429 || status >= 500 {
                let after = response
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                drop(response);
                self.retry(deadline, attempt, after.as_deref())?;
                continue;
            }
            let mut buf = Vec::new();
            response
                .body_mut()
                .as_reader()
                .take(MAX_RPC_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|_| refused("failed to read GitHub cache response"))?;
            if buf.len() as u64 > MAX_RPC_BYTES {
                return Err(refused("GitHub cache response exceeds metadata limit"));
            }
            let value: Value = serde_json::from_slice(&buf)
                .map_err(|_| refused("invalid GitHub cache response"))?;
            if !(200..300).contains(&status) {
                if value["code"].as_str() == Some("already_exists") {
                    return Ok(json!({"duplicate": true}));
                }
                return Err(refused(format!(
                    "GitHub cache {method} failed (HTTP {status})"
                )));
            }
            return Ok(value);
        }
        Err(refused("GitHub cache request failed"))
    }

    fn load(&self, key: &str, prefix: bool, deadline: Instant) -> Result<Option<Entry>, Error> {
        let reply = self.rpc(
            "GetCacheEntryDownloadURL",
            &json!({
                "key": key, "restore_keys": if prefix { vec![key] } else { Vec::<&str>::new() },
                "version": Digest::of(FORMAT.as_bytes()).hex(),
            }),
            deadline,
        )?;
        match reply["ok"].as_bool() {
            Some(false) => Ok(None),
            Some(true) => {
                let matched = reply["matched_key"]
                    .as_str()
                    .ok_or_else(|| refused("GitHub cache response has no matched key"))?;
                if !(matched == key || prefix && matched.starts_with(key)) {
                    return Err(refused("GitHub cache returned a different cache key"));
                }
                let url = reply["signed_download_url"]
                    .as_str()
                    .ok_or_else(|| refused("GitHub cache response has no download URL"))?;
                validate_url(url)?;
                Ok(Some(Entry {
                    key: matched.into(),
                    url: url.into(),
                }))
            }
            None => Err(refused("invalid GitHub cache lookup response")),
        }
    }

    fn download(
        &self,
        mut entry: Entry,
        out: &mut dyn Write,
        max: u64,
        deadline: Instant,
    ) -> Result<u64, Error> {
        for attempt in 0..MAX_ATTEMPTS {
            let result = self
                .agent
                .get(&entry.url)
                .config()
                .timeout_global(Some(self.remaining(deadline)?))
                .build()
                .call();
            let mut response = match result {
                Ok(r) => r,
                Err(_) => {
                    self.retry(deadline, attempt, None)?;
                    continue;
                }
            };
            let status = response.status().as_u16();
            if status == 401 || status == 403 {
                if attempt != 0 {
                    return Err(refused("GitHub cache signed download expired"));
                }
                entry = self
                    .load(&entry.key, false, deadline)?
                    .ok_or_else(|| refused("GitHub cache entry disappeared"))?;
                continue;
            }
            if status == 429 || status >= 500 {
                let after = response
                    .headers()
                    .get("Retry-After")
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned);
                drop(response);
                self.retry(deadline, attempt, after.as_deref())?;
                continue;
            }
            if status != 200 {
                return Err(refused(format!(
                    "GitHub cache download failed (HTTP {status})"
                )));
            }
            let size = io::copy(&mut response.body_mut().as_reader().take(max + 1), out)
                .map_err(|_| refused("failed to stream GitHub cache download"))?;
            if size > max {
                return Err(refused("GitHub cache blob exceeds size limit"));
            }
            return Ok(size);
        }
        Err(refused("GitHub cache download failed"))
    }

    fn reserve(&self, key: &str, deadline: Instant) -> Result<Option<String>, Error> {
        let reply = self.rpc(
            "CreateCacheEntry",
            &json!({
                "key": key, "version": Digest::of(FORMAT.as_bytes()).hex(),
            }),
            deadline,
        )?;
        if reply["duplicate"].as_bool() == Some(true) {
            return Ok(None);
        }
        if reply["ok"].as_bool() != Some(true) {
            return Err(refused("GitHub cache reservation failed"));
        }
        let url = reply["signed_upload_url"]
            .as_str()
            .ok_or_else(|| refused("GitHub cache response has no upload URL"))?;
        validate_url(url)?;
        Ok(Some(url.into()))
    }

    fn put(
        &self,
        url: &str,
        data: &[u8],
        content_type: &str,
        deadline: Instant,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_ATTEMPTS {
            let response = self
                .agent
                .put(url)
                .header("Content-Type", content_type)
                .header("x-ms-version", "2021-12-02")
                .config()
                .timeout_global(Some(self.remaining(deadline)?))
                .build()
                .send(data);
            match response {
                Ok(r) if r.status().is_success() => return Ok(()),
                Ok(r) if r.status().as_u16() == 429 || r.status().is_server_error() => {
                    let after = r
                        .headers()
                        .get("Retry-After")
                        .and_then(|h| h.to_str().ok())
                        .map(str::to_owned);
                    drop(r);
                    self.retry(deadline, attempt, after.as_deref())?;
                }
                Ok(r) => {
                    return Err(refused(format!(
                        "GitHub cache upload failed (HTTP {})",
                        r.status().as_u16()
                    )));
                }
                Err(_) => self.retry(deadline, attempt, None)?,
            }
        }
        Err(refused("GitHub cache upload failed"))
    }

    fn upload(
        &self,
        key: &str,
        size: u64,
        data: &mut dyn Read,
        deadline: Instant,
    ) -> Result<(), Error> {
        if size > cache_mounts::MAX_ARCHIVE_BYTES {
            return Err(refused("GitHub cache blob exceeds size limit"));
        }
        let reserved = self
            .uploads
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(key);
        let url = match reserved {
            Some(url) => Some(url),
            None => self.reserve(key, deadline)?,
        };
        let Some(url) = url else {
            if self.load(key, false, deadline)?.is_some() {
                return Ok(());
            }
            return Err(refused(
                "GitHub cache entry is reserved by another upload but not finalized",
            ));
        };
        let sep = if url.contains('?') { '&' } else { '?' };
        let mut blocks = Vec::new();
        let mut remaining = size;
        let mut chunk = vec![0; CHUNK];
        while remaining > 0 {
            let n = remaining.min(CHUNK as u64) as usize;
            data.read_exact(&mut chunk[..n])
                .map_err(|_| refused("failed to read GitHub cache upload blob"))?;
            let id = crate::rpc::b64::encode(format!("{:016x}", blocks.len()).as_bytes());
            let encoded = id
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D");
            self.put(
                &format!("{url}{sep}comp=block&blockid={encoded}"),
                &chunk[..n],
                "application/octet-stream",
                deadline,
            )?;
            blocks.push(id);
            remaining -= n as u64;
        }
        let list = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>{}</BlockList>",
            blocks
                .iter()
                .map(|id| format!("<Latest>{id}</Latest>"))
                .collect::<String>()
        );
        self.put(
            &format!("{url}{sep}comp=blocklist"),
            list.as_bytes(),
            "application/xml",
            deadline,
        )?;
        let reply = self.rpc(
            "FinalizeCacheEntryUpload",
            &json!({
                "key": key, "size_bytes": size, "version": Digest::of(FORMAT.as_bytes()).hex(),
            }),
            deadline,
        )?;
        if reply["ok"].as_bool() != Some(true) {
            return Err(refused("GitHub cache finalization failed"));
        }
        Ok(())
    }

    pub fn import(
        self: Arc<Self>,
        store: &LocalStore,
        cache: &StepCache,
        pending: &mut HashMap<Digest, PendingRemoteLayer>,
        mounts_root: &Path,
        work: &Path,
        engine: bool,
    ) -> Result<ImportStats, Error> {
        let _operation = self.operation();
        let deadline = self.deadline();
        let Some(entry) = self.load(&self.index_key(), true, deadline)? else {
            return Ok(ImportStats {
                missing_source: true,
                ..ImportStats::default()
            });
        };
        let mut bytes = Vec::new();
        self.download(entry, &mut bytes, MAX_CACHE_METADATA_BYTES, deadline)?;
        let manifest: Value =
            serde_json::from_slice(&bytes).map_err(|_| refused("invalid GitHub cache index"))?;
        if let Some(mounts) = manifest.get("kiriForgeMounts") {
            let mounts: Vec<MountArchive> = serde_json::from_value(mounts.clone())
                .map_err(|_| refused("invalid GitHub mount cache descriptors"))?;
            for mount in mounts {
                cache_mounts::validate_archive(&mount)?;
                if cache_mounts::exists(mounts_root, &mount.id, engine)? {
                    continue;
                }
                let (spool, mut file) = crate::private::file(work, "gha-mount")?;
                self.fetch_blob("", &mount.digest, &mut file)?;
                cache_mounts::restore(mounts_root, &mount, spool.path(), engine)?;
            }
        }
        let backend: Arc<dyn RegistryCacheBackend> = Arc::new(ImportedIndex {
            cache: Arc::clone(&self),
            manifest: bytes,
        });
        import_cache_metadata_from_registry("gha", backend, store, cache, pending)
            .map_err(|_| refused("invalid or unavailable GitHub cache layer metadata"))
    }

    pub fn export(
        &self,
        mode: CacheMode,
        data: &CacheBuildData,
        store: &LocalStore,
        mount_paths: (&Path, &Path),
        mount_ids: &[String],
        engine: bool,
    ) -> Result<ExportStats, Error> {
        let _operation = self.operation();
        let (mounts_root, work) = mount_paths;
        let mut archives = Vec::new();
        for id in mount_ids {
            if let Some((archive, spool)) = cache_mounts::snapshot(mounts_root, work, id, engine)? {
                let key = self.blob_key(&archive.digest);
                let deadline = self.deadline();
                if self.load(&key, false, deadline)?.is_none() {
                    self.upload(&key, archive.size, &mut File::open(spool.path())?, deadline)?;
                }
                archives.push(archive);
            }
        }
        *self.mounts.lock().unwrap_or_else(|p| p.into_inner()) = archives;
        export_cache_to_registry("gha", mode, data, store, self)
    }
}

impl RegistryCacheBackend for GhaCache {
    fn fetch_manifest(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
        let deadline = self.deadline();
        let Some(entry) = self.load(&self.index_key(), true, deadline)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        self.download(entry, &mut bytes, MAX_CACHE_METADATA_BYTES, deadline)?;
        Ok(Some(bytes))
    }

    fn fetch_blob(&self, _: &str, digest: &Digest, out: &mut dyn Write) -> Result<(), Error> {
        let deadline = self.deadline();
        let entry = self
            .load(&self.blob_key(digest), false, deadline)?
            .ok_or_else(|| Error::NotFound(format!("GitHub cache blob {digest}")))?;
        let mut writer = DigestWriter {
            out,
            hasher: sha2::Sha256::new(),
        };
        self.download(
            entry,
            &mut writer,
            cache_mounts::MAX_ARCHIVE_BYTES,
            deadline,
        )?;
        if Digest::from_hash(&writer.hasher.finalize()) != *digest {
            return Err(Error::Mismatch("GitHub cache blob digest mismatch".into()));
        }
        Ok(())
    }

    fn has_blob(&self, _: &str, digest: &Digest) -> Result<bool, Error> {
        let key = self.blob_key(digest);
        let deadline = self.deadline();
        if self.load(&key, false, deadline)?.is_some() {
            return Ok(true);
        }
        if let Some(url) = self.reserve(&key, deadline)? {
            self.uploads
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key, url);
            return Ok(false);
        }
        if self.load(&key, false, deadline)?.is_some() {
            return Ok(true);
        }
        Err(refused(
            "GitHub cache blob has an unfinished concurrent upload",
        ))
    }

    fn push_blob(
        &self,
        _: &str,
        digest: &Digest,
        size: u64,
        _: &str,
        data: &mut dyn Read,
    ) -> Result<(), Error> {
        self.upload(&self.blob_key(digest), size, data, self.deadline())
    }

    fn push_manifest(&self, _: &str, _: &str, bytes: &[u8]) -> Result<(), Error> {
        let mut manifest: Value =
            serde_json::from_slice(bytes).map_err(|_| refused("invalid GitHub cache manifest"))?;
        manifest["kiriForgeMounts"] =
            serde_json::to_value(&*self.mounts.lock().unwrap_or_else(|p| p.into_inner()))
                .map_err(|_| refused("invalid GitHub cache mount descriptors"))?;
        let bytes =
            serde_json::to_vec(&manifest).map_err(|_| refused("invalid GitHub cache index"))?;
        if bytes.len() as u64 > MAX_CACHE_METADATA_BYTES {
            return Err(refused("GitHub cache index exceeds metadata limit"));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| refused("invalid clock for GitHub cache index"))?
            .as_nanos();
        let key = format!(
            "{}{:032x}-{}",
            self.index_key(),
            now,
            crate::private::random_hex(8)
        );
        self.upload(
            &key,
            bytes.len() as u64,
            &mut bytes.as_slice(),
            self.deadline(),
        )
    }
}

struct ImportedIndex {
    cache: Arc<GhaCache>,
    manifest: Vec<u8>,
}

impl RegistryCacheBackend for ImportedIndex {
    fn fetch_manifest(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(Some(self.manifest.clone()))
    }
    fn fetch_blob(&self, r: &str, d: &Digest, out: &mut dyn Write) -> Result<(), Error> {
        self.cache.fetch_blob(r, d, out)
    }
    fn has_blob(&self, r: &str, d: &Digest) -> Result<bool, Error> {
        self.cache.has_blob(r, d)
    }
    fn push_blob(
        &self,
        r: &str,
        d: &Digest,
        n: u64,
        m: &str,
        data: &mut dyn Read,
    ) -> Result<(), Error> {
        self.cache.push_blob(r, d, n, m, data)
    }
    fn push_manifest(&self, r: &str, m: &str, b: &[u8]) -> Result<(), Error> {
        self.cache.push_manifest(r, m, b)
    }
}

struct DigestWriter<'a> {
    out: &'a mut dyn Write,
    hasher: sha2::Sha256,
}

impl Write for DigestWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.out.write(bytes)?;
        self.hasher.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

use sha2::Digest as _;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gha_options_and_redaction() {
        let options = GhaOptions::parse(BTreeMap::from([
            ("scope".into(), "image".into()),
            ("timeout".into(), "1m30s".into()),
            ("token".into(), "secret-token".into()),
            ("url_v2".into(), "https://example.test/path/".into()),
        ]))
        .unwrap();
        assert_eq!(options.timeout, Duration::from_secs(90));
        assert!(!format!("{options:?}").contains("secret-token"));
        assert!(!format!("{options:?}").contains("example.test"));
        for (key, value) in [
            ("version", "1"),
            ("timeout", "0s"),
            ("timeout", "NaNs"),
            ("url_v2", "http://remote.test"),
            ("token", "a\nb"),
            ("ghtoken", "secret"),
        ] {
            assert!(GhaOptions::parse(BTreeMap::from([(key.into(), value.into())])).is_err());
        }
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
    }
}
