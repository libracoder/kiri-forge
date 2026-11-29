//! BuildKit-compatible build cache import/export (`--cache-from` / `--cache-to`)
//! and remote registry push interface hooks.
//!
//! Supports:
//! - `--cache-from type=local,src=<dir>` and `--cache-to type=local,dest=<dir>[,mode=min|max]`
//!   using an OCI Image Layout (`oci-layout`, `index.json`, `blobs/sha256/...`) with
//!   `application/vnd.buildkit.cacheconfig.v0` (`dev.kiri.forge.cache.v1`) config and
//!   gzip-compressed layer blobs.
//! - `--cache-to type=inline` embedding `dev.kiri.forge.cache.v1` step records as OCI
//!   manifest annotations (supported on both `type=oci` / `--oci-dir` / registry push,
//!   and readable by `--cache-from`!).
//! - Clean trait hooks (`RegistryCacheBackend` and `RegistryImageBackend`) for Track A's
//!   OCI registry client (`type=registry,ref=<ref>[,mode=min|max]`, `--push`, `-o type=registry`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::cache::{CacheEntry, CacheKey, StepCache};
use crate::ports::{
    CopyLayer, Digest, Error, FolderTime, ImageRecord, LayerId, LayerStore, NewLayer,
    PreviousLayer, RootView, StepLayerMode, WritableFolder,
};
use crate::splice::{Bodies, Run};
use crate::standalone::{LocalStore, write_atomic};

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const CACHE_CONFIG_MEDIA_TYPE: &str = "application/vnd.buildkit.cacheconfig.v0";
pub const FORGE_CACHE_SCHEMA: &str = "dev.kiri.forge.cache.v1";
pub const INLINE_CACHE_ANNOTATION: &str = "dev.kiri.forge.cache.v1";
pub const OCI_LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
pub const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const DIFF_ID_ANNOTATION: &str = "org.opencontainers.image.layer.diff_id";

/// BuildKit cache export mode (`mode=min` vs `mode=max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CacheMode {
    #[default]
    Min,
    Max,
}

/// Parsed `--cache-from` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheImportSpec {
    Local {
        src: PathBuf,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
    Registry {
        reference: String,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
}

/// Parsed `--cache-to` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheExportSpec {
    Local {
        dest: PathBuf,
        mode: CacheMode,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
    Inline {
        attrs: BTreeMap<String, String>,
    },
    Registry {
        reference: String,
        mode: CacheMode,
        ignore_error: bool,
        attrs: BTreeMap<String, String>,
    },
}

/// Parses a BuildKit/Buildx `--cache-from` flag value.
///
/// Accepts `type=local,src=<dir>`, `type=registry,ref=<ref>`, or bare `<ref>` shorthand.
pub fn parse_cache_from(spec: &str) -> Result<CacheImportSpec, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("--cache-from cannot be empty".into());
    }
    if !spec.contains('=') {
        return Ok(CacheImportSpec::Registry {
            reference: spec.to_owned(),
            ignore_error: false,
            attrs: BTreeMap::new(),
        });
    }
    let mut kvs = parse_csv_kvs(spec)?;
    let kind = kvs
        .remove("type")
        .ok_or_else(|| format!("--cache-from {spec:?}: missing type="))?;
    let ignore_error = parse_bool_opt(kvs.remove("ignore-error").as_deref(), "ignore-error")?;
    match kind.as_str() {
        "local" => {
            let src = kvs
                .remove("src")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-from {spec:?}: type=local requires src=<dir>"))?;
            Ok(CacheImportSpec::Local {
                src: PathBuf::from(src),
                ignore_error,
                attrs: kvs,
            })
        }
        "registry" => {
            let reference = kvs
                .remove("ref")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-from {spec:?}: type=registry requires ref=<ref>"))?;
            Ok(CacheImportSpec::Registry {
                reference,
                ignore_error,
                attrs: kvs,
            })
        }
        "inline" => Err("--cache-from does not support type=inline".into()),
        other => Err(format!("unsupported --cache-from type {other:?}")),
    }
}

/// Parses a BuildKit/Buildx `--cache-to` flag value.
///
/// Accepts `type=local,dest=<dir>[,mode=min|max]`, `type=inline`,
/// `type=registry,ref=<ref>[,mode=min|max]`, or shorthand `inline` / `<ref>`.
pub fn parse_cache_to(spec: &str) -> Result<CacheExportSpec, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("--cache-to cannot be empty".into());
    }
    if !spec.contains('=') {
        if spec == "inline" {
            return Ok(CacheExportSpec::Inline {
                attrs: BTreeMap::new(),
            });
        }
        return Ok(CacheExportSpec::Registry {
            reference: spec.to_owned(),
            mode: CacheMode::Min,
            ignore_error: false,
            attrs: BTreeMap::new(),
        });
    }
    let mut kvs = parse_csv_kvs(spec)?;
    let kind = kvs
        .remove("type")
        .ok_or_else(|| format!("--cache-to {spec:?}: missing type="))?;
    let ignore_error = parse_bool_opt(kvs.remove("ignore-error").as_deref(), "ignore-error")?;
    let mode = match kvs.remove("mode").as_deref() {
        None | Some("min") => CacheMode::Min,
        Some("max") => CacheMode::Max,
        Some(other) => return Err(format!("invalid cache mode {other:?} (expected min or max)")),
    };
    match kind.as_str() {
        "local" => {
            let dest = kvs
                .remove("dest")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-to {spec:?}: type=local requires dest=<dir>"))?;
            Ok(CacheExportSpec::Local {
                dest: PathBuf::from(dest),
                mode,
                ignore_error,
                attrs: kvs,
            })
        }
        "inline" => {
            if mode == CacheMode::Max {
                return Err("--cache-to type=inline only supports mode=min".into());
            }
            Ok(CacheExportSpec::Inline { attrs: kvs })
        }
        "registry" => {
            let reference = kvs
                .remove("ref")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("--cache-to {spec:?}: type=registry requires ref=<ref>"))?;
            Ok(CacheExportSpec::Registry {
                reference,
                mode,
                ignore_error,
                attrs: kvs,
            })
        }
        other => Err(format!("unsupported --cache-to type {other:?}")),
    }
}

fn parse_csv_kvs(spec: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid cache option {part:?} in {spec:?}"))?;
        out.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    Ok(out)
}

fn parse_bool_opt(val: Option<&str>, key: &str) -> Result<bool, String> {
    match val {
        None => Ok(false),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(other) => Err(format!("invalid boolean {other:?} for {key}")),
    }
}

/// One step cache record produced or reused during a build, ready for export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedTrace {
    pub key: CacheKey,
    pub entry: CacheEntry,
    pub in_target_chain: bool,
}

/// Collected build cache outputs passed to `--cache-to` exporters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheBuildData {
    pub traces: Vec<ExportedTrace>,
    pub target_layers: Vec<Digest>,
    pub all_layers: Vec<Digest>,
}

/// Summary returned by cache import operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportStats {
    pub imported_records: usize,
    pub imported_layers: usize,
    pub skipped_existing_layers: usize,
    pub missing_source: bool,
}

/// Summary returned by cache export operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportStats {
    pub exported_records: usize,
    pub exported_blobs: usize,
    pub reused_blobs: usize,
    pub manifest_digest: Option<Digest>,
}

/// Trait hook for `--cache-from` / `--cache-to` with `type=registry,ref=...`.
///
/// Track A's pure-Rust OCI registry client implements this trait so cache manifests
/// and compressed layer blobs round-trip directly with remote OCI registries.
pub trait RegistryCacheBackend: Send + Sync {
    /// Pulls a manifest or index JSON blob by reference (tag or `@sha256:...`).
    /// Returns `Ok(None)` when the reference does not exist (`404`).
    fn fetch_manifest(&self, reference: &str) -> Result<Option<Vec<u8>>, Error>;

    /// Streams a blob identified by `digest` from `reference`'s repository into `out`.
    fn fetch_blob(
        &self,
        reference: &str,
        digest: &Digest,
        out: &mut dyn Write,
    ) -> Result<(), Error>;

    /// Checks whether a blob with `digest` already exists in `reference`'s repository.
    fn has_blob(&self, reference: &str, digest: &Digest) -> Result<bool, Error>;

    /// Uploads a blob with precomputed `digest`, `size`, and `media_type`.
    fn push_blob(
        &self,
        reference: &str,
        digest: &Digest,
        size: u64,
        media_type: &str,
        data: &mut dyn Read,
    ) -> Result<(), Error>;

    /// Uploads a manifest or index JSON under `reference`.
    fn push_manifest(
        &self,
        reference: &str,
        media_type: &str,
        manifest_bytes: &[u8],
    ) -> Result<(), Error>;
}

/// Trait hook for pushing single-platform or multi-platform built images (`--push` / `-o type=registry`).
///
/// Track A's registry client implements this trait.
pub trait RegistryImageBackend: Send + Sync {
    /// Pushes one or more built platform images in `store` to each reference in `tags`.
    ///
    /// When `image_ids.len() > 1`, implementations assemble or push the multi-platform
    /// OCI Image Index (using [`crate::standalone::build_multi_oci_index`]).
    fn push_images(
        &self,
        store: &LocalStore,
        image_ids: &[Digest],
        tags: &[String],
        per_platform_annotations: &[BTreeMap<String, String>],
    ) -> Result<Digest, Error>;
}

// ---- Inline cache helpers ----

/// Builds the compact JSON payload for `--cache-to type=inline` (`dev.kiri.forge.cache.v1` annotation).
pub fn build_inline_cache_annotation(traces: &[ExportedTrace]) -> Result<String, Error> {
    let selected = select_traces(traces, CacheMode::Min);
    let recs: Vec<Value> = selected
        .iter()
        .map(|t| {
            json!({
                "key": t.key.to_string(),
                "layer_diff_id": t.entry.layer.as_ref().map(Digest::as_str),
                "config_change": t.entry.config_change,
            })
        })
        .collect();
    let payload = json!({
        "schema": FORGE_CACHE_SCHEMA,
        "records": recs,
    });
    serde_json::to_string(&payload).map_err(|e| Error::Io(io::Error::other(e.to_string())))
}

// ---- Local OCI Layout Cache Export (`--cache-to type=local,dest=...`) ----

#[derive(Debug, Clone)]
struct BlobMeta {
    diff_id: Digest,
    digest: Digest,
    size: u64,
    media_type: String,
    temp_path: Option<PathBuf>,
}

fn collect_export_plan(mode: CacheMode, data: &CacheBuildData) -> (Vec<ExportedTrace>, BTreeSet<Digest>) {
    let selected = select_traces(&data.traces, mode);
    let mut needed_diff_ids: BTreeSet<Digest> = BTreeSet::new();
    for t in &selected {
        if let Some(d) = &t.entry.layer {
            needed_diff_ids.insert(d.clone());
        }
    }
    let extra = match mode {
        CacheMode::Min => &data.target_layers,
        CacheMode::Max => &data.all_layers,
    };
    for d in extra {
        needed_diff_ids.insert(d.clone());
    }
    (selected, needed_diff_ids)
}

/// Exports build cache records and layer blobs to an OCI Layout directory (`--cache-to type=local,dest=...`).
pub fn export_cache_to_local(
    dest: &Path,
    mode: CacheMode,
    data: &CacheBuildData,
    store: &LocalStore,
) -> Result<ExportStats, Error> {
    let blobs_dir = dest.join("blobs/sha256");
    fs::create_dir_all(&blobs_dir)?;
    let (selected, needed_diff_ids) = collect_export_plan(mode, data);

    let mut layer_metas: BTreeMap<Digest, BlobMeta> = BTreeMap::new();
    let mut exported_blobs = 0usize;
    let mut reused_blobs = 0usize;

    for diff_id in &needed_diff_ids {
        let tmp_blob = blobs_dir.join(format!(
            ".cache-blob-{}-{}.tmp",
            std::process::id(),
            crate::private::random_hex(6)
        ));
        let write_res = (|| -> Result<(Digest, u64), Error> {
            let f = File::create(&tmp_blob)?;
            let mut hw = HashingGzWriter::new(f);
            store.read_layer_by_digest(diff_id, &mut hw)?;
            hw.finish()
        })();
        let (blob_digest, size) = match write_res {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&tmp_blob);
                return Err(e);
            }
        };
        let final_blob = blobs_dir.join(blob_digest.hex());
        if final_blob.is_file() && fs::metadata(&final_blob).is_ok_and(|m| m.len() == size) {
            let _ = fs::remove_file(&tmp_blob);
            reused_blobs += 1;
        } else {
            fs::rename(&tmp_blob, &final_blob)?;
            exported_blobs += 1;
        }
        layer_metas.insert(
            diff_id.clone(),
            BlobMeta {
                diff_id: diff_id.clone(),
                digest: blob_digest,
                size,
                media_type: OCI_LAYER_GZIP.to_owned(),
                temp_path: None,
            },
        );
    }

    let (config_bytes, manifest_bytes, manifest_digest) =
        build_cache_manifest_payload(&selected, &layer_metas)?;
    let config_digest = Digest::of(&config_bytes);

    write_atomic(&blobs_dir.join(config_digest.hex()), &config_bytes)?;
    write_atomic(&blobs_dir.join(manifest_digest.hex()), &manifest_bytes)?;
    write_atomic(
        &dest.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;

    let index_json = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [{
            "mediaType": OCI_MANIFEST,
            "digest": manifest_digest.as_str(),
            "size": manifest_bytes.len(),
            "annotations": {
                FORGE_CACHE_SCHEMA: "1",
            }
        }]
    });
    let index_bytes =
        serde_json::to_vec(&index_json).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    write_atomic(&dest.join("index.json"), &index_bytes)?;

    // Prune stale unreferenced blobs from `dest/blobs/sha256/` so repeated CI cache runs stay bounded.
    let mut keep_hex: BTreeSet<String> = layer_metas
        .values()
        .map(|m| m.digest.hex().to_owned())
        .collect();
    keep_hex.insert(config_digest.hex().to_owned());
    keep_hex.insert(manifest_digest.hex().to_owned());
    if let Ok(rd) = fs::read_dir(&blobs_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !keep_hex.contains(&name) && entry.path().is_file() {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    Ok(ExportStats {
        exported_records: selected.len(),
        exported_blobs,
        reused_blobs,
        manifest_digest: Some(manifest_digest),
    })
}

// ---- Local OCI Layout Cache Import (`--cache-from type=local,src=...`) ----

/// Imports build cache records and layer blobs from an OCI Layout directory (`--cache-from type=local,src=...`).
pub fn import_cache_from_local(
    src: &Path,
    store: &LocalStore,
    cache: &StepCache,
) -> Result<ImportStats, Error> {
    let index_path = src.join("index.json");
    let index_bytes = match fs::read(&index_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ImportStats {
                missing_source: true,
                ..ImportStats::default()
            });
        }
        Err(e) => return Err(e.into()),
    };
    let index: Value = serde_json::from_slice(&index_bytes)
        .map_err(|e| Error::Refused(format!("cache index.json: {e}")))?;

    let mut stats = ImportStats::default();
    let mut manifest_digests = Vec::new();
    collect_local_manifest_digests(src, &index, &mut manifest_digests)?;

    for m_digest in manifest_digests {
        let m_bytes = read_verified_local_blob(src, &m_digest)?;
        let manifest: Value = serde_json::from_slice(&m_bytes)
            .map_err(|e| Error::Refused(format!("cache manifest {m_digest}: {e}")))?;
        import_one_manifest(
            &manifest,
            &mut |d| read_verified_local_blob(src, d),
            &mut |d, out| {
                let p = src.join("blobs/sha256").join(d.hex());
                stream_verified_file(&p, d, out)
            },
            store,
            cache,
            &mut stats,
        )?;
    }

    Ok(stats)
}

fn collect_local_manifest_digests(
    src: &Path,
    index: &Value,
    out: &mut Vec<Digest>,
) -> Result<(), Error> {
    for desc in index["manifests"].as_array().into_iter().flatten() {
        let d = Digest::parse(desc["digest"].as_str().unwrap_or_default())?;
        match desc["mediaType"].as_str() {
            Some(OCI_INDEX | DOCKER_LIST) => {
                let bytes = read_verified_local_blob(src, &d)?;
                let sub: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Refused(format!("nested cache index {d}: {e}")))?;
                collect_local_manifest_digests(src, &sub, out)?;
            }
            _ => {
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    Ok(())
}

fn read_verified_local_blob(root: &Path, digest: &Digest) -> Result<Vec<u8>, Error> {
    let p = root.join("blobs/sha256").join(digest.hex());
    let bytes = match fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::NotFound(format!("cache blob {digest}")));
        }
        Err(e) => return Err(e.into()),
    };
    let got = Digest::of(&bytes);
    if &got != digest {
        return Err(Error::Mismatch(format!(
            "cache blob {digest} hashed to {got}"
        )));
    }
    Ok(bytes)
}

fn stream_verified_file(path: &Path, digest: &Digest, out: &mut dyn Write) -> Result<(), Error> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::NotFound(format!("cache blob {digest}")));
        }
        Err(e) => return Err(e.into()),
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    let got = Digest::from_hash(&hasher.finalize());
    if &got != digest {
        return Err(Error::Mismatch(format!(
            "cache blob {digest} hashed to {got}"
        )));
    }
    Ok(())
}

// ---- Registry Cache Import & Export (`--cache-from/to type=registry,ref=...`) ----

/// Exports build cache records and compressed layer blobs to a remote registry backend.
pub fn export_cache_to_registry(
    reference: &str,
    mode: CacheMode,
    data: &CacheBuildData,
    store: &LocalStore,
    backend: &dyn RegistryCacheBackend,
) -> Result<ExportStats, Error> {
    let (selected, needed_diff_ids) = collect_export_plan(mode, data);

    let spool_dir = store.root().join("tmp");
    fs::create_dir_all(&spool_dir)?;
    let mut layer_metas: BTreeMap<Digest, BlobMeta> = BTreeMap::new();
    let mut temp_files: Vec<PathBuf> = Vec::new();

    let result = (|| -> Result<ExportStats, Error> {
        let mut exported_blobs = 0usize;
        let mut reused_blobs = 0usize;

        for diff_id in &needed_diff_ids {
            let tmp_blob = spool_dir.join(format!(
                "reg-cache-{}-{}.tar.gz",
                std::process::id(),
                crate::private::random_hex(6)
            ));
            temp_files.push(tmp_blob.clone());
            let f = File::create(&tmp_blob)?;
            let mut hw = HashingGzWriter::new(f);
            store.read_layer_by_digest(diff_id, &mut hw)?;
            let (blob_digest, size) = hw.finish()?;

            if backend.has_blob(reference, &blob_digest)? {
                reused_blobs += 1;
            } else {
                let mut f = File::open(&tmp_blob)?;
                backend.push_blob(reference, &blob_digest, size, OCI_LAYER_GZIP, &mut f)?;
                exported_blobs += 1;
            }

            layer_metas.insert(
                diff_id.clone(),
                BlobMeta {
                    diff_id: diff_id.clone(),
                    digest: blob_digest,
                    size,
                    media_type: OCI_LAYER_GZIP.to_owned(),
                    temp_path: Some(tmp_blob),
                },
            );
        }

        let (config_bytes, manifest_bytes, manifest_digest) =
            build_cache_manifest_payload(&selected, &layer_metas)?;
        let config_digest = Digest::of(&config_bytes);
        if !backend.has_blob(reference, &config_digest)? {
            let mut cursor = io::Cursor::new(&config_bytes);
            backend.push_blob(
                reference,
                &config_digest,
                config_bytes.len() as u64,
                CACHE_CONFIG_MEDIA_TYPE,
                &mut cursor,
            )?;
            exported_blobs += 1;
        } else {
            reused_blobs += 1;
        }
        backend.push_manifest(reference, OCI_MANIFEST, &manifest_bytes)?;

        Ok(ExportStats {
            exported_records: selected.len(),
            exported_blobs,
            reused_blobs,
            manifest_digest: Some(manifest_digest),
        })
    })();

    for p in temp_files {
        let _ = fs::remove_file(p);
    }
    result
}

fn fetch_registry_cache_manifests(
    reference: &str,
    backend: &dyn RegistryCacheBackend,
) -> Result<Option<Vec<Value>>, Error> {
    let Some(root_bytes) = backend.fetch_manifest(reference)? else {
        return Ok(None);
    };
    let root_val: Value = serde_json::from_slice(&root_bytes)
        .map_err(|e| Error::Refused(format!("registry cache manifest {reference}: {e}")))?;

    let mut manifests = Vec::new();
    match root_val["mediaType"].as_str() {
        Some(OCI_INDEX | DOCKER_LIST) => {
            for desc in root_val["manifests"].as_array().into_iter().flatten() {
                let d = Digest::parse(desc["digest"].as_str().unwrap_or_default())?;
                let base_ref = reference.split('@').next().unwrap_or(reference);
                let sub_ref = format!("{base_ref}@{d}");
                if let Some(bytes) = backend.fetch_manifest(&sub_ref)? {
                    if Digest::of(&bytes) != d {
                        return Err(Error::Mismatch(format!(
                            "registry cache manifest {d} digest mismatch"
                        )));
                    }
                    let v: Value = serde_json::from_slice(&bytes)
                        .map_err(|e| Error::Refused(format!("cache manifest {d}: {e}")))?;
                    manifests.push(v);
                }
            }
        }
        _ => manifests.push(root_val),
    }
    Ok(Some(manifests))
}

/// Imports build cache records and layer blobs eagerly from a remote registry backend.
pub fn import_cache_from_registry(
    reference: &str,
    backend: &dyn RegistryCacheBackend,
    store: &LocalStore,
    cache: &StepCache,
) -> Result<ImportStats, Error> {
    let Some(manifests) = fetch_registry_cache_manifests(reference, backend)? else {
        return Ok(ImportStats {
            missing_source: true,
            ..ImportStats::default()
        });
    };

    let mut stats = ImportStats::default();
    for manifest in &manifests {
        import_one_manifest(
            manifest,
            &mut |d| {
                let mut buf = Vec::new();
                backend.fetch_blob(reference, d, &mut buf)?;
                let got = Digest::of(&buf);
                if &got != d {
                    return Err(Error::Mismatch(format!(
                        "registry cache blob {d} hashed to {got}"
                    )));
                }
                Ok(buf)
            },
            &mut |d, out| {
                let mut hw = HashingPassThrough {
                    out,
                    hasher: Sha256::new(),
                };
                backend.fetch_blob(reference, d, &mut hw)?;
                let got = Digest::from_hash(&hw.hasher.finalize());
                if &got != d {
                    return Err(Error::Mismatch(format!(
                        "registry cache blob {d} hashed to {got}"
                    )));
                }
                Ok(())
            },
            store,
            cache,
            &mut stats,
        )?;
    }
    Ok(stats)
}

/// A remote registry cache layer deferred until [`LazyCacheStore::find_layer`] hits it.
#[derive(Clone)]
pub struct PendingRemoteLayer {
    pub reference: String,
    pub digest: Digest,
    pub media_type: String,
    pub backend: Arc<dyn RegistryCacheBackend>,
}

impl fmt::Debug for PendingRemoteLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRemoteLayer")
            .field("reference", &self.reference)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .finish_non_exhaustive()
    }
}

/// Pulls ONLY the cache manifest(s) and config from `reference`, recording step
/// cache entries in `cache` and queueing missing layer descriptors in `pending`
/// so [`LazyCacheStore`] downloads only matched layers lazily on cache hit.
pub fn import_cache_metadata_from_registry(
    reference: &str,
    backend: Arc<dyn RegistryCacheBackend>,
    store: &LocalStore,
    cache: &StepCache,
    pending: &mut HashMap<Digest, PendingRemoteLayer>,
) -> Result<ImportStats, Error> {
    let Some(manifests) = fetch_registry_cache_manifests(reference, &*backend)? else {
        return Ok(ImportStats {
            missing_source: true,
            ..ImportStats::default()
        });
    };

    let mut stats = ImportStats::default();
    for manifest in &manifests {
        let Some(plan) = parse_manifest_cache_plan(manifest, &mut |d| {
            let mut buf = Vec::new();
            backend.fetch_blob(reference, d, &mut buf)?;
            let got = Digest::of(&buf);
            if &got != d {
                return Err(Error::Mismatch(format!(
                    "registry cache blob {d} hashed to {got}"
                )));
            }
            Ok(buf)
        })?
        else {
            continue;
        };

        for diff_id in &plan.needed_diff_ids {
            if store.find_layer(diff_id)?.is_some() {
                stats.skipped_existing_layers += 1;
                continue;
            }
            let Some(desc) = plan.blob_by_diff_id.get(diff_id) else {
                return Err(Error::NotFound(format!(
                    "cache manifest missing blob descriptor for layer {diff_id}"
                )));
            };
            pending
                .entry(diff_id.clone())
                .or_insert_with(|| PendingRemoteLayer {
                    reference: reference.to_owned(),
                    digest: desc.digest.clone(),
                    media_type: desc.media_type.clone(),
                    backend: Arc::clone(&backend),
                });
        }
        stats.imported_records += cache.record_imported(&plan.records, store)?;
    }
    Ok(stats)
}

/// [`LayerStore`] wrapper around [`LocalStore`] that lazily downloads, verifies,
/// and unpacks matched `--cache-from type=registry` layers only when a step
/// cache hit actually asks for them via [`LayerStore::find_layer`].
pub struct LazyCacheStore {
    inner: Arc<LocalStore>,
    remote: Mutex<HashMap<Digest, PendingRemoteLayer>>,
    inflight: Mutex<HashMap<Digest, Arc<Mutex<()>>>>,
}

impl fmt::Debug for LazyCacheStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self
            .remote
            .lock()
            .map_or(0, |m| m.len());
        f.debug_struct("LazyCacheStore")
            .field("inner", &self.inner)
            .field("pending_layers", &pending)
            .finish()
    }
}

impl LazyCacheStore {
    pub fn new(inner: Arc<LocalStore>, remote: HashMap<Digest, PendingRemoteLayer>) -> Self {
        LazyCacheStore {
            inner,
            remote: Mutex::new(remote),
            inflight: Mutex::new(HashMap::new()),
        }
    }
}

impl LayerStore for LazyCacheStore {
    fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        if let Some(found) = self.inner.find_layer(diff_id)? {
            return Ok(Some(found));
        }
        let pending = self
            .remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(diff_id)
            .cloned();
        let Some(remote_layer) = pending else {
            return Ok(None);
        };

        let layer_lock = {
            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                map.entry(diff_id.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _guard = layer_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = self.inner.find_layer(diff_id)? {
            self.remote
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(diff_id);
            return Ok(Some(found));
        }

        let tmp_dir = self.inner.root().join("tmp");
        fs::create_dir_all(&tmp_dir)?;
        let spool_path = tmp_dir.join(format!(
            "lazy-cache-{}-{}.blob",
            std::process::id(),
            crate::private::random_hex(6)
        ));
        struct RemoveFileGuard(PathBuf);
        impl Drop for RemoveFileGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _rm_guard = RemoveFileGuard(spool_path.clone());

        let mut spool = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&spool_path)?;
        {
            let mut hw = HashingPassThrough {
                out: &mut spool,
                hasher: Sha256::new(),
            };
            remote_layer
                .backend
                .fetch_blob(&remote_layer.reference, &remote_layer.digest, &mut hw)?;
            let got = Digest::from_hash(&hw.hasher.finalize());
            if got != remote_layer.digest {
                return Err(Error::Mismatch(format!(
                    "registry cache blob {} hashed to {got}",
                    remote_layer.digest
                )));
            }
        }
        spool.seek(SeekFrom::Start(0))?;
        let imported = self.inner.import_layer(diff_id, &mut |out| {
            decompress_layer_reader(&remote_layer.media_type, &mut spool, out)
        })?;
        self.remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(diff_id);
        Ok(Some(imported))
    }

    fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
        self.inner.diff_id(layer)
    }

    fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
        self.inner.read_layer(layer, out)
    }

    fn take_step_layer(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
    ) -> Result<NewLayer, Error> {
        self.inner.take_step_layer(folder, lower)
    }

    fn take_step_layer_mode(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
        mode: StepLayerMode,
    ) -> Result<NewLayer, Error> {
        self.inner.take_step_layer_mode(folder, lower, mode)
    }

    fn take_copy_layer(&self, copy: CopyLayer) -> Result<NewLayer, Error> {
        self.inner.take_copy_layer(copy)
    }

    fn take_copy_layer_from(
        &self,
        copy: CopyLayer,
        previous: Option<PreviousLayer>,
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        self.inner.take_copy_layer_from(copy, previous)
    }

    fn take_copy_layer_patched(
        &self,
        copy: &CopyLayer,
        previous: PreviousLayer,
        runs: &[Run],
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        self.inner.take_copy_layer_patched(copy, previous, runs)
    }

    fn import_layer(
        &self,
        diff_id: &Digest,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<(), Error>,
    ) -> Result<LayerId, Error> {
        self.inner.import_layer(diff_id, fill)
    }

    fn record_image(&self, image: ImageRecord) -> Result<Digest, Error> {
        self.inner.record_image(image)
    }

    fn layer_file(&self, layer: &LayerId) -> Option<PathBuf> {
        self.inner.layer_file(layer)
    }

    fn root_view(
        &self,
        layers: &[LayerId],
        times: &[&[FolderTime]],
        work: &Path,
    ) -> Result<RootView, Error> {
        self.inner.root_view(layers, times, work)
    }
}

// ---- Shared manifest serialization & import core ----

fn select_traces(traces: &[ExportedTrace], mode: CacheMode) -> Vec<ExportedTrace> {
    let mut by_key: BTreeMap<CacheKey, ExportedTrace> = BTreeMap::new();
    for t in traces {
        match by_key.get_mut(&t.key) {
            Some(existing) => {
                if t.in_target_chain {
                    existing.in_target_chain = true;
                }
            }
            None => {
                by_key.insert(t.key, t.clone());
            }
        }
    }
    by_key
        .into_values()
        .filter(|t| mode == CacheMode::Max || t.in_target_chain)
        .collect()
}

fn build_cache_manifest_payload(
    selected: &[ExportedTrace],
    layer_metas: &BTreeMap<Digest, BlobMeta>,
) -> Result<(Vec<u8>, Vec<u8>, Digest), Error> {
    let layers_cfg: Vec<Value> = layer_metas
        .values()
        .map(|m| {
            json!({
                "diff_id": m.diff_id.as_str(),
                "digest": m.digest.as_str(),
                "size": m.size,
                "media_type": m.media_type,
            })
        })
        .collect();
    let records_cfg: Vec<Value> = selected
        .iter()
        .map(|t| {
            let blob_digest = t
                .entry
                .layer
                .as_ref()
                .and_then(|d| layer_metas.get(d))
                .map(|m| m.digest.as_str());
            json!({
                "key": t.key.to_string(),
                "layer_diff_id": t.entry.layer.as_ref().map(Digest::as_str),
                "blob_digest": blob_digest,
                "config_change": t.entry.config_change,
            })
        })
        .collect();

    let config_val = json!({
        "schema": FORGE_CACHE_SCHEMA,
        "layers": layers_cfg,
        "records": records_cfg,
    });
    let config_bytes =
        serde_json::to_vec(&config_val).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    let config_digest = Digest::of(&config_bytes);

    let layer_descs: Vec<Value> = layer_metas
        .values()
        .map(|m| {
            let _ = &m.temp_path;
            json!({
                "mediaType": m.media_type,
                "digest": m.digest.as_str(),
                "size": m.size,
                "annotations": {
                    DIFF_ID_ANNOTATION: m.diff_id.as_str(),
                }
            })
        })
        .collect();

    let manifest_val = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {
            "mediaType": CACHE_CONFIG_MEDIA_TYPE,
            "digest": config_digest.as_str(),
            "size": config_bytes.len(),
        },
        "layers": layer_descs,
        "annotations": {
            FORGE_CACHE_SCHEMA: "1",
        }
    });
    let manifest_bytes =
        serde_json::to_vec(&manifest_val).map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
    let manifest_digest = Digest::of(&manifest_bytes);
    Ok((config_bytes, manifest_bytes, manifest_digest))
}

#[derive(Debug, Clone)]
struct BlobDescriptor {
    digest: Digest,
    media_type: String,
}

struct ParsedCacheManifestPlan {
    blob_by_diff_id: HashMap<Digest, BlobDescriptor>,
    records: Vec<(CacheKey, CacheEntry, Option<u64>)>,
    needed_diff_ids: BTreeSet<Digest>,
}

fn parse_manifest_cache_plan(
    manifest: &Value,
    read_small_blob: &mut dyn FnMut(&Digest) -> Result<Vec<u8>, Error>,
) -> Result<Option<ParsedCacheManifestPlan>, Error> {
    let cfg_digest = Digest::parse(manifest["config"]["digest"].as_str().unwrap_or_default())?;
    let cfg_bytes = read_small_blob(&cfg_digest)?;
    let cfg_val: Value = serde_json::from_slice(&cfg_bytes)
        .map_err(|e| Error::Refused(format!("cache config {cfg_digest}: {e}")))?;

    let mut blob_by_diff_id: HashMap<Digest, BlobDescriptor> = HashMap::new();
    let records_arr: Vec<Value>;

    if manifest["config"]["mediaType"].as_str() == Some(CACHE_CONFIG_MEDIA_TYPE)
        || cfg_val["schema"].as_str() == Some(FORGE_CACHE_SCHEMA)
    {
        for l in cfg_val["layers"].as_array().into_iter().flatten() {
            if let (Ok(diff_id), Ok(digest)) = (
                Digest::parse(l["diff_id"].as_str().unwrap_or_default()),
                Digest::parse(l["digest"].as_str().unwrap_or_default()),
            ) {
                let media_type = l["media_type"]
                    .as_str()
                    .unwrap_or(OCI_LAYER_GZIP)
                    .to_owned();
                blob_by_diff_id.insert(diff_id, BlobDescriptor { digest, media_type });
            }
        }
        // Fallback: check manifest layer annotations if `layers` array was absent in config.
        for l in manifest["layers"].as_array().into_iter().flatten() {
            if let Some(diff_str) = l["annotations"][DIFF_ID_ANNOTATION].as_str()
                && let (Ok(diff_id), Ok(digest)) = (
                    Digest::parse(diff_str),
                    Digest::parse(l["digest"].as_str().unwrap_or_default()),
                )
            {
                let media_type = l["mediaType"]
                    .as_str()
                    .unwrap_or(OCI_LAYER_GZIP)
                    .to_owned();
                blob_by_diff_id
                    .entry(diff_id)
                    .or_insert(BlobDescriptor { digest, media_type });
            }
        }
        records_arr = cfg_val["records"].as_array().cloned().unwrap_or_default();
    } else if let Some(inline_str) = manifest["annotations"][INLINE_CACHE_ANNOTATION].as_str() {
        let inline_val: Value = serde_json::from_str(inline_str)
            .map_err(|e| Error::Refused(format!("inline cache annotation: {e}")))?;
        let diff_ids = cfg_val["rootfs"]["diff_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().and_then(|s| Digest::parse(s).ok()));
        let layers = manifest["layers"].as_array().into_iter().flatten();
        for (diff_id, desc) in diff_ids.zip(layers) {
            if let Ok(digest) = Digest::parse(desc["digest"].as_str().unwrap_or_default()) {
                let media_type = desc["mediaType"]
                    .as_str()
                    .unwrap_or(OCI_LAYER_TAR)
                    .to_owned();
                blob_by_diff_id.insert(diff_id, BlobDescriptor { digest, media_type });
            }
        }
        records_arr = inline_val["records"].as_array().cloned().unwrap_or_default();
    } else {
        // Not a Forge cache manifest (no cache config or inline cache annotation).
        return Ok(None);
    }

    let mut parsed_records: Vec<(CacheKey, CacheEntry, Option<u64>)> = Vec::new();
    let mut needed_diff_ids: BTreeSet<Digest> = blob_by_diff_id.keys().cloned().collect();

    for r in &records_arr {
        let Some(key) = r["key"].as_str().and_then(CacheKey::from_hex) else {
            continue;
        };
        let layer = match r["layer_diff_id"].as_str() {
            Some(s) if !s.is_empty() => {
                let d = Digest::parse(s)?;
                if let Some(bd_str) = r["blob_digest"].as_str()
                    && let Ok(bd) = Digest::parse(bd_str)
                {
                    blob_by_diff_id.entry(d.clone()).or_insert(BlobDescriptor {
                        digest: bd,
                        media_type: OCI_LAYER_GZIP.to_owned(),
                    });
                }
                needed_diff_ids.insert(d.clone());
                Some(d)
            }
            _ => None,
        };
        let config_change = r["config_change"].as_str().unwrap_or_default().to_owned();
        let last_used = r["last_used"].as_u64();
        parsed_records.push((key, CacheEntry { layer, config_change }, last_used));
    }

    Ok(Some(ParsedCacheManifestPlan {
        blob_by_diff_id,
        records: parsed_records,
        needed_diff_ids,
    }))
}

fn import_one_manifest(
    manifest: &Value,
    read_small_blob: &mut dyn FnMut(&Digest) -> Result<Vec<u8>, Error>,
    stream_blob: &mut dyn FnMut(&Digest, &mut dyn Write) -> Result<(), Error>,
    store: &LocalStore,
    cache: &StepCache,
    stats: &mut ImportStats,
) -> Result<(), Error> {
    let Some(plan) = parse_manifest_cache_plan(manifest, read_small_blob)? else {
        return Ok(());
    };

    for diff_id in &plan.needed_diff_ids {
        if store.find_layer(diff_id)?.is_some() {
            stats.skipped_existing_layers += 1;
            continue;
        }
        let Some(desc) = plan.blob_by_diff_id.get(diff_id) else {
            return Err(Error::NotFound(format!(
                "cache manifest missing blob descriptor for layer {diff_id}"
            )));
        };
        let mut raw_blob = Vec::new();
        stream_blob(&desc.digest, &mut raw_blob)?;
        store.import_layer(diff_id, &mut |out| {
            decompress_layer_reader(&desc.media_type, &raw_blob[..], out)
        })?;
        stats.imported_layers += 1;
    }

    stats.imported_records += cache.record_imported(&plan.records, store)?;
    Ok(())
}

fn decompress_layer_reader(
    media_type: &str,
    mut blob: impl Read,
    out: &mut dyn Write,
) -> Result<(), Error> {
    if media_type.ends_with("+gzip") || media_type.ends_with(".tar.gzip") {
        io::copy(&mut MultiGzDecoder::new(blob), out)?;
    } else if media_type.ends_with("+zstd") {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(blob)
            .map_err(|e| Error::Io(io::Error::new(io::ErrorKind::InvalidData, e.to_string())))?;
        io::copy(&mut dec, out)?;
    } else if media_type.ends_with(".tar")
        || media_type == "application/vnd.docker.image.rootfs.diff.tar"
    {
        io::copy(&mut blob, out)?;
    } else {
        return Err(Error::Unsupported(format!(
            "unsupported cache layer media type {media_type}"
        )));
    }
    Ok(())
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> Write for HashingWriter<W> {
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

struct HashingGzWriter {
    encoder: GzEncoder<HashingWriter<File>>,
}

impl HashingGzWriter {
    fn new(file: File) -> Self {
        let hw = HashingWriter {
            inner: file,
            hasher: Sha256::new(),
            bytes: 0,
        };
        HashingGzWriter {
            encoder: GzEncoder::new(hw, Compression::fast()),
        }
    }

    fn finish(self) -> Result<(Digest, u64), Error> {
        let hw = self.encoder.finish()?;
        hw.inner.sync_all()?;
        let digest = Digest::from_hash(&hw.hasher.finalize());
        Ok((digest, hw.bytes))
    }
}

impl Write for HashingGzWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.encoder.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.encoder.flush()
    }
}

struct HashingPassThrough<'a> {
    out: &'a mut dyn Write,
    hasher: Sha256,
}

impl Write for HashingPassThrough<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cache_from_specs() {
        assert_eq!(
            parse_cache_from("type=local,src=/tmp/cache").unwrap(),
            CacheImportSpec::Local {
                src: PathBuf::from("/tmp/cache"),
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_from("type=registry,ref=ghcr.io/org/app:cache,ignore-error=true").unwrap(),
            CacheImportSpec::Registry {
                reference: "ghcr.io/org/app:cache".into(),
                ignore_error: true,
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_from("ghcr.io/org/app:cache").unwrap(),
            CacheImportSpec::Registry {
                reference: "ghcr.io/org/app:cache".into(),
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert!(parse_cache_from("type=local").is_err());
        assert!(parse_cache_from("type=inline").is_err());
        assert!(parse_cache_from("type=registry").is_err());
        assert!(parse_cache_from("type=bogus").is_err());
    }

    #[test]
    fn parse_cache_to_specs() {
        assert_eq!(
            parse_cache_to("type=local,dest=/tmp/out,mode=max").unwrap(),
            CacheExportSpec::Local {
                dest: PathBuf::from("/tmp/out"),
                mode: CacheMode::Max,
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_to("type=inline").unwrap(),
            CacheExportSpec::Inline {
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_to("inline").unwrap(),
            CacheExportSpec::Inline {
                attrs: BTreeMap::new(),
            }
        );
        assert_eq!(
            parse_cache_to("type=registry,ref=ghcr.io/org/app:cache,mode=min").unwrap(),
            CacheExportSpec::Registry {
                reference: "ghcr.io/org/app:cache".into(),
                mode: CacheMode::Min,
                ignore_error: false,
                attrs: BTreeMap::new(),
            }
        );
        assert!(parse_cache_to("type=local").is_err());
        assert!(parse_cache_to("type=local,dest=/tmp/x,mode=full").is_err());
        assert!(parse_cache_to("type=inline,mode=max").is_err());
    }
}
