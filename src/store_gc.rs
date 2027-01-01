//! Persistent standalone state root resolution, disk usage inspection (`du`),
//! storage garbage collection (`prune`), and local image listing (`images`/`rmi`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

use crate::cache::{CacheKey, StepCache};
use crate::ports::{Digest, Error};
use crate::standalone::LocalStore;

/// Counts full-store rescans in tests and the prune benchmark.
#[cfg(test)]
static COMPUTE_DU_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Resolved persistent standalone state directory layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePaths {
    pub root: PathBuf,
    pub store: PathBuf,
    pub layers: PathBuf,
    pub unpacked: PathBuf,
    pub compressed: PathBuf,
    pub registry_cache: PathBuf,
    pub images: PathBuf,
    pub refs: PathBuf,
    pub indexes: PathBuf,
    pub steps: PathBuf,
    pub copy_index: PathBuf,
    pub mounts_cache: PathBuf,
    pub tmp: PathBuf,
}

impl StatePaths {
    /// Derives all subdirectory paths beneath `root` without touching disk.
    pub fn from_root(root: PathBuf) -> Self {
        let store = root.join("store");
        StatePaths {
            layers: store.join("layers"),
            unpacked: store.join("unpacked"),
            compressed: store.join("compressed"),
            registry_cache: store.join("registry-cache"),
            images: store.join("images"),
            refs: store.join("refs"),
            indexes: store.join("indexes"),
            steps: root.join("steps"),
            copy_index: root.join("copy-index"),
            mounts_cache: root.join("mounts-cache"),
            tmp: root.join("tmp"),
            store,
            root,
        }
    }
}

/// Pure helper resolving the default standalone state directory from environment
/// values and effective UID.
///
/// Priority:
/// 1. `$KIRI_FORGE_STATE` if non-empty
/// 2. `/var/lib/kiri-forge` when `euid == 0`
/// 3. `$XDG_DATA_HOME/kiri-forge` when `$XDG_DATA_HOME` is non-empty and absolute
/// 4. `$HOME/.local/share/kiri-forge`
pub fn resolve_state_root_from(
    kiri_forge_state: Option<&str>,
    euid: u32,
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    if let Some(d) = kiri_forge_state.filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(d));
    }
    if euid == 0 {
        return Some(PathBuf::from("/var/lib/kiri-forge"));
    }
    if let Some(xdg) = xdg_data_home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        return Some(PathBuf::from(xdg).join("kiri-forge"));
    }
    home.filter(|s| !s.is_empty())
        .map(|h| PathBuf::from(h).join(".local/share/kiri-forge"))
}

/// Resolves the default standalone state directory for the current process.
pub fn default_state_root() -> Option<PathBuf> {
    let kiri_state = std::env::var("KIRI_FORGE_STATE").ok();
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let home = std::env::var("HOME").ok();
    resolve_state_root_from(
        kiri_state.as_deref(),
        euid,
        xdg.as_deref(),
        home.as_deref(),
    )
}

/// Ensures the standalone state root and all persistent directories exist with `0700` permissions.
pub fn ensure_state_paths(override_root: Option<&Path>) -> io::Result<StatePaths> {
    let root = match override_root {
        Some(p) => p.to_path_buf(),
        None => default_state_root().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "cannot determine standalone state directory (set KIRI_FORGE_STATE or HOME)",
            )
        })?,
    };
    let paths = StatePaths::from_root(root);
    for dir in [
        &paths.root,
        &paths.store,
        &paths.layers,
        &paths.unpacked,
        &paths.images,
        &paths.refs,
        &paths.indexes,
        &paths.store.join("sandboxes"),
        &paths.store.join("tmp"),
        &paths.copy_index,
        &paths.mounts_cache,
        &paths.tmp,
    ] {
        create_private_dir(dir)?;
    }
    Ok(paths)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} is not a directory", path.display()),
                ));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        }
        Err(e) => Err(e),
    }
}

/// Parses a human byte size string (e.g. `1048576`, `500MB`, `1GiB`, `2g`).
pub fn parse_byte_size(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("byte size cannot be empty".into());
    }
    if let Ok(n) = trimmed.parse::<u64>() {
        return Ok(n);
    }
    let parsed = crate::dockerfile::instructions::ram_in_bytes(trimmed)
        .ok_or_else(|| format!("invalid byte size {s:?}"))?;
    u64::try_from(parsed).map_err(|_| format!("byte size {s:?} cannot be negative"))
}

/// Formats `bytes` into a compact human-readable string.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [(&str, f64); 5] = [
        ("TiB", (1u64 << 40) as f64),
        ("GiB", (1u64 << 30) as f64),
        ("MiB", (1u64 << 20) as f64),
        ("kiB", (1u64 << 10) as f64),
        ("B", 1.0),
    ];
    if bytes < 1024 {
        return format!("{bytes}B");
    }
    for (unit, div) in UNITS {
        if bytes as f64 >= div {
            let val = bytes as f64 / div;
            if val >= 100.0 {
                return format!("{val:.0}{unit}");
            }
            if val >= 10.0 {
                return format!("{val:.1}{unit}");
            }
            return format!("{val:.2}{unit}");
        }
    }
    format!("{bytes}B")
}

// ---- Disk Usage (`du`) ----

/// Detailed cache/store entry reported by `kiri-forge du -v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuRecord {
    pub id: String,
    pub kind: String,
    pub size: u64,
    pub reclaimable: bool,
    pub last_used: Option<u64>,
    pub description: String,
}

/// Aggregate disk usage breakdown for a standalone state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskUsage {
    pub state_root: PathBuf,
    pub layers_count: usize,
    pub layers_bytes: u64,
    pub active_layers_count: usize,
    pub active_layers_bytes: u64,
    pub reclaimable_layers_count: usize,
    pub reclaimable_layers_bytes: u64,
    pub unpacked_count: usize,
    pub unpacked_bytes: u64,
    pub compressed_files: usize,
    pub compressed_bytes: u64,
    pub registry_cache_files: usize,
    pub registry_cache_bytes: u64,
    pub images_count: usize,
    pub images_bytes: u64,
    pub refs_count: usize,
    pub indexes_count: usize,
    pub steps_count: usize,
    pub steps_bytes: u64,
    pub retired_count: usize,
    pub copy_index_files: usize,
    pub copy_index_bytes: u64,
    pub mounts_cache_entries: usize,
    pub mounts_cache_bytes: u64,
    pub tmp_bytes: u64,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub reclaimable_all_bytes: u64,
    pub records: Vec<DuRecord>,
}

/// Computes disk usage across all persistent standalone storage components.
pub fn compute_du(paths: &StatePaths) -> Result<DiskUsage, Error> {
    let store = LocalStore::open(&paths.store)?;
    let cache = StepCache::open(&paths.steps)?;
    let _ = store;
    compute_du_inner(paths, &cache)
}

fn compute_du_inner(paths: &StatePaths, cache: &StepCache) -> Result<DiskUsage, Error> {
    #[cfg(test)]
    COMPUTE_DU_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let refs = read_refs(&paths.refs);
    let images = read_images(&paths.images);
    let indexes = read_indexes(&paths.indexes);

    let step_records = cache.records();
    let retired = cache.retired();

    let mut pinned_image_ids: BTreeSet<Digest> = BTreeSet::new();
    for r in &refs {
        pinned_image_ids.insert(r.id.clone());
        for m in &r.manifests {
            pinned_image_ids.insert(m.clone());
        }
    }

    let mut step_referenced_layers: BTreeSet<Digest> = BTreeSet::new();
    for rec in &step_records {
        if let Some(d) = &rec.entry.layer {
            step_referenced_layers.insert(d.clone());
        }
    }
    let mut pinned_layers: BTreeSet<Digest> = BTreeSet::new();
    let mut image_referenced_layers: BTreeSet<Digest> = BTreeSet::new();
    for img in &images {
        for l in &img.layers {
            image_referenced_layers.insert(l.clone());
            if pinned_image_ids.contains(&img.id) {
                pinned_layers.insert(l.clone());
            }
        }
    }

    let mut active_layers_count = 0usize;
    let mut active_layers_bytes = 0u64;
    let mut reclaimable_layers_count = 0usize;
    let mut reclaimable_layers_bytes = 0u64;
    let mut layers_count = 0usize;
    let mut layers_bytes = 0u64;
    let mut records = Vec::new();

    // Map layer digest -> (last_used, description) from step cache.
    let mut step_info: HashMap<Digest, (Option<u64>, String)> = HashMap::new();
    for rec in &step_records {
        if let Some(d) = &rec.entry.layer {
            let entry = step_info
                .entry(d.clone())
                .or_insert_with(|| (rec.last_used, format!("step key {}", &rec.key.to_string()[..12])));
            if rec.last_used > entry.0 {
                entry.0 = rec.last_used;
            }
        }
    }

    if let Ok(rd) = fs::read_dir(&paths.layers) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let size = meta.len();
            let name = entry.file_name().to_string_lossy().into_owned();
            let digest = name
                .strip_suffix(".tar")
                .and_then(|h| Digest::parse(&format!("sha256:{h}")).ok());
            layers_count += 1;
            layers_bytes += size;

            let in_steps = digest
                .as_ref()
                .is_some_and(|d| step_referenced_layers.contains(d));
            let in_images = digest
                .as_ref()
                .is_some_and(|d| image_referenced_layers.contains(d));
            let in_pinned = digest.as_ref().is_some_and(|d| pinned_layers.contains(d));
            let active = in_steps || in_images;
            if active {
                active_layers_count += 1;
                active_layers_bytes += size;
            } else {
                reclaimable_layers_count += 1;
                reclaimable_layers_bytes += size;
            }
            if let Some(d) = digest {
                let (last_used, desc) = step_info.get(&d).cloned().unwrap_or_else(|| {
                    if in_pinned {
                        (None, "pinned image layer".to_owned())
                    } else if in_images {
                        (None, "dangling image layer".to_owned())
                    } else {
                        (None, "retired/unreferenced layer".to_owned())
                    }
                });
                records.push(DuRecord {
                    id: d.as_str().to_owned(),
                    kind: "regular".into(),
                    size,
                    reclaimable: !active,
                    last_used,
                    description: desc,
                });
            }
        }
    }

    // Account for layers.index / layers.stats overhead inside store root.
    let mut store_meta_bytes = 0u64;
    for meta_file in ["layers.index", "layers.stats"] {
        if let Ok(m) = fs::symlink_metadata(paths.store.join(meta_file)) {
            store_meta_bytes += m.len();
        }
    }

    let (mut unpacked_count, mut unpacked_bytes) = (0usize, 0u64);
    for uroot in unpacked_roots(paths) {
        if let Ok(rd) = fs::read_dir(&uroot) {
            for entry in rd.flatten() {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if p.is_dir() && !name.starts_with('.') {
                    unpacked_count += 1;
                }
                unpacked_bytes += tree_bytes(&p);
            }
        }
    }

    // One walk over each compressed blob: its size counts for the total and,
    // unless a step or image names it, for the reclaimable part too.
    let mut compressed_files = 0usize;
    let mut compressed_bytes = 0u64;
    let mut reclaimable_compressed_bytes = 0u64;
    if let Ok(rd) = fs::read_dir(&paths.compressed) {
        for entry in rd.flatten() {
            let p = entry.path();
            let sz = tree_bytes(&p);
            compressed_files += 1;
            compressed_bytes += sz;
            let name = entry.file_name().to_string_lossy().into_owned();
            let active = compressed_name_digest(&name)
                .is_some_and(|d| step_referenced_layers.contains(&d) || image_referenced_layers.contains(&d));
            if !active {
                reclaimable_compressed_bytes += sz;
            }
        }
    }

    let (registry_cache_files, registry_cache_bytes) = tree_stats(&paths.registry_cache);
    let (_, images_json_bytes) = dir_entries_stats(&paths.images);
    let (_, refs_bytes) = dir_entries_stats(&paths.refs);
    let (_, indexes_bytes) = dir_entries_stats(&paths.indexes);
    let images_bytes = images_json_bytes + refs_bytes + indexes_bytes;

    let steps_bytes = fs::symlink_metadata(&paths.steps)
        .map(|m| m.len())
        .unwrap_or(0);
    let (copy_index_files, copy_index_bytes) = dir_entries_stats(&paths.copy_index);
    let mut mounts_cache_entries = 0usize;
    let mut mounts_cache_bytes = 0u64;
    if let Ok(rd) = fs::read_dir(&paths.mounts_cache) {
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let sz = tree_bytes(&p);
            mounts_cache_bytes += sz;
            if name.starts_with('.') {
                continue;
            }
            mounts_cache_entries += 1;
            let mtime = fs::symlink_metadata(&p)
                .ok()
                .map(|m| m.mtime().max(0) as u64);
            records.push(DuRecord {
                id: name.clone(),
                kind: "exec.cachemount".into(),
                size: sz,
                reclaimable: true,
                last_used: mtime,
                description: format!("cache mount {name}"),
            });
        }
    }

    let tmp_bytes = tree_bytes(&paths.tmp)
        + tree_bytes(&paths.store.join("tmp"))
        + tree_bytes(&paths.store.join("sandboxes"));

    let total_bytes = layers_bytes
        + store_meta_bytes
        + unpacked_bytes
        + compressed_bytes
        + registry_cache_bytes
        + images_bytes
        + steps_bytes
        + copy_index_bytes
        + mounts_cache_bytes
        + tmp_bytes;

    let pinned_layers_bytes: u64 = pinned_layers
        .iter()
        .filter_map(|d| fs::symlink_metadata(paths.layers.join(format!("{}.tar", d.hex()))).ok())
        .map(|m| m.len())
        .sum();
    let pinned_meta_bytes = refs_bytes
        + images
            .iter()
            .filter(|img| pinned_image_ids.contains(&img.id))
            .filter_map(|img| {
                fs::symlink_metadata(paths.images.join(format!("{}.json", img.id.hex()))).ok()
            })
            .map(|m| m.len())
            .sum::<u64>()
        + indexes
            .iter()
            .filter(|idx| pinned_image_ids.contains(&idx.id))
            .filter_map(|idx| {
                fs::symlink_metadata(paths.indexes.join(format!("{}.json", idx.id.hex()))).ok()
            })
            .map(|m| m.len())
            .sum::<u64>();

    let dangling_images_bytes = images_bytes.saturating_sub(pinned_meta_bytes);
    let reclaimable_bytes = reclaimable_layers_bytes
        + reclaimable_compressed_bytes
        + tmp_bytes
        + dangling_images_bytes;
    let reclaimable_all_bytes =
        total_bytes.saturating_sub(pinned_layers_bytes + pinned_meta_bytes + store_meta_bytes);

    records.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.id.cmp(&b.id)));

    Ok(DiskUsage {
        state_root: paths.root.clone(),
        layers_count,
        layers_bytes,
        active_layers_count,
        active_layers_bytes,
        reclaimable_layers_count,
        reclaimable_layers_bytes,
        unpacked_count,
        unpacked_bytes,
        compressed_files,
        compressed_bytes,
        registry_cache_files,
        registry_cache_bytes,
        images_count: images.len(),
        images_bytes,
        refs_count: refs.len(),
        indexes_count: indexes.len(),
        steps_count: step_records.len(),
        steps_bytes,
        retired_count: retired.len(),
        copy_index_files,
        copy_index_bytes,
        mounts_cache_entries,
        mounts_cache_bytes,
        tmp_bytes,
        total_bytes,
        reclaimable_bytes,
        reclaimable_all_bytes,
        records,
    })
}

/// Formats `du` as a human-readable summary table (`buildctl du` style).
pub fn format_du_text(du: &DiskUsage, verbose: bool) -> String {
    let mut out = String::new();
    if verbose && !du.records.is_empty() {
        out.push_str(&format!(
            "{:<71} {:<16} {:<10} {}\n",
            "ID", "TYPE", "SIZE", "RECLAIMABLE"
        ));
        for r in &du.records {
            let rec_str = if r.reclaimable { "true" } else { "false" };
            out.push_str(&format!(
                "{:<71} {:<16} {:<10} {}\n",
                r.id,
                r.kind,
                format_bytes(r.size),
                rec_str
            ));
        }
        out.push('\n');
    }
    out.push_str(&format!("State root:     {}\n", du.state_root.display()));
    out.push_str(&format!(
        "Layers:         {} ({}, {} active, {} reclaimable)\n",
        du.layers_count,
        format_bytes(du.layers_bytes),
        format_bytes(du.active_layers_bytes),
        format_bytes(du.reclaimable_layers_bytes)
    ));
    out.push_str(&format!(
        "Unpacked:       {} ({})\n",
        du.unpacked_count,
        format_bytes(du.unpacked_bytes)
    ));
    out.push_str(&format!(
        "Compressed:     {} files ({})\n",
        du.compressed_files,
        format_bytes(du.compressed_bytes)
    ));
    out.push_str(&format!(
        "Registry cache: {} files ({})\n",
        du.registry_cache_files,
        format_bytes(du.registry_cache_bytes)
    ));
    out.push_str(&format!(
        "Images/Refs:    {} images, {} indexes, {} tags ({})\n",
        du.images_count,
        du.indexes_count,
        du.refs_count,
        format_bytes(du.images_bytes)
    ));
    out.push_str(&format!(
        "Step cache:     {} entries, {} retired ({})\n",
        du.steps_count,
        du.retired_count,
        format_bytes(du.steps_bytes)
    ));
    out.push_str(&format!(
        "Copy index:     {} files ({})\n",
        du.copy_index_files,
        format_bytes(du.copy_index_bytes)
    ));
    out.push_str(&format!(
        "Mounts cache:   {} entries ({})\n",
        du.mounts_cache_entries,
        format_bytes(du.mounts_cache_bytes)
    ));
    out.push_str(&format!(
        "Temp:           {}\n",
        format_bytes(du.tmp_bytes)
    ));
    out.push_str(&format!(
        "Reclaimable:    {} (--all: {})\n",
        format_bytes(du.reclaimable_bytes),
        format_bytes(du.reclaimable_all_bytes)
    ));
    out.push_str(&format!(
        "Total:          {}\n",
        format_bytes(du.total_bytes)
    ));
    out
}

/// Serializes `du` into structured JSON.
pub fn du_to_json(du: &DiskUsage) -> Value {
    json!({
        "state_root": du.state_root.display().to_string(),
        "layers": {
            "count": du.layers_count,
            "bytes": du.layers_bytes,
            "active_count": du.active_layers_count,
            "active_bytes": du.active_layers_bytes,
            "reclaimable_count": du.reclaimable_layers_count,
            "reclaimable_bytes": du.reclaimable_layers_bytes,
        },
        "unpacked": { "count": du.unpacked_count, "bytes": du.unpacked_bytes },
        "compressed": { "files": du.compressed_files, "bytes": du.compressed_bytes },
        "registry_cache": { "files": du.registry_cache_files, "bytes": du.registry_cache_bytes },
        "images": { "count": du.images_count, "indexes": du.indexes_count, "refs": du.refs_count, "bytes": du.images_bytes },
        "steps": { "count": du.steps_count, "retired": du.retired_count, "bytes": du.steps_bytes },
        "copy_index": { "files": du.copy_index_files, "bytes": du.copy_index_bytes },
        "mounts_cache": { "entries": du.mounts_cache_entries, "bytes": du.mounts_cache_bytes },
        "tmp_bytes": du.tmp_bytes,
        "reclaimable_bytes": du.reclaimable_bytes,
        "reclaimable_all_bytes": du.reclaimable_all_bytes,
        "total_bytes": du.total_bytes,
        "records": du.records.iter().map(|r| json!({
            "id": r.id,
            "type": r.kind,
            "size": r.size,
            "reclaimable": r.reclaimable,
            "last_used": r.last_used,
            "description": r.description,
        })).collect::<Vec<_>>(),
    })
}

// ---- Prune (`prune`) ----

/// Options controlling standalone storage garbage collection (`kiri-forge prune`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneOptions {
    pub all: bool,
    pub keep_storage: Option<u64>,
    pub include_images: bool,
}

/// Summary of what `prune_store` removed and reclaimed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub removed_steps: usize,
    pub removed_layers: usize,
    pub removed_unpacked: usize,
    pub removed_compressed: usize,
    pub removed_registry_cache: usize,
    pub removed_images: usize,
    pub removed_mounts: usize,
    pub removed_copy_index: usize,
    pub reclaimed_bytes: u64,
    pub total_before: u64,
    pub total_after: u64,
    pub removed_ids: Vec<String>,
}

/// Reclaims unused layers, retired cache entries, temp files, and optionally
/// all build caches or oldest entries down to `opts.keep_storage`.
pub fn prune_store(paths: &StatePaths, opts: &PruneOptions) -> Result<PruneReport, Error> {
    let store = LocalStore::open_for_prune(&paths.store)?;
    let cache = StepCache::open(&paths.steps)?;
    let total_before = compute_du_inner(paths, &cache)?.total_bytes;
    let mut report = PruneReport {
        total_before,
        ..PruneReport::default()
    };

    // 1. Sweep stale temp files and dead-PID / unlocked sandbox leftovers.
    //    Coordinate with active `LocalStore` builds via `<store>/active-builds.lock`:
    //    acquire `LOCK_EX | LOCK_NB` and keep the guard held across the entire
    //    destructive GC phase; while any concurrent build holds `LOCK_SH`, sweep only
    //    old (>= 1h) unheld temp files and NEVER delete in-flight images, layers, or
    //    `<store>/unpacked*` entries (`pend-*` / `eph-*` / newly pulled bases).
    let exclusive_build_guard = crate::standalone::try_exclusive_build_lock(&paths.store)
        .ok()
        .flatten();
    let temp_min_age = exclusive_build_guard
        .is_none()
        .then_some(Duration::from_secs(3600));
    clear_dir_contents_with_min_age(&paths.tmp, temp_min_age);
    crate::standalone::sweep_stale_sandboxes(&paths.store.join("tmp"), "step-upper-");
    sweep_non_live_tmp(&paths.store.join("tmp"), temp_min_age);
    crate::standalone::sweep_stale_sandboxes(&paths.store.join("sandboxes"), "step-");
    sweep_tmp_files(&paths.compressed, temp_min_age);
    sweep_tmp_files(&paths.registry_cache, temp_min_age);

    if exclusive_build_guard.is_none() {
        report.total_after = compute_du_inner(paths, &cache)?.total_bytes;
        report.reclaimed_bytes = report.total_before.saturating_sub(report.total_after);
        return Ok(report);
    }

    // Determine which image/index IDs are pinned by `refs/`.
    let refs = read_refs(&paths.refs);
    let mut pinned_ids: BTreeSet<Digest> = BTreeSet::new();
    if !opts.include_images {
        for r in &refs {
            pinned_ids.insert(r.id.clone());
            for m in &r.manifests {
                pinned_ids.insert(m.clone());
            }
        }
    } else if opts.all {
        clear_dir_contents(&paths.refs);
    }

    // Remove dangling/unpinned image & index records.
    for img in read_images(&paths.images) {
        let missing_layer = img
            .layers
            .iter()
            .any(|l| !paths.layers.join(format!("{}.tar", l.hex())).is_file());
        if !pinned_ids.contains(&img.id) || missing_layer {
            let p = paths.images.join(format!("{}.json", img.id.hex()));
            if fs::remove_file(&p).is_ok() {
                report.removed_images += 1;
                report.removed_ids.push(format!("image:{}", img.id));
            }
        }
    }
    for idx in read_indexes(&paths.indexes) {
        if !pinned_ids.contains(&idx.id) {
            let p = paths.indexes.join(format!("{}.json", idx.id.hex()));
            if fs::remove_file(&p).is_ok() {
                report.removed_images += 1;
                report.removed_ids.push(format!("index:{}", idx.id));
            }
        }
    }

    // 2. If `--all`, clear all StepCache records, copy-index, mounts-cache, unpacked*, compressed, and registry-cache.
    if opts.all {
        let all_keys: Vec<CacheKey> = cache.records().into_iter().map(|r| r.key).collect();
        if !all_keys.is_empty() {
            let removed = cache.remove(&all_keys)?;
            report.removed_steps += removed.len();
            for k in removed {
                report.removed_ids.push(format!("step:{k}"));
            }
        }
        report.removed_copy_index += clear_dir_contents(&paths.copy_index);
        report.removed_mounts += clear_dir_contents(&paths.mounts_cache);
        report.removed_unpacked += clear_all_unpacked(paths);
        report.removed_compressed += clear_dir_contents(&paths.compressed);
        report.removed_registry_cache += clear_dir_contents(&paths.registry_cache);
    }

    // 3. Remove layers not referenced by any surviving StepCache entry or image.
    remove_unreferenced_layers(paths, &store, &cache, &mut report)?;

    // 4. Enforce `--keep-storage` if total usage still exceeds the budget.
    if let Some(limit) = opts.keep_storage {
        let mut cur = compute_du_inner(paths, &cache)?.total_bytes;
        if cur > limit {
            report.removed_unpacked += clear_all_unpacked(paths);
            cur = compute_du_inner(paths, &cache)?.total_bytes;
        }
        if cur > limit {
            report.removed_compressed += clear_dir_contents(&paths.compressed);
            cur = compute_du_inner(paths, &cache)?.total_bytes;
        }
        if cur > limit {
            report.removed_registry_cache += clear_dir_contents(&paths.registry_cache);
            cur = compute_du_inner(paths, &cache)?.total_bytes;
        }
        if cur > limit {
            report.removed_copy_index += prune_dir_oldest_first(&paths.copy_index, cur - limit);
            cur = compute_du_inner(paths, &cache)?.total_bytes;
        }
        if cur > limit {
            report.removed_mounts += prune_dir_oldest_first(&paths.mounts_cache, cur - limit);
            cur = compute_du_inner(paths, &cache)?.total_bytes;
        }
        if cur > limit {
            let mut records = cache.records();
            records.sort_by(|a, b| {
                a.last_used
                    .unwrap_or(0)
                    .cmp(&b.last_used.unwrap_or(0))
                    .then_with(|| a.key.cmp(&b.key))
            });
            // One batch of `cache.remove` + `remove_unreferenced_layers` +
            // `compute_du_inner` rescans the whole store, so keep that to one
            // rescan per batch. Within a batch, precompute each step's exclusive
            // on-disk footprint and lower `cur` by it after every step, so
            // eviction stops at the first step that meets the limit instead of
            // wiping all 256 steps of the batch.
            let mut footprint = StepFootprint::new(paths, &records, &read_images(&paths.images));
            const STEP_BATCH: usize = 256;
            let mut start = 0;
            while start < records.len() && cur > limit {
                let mut est_cur = cur;
                let mut end = start;
                while end < records.len()
                    && end - start < STEP_BATCH
                    && est_cur > limit
                {
                    est_cur = est_cur.saturating_sub(footprint.reclaim_for_step(&records[end]));
                    end += 1;
                }
                let keys: Vec<CacheKey> = records[start..end].iter().map(|r| r.key).collect();
                start = end;
                let removed = cache.remove(&keys)?;
                if removed.is_empty() {
                    continue;
                }
                report.removed_steps += removed.len();
                for key in &removed {
                    report.removed_ids.push(format!("step:{key}"));
                }
                remove_unreferenced_layers(paths, &store, &cache, &mut report)?;
                cur = compute_du_inner(paths, &cache)?.total_bytes;
            }
        }
        if cur > limit && opts.include_images {
            let mut imgs = read_images(&paths.images);
            imgs.sort_by_key(|i| i.created_at);
            // Read refs and indexes once: their files are removed synchronously
            // below, so dropping entries as they go is what re-listing the
            // directories for every image used to do, without the O(images * refs)
            // re-reads and re-parses.
            let mut refs = read_refs(&paths.refs);
            let mut indexes = read_indexes(&paths.indexes);
            for img in imgs {
                if cur <= limit {
                    break;
                }
                refs.retain(|r| {
                    if r.id == img.id || r.manifests.contains(&img.id) {
                        let _ = fs::remove_file(&r.path);
                        // Keep only refs whose file survived (removal failed), as a
                        // fresh read of the directory would.
                        r.path.exists()
                    } else {
                        true
                    }
                });
                indexes.retain(|idx| {
                    if idx.manifests.contains(&img.id)
                        && fs::remove_file(paths.indexes.join(format!("{}.json", idx.id.hex()))).is_ok()
                    {
                        report.removed_images += 1;
                        report.removed_ids.push(format!("index:{}", idx.id));
                        false
                    } else {
                        true
                    }
                });
                if fs::remove_file(paths.images.join(format!("{}.json", img.id.hex()))).is_ok() {
                    report.removed_images += 1;
                    report.removed_ids.push(format!("image:{}", img.id));
                }
                remove_unreferenced_layers(paths, &store, &cache, &mut report)?;
                cur = compute_du_inner(paths, &cache)?.total_bytes;
            }
        }
    }

    report.total_after = compute_du_inner(paths, &cache)?.total_bytes;
    report.reclaimed_bytes = report.total_before.saturating_sub(report.total_after);
    Ok(report)
}

/// Exclusive on-disk bytes a step's eviction can reclaim, precomputed with one
/// pass over the store's directories so `--keep-storage` can decide when to stop
/// without a full `compute_du_inner` per step.
struct StepFootprint {
    /// How many live cache records or images still name each layer.
    layer_users: HashMap<Digest, usize>,
    /// Size of `<store>/layers/<hex>.tar`.
    layer_tar_bytes: HashMap<Digest, u64>,
    /// Total bytes under every `unpacked*` root for a layer's hex name
    /// (including `.done`, `.wh` and `.lock` sidecars).
    unpacked_bytes: HashMap<String, u64>,
    /// Total bytes under `compressed/` for a layer's digest.
    compressed_bytes: HashMap<Digest, u64>,
    /// Line bytes in `<store>/layers.index` and `<store>/layers.stats` for a layer's digest.
    layer_meta_bytes: HashMap<Digest, u64>,
}

impl StepFootprint {
    fn new(paths: &StatePaths, records: &[crate::cache::CacheRecord], images: &[StoredImage]) -> Self {
        let mut layer_users: HashMap<Digest, usize> = HashMap::new();
        for rec in records {
            if let Some(d) = &rec.entry.layer {
                *layer_users.entry(d.clone()).or_insert(0) += 1;
            }
        }
        for img in images {
            for d in &img.layers {
                *layer_users.entry(d.clone()).or_insert(0) += 1;
            }
        }
        let mut layer_tar_bytes: HashMap<Digest, u64> = HashMap::new();
        if let Ok(rd) = fs::read_dir(&paths.layers) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(hex) = name.strip_suffix(".tar")
                    && let Ok(d) = Digest::parse(&format!("sha256:{hex}"))
                    && let Ok(m) = fs::symlink_metadata(entry.path())
                {
                    layer_tar_bytes.insert(d, m.len());
                }
            }
        }
        let mut unpacked_bytes: HashMap<String, u64> = HashMap::new();
        for uroot in unpacked_roots(paths) {
            if let Ok(rd) = fs::read_dir(&uroot) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let hex = name
                        .strip_suffix(".done")
                        .or_else(|| name.strip_suffix(".wh"))
                        .or_else(|| name.strip_suffix(".lock"))
                        .unwrap_or(&name);
                    *unpacked_bytes.entry(hex.to_owned()).or_insert(0) +=
                        tree_bytes(&entry.path());
                }
            }
        }
        let mut compressed_bytes: HashMap<Digest, u64> = HashMap::new();
        if let Ok(rd) = fs::read_dir(&paths.compressed) {
            for entry in rd.flatten() {
                if let Some(d) = compressed_name_digest(&entry.file_name().to_string_lossy()) {
                    *compressed_bytes.entry(d).or_insert(0) += tree_bytes(&entry.path());
                }
            }
        }
        let mut layer_meta_bytes: HashMap<Digest, u64> = HashMap::new();
        for meta_file in ["layers.index", "layers.stats"] {
            if let Ok(text) = fs::read_to_string(paths.store.join(meta_file)) {
                for line in text.lines() {
                    if let Some(tok) = line.split_whitespace().next()
                        && let Ok(d) = Digest::parse(tok)
                    {
                        *layer_meta_bytes.entry(d).or_insert(0) += (line.len() + 1) as u64;
                    }
                }
            }
        }
        Self {
            layer_users,
            layer_tar_bytes,
            unpacked_bytes,
            compressed_bytes,
            layer_meta_bytes,
        }
    }

    /// Serialized bytes of one step record line in `StepCache` (`cache::serialize`):
    /// `<64-hex key> <diff_id or -> <hex config_change> <last_used or ->\n`.
    fn step_record_line_bytes(rec: &crate::cache::CacheRecord) -> u64 {
        let layer_len = rec.entry.layer.as_ref().map_or(1, |d| d.as_str().len());
        let cfg_len = rec.entry.config_change.len().saturating_mul(2);
        let used_len = rec.last_used.map_or(1, |u| u.to_string().len());
        (64 + 1 + layer_len + 1 + cfg_len + 1 + used_len + 1) as u64
    }

    /// Bytes reclaimed when this step is evicted in order; decrements the layer
    /// users so a layer shared with later steps or images is counted only once.
    /// Every evicted record also shrinks the serialized step cache file, so
    /// layerless and shared-layer steps still lower the estimate instead of
    /// letting the batch sweep all 256 steps at once.
    fn reclaim_for_step(&mut self, rec: &crate::cache::CacheRecord) -> u64 {
        let record_bytes = Self::step_record_line_bytes(rec);
        let Some(d) = &rec.entry.layer else {
            return record_bytes;
        };
        let remaining = self
            .layer_users
            .get_mut(d)
            .map(|n| {
                *n = n.saturating_sub(1);
                *n
            })
            .unwrap_or(0);
        if remaining > 0 {
            return record_bytes;
        }
        record_bytes
            + self.layer_tar_bytes.get(d).copied().unwrap_or(0)
            + self.unpacked_bytes.get(d.hex()).copied().unwrap_or(0)
            + self.compressed_bytes.get(d).copied().unwrap_or(0)
            + self.layer_meta_bytes.get(d).copied().unwrap_or(0)
    }
}

fn remove_unreferenced_layers(
    paths: &StatePaths,
    store: &LocalStore,
    cache: &StepCache,
    report: &mut PruneReport,
) -> Result<(), Error> {
    let mut keep: BTreeSet<Digest> = BTreeSet::new();
    for rec in cache.records() {
        if let Some(d) = rec.entry.layer {
            keep.insert(d);
        }
    }
    for img in read_images(&paths.images) {
        for l in img.layers {
            keep.insert(l);
        }
    }

    let mut drop_digests: Vec<Digest> = Vec::new();
    for d in store.layers_list() {
        if !keep.contains(&d) {
            drop_digests.push(d);
        }
    }
    // Also remove any orphaned `.tar` files in `layers/` that were not in `layers.index`.
    if let Ok(rd) = fs::read_dir(&paths.layers) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if let Some(hex) = entry.file_name().to_string_lossy().strip_suffix(".tar")
                && let Ok(d) = Digest::parse(&format!("sha256:{hex}"))
                && !keep.contains(&d)
                && !drop_digests.contains(&d)
            {
                let _ = fs::remove_file(&p);
                report.removed_layers += 1;
                report.removed_ids.push(format!("layer:{d}"));
            }
        }
    }
    if !drop_digests.is_empty() {
        let removed = store.remove_layers(&drop_digests)?;
        report.removed_layers += removed;
        for d in &drop_digests {
            report.removed_ids.push(format!("layer:{d}"));
        }
    }
    // Clean any orphaned unpacked layer directories and markers across `store/unpacked*`.
    for uroot in unpacked_roots(paths) {
        if let Ok(rd) = fs::read_dir(&uroot) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let hex = name
                    .strip_suffix(".done")
                    .or_else(|| name.strip_suffix(".wh"))
                    .or_else(|| name.strip_suffix(".lock"))
                    .unwrap_or(&name);
                let is_kept = Digest::parse(&format!("sha256:{hex}"))
                    .ok()
                    .is_some_and(|d| keep.contains(&d));
                if !is_kept && remove_any(&entry.path()) {
                    report.removed_unpacked += 1;
                }
            }
        }
        if uroot != paths.unpacked && fs::read_dir(&uroot).is_ok_and(|mut r| r.next().is_none()) {
            let _ = fs::remove_dir(&uroot);
        }
    }
    // Clean any orphaned compressed layer blobs (`<store>/compressed/<hex>.{tgz,json}`).
    if let Ok(rd) = fs::read_dir(&paths.compressed) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_kept = compressed_name_digest(&name).is_some_and(|d| keep.contains(&d));
            if !is_kept && remove_any(&entry.path()) {
                report.removed_compressed += 1;
            }
        }
    }
    let retired = cache.retired();
    let forget: Vec<Digest> = retired.into_iter().filter(|d| !keep.contains(d)).collect();
    if !forget.is_empty() {
        cache.forget_retired(&forget)?;
    }
    Ok(())
}

/// Formats `PruneReport` for CLI output.
pub fn format_prune_text(r: &PruneReport, verbose: bool) -> String {
    let mut out = String::new();
    if verbose {
        for id in &r.removed_ids {
            out.push_str(&format!("deleted {id}\n"));
        }
    }
    out.push_str(&format!(
        "Reclaimed: {} (steps: {}, layers: {}, images: {}, mounts: {}, copy-index: {}, unpacked: {}, compressed: {}, registry-cache: {})\n",
        format_bytes(r.reclaimed_bytes),
        r.removed_steps,
        r.removed_layers,
        r.removed_images,
        r.removed_mounts,
        r.removed_copy_index,
        r.removed_unpacked,
        r.removed_compressed,
        r.removed_registry_cache,
    ));
    out.push_str(&format!(
        "Total storage: {} -> {}\n",
        format_bytes(r.total_before),
        format_bytes(r.total_after),
    ));
    out
}

/// Serializes `PruneReport` to JSON.
pub fn prune_to_json(r: &PruneReport) -> Value {
    json!({
        "removed_steps": r.removed_steps,
        "removed_layers": r.removed_layers,
        "removed_unpacked": r.removed_unpacked,
        "removed_compressed": r.removed_compressed,
        "removed_registry_cache": r.removed_registry_cache,
        "removed_images": r.removed_images,
        "removed_mounts": r.removed_mounts,
        "removed_copy_index": r.removed_copy_index,
        "reclaimed_bytes": r.reclaimed_bytes,
        "total_before": r.total_before,
        "total_after": r.total_after,
        "removed_ids": r.removed_ids,
    })
}

// ---- Images (`images` / `rmi`) ----

/// One image or multi-platform index entry returned by [`list_images`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSummary {
    pub id: Digest,
    pub names: Vec<String>,
    pub platform: String,
    pub layers_count: usize,
    pub size_bytes: u64,
    pub created: String,
    pub is_index: bool,
}

/// Lists all recorded images and multi-platform indexes in `paths.store`.
pub fn list_images(paths: &StatePaths) -> Result<Vec<ImageSummary>, Error> {
    let refs = read_refs(&paths.refs);
    let images = read_images(&paths.images);
    let indexes = read_indexes(&paths.indexes);

    let mut names_by_id: BTreeMap<Digest, BTreeSet<String>> = BTreeMap::new();
    for r in &refs {
        names_by_id
            .entry(r.id.clone())
            .or_default()
            .insert(r.familiar.clone());
    }
    let index_children: BTreeSet<Digest> = indexes
        .iter()
        .flat_map(|idx| idx.manifests.iter().cloned())
        .collect();

    let mut by_id: HashMap<Digest, StoredImage> = HashMap::new();
    for img in images {
        by_id.insert(img.id.clone(), img);
    }

    let mut out = Vec::new();
    for idx in &indexes {
        let mut plats = Vec::new();
        let mut unique_layers = BTreeSet::new();
        let mut total_size = 0u64;
        for child_id in &idx.manifests {
            if let Some(child) = by_id.get(child_id) {
                if !child.platform.is_empty() && !plats.contains(&child.platform) {
                    plats.push(child.platform.clone());
                }
                total_size += child.config_len;
                for l in &child.layers {
                    if unique_layers.insert(l.clone()) {
                        total_size += fs::symlink_metadata(
                            paths.layers.join(format!("{}.tar", l.hex())),
                        )
                        .map(|m| m.len())
                        .unwrap_or(0);
                    }
                }
            }
        }
        let mut names: Vec<String> = names_by_id
            .get(&idx.id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        if names.is_empty() {
            names = idx.names.clone();
        }
        out.push(ImageSummary {
            id: idx.id.clone(),
            names,
            platform: if plats.is_empty() {
                "multi".into()
            } else {
                plats.join(",")
            },
            layers_count: unique_layers.len(),
            size_bytes: total_size,
            created: idx.created.clone(),
            is_index: true,
        });
    }

    for img in by_id.values() {
        let names: Vec<String> = names_by_id
            .get(&img.id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        if names.is_empty() && index_children.contains(&img.id) {
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut size_bytes = img.config_len;
        for l in &img.layers {
            if seen.insert(l.clone()) {
                size_bytes += fs::symlink_metadata(paths.layers.join(format!("{}.tar", l.hex())))
                    .map(|m| m.len())
                    .unwrap_or(0);
            }
        }
        out.push(ImageSummary {
            id: img.id.clone(),
            names,
            platform: if img.platform.is_empty() {
                "unknown".into()
            } else {
                img.platform.clone()
            },
            layers_count: img.layers.len(),
            size_bytes,
            created: img.created.clone(),
            is_index: false,
        });
    }

    out.sort_by(|a, b| {
        b.created
            .cmp(&a.created)
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });
    Ok(out)
}

/// Removes tagged refs or image IDs matching `targets`, returning removed entries.
pub fn remove_images(paths: &StatePaths, targets: &[String]) -> Result<Vec<String>, Error> {
    if targets.is_empty() {
        return Err(Error::Refused("rmi requires at least one image name or ID".into()));
    }
    let refs = read_refs(&paths.refs);
    let images = read_images(&paths.images);
    let indexes = read_indexes(&paths.indexes);
    let mut removed = Vec::new();

    let mut targeted_ids: BTreeSet<Digest> = BTreeSet::new();

    for target in targets {
        let mut matched_any = false;
        let normalized = crate::convert::reference::parse_normalized_named(target)
            .ok()
            .map(|r| r.tag_name_only().to_string());

        for r in &refs {
            if r.familiar == *target
                || r.raw_ref == *target
                || normalized.as_deref() == Some(r.raw_ref.as_str())
            {
                targeted_ids.insert(r.id.clone());
                for m in &r.manifests {
                    targeted_ids.insert(m.clone());
                }
                if fs::remove_file(&r.path).is_ok() {
                    removed.push(format!("untagged {}", r.familiar));
                }
                matched_any = true;
            }
        }

        let hex_query = target.strip_prefix("sha256:").unwrap_or(target);
        if hex_query.len() >= 4 && hex_query.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut id_matches = Vec::new();
            for img in &images {
                if img.id.hex().starts_with(hex_query) {
                    id_matches.push((false, img.id.clone()));
                }
            }
            for idx in &indexes {
                if idx.id.hex().starts_with(hex_query) {
                    id_matches.push((true, idx.id.clone()));
                }
            }
            if id_matches.len() > 1 && hex_query.len() < 64 {
                return Err(Error::Refused(format!(
                    "image ID prefix {target:?} is ambiguous ({} matches)",
                    id_matches.len()
                )));
            }
            for (is_idx, id) in id_matches {
                targeted_ids.insert(id.clone());
                for r in &refs {
                    if r.id == id || r.manifests.contains(&id) {
                        let _ = fs::remove_file(&r.path);
                    }
                }
                let p = if is_idx {
                    paths.indexes.join(format!("{}.json", id.hex()))
                } else {
                    paths.images.join(format!("{}.json", id.hex()))
                };
                if fs::remove_file(&p).is_ok() {
                    removed.push(format!("deleted {id}"));
                }
                matched_any = true;
            }
        }

        if !matched_any {
            return Err(Error::NotFound(format!("image {target}")));
        }
    }

    // Open without taking `LOCK_SH` so we can probe `LOCK_EX | LOCK_NB` against
    // genuinely concurrent builds holding `active-builds.lock`.
    let store = LocalStore::open_for_prune(&paths.store)?;
    let exclusive_build_guard = crate::standalone::try_exclusive_build_lock(&paths.store)
        .ok()
        .flatten();
    let remaining_refs = read_refs(&paths.refs);
    let mut pinned: BTreeSet<Digest> = BTreeSet::new();
    for r in &remaining_refs {
        pinned.insert(r.id.clone());
        for m in &r.manifests {
            pinned.insert(m.clone());
        }
    }
    // Delete unpinned image/index metadata belonging to explicitly removed targets
    // immediately; only sweep unrelated dangling metadata and reclaim shared
    // layers / unpacked caches when NO concurrent build is active (`LOCK_EX`).
    let can_sweep_all = exclusive_build_guard.is_some();
    for img in read_images(&paths.images) {
        if !pinned.contains(&img.id)
            && (can_sweep_all || targeted_ids.contains(&img.id))
            && fs::remove_file(paths.images.join(format!("{}.json", img.id.hex()))).is_ok()
        {
            removed.push(format!("deleted {}", img.id));
        }
    }
    for idx in read_indexes(&paths.indexes) {
        if !pinned.contains(&idx.id)
            && (can_sweep_all || targeted_ids.contains(&idx.id))
            && fs::remove_file(paths.indexes.join(format!("{}.json", idx.id.hex()))).is_ok()
        {
            removed.push(format!("deleted {}", idx.id));
        }
    }
    if exclusive_build_guard.is_some() {
        let cache = StepCache::open(&paths.steps)?;
        let mut gc_report = PruneReport::default();
        remove_unreferenced_layers(paths, &store, &cache, &mut gc_report)?;
    }
    drop(exclusive_build_guard);
    Ok(removed)
}

/// Formats `list_images` as a table for `kiri-forge images`.
pub fn format_images_text(images: &[ImageSummary]) -> String {
    let mut out = format!(
        "{:<32} {:<16} {:<19} {:<20} {}\n",
        "REPOSITORY:TAG", "IMAGE ID", "PLATFORM", "SIZE", "CREATED"
    );
    for img in images {
        let short_id = &img.id.hex()[..12];
        let id_col = format!("sha256:{short_id}");
        let created = if img.created.is_empty() {
            "-"
        } else {
            img.created.as_str()
        };
        if img.names.is_empty() {
            out.push_str(&format!(
                "{:<32} {:<16} {:<19} {:<20} {}\n",
                "<none>:<none>",
                id_col,
                img.platform,
                format_bytes(img.size_bytes),
                created,
            ));
        } else {
            for name in &img.names {
                out.push_str(&format!(
                    "{:<32} {:<16} {:<19} {:<20} {}\n",
                    name,
                    id_col,
                    img.platform,
                    format_bytes(img.size_bytes),
                    created,
                ));
            }
        }
    }
    out
}

/// Serializes `list_images` to JSON.
pub fn images_to_json(images: &[ImageSummary]) -> Value {
    Value::Array(
        images
            .iter()
            .map(|img| {
                json!({
                    "id": img.id.as_str(),
                    "names": img.names,
                    "platform": img.platform,
                    "layers": img.layers_count,
                    "size": img.size_bytes,
                    "created": img.created,
                    "is_index": img.is_index,
                })
            })
            .collect(),
    )
}

// ---- Internal disk readers & filesystem helpers ----

#[derive(Debug, Clone)]
struct StoredRef {
    path: PathBuf,
    raw_ref: String,
    familiar: String,
    id: Digest,
    manifests: Vec<Digest>,
}

#[derive(Debug, Clone)]
struct StoredImage {
    id: Digest,
    layers: Vec<Digest>,
    config_len: u64,
    platform: String,
    created: String,
    created_at: u64,
}

#[derive(Debug, Clone)]
struct StoredIndex {
    id: Digest,
    manifests: Vec<Digest>,
    names: Vec<String>,
    created: String,
}

fn read_refs(dir: &Path) -> Vec<StoredRef> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else { continue };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(raw_ref) = v["ref"].as_str().map(str::to_owned) else {
            continue;
        };
        let familiar = v["familiar"].as_str().unwrap_or(&raw_ref).to_owned();
        let Ok(id) = Digest::parse(v["id"].as_str().unwrap_or_default()) else {
            continue;
        };
        let manifests = v["manifests"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m.as_str().and_then(|s| Digest::parse(s).ok()))
            .collect();
        out.push(StoredRef {
            path: p,
            raw_ref,
            familiar,
            id,
            manifests,
        });
    }
    out
}

fn read_images(dir: &Path) -> Vec<StoredImage> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else { continue };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Ok(id) = Digest::parse(v["id"].as_str().unwrap_or_default()) else {
            continue;
        };
        let layers = v["layers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().and_then(|s| Digest::parse(s).ok()))
            .collect();
        let cfg_bytes = v["config_b64"]
            .as_str()
            .and_then(crate::rpc::b64::decode)
            .unwrap_or_default();
        let cfg_len = cfg_bytes.len() as u64;
        let cfg_val: Value = serde_json::from_slice(&cfg_bytes).unwrap_or(Value::Null);
        let os = cfg_val["os"].as_str().unwrap_or_default();
        let arch = cfg_val["architecture"].as_str().unwrap_or_default();
        let var = cfg_val["variant"].as_str().unwrap_or_default();
        let platform = match (os.is_empty(), arch.is_empty(), var.is_empty()) {
            (true, _, _) | (_, true, _) => String::new(),
            (false, false, true) => format!("{os}/{arch}"),
            (false, false, false) => format!("{os}/{arch}/{var}"),
        };
        let created = cfg_val["created"].as_str().unwrap_or_default().to_owned();
        let created_at = v["created_at"].as_u64().unwrap_or_else(|| {
            fs::symlink_metadata(&p)
                .ok()
                .map(|m| m.mtime().max(0) as u64)
                .unwrap_or(0)
        });
        out.push(StoredImage {
            id,
            layers,
            config_len: cfg_len,
            platform,
            created,
            created_at,
        });
    }
    out
}

fn read_indexes(dir: &Path) -> Vec<StoredIndex> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else { continue };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Ok(id) = Digest::parse(v["id"].as_str().unwrap_or_default()) else {
            continue;
        };
        let manifests = v["manifests"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().and_then(|s| Digest::parse(s).ok()))
            .collect();
        let names = v["names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect();
        let created = v["updated_at"]
            .as_u64()
            .map(|s| crate::convert::rfc3339(s as i64))
            .unwrap_or_default();
        out.push(StoredIndex {
            id,
            manifests,
            names,
            created,
        });
    }
    out
}

fn dir_entries_stats(dir: &Path) -> (usize, u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        count += 1;
        bytes += tree_bytes(&entry.path());
    }
    (count, bytes)
}

#[cfg(test)]
static TREE_WALKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The digest a compressed blob's name carries, whichever suffix it has.
fn compressed_name_digest(name: &str) -> Option<Digest> {
    name.strip_suffix(".tgz")
        .or_else(|| name.strip_suffix(".original.json"))
        .or_else(|| name.strip_suffix(".original").and_then(|s| s.split_once('.').map(|(d, _)| d)))
        .or_else(|| name.strip_suffix(".json"))
        .and_then(|h| Digest::parse(&format!("sha256:{h}")).ok())
}

/// Files and bytes under `path`: one walk, so the two counts always agree.
fn tree_stats(path: &Path) -> (usize, u64) {
    #[cfg(test)]
    TREE_WALKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if !meta.is_dir() {
        return (1, meta.len());
    }
    let mut files = 0usize;
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() {
                stack.push(p);
            } else {
                files += 1;
                total += m.len();
            }
        }
    }
    (files, total)
}

fn tree_bytes(path: &Path) -> u64 {
    tree_stats(path).1
}

fn unpacked_roots(paths: &StatePaths) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(rd) = fs::read_dir(&paths.store) {
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name == "unpacked" || name.starts_with("unpacked-")) && p.is_dir() {
                roots.push(p);
            }
        }
    }
    if roots.is_empty() && paths.unpacked.is_dir() {
        roots.push(paths.unpacked.clone());
    }
    roots
}

fn clear_all_unpacked(paths: &StatePaths) -> usize {
    let mut removed = 0usize;
    for uroot in unpacked_roots(paths) {
        removed += clear_dir_contents(&uroot);
        if uroot != paths.unpacked {
            let _ = fs::remove_dir(&uroot);
        }
    }
    removed
}

fn is_entry_older_than(path: &Path, min_age: Duration) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age >= min_age)
}

fn sweep_tmp_files(dir: &Path, min_age: Option<Duration>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            sweep_tmp_files(&p, min_age);
        } else if entry.file_name().to_string_lossy().ends_with(".tmp")
            && min_age.is_none_or(|age| is_entry_older_than(&p, age))
        {
            let _ = fs::remove_file(&p);
        }
    }
}

fn sweep_non_live_tmp(tmp_dir: &Path, min_age: Option<Duration>) {
    let Ok(rd) = fs::read_dir(tmp_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if s.starts_with("step-upper-") || s.ends_with(".lock") {
            continue;
        }
        let lock_path = tmp_dir.join(format!("{s}.lock"));
        if lock_path.exists() {
            continue;
        }
        let p = entry.path();
        if min_age.is_some_and(|age| !is_entry_older_than(&p, age)) {
            continue;
        }
        let _ = remove_any(&p);
    }
}

fn clear_dir_contents_with_min_age(dir: &Path, min_age: Option<Duration>) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        if min_age.is_some_and(|age| !is_entry_older_than(&p, age)) {
            continue;
        }
        if remove_any(&p) {
            n += 1;
        }
    }
    n
}

fn remove_any(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.is_dir() {
        #[cfg(target_os = "linux")]
        {
            crate::sandbox::force_remove_all(path);
            !path.exists()
        }
        #[cfg(not(target_os = "linux"))]
        {
            fs::remove_dir_all(path).is_ok()
        }
    } else {
        fs::remove_file(path).is_ok()
    }
}

fn clear_dir_contents(dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0usize;
    for entry in rd.flatten() {
        if remove_any(&entry.path()) {
            n += 1;
        }
    }
    n
}

fn prune_dir_oldest_first(dir: &Path, mut to_free: u64) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut entries: Vec<(i64, PathBuf, u64)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if e.file_name().to_string_lossy().starts_with('.') {
                return None;
            }
            let m = fs::symlink_metadata(&p).ok()?;
            let sz = tree_bytes(&p);
            Some((m.mtime(), p, sz))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut removed = 0usize;
    for (_, p, sz) in entries {
        if to_free == 0 {
            break;
        }
        if remove_any(&p) {
            removed += 1;
            to_free = to_free.saturating_sub(sz);
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_root_resolution_precedence() {
        assert_eq!(
            resolve_state_root_from(
                Some("/custom/state"),
                0,
                Some("/xdg/data"),
                Some("/home/alice")
            ),
            Some(PathBuf::from("/custom/state"))
        );
        assert_eq!(
            resolve_state_root_from(None, 0, Some("/xdg/data"), Some("/root")),
            Some(PathBuf::from("/var/lib/kiri-forge"))
        );
        assert_eq!(
            resolve_state_root_from(Some(""), 1000, Some("/xdg/data"), Some("/home/alice")),
            Some(PathBuf::from("/xdg/data/kiri-forge"))
        );
        assert_eq!(
            resolve_state_root_from(None, 1000, Some("relative/path"), Some("/home/alice")),
            Some(PathBuf::from("/home/alice/.local/share/kiri-forge"))
        );
        assert_eq!(
            resolve_state_root_from(None, 1000, None, Some("/home/alice")),
            Some(PathBuf::from("/home/alice/.local/share/kiri-forge"))
        );
        assert_eq!(resolve_state_root_from(None, 1000, None, None), None);
    }

    #[test]
    fn byte_size_parsing_handles_human_units() {
        assert_eq!(parse_byte_size("0").unwrap(), 0);
        assert_eq!(parse_byte_size("1024").unwrap(), 1024);
        assert_eq!(parse_byte_size("10k").unwrap(), 10 * 1024);
        assert_eq!(parse_byte_size("2MiB").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_byte_size("1GB").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_byte_size("-5").is_err());
        assert!(parse_byte_size("abc").is_err());
    }

    /// A/B benchmark for `compute_du` over `compressed/`: 1000 blob entries,
    /// half referenced from the step cache, half reclaimable. Prints the
    /// median wall time of 3 runs and how many times the tree walk ran.
    #[test]
    #[ignore = "benchmark: run explicitly with --ignored --nocapture"]
    fn bench_compute_du_compressed_walk() {
        use std::sync::atomic::Ordering;
        use crate::cache::CacheEntry;

        let dir = std::env::temp_dir().join(format!(
            "kf-gc-du-bench-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        let paths = ensure_state_paths(Some(&dir)).unwrap();
        fs::create_dir_all(&paths.compressed).unwrap();

        let cache = StepCache::open(&paths.steps).unwrap();
        let mut expected_total = 0u64;
        let mut expected_reclaimable = 0u64;
        for i in 0..1000u32 {
            // Each blob is a small directory tree, as a compressed layer blob
            // and its sidecars may be, so the walk does real readdir work.
            let d = Digest::of(format!("blob-{i}").as_bytes());
            let blob_dir = paths.compressed.join(format!("{}.tgz", d.hex()));
            fs::create_dir_all(&blob_dir).unwrap();
            let mut size = 0u64;
            for part in 0..8u32 {
                let payload = vec![(i + part) as u8; 512 + (i as usize % 5) * 128];
                fs::write(blob_dir.join(format!("part-{part}")), &payload).unwrap();
                size += payload.len() as u64;
            }
            expected_total += size;
            if i % 2 == 0 {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_le_bytes());
                cache
                    .record(
                        CacheKey(key),
                        CacheEntry { layer: Some(d), config_change: String::new() },
                    )
                    .unwrap();
            } else {
                expected_reclaimable += size;
            }
        }
        drop(cache);

        let mut times = Vec::new();
        let mut walks = 0usize;
        let mut last = None;
        for _ in 0..3 {
            TREE_WALKS.store(0, Ordering::Relaxed);
            let t = std::time::Instant::now();
            let du = compute_du(&paths).unwrap();
            times.push(t.elapsed());
            walks = TREE_WALKS.load(Ordering::Relaxed);
            last = Some(du);
        }
        times.sort();
        let du = last.unwrap();
        assert_eq!(du.compressed_files, 1000);
        assert_eq!(du.compressed_bytes, expected_total);
        assert_eq!(du.reclaimable_bytes, expected_reclaimable);
        println!(
            "compute_du median: {:?} (runs: {:?}), tree walks per call: {walks}",
            times[1], times
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_store_preserves_fresh_tmp_while_active_store_open() {
        let dir = std::env::temp_dir().join(format!(
            "kf-gc-lock-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        let paths = ensure_state_paths(Some(&dir)).unwrap();

        let live_store = LocalStore::open(&paths.store).unwrap();
        let active_tmp = paths.store.join("tmp/in-flight-layer.tar");
        fs::write(&active_tmp, b"in-progress").unwrap();
        let stage_tmp = paths.tmp.join("staging-file");
        fs::write(&stage_tmp, b"staging").unwrap();

        // While live_store holds shared `active-builds.lock`, exclusive probe fails and
        // prune_store MUST keep fresh tmp artifacts untouched (M-P2-2).
        assert!(
            crate::standalone::try_exclusive_build_lock(&paths.store)
                .unwrap()
                .is_none()
        );
        prune_store(&paths, &PruneOptions::default()).unwrap();
        assert!(
            active_tmp.exists(),
            "fresh store/tmp artifact must be preserved while active LocalStore holds LOCK_SH"
        );
        assert!(
            stage_tmp.exists(),
            "fresh root/tmp artifact must be preserved while active LocalStore holds LOCK_SH"
        );

        // Once all live LocalStore instances drop, prune_store acquires LOCK_EX and cleans them.
        drop(live_store);
        let ex = crate::standalone::try_exclusive_build_lock(&paths.store).unwrap();
        assert!(ex.is_some());
        drop(ex);

        prune_store(&paths, &PruneOptions::default()).unwrap();
        assert!(!active_tmp.exists(), "stale tmp must be swept when no build is active");
        assert!(!stage_tmp.exists(), "stale stage tmp must be swept when no build is active");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rmi_and_prune_preserve_in_flight_layers_and_unpacked_while_build_active() {
        use crate::ports::{ImageRecord, LayerStore as _};

        let dir = std::env::temp_dir().join(format!(
            "kf-gc-rmi-lock-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        let paths = ensure_state_paths(Some(&dir)).unwrap();

        // Seed an existing tagged image (`victim:v1`) whose shared base layer is
        // ALSO in use by a second concurrent build, plus an in-progress `pend-*` dir.
        let tar_bytes = vec![0u8; 1024];
        let shared_layer_d = Digest::of(&tar_bytes);
        let setup_store = LocalStore::open(&paths.store).unwrap();
        let lid = setup_store
            .import_layer(&shared_layer_d, &mut |w| {
                w.write_all(&tar_bytes)?;
                Ok(())
            })
            .unwrap();
        let cfg = serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": { "type": "layers", "diff_ids": [shared_layer_d.as_str()] },
        })
        .to_string()
        .into_bytes();
        let _victim_id = setup_store
            .record_image(ImageRecord {
                config: cfg,
                layers: vec![lid],
                names: vec!["docker.io/library/victim:v1".into()],
            })
            .unwrap();
        drop(setup_store);

        let unpacked_shared = paths.unpacked.join(shared_layer_d.hex());
        fs::create_dir_all(&unpacked_shared).unwrap();
        fs::write(paths.unpacked.join(format!("{}.done", shared_layer_d.hex())), shared_layer_d.as_str()).unwrap();
        let live_pend = paths.unpacked.join("pend-deadbeef");
        fs::create_dir_all(&live_pend).unwrap();
        fs::write(live_pend.join("openssl"), b"elf").unwrap();

        // Simulate an active build holding `LOCK_SH` on `active-builds.lock`.
        let live_build = LocalStore::open(&paths.store).unwrap();
        let removed = remove_images(&paths, &["victim:v1".into()]).unwrap();
        assert!(!removed.is_empty());
        assert!(list_images(&paths).unwrap().is_empty(), "victim tag/image must be removed");
        assert!(
            paths.layers.join(format!("{}.tar", shared_layer_d.hex())).is_file(),
            "concurrent rmi must NOT delete shared layer tar while active build holds LOCK_SH"
        );
        assert!(
            unpacked_shared.is_dir(),
            "concurrent rmi must NOT delete shared unpacked dir while active build holds LOCK_SH"
        );
        assert!(
            live_pend.is_dir(),
            "concurrent rmi must NOT delete live pend-* dir while active build holds LOCK_SH"
        );

        prune_store(
            &paths,
            &PruneOptions {
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            paths.layers.join(format!("{}.tar", shared_layer_d.hex())).is_file()
                && unpacked_shared.is_dir()
                && live_pend.is_dir(),
            "concurrent prune --all must preserve active build layers and unpacked dirs"
        );

        // Once the concurrent build exits (`LOCK_SH` released), prune reclaims them cleanly.
        drop(live_build);
        prune_store(&paths, &PruneOptions::default()).unwrap();
        assert!(
            !paths.layers.join(format!("{}.tar", shared_layer_d.hex())).exists(),
            "idle prune must reclaim unreferenced layer tar"
        );
        assert!(!unpacked_shared.exists(), "idle prune must reclaim orphaned unpacked dir");
        assert!(!live_pend.exists(), "idle prune must reclaim leftover pend-* dir");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keep_storage_stops_at_the_first_step_that_meets_the_limit() {
        use crate::cache::CacheEntry;

        let dir = std::env::temp_dir().join(format!(
            "kf-gc-limit-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        let paths = ensure_state_paths(Some(&dir)).unwrap();
        let cache = StepCache::open(&paths.steps).unwrap();
        let mut index_lines = String::new();
        for i in 0..200u64 {
            let layer = Digest::of(format!("limit-step-{i}").as_bytes());
            fs::write(
                paths.layers.join(format!("{}.tar", layer.hex())),
                vec![b'L'; 64 * 1024],
            )
            .unwrap();
            index_lines.push_str(&format!("{layer}\n"));
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&i.to_le_bytes());
            cache
                .record(
                    CacheKey(key),
                    CacheEntry {
                        layer: Some(layer),
                        config_change: String::new(),
                    },
                )
                .unwrap();
        }
        fs::write(paths.store.join("layers.index"), index_lines).unwrap();
        drop(cache);

        let before = compute_du(&paths).unwrap().total_bytes;
        let limit = before - 1000;
        let report = prune_store(
            &paths,
            &PruneOptions {
                all: false,
                keep_storage: Some(limit),
                include_images: false,
            },
        )
        .unwrap();
        assert_eq!(
            report.removed_steps, 1,
            "a limit 1000 bytes below usage must evict only the oldest step: {report:?}"
        );
        assert_eq!(report.removed_layers, 1, "{report:?}");
        assert!(
            report.total_after <= limit,
            "usage must meet the limit: {} > {limit}",
            report.total_after
        );
        assert!(
            report.total_after >= limit.saturating_sub(64 * 1024),
            "must not overshoot by extra steps: {} vs limit {limit}",
            report.total_after
        );
        let oldest = Digest::of(b"limit-step-0");
        let second = Digest::of(b"limit-step-1");
        assert!(!paths.layers.join(format!("{}.tar", oldest.hex())).is_file());
        assert!(paths.layers.join(format!("{}.tar", second.hex())).is_file());
        assert_eq!(StepCache::open(&paths.steps).unwrap().len(), 199);
        let _ = fs::remove_dir_all(&dir);

        // Layerless steps (ENV, WORKDIR) also shrink the step cache file, so
        // being 1000 bytes over budget must evict only the oldest few, not all 200.
        let dir_nolayer = std::env::temp_dir().join(format!(
            "kf-gc-limit-nolayer-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir_nolayer);
        let paths_nl = ensure_state_paths(Some(&dir_nolayer)).unwrap();
        let cache_nl = StepCache::open(&paths_nl.steps).unwrap();
        for i in 0..200u64 {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&i.to_le_bytes());
            cache_nl
                .record(
                    CacheKey(key),
                    CacheEntry {
                        layer: None,
                        config_change: format!("ENV K{i}=V{i}"),
                    },
                )
                .unwrap();
        }
        drop(cache_nl);
        let before_nl = compute_du(&paths_nl).unwrap().total_bytes;
        let limit_nl = before_nl - 1000;
        let report_nl = prune_store(
            &paths_nl,
            &PruneOptions {
                all: false,
                keep_storage: Some(limit_nl),
                include_images: false,
            },
        )
        .unwrap();
        assert!(report_nl.total_after <= limit_nl, "{report_nl:?}");
        assert!(
            report_nl.removed_steps <= 20,
            "layerless steps must not wipe the whole cache: {report_nl:?}"
        );
        assert!(StepCache::open(&paths_nl.steps).unwrap().len() >= 180);
        let _ = fs::remove_dir_all(&dir_nolayer);

        // Steps whose layers are pinned by a tagged image also shrink the step
        // cache file and must not wipe all 200 records.
        let dir_pinned = std::env::temp_dir().join(format!(
            "kf-gc-limit-pinned-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir_pinned);
        let paths_pin = ensure_state_paths(Some(&dir_pinned)).unwrap();
        let cache_pin = StepCache::open(&paths_pin.steps).unwrap();
        let pinned_layer = Digest::of(b"pinned-by-image");
        fs::write(
            paths_pin.layers.join(format!("{}.tar", pinned_layer.hex())),
            vec![b'P'; 16 * 1024],
        )
        .unwrap();
        fs::write(
            paths_pin.store.join("layers.index"),
            format!("{pinned_layer}\n"),
        )
        .unwrap();
        let img_id = Digest::of(b"pinned-img");
        fs::write(
            paths_pin.images.join(format!("{}.json", img_id.hex())),
            serde_json::to_vec(&json!({
                "id": img_id.as_str(),
                "layers": [pinned_layer.as_str()],
                "config_b64": "",
                "created_at": 1,
            }))
            .unwrap(),
        )
        .unwrap();
        let ref_id = Digest::of(b"pinned-img-ref");
        fs::write(
            paths_pin.refs.join(format!("{}.json", ref_id.hex())),
            serde_json::to_vec(&json!({
                "ref": "test/pinned:latest",
                "familiar": "test/pinned:latest",
                "id": img_id.as_str(),
                "manifests": [],
            }))
            .unwrap(),
        )
        .unwrap();
        for i in 0..200u64 {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&i.to_le_bytes());
            cache_pin
                .record(
                    CacheKey(key),
                    CacheEntry {
                        layer: Some(pinned_layer.clone()),
                        config_change: String::new(),
                    },
                )
                .unwrap();
        }
        drop(cache_pin);
        let before_pin = compute_du(&paths_pin).unwrap().total_bytes;
        let limit_pin = before_pin - 1000;
        let report_pin = prune_store(
            &paths_pin,
            &PruneOptions {
                all: false,
                keep_storage: Some(limit_pin),
                include_images: false,
            },
        )
        .unwrap();
        assert!(report_pin.total_after <= limit_pin, "{report_pin:?}");
        assert!(
            report_pin.removed_steps <= 20,
            "image-held steps must not wipe the whole cache: {report_pin:?}"
        );
        assert!(paths_pin.images.join(format!("{}.json", img_id.hex())).is_file());
        assert!(paths_pin.layers.join(format!("{}.tar", pinned_layer.hex())).is_file());
        assert!(StepCache::open(&paths_pin.steps).unwrap().len() >= 180);
        let _ = fs::remove_dir_all(&dir_pinned);
    }

    #[test]
    fn include_images_loop_removes_all_refs_for_every_image() {
        let dir = std::env::temp_dir().join(format!(
            "kf-gc-img-refs-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut paths = ensure_state_paths(Some(&dir)).unwrap();
        // `LocalStore::open_for_prune` chmods `<store>/images` to 0700, so use
        // an alternate directory to make image-record removal fail and reach
        // the `--include-images` loop.
        let alt_images = dir.join("alt-images");
        fs::create_dir_all(&alt_images).unwrap();
        paths.images = alt_images.clone();
        let mut index_lines = String::new();
        for i in 0..6u64 {
            let layer = Digest::of(format!("ref-image-layer-{i}").as_bytes());
            fs::write(
                paths.layers.join(format!("{}.tar", layer.hex())),
                vec![b'i'; 4096],
            )
            .unwrap();
            index_lines.push_str(&format!("{layer}\n"));
            let id = Digest::of(format!("ref-image-{i}").as_bytes());
            fs::write(
                alt_images.join(format!("{}.json", id.hex())),
                serde_json::to_vec(&json!({
                    "id": id.as_str(),
                    "layers": [layer.as_str()],
                    "config_b64": "",
                    "created_at": i,
                }))
                .unwrap(),
            )
            .unwrap();
            for r in 0..2 {
                let ref_id = Digest::of(format!("ref-{i}-{r}").as_bytes());
                let (id_field, manifests) = if r == 0 {
                    (id.as_str().to_owned(), Vec::new())
                } else {
                    (Digest::of(format!("other-{i}").as_bytes()).as_str().to_owned(), vec![id.as_str()])
                };
                fs::write(
                    paths.refs.join(format!("{}.json", ref_id.hex())),
                    serde_json::to_vec(&json!({
                        "ref": format!("test/img{i}:v{r}"),
                        "familiar": format!("test/img{i}:v{r}"),
                        "id": id_field,
                        "manifests": manifests,
                    }))
                    .unwrap(),
                )
                .unwrap();
            }
        }
        fs::write(paths.store.join("layers.index"), index_lines).unwrap();
        // Read-only images dir forces `fs::remove_file` on image records to fail,
        // which is the only way `--include-images` reaches its per-image loop.
        // Root bypasses directory write permissions, so skip the assertion there.
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        fs::set_permissions(&alt_images, fs::Permissions::from_mode(0o555)).unwrap();
        let report = prune_store(
            &paths,
            &PruneOptions {
                all: false,
                keep_storage: Some(1),
                include_images: true,
            },
        )
        .unwrap();
        assert!(
            report.total_after > 1,
            "images dir is read-only so usage must stay above the limit: {report:?}"
        );
        assert_eq!(
            read_refs(&paths.refs).len(),
            0,
            "cached refs list must drop every ref of every visited image"
        );
        let _ = fs::set_permissions(&alt_images, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- Prune batching benchmark ----

    struct BenchStore {
        dir: PathBuf,
        paths: StatePaths,
    }

    impl Drop for BenchStore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.paths.images, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// Seeds a synthetic standalone state: `steps` cache entries (each with its own
    /// layer tar, unpacked dir, done marker and compressed blob) plus `images` image
    /// records (each with its own layer, `refs_per_image` refs and one index).
    fn seed_bench_store(
        tag: &str,
        steps: usize,
        images: usize,
        refs_per_image: usize,
    ) -> BenchStore {
        let dir = std::env::temp_dir().join(format!(
            "kf-gc-bench-{tag}-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&dir);
        let paths = ensure_state_paths(Some(&dir)).unwrap();
        fs::create_dir_all(&paths.compressed).unwrap();
        let cache = StepCache::open(&paths.steps).unwrap();
        let mut index_lines = String::new();
        for i in 0..steps {
            let layer = Digest::of(format!("step-layer-{i}").as_bytes());
            fs::write(
                paths.layers.join(format!("{}.tar", layer.hex())),
                vec![b's'; 4096],
            )
            .unwrap();
            index_lines.push_str(&format!("{layer}\n"));
            let ud = paths.unpacked.join(layer.hex());
            fs::create_dir_all(&ud).unwrap();
            fs::write(ud.join("blob"), vec![b'u'; 512]).unwrap();
            fs::write(
                paths.unpacked.join(format!("{}.done", layer.hex())),
                b"done",
            )
            .unwrap();
            fs::write(
                paths.compressed.join(format!("{}.tgz", layer.hex())),
                vec![b'c'; 1024],
            )
            .unwrap();
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            cache
                .record(
                    CacheKey(key),
                    crate::cache::CacheEntry {
                        layer: Some(layer),
                        config_change: String::new(),
                    },
                )
                .unwrap();
        }
        for i in 0..images {
            let layer = Digest::of(format!("image-layer-{i}").as_bytes());
            fs::write(
                paths.layers.join(format!("{}.tar", layer.hex())),
                vec![b'i'; 4096],
            )
            .unwrap();
            index_lines.push_str(&format!("{layer}\n"));
            let id = Digest::of(format!("image-{i}").as_bytes());
            fs::write(
                paths.images.join(format!("{}.json", id.hex())),
                serde_json::to_vec(&json!({
                    "id": id.as_str(),
                    "layers": [layer.as_str()],
                    "config_b64": "",
                    "created_at": i as u64,
                }))
                .unwrap(),
            )
            .unwrap();
            for r in 0..refs_per_image {
                let ref_id = Digest::of(format!("ref-{i}-{r}").as_bytes());
                let (id_field, manifests) = if r == 0 {
                    (id.as_str().to_owned(), Vec::new())
                } else {
                    let other = Digest::of(format!("other-{i}-{r}").as_bytes());
                    (other.as_str().to_owned(), vec![id.as_str().to_owned()])
                };
                fs::write(
                    paths.refs.join(format!("{}.json", ref_id.hex())),
                    serde_json::to_vec(&json!({
                        "ref": format!("bench/img{i}:v{r}"),
                        "familiar": format!("bench/img{i}:v{r}"),
                        "id": id_field,
                        "manifests": manifests,
                    }))
                    .unwrap(),
                )
                .unwrap();
            }
            let idx_id = Digest::of(format!("index-{i}").as_bytes());
            fs::write(
                paths.indexes.join(format!("{}.json", idx_id.hex())),
                serde_json::to_vec(&json!({
                    "id": idx_id.as_str(),
                    "manifests": [id.as_str()],
                    "names": [],
                    "updated_at": i as u64,
                }))
                .unwrap(),
            )
            .unwrap();
        }
        fs::write(paths.store.join("layers.index"), index_lines).unwrap();
        BenchStore { dir, paths }
    }

    fn median3(v: &[f64]) -> f64 {
        let mut v = v.to_vec();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[1]
    }

    fn time_prune(store: &BenchStore, opts: &PruneOptions) -> (f64, usize) {
        COMPUTE_DU_CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
        let start = std::time::Instant::now();
        let report = prune_store(&store.paths, opts).unwrap();
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        let calls = COMPUTE_DU_CALLS.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            report.removed_steps + report.removed_images + report.removed_layers > 0,
            "{report:?}"
        );
        (ms, calls)
    }

    #[test]
    #[ignore = "benchmark: run explicitly with --ignored --exact"]
    fn bench_prune_batching() {
        // 1. `--keep-storage` step eviction: every removed step rescans the store.
        let step_opts = PruneOptions {
            all: false,
            keep_storage: Some(1),
            include_images: false,
        };
        let mut times = Vec::new();
        let mut calls = Vec::new();
        for _ in 0..3 {
            let store = seed_bench_store("steps", 200, 40, 1);
            let (ms, c) = time_prune(&store, &step_opts);
            times.push(ms);
            calls.push(c);
        }
        println!(
            "BENCH keep-storage steps: median {:.1} ms (runs {:?}), compute_du calls {:?}",
            median3(&times),
            times.iter().map(|t| format!("{t:.1}")).collect::<Vec<_>>(),
            calls
        );

        // 2. `--include-images` image loop. In the normal flow the earlier sweep
        //    already removes every image (setting `--include-images` leaves nothing
        //    pinned), so the loop only runs when image removal fails. Point
        //    `paths.images` at a read-only dir to force it: refs are removed for
        //    each image, and the loop re-reads `refs/` every time in the old code.
        let img_opts = PruneOptions {
            all: false,
            keep_storage: Some(1),
            include_images: true,
        };
        let mut times = Vec::new();
        let mut calls = Vec::new();
        for _ in 0..3 {
            let mut store = seed_bench_store("images", 60, 40, 20);
            let alt = store.dir.join("alt-images");
            fs::create_dir_all(&alt).unwrap();
            for entry in fs::read_dir(&store.paths.images).unwrap().flatten() {
                fs::rename(entry.path(), alt.join(entry.file_name())).unwrap();
            }
            store.paths.images = alt;
            fs::set_permissions(&store.paths.images, fs::Permissions::from_mode(0o555)).unwrap();
            let (ms, c) = time_prune(&store, &img_opts);
            times.push(ms);
            calls.push(c);
        }
        println!(
            "BENCH include-images loop: median {:.1} ms (runs {:?}), compute_du calls {:?}",
            median3(&times),
            times.iter().map(|t| format!("{t:.1}")).collect::<Vec<_>>(),
            calls
        );
    }
}
