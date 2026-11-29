//! A layer store in a plain folder.
//!
//! ```text
//! layers/<hex>.tar     each layer as its uncompressed tar, named by diff_id
//! layers.index         the diff_ids that are layers, one per line
//! images/<hex>.json    each recorded image, named by its config digest
//! tmp/                 layers being written
//! ```
//!
//! Unlike the engine's store it writes every layer as an archive on the
//! build's path: it has no overlay to keep a step's folder as a layer in
//! place. The rest of the contract holds: one tar writer makes both the
//! digest and the bytes `read_layer` gives, and a layer or image is in the
//! index only after its file is durable.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use kiri_forge::ports::{
    Content, CopyKind, CopyLayer, Digest, Error, ImageRecord, LayerId, LayerStore, NewLayer,
    PreviousLayer, Removals, WritableFolder,
};
use kiri_forge::splice::{Bodies, Previous, Run, Spliced, Splicer};
use sha2::{Digest as _, Sha256};

#[derive(Debug)]
pub struct DirStore {
    root: PathBuf,
    index: Mutex<BTreeSet<Digest>>,
    tmp_n: AtomicU64,
    /// What each COPY layer taken through the trait copied and read.
    spliced: Mutex<Vec<Spliced>>,
    /// How many root views were asked for.
    views: AtomicU64,
}

impl DirStore {
    pub fn open(root: &Path) -> Result<DirStore, Error> {
        for d in ["layers", "images", "tmp"] {
            fs::create_dir_all(root.join(d))?;
        }
        let mut index = BTreeSet::new();
        match fs::read_to_string(root.join("layers.index")) {
            Ok(text) => {
                for line in text.lines() {
                    index.insert(Digest::parse(line)?);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(DirStore {
            root: root.to_owned(),
            index: Mutex::new(index),
            tmp_n: AtomicU64::new(0),
            spliced: Mutex::new(Vec::new()),
            views: AtomicU64::new(0),
        })
    }

    /// Forgets a layer, as a store that lost it would.
    pub fn forget_layer(&self, diff_id: &Digest) {
        let mut index = self.lock();
        index.remove(diff_id);
        self.write_index(&index).unwrap();
        let _ = fs::remove_file(self.layer_path(diff_id));
    }

    /// Damages a layer on disk as a bad disk or a stray write would: one
    /// byte flipped, or the file cut short. It stays in the index.
    pub fn damage_layer(&self, diff_id: &Digest, truncate: bool) {
        let p = self.layer_path(diff_id);
        let mut bytes = fs::read(&p).unwrap();
        if truncate {
            bytes.truncate(bytes.len() / 2);
        } else {
            let mid = bytes.len() / 3;
            bytes[mid] ^= 0x20;
        }
        fs::write(&p, &bytes).unwrap();
    }

    /// The recorded image with this id, as its JSON record.
    pub fn image(&self, id: &Digest) -> Option<serde_json::Value> {
        let bytes = fs::read(self.root.join("images").join(format!("{}.json", id.hex()))).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeSet<Digest>> {
        self.index.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn layer_path(&self, d: &Digest) -> PathBuf {
        self.root.join("layers").join(format!("{}.tar", d.hex()))
    }

    fn write_index(&self, index: &BTreeSet<Digest>) -> io::Result<()> {
        let text: String = index.iter().map(|d| format!("{d}\n")).collect();
        write_durably(&self.root.join("layers.index"), text.as_bytes())
    }

    fn id_digest(&self, layer: &LayerId) -> Result<Digest, Error> {
        let d =
            Digest::parse(&layer.0).map_err(|_| Error::NotFound(format!("layer {}", layer.0)))?;
        if self.lock().contains(&d) {
            Ok(d)
        } else {
            Err(Error::NotFound(format!("layer {d}")))
        }
    }

    /// Writes a layer through `write`, then makes it a layer: the file is
    /// synced and renamed, the folder synced, and only then the index
    /// names it.
    fn commit(
        &self,
        write: impl FnOnce(&mut HashingFile) -> Result<(), Error>,
    ) -> Result<Digest, Error> {
        let tmp = self.root.join("tmp").join(format!(
            "{}-{}.tar",
            std::process::id(),
            self.tmp_n.fetch_add(1, Ordering::Relaxed)
        ));
        let mut f = HashingFile {
            file: File::create(&tmp)?,
            hash: Sha256::new(),
        };
        let result = write(&mut f).and_then(|()| {
            f.file.sync_all()?;
            Ok(Digest::from_hash(&f.hash.finalize_reset()))
        });
        let d = match result {
            Ok(d) => d,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        self.publish(&tmp, &d)?;
        Ok(d)
    }

    fn publish(&self, tmp: &Path, d: &Digest) -> Result<(), Error> {
        fs::rename(tmp, self.layer_path(d))?;
        File::open(self.root.join("layers"))?.sync_all()?;
        let mut index = self.lock();
        if index.insert(d.clone()) {
            self.write_index(&index)?;
        }
        Ok(())
    }

    /// The direct children of `dir` that the lower layers, applied in
    /// order, leave in place.
    fn lower_children(&self, lower: &[LayerId], dir: &str) -> Result<BTreeSet<String>, Error> {
        let mut names = BTreeSet::new();
        let prefix = format!("{dir}/");
        for l in lower {
            let mut bytes = Vec::new();
            self.read_layer(l, &mut bytes)?;
            let mut archive = tar::Archive::new(bytes.as_slice());
            for e in archive.entries()? {
                let e = e?;
                let path = String::from_utf8_lossy(&e.path_bytes())
                    .trim_end_matches('/')
                    .to_owned();
                let Some(rest) = path.strip_prefix(&prefix) else {
                    continue;
                };
                let child = rest.split('/').next().unwrap_or_default();
                if child == ".wh..wh..opq" {
                    names.clear();
                } else if let Some(gone) = child.strip_prefix(".wh.") {
                    names.remove(gone);
                } else if !child.is_empty() {
                    names.insert(child.to_owned());
                }
            }
        }
        Ok(names)
    }
}

impl LayerStore for DirStore {
    fn root_view(
        &self,
        layers: &[LayerId],
        times: &[&[kiri_forge::ports::FolderTime]],
        work: &Path,
    ) -> Result<kiri_forge::ports::RootView, Error> {
        self.views.fetch_add(1, Ordering::Relaxed);
        kiri_forge::ports::tree_view(self, layers, times, work)
    }

    /// A layer counts only while its file is whole: it is hashed on every
    /// lookup (test layers are small), and one that fails is forgotten.
    fn find_layer(&self, diff_id: &Digest) -> Result<Option<LayerId>, Error> {
        if !self.lock().contains(diff_id) {
            return Ok(None);
        }
        match fs::read(self.layer_path(diff_id)) {
            Ok(bytes) if &Digest::of(&bytes) == diff_id => Ok(Some(LayerId(diff_id.to_string()))),
            Ok(_) | Err(_) => {
                self.forget_layer(diff_id);
                Ok(None)
            }
        }
    }

    fn diff_id(&self, layer: &LayerId) -> Result<Digest, Error> {
        self.id_digest(layer)
    }

    fn read_layer(&self, layer: &LayerId, out: &mut dyn Write) -> Result<u64, Error> {
        let d = self.id_digest(layer)?;
        let mut f = File::open(self.layer_path(&d))?;
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 64 << 10];
        let mut n = 0u64;
        loop {
            let k = f.read(&mut buf)?;
            if k == 0 {
                break;
            }
            hash.update(&buf[..k]);
            out.write_all(&buf[..k])?;
            n += k as u64;
        }
        // The digest is checked again whenever the tar is made; the caller
        // throws away what it got on an error.
        let got = Digest::from_hash(&hash.finalize());
        if got != d {
            return Err(Error::Mismatch(format!("layer {d} reads back as {got}")));
        }
        Ok(n)
    }

    fn take_step_layer(
        &self,
        folder: WritableFolder,
        lower: &[LayerId],
    ) -> Result<NewLayer, Error> {
        let Removals::Listed { removed, opaque } = &folder.removals else {
            return Err(Error::Unsupported(
                "overlay uppers: this store reads listed removals only".into(),
            ));
        };
        let mut items = BTreeMap::new();
        walk(&folder.path, "", &mut items)?;
        for r in removed {
            check_path(r)?;
            items.insert(sort_key(r), Item::Whiteout(r.clone()));
        }
        for dir in opaque {
            check_path(dir)?;
            for child in self.lower_children(lower, dir)? {
                let path = format!("{dir}/{child}");
                items.entry(sort_key(&path)).or_insert(Item::Whiteout(path));
            }
        }
        let d = self.commit(|f| {
            for item in items.values() {
                item.write(f)?;
            }
            f.write_all(&[0; 1024])?;
            Ok(())
        })?;
        // The folder is the layer now; this store keeps the tar instead.
        fs::remove_dir_all(&folder.path)?;
        Ok(NewLayer::new(LayerId(d.to_string())))
    }

    fn take_copy_layer(&self, copy: CopyLayer) -> Result<NewLayer, Error> {
        Ok(self.copy_layer_spliced(copy, None)?.0)
    }

    fn take_copy_layer_from(
        &self,
        copy: CopyLayer,
        previous: Option<PreviousLayer>,
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        let (layer, bodies, stats) =
            self.copy_layer_spliced(copy, previous.as_ref().map(|p| (&p.layer, &*p.bodies)))?;
        self.spliced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(stats);
        Ok((layer, Some(bodies)))
    }

    fn take_copy_layer_patched(
        &self,
        copy: &CopyLayer,
        previous: PreviousLayer,
        runs: &[Run],
    ) -> Result<(NewLayer, Option<Bodies>), Error> {
        let (layer, bodies, stats) =
            self.copy_layer_runs(copy, Some((&previous.layer, &previous.bodies)), runs)?;
        self.spliced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(stats);
        Ok((layer, Some(bodies)))
    }

    fn import_layer(
        &self,
        diff_id: &Digest,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<(), Error>,
    ) -> Result<LayerId, Error> {
        let tmp = self.root.join("tmp").join(format!(
            "{}-{}.tar",
            std::process::id(),
            self.tmp_n.fetch_add(1, Ordering::Relaxed)
        ));
        let mut f = HashingFile {
            file: File::create(&tmp)?,
            hash: Sha256::new(),
        };
        let checked = fill(&mut f).and_then(|()| {
            let got = Digest::from_hash(&f.hash.finalize_reset());
            if &got != diff_id {
                return Err(Error::Mismatch(format!(
                    "layer said to be {diff_id} is {got}"
                )));
            }
            Ok(f.file.sync_all()?)
        });
        if let Err(e) = checked {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        self.publish(&tmp, diff_id)?;
        Ok(LayerId(diff_id.to_string()))
    }

    fn record_image(&self, image: ImageRecord) -> Result<Digest, Error> {
        let mut diff_ids = Vec::new();
        for l in &image.layers {
            diff_ids.push(self.id_digest(l)?.to_string());
        }
        let config: serde_json::Value = serde_json::from_slice(&image.config)
            .map_err(|e| Error::Refused(format!("image config: {e}")))?;
        let in_config: Vec<String> = config["rootfs"]["diff_ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if in_config != diff_ids {
            return Err(Error::Mismatch(
                "the config's diff_ids are not the image's layers".into(),
            ));
        }
        let id = Digest::of(&image.config);
        let record = serde_json::json!({
            "id": id.as_str(),
            "config": String::from_utf8_lossy(&image.config),
            "layers": image.layers.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
            "names": image.names,
        });
        write_durably(
            &self.root.join("images").join(format!("{}.json", id.hex())),
            record.to_string().as_bytes(),
        )?;
        Ok(id)
    }
}

impl DirStore {
    /// A COPY's layer, its bodies taken from `previous` (a layer of this
    /// store and where its bodies sit) wherever it has the same ones.
    pub fn copy_layer_spliced(
        &self,
        copy: CopyLayer,
        previous: Option<(&LayerId, &Bodies)>,
    ) -> Result<(NewLayer, Bodies, Spliced), Error> {
        self.copy_layer_runs(&copy, previous, &[])
    }

    /// [`DirStore::copy_layer_spliced`] with `runs` of entries copied from
    /// the previous layer whole.
    pub fn copy_layer_runs(
        &self,
        copy: &CopyLayer,
        previous: Option<(&LayerId, &Bodies)>,
        runs: &[Run],
    ) -> Result<(NewLayer, Bodies, Spliced), Error> {
        for e in &copy.entries {
            check_path(&e.path)?;
        }
        let prev_file = match previous {
            Some((l, _)) => Some(File::open(self.layer_path(&self.id_digest(l)?))?),
            None => None,
        };
        let mut done = None;
        let d = self.commit(|f| {
            let prev = prev_file
                .as_ref()
                .zip(previous)
                .map(|(tar, (_, bodies))| Previous { tar, bodies });
            let mut s = Splicer::new(f, prev);
            kiri_forge::splice::write_entries(&mut s, &copy.entries, runs, &mut |s, e| {
                let h = Header {
                    path: e.path.clone(),
                    mode: e.mode,
                    uid: e.uid,
                    gid: e.gid,
                    mtime: e.mtime,
                    ..Header::default()
                };
                let (h, size) = match &e.kind {
                    CopyKind::Dir => (h.dir(), 0),
                    CopyKind::Symlink { target } => (
                        Header {
                            kind: b'2',
                            link: target.clone(),
                            ..h
                        },
                        0,
                    ),
                    CopyKind::Hardlink { target } => (
                        Header {
                            kind: b'1',
                            link: target.clone(),
                            ..h
                        },
                        0,
                    ),
                    // The device numbers are not kept by this test store.
                    CopyKind::Device { block, .. } => (
                        Header {
                            kind: if *block { b'4' } else { b'3' },
                            ..h
                        },
                        0,
                    ),
                    CopyKind::Fifo => (Header { kind: b'6', ..h }, 0),
                    CopyKind::File(Content::Inline(bytes)) => (h, bytes.len() as u64),
                    // The engine's own lstat of the file, counted as the engine's is.
                    CopyKind::File(Content::Context { path, sha256 }) => (
                        h,
                        s.known_size(sha256).map_or_else(
                            || {
                                let _p = kiri_forge::context::probe::call(
                                    kiri_forge::context::probe::Op::Stat,
                                );
                                fs::symlink_metadata(path).map(|m| m.len())
                            },
                            Ok,
                        )?,
                    ),
                    CopyKind::File(Content::InContext { root, rel, sha256 }) => (
                        h,
                        s.known_size(sha256).map_or_else(
                            || {
                                use std::os::unix::ffi::OsStrExt as _;
                                #[allow(clippy::unnecessary_cast)]
                                root.lstat(rel.as_os_str().as_bytes())
                                    .map(|st| st.st_size as u64)
                            },
                            Ok,
                        )?,
                    ),
                };
                s.header(h.path.as_bytes(), &h.bytes(size)?)?;
                match &e.kind {
                    CopyKind::File(Content::Inline(bytes)) => s.inline_body(bytes)?,
                    // One read: the bytes hashed are the bytes written, or
                    // checked bytes of the previous layer.
                    CopyKind::File(Content::Context { path, sha256 }) => {
                        s.context_body(path, sha256, size)?
                    }
                    CopyKind::File(Content::InContext { root, rel, sha256 }) => {
                        s.in_context_body(root, rel, sha256, size)?
                    }
                    _ => {}
                }
                s.raw(&[0u8; 512][..((512 - size % 512) % 512) as usize])?;
                Ok(())
            })?;
            s.end(&[0; 1024])?;
            done = Some(s.finish()?);
            Ok(())
        })?;
        let (bodies, stats) = done.unwrap_or_default();
        Ok((NewLayer::new(LayerId(d.to_string())), bodies, stats))
    }

    /// What each COPY layer the driver made copied from its previous
    /// layer and read, in order.
    /// How many root views were asked for so far.
    pub fn views(&self) -> u64 {
        self.views.load(Ordering::Relaxed)
    }

    pub fn spliced(&self) -> Vec<Spliced> {
        self.spliced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Where this store keeps the layer's tar.
    /// Where this store keeps the layer's tar.
    pub fn layer_path_of(&self, layer: &LayerId) -> PathBuf {
        self.layer_path(&self.id_digest(layer).unwrap())
    }

    /// The layer's tar as this store keeps it.
    pub fn layer_bytes(&self, layer: &LayerId) -> Vec<u8> {
        fs::read(self.layer_path(&self.id_digest(layer).unwrap())).unwrap()
    }
}

/// Writes `bytes` as temp file, fsync, rename, fsync of the folder.
pub fn write_durably(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

/// The file a layer is written to, hashed in the same pass.
pub struct HashingFile {
    file: File,
    hash: Sha256,
}

impl Write for HashingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// A path relative to the root a store may write: no `/` at either end, no
/// `.` or `..`, and no part a reader would take for a whiteout.
fn check_path(p: &str) -> Result<(), Error> {
    if p.is_empty() || p.starts_with('/') || p.ends_with('/') {
        return Err(Error::Refused(format!("path {p:?}")));
    }
    for part in p.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::Refused(format!("path {p:?}")));
        }
        if part.starts_with(".wh.") {
            return Err(Error::Refused(format!(
                "{p:?}: a `.wh.` name in content would read as a whiteout"
            )));
        }
    }
    Ok(())
}

/// Entries sort by path components, which is the depth-first walk with
/// names compared bytewise (a `/` sorting before any other byte).
fn sort_key(p: &str) -> Vec<Vec<u8>> {
    p.split('/').map(|s| s.as_bytes().to_vec()).collect()
}

enum Item {
    Entry(Header, Option<PathBuf>),
    Whiteout(String),
}

impl Item {
    fn write(&self, f: &mut dyn Write) -> Result<(), Error> {
        match self {
            Item::Entry(h, None) => h.write(f, &[]),
            Item::Entry(h, Some(file)) => h.write(f, &fs::read(file)?),
            Item::Whiteout(p) => {
                let (dir, name) = p.rsplit_once('/').map_or(("", p.as_str()), |(d, n)| (d, n));
                let path = if dir.is_empty() {
                    format!(".wh.{name}")
                } else {
                    format!("{dir}/.wh.{name}")
                };
                // Mode, owner and time all 0.
                Header {
                    path,
                    ..Header::default()
                }
                .write(f, &[])
            }
        }
    }
}

fn walk(root: &Path, rel: &str, items: &mut BTreeMap<Vec<Vec<u8>>, Item>) -> Result<(), Error> {
    for e in fs::read_dir(if rel.is_empty() {
        root.to_owned()
    } else {
        root.join(rel)
    })? {
        let e = e?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|n| Error::Unsupported(format!("non-UTF-8 name {n:?}")))?;
        let path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        check_path(&path)?;
        let m = fs::symlink_metadata(e.path())?;
        let h = Header {
            path: path.clone(),
            mode: m.permissions().mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            mtime: m.mtime(),
            ..Header::default()
        };
        let t = m.file_type();
        if t.is_dir() {
            items.insert(sort_key(&path), Item::Entry(h.dir(), None));
            walk(root, &path, items)?;
        } else if t.is_symlink() {
            let target = fs::read_link(e.path())?
                .into_os_string()
                .into_string()
                .map_err(|_| Error::Unsupported("non-UTF-8 link".into()))?;
            items.insert(
                sort_key(&path),
                Item::Entry(
                    Header {
                        kind: b'2',
                        link: target,
                        ..h
                    },
                    None,
                ),
            );
        } else if t.is_file() {
            items.insert(sort_key(&path), Item::Entry(h, Some(e.path())));
        } else {
            return Err(Error::Unsupported(format!("{path}: special files")));
        }
    }
    Ok(())
}

/// A ustar header written the way Go's `archive/tar` writes one for a layer:
/// octal fields zero-padded and NUL-ended, empty user and group names. A name or link
/// target longer than ustar holds goes in a PAX header before it, as Go writes
/// one.
#[derive(Debug, Clone, Default)]
struct Header {
    path: String,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    /// Typeflag byte: `0` file, `5` dir, `2` symlink, `1` hardlink.
    kind: u8,
    link: String,
}

impl Header {
    fn dir(self) -> Header {
        Header {
            kind: b'5',
            path: format!("{}/", self.path),
            ..self
        }
    }

    fn write(&self, out: &mut dyn Write, body: &[u8]) -> Result<(), Error> {
        out.write_all(&self.bytes(body.len() as u64)?)?;
        out.write_all(body)?;
        let pad = (512 - body.len() % 512) % 512;
        out.write_all(&[0u8; 512][..pad])?;
        Ok(())
    }

    /// The header for a body of `size`: 512 bytes, after a PAX header
    /// holding the path and link target when they do not fit in USTAR's
    /// fields (as Go's archive/tar writes them).
    fn bytes(&self, size: u64) -> Result<Vec<u8>, Error> {
        let mut records = Vec::new();
        let name_fits = split_name(&self.path).is_ok();
        if !name_fits {
            records.push(("path", self.path.as_str()));
        }
        if self.link.len() > 100 {
            records.push(("linkpath", self.link.as_str()));
        }
        if records.is_empty() {
            return Ok(self.ustar(size, &self.path, &self.link)?.to_vec());
        }
        let mut body = Vec::new();
        for (k, v) in records {
            // "<len> <key>=<value>\n", the length counting itself
            let rest = format!(" {k}={v}\n");
            let mut n = rest.len() + 1;
            while (n.to_string().len() + rest.len()) != n {
                n = n.to_string().len() + rest.len();
            }
            body.extend_from_slice(format!("{n}{rest}").as_bytes());
        }
        let short = |p: &str| -> String {
            let p = p.trim_end_matches('/');
            let tail = &p[p.len().saturating_sub(99)..];
            tail.trim_start_matches(|c| c != '/')
                .trim_start_matches('/')
                .to_owned()
        };
        let pax = Header {
            kind: b'x',
            path: format!("PaxHeaders.0/{}", short(&self.path)),
            link: String::new(),
            ..self.clone()
        };
        let mut out = pax.ustar(body.len() as u64, &pax.path, "")?.to_vec();
        out.extend_from_slice(&body);
        out.extend_from_slice(&[0u8; 512][..(512 - body.len() % 512) % 512]);
        let name = if name_fits {
            self.path.clone()
        } else {
            short(&self.path)
        };
        let link = if self.link.len() > 100 {
            String::new()
        } else {
            self.link.clone()
        };
        out.extend_from_slice(&self.ustar(size, &name, &link)?);
        Ok(out)
    }

    /// The USTAR block itself for `path` and `link` (each fitting).
    fn ustar(&self, size: u64, path: &str, link: &str) -> Result<[u8; 512], Error> {
        let mut b = [0u8; 512];
        let (prefix, name) = split_name(path)?;
        if link.len() > 100 {
            return Err(Error::Unsupported(format!(
                "link target of {path} needs PAX"
            )));
        }
        b[..name.len()].copy_from_slice(name.as_bytes());
        octal(&mut b[100..108], u64::from(self.mode));
        octal(&mut b[108..116], u64::from(self.uid));
        octal(&mut b[116..124], u64::from(self.gid));
        octal(&mut b[124..136], size);
        octal(&mut b[136..148], self.mtime.max(0) as u64);
        b[148..156].fill(b' ');
        b[156] = if self.kind == 0 { b'0' } else { self.kind };
        b[157..157 + link.len()].copy_from_slice(link.as_bytes());
        b[257..263].copy_from_slice(b"ustar\0");
        b[263..265].copy_from_slice(b"00");
        octal(&mut b[329..337], 0);
        octal(&mut b[337..345], 0);
        b[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        let sum: u64 = b.iter().map(|&x| u64::from(x)).sum();
        octal(&mut b[148..155], sum);
        Ok(b)
    }
}

fn split_name(p: &str) -> Result<(&str, &str), Error> {
    if p.len() <= 100 {
        return Ok(("", p));
    }
    let trimmed = p.trim_end_matches('/');
    for (i, c) in trimmed.char_indices() {
        if c == '/' && i <= 155 && p.len() - i - 1 <= 100 {
            return Ok((&p[..i], &p[i + 1..]));
        }
    }
    Err(Error::Unsupported(format!("{p} needs PAX")))
}

/// Zero-padded octal filling all but the last byte, which stays NUL.
fn octal(field: &mut [u8], v: u64) {
    let w = field.len() - 1;
    let s = format!("{v:0w$o}");
    field[..w].copy_from_slice(&s.as_bytes()[s.len() - w..]);
    field[w] = 0;
}
