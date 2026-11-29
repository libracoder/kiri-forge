//! What a COPY from the context read last time, so the next build reads
//! only what changed.
//!
//! Per COPY source (the context folder by real path, device and inode, the
//! COPY's selector and options, the `.dockerignore` bytes and the follow
//! paths) two files are kept beside the step cache:
//!
//! - `<key>.stamp`: the digest of the walk (every entry's path and whole
//!   stat, in walk order) and the files digest the COPY's key was made of.
//!   A walk with the same stamp has the same files digest, so a rebuild
//!   with nothing changed walks once and hashes nothing.
//! - `<key>.hashes`: each file's content checksum by path and stat. When
//!   the stamp differs, the checksum runs again with these preloaded
//!   ([`crate::copy::HashCache::recording`]): only files whose stat changed
//!   are read.
//! - `<key>.sums`: each entry's own digest by path and stat, for the
//!   checksum made from the walk (`crate::walksum`), which reads only the
//!   entries whose stat changed.
//! - `<key>.layer`: the layer this COPY made last, with where each body
//!   sits in its tar (`crate::splice`), so the next layer is written from
//!   it plus the changed files.
//!
//! The trust rules are the stat index's: a stat is the
//! same only if size, mtime, ctime, inode, device, mode and links are; a
//! walk in which any entry changed within one timestamp tick of the walk's
//! start, or has no ctime, gives a stamp that is never reused; a file
//! checksum taken from a file changed within the tick is not kept. Files
//! are written as temp file, fsync, rename, fsync of the folder, and each
//! ends with its own sha256: a damaged file is no file, and the COPY reads
//! everything again.

use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};

use crate::context::{Entry, Kind};
use crate::copy::{ChecksumOpts, HashCache, HeldHash, stat_times};
use crate::splice::Bodies;
use crate::walksum::Sums;

/// One timestamp tick, as the stat index takes it: 2 s covers FAT and SMB,
/// HFS+ and ext3, and the kernel's coarse clock.
pub const TICK_NS: i64 = 2_000_000_000;

/// The name of one COPY source's records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CopyKey([u8; 32]);

impl CopyKey {
    /// `root` is the context's real path, with its device and inode, and
    /// `caller` is the user the context is read as (`None` when the process
    /// is already that user); the selector and options are the checksum's
    /// ([`crate::copy::checksum_selector`]). Different callers never share a
    /// record: a walk or stat digest alone does not prove the second caller
    /// may read every file the first caller read.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root: &Path,
        dev: u64,
        ino: u64,
        caller: Option<&crate::context::Caller>,
        selector: &str,
        opts: &ChecksumOpts,
        ignore: &[u8],
        follow: &[String],
    ) -> CopyKey {
        let mut h = Sha256::new();
        let mut field = |b: &[u8]| {
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        };
        field(b"kiri-build copy index 2");
        field(root.as_os_str().as_bytes());
        field(&dev.to_le_bytes());
        field(&ino.to_le_bytes());
        match caller {
            None => field(&[0]),
            Some(c) => {
                let mut cb = Vec::with_capacity(13 + 4 * c.groups.len());
                cb.push(1);
                cb.extend_from_slice(&c.uid.to_le_bytes());
                cb.extend_from_slice(&c.gid.to_le_bytes());
                cb.extend_from_slice(&(c.groups.len() as u32).to_le_bytes());
                for g in &c.groups {
                    cb.extend_from_slice(&g.to_le_bytes());
                }
                field(&cb);
            }
        }
        field(selector.as_bytes());
        field(format!("{opts:?}").as_bytes());
        field(ignore);
        for f in follow {
            field(f.as_bytes());
        }
        CopyKey(h.finalize().into())
    }

    /// A name of its own for another record of the same source.
    pub fn derive(&self, what: &[u8]) -> CopyKey {
        let mut h = Sha256::new();
        h.update(self.0);
        h.update(what);
        CopyKey(h.finalize().into())
    }

    fn hex(&self) -> String {
        crate::ports::hex(&self.0)
    }
}

/// The digest of a walk, made entry by entry as the walk goes.
#[derive(Debug, Clone)]
pub struct Stamper {
    h: Sha256,
    limit: i64,
    trusted: bool,
    entries: u64,
}

/// A finished walk digest. `trusted` is false when an entry changed within
/// a tick of the walk's start or has no ctime: such a stamp is never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub digest: [u8; 32],
    pub trusted: bool,
    pub entries: u64,
}

impl Stamper {
    /// `taken_ns` is the wall time the walk started at.
    pub fn new(taken_ns: i64, tick_ns: i64) -> Stamper {
        Stamper {
            h: Sha256::new(),
            limit: taken_ns.saturating_sub(tick_ns),
            trusted: true,
            entries: 0,
        }
    }

    pub fn add(&mut self, e: &Entry) {
        let h = &mut self.h;
        h.update((e.path.len() as u64).to_le_bytes());
        h.update(&e.path);
        h.update([match e.kind {
            Kind::File => 0,
            Kind::Dir => 1,
            Kind::Symlink => 2,
            Kind::Fifo => 3,
            Kind::CharDev => 4,
            Kind::BlockDev => 5,
        }]);
        for v in [
            e.raw_mode as u64,
            e.size,
            e.mtime_ns as u64,
            e.ctime_ns as u64,
            e.ino,
            e.dev,
            e.nlink,
            e.dev_major,
            e.dev_minor,
        ] {
            h.update(v.to_le_bytes());
        }
        h.update((e.linkname.len() as u64).to_le_bytes());
        h.update(&e.linkname);
        h.update((e.xattrs.len() as u64).to_le_bytes());
        for (k, v) in &e.xattrs {
            h.update((k.len() as u64).to_le_bytes());
            h.update(k);
            h.update((v.len() as u64).to_le_bytes());
            h.update(v);
        }
        if e.ctime_ns == 0 || e.mtime_ns >= self.limit || e.ctime_ns >= self.limit {
            self.trusted = false;
        }
        self.entries += 1;
    }

    pub fn finish(self) -> Stamp {
        Stamp {
            digest: self.h.finalize().into(),
            trusted: self.trusted,
            entries: self.entries,
        }
    }
}

/// The records of every COPY source, in one folder.
#[derive(Debug, Clone)]
pub struct CopyIndex {
    dir: PathBuf,
}

// Version 2 of the stamp, hashes and sums records: a context file's digest
// no longer has its owner in it, so
// digests kept by version 1 are not taken.
const STAMP_MAGIC: &[u8; 8] = b"KIRICPS2";
const HASHES_MAGIC: &[u8; 8] = b"KIRICPH2";
const LAYER_MAGIC: &[u8; 8] = b"KIRICPL3";
const SUMS_MAGIC: &[u8; 8] = b"KIRICPW2";
const WALK_MAGIC: &[u8; 8] = b"KIRICPK1";

impl CopyIndex {
    pub fn open(dir: &Path) -> io::Result<CopyIndex> {
        std::fs::create_dir_all(dir)?;
        Ok(CopyIndex {
            dir: dir.to_owned(),
        })
    }

    fn path(&self, key: &CopyKey, ext: &str) -> PathBuf {
        self.dir.join(format!("{}.{ext}", key.hex()))
    }

    /// The files digest kept for `key`, if the walk that made it had this
    /// same stamp and could be trusted.
    pub fn files_digest(&self, key: &CopyKey, stamp: &Stamp) -> Option<String> {
        let data = read_checked(&self.path(key, "stamp"), STAMP_MAGIC)?;
        let mut r = Reader(&data);
        let digest: [u8; 32] = r.take(32)?.try_into().ok()?;
        let trusted = r.take(1)?[0] == 1;
        let files = String::from_utf8(r.bytes()?.to_vec()).ok()?;
        (trusted && stamp.trusted && digest == stamp.digest && r.0.is_empty()).then_some(files)
    }

    /// Writes the stamp and files digest of a walk. An untrusted stamp is
    /// written too: it replaces the old one, which no longer holds.
    pub fn save_stamp(&self, key: &CopyKey, stamp: &Stamp, files: &str) -> io::Result<()> {
        let mut out = Vec::with_capacity(48 + files.len());
        out.extend_from_slice(&stamp.digest);
        out.push(u8::from(stamp.trusted));
        put(&mut out, files.as_bytes());
        write_checked(&self.path(key, "stamp"), STAMP_MAGIC, out)
    }

    /// A cache preloaded with the file checksums kept for `key`, recording
    /// what the coming checksum reads itself.
    pub fn hashes(&self, key: &CopyKey) -> HashCache {
        HashCache::recording(self.read_hashes(key).unwrap_or_default())
    }

    fn read_hashes(&self, key: &CopyKey) -> Option<Vec<HeldHash>> {
        let data = read_checked(&self.path(key, "hashes"), HASHES_MAGIC)?;
        let mut r = Reader(&data);
        let n = r.u64()?;
        let mut out = Vec::with_capacity(n.min(1 << 24) as usize);
        for _ in 0..n {
            let path = String::from_utf8(r.bytes()?.to_vec()).ok()?;
            let k = r.take(1)?[0] as usize;
            let mut stat = Vec::with_capacity(k);
            for _ in 0..k {
                stat.push(r.u64()? as i64);
            }
            let d = crate::ports::hex(r.take(32)?);
            out.push((path, stat, format!("sha256:{d}")));
        }
        r.0.is_empty().then_some(out)
    }

    /// Keeps the checksums `hashes` holds, except those of files changed
    /// within `tick_ns` of `taken_ns` (the walk's start) or with no ctime.
    /// Returns how many were kept.
    pub fn save_hashes(
        &self,
        key: &CopyKey,
        hashes: &HashCache,
        taken_ns: i64,
        tick_ns: i64,
    ) -> io::Result<usize> {
        let limit = taken_ns.saturating_sub(tick_ns);
        let mut held = hashes.held();
        held.retain(|(_, k, d)| {
            stat_times(k).is_some_and(|(m, c)| c != 0 && m < limit && c < limit)
                && digest_bytes(d).is_some()
                && k.len() < 256
        });
        held.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = Vec::with_capacity(held.len() * 160);
        out.extend_from_slice(&(held.len() as u64).to_le_bytes());
        for (p, k, d) in &held {
            put(&mut out, p.as_bytes());
            out.push(k.len() as u8);
            for v in k {
                out.extend_from_slice(&(*v as u64).to_le_bytes());
            }
            out.extend_from_slice(&digest_bytes(d).unwrap_or([0; 32]));
        }
        write_checked(&self.path(key, "hashes"), HASHES_MAGIC, out)?;
        Ok(held.len())
    }

    /// What the last walk of a context read beyond the stat
    /// (`context::Known`), under the key of the folder alone.
    pub fn known(&self, key: &CopyKey) -> crate::context::Known {
        read_checked(&self.path(key, "walk"), WALK_MAGIC)
            .and_then(|d| crate::context::Known::decode(&d))
            .unwrap_or_default()
    }

    pub fn save_known(&self, key: &CopyKey, known: &crate::context::Known) -> io::Result<()> {
        let mut out = Vec::with_capacity(known.len() * 80);
        known.encode(&mut out);
        write_checked(&self.path(key, "walk"), WALK_MAGIC, out)
    }

    /// The entry digests the walk-made checksum kept for `key`
    /// (`crate::walksum`); empty when there are none.
    pub fn sums(&self, key: &CopyKey) -> Sums {
        read_checked(&self.path(key, "sums"), SUMS_MAGIC)
            .and_then(|d| Sums::decode(&d))
            .unwrap_or_default()
    }

    pub fn save_sums(&self, key: &CopyKey, sums: &Sums) -> io::Result<()> {
        let mut out = Vec::with_capacity(sums.len() * 120);
        sums.encode(&mut out);
        write_checked(&self.path(key, "sums"), SUMS_MAGIC, out)
    }

    /// The layer this COPY source made last: its diff_id and its bodies.
    pub fn previous_layer(&self, key: &CopyKey) -> Option<(String, Bodies)> {
        let data = read_checked(&self.path(key, "layer"), LAYER_MAGIC)?;
        let mut r = Reader(&data);
        let diff_id = String::from_utf8(r.bytes()?.to_vec()).ok()?;
        let bodies = Bodies::decode(r.0)?;
        Some((diff_id, bodies))
    }

    pub fn save_layer(&self, key: &CopyKey, diff_id: &str, bodies: &Bodies) -> io::Result<()> {
        let mut out = Vec::new();
        put(&mut out, diff_id.as_bytes());
        bodies.encode(&mut out);
        write_checked(&self.path(key, "layer"), LAYER_MAGIC, out)
    }
}

/// What a build keeps in memory for the next one, beside the records on
/// disk: the walk, the key's tree. The engine is one process that builds
/// many times; a record in memory is used where it is (and is taken out
/// while a build uses it, so two builds never share one), the files on
/// disk after a restart. Everything in it is checked as the files are:
/// by stat, never trusted by name alone.
type Memo = Box<dyn std::any::Any + Send>;

/// At most this many records, and records of at most this many entries
/// in all (a walk's entry with its record is about 450 bytes: 400k is
/// some 200 MB at the most), the oldest dropped first.
const MEMOS: usize = 64;
const MEMO_ENTRIES: usize = 400_000;

type Held = (PathBuf, CopyKey, std::any::TypeId, usize, Memo);

fn memos() -> std::sync::MutexGuard<'static, Vec<Held>> {
    static M: std::sync::Mutex<Vec<Held>> = std::sync::Mutex::new(Vec::new());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

/// Drops the records kept in memory for indexes in `under`, as an engine
/// that starts again has none: the next builds use the files on disk.
pub fn forget_memos(under: &Path) {
    memos().retain(|(d, ..)| !d.starts_with(under));
}

impl CopyIndex {
    /// Takes the record of type `T` kept for `key` by an earlier build.
    pub fn take_memo<T: std::any::Any + Send>(&self, key: &CopyKey) -> Option<T> {
        let mut m = memos();
        let t = std::any::TypeId::of::<T>();
        let i = m
            .iter()
            .position(|(d, k, ty, ..)| d == &self.dir && k == key && *ty == t)?;
        m.remove(i).4.downcast::<T>().ok().map(|b| *b)
    }

    /// Keeps `v`, a record of `entries` entries, for the next build that
    /// asks for `key`.
    pub fn put_memo<T: std::any::Any + Send>(&self, key: &CopyKey, v: T, entries: usize) {
        let mut m = memos();
        let t = std::any::TypeId::of::<T>();
        m.retain(|(d, k, ty, ..)| !(d == &self.dir && k == key && *ty == t));
        m.push((self.dir.clone(), *key, t, entries, Box::new(v)));
        while m.len() > MEMOS
            || (m.len() > 1 && m.iter().map(|h| h.3).sum::<usize>() > MEMO_ENTRIES)
        {
            m.remove(0);
        }
    }
}

/// `sha256:<64 hex>` as 32 bytes.
fn digest_bytes(d: &str) -> Option<[u8; 32]> {
    let hex = d.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

pub(crate) fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize;
        self.take(n)
    }
}

/// The body of a file written by [`write_checked`], if it is whole.
fn read_checked(path: &Path, magic: &[u8; 8]) -> Option<Vec<u8>> {
    let data = std::fs::read(path).ok()?;
    let body = data.len().checked_sub(32).map(|n| &data[..n])?;
    if Sha256::digest(body).as_slice() != &data[body.len()..] || !body.starts_with(magic) {
        return None;
    }
    Some(body[magic.len()..].to_vec())
}

/// `magic | body | sha256`, as temp file, fsync, rename, fsync of the folder.
fn write_checked(path: &Path, magic: &[u8; 8], body: Vec<u8>) -> io::Result<()> {
    static N: AtomicU64 = AtomicU64::new(0);
    let mut data = Vec::with_capacity(body.len() + 40);
    data.extend_from_slice(magic);
    data.extend_from_slice(&body);
    let sum = Sha256::digest(&data);
    data.extend_from_slice(&sum);
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default(),
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let r = (|| {
        let mut f = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, mtime_ns: i64) -> Entry {
        Entry {
            path: path.as_bytes().to_vec(),
            kind: Kind::File,
            mode: 0o644,
            uid: 0,
            gid: 0,
            size: 3,
            linkname: Vec::new(),
            mtime_ns,
            dev_major: 0,
            dev_minor: 0,
            dev: 1,
            ino: 2,
            nlink: 1,
            ctime_ns: mtime_ns,
            raw_mode: 0o100644,
            xattrs: Vec::new(),
        }
    }

    fn stamp(entries: &[Entry], taken: i64) -> Stamp {
        let mut s = Stamper::new(taken, TICK_NS);
        for e in entries {
            s.add(e);
        }
        s.finish()
    }

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("kiri-copyindex-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    const T: i64 = 1_700_000_000_000_000_000;

    #[test]
    fn a_stamp_changes_with_any_stat_and_is_untrusted_near_the_walk() {
        let a = [entry("a", T - 10 * TICK_NS), entry("b", T - 10 * TICK_NS)];
        let s = stamp(&a, T);
        assert!(s.trusted);
        assert_eq!(s, stamp(&a, T + 5));
        for f in [
            |e: &mut Entry| e.size = 4,
            |e: &mut Entry| e.ctime_ns += 1,
            |e: &mut Entry| e.ino = 9,
            |e: &mut Entry| e.raw_mode = 0o100755,
            |e: &mut Entry| e.path = b"c".to_vec(),
        ] {
            let mut b = a.clone();
            f(&mut b[1]);
            assert_ne!(stamp(&b, T).digest, s.digest);
        }
        assert!(
            !stamp(&[entry("a", T - TICK_NS / 2)], T).trusted,
            "changed within a tick of the walk"
        );
        let mut no_ctime = entry("a", T - 10 * TICK_NS);
        no_ctime.ctime_ns = 0;
        assert!(!stamp(&[no_ctime], T).trusted);
    }

    #[test]
    fn the_files_digest_comes_back_only_for_the_same_trusted_stamp() {
        let dir = tmp("stamp");
        let idx = CopyIndex::open(&dir).unwrap();
        let key = CopyKey::new(
            Path::new("/ctx"),
            1,
            2,
            None,
            "/",
            &ChecksumOpts::default(),
            b"",
            &[],
        );
        let other = CopyKey::new(
            Path::new("/ctx"),
            1,
            2,
            None,
            "/src",
            &ChecksumOpts::default(),
            b"",
            &[],
        );
        let s = stamp(&[entry("a", T - 10 * TICK_NS)], T);
        assert_eq!(idx.files_digest(&key, &s), None);
        idx.save_stamp(&key, &s, "sha256:abc").unwrap();
        assert_eq!(idx.files_digest(&key, &s).as_deref(), Some("sha256:abc"));
        assert_eq!(idx.files_digest(&other, &s), None, "another selector");
        let changed = stamp(&[entry("a", T - 9 * TICK_NS)], T);
        assert_eq!(idx.files_digest(&key, &changed), None);
        let racy = stamp(&[entry("a", T)], T);
        idx.save_stamp(&key, &racy, "sha256:def").unwrap();
        assert_eq!(
            idx.files_digest(&key, &racy),
            None,
            "an untrusted stamp is never reused"
        );
        // a damaged file is no file
        let p = idx.path(&key, "stamp");
        let mut data = std::fs::read(&p).unwrap();
        data[10] ^= 1;
        std::fs::write(&p, data).unwrap();
        idx.save_stamp(&other, &s, "x").unwrap();
        assert_eq!(idx.files_digest(&key, &s), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_keys_never_cross_caller_identities() {
        use crate::context::Caller;
        let opts = ChecksumOpts::default();
        let k = |c: Option<&Caller>| CopyKey::new(Path::new("/ctx"), 1, 2, c, "/", &opts, b"", &[]);
        let c1 = Caller {
            uid: 1000,
            gid: 1000,
            groups: vec![1000, 27],
        };
        let c2 = Caller {
            uid: 1001,
            gid: 1001,
            groups: vec![1001],
        };
        let c3 = Caller {
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
        };
        let c4 = Caller {
            uid: 1000,
            gid: 1001,
            groups: vec![1000, 27],
        };
        let keys = [
            k(None),
            k(Some(&c1)),
            k(Some(&c2)),
            k(Some(&c3)),
            k(Some(&c4)),
        ];
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "caller {i} and {j} collided");
            }
        }
    }

    #[test]
    fn file_checksums_keep_their_stat_and_drop_racy_files() {
        let dir = tmp("hashes");
        let idx = CopyIndex::open(&dir).unwrap();
        let key = CopyKey::new(
            Path::new("/ctx"),
            1,
            2,
            None,
            "/",
            &ChecksumOpts::default(),
            b"",
            &[],
        );
        let old = (T - 10 * TICK_NS) / 1_000_000_000;
        let now = T / 1_000_000_000;
        let k = |s: i64| vec![1, 2, 3, s, 0, s, 0, 0o100644, 0, 0];
        let d = format!("sha256:{}", "ab".repeat(32));
        let c = HashCache::recording([
            ("/ctx/a".to_string(), k(old), d.clone()),
            ("/ctx/b".to_string(), k(now), d.clone()),
        ]);
        assert_eq!(idx.save_hashes(&key, &c, T, TICK_NS).unwrap(), 1);
        let back = idx.hashes(&key).held();
        assert_eq!(back, vec![("/ctx/a".to_string(), k(old), d)]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
