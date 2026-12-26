//! The stat index: content hashes of context files kept between builds, so
//! a rebuild reads only the files that changed.
//!
//! BuildKit trusts size and mtime and keys its transfer cache by the base
//! name of the folder, which can serve stale bytes in several ways (an edit
//! that keeps size and mtime, another folder of the same name). So here:
//!
//! - the index belongs to one folder: its file is named by the folder's real
//!   path and device, and it records the folder's inode too, so a folder
//!   swapped in at the same path starts over;
//! - a file's hash is reused only if size, mtime, ctime, inode, device and
//!   mode are all the same, in either direction;
//! - a hash is kept only if the file's stat before and after the read are
//!   the same and the bytes hashed are the bytes of that one read;
//! - a file whose mtime or ctime is within one timestamp tick of the time
//!   the walk started is not trusted next time (it could change again
//!   within the same tick without its stat showing it);
//! - the index file carries a checksum, and is written to a temp file,
//!   synced, renamed and the folder synced.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

use super::walk::{Control, Entry, FilterOpt, Kind, S_IFMT, S_IFREG, WalkError, walk_root};
#[cfg(test)]
use super::walk::walk;

pub type Hash = [u8; 32];

/// Per-file record of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub raw_mode: u32,
    /// sha256 of the content; `None` when it must be read again next time.
    pub digest: Option<Hash>,
}

/// The index of one context folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatIndex {
    /// Real path of the folder (symlinks resolved).
    pub root: PathBuf,
    pub root_dev: u64,
    pub root_ino: u64,
    /// Wall time (ns) when the walk that made it started.
    pub taken_ns: i64,
    pub entries: HashMap<Vec<u8>, IndexEntry>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// One timestamp tick: files changed this close to the walk's start are
    /// hashed again next time. 2 s covers FAT and SMB (2 s), HFS+ and ext3
    /// (1 s) and the kernel's coarse clock.
    pub tick_ns: i64,
    /// Threads for hashing; 1 hashes on the calling thread. On a 100k-file
    /// tree (390 MiB, warm cache) hashing everything took 1.9 s on one
    /// thread, 0.8 s on four and 0.7 s on eight, so the default is four.
    /// The walk itself stays on one thread: it is lexical and ordered.
    pub threads: usize,
    /// Folders never read as a context, nor any context that holds them
    /// (the engine's own state). `/proc`, `/dev` and `/sys` always are.
    pub refused: Vec<PathBuf>,
    /// Whose rights the folder is read with (see [`super::Root`]); None
    /// reads with the engine's own.
    pub caller: Option<super::Caller>,
}

impl Default for ScanOptions {
    fn default() -> ScanOptions {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
        ScanOptions { tick_ns: 2_000_000_000, threads, refused: Vec::new(), caller: None }
    }
}

/// A walked context with the content hash of every regular file.
#[derive(Debug)]
pub struct Scan {
    pub root: PathBuf,
    pub entries: Vec<Entry>,
    /// Per entry: the content hash for regular files (hardlinks share the
    /// first path's), `None` for everything else.
    pub digests: Vec<Option<Hash>>,
    /// The index to save for next time.
    pub index: StatIndex,
    /// Files read and hashed, files whose hash came from the index, and
    /// files that changed while being read (hashed, not kept).
    pub hashed: usize,
    pub reused: usize,
    pub unstable: usize,
}

#[derive(Debug)]
pub enum ContextError {
    /// The folder is one the engine never reads as a context.
    Refused(PathBuf),
    Walk(WalkError),
    Io(PathBuf, io::Error),
}

impl std::fmt::Display for ContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContextError::Refused(p) => write!(f, "{} cannot be a build context", p.display()),
            ContextError::Walk(e) => e.fmt(f),
            ContextError::Io(p, e) if e.raw_os_error() == Some(libc::ENAMETOOLONG) => f.write_str(&super::name_too_long(p.as_os_str().as_bytes())),
            ContextError::Io(p, e) => write!(f, "{}: {e}", p.display()),
        }
    }
}

impl std::error::Error for ContextError {}

impl From<WalkError> for ContextError {
    fn from(e: WalkError) -> ContextError {
        ContextError::Walk(e)
    }
}

/// Whether the lexical form of `path` (resolving `.` and `..` without touching
/// the filesystem) names or lies beneath `/proc`, `/dev`, or `/sys`. Checking
/// this before opening or canonicalizing blocks `/proc/<pid>/root/...` magic
/// links even when the target path resolves elsewhere.
pub fn lexical_virtual_fs(path: &Path) -> bool {
    use std::path::Component;
    let mut norm = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => norm.push(p.as_os_str()),
            Component::RootDir => norm.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            Component::Normal(s) => norm.push(s),
        }
    }
    ["/proc", "/dev", "/sys"]
        .iter()
        .any(|v| norm == Path::new(v) || norm.starts_with(v))
}

/// The real path of a context folder, or an error if it is (or holds, or
/// lies in) `/proc`, `/dev`, `/sys` or one of `refused`.
pub fn check_root(root: &Path, refused: &[PathBuf]) -> Result<PathBuf, ContextError> {
    if lexical_virtual_fs(root) {
        return Err(ContextError::Refused(root.to_path_buf()));
    }
    let real = std::fs::canonicalize(root).map_err(|e| ContextError::Io(root.into(), e))?;
    if refused_root(&real, refused) {
        return Err(ContextError::Refused(real));
    }
    Ok(real)
}

/// Whether the real path `real` is, holds or lies in `/proc`, `/dev`,
/// `/sys` or one of `refused`.
pub(crate) fn refused_root(real: &Path, refused: &[PathBuf]) -> bool {
    let always = ["/proc", "/dev", "/sys"].map(PathBuf::from);
    always.iter().chain(refused).any(|r| {
        let r = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
        real.starts_with(&r) || r.starts_with(real)
    })
}

/// The outcome of reading one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hashed {
    pub digest: Hash,
    /// The file's stat was the same before and after, and as the walk saw
    /// it: the digest may be kept.
    pub stable: bool,
}

fn same_content_stat(md: &std::fs::Metadata, e: &Entry) -> bool {
    md.size() == e.size
        && super::time_ns(md.mtime(), md.mtime_nsec()) == e.mtime_ns
        && super::time_ns(md.ctime(), md.ctime_nsec()) == e.ctime_ns
        && md.mode() == e.raw_mode
}

/// Reads the file at `full` (an absolute path with no link on it, as a
/// context's real path and its files are) once, hashing exactly the bytes
/// read and passing them to `sink` (a copy that wants the same bytes it
/// keys on). Fails, before a byte is passed on, if the path is no longer
/// the file the walk saw (another inode, or a symlink swapped in anywhere
/// on the way, not only for the last name).
pub fn hash_file(full: &Path, walked: &Entry, sink: &mut dyn Write) -> io::Result<Hashed> {
    let f = open_real(full).map_err(|e| if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) { replaced() } else { e })?;
    hash_open(f, walked, sink, &mut vec![0u8; HASH_BUF])
}

/// Opens the file at the absolute path `full` beneath /, with no link
/// followed anywhere on the way and without waiting on a fifo or device:
/// how the engine reads a context file it names by its real path. The
/// caller checks it is a regular file.
pub fn open_real(full: &Path) -> io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    static SLASH: std::sync::OnceLock<Option<std::os::fd::OwnedFd>> = std::sync::OnceLock::new();
    let rel = full.as_os_str().as_bytes().strip_prefix(b"/").ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let slash = SLASH.get_or_init(|| std::fs::File::open("/").ok().map(std::os::fd::OwnedFd::from)).as_ref().ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
    super::beneath::open_beneath(slash.as_raw_fd(), rel, libc::O_RDONLY | libc::O_NONBLOCK).map(std::fs::File::from)
}

/// [`hash_file`] for the file at `rel` in a context opened as a [`Root`]:
/// opened beneath it, as its caller.
pub fn hash_in(root: &super::Root, rel: &Path, walked: &Entry, sink: &mut dyn Write) -> io::Result<Hashed> {
    hash_in_buf(root, rel, walked, sink, &mut vec![0u8; HASH_BUF])
}

/// [`hash_in`] reading through `buf`, so a loop over many files allocates
/// one buffer, not one per file.
fn hash_in_buf(root: &super::Root, rel: &Path, walked: &Entry, sink: &mut dyn Write, buf: &mut [u8]) -> io::Result<Hashed> {
    // a link anywhere on the way (ELOOP), or a folder on the way that is
    // no longer one (ENOTDIR): not the walked file
    let f = root.open_file(rel).map_err(|e| if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) { replaced() } else { e })?;
    hash_open(f, walked, sink, buf)
}

/// Size of the read buffer: one read per syscall for most files.
const HASH_BUF: usize = 256 * 1024;

fn hash_open(mut f: std::fs::File, walked: &Entry, sink: &mut dyn Write, buf: &mut [u8]) -> io::Result<Hashed> {
    use super::probe::{Op, call};
    let before = {
        let _p = call(Op::Stat);
        f.metadata()?
    };
    if before.dev() != walked.dev || before.ino() != walked.ino || !before.is_file() {
        return Err(replaced());
    }
    let mut stable = same_content_stat(&before, walked);
    let mut h = Sha256::new();
    let mut n: u64 = 0;
    loop {
        let r = {
            let _p = call(Op::Read);
            f.read(buf)
        };
        let k = match r {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..k]);
        sink.write_all(&buf[..k])?;
        n += k as u64;
    }
    let after = {
        let _p = call(Op::Stat);
        f.metadata()?
    };
    let _p = call(Op::Close);
    drop(f);
    stable &= after.size() == n
        && after.size() == before.size()
        && after.mtime() == before.mtime()
        && after.mtime_nsec() == before.mtime_nsec()
        && after.ctime() == before.ctime()
        && after.ctime_nsec() == before.ctime_nsec();
    Ok(Hashed { digest: h.finalize().into(), stable })
}

/// The path no longer holds the file the walk saw: the scan counts it as
/// changed (NotFound), never as data.
fn replaced() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "replaced since the walk")
}

fn now_ns() -> i64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

fn same_stat(i: &IndexEntry, e: &Entry) -> bool {
    i.size == e.size
        && i.mtime_ns == e.mtime_ns
        && i.ctime_ns == e.ctime_ns
        && i.ino == e.ino
        && i.dev == e.dev
        && i.raw_mode == e.raw_mode
}

/// Hashes the entries at `todo`, on `threads` threads.
fn hash_all(root: &super::Root, entries: &[Entry], todo: &[usize], threads: usize) -> Vec<(usize, io::Result<Hashed>)> {
    // each thread opens as the caller (the switch is per thread and per
    // open), and reads what it opened
    let one = |i: usize, buf: &mut [u8]| (i, hash_in_buf(root, entries[i].rel_path(), &entries[i], &mut io::sink(), buf));
    if threads <= 1 || todo.len() < 2 {
        let mut buf = vec![0u8; HASH_BUF];
        return todo.iter().map(|&i| one(i, &mut buf)).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || {
        // one read buffer per worker, not one per file
        let mut buf = vec![0u8; HASH_BUF];
        let mut run = || {
            let mut out = Vec::new();
            loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&i) = todo.get(k) else { break };
                out.push(one(i, &mut buf));
            }
            out
        };
        // hold the caller's credentials for the whole batch: each open then
        // makes no switch of its own. A switch that fails leaves the reads
        // to open as before (one switch per file).
        match root.scope(|| Ok(run())) {
            Ok(out) => out,
            Err(_) => run(),
        }
    };
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads.min(todo.len())).filter_map(|_| std::thread::Builder::new().name("kiri-hash".into()).spawn_scoped(s, work).ok()).collect();
        // threads the system refuses leave the work to those that started,
        // or, with none, to this one
        if workers.is_empty() {
            return work();
        }
        workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect()
    })
}

/// Walks `root` with `opt` and hashes the regular files, reusing what
/// `prev` (an index of the same folder) still vouches for.
pub fn scan(root: &Path, opt: &FilterOpt, prev: Option<&StatIndex>, so: &ScanOptions) -> Result<Scan, ContextError> {
    let handle = super::Root::open(root, so.caller.clone(), &so.refused)?;
    let real = handle.path().to_path_buf();
    let rmd = handle.lstat(b"").map_err(|e| ContextError::Io(real.clone(), e))?;
    #[allow(clippy::unnecessary_cast)]
    let (rdev, rino) = (rmd.st_dev as u64, rmd.st_ino as u64);
    let taken_ns = now_ns();
    let prev = prev.filter(|p| p.root == real && p.root_dev == rdev && p.root_ino == rino);

    let mut entries = Vec::new();
    walk_root(&handle, opt, |e| {
        entries.push(e.clone());
        Ok(Control::Continue)
    })?;
    let by_path: HashMap<&[u8], usize> = entries.iter().enumerate().map(|(i, e)| (e.path.as_slice(), i)).collect();
    let regular = |e: &Entry| e.kind == Kind::File && e.raw_mode & S_IFMT == S_IFREG;
    // the second path of a hardlink shares the first's bytes, if the first
    // is in the context
    let shares = |e: &Entry| -> Option<usize> {
        if e.linkname.is_empty() { None } else { by_path.get(e.linkname.as_slice()).copied() }
    };

    let mut digests: Vec<Option<Hash>> = vec![None; entries.len()];
    let mut stable = vec![false; entries.len()];
    let mut todo = Vec::new();
    let mut reused = 0;
    for (i, e) in entries.iter().enumerate() {
        if !regular(e) || shares(e).is_some() {
            continue;
        }
        match prev.and_then(|p| p.entries.get(&e.path)) {
            Some(p) if p.digest.is_some() && same_stat(p, e) => {
                digests[i] = p.digest;
                stable[i] = true;
                reused += 1;
            }
            _ => todo.push(i),
        }
    }
    let mut unstable = 0;
    for (i, r) in hash_all(&handle, &entries, &todo, so.threads) {
        match r {
            Ok(h) => {
                digests[i] = Some(h.digest);
                stable[i] = h.stable;
                if !h.stable {
                    unstable += 1;
                }
            }
            // gone or replaced since the walk: no hash, nothing kept
            Err(e) if e.kind() == io::ErrorKind::NotFound => unstable += 1,
            Err(e) => return Err(ContextError::Io(real.join(entries[i].rel_path()), e)),
        }
    }
    for (i, e) in entries.iter().enumerate() {
        if regular(e)
            && let Some(first) = shares(e)
        {
            digests[i] = digests[first];
            stable[i] = stable[first];
        }
    }

    let racy = |e: &Entry| {
        let limit = taken_ns.saturating_sub(so.tick_ns);
        e.mtime_ns >= limit || e.ctime_ns >= limit || e.ctime_ns == 0
    };
    let mut index = StatIndex { root: real.clone(), root_dev: rdev, root_ino: rino, taken_ns, entries: HashMap::new() };
    for (i, e) in entries.iter().enumerate() {
        if !regular(e) {
            continue;
        }
        let keep = stable[i] && !racy(e);
        index.entries.insert(
            e.path.clone(),
            IndexEntry {
                size: e.size,
                mtime_ns: e.mtime_ns,
                ctime_ns: e.ctime_ns,
                ino: e.ino,
                dev: e.dev,
                raw_mode: e.raw_mode,
                digest: if keep { digests[i] } else { None },
            },
        );
    }
    Ok(Scan { root: real, entries, digests, index, hashed: todo.len(), reused, unstable })
}

const MAGIC: &[u8; 8] = b"KIRISTX1";

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.take(n)?.to_vec())
    }
}

impl StatIndex {
    /// The index file name for a folder: by real path and device, never by
    /// base name.
    pub fn file_name(real_root: &Path, dev: u64) -> String {
        let mut h = Sha256::new();
        h.update(b"kiri context index\0");
        h.update(real_root.as_os_str().as_bytes());
        h.update(b"\0");
        h.update(dev.to_le_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        let put = |out: &mut Vec<u8>, b: &[u8]| {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        };
        put(&mut out, self.root.as_os_str().as_bytes());
        out.extend_from_slice(&self.root_dev.to_le_bytes());
        out.extend_from_slice(&self.root_ino.to_le_bytes());
        out.extend_from_slice(&self.taken_ns.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        let mut keys: Vec<&Vec<u8>> = self.entries.keys().collect();
        keys.sort();
        for k in keys {
            let e = &self.entries[k];
            put(&mut out, k);
            out.extend_from_slice(&e.size.to_le_bytes());
            out.extend_from_slice(&e.mtime_ns.to_le_bytes());
            out.extend_from_slice(&e.ctime_ns.to_le_bytes());
            out.extend_from_slice(&e.ino.to_le_bytes());
            out.extend_from_slice(&e.dev.to_le_bytes());
            out.extend_from_slice(&e.raw_mode.to_le_bytes());
            match e.digest {
                Some(d) => {
                    out.push(1);
                    out.extend_from_slice(&d);
                }
                None => out.push(0),
            }
        }
        let sum = Sha256::digest(&out);
        out.extend_from_slice(&sum);
        out
    }

    fn decode(data: &[u8]) -> Option<StatIndex> {
        let body = data.len().checked_sub(32).map(|n| &data[..n])?;
        if Sha256::digest(body).as_slice() != &data[body.len()..] {
            return None;
        }
        let mut r = Reader(body);
        if r.take(8)? != MAGIC {
            return None;
        }
        let root = PathBuf::from(std::ffi::OsStr::from_bytes(&r.bytes()?));
        let (root_dev, root_ino, taken_ns) = (r.u64()?, r.u64()?, r.i64()?);
        let n = r.u64()?;
        let mut entries = HashMap::new();
        for _ in 0..n {
            let path = r.bytes()?;
            let (size, mtime_ns, ctime_ns, ino, dev, raw_mode) = (r.u64()?, r.i64()?, r.i64()?, r.u64()?, r.u64()?, r.u32()?);
            let digest = match r.take(1)?[0] {
                0 => None,
                1 => Some(r.take(32)?.try_into().ok()?),
                _ => return None,
            };
            entries.insert(path, IndexEntry { size, mtime_ns, ctime_ns, ino, dev, raw_mode, digest });
        }
        if !r.0.is_empty() {
            return None;
        }
        Some(StatIndex { root, root_dev, root_ino, taken_ns, entries })
    }

    /// Loads the index of `real_root` from `dir`. `None` when there is none,
    /// when it is damaged, or when it belongs to another folder (same path,
    /// other inode or device).
    pub fn load(dir: &Path, real_root: &Path) -> Option<StatIndex> {
        let md = std::fs::metadata(real_root).ok()?;
        let data = std::fs::read(dir.join(StatIndex::file_name(real_root, md.dev()))).ok()?;
        let idx = StatIndex::decode(&data)?;
        (idx.root == real_root && idx.root_dev == md.dev() && idx.root_ino == md.ino()).then_some(idx)
    }

    /// Writes the index into `dir`: temp file, fsync, rename, fsync of `dir`,
    /// so a crash leaves the old index or the new one, never half of one.
    pub fn save(&self, dir: &Path) -> io::Result<PathBuf> {
        let name = StatIndex::file_name(&self.root, self.root_dev);
        let path = dir.join(&name);
        let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), now_ns()));
        let r = (|| {
            let mut f = std::fs::File::options().write(true).create_new(true).open(&tmp)?;
            f.write_all(&self.encode())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            std::fs::File::open(dir)?.sync_all()
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r.map(|()| path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, SystemTime};

    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Tmp {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "kiri-forge-index-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Short tick, and old enough files: a test then sees reuse at once.
    fn opts() -> ScanOptions {
        ScanOptions { tick_ns: 20_000_000, ..ScanOptions::default() }
    }

    fn settle() {
        std::thread::sleep(Duration::from_millis(60));
    }

    fn write(p: &Path, data: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn set_mtime(p: &Path, t: SystemTime) {
        std::fs::File::options().write(true).open(p).unwrap().set_modified(t).unwrap();
    }

    fn mtime(p: &Path) -> SystemTime {
        std::fs::metadata(p).unwrap().modified().unwrap()
    }

    fn digest_of(s: &Scan, path: &str) -> Option<Hash> {
        let i = s.entries.iter().position(|e| e.path == path.as_bytes()).unwrap();
        s.digests[i]
    }

    fn sha(b: &[u8]) -> Hash {
        Sha256::digest(b).into()
    }

    #[test]
    fn refuses_proc_dev_sys_and_state() {
        for p in ["/proc", "/proc/self", "/dev", "/sys", "/sys/kernel", "/"] {
            let r = check_root(Path::new(p), &[]);
            assert!(matches!(r, Err(ContextError::Refused(_))), "{p}: {r:?}");
        }
        let t = Tmp::new();
        let state = t.0.join("state");
        std::fs::create_dir_all(state.join("inner")).unwrap();
        std::fs::create_dir_all(t.0.join("ctx")).unwrap();
        // the state folder, a folder in it, a folder holding it
        for p in [state.clone(), state.join("inner"), t.0.clone()] {
            assert!(matches!(check_root(&p, std::slice::from_ref(&state)), Err(ContextError::Refused(_))));
        }
        assert_eq!(check_root(&t.0.join("ctx"), &[state]).unwrap(), t.0.join("ctx").canonicalize().unwrap());
        // through a symlink it is the real path that counts
        std::os::unix::fs::symlink("/dev", t.0.join("p")).unwrap();
        assert!(matches!(check_root(&t.0.join("p"), &[]), Err(ContextError::Refused(_))));
        std::os::unix::fs::symlink("/proc", t.0.join("p2")).unwrap();
        assert!(check_root(&t.0.join("p2"), &[]).is_err());
        assert!(scan(Path::new("/proc"), &FilterOpt::default(), None, &opts()).is_err());
    }

    #[test]
    fn index_is_keyed_by_real_path_and_device() {
        let t = Tmp::new();
        let (a, b) = (t.0.join("p1/app"), t.0.join("p2/app"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let dev = std::fs::metadata(&a).unwrap().dev();
        let na = StatIndex::file_name(&a.canonicalize().unwrap(), dev);
        let nb = StatIndex::file_name(&b.canonicalize().unwrap(), dev);
        assert_ne!(na, nb, "same base name, different folders");
        assert_ne!(na, StatIndex::file_name(&a.canonicalize().unwrap(), dev + 1));
        assert_eq!(na.len(), 64);
        std::os::unix::fs::symlink(&a, t.0.join("link")).unwrap();
        let s = scan(&t.0.join("link"), &FilterOpt::default(), None, &opts()).unwrap();
        assert_eq!(s.index.root, a.canonicalize().unwrap());
    }

    #[test]
    fn same_base_name_folders_keep_their_own_bytes() {
        // p1/app and p2/app, same file name, size and mtime
        let t = Tmp::new();
        let idx = t.0.join("index");
        std::fs::create_dir_all(&idx).unwrap();
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        for (d, data) in [("p1/app", b"one"), ("p2/app", b"two")] {
            let f = t.0.join(d).join("f");
            write(&f, data);
            set_mtime(&f, when);
        }
        settle();
        for (d, data) in [("p1/app", b"one"), ("p2/app", b"two"), ("p1/app", b"one")] {
            let root = t.0.join(d).canonicalize().unwrap();
            let prev = StatIndex::load(&idx, &root);
            let s = scan(&root, &FilterOpt::default(), prev.as_ref(), &opts()).unwrap();
            assert_eq!(digest_of(&s, "f"), Some(sha(data)), "{d}");
            s.index.save(&idx).unwrap();
        }
        assert_eq!(std::fs::read_dir(&idx).unwrap().count(), 2);
    }

    #[test]
    fn unchanged_files_are_not_read_again_and_one_change_is() {
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        for i in 0..5 {
            write(&ctx.join(format!("d/f{i}")), format!("file {i}").as_bytes());
        }
        settle();
        let s1 = scan(&ctx, &FilterOpt::default(), None, &opts()).unwrap();
        assert_eq!((s1.hashed, s1.reused), (5, 0));
        let s2 = scan(&ctx, &FilterOpt::default(), Some(&s1.index), &opts()).unwrap();
        assert_eq!((s2.hashed, s2.reused), (0, 5));
        assert_eq!(s1.digests, s2.digests);
        write(&ctx.join("d/f3"), b"changed");
        settle();
        let s3 = scan(&ctx, &FilterOpt::default(), Some(&s2.index), &opts()).unwrap();
        assert_eq!((s3.hashed, s3.reused), (1, 4));
        assert_eq!(digest_of(&s3, "d/f3"), Some(sha(b"changed")));
    }

    #[test]
    fn same_size_and_restored_mtime_still_rehashes() {
        // new bytes, same size, mtime set back; only ctime moved
        let t = Tmp::new();
        let f = t.0.join("ctx/a.txt");
        write(&f, b"old!");
        settle();
        let s1 = scan(&t.0.join("ctx"), &FilterOpt::default(), None, &opts()).unwrap();
        let old = mtime(&f);
        std::fs::write(&f, b"new!").unwrap();
        set_mtime(&f, old);
        settle();
        let s2 = scan(&t.0.join("ctx"), &FilterOpt::default(), Some(&s1.index), &opts()).unwrap();
        assert_eq!(s2.hashed, 1);
        assert_eq!(digest_of(&s2, "a.txt"), Some(sha(b"new!")));
    }

    #[test]
    fn older_mtime_rehashes() {
        // a restored older version
        let t = Tmp::new();
        let f = t.0.join("ctx/a");
        write(&f, b"v2");
        settle();
        let s1 = scan(&t.0.join("ctx"), &FilterOpt::default(), None, &opts()).unwrap();
        std::fs::write(&f, b"v1").unwrap();
        set_mtime(&f, SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000));
        settle();
        let s2 = scan(&t.0.join("ctx"), &FilterOpt::default(), Some(&s1.index), &opts()).unwrap();
        assert_eq!(digest_of(&s2, "a"), Some(sha(b"v1")));
    }

    #[test]
    fn replaced_by_rename_rehashes() {
        // editor save, same size and mtime, new inode
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        let f = ctx.join("a.txt");
        write(&f, b"aaaa");
        settle();
        let s1 = scan(&ctx, &FilterOpt::default(), None, &opts()).unwrap();
        let tmp = ctx.join("a.txt~");
        write(&tmp, b"bbbb");
        set_mtime(&tmp, mtime(&f));
        std::fs::rename(&tmp, &f).unwrap();
        settle();
        let s2 = scan(&ctx, &FilterOpt::default(), Some(&s1.index), &opts()).unwrap();
        assert_eq!(digest_of(&s2, "a.txt"), Some(sha(b"bbbb")));
    }

    #[test]
    fn swapped_folder_starts_over() {
        // same path, another folder: its inode differs
        let t = Tmp::new();
        let idx = t.0.join("index");
        std::fs::create_dir_all(&idx).unwrap();
        let (src, src2) = (t.0.join("src"), t.0.join("src2"));
        write(&src.join("f"), b"one");
        write(&src2.join("f"), b"two");
        let when = mtime(&src.join("f"));
        set_mtime(&src2.join("f"), when);
        settle();
        let s1 = scan(&src, &FilterOpt::default(), None, &opts()).unwrap();
        s1.index.save(&idx).unwrap();
        std::fs::rename(&src, t.0.join("src.old")).unwrap();
        std::fs::rename(&src2, &src).unwrap();
        let real = src.canonicalize().unwrap();
        assert!(StatIndex::load(&idx, &real).is_none(), "an index of another folder");
        // even if a caller passes it anyway, it is not trusted
        let s2 = scan(&src, &FilterOpt::default(), Some(&s1.index), &opts()).unwrap();
        assert_eq!((s2.hashed, s2.reused), (1, 0));
        assert_eq!(digest_of(&s2, "f"), Some(sha(b"two")));
    }

    #[test]
    fn files_changed_within_a_tick_are_hashed_again() {
        // just written, or mtime in the future
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        write(&ctx.join("new"), b"x");
        write(&ctx.join("future"), b"y");
        set_mtime(&ctx.join("future"), SystemTime::now() + Duration::from_secs(3600));
        let so = ScanOptions::default();
        let s1 = scan(&ctx, &FilterOpt::default(), None, &so).unwrap();
        assert!(s1.index.entries.values().all(|e| e.digest.is_none()), "nothing written this recently is trusted");
        let s2 = scan(&ctx, &FilterOpt::default(), Some(&s1.index), &so).unwrap();
        assert_eq!((s2.hashed, s2.reused), (2, 0));
        // and the future one stays untrusted however old the index
        settle();
        let s3 = scan(&ctx, &FilterOpt::default(), None, &opts()).unwrap();
        let s4 = scan(&ctx, &FilterOpt::default(), Some(&s3.index), &opts()).unwrap();
        assert_eq!((s4.hashed, s4.reused), (1, 1));
    }

    #[test]
    fn hash_is_of_the_bytes_read_and_kept_only_if_stat_held() {
        let t = Tmp::new();
        // A context is read by its real path (the system's temporary
        // folder may be reached through a link).
        let ctx = std::fs::canonicalize(&t.0).unwrap().join("ctx");
        write(&ctx.join("f"), b"hello");
        let mut entries = Vec::new();
        walk(&ctx, &FilterOpt::default(), |e| {
            entries.push(e.clone());
            Ok(crate::context::walk::Control::Continue)
        })
        .unwrap();
        let mut sink = Vec::new();
        let h = hash_file(&ctx.join("f"), &entries[0], &mut sink).unwrap();
        assert_eq!(sink, b"hello");
        assert_eq!(h, Hashed { digest: sha(b"hello"), stable: true });
        // the file changed after the walk saw it: hashed, not kept
        std::fs::write(ctx.join("f"), b"hello, world").unwrap();
        let mut sink = Vec::new();
        let h = hash_file(&ctx.join("f"), &entries[0], &mut sink).unwrap();
        assert_eq!(h.digest, sha(&sink));
        assert!(!h.stable);
        // replaced by a symlink after the walk: never followed for data,
        // even when the link leads to the very inode the walk saw (a freed
        // inode number is reused, or a hardlink outside the context)
        std::fs::hard_link(ctx.join("f"), t.0.join("outside")).unwrap();
        std::fs::remove_file(ctx.join("f")).unwrap();
        std::os::unix::fs::symlink(t.0.join("outside"), ctx.join("f")).unwrap();
        let mut sink = Vec::new();
        assert!(hash_file(&ctx.join("f"), &entries[0], &mut sink).is_err());
        assert!(sink.is_empty(), "no byte of another file is passed on");
    }

    /// A folder on the way to a context file swapped for a link after
    /// the walk is never followed (the layer writer reads context files by
    /// path, as the engine): the file the link leads to is not read.
    #[test]
    fn a_folder_on_the_way_swapped_for_a_link_is_not_followed() {
        let t = Tmp::new();
        let base = std::fs::canonicalize(&t.0).unwrap();
        let ctx = base.join("ctx");
        write(&ctx.join("d/f"), b"guess");
        write(&base.join("secret/f"), b"guess");
        let mut entries = Vec::new();
        walk(&ctx, &FilterOpt::default(), |e| {
            entries.push(e.clone());
            Ok(crate::context::walk::Control::Continue)
        })
        .unwrap();
        let f = entries.iter().find(|e| e.path == b"d/f").unwrap().clone();
        std::fs::rename(ctx.join("d"), base.join("moved")).unwrap();
        std::os::unix::fs::symlink(base.join("secret"), ctx.join("d")).unwrap();
        // the walked entry as a fresh stat through the link would give it
        let mut e = f.clone();
        let m = std::fs::metadata(ctx.join("d/f")).unwrap();
        (e.dev, e.ino) = (m.dev(), m.ino());
        let mut sink = Vec::new();
        assert!(hash_file(&ctx.join("d/f"), &e, &mut sink).is_err(), "read through a link on the way");
        assert!(sink.is_empty());
    }

    #[test]
    fn a_fifo_swapped_in_does_not_block() {
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        write(&ctx.join("f"), b"x");
        let mut entries = Vec::new();
        walk(&ctx, &FilterOpt::default(), |e| {
            entries.push(e.clone());
            Ok(crate::context::walk::Control::Continue)
        })
        .unwrap();
        std::fs::remove_file(ctx.join("f")).unwrap();
        let st = std::process::Command::new("mkfifo").arg(ctx.join("f")).status().unwrap();
        assert!(st.success());
        let mut e = entries[0].clone();
        e.ino = std::fs::symlink_metadata(ctx.join("f")).unwrap().ino();
        // returns at once with an error instead of waiting for a writer
        let (tx, rx) = std::sync::mpsc::channel();
        let path = ctx.join("f");
        std::thread::spawn(move || {
            let _ = tx.send(hash_file(&path, &e, &mut io::sink()).is_err());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    }

    #[test]
    fn an_index_entry_with_other_stat_is_not_trusted() {
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        write(&ctx.join("f"), b"abc");
        settle();
        let s1 = scan(&ctx, &FilterOpt::default(), None, &opts()).unwrap();
        let mut e = s1.index.entries[b"f".as_slice()].clone();
        e.digest = Some(sha(b"something else"));
        // an entry that matches the stat is trusted; with stat drift it is not
        let mut idx = s1.index.clone();
        e.size += 1;
        idx.entries.insert(b"f".to_vec(), e);
        let s2 = scan(&ctx, &FilterOpt::default(), Some(&idx), &opts()).unwrap();
        assert_eq!(digest_of(&s2, "f"), Some(sha(b"abc")));
    }

    #[test]
    fn index_file_round_trip_atomic_and_checked() {
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        let idx = t.0.join("index");
        std::fs::create_dir_all(&idx).unwrap();
        write(&ctx.join("a"), b"1");
        write(&ctx.join("b/c"), b"2");
        std::os::unix::fs::symlink("a", ctx.join("l")).unwrap();
        settle();
        let s = scan(&ctx, &FilterOpt::default(), None, &opts()).unwrap();
        let file = s.index.save(&idx).unwrap();
        let names: Vec<_> = std::fs::read_dir(&idx).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "no temp file left: {names:?}");
        let real = ctx.canonicalize().unwrap();
        assert_eq!(StatIndex::load(&idx, &real).as_ref(), Some(&s.index));
        // a flipped bit anywhere: discarded
        let mut bytes = std::fs::read(&file).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        std::fs::write(&file, &bytes).unwrap();
        assert!(StatIndex::load(&idx, &real).is_none());
        std::fs::write(&file, b"garbage").unwrap();
        assert!(StatIndex::load(&idx, &real).is_none());
        std::fs::write(&file, b"").unwrap();
        assert!(StatIndex::load(&idx, &real).is_none());
    }

    #[test]
    fn hardlinks_share_the_first_paths_hash_and_filters_apply() {
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        write(&ctx.join("a"), b"same");
        std::fs::hard_link(ctx.join("a"), ctx.join("b")).unwrap();
        write(&ctx.join("skip.tmp"), b"no");
        let opt = FilterOpt { exclude_patterns: vec![b"*.tmp".to_vec()], ..FilterOpt::default() };
        let s = scan(&ctx, &opt, None, &opts()).unwrap();
        let paths: Vec<_> = s.entries.iter().map(|e| String::from_utf8_lossy(&e.path).into_owned()).collect();
        assert_eq!(paths, ["a", "b"]);
        assert_eq!(digest_of(&s, "b"), Some(sha(b"same")));
        assert_eq!(s.hashed, 1);
    }

    #[test]
    fn threads_give_the_same_result() {
        let t = Tmp::new();
        let ctx = t.0.join("ctx");
        for i in 0..200 {
            write(&ctx.join(format!("{}/{i}", i % 7)), format!("{i}").repeat(i).as_bytes());
        }
        let one = scan(&ctx, &FilterOpt::default(), None, &ScanOptions { threads: 1, ..opts() }).unwrap();
        let many = scan(&ctx, &FilterOpt::default(), None, &ScanOptions { threads: 4, ..opts() }).unwrap();
        assert_eq!(one.entries, many.entries);
        assert_eq!(one.digests, many.digests);
    }
}
