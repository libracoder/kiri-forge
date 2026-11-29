//! A file tree held as a manifest: every entry's type, mode, owner, times,
//! extended attributes and device numbers live here, in memory; only the
//! bytes of regular files live on the host, as plain files whose own
//! metadata never counts.
//!
//! This is where a COPY or ADD writes its result, and how a stage's root is
//! read when no real folder of it exists. A folder on the host cannot carry
//! what a layer needs when the builder runs as an ordinary user (macOS, a
//! CI runner): it cannot give files other owners, make device nodes or set
//! every xattr, and its disk may fold the case of names or refuse some of
//! them. A tree does all of that the same way everywhere, and the layer tar
//! takes the metadata from it, not from the host.
//!
//! A tree is reached through a handle path ([`Tree::path`]) that starts with
//! a byte no host path starts with. The system calls of the file actions
//! (`sys.rs`) send paths under a live handle to the tree, so the ported
//! BuildKit code runs on it unchanged. Every root the copy rules join a
//! path to is absolute, and a joined path never leaves its root, so nothing
//! a build names can reach a tree it was not given.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use sha2::{Digest as _, Sha256};

use super::error::Error;
use super::sys::{self, Stat, SysResult};
use super::tar::{self as tarfmt, Reader, TarError};

/// The first byte of every handle. No host path starts with it: the roots
/// the file actions are given are absolute.
const HANDLE_MARK: char = '\u{1}';

/// The process umask BuildKit's daemon runs with; a tree applies it where
/// the kernel would (mkdir, open with create, mknod).
const UMASK: u32 = 0o022;

const MAX_LINKS: u32 = 40;

#[cfg(target_os = "linux")]
const ENOATTR: i32 = libc::ENODATA;
#[cfg(not(target_os = "linux"))]
const ENOATTR: i32 = libc::ENOATTR;

type Ino = usize;
const ROOT: Ino = 0;

/// The bytes of a regular file. Cheap to clone: a copy of a file from one
/// tree to another shares them.
#[derive(Clone)]
pub struct Body(Arc<BodyData>);

enum BodyData {
    Inline(Vec<u8>),
    /// A whole file on the host. `owned` ones are the tree's own and go
    /// when the last tree holding them does; others (a context file) are
    /// only read, and `sha256` is what they held when they were copied.
    Host {
        path: PathBuf,
        owned: bool,
        size: AtomicU64,
        sha256: Option<[u8; 32]>,
    },
    /// A file inside an open [`crate::context::Root`], read beneath its
    /// handle as the build's caller.
    InContext {
        root: crate::context::Root,
        rel: PathBuf,
        size: AtomicU64,
        sha256: [u8; 32],
    },
    /// A run of bytes inside a spooled layer tar.
    Slice {
        spool: Arc<Spool>,
        offset: u64,
        len: u64,
    },
}

impl Drop for BodyData {
    fn drop(&mut self) {
        if let BodyData::Host {
            path, owned: true, ..
        } = self
        {
            remove_body(path);
        }
    }
}

/// Removes a body file, and its folder once that is empty (a tree that
/// still lives makes it again when it needs it).
fn remove_body(p: &Path) {
    let _ = fs::remove_file(p);
    if let Some(d) = p.parent() {
        let _ = fs::remove_dir(d);
    }
}

/// A layer tar written to the host once, whose file bodies a tree reads
/// in place.
struct Spool {
    path: PathBuf,
    /// The tree wrote it; a store's own layer file is only read.
    owned: bool,
}

impl Drop for Spool {
    fn drop(&mut self) {
        if self.owned {
            remove_body(&self.path);
        }
    }
}

impl Body {
    /// Bytes the build made itself.
    pub fn inline(bytes: Vec<u8>) -> Body {
        Body(Arc::new(BodyData::Inline(bytes)))
    }

    pub fn len(&self) -> u64 {
        match &*self.0 {
            BodyData::Inline(b) => b.len() as u64,
            BodyData::Host { size, .. } | BodyData::InContext { size, .. } => {
                size.load(Ordering::Relaxed)
            }
            BodyData::Slice { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes themselves when they are held in memory.
    pub fn as_inline(&self) -> Option<&[u8]> {
        match &*self.0 {
            BodyData::Inline(b) => Some(b),
            _ => None,
        }
    }

    /// A context file bound to its open [`crate::context::Root`].
    pub fn in_context(&self) -> Option<(&crate::context::Root, &Path, [u8; 32])> {
        match &*self.0 {
            BodyData::InContext {
                root, rel, sha256, ..
            } => Some((root, rel, *sha256)),
            _ => None,
        }
    }

    /// A host file holding exactly these bytes and nothing else, with the
    /// sha256 it held when it was copied if it is not the tree's own (a
    /// file of the build context): the layer writer checks it.
    pub fn host_file(&self) -> Option<(&Path, Option<[u8; 32]>)> {
        match &*self.0 {
            BodyData::Host { path, sha256, .. } => Some((path, *sha256)),
            _ => None,
        }
    }

    /// Reads the bytes.
    pub fn open(&self) -> io::Result<Box<dyn Read + Send>> {
        Ok(match &*self.0 {
            BodyData::Inline(b) => Box::new(io::Cursor::new(b.clone())),
            BodyData::Host {
                path, owned: true, ..
            } => Box::new(fs::File::open(path)?),
            BodyData::InContext { root, rel, .. } => {
                let f = root.open_file(rel)?;
                if !f.metadata()?.is_file() {
                    return Err(io::Error::other(format!(
                        "{} is no longer a file",
                        rel.display()
                    )));
                }
                Box::new(f)
            }
            // A file the tree does not own (a context file): by its real
            // path with no link followed on the way, a regular file only.
            BodyData::Host { path, .. } => {
                let f = crate::context::open_real(path)?;
                if !f.metadata()?.is_file() {
                    return Err(io::Error::other(format!(
                        "{} is no longer a file",
                        path.display()
                    )));
                }
                Box::new(f)
            }
            BodyData::Slice { spool, offset, len } => {
                let mut f = fs::File::open(&spool.path)?;
                f.seek(SeekFrom::Start(*offset))?;
                Box::new(f.take(*len))
            }
        })
    }

    /// The sha256 of the bytes, read now unless known.
    pub fn sha256(&self) -> io::Result<[u8; 32]> {
        match &*self.0 {
            BodyData::Host {
                sha256: Some(s), ..
            }
            | BodyData::InContext { sha256: s, .. } => return Ok(*s),
            _ => {}
        }
        let mut r = self.open()?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(h.finalize().into())
    }
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &*self.0 {
            BodyData::Inline(b) => write!(f, "Body(inline, {} bytes)", b.len()),
            BodyData::Host { path, .. } => write!(f, "Body({})", path.display()),
            BodyData::InContext { root, rel, .. } => {
                write!(f, "Body({}/{})", root.path().display(), rel.display())
            }
            BodyData::Slice { offset, len, .. } => write!(f, "Body(slice {offset}+{len})"),
        }
    }
}

enum Node {
    Dir(BTreeMap<String, Ino>),
    File(Body),
    Symlink(String),
    /// A device, fifo or socket: `fmt` is its S_IF* bits.
    Special {
        fmt: u32,
        rdev: u64,
    },
}

struct Inode {
    node: Node,
    perm: u32,
    uid: u32,
    gid: u32,
    /// Nanoseconds since 1970, wide enough for any time a tar or a stat
    /// gives (a second count past 2262 is past what 64 bits of
    /// nanoseconds hold).
    atime: i128,
    mtime: i128,
    /// Bumped on every change, so a hash kept for the file is known stale.
    ctime: i64,
    xattrs: BTreeMap<String, Vec<u8>>,
    nlink: u64,
}

impl Inode {
    fn new(node: Node, perm: u32) -> Inode {
        let now = now_ns();
        Inode {
            node,
            perm,
            uid: 0,
            gid: 0,
            atime: now.into(),
            mtime: now.into(),
            ctime: now,
            xattrs: BTreeMap::new(),
            nlink: 1,
        }
    }

    fn fmt(&self) -> u32 {
        match &self.node {
            Node::Dir(_) => sys::S_IFDIR,
            Node::File(_) => sys::S_IFREG,
            Node::Symlink(_) => sys::S_IFLNK,
            Node::Special { fmt, .. } => *fmt,
        }
    }
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

struct State {
    inodes: Vec<Option<Inode>>,
    free: Vec<Ino>,
    changes: i64,
}

struct Shared {
    handle: String,
    id: u64,
    /// Where the tree's own file bodies go, made on first use: a random
    /// name under the build's work folder, made exclusively and private.
    bodies: PathBuf,
    /// The body folder was made by this tree (later it may be made again
    /// after its last body went; the first time, an entry already at its
    /// name fails the tree's writes).
    bodies_made: std::sync::atomic::AtomicBool,
    next_body: AtomicU64,
    state: Mutex<State>,
    /// Bodies written out for [`Tree::body_file`], kept while the tree is.
    spilled: Mutex<Vec<Body>>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.handle);
        // The bodies go first; one another tree still shares keeps the
        // folder (it is left empty when that goes).
        self.state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .inodes
            .clear();
        self.spilled
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let _ = fs::remove_dir(&self.bodies);
    }
}

fn registry() -> &'static Mutex<HashMap<String, Weak<Shared>>> {
    static R: OnceLock<Mutex<HashMap<String, Weak<Shared>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// A file tree held as a manifest (see the module text). Clones share it.
#[derive(Clone)]
pub struct Tree {
    s: Arc<Shared>,
}

impl std::fmt::Debug for Tree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tree({})", self.s.id)
    }
}

/// One entry of a tree as [`Tree::entries`] lists it.
#[derive(Debug, Clone)]
pub struct TreeEntry {
    /// Relative to the root, no leading `/`; empty for the root itself.
    pub path: String,
    pub kind: TreeKind,
    /// Permission bits plus setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Nanoseconds since the epoch.
    pub mtime: i128,
    pub atime: i128,
    pub xattrs: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub enum TreeKind {
    Dir,
    File(Body),
    Symlink {
        target: String,
    },
    /// Another path of a file listed earlier.
    Hardlink {
        target: String,
    },
    Char {
        major: u32,
        minor: u32,
    },
    Block {
        major: u32,
        minor: u32,
    },
    Fifo,
    Socket,
}

static NEXT_TREE: AtomicU64 = AtomicU64::new(1);

impl Tree {
    /// An empty tree whose root is a folder 0755 owned by root, with its
    /// own file bodies kept in a new folder under `work`.
    pub fn new(work: &Path) -> Tree {
        let id = NEXT_TREE.fetch_add(1, Ordering::Relaxed);
        // The pid and a time keep handles of different processes apart in
        // error texts; the registry is per process anyway.
        let handle = format!(
            "{HANDLE_MARK}kiri-tree-{}-{id}-{:x}",
            std::process::id(),
            now_ns() as u64 & 0xffff_ffff
        );
        let bodies = work.join(format!(
            "kiri-forge-bodies-{}",
            crate::private::random_hex(16)
        ));
        let root = Inode::new(Node::Dir(BTreeMap::new()), 0o755);
        let s = Arc::new(Shared {
            handle: handle.clone(),
            id,
            bodies,
            bodies_made: std::sync::atomic::AtomicBool::new(false),
            next_body: AtomicU64::new(0),
            state: Mutex::new(State {
                inodes: vec![Some(root)],
                free: Vec::new(),
                changes: 0,
            }),
            spilled: Mutex::new(Vec::new()),
        });
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(handle, Arc::downgrade(&s));
        Tree { s }
    }

    /// The handle to give the file actions as a root. It names nothing on
    /// the host.
    pub fn path(&self) -> &Path {
        Path::new(&self.s.handle)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.s.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every entry, the root first, then depth first in bytewise name
    /// order (the order of a layer tar). The second and later paths of a
    /// file with several links are hardlinks to the first.
    pub fn entries(&self) -> Vec<TreeEntry> {
        let st = self.lock();
        let mut out = Vec::new();
        let mut first: HashMap<Ino, String> = HashMap::new();
        list(&st, ROOT, String::new(), &mut first, &mut out);
        out
    }

    /// The entry at `rel` (relative, `/`-separated), not following a
    /// symlink there; symlinks on the way are followed inside the tree.
    pub fn lookup(&self, rel: &str) -> Option<TreeEntry> {
        let st = self.lock();
        let ino = resolve(&st, rel, false).ok()?;
        let mut first = HashMap::new();
        let mut out = Vec::new();
        let i = st.inodes[ino].as_ref()?;
        let kind = kind_of(i, &mut first, ino, rel);
        out.push(entry(rel.trim_matches('/').to_string(), i, kind));
        out.pop()
    }

    /// Sets the mtime of the folder at `rel`, if there is one there (not
    /// through a symlink at the end). False when there is none.
    pub fn set_folder_mtime(&self, rel: &str, mtime_ns: i64) -> bool {
        let mut st = self.lock();
        let Ok(ino) = resolve(&st, rel, false) else {
            return false;
        };
        match st.inodes[ino].as_mut() {
            Some(i) if matches!(i.node, Node::Dir(_)) => {
                i.mtime = i128::from(mtime_ns);
                true
            }
            _ => false,
        }
    }

    /// Applies one layer tar on top of the tree: `.wh.<name>` removes a
    /// name, `.wh..wh..opq` empties its folder, anything else replaces what
    /// is there (a folder over a folder keeps what the folder holds). The
    /// tar is spooled into the tree's body folder once and file bodies are
    /// read from it in place.
    pub fn apply_layer(
        &self,
        fill: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), Error> {
        let (path, file) = self
            .new_body_file()
            .map_err(|e| Error::io("create", &self.s.bodies.to_string_lossy(), &e))?;
        let spool = Arc::new(Spool { path, owned: true });
        let sp = spool.path.to_string_lossy().into_owned();
        // One pass: the stream is written to the spool while a second
        // thread reads its headers from the same chunks; bodies are never
        // read back here.
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(16);
        let (parsed, written) = std::thread::scope(|sc| {
            let parser = match std::thread::Builder::new()
                .name("kiri-layer-headers".into())
                .spawn_scoped(sc, move || {
                    read_headers(Chunks {
                        rx,
                        cur: Vec::new(),
                        at: 0,
                        pos: 0,
                    })
                }) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        Err(Error::msg(format!(
                            "layer tar: could not start its reader: {e}"
                        ))),
                        Ok(()),
                    );
                }
            };
            let mut tee = Tee {
                f: io::BufWriter::with_capacity(256 << 10, file),
                tx: Some(tx),
                buf: Vec::with_capacity(TEE_CHUNK),
            };
            let written = fill(&mut tee).and_then(|()| tee.finish());
            drop(tee);
            (
                parser
                    .join()
                    .unwrap_or_else(|_| Err(Error::msg("layer tar: reader failed"))),
                written,
            )
        });
        // A malformed tar is the better error: the writer only saw the
        // reader stop.
        let entries = parsed?;
        written.map_err(|e| Error::io("write", &sp, &e))?;
        self.apply_parsed(&entries, &spool)
    }

    /// Applies a layer whose uncompressed tar is already a file on the host
    /// (a store's own blob), reading only its headers: file bodies are read
    /// from that file in place when someone asks for them, so the file
    /// must stay as it is while the tree lives.
    pub fn apply_layer_file(&self, tar: &Path) -> Result<(), Error> {
        let sp = tar.to_string_lossy().into_owned();
        let f = fs::File::open(tar).map_err(|e| Error::io("open", &sp, &e))?;
        let key = FileKey::of(&f.metadata().map_err(|e| Error::io("stat", &sp, &e))?);
        let entries = match memo().get(tar, &key) {
            Some(e) => e,
            None => {
                let mut t = crate::timing::span("view-headers");
                #[cfg(test)]
                {
                    *HEADER_READS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(tar.to_path_buf())
                        .or_default() += 1;
                }
                let entries = Arc::new(read_layer_headers(f, &sp)?);
                t.items(entries.len() as u64);
                memo().put(tar, key, entries.clone());
                entries
            }
        };
        let _t = crate::timing::span("view-apply");
        self.apply_parsed(
            &entries,
            &Arc::new(Spool {
                path: tar.to_path_buf(),
                owned: false,
            }),
        )
    }

    fn apply_parsed(
        &self,
        entries: &[(tarfmt::Header, Option<(u64, u64)>)],
        spool: &Arc<Spool>,
    ) -> Result<(), Error> {
        let mut dir_times: Vec<(Ino, i128, i128)> = Vec::new();
        let mut st = self.lock();
        for (hdr, data) in entries {
            let body = data.map(|(offset, len)| {
                Body(Arc::new(BodyData::Slice {
                    spool: spool.clone(),
                    offset,
                    len,
                }))
            });
            if let Some(d) = apply_entry(&mut st, hdr, body)? {
                dir_times.push(d);
            }
        }
        // A folder's time is the one its entry gave, whatever was written
        // into it after.
        for (ino, a, m) in dir_times {
            if let Some(i) = st.inodes.get_mut(ino).and_then(Option::as_mut) {
                i.atime = a;
                i.mtime = m;
            }
        }
        Ok(())
    }

    /// A host file holding exactly `body`'s bytes, and their sha256, for a
    /// layer writer that reads files by path: the file itself when the
    /// body is one, else the bytes written once into this tree's body
    /// folder (kept as long as the tree is). The sha256 of a file the tree
    /// does not own (a context file) is the one taken when it was copied.
    pub fn body_file(&self, body: &Body) -> io::Result<(PathBuf, [u8; 32])> {
        if let Some((p, sha)) = body.host_file() {
            let sha = match sha {
                Some(s) => s,
                None => body.sha256()?,
            };
            return Ok((p.to_path_buf(), sha));
        }
        let (path, mut f) = self.new_body_file()?;
        let data = Arc::new(BodyData::Host {
            path: path.clone(),
            owned: true,
            size: AtomicU64::new(body.len()),
            sha256: None,
        });
        let kept = Body(data);
        let mut r = body.open()?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            f.write_all(&buf[..n])?;
        }
        self.s
            .spilled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(kept);
        Ok((path, h.finalize().into()))
    }

    /// The body folder, made with `mkdir` alone (mode 0700, its parent the
    /// build's work folder, which must exist): never a folder made by
    /// someone else taken over.
    fn make_bodies_dir(&self) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        match fs::DirBuilder::new().mode(0o700).create(&self.s.bodies) {
            Ok(()) => {
                self.s.bodies_made.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    && self.s.bodies_made.load(Ordering::SeqCst) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn new_body_file(&self) -> io::Result<(PathBuf, fs::File)> {
        let n = self.s.next_body.fetch_add(1, Ordering::Relaxed);
        let p = self.s.bodies.join(format!("{n}"));
        // the folder goes when its last body does; made again here
        let mut tries = 0;
        loop {
            self.make_bodies_dir()?;
            match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
                Err(e) if e.kind() == io::ErrorKind::NotFound && tries < 3 => tries += 1,
                r => return r.map(|f| (p, f)),
            }
        }
    }
}

/// The headers of a layer tar read in place, and where each body sits.
fn read_layer_headers(f: fs::File, sp: &str) -> Result<Parsed, Error> {
    let len = f.metadata().map_err(|e| Error::io("stat", sp, &e))?.len();
    let mut tr = Reader::new(Seeking { f, pos: 0 });
    let mut entries = Vec::new();
    loop {
        let hdr = match tr.next() {
            Ok(h) => h,
            Err(TarError::Eof) => break,
            Err(e) => return Err(Error::msg(format!("layer tar: {e}"))),
        };
        if hdr.typeflag == tarfmt::TYPE_XGLOBAL {
            continue;
        }
        let data = if hdr.typeflag == tarfmt::TYPE_REG && hdr.size > 0 {
            let offset = tr.inner().pos;
            let n = tr.take_rest();
            tr.inner().skip(n).map_err(|e| Error::io("seek", sp, &e))?;
            // A size from the header is never trusted past the file's end.
            if tr.inner().pos > len {
                return Err(Error::msg("layer tar: unexpected EOF"));
            }
            Some((offset, hdr.size as u64))
        } else {
            None
        };
        entries.push((hdr, data));
    }
    Ok(entries)
}

/// A file as its stat sees it: a write through any file system moves its
/// ctime, which nothing can set back, so a file with the same key is the
/// same bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl FileKey {
    fn of(m: &fs::Metadata) -> FileKey {
        use std::os::unix::fs::MetadataExt;
        FileKey {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime_ns: i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
            ctime_ns: i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
        }
    }
}

/// The headers of layer files read so far, by path and [`FileKey`]: a
/// store's layer files do not change, and every view of a stage (each
/// WORKDIR, COPY and `COPY --from` on it, in every build) reads the same
/// base layers. Bounded by the bytes it holds ([`weight`]); the oldest
/// file goes first.
struct HeaderMemo {
    files: HashMap<PathBuf, (FileKey, Arc<Parsed>, usize)>,
    order: std::collections::VecDeque<PathBuf>,
    held: usize,
}

/// The most the memo holds, by [`weight`]: some 200,000 entries of a
/// common base (about 300 bytes each). A count alone would not bound it:
/// a tar's names and PAX records can be of any length.
const MEMO_BYTES: usize = 64 << 20;

/// What a layer's parsed headers take in memory: each entry, its names and
/// its PAX records (a record with a B-tree node's share of overhead).
fn weight(parsed: &Parsed) -> usize {
    parsed
        .iter()
        .fold(std::mem::size_of::<Parsed>(), |n, (h, _)| {
            n + std::mem::size_of::<(tarfmt::Header, Option<(u64, u64)>)>()
                + h.name.capacity()
                + h.linkname.capacity()
                + h.pax
                    .iter()
                    .map(|(k, v)| k.capacity() + v.capacity() + 64)
                    .sum::<usize>()
        })
}

struct Memo(Mutex<HeaderMemo>);

fn memo() -> &'static Memo {
    static M: OnceLock<Memo> = OnceLock::new();
    M.get_or_init(|| {
        Memo(Mutex::new(HeaderMemo {
            files: HashMap::new(),
            order: Default::default(),
            held: 0,
        }))
    })
}

impl Memo {
    fn get(&self, path: &Path, key: &FileKey) -> Option<Arc<Parsed>> {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.files
            .get(path)
            .filter(|(k, ..)| k == key)
            .map(|(_, p, _)| p.clone())
    }

    fn put(&self, path: &Path, key: FileKey, parsed: Arc<Parsed>) {
        let w = weight(&parsed);
        if w > MEMO_BYTES {
            return;
        }
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((.., old)) = m.files.remove(path) {
            m.held -= old;
            m.order.retain(|p| p != path);
        }
        while m.held + w > MEMO_BYTES {
            let Some(p) = m.order.pop_front() else { break };
            if let Some((.., old)) = m.files.remove(&p) {
                m.held -= old;
            }
        }
        m.held += w;
        m.order.push_back(path.to_path_buf());
        m.files.insert(path.to_path_buf(), (key, parsed, w));
    }
}

/// How many times each layer file was read for its headers.
#[cfg(test)]
static HEADER_READS: Mutex<BTreeMap<PathBuf, u64>> = Mutex::new(BTreeMap::new());

/// How many times [`Tree::apply_layer_file`] read `tar`'s headers.
#[cfg(test)]
fn header_reads(tar: &Path) -> u64 {
    HEADER_READS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tar)
        .copied()
        .unwrap_or(0)
}

const TEE_CHUNK: usize = 256 << 10;

/// The writer a layer is streamed into: to the spool file, and in chunks
/// to the header reader.
struct Tee {
    f: io::BufWriter<fs::File>,
    tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    buf: Vec<u8>,
}

impl Tee {
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(TEE_CHUNK));
        // a reader that stopped (a malformed tar) has nothing more to read
        if let Some(tx) = &self.tx
            && tx.send(chunk).is_err()
        {
            self.tx = None;
        }
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        self.send()?;
        self.tx = None;
        self.f.flush()
    }
}

impl Write for Tee {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.f.write_all(buf)?;
        self.buf.extend_from_slice(buf);
        if self.buf.len() >= TEE_CHUNK {
            self.send()?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

/// A file read a header block at a time, stepping over bodies by seeking.
struct Seeking {
    f: fs::File,
    pos: u64,
}

impl Seeking {
    fn skip(&mut self, n: i64) -> io::Result<()> {
        self.pos = self.f.seek(SeekFrom::Current(n))?;
        Ok(())
    }
}

impl Read for Seeking {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.f.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// The chunks a [`Tee`] sends, read as one stream, with its position.
struct Chunks {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    cur: Vec<u8>,
    at: usize,
    pos: u64,
}

impl Chunks {
    fn fill(&mut self) -> bool {
        while self.at >= self.cur.len() {
            match self.rx.recv() {
                Ok(c) => {
                    self.cur = c;
                    self.at = 0;
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// Steps over `n` bytes without copying them.
    fn skip(&mut self, mut n: u64) -> io::Result<()> {
        while n > 0 {
            if !self.fill() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let k = ((self.cur.len() - self.at) as u64).min(n);
            self.at += k as usize;
            self.pos += k;
            n -= k;
        }
        Ok(())
    }
}

impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.fill() {
            return Ok(0);
        }
        let k = (self.cur.len() - self.at).min(buf.len());
        buf[..k].copy_from_slice(&self.cur[self.at..self.at + k]);
        self.at += k;
        self.pos += k as u64;
        Ok(k)
    }
}

/// Every header of a layer tar, with where a regular file's bytes are.
type Parsed = Vec<(tarfmt::Header, Option<(u64, u64)>)>;

fn read_headers(chunks: Chunks) -> Result<Parsed, Error> {
    let mut tr = Reader::new(chunks);
    let mut out = Vec::new();
    loop {
        let hdr = match tr.next() {
            Ok(h) => h,
            Err(TarError::Eof) => break,
            Err(e) => return Err(Error::msg(format!("layer tar: {e}"))),
        };
        if hdr.typeflag == tarfmt::TYPE_XGLOBAL {
            continue;
        }
        let data = if hdr.typeflag == tarfmt::TYPE_REG && hdr.size > 0 {
            let offset = tr.inner().pos;
            let n = tr.take_rest();
            tr.inner()
                .skip(n as u64)
                .map_err(|e| Error::msg(format!("layer tar: {e}")))?;
            Some((offset, hdr.size as u64))
        } else {
            None
        };
        out.push((hdr, data));
    }
    // the rest of the stream (padding after the end marker) is the writer's
    let mut c = tr.into_inner();
    while c.fill() {
        c.at = c.cur.len();
    }
    Ok(out)
}

fn entry(path: String, i: &Inode, kind: TreeKind) -> TreeEntry {
    TreeEntry {
        path,
        kind,
        mode: i.perm,
        uid: i.uid,
        gid: i.gid,
        mtime: i.mtime,
        atime: i.atime,
        xattrs: i
            .xattrs
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

fn kind_of(i: &Inode, first: &mut HashMap<Ino, String>, ino: Ino, path: &str) -> TreeKind {
    match &i.node {
        Node::Dir(_) => TreeKind::Dir,
        Node::File(b) => {
            if i.nlink > 1 {
                if let Some(f) = first.get(&ino) {
                    return TreeKind::Hardlink { target: f.clone() };
                }
                first.insert(ino, path.to_string());
            }
            TreeKind::File(b.clone())
        }
        Node::Symlink(t) => TreeKind::Symlink { target: t.clone() },
        Node::Special { fmt, rdev } => {
            let (major, minor) = (sys::major(*rdev), sys::minor(*rdev));
            match *fmt {
                sys::S_IFCHR => TreeKind::Char { major, minor },
                sys::S_IFBLK => TreeKind::Block { major, minor },
                sys::S_IFIFO => TreeKind::Fifo,
                _ => TreeKind::Socket,
            }
        }
    }
}

/// Every entry from `ino` down, depth first in name order, each folder
/// before what it holds. The folders still to list are a stack: a tree of
/// any depth is listed on any thread's stack.
fn list(
    st: &State,
    ino: Ino,
    path: String,
    first: &mut HashMap<Ino, String>,
    out: &mut Vec<TreeEntry>,
) {
    let mut todo: Vec<(Ino, String)> = vec![(ino, path)];
    while let Some((ino, path)) = todo.pop() {
        let Some(i) = st.inodes[ino].as_ref() else {
            continue;
        };
        let kind = kind_of(i, first, ino, &path);
        if let Node::Dir(children) = &i.node {
            // last first, so the first name comes off the stack next
            for (name, &c) in children.iter().rev() {
                let p = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}/{name}")
                };
                todo.push((c, p));
            }
        }
        out.push(entry(path, i, kind));
    }
}

/// What [`Tree::scoped_path`] found: the resolved path under the root,
/// or the prefix whose lstat failed, or a loop of links.
pub(crate) enum Scoped {
    Path(String),
    Err(String, i32),
    TooManyLinks,
}

// ---- the dispatch from sys.rs ----

/// The tree a path is under, and the rest of the path. Only a path that
/// starts with a live handle, followed by `/` or nothing, is a tree's.
pub(crate) fn find(p: &str) -> Option<(Tree, &str)> {
    if !p.starts_with(HANDLE_MARK) {
        return None;
    }
    let end = p.find('/').unwrap_or(p.len());
    let s = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&p[..end])
        .and_then(Weak::upgrade)?;
    Some((Tree { s }, &p[end..]))
}

/// The path under a handle that is not (or no longer) a tree's: refused,
/// never sent to the host.
pub(crate) fn is_handle(p: &str) -> bool {
    p.starts_with(HANDLE_MARK)
}

fn comps(p: &str) -> Vec<&str> {
    p.split('/').filter(|c| !c.is_empty()).collect()
}

fn inode(st: &State, ino: Ino) -> &Inode {
    st.inodes[ino].as_ref().expect("live inode")
}

fn inode_mut(st: &mut State, ino: Ino) -> &mut Inode {
    st.changes += 1;
    let c = st.changes;
    let i = st.inodes[ino].as_mut().expect("live inode");
    i.ctime = c;
    i
}

/// Walks `path` from the folders in `stack` (the root first), following
/// symlinks inside the tree as the kernel would inside a chroot. Returns
/// the folders on the way and the final inode.
fn walk(
    st: &State,
    mut stack: Vec<Ino>,
    path: &str,
    follow_last: bool,
    links: &mut u32,
) -> SysResult<(Vec<Ino>, Ino)> {
    let parts = comps(path);
    let dir_wanted = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut cur = *stack.last().unwrap_or(&ROOT);
    for (k, part) in parts.iter().enumerate() {
        let last = k + 1 == parts.len();
        let Node::Dir(children) = &inode(st, cur).node else {
            return Err(libc::ENOTDIR);
        };
        match *part {
            "." => continue,
            ".." => {
                if stack.len() > 1 {
                    stack.pop();
                }
                cur = *stack.last().unwrap_or(&ROOT);
                continue;
            }
            _ => {}
        }
        let child = *children.get(*part).ok_or(libc::ENOENT)?;
        if let Node::Symlink(target) = &inode(st, child).node
            && (!last || follow_last || dir_wanted)
        {
            *links += 1;
            if *links > MAX_LINKS {
                return Err(libc::ELOOP);
            }
            let base = if target.starts_with('/') {
                vec![ROOT]
            } else {
                stack.clone()
            };
            let (s2, t) = walk(st, base, target, true, links)?;
            stack = s2;
            cur = t;
            if matches!(inode(st, t).node, Node::Dir(_)) {
                stack.push(t);
            }
            continue;
        }
        cur = child;
        if matches!(inode(st, child).node, Node::Dir(_)) {
            stack.push(child);
        }
    }
    if dir_wanted && !matches!(inode(st, cur).node, Node::Dir(_)) {
        return Err(libc::ENOTDIR);
    }
    // the stack ends with the parent of `cur` when `cur` is not a folder
    if stack.last() == Some(&cur) {
        stack.pop();
    }
    Ok((stack, cur))
}

fn resolve(st: &State, path: &str, follow: bool) -> SysResult<Ino> {
    walk(st, vec![ROOT], path, follow, &mut 0).map(|(_, i)| i)
}

/// The folder a new name goes in, and the name.
fn parent<'p>(st: &State, path: &'p str) -> SysResult<(Ino, &'p str)> {
    let parts = comps(path);
    let Some(&name) = parts.last() else {
        return Err(libc::EEXIST);
    };
    if name == "." || name == ".." {
        return Err(libc::EEXIST);
    }
    let dir = &path[..path.rfind(name).unwrap_or(0)];
    let d = resolve(st, dir, true)?;
    if !matches!(inode(st, d).node, Node::Dir(_)) {
        return Err(libc::ENOTDIR);
    }
    Ok((d, name))
}

fn children_mut(st: &mut State, d: Ino) -> &mut BTreeMap<String, Ino> {
    match &mut inode_mut(st, d).node {
        Node::Dir(c) => c,
        _ => unreachable!("checked to be a folder"),
    }
}

fn alloc(st: &mut State, i: Inode) -> Ino {
    if let Some(n) = st.free.pop() {
        st.inodes[n] = Some(i);
        n
    } else {
        st.inodes.push(Some(i));
        st.inodes.len() - 1
    }
}

/// Drops one link to `ino`, and the inode with its last one: a folder's
/// names each lose theirs, the inodes freed last below first, as a
/// recursion would free them. The folders being freed are a stack: a tree
/// of any depth is freed on any thread's stack.
fn unref(st: &mut State, ino: Ino) {
    let mut freeing: Vec<(Ino, std::vec::IntoIter<Ino>)> = Vec::new();
    let mut next = Some(ino);
    loop {
        if let Some(ino) = next.take() {
            let i = st.inodes[ino].as_mut().expect("live inode");
            i.nlink = i.nlink.saturating_sub(1);
            if i.nlink == 0 {
                let children: Vec<Ino> = match st.inodes[ino].take() {
                    Some(Inode {
                        node: Node::Dir(children),
                        ..
                    }) => children.into_values().collect(),
                    _ => Vec::new(),
                };
                freeing.push((ino, children.into_iter()));
            }
        }
        let Some((_, children)) = freeing.last_mut() else {
            break;
        };
        match children.next() {
            Some(c) => next = Some(c),
            None => {
                let (ino, _) = freeing.pop().expect("a folder being freed");
                st.inodes[ino] = None;
                st.free.push(ino);
            }
        }
    }
}

/// Puts a new inode at a name that must be free; the folder's times change.
fn link_new(st: &mut State, path: &str, mut i: Inode) -> SysResult<Ino> {
    let (d, name) = parent(st, path)?;
    if let Node::Dir(c) = &inode(st, d).node
        && c.contains_key(name)
    {
        return Err(libc::EEXIST);
    }
    i.ctime = st.changes + 1;
    let ino = alloc(st, i);
    children_mut(st, d).insert(name.to_string(), ino);
    touch(st, d);
    Ok(ino)
}

fn touch(st: &mut State, d: Ino) {
    let now = now_ns();
    let i = inode_mut(st, d);
    i.mtime = now.into();
}

impl Tree {
    pub(crate) fn lstat(&self, p: &str) -> SysResult<Stat> {
        let st = self.lock();
        let ino = resolve(&st, p, false)?;
        Ok(self.stat_of(&st, ino))
    }

    pub(crate) fn stat(&self, p: &str) -> SysResult<Stat> {
        let st = self.lock();
        let ino = resolve(&st, p, true)?;
        Ok(self.stat_of(&st, ino))
    }

    // Field widths differ between Linux and macOS; `as _` fits each.
    #[allow(clippy::unnecessary_cast)]
    fn stat_of(&self, st: &State, ino: Ino) -> Stat {
        let i = inode(st, ino);
        // SAFETY: an all-zero stat is a valid value to be filled in.
        let mut s: libc::stat = unsafe { std::mem::zeroed() };
        s.st_mode = (i.fmt() | i.perm) as _;
        s.st_uid = i.uid;
        s.st_gid = i.gid;
        s.st_ino = (ino as u64 + 1) as _;
        s.st_dev = (self.s.id & 0x7fff_ffff) as _;
        s.st_nlink = i.nlink as _;
        s.st_size = match &i.node {
            Node::File(b) => b.len() as _,
            Node::Symlink(t) => t.len() as _,
            _ => 0,
        };
        if let Node::Special { rdev, .. } = i.node {
            s.st_rdev = rdev as _;
        }
        s.st_atime = i.atime.div_euclid(1_000_000_000) as _;
        s.st_atime_nsec = i.atime.rem_euclid(1_000_000_000) as _;
        s.st_mtime = i.mtime.div_euclid(1_000_000_000) as _;
        s.st_mtime_nsec = i.mtime.rem_euclid(1_000_000_000) as _;
        s.st_ctime = i.ctime as _;
        Stat(s)
    }

    /// `root_path` of `path` in the chroot at `root` (a folder of this
    /// tree), in one walk under one lock: each name is looked up once from
    /// the folder before it, links resolved inside the chroot (`..` stops
    /// at its top), and the names from the first missing one on taken as
    /// they are. The generic walk lstats every prefix from the top, which
    /// is quadratic in the depth here. None: `root` is not a folder here,
    /// and the caller walks the generic way.
    pub(crate) fn scoped_path(&self, root: &str, path: &str, max_links: usize) -> Option<Scoped> {
        let st = self.lock();
        let base = resolve(&st, root, true)
            .ok()
            .filter(|&b| matches!(inode(&st, b).node, Node::Dir(_)))?;
        let mut todo: Vec<String> = comps(path).into_iter().rev().map(str::to_owned).collect();
        // the names so far, and each one's inode (None: missing, or below one)
        let mut names: Vec<String> = Vec::new();
        let mut inos: Vec<Option<Ino>> = Vec::new();
        let mut links = 0usize;
        while let Some(c) = todo.pop() {
            match c.as_str() {
                "." => continue,
                ".." => {
                    names.pop();
                    inos.pop();
                    continue;
                }
                _ => {}
            }
            let Some(at) = inos.last().copied().unwrap_or(Some(base)) else {
                names.push(c);
                inos.push(None);
                continue;
            };
            let Node::Dir(children) = &inode(&st, at).node else {
                names.push(c);
                return Some(Scoped::Err(format!("/{}", names.join("/")), libc::ENOTDIR));
            };
            match children.get(&c) {
                None => {
                    names.push(c);
                    inos.push(None);
                }
                Some(&child) => {
                    if let Node::Symlink(target) = &inode(&st, child).node {
                        links += 1;
                        if links > max_links {
                            return Some(Scoped::TooManyLinks);
                        }
                        if target.starts_with('/') {
                            names.clear();
                            inos.clear();
                        }
                        todo.extend(comps(target).into_iter().rev().map(str::to_owned));
                    } else {
                        names.push(c);
                        inos.push(Some(child));
                    }
                }
            }
        }
        Some(Scoped::Path(format!("/{}", names.join("/"))))
    }

    /// `mkdir -p` of `p` in one walk: each missing folder made with
    /// `perm` exactly (no umask) and owned by root, as MkdirAllAndChown
    /// with WithOnlyNew makes them. Returns how many were made.
    pub(crate) fn mkdir_parents(&self, p: &str, perm: u32) -> SysResult<u64> {
        let mut st = self.lock();
        let mut stack = vec![ROOT];
        let mut made = 0u64;
        for c in comps(p) {
            let cur = *stack.last().unwrap_or(&ROOT);
            match c {
                "." => continue,
                ".." => {
                    if stack.len() > 1 {
                        stack.pop();
                    }
                    continue;
                }
                _ => {}
            }
            let Node::Dir(children) = &inode(&st, cur).node else {
                return Err(libc::ENOTDIR);
            };
            match children.get(c) {
                Some(_) => {
                    // as stat: a link on the way is followed
                    let (s2, ino) = walk(&st, stack.clone(), c, true, &mut 0)?;
                    if !matches!(inode(&st, ino).node, Node::Dir(_)) {
                        return Err(libc::ENOTDIR);
                    }
                    stack = s2;
                    stack.push(ino);
                }
                None => {
                    let mut i = Inode::new(Node::Dir(BTreeMap::new()), perm & 0o7777);
                    i.ctime = st.changes + 1;
                    let ino = alloc(&mut st, i);
                    children_mut(&mut st, cur).insert(c.to_string(), ino);
                    touch(&mut st, cur);
                    // the chmod and lchown that follow a mkdir
                    let _ = inode_mut(&mut st, ino);
                    stack.push(ino);
                    made += 1;
                }
            }
        }
        Ok(made)
    }

    pub(crate) fn mkdir(&self, p: &str, mode: u32) -> SysResult<()> {
        let mut st = self.lock();
        link_new(
            &mut st,
            p,
            Inode::new(Node::Dir(BTreeMap::new()), mode & 0o7777 & !UMASK),
        )
        .map(|_| ())
    }

    pub(crate) fn mknod(&self, p: &str, mode: u32, rdev: u64) -> SysResult<()> {
        let mut st = self.lock();
        let perm = mode & 0o7777 & !UMASK;
        let node = match mode & sys::S_IFMT {
            0 | sys::S_IFREG => Node::File(Body::inline(Vec::new())),
            f @ (sys::S_IFCHR | sys::S_IFBLK) => Node::Special { fmt: f, rdev },
            f @ (sys::S_IFIFO | sys::S_IFSOCK) => Node::Special { fmt: f, rdev: 0 },
            _ => return Err(libc::EINVAL),
        };
        link_new(&mut st, p, Inode::new(node, perm)).map(|_| ())
    }

    pub(crate) fn symlink(&self, target: &str, p: &str) -> SysResult<()> {
        let mut st = self.lock();
        link_new(
            &mut st,
            p,
            Inode::new(Node::Symlink(target.to_string()), 0o777),
        )
        .map(|_| ())
    }

    pub(crate) fn link(&self, old: &str, new: &str) -> SysResult<()> {
        let mut st = self.lock();
        let o = resolve(&st, old, false)?;
        if matches!(inode(&st, o).node, Node::Dir(_)) {
            return Err(libc::EPERM);
        }
        let (d, name) = parent(&st, new)?;
        if let Node::Dir(c) = &inode(&st, d).node
            && c.contains_key(name)
        {
            return Err(libc::EEXIST);
        }
        inode_mut(&mut st, o).nlink += 1;
        children_mut(&mut st, d).insert(name.to_string(), o);
        touch(&mut st, d);
        Ok(())
    }

    pub(crate) fn rename(&self, old: &str, new: &str) -> SysResult<()> {
        let mut st = self.lock();
        let (od, oname) = parent(&st, old)?;
        let o = match &inode(&st, od).node {
            Node::Dir(c) => *c.get(oname).ok_or(libc::ENOENT)?,
            _ => return Err(libc::ENOTDIR),
        };
        let (nd, nname) = parent(&st, new)?;
        let existing = match &inode(&st, nd).node {
            Node::Dir(c) => c.get(nname).copied(),
            _ => return Err(libc::ENOTDIR),
        };
        if existing == Some(o) {
            return Ok(());
        }
        let o_dir = matches!(inode(&st, o).node, Node::Dir(_));
        if let Some(e) = existing {
            match (&inode(&st, e).node, o_dir) {
                (Node::Dir(c), true) if !c.is_empty() => return Err(libc::ENOTEMPTY),
                (Node::Dir(_), false) => return Err(libc::EISDIR),
                (_, true) if !matches!(inode(&st, e).node, Node::Dir(_)) => {
                    return Err(libc::ENOTDIR);
                }
                _ => {}
            }
        }
        children_mut(&mut st, od).remove(oname);
        if let Some(e) = children_mut(&mut st, nd).insert(nname.to_string(), o) {
            unref(&mut st, e);
        }
        touch(&mut st, od);
        touch(&mut st, nd);
        Ok(())
    }

    fn remove_name(&self, p: &str, dir: bool) -> SysResult<()> {
        let mut st = self.lock();
        let (d, name) =
            parent(&st, p).map_err(|e| if e == libc::EEXIST { libc::EBUSY } else { e })?;
        let c = match &inode(&st, d).node {
            Node::Dir(c) => *c.get(name).ok_or(libc::ENOENT)?,
            _ => return Err(libc::ENOTDIR),
        };
        match (&inode(&st, c).node, dir) {
            (Node::Dir(_), false) => return Err(libc::EISDIR),
            (Node::Dir(ch), true) if !ch.is_empty() => return Err(libc::ENOTEMPTY),
            (Node::Dir(_), true) => {}
            (_, true) => return Err(libc::ENOTDIR),
            _ => {}
        }
        children_mut(&mut st, d).remove(name);
        unref(&mut st, c);
        touch(&mut st, d);
        Ok(())
    }

    pub(crate) fn unlink(&self, p: &str) -> SysResult<()> {
        self.remove_name(p, false)
    }

    pub(crate) fn rmdir(&self, p: &str) -> SysResult<()> {
        self.remove_name(p, true)
    }

    fn with_inode<T>(
        &self,
        p: &str,
        follow: bool,
        f: impl FnOnce(&mut Inode) -> SysResult<T>,
    ) -> SysResult<T> {
        let mut st = self.lock();
        let ino = resolve(&st, p, follow)?;
        f(inode_mut(&mut st, ino))
    }

    pub(crate) fn chmod(&self, p: &str, mode: u32) -> SysResult<()> {
        self.with_inode(p, true, |i| {
            i.perm = mode & 0o7777;
            Ok(())
        })
    }

    pub(crate) fn lchown(&self, p: &str, uid: u32, gid: u32) -> SysResult<()> {
        self.with_inode(p, false, |i| {
            // as chown(2) for the ids that are not -1
            if uid != u32::MAX {
                i.uid = uid;
            }
            if gid != u32::MAX {
                i.gid = gid;
            }
            Ok(())
        })
    }

    pub(crate) fn utimes(
        &self,
        p: &str,
        atime: libc::timespec,
        mtime: libc::timespec,
        follow: bool,
    ) -> SysResult<()> {
        let ns = |t: libc::timespec| i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
        self.with_inode(p, follow, |i| {
            i.atime = ns(atime);
            i.mtime = ns(mtime);
            Ok(())
        })
    }

    pub(crate) fn readlink(&self, p: &str) -> SysResult<String> {
        let st = self.lock();
        let ino = resolve(&st, p, false)?;
        match &inode(&st, ino).node {
            Node::Symlink(t) => Ok(t.clone()),
            _ => Err(libc::EINVAL),
        }
    }

    pub(crate) fn read_dir(&self, p: &str) -> SysResult<Vec<String>> {
        let st = self.lock();
        let ino = resolve(&st, p, true)?;
        match &inode(&st, ino).node {
            Node::Dir(c) => Ok(c.keys().cloned().collect()),
            _ => Err(libc::ENOTDIR),
        }
    }

    pub(crate) fn listxattr(&self, p: &str) -> SysResult<Vec<String>> {
        let st = self.lock();
        let ino = resolve(&st, p, false)?;
        Ok(inode(&st, ino).xattrs.keys().cloned().collect())
    }

    pub(crate) fn getxattr(&self, p: &str, name: &str) -> SysResult<Vec<u8>> {
        let st = self.lock();
        let ino = resolve(&st, p, false)?;
        inode(&st, ino).xattrs.get(name).cloned().ok_or(ENOATTR)
    }

    pub(crate) fn setxattr(&self, p: &str, name: &str, value: &[u8]) -> SysResult<()> {
        self.with_inode(p, false, |i| {
            i.xattrs.insert(name.to_string(), value.to_vec());
            Ok(())
        })
    }

    /// Opens a file to read, following a symlink. A folder or special file
    /// reads as empty (the callers check the type from the stat).
    pub(crate) fn open(&self, p: &str) -> SysResult<(Stat, Box<dyn Read + Send>)> {
        let st = self.lock();
        let ino = resolve(&st, p, true)?;
        let s = self.stat_of(&st, ino);
        let r: Box<dyn Read + Send> = match &inode(&st, ino).node {
            Node::File(b) => b
                .open()
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?,
            _ => Box::new(io::empty()),
        };
        Ok((s, r))
    }

    /// The bytes of the regular file at `rel` (relative to the root),
    /// symlinks followed inside the tree only: a URL context's Dockerfile.
    pub fn read_file(&self, rel: &str) -> io::Result<Vec<u8>> {
        self.read_file_max(rel, u64::MAX)
    }

    /// [`Tree::read_file`], no more than `max` bytes of it.
    pub fn read_file_max(&self, rel: &str, max: u64) -> io::Result<Vec<u8>> {
        let b = self
            .body(&format!("/{}", rel.trim_start_matches('/')))
            .map_err(io::Error::from_raw_os_error)?;
        let mut out = Vec::new();
        b.open()?.take(max).read_to_end(&mut out)?;
        Ok(out)
    }

    /// The body of the file at `p`, following a symlink.
    pub(crate) fn body(&self, p: &str) -> SysResult<Body> {
        let st = self.lock();
        let ino = resolve(&st, p, true)?;
        match &inode(&st, ino).node {
            Node::File(b) => Ok(b.clone()),
            Node::Dir(_) => Err(libc::EISDIR),
            _ => Err(libc::EINVAL),
        }
    }

    /// open(2) with O_CREAT|O_WRONLY|O_TRUNC (and O_EXCL when `excl`): the
    /// file at `p` gets `body`, made with `mode` if it is new. A symlink at
    /// `p` is followed.
    pub(crate) fn put_body(&self, p: &str, mode: u32, excl: bool, body: Body) -> SysResult<()> {
        let mut st = self.lock();
        match resolve(&st, p, !excl) {
            Ok(_) if excl => Err(libc::EEXIST),
            Ok(ino) => match &mut inode_mut(&mut st, ino).node {
                Node::File(b) => {
                    *b = body;
                    Ok(())
                }
                Node::Dir(_) => Err(libc::EISDIR),
                // a device or fifo would be opened; the copy rules never
                // write to one (they remove it first)
                _ => Err(libc::EPERM),
            },
            Err(libc::ENOENT) => {
                // a dangling symlink at `p` makes its target
                let target = match resolve(&st, p, false) {
                    Ok(l) => match &inode(&st, l).node {
                        Node::Symlink(t) => Some(t.clone()),
                        _ => None,
                    },
                    Err(_) => None,
                };
                let at = match target {
                    Some(t) if t.starts_with('/') => t,
                    Some(t) => format!("{}/{t}", &p[..p.rfind('/').unwrap_or(0)]),
                    None => p.to_string(),
                };
                link_new(
                    &mut st,
                    &at,
                    Inode::new(Node::File(body), mode & 0o7777 & !UMASK),
                )
                .map(|_| ())
            }
            Err(e) => Err(e),
        }
    }

    /// A writer for a new body of the file at `p` (see [`Self::put_body`]).
    pub(crate) fn create(&self, p: &str, mode: u32, excl: bool) -> io::Result<Box<dyn Write>> {
        let (path, f) = self.new_body_file()?;
        let size = AtomicU64::new(0);
        let data = Arc::new(BodyData::Host {
            path,
            owned: true,
            size,
            sha256: None,
        });
        self.put_body(p, mode, excl, Body(data.clone()))
            .map_err(io::Error::from_raw_os_error)?;
        Ok(Box::new(BodyWriter { f, data }))
    }

    /// The file at `p` takes the bytes of the host file `src` as they are
    /// now, read once from `f` (opened as the copy reads it): `each` sees every chunk (for a hash of the copy),
    /// and the tree keeps the file's sha256, which the layer writer checks.
    pub(crate) fn put_host_file(
        &self,
        p: &str,
        src: &str,
        ctx: Option<(crate::context::Root, PathBuf)>,
        mut f: Box<dyn Read + Send>,
        mode: u32,
        each: &mut dyn FnMut(&[u8]),
    ) -> Result<(), sys::CopyFail> {
        let fail = |op, on_source| move |err| sys::CopyFail { op, on_source, err };
        let mut h = Sha256::new();
        let mut n = 0u64;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let k = f.read(&mut buf).map_err(fail("read", true))?;
            if k == 0 {
                break;
            }
            h.update(&buf[..k]);
            each(&buf[..k]);
            n += k as u64;
        }
        let sha: [u8; 32] = h.finalize().into();
        let data = match ctx {
            Some((root, rel)) => BodyData::InContext {
                root,
                rel,
                size: AtomicU64::new(n),
                sha256: sha,
            },
            None => BodyData::Host {
                path: PathBuf::from(src),
                owned: false,
                size: AtomicU64::new(n),
                sha256: Some(sha),
            },
        };
        self.put_body(p, mode, false, Body(Arc::new(data)))
            .map_err(|e| fail("open", false)(io::Error::from_raw_os_error(e)))
    }

    /// The file at `p` takes the host file `src` by path, unread: an index
    /// vouches by its stat that it holds `size` bytes with this sha256,
    /// which the layer writer checks when it reads them.
    pub(crate) fn put_vouched_file(
        &self,
        p: &str,
        src: &str,
        ctx: Option<(crate::context::Root, PathBuf)>,
        size: u64,
        sha256: [u8; 32],
    ) -> SysResult<()> {
        let data = match ctx {
            Some((root, rel)) => BodyData::InContext {
                root,
                rel,
                size: AtomicU64::new(size),
                sha256,
            },
            None => BodyData::Host {
                path: PathBuf::from(src),
                owned: false,
                size: AtomicU64::new(size),
                sha256: Some(sha256),
            },
        };
        self.put_body(p, 0o666, false, Body(Arc::new(data)))
    }
}

struct BodyWriter {
    f: fs::File,
    data: Arc<BodyData>,
}

impl Write for BodyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.f.write(buf)?;
        if let BodyData::Host { size, .. } = &*self.data {
            size.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

// ---- layer entries ----

/// One tar entry applied to the tree. Returns a folder's inode and times,
/// to be set again once everything is written.
fn apply_entry(
    st: &mut State,
    hdr: &tarfmt::Header,
    body: Option<Body>,
) -> Result<Option<(Ino, i128, i128)>, Error> {
    let name = super::gopath::clean(&format!("/{}", hdr.name));
    if name.split('/').any(|c| c == "..") {
        return Err(Error::msg(format!(
            "layer path leaves the root: {}",
            hdr.name
        )));
    }
    let bad = |e: i32| Error::path("layer", &hdr.name, e);
    let mtime = hdr.mtime;
    let atime = hdr.atime.unwrap_or(mtime);
    let parts = comps(&name);
    let Some(&base) = parts.last() else {
        // the root's own entry
        let r = inode_mut(st, ROOT);
        set_meta(r, hdr, mtime, atime);
        return Ok(Some((ROOT, atime, mtime)));
    };
    // Missing parents are made as a whole unpack makes them.
    let mut d = ROOT;
    for part in &parts[..parts.len() - 1] {
        let next = match &inode(st, d).node {
            Node::Dir(c) => c.get(*part).copied(),
            _ => None,
        };
        d = match next {
            Some(n) if matches!(inode(st, n).node, Node::Dir(_)) => n,
            other => {
                if let Some(o) = other {
                    children_mut(st, d).remove(*part);
                    unref(st, o);
                }
                let n = alloc(st, Inode::new(Node::Dir(BTreeMap::new()), 0o755));
                children_mut(st, d).insert(part.to_string(), n);
                n
            }
        };
    }
    if base == ".wh..wh..opq" {
        let old = std::mem::take(children_mut(st, d));
        for c in old.into_values() {
            unref(st, c);
        }
        return Ok(None);
    }
    if let Some(gone) = base.strip_prefix(".wh.") {
        if let Some(c) = children_mut(st, d).remove(gone) {
            unref(st, c);
        }
        return Ok(None);
    }
    let existing = match &inode(st, d).node {
        Node::Dir(c) => c.get(base).copied(),
        _ => None,
    };
    if hdr.typeflag == tarfmt::TYPE_DIR
        && let Some(e) = existing
        && matches!(inode(st, e).node, Node::Dir(_))
    {
        set_meta(inode_mut(st, e), hdr, mtime, atime);
        return Ok(Some((e, atime, mtime)));
    }
    if let Some(e) = existing {
        children_mut(st, d).remove(base);
        unref(st, e);
    }
    let node = match hdr.typeflag {
        tarfmt::TYPE_DIR => Node::Dir(BTreeMap::new()),
        tarfmt::TYPE_REG => Node::File(body.unwrap_or_else(|| Body::inline(Vec::new()))),
        tarfmt::TYPE_SYMLINK => Node::Symlink(hdr.linkname.clone()),
        tarfmt::TYPE_CHAR => Node::Special {
            fmt: sys::S_IFCHR,
            rdev: sys::makedev(hdr.devmajor as u32, hdr.devminor as u32),
        },
        tarfmt::TYPE_BLOCK => Node::Special {
            fmt: sys::S_IFBLK,
            rdev: sys::makedev(hdr.devmajor as u32, hdr.devminor as u32),
        },
        tarfmt::TYPE_FIFO => Node::Special {
            fmt: sys::S_IFIFO,
            rdev: 0,
        },
        tarfmt::TYPE_LINK => {
            let target = resolve(st, &hdr.linkname, false).map_err(bad)?;
            if matches!(inode(st, target).node, Node::Dir(_)) {
                return Err(bad(libc::EPERM));
            }
            inode_mut(st, target).nlink += 1;
            children_mut(st, d).insert(base.to_string(), target);
            return Ok(None);
        }
        t => return Err(Error::msg(format!("layer tar: unhandled header type {t}"))),
    };
    let is_dir = matches!(node, Node::Dir(_));
    let mut i = Inode::new(node, 0);
    set_meta(&mut i, hdr, mtime, atime);
    let ino = alloc(st, i);
    children_mut(st, d).insert(base.to_string(), ino);
    Ok(is_dir.then_some((ino, atime, mtime)))
}

fn set_meta(i: &mut Inode, hdr: &tarfmt::Header, mtime: i128, atime: i128) {
    i.perm = (hdr.mode & 0o7777) as u32;
    i.uid = hdr.uid as u32;
    i.gid = hdr.gid as u32;
    i.mtime = mtime;
    i.atime = atime;
    i.xattrs = hdr
        .pax
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("SCHILY.xattr.")
                .map(|x| (x.to_string(), v.clone()))
        })
        .collect();
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::super::{self as copy, CopyAction, MkfileAction};
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new(tag: &str) -> Temp {
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "kiri-tree-test-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Temp(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mkfile(t: &Tree, path: &str, data: &[u8]) {
        copy::mkfile(
            t.path(),
            &MkfileAction {
                path: path.into(),
                mode: 0o644,
                data: data.to_vec(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    }

    fn cp(src: &Path, dest: &Tree, s: &str, d: &str) -> Result<(), copy::Error> {
        let a = CopyAction {
            src: s.into(),
            dest: d.into(),
            create_dest_path: true,
            allow_wildcard: true,
            mode: None,
            ..Default::default()
        };
        copy::copy(src, dest.path(), &a, None, None)
    }

    fn paths(t: &Tree) -> Vec<String> {
        t.entries().into_iter().map(|e| e.path).collect()
    }

    fn layer_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, body) in files {
            let mut h = tar::Header::new_ustar();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(1_700_000_000);
            b.append_data(&mut h, name, *body).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn body_of(t: &Tree, rel: &str) -> Vec<u8> {
        let Some(TreeEntry {
            kind: TreeKind::File(b),
            ..
        }) = t.lookup(rel)
        else {
            panic!("no {rel}")
        };
        let mut out = Vec::new();
        b.open().unwrap().read_to_end(&mut out).unwrap();
        out
    }

    /// A store's layer file is read for its headers once, not once per
    /// view: every view of a stage on a large base read all its headers
    /// again (19,000 entries of a Go base, 60 ms a view). A file that
    /// changed is read again.
    /// The header memo is bounded by what the headers take, not by their
    /// count: one entry with a huge PAX record is never kept, and what is
    /// kept stays within [`MEMO_BYTES`].
    #[test]
    fn the_header_memo_is_bounded_by_the_bytes_of_its_headers() {
        let key = FileKey {
            dev: 1,
            ino: 1,
            size: 1,
            mtime_ns: 0,
            ctime_ns: 0,
        };
        let mut big = tarfmt::Header {
            name: "f".into(),
            ..Default::default()
        };
        big.pax
            .insert("SCHILY.xattr.user.x".into(), vec![0u8; MEMO_BYTES]);
        let at = Path::new("/memo-bound-test/big");
        memo().put(at, key.clone(), Arc::new(vec![(big, None)]));
        assert!(
            memo().get(at, &key).is_none(),
            "headers over the bound were kept"
        );
        let small = Arc::new(vec![(
            tarfmt::Header {
                name: "f".into(),
                ..Default::default()
            },
            None,
        )]);
        let at = Path::new("/memo-bound-test/small");
        memo().put(at, key.clone(), small);
        assert!(memo().get(at, &key).is_some());
        assert!(memo().0.lock().unwrap().held <= MEMO_BYTES);
    }

    /// The folder a tree keeps its file bodies in: under the work folder
    /// given, a random name (two trees, two names; no process id), mode
    /// 0700, made with mkdir alone (a work folder that is missing is not
    /// made, nothing is made outside it).
    #[test]
    fn a_tree_keeps_its_bodies_in_a_private_random_folder_of_the_work_folder() {
        use std::os::unix::fs::PermissionsExt as _;
        let w = Temp::new("bodies");
        let (a, b) = (Tree::new(&w.0), Tree::new(&w.0));
        mkfile(&a, "/f", b"x");
        mkfile(&b, "/f", b"y");
        let mut made: Vec<PathBuf> = fs::read_dir(&w.0)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        made.sort();
        assert_eq!(made.len(), 2, "{made:?}");
        assert_ne!(made[0], made[1]);
        for d in &made {
            let name = d.file_name().unwrap().to_string_lossy().into_owned();
            let tail = name
                .strip_prefix("kiri-forge-bodies-")
                .unwrap_or_else(|| panic!("{name}"));
            assert!(
                tail.len() >= 32 && tail.bytes().all(|c| c.is_ascii_hexdigit()),
                "{name}"
            );
            assert_eq!(
                fs::metadata(d).unwrap().permissions().mode() & 0o777,
                0o700,
                "{name}"
            );
        }
        let gone = w.0.join("missing");
        let c = Tree::new(&gone);
        assert!(
            copy::mkfile(
                c.path(),
                &MkfileAction {
                    path: "/f".into(),
                    mode: 0o644,
                    data: b"z".to_vec(),
                    ..Default::default()
                },
                None
            )
            .is_err()
        );
        assert!(!gone.exists(), "the missing work folder was made");
    }

    #[test]
    fn a_layer_file_is_read_for_its_headers_once_while_it_is_unchanged() {
        let w = Temp::new("memo");
        let f = w.0.join("layer.tar");
        fs::write(&f, layer_tar(&[("a", b"one"), ("b", b"two")])).unwrap();
        for _ in 0..3 {
            let t = Tree::new(&w.0);
            t.apply_layer_file(&f).unwrap();
            assert_eq!(body_of(&t, "a"), b"one");
            assert_eq!(body_of(&t, "b"), b"two");
        }
        assert_eq!(header_reads(&f), 1);
        // Changed in place (a damaged file, a test): read again. The key is
        // what stat shows: a rewrite of the same size in the same tick of
        // the kernel's coarse clock is not visible to it, so the test
        // rewrites until its ctime moves, as any later write would.
        use std::os::unix::fs::MetadataExt as _;
        let before = fs::metadata(&f).unwrap();
        for _ in 0..200 {
            fs::write(&f, layer_tar(&[("a", b"ONE"), ("c", b"three")])).unwrap();
            let now = fs::metadata(&f).unwrap();
            if (now.ctime(), now.ctime_nsec(), now.size())
                != (before.ctime(), before.ctime_nsec(), before.size())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let t = Tree::new(&w.0);
        t.apply_layer_file(&f).unwrap();
        assert_eq!(header_reads(&f), 2);
        assert_eq!(body_of(&t, "a"), b"ONE");
        assert!(t.lookup("b").is_none());
        assert_eq!(body_of(&t, "c"), b"three");
    }

    #[test]
    fn names_that_differ_only_in_case_or_normalization_are_two_entries() {
        // What a case-insensitive or normalizing disk (APFS, NTFS) would
        // fold into one file stays two, with their own bytes.
        let w = Temp::new("case");
        let src = Tree::new(&w.0);
        mkfile(&src, "/README", b"upper");
        mkfile(&src, "/readme", b"lower");
        mkfile(&src, "/caf\u{e9}", b"nfc");
        mkfile(&src, "/cafe\u{301}", b"nfd");
        mkfile(&src, "/a:b\\c*?<>|", b"odd");
        let dest = Tree::new(&w.0);
        cp(src.path(), &dest, "/", "/out/").unwrap();
        let mut got = Vec::new();
        for e in dest.entries() {
            if let TreeKind::File(b) = &e.kind {
                let mut s = String::new();
                b.open().unwrap().read_to_string(&mut s).unwrap();
                got.push((e.path, s));
            }
        }
        got.sort();
        let mut want = vec![
            ("out/README".to_string(), "upper".to_string()),
            ("out/readme".into(), "lower".into()),
            ("out/caf\u{e9}".into(), "nfc".into()),
            ("out/cafe\u{301}".into(), "nfd".into()),
            ("out/a:b\\c*?<>|".into(), "odd".into()),
        ];
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn a_path_naming_a_handle_never_reaches_that_tree() {
        let w = Temp::new("handle");
        let ctx = Temp::new("handle-ctx");
        let secret = Tree::new(&w.0);
        mkfile(&secret, "/secret", b"s");
        let handle = secret.path().to_str().unwrap().to_string();
        // a symlink in the context whose target is the handle
        std::os::unix::fs::symlink(format!("{handle}/secret"), ctx.0.join("link")).unwrap();
        fs::write(ctx.0.join("f"), b"f").unwrap();
        let dest = Tree::new(&w.0);
        // as a source path
        let e = cp(&ctx.0, &dest, &format!("{handle}/secret"), "/x").unwrap_err();
        assert!(e.to_string().contains("no such file"), "{e}");
        // through a symlink
        let a = CopyAction {
            src: "/link".into(),
            dest: "/y".into(),
            create_dest_path: true,
            follow_symlink: true,
            ..Default::default()
        };
        assert!(copy::copy(&ctx.0, dest.path(), &a, None, None).is_err());
        // as a destination: a plain name inside the destination tree
        cp(&ctx.0, &dest, "/f", &format!("{handle}/secret")).unwrap();
        assert_eq!(secret.entries().len(), 2, "the other tree is unchanged");
        assert!(
            paths(&dest).iter().any(|p| p.starts_with('\u{1}')),
            "{:?}",
            paths(&dest)
        );
        // and a handle that is no longer live is not the host either
        drop(secret);
        assert_eq!(
            sys::lstat(&format!("{handle}/secret")).unwrap_err(),
            libc::ENOENT
        );
    }

    #[test]
    fn a_host_file_copied_into_a_tree_is_kept_by_path_with_its_hash() {
        let w = Temp::new("host");
        let ctx = Temp::new("host-ctx");
        fs::write(ctx.0.join("f.txt"), b"hello").unwrap();
        let dest = Tree::new(&w.0);
        let a = CopyAction {
            src: "/f.txt".into(),
            dest: "/home/app/f.txt".into(),
            create_dest_path: true,
            mode: Some(0o640),
            ..Default::default()
        };
        copy::copy(
            &ctx.0,
            dest.path(),
            &a,
            Some(copy::User {
                uid: 1234,
                gid: 1234,
            }),
            None,
        )
        .unwrap();
        let e = dest.lookup("home/app/f.txt").unwrap();
        assert_eq!((e.mode, e.uid, e.gid), (0o640, 1234, 1234));
        let TreeKind::File(b) = e.kind else {
            panic!("{e:?}")
        };
        let (p, sha) = b.host_file().unwrap();
        assert_eq!(p, ctx.0.join("f.txt"));
        assert_eq!(sha.unwrap(), <[u8; 32]>::from(Sha256::digest(b"hello")));
        // nothing was written on the host for it
        assert!(fs::read_dir(&w.0).unwrap().next().is_none());
    }

    fn tar_entry(
        out: &mut Vec<u8>,
        name: &str,
        typ: u8,
        link: &str,
        body: &[u8],
        pax: &[(&str, &[u8])],
    ) {
        let header = |out: &mut Vec<u8>, name: &str, typ: u8, size: usize| {
            let mut b = [0u8; 512];
            b[..name.len()].copy_from_slice(name.as_bytes());
            b[100..107].copy_from_slice(b"0000644");
            b[108..115].copy_from_slice(b"0000012");
            b[116..123].copy_from_slice(b"0000013");
            b[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
            b[136..147].copy_from_slice(b"00000001750");
            b[156] = typ;
            b[157..157 + link.len()].copy_from_slice(link.as_bytes());
            b[257..263].copy_from_slice(b"ustar\0");
            b[263..265].copy_from_slice(b"00");
            b[329..336].copy_from_slice(b"0000001");
            b[337..344].copy_from_slice(b"0000003");
            b[148..156].fill(b' ');
            let sum: u32 = b.iter().map(|&c| u32::from(c)).sum();
            b[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            out.extend_from_slice(&b);
        };
        let data = |out: &mut Vec<u8>, d: &[u8]| {
            out.extend_from_slice(d);
            out.resize(out.len().div_ceil(512) * 512, 0);
        };
        if !pax.is_empty() {
            let mut p = Vec::new();
            for (k, v) in pax {
                let body = 3 + k.len() + v.len();
                let mut n = body + 1;
                while body + n.to_string().len() != n {
                    n = body + n.to_string().len();
                }
                p.extend_from_slice(format!("{n} {k}=").as_bytes());
                p.extend_from_slice(v);
                p.push(b'\n');
            }
            header(out, "pax", b'x', p.len());
            data(out, &p);
        }
        header(out, name, typ, body.len());
        data(out, body);
    }

    #[test]
    fn a_layer_tar_applies_whiteouts_links_devices_and_binary_xattrs() {
        let w = Temp::new("layer");
        let t = Tree::new(&w.0);
        let mut l1 = Vec::new();
        tar_entry(&mut l1, "d/", b'5', "", b"", &[]);
        tar_entry(&mut l1, "d/a", b'0', "", b"aaa", &[]);
        tar_entry(&mut l1, "d/b", b'0', "", b"bbb", &[]);
        tar_entry(&mut l1, "o/", b'5', "", b"", &[]);
        tar_entry(&mut l1, "o/old", b'0', "", b"x", &[]);
        tar_entry(
            &mut l1,
            "bin",
            b'0',
            "",
            b"elf",
            &[(
                "SCHILY.xattr.security.capability",
                &[1, 0, 0, 2, 0xff, 0x80, 0],
            )],
        );
        tar_entry(&mut l1, "hl", b'1', "d/a", b"", &[]);
        tar_entry(&mut l1, "dev/null", b'3', "", b"", &[]);
        tar_entry(&mut l1, "fifo", b'6', "", b"", &[]);
        l1.extend_from_slice(&[0u8; 1024]);
        t.apply_layer(&mut |o| o.write_all(&l1)).unwrap();
        let mut l2 = Vec::new();
        tar_entry(&mut l2, "d/.wh.b", b'0', "", b"", &[]);
        tar_entry(&mut l2, "o/.wh..wh..opq", b'0', "", b"", &[]);
        tar_entry(&mut l2, "o/new", b'0', "", b"n", &[]);
        tar_entry(&mut l2, "d/", b'5', "", b"", &[]);
        l2.extend_from_slice(&[0u8; 1024]);
        t.apply_layer(&mut |o| o.write_all(&l2)).unwrap();
        assert_eq!(
            paths(&t),
            [
                "", "bin", "d", "d/a", "dev", "dev/null", "fifo", "hl", "o", "o/new"
            ]
        );
        let by: HashMap<String, TreeEntry> = t
            .entries()
            .into_iter()
            .map(|e| (e.path.clone(), e))
            .collect();
        assert!(matches!(
            by["dev/null"].kind,
            TreeKind::Char { major: 1, minor: 3 }
        ));
        assert!(matches!(by["fifo"].kind, TreeKind::Fifo));
        assert!(matches!(&by["hl"].kind, TreeKind::Hardlink { target } if target == "d/a"));
        assert_eq!(
            by["bin"].xattrs,
            vec![(
                "security.capability".to_string(),
                vec![1, 0, 0, 2, 0xff, 0x80, 0]
            )]
        );
        assert_eq!(
            (
                by["d/a"].uid,
                by["d/a"].gid,
                by["d/a"].mode,
                by["d/a"].mtime
            ),
            (10, 11, 0o644, 1000 * 1_000_000_000)
        );
        let TreeKind::File(b) = &by["d/a"].kind else {
            panic!()
        };
        let mut s = String::new();
        b.open().unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "aaa");
        // read through the copy rules too: the stat is the header's
        let st = sys::lstat(&format!("{}/d/a", t.path().display())).unwrap();
        assert_eq!(
            (st.uid(), st.gid(), st.perm(), st.size(), st.nlink()),
            (10, 11, 0o644, 3, 2)
        );
    }
}
