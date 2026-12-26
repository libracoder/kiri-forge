//! The content checksum of a copy source: the digest BuildKit puts in the
//! cache key of a COPY or ADD.
//!
//! Ported from github.com/moby/buildkit cache/contenthash checksum.go,
//! path.go, filehash.go, filehash_unix.go and tarsum.go (Checksum,
//! includedPaths, checksum, scanPath, getFollowLinks, rootPath, the tarsum
//! headers), v0.33.1, Apache-2.0, Copyright The BuildKit Authors. The
//! records live in a sorted map keyed like BuildKit's radix tree (`/`
//! replaced by NUL), so the walk order and therefore the digests are the
//! same.
//!
//! The digest is computed in two steps. [`plan_checksum`] walks the tree
//! and settles which entries the selector covers, without reading any file;
//! this is where a missing source fails, as in BuildKit. [`ChecksumPlan::digest`]
//! then hashes the files. Given the [`HashCache`] a copy filled, a regular
//! file whose stat is still the one it had when copied is not read again:
//! its hash comes from the bytes the copy wrote.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use super::error::Error;
use super::gopath::{self, join, match_pattern};
use super::pattern::{MatchInfo, PatternMatcher};
use super::sys::{self, Stat, Visible};

const MAX_SYMLINKS: usize = 255;

/// Options of one selector (`contenthash.ChecksumOpts`).
#[derive(Debug, Clone, Default)]
pub struct ChecksumOpts {
    pub follow_links: bool,
    pub wildcard: bool,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub required_paths: Vec<String>,
}

/// Hashes of regular files taken while they were copied, by source path.
#[derive(Debug, Default)]
pub struct HashCache {
    files: Mutex<HashMap<String, (Vec<i64>, String)>>,
    hits: AtomicUsize,
    /// A checksum that reads a file itself keeps its digest here too, so
    /// a later build can take it by stat (`build::copyindex`).
    records: bool,
    /// Files whose digest and plain sha256 an index vouches for by stat
    /// (device, inode, size, mtime ns, ctime ns, mode): a copy into a tree
    /// takes these by path without reading them, and the layer writer
    /// checks the bytes against the sha256 when it writes them.
    vouched: Mutex<HashMap<String, Vouched>>,
}

/// The stat key, digest and plain sha256 an index vouches for.
type Vouched = ([i64; 6], String, [u8; 32]);

/// An index's stat key of `st` (see [`HashCache::vouch`]).
fn vouch_key(st: &Stat) -> [i64; 6] {
    let [dev, ino, size, ms, mn, cs, cn, mode] = st.identity();
    [dev, ino, size, crate::context::time_ns(ms, mn), crate::context::time_ns(cs, cn), mode]
}

/// One digest a [`HashCache`] holds: the source path, the stat it was
/// taken at ([`stat_times`] reads its times) and the digest.
pub type HeldHash = (String, Vec<i64>, String);

/// The mtime and ctime (ns) of a stat key, for the racy-tick rule.
pub fn stat_times(key: &[i64]) -> Option<(i64, i64)> {
    match key {
        [_, _, _, ms, mn, cs, cn, ..] => Some((crate::context::time_ns(*ms, *mn), crate::context::time_ns(*cs, *cn))),
        _ => None,
    }
}

fn stat_key(st: &Stat) -> Vec<i64> {
    let mut k = st.identity().to_vec();
    k.push(st.uid() as i64);
    k.push(st.gid() as i64);
    k
}

impl HashCache {
    pub fn new() -> HashCache {
        HashCache::default()
    }

    /// A cache that also keeps what a checksum reads itself, holding
    /// `held` already (digests kept from an earlier build, by stat).
    pub fn recording(held: impl IntoIterator<Item = HeldHash>) -> HashCache {
        let files = held.into_iter().map(|(p, k, d)| (p, (k, d))).collect();
        HashCache { files: Mutex::new(files), hits: AtomicUsize::new(0), records: true, vouched: Mutex::new(HashMap::new()) }
    }

    /// Vouches for the file at `path` while its stat is `key`: its
    /// checksum digest and the plain sha256 of its bytes.
    pub fn vouch(&self, path: String, key: [i64; 6], digest: String, sha256: [u8; 32]) {
        if let Ok(mut m) = self.vouched.lock() {
            m.insert(path, (key, digest, sha256));
        }
    }

    /// What is vouched for `path` at stat `st`.
    pub(crate) fn vouched(&self, path: &str, st: &Stat) -> Option<(String, [u8; 32])> {
        let m = self.vouched.lock().ok()?;
        let (k, d, sha) = m.get(path)?;
        (*k == vouch_key(st)).then(|| (d.clone(), *sha))
    }

    /// Every digest held.
    pub fn held(&self) -> Vec<HeldHash> {
        self.files.lock().map(|m| m.iter().map(|(p, (k, d))| (p.clone(), k.clone(), d.clone())).collect()).unwrap_or_default()
    }

    /// Number of files hashed during a copy.
    pub fn len(&self) -> usize {
        self.files.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of file digests a checksum took from here instead of reading
    /// the file again.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    pub(crate) fn insert(&self, path: &str, st: &Stat, digest: String) {
        if let Ok(mut m) = self.files.lock() {
            m.insert(path.to_string(), (stat_key(st), digest));
        }
    }

    fn get(&self, path: &str, st: &Stat) -> Option<String> {
        let m = self.files.lock().ok()?;
        let (k, d) = m.get(path)?;
        if *k != stat_key(st) {
            return None;
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(d.clone())
    }
}

/// The tarsum header BuildKit hashes before a file's bytes
/// (`NewFileHash`, `v1TarHeaderSelect`): the name is left empty, the
/// mtime is not part of it.
fn file_header(path: &str, st: &Stat, vis: Visible) -> Result<Vec<u8>, Error> {
    let mut xattrs: Vec<(String, Vec<u8>)> = Vec::new();
    let keys = vis.llistxattr(path).map_err(|e| {
        // a file the caller may not read fails as its open does, also
        // where the xattr list is refused first (macOS)
        if e == libc::EACCES
            && st.fmt() == sys::S_IFREG
            && let Err(o) = vis.open(path)
        {
            return Error::io("open", path, &o);
        }
        Error::path("llistxattr", path, e)
    })?;
    for k in keys {
        if (k == "security.capability" || (!k.starts_with("security.") && !k.starts_with("system.")))
            && let Ok(v) = vis.lgetxattr(path, &k) {
                xattrs.push((k, v));
            }
    }
    file_header_with(path, st, vis, &xattrs)
}

/// [`file_header`] from xattrs already read: a copy reads a file's xattrs
/// once and uses them for its hash and for the copy.
fn file_header_with(path: &str, st: &Stat, vis: Visible, xattrs: &[(String, Vec<u8>)]) -> Result<Vec<u8>, Error> {
    let fmt = st.fmt();
    let mut mode = st.perm() as i64;
    let (typeflag, size, link) = match fmt {
        sys::S_IFREG | sys::S_IFSOCK => (b'0', st.size(), String::new()),
        sys::S_IFDIR => (b'5', 0, String::new()),
        sys::S_IFLNK => {
            mode |= 0o777;
            let l = vis.readlink(path).map_err(|e| Error::path("readlink", path, e))?;
            (b'2', 0, l)
        }
        sys::S_IFCHR => (b'3', 0, String::new()),
        sys::S_IFBLK => (b'4', 0, String::new()),
        sys::S_IFIFO => (b'6', 0, String::new()),
        _ => (b'0', st.size(), String::new()),
    };
    // The device numbers are never filled in: setUnixOpt tests the type
    // with `Mode&S_IFLNK == 0`, and S_IFLNK shares a bit with S_IFCHR and
    // S_IFBLK, so for devices that test fails and they hash as 0, 0.
    let mut xattrs: Vec<(&str, &[u8])> = xattrs
        .iter()
        .filter(|(k, _)| k == "security.capability" || (!k.starts_with("security.") && !k.starts_with("system.")))
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    xattrs.sort();
    // The build context (and a named context folder) reaches BuildKit with
    // every owner 0:0 (its client's `resetUIDAndGID`), so whose checkout it
    // is is not in the key; a
    // stage's files keep theirs.
    let (uid, gid) = if vis.reads_context() { (0, 0) } else { (st.uid(), st.gid()) };
    let mut h = Vec::new();
    for (k, v) in [
        ("name", String::new()),
        ("mode", mode.to_string()),
        ("uid", uid.to_string()),
        ("gid", gid.to_string()),
        ("size", size.to_string()),
        ("typeflag", (typeflag as char).to_string()),
        ("linkname", link),
        ("uname", String::new()),
        ("gname", String::new()),
        ("devmajor", "0".into()),
        ("devminor", "0".into()),
    ] {
        h.extend_from_slice(k.as_bytes());
        h.extend_from_slice(v.as_bytes());
    }
    for (k, v) in xattrs {
        h.extend_from_slice(k.as_bytes());
        h.extend_from_slice(v);
    }
    Ok(h)
}

fn hex_digest(h: Sha256) -> String {
    format!("sha256:{}", crate::ports::hex(&h.finalize()))
}

/// The checksum of one file built up from the bytes a copy reads.
pub(crate) struct FileHasher {
    h: Option<Sha256>,
}

impl FileHasher {
    /// A hasher over a file's tarsum header, from xattrs already read
    /// (`None` when they could not be: then there is no cached hash).
    pub(crate) fn with_xattrs(path: &str, st: &Stat, vis: Visible, xattrs: Option<&[(String, Vec<u8>)]>) -> FileHasher {
        // a header that cannot be built (xattrs unreadable) just means no
        // cached hash; the checksum then reads the file itself
        let h = xattrs.and_then(|x| file_header_with(path, st, vis, x).ok()).map(|hdr| {
            let mut h = Sha256::new();
            h.update(&hdr);
            h
        });
        FileHasher { h }
    }

    pub(crate) fn update(&mut self, b: &[u8]) {
        if let Some(h) = &mut self.h {
            h.update(b);
        }
    }

    pub(crate) fn finish(self) -> Option<String> {
        self.h.map(hex_digest)
    }
}

// ---- records ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecType {
    File,
    Dir,
    DirHeader,
    Symlink,
}

/// A digest not computed yet: a file to hash, or a list of parts to hash.
#[derive(Debug)]
enum Expr {
    Leaf { fp: String, p: String },
    List(Vec<Part>),
}

#[derive(Debug)]
enum Part {
    Bytes(Vec<u8>),
    Digest(Rc<Expr>),
}

/// An expression is as deep as the tree it digests: it is taken apart
/// with a stack, not by the recursion a plain drop makes.
impl Drop for Expr {
    fn drop(&mut self) {
        let Expr::List(parts) = self else { return };
        let mut todo = std::mem::take(parts);
        while let Some(p) = todo.pop() {
            if let Part::Digest(rc) = p
                && let Ok(mut e) = Rc::try_unwrap(rc)
                && let Expr::List(inner) = &mut e
            {
                todo.append(inner);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Record {
    typ: RecType,
    linkname: String,
    digest: Option<Rc<Expr>>,
}

impl Record {
    fn new(typ: RecType) -> Record {
        Record { typ, linkname: String::new(), digest: None }
    }
}

type Key = Vec<u8>;

/// A folder [`CacheContext::checksum`] is digesting: upstream's locals
/// at its recursion.
struct DirSum {
    k: Key,
    typ: RecType,
    linkname: String,
    next: Key,
    seek: Key,
    subk: Option<Key>,
    parts: Vec<Part>,
    /// The entry whose record it waits for.
    at: Option<Key>,
}

enum Started {
    Done(Record),
    Dir(DirSum),
}

/// Told about each path component looked up while following links.
type LinkCallback<'a> = dyn FnMut(&str, Option<&Record>) + 'a;

fn to_key(p: &str) -> Key {
    p.bytes().map(|b| if b == b'/' { 0 } else { b }).collect()
}

fn from_key(k: &[u8]) -> String {
    let v: Vec<u8> = k.iter().map(|&b| if b == 0 { b'/' } else { b }).collect();
    String::from_utf8_lossy(&v).into_owned()
}

fn key_path(p: &str) -> String {
    let p = join(&["/", p]);
    if p == "/" { String::new() } else { p }
}

fn not_found(p: &str) -> Error {
    Error::msg(format!("{p:?}: not found"))
}

struct Included {
    path: String,
    record: Option<Record>,
    included: bool,
    inc: MatchInfo,
    exc: MatchInfo,
    follow_links: bool,
}

/// The cache context of one source tree.
struct Context<'a> {
    mp: String,
    vis: Visible<'a>,
    tree: BTreeMap<Key, Record>,
}

impl Context<'_> {
    fn get(&self, k: &[u8]) -> Option<&Record> {
        self.tree.get(k)
    }

    fn get_follow_links(&self, k: &[u8], follow_trailing: bool, mut cb: Option<&mut LinkCallback>) -> Result<(Key, Option<Record>), Error> {
        if let Some(v) = self.get(k)
            && (!follow_trailing || v.typ != RecType::Symlink) {
                return Ok((k.to_vec(), Some(v.clone())));
            }
        if k.is_empty() {
            return Ok((k.to_vec(), None));
        }
        let mut current = "/".to_string();
        let full = from_key(k);
        let (mut remaining, trailing) = match full.strip_suffix('/') {
            Some(r) => (r.to_string(), true),
            None => (full.clone(), false),
        };
        let mut walked = 0;
        let mut cr: Option<Record> = None;
        while !remaining.is_empty() {
            let (part, rest) = match remaining.find('/') {
                Some(i) => (remaining[..i].to_string(), remaining[i + 1..].to_string()),
                None => (remaining.clone(), String::new()),
            };
            remaining = rest;
            let next = key_path(&join(&["/", &current, &part]));
            cr = self.get(&to_key(&next)).cloned();
            if let Some(cb) = cb.as_mut() {
                cb(&next, cr.as_ref());
            }
            let Some(rec) = cr.as_ref().filter(|r| r.typ == RecType::Symlink) else {
                current = next;
                continue;
            };
            if !follow_trailing && remaining.is_empty() {
                current = next;
                break;
            }
            walked += 1;
            if walked > MAX_SYMLINKS {
                return Err(Error::msg("too many links"));
            }
            remaining = format!("{}/{}", rec.linkname, remaining);
            if rec.linkname.starts_with('/') {
                current = "/".into();
            }
        }
        if trailing {
            current.push('/');
            cr = self.get(&to_key(&current)).cloned();
            if let Some(cb) = cb.as_mut() {
                cb(&current, cr.as_ref());
            }
        }
        Ok((to_key(&current), cr))
    }

    fn needs_scan(&self, path: &str, follow_trailing: bool) -> Result<bool, Error> {
        let mut good: Vec<String> = Vec::new();
        let mut has_parent = false;
        let includes = |good: &[String], p: &str| {
            let mut p = join(&["/", p]);
            if p != "/" {
                p.push('/');
            }
            good.iter().any(|g| p.starts_with(g.as_str()))
        };
        let k = to_key(path);
        let mut cb = |sub: &str, cr: Option<&Record>| match cr {
            Some(r) => {
                has_parent = r.typ != RecType::Symlink;
                if !includes(&good, sub) {
                    let mut p = join(&["/", sub]);
                    if p != "/" {
                        p.push('/');
                    }
                    good.push(p);
                }
            }
            None => has_parent = includes(&good, sub),
        };
        let (_, cr) = self.get_follow_links(&k, follow_trailing, Some(&mut cb))?;
        Ok(cr.is_none() && !has_parent)
    }

    fn scan_path(&mut self, p: &str, follow_trailing: bool) -> Result<(), Error> {
        let p = join(&["/", p]);
        let mut pending: Vec<(Key, Record)> = Vec::new();
        let vis = self.vis;
        let resolved = root_path(&self.mp, &p, follow_trailing, vis, &mut |p: &str, link: &str| {
            let mut r = Record::new(RecType::Symlink);
            r.linkname = link.to_string();
            pending.push((to_key(&join(&["/", p])), r));
        })?;
        let mut scan = gopath::dir(&resolved);
        if !format!("{scan}/").starts_with(&format!("{}/", self.mp)) {
            scan = resolved.clone();
        }
        let mp = self.mp.clone();
        let mut walked: Vec<(Key, Record)> = Vec::new();
        let st = match self.vis.lstat(&scan) {
            Ok(st) => Some(st),
            Err(libc::ENOENT) => None,
            Err(e) => return Err(Error::path("lstat", &scan, e).wrap(format!("failed to walk {scan}"))),
        };
        if let Some(st) = st {
            walk(&mp, &scan, st, &mut walked, self.vis)?;
        }
        for (k, r) in pending {
            self.tree.insert(k, r);
        }
        let old: Vec<bool> = walked.iter().map(|(k, _)| self.tree.contains_key(k)).collect();
        for ((k, r), existed) in walked.into_iter().zip(old) {
            if !existed {
                self.tree.insert(k, r);
            }
        }
        Ok(())
    }

    /// `cacheContext.checksum`: the record at `k`, with its digest.
    /// Upstream recurses into each folder for the digests of what it
    /// holds; here the folders being digested are a stack, so a tree of
    /// any depth is digested on any thread's stack, in the same order.
    fn checksum(&mut self, k: &[u8], follow_trailing: bool) -> Result<Record, Error> {
        let mut stack: Vec<DirSum> = match self.checksum_start(k, follow_trailing)? {
            Started::Done(r) => return Ok(r),
            Started::Dir(d) => vec![d],
        };
        // the record of the entry the folder on top of the stack waits for
        let mut sub: Option<Record> = None;
        loop {
            let d = stack.last_mut().expect("a folder being digested");
            if let Some(sub) = sub.take() {
                let sk = d.at.take().expect("the entry digested");
                d.parts.push(Part::Digest(sub.digest.clone().unwrap()));
                if sub.typ == RecType::Dir {
                    let mut s = sk;
                    s.extend_from_slice(&[0, 0xff]);
                    d.seek = s;
                }
                d.subk = self.tree.range::<Key, _>((Bound::Included(&d.seek), Bound::Unbounded)).next().map(|(k, _)| k.clone());
                if let Some(s) = &d.subk {
                    // the next lookup continues after this key
                    d.seek = next_key(s);
                }
            }
            match d.subk.clone().filter(|s| s.starts_with(&d.next)) {
                Some(sk) => {
                    d.parts.push(Part::Bytes(sk[d.k.len()..].to_vec()));
                    d.at = Some(sk.clone());
                    match self.checksum_start(&sk, false)? {
                        Started::Done(r) => sub = Some(r),
                        Started::Dir(d) => stack.push(d),
                    }
                }
                None => {
                    let d = stack.pop().expect("a folder being digested");
                    let r = Record { typ: d.typ, linkname: d.linkname, digest: Some(Rc::new(Expr::List(d.parts))) };
                    self.tree.insert(d.k, r.clone());
                    if stack.is_empty() {
                        return Ok(r);
                    }
                    sub = Some(r);
                }
            }
        }
    }

    /// The start of [`Self::checksum`] for `k`: the record when its digest
    /// is known or is a file's, else the folder to digest.
    fn checksum_start(&mut self, k: &[u8], follow_trailing: bool) -> Result<Started, Error> {
        let origk = k;
        let (k, cr) = self.get_follow_links(k, follow_trailing, None)?;
        let Some(cr) = cr else { return Err(not_found(&from_key(origk))) };
        if cr.digest.is_some() {
            return Ok(Started::Done(cr));
        }
        if cr.typ == RecType::Dir {
            let mut next = k.clone();
            next.push(0);
            let mut seek = next.clone();
            seek.push(0);
            return Ok(Started::Dir(DirSum { subk: Some(next.clone()), k, typ: cr.typ, linkname: cr.linkname, next, seek, parts: Vec::new(), at: None }));
        }
        let p = from_key(k.strip_suffix(&[0]).unwrap_or(&k));
        let fp = join(&[&self.mp, &p]);
        let r = Record { typ: cr.typ, linkname: cr.linkname.clone(), digest: Some(Rc::new(Expr::Leaf { fp, p })) };
        self.tree.insert(k, r.clone());
        Ok(Started::Done(r))
    }

    fn lazy_checksum(&mut self, p: &str, follow_trailing: bool) -> Result<Rc<Expr>, Error> {
        let p = key_path(p);
        let k = to_key(&p);
        if let (_, Some(cr)) = self.get_follow_links(&k, follow_trailing, None)?
            && let Some(d) = cr.digest {
                return Ok(d);
            }
        if self.needs_scan(&p, follow_trailing)? {
            self.scan_path(&p, follow_trailing)?;
        }
        Ok(self.checksum(&k, follow_trailing)?.digest.unwrap())
    }

    fn included_paths(&mut self, p: &str, opts: &ChecksumOpts) -> Result<(String, Vec<Included>), Error> {
        if self.needs_scan("", false)? {
            self.scan_path("", false)?;
        }
        let ends_in_sep = p.ends_with('/');
        let p = key_path(p);
        let inc_pm = if opts.include_patterns.is_empty() {
            None
        } else {
            Some(PatternMatcher::new(&opts.include_patterns).map_err(|e| Error::msg(e).wrap(format!("invalid includepatterns: [{}]", opts.include_patterns.join(" "))))?)
        };
        let exc_pm = if opts.exclude_patterns.is_empty() {
            None
        } else {
            Some(PatternMatcher::new(&opts.exclude_patterns).map_err(|e| Error::msg(e).wrap(format!("invalid excludepatterns: [{}]", opts.exclude_patterns.join(" "))))?)
        };
        let mut out: Vec<Included> = Vec::new();
        let (orig_prefix, mut k, mut key_ok);
        let mut resolved_prefix = String::new();
        if opts.wildcard {
            let (d1, d2) = split_wildcards(&p);
            if d1 == "/" {
                orig_prefix = String::new();
                k = Vec::new();
                key_ok = false;
            } else {
                let (kk, cr) = self.get_follow_links(&to_key(&d1), !d2.is_empty(), None)?;
                orig_prefix = d1;
                k = kk;
                key_ok = cr.is_some();
            }
        } else {
            orig_prefix = p.clone();
            let (kk, cr) = self.get_follow_links(&to_key(&orig_prefix), false, None)?;
            k = kk;
            key_ok = cr.is_some();
        }
        // the iterator: the next key to look at is the first >= `cursor`
        let mut cursor: Key = Vec::new();
        if !orig_prefix.is_empty() {
            if key_ok {
                cursor = k.clone();
                cursor.push(0);
            }
            resolved_prefix = from_key(&k);
        } else {
            match self.tree.keys().next() {
                Some(first) => {
                    k = first.clone();
                    key_ok = true;
                    cursor = next_key(&k);
                }
                None => key_ok = false,
            }
        }
        // indexes into `out` of the directory headers above the current key
        let mut parents: Vec<usize> = Vec::new();
        let mut last_matched = String::new();
        while key_ok {
            let mut fn_ = from_key(&k);
            if let Some(after) = fn_.strip_prefix(resolved_prefix.as_str()) {
                fn_ = format!("{orig_prefix}{after}");
            }
            while let Some(&last) = parents.last() {
                if under(&fn_, &out[last].path) {
                    break;
                }
                parents.pop();
            }
            let parent = parents.last().copied();
            let mut dir_header = false;
            let advance = |ctx: &Context, cursor: &mut Key| -> Option<Key> {
                let n = ctx.tree.range::<Key, _>((Bound::Included(&*cursor), Bound::Unbounded)).next().map(|(k, _)| k.clone());
                if let Some(n) = &n {
                    *cursor = next_key(n);
                }
                n
            };
            if k.last() == Some(&0) {
                dir_header = true;
                fn_.pop();
                if fn_ == p && ends_in_sep {
                    match advance(self, &mut cursor) {
                        Some(n) => k = n,
                        None => key_ok = false,
                    }
                    continue;
                }
            }
            let mut maybe = Included { path: fn_.clone(), record: None, included: false, inc: MatchInfo::default(), exc: MatchInfo::default(), follow_links: parent.is_none() && opts.follow_links };
            let mut should_include;
            if opts.wildcard {
                if !p.is_empty() && (last_matched.is_empty() || !under(&fn_, &last_matched)) {
                    let m = match_pattern(&p, &fn_).map_err(|_| Error::msg(gopath::BAD_PATTERN))?;
                    if !m {
                        match advance(self, &mut cursor) {
                            Some(n) => k = n,
                            None => key_ok = false,
                        }
                        continue;
                    }
                    last_matched = fn_.clone();
                }
                let cand = after(&fn_, &last_matched);
                let cand = cand.strip_suffix('/').unwrap_or(cand).to_string();
                should_include = should_include_path(&cand, &inc_pm, &exc_pm, &mut maybe, parent.map(|i| &out[i]))?;
            } else {
                if !under(&fn_, &p) {
                    break;
                }
                let cand = after(&fn_, &p);
                let cand = cand.strip_suffix('/').unwrap_or(cand).to_string();
                should_include = should_include_path(&cand, &inc_pm, &exc_pm, &mut maybe, parent.map(|i| &out[i]))?;
            }
            if !should_include && !dir_header {
                match advance(self, &mut cursor) {
                    Some(n) => k = n,
                    None => key_ok = false,
                }
                continue;
            }
            let cr = self.checksum(&k, false)?;
            if cr.typ == RecType::Dir {
                should_include = false;
            }
            let is_header = cr.typ == RecType::DirHeader;
            maybe.record = Some(cr);
            out.push(maybe);
            let me = out.len() - 1;
            if should_include {
                for &pi in &parents {
                    out[pi].included = true;
                }
                out[me].included = true;
            }
            if is_header {
                parents.push(me);
            }
            match advance(self, &mut cursor) {
                Some(n) => k = n,
                None => key_ok = false,
            }
        }
        // Parent headers join the list in the order they were first
        // included, before the entry that included them; with the list kept
        // in walk order that is the walk order of what is included.
        let included: Vec<Included> = out.into_iter().filter(|i| i.included).collect();
        for req in &opts.required_paths {
            if !included.iter().any(|i| i.path.starts_with(req.as_str())) {
                return Err(not_found(req));
            }
        }
        Ok((orig_prefix, included))
    }
}

/// The smallest key after `k`.
fn next_key(k: &[u8]) -> Key {
    let mut n = k.to_vec();
    n.push(0);
    n
}

/// Whether `p` is `dir` or lies in it (`p`'s next byte is `/`).
fn under(p: &str, dir: &str) -> bool {
    p == dir || (p.len() > dir.len() && p.starts_with(dir) && p.as_bytes()[dir.len()] == b'/')
}

/// `p` after `dir/` (or after a leading `/` when `dir` is empty), as
/// stripping the prefix and a trailing `/` would give: `p` itself when it
/// does not lie in `dir`.
fn after<'p>(p: &'p str, dir: &str) -> &'p str {
    if dir.is_empty() {
        p.strip_prefix('/').unwrap_or(p)
    } else if p == dir {
        ""
    } else if under(p, dir) {
        &p[dir.len() + 1..]
    } else {
        p
    }
}

fn should_include_path(cand: &str, inc: &Option<PatternMatcher>, exc: &Option<PatternMatcher>, maybe: &mut Included, parent: Option<&Included>) -> Result<bool, Error> {
    if let Some(pm) = inc {
        let pinfo = parent.map(|p| p.inc.clone()).unwrap_or_default();
        let (m, info) = pm.matches_using_parent_results(cand, &pinfo).map_err(|e| Error::msg(e).wrap("failed to match includepatterns"))?;
        maybe.inc = info;
        if !m {
            return Ok(false);
        }
    }
    if let Some(pm) = exc {
        let pinfo = parent.map(|p| p.exc.clone()).unwrap_or_default();
        let (m, info) = pm.matches_using_parent_results(cand, &pinfo).map_err(|e| Error::msg(e).wrap("failed to match excludepatterns"))?;
        maybe.exc = info;
        if m {
            return Ok(false);
        }
    }
    Ok(true)
}

fn contains_wildcards(name: &str) -> bool {
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'*' | b'?' | b'[' => return true,
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    false
}

fn split_wildcards(p: &str) -> (String, String) {
    let joined = join(&[p]);
    let (mut p1, mut p2): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    let mut found = false;
    for part in joined.split('/') {
        if !found && contains_wildcards(part) {
            found = true;
        }
        let part = if part.is_empty() { "/" } else { part };
        if found {
            p2.push(part);
        } else {
            p1.push(part);
        }
    }
    (join(&p1), join(&p2))
}

/// contenthash's `rootPath`: resolves `unsafe_path` in `root`, telling
/// `cb` about each symlink it goes through.
fn root_path(root: &str, unsafe_path: &str, follow_trailing: bool, vis: Visible, cb: &mut dyn FnMut(&str, &str)) -> Result<String, Error> {
    if unsafe_path.is_empty() {
        return Ok(root.to_string());
    }
    let mut unsafe_path = unsafe_path.to_string();
    let mut current = String::new();
    let mut walked = 0;
    while !unsafe_path.is_empty() {
        if let Some(s) = unsafe_path.strip_suffix('/') {
            unsafe_path = s.to_string();
        }
        let (part, rest) = match unsafe_path.find('/') {
            Some(i) => (unsafe_path[..i].to_string(), unsafe_path[i + 1..].to_string()),
            None => (unsafe_path.clone(), String::new()),
        };
        unsafe_path = rest;
        let next = join(&["/", &current, &part]);
        if next == "/" {
            current.clear();
            continue;
        }
        let full = format!("{root}/{next}");
        let st = match vis.lstat(&full) {
            Ok(st) => Some(st),
            Err(libc::ENOENT) => None,
            Err(e) => return Err(Error::path("lstat", &full, e)),
        };
        if st.is_none_or(|s| !s.is_symlink()) {
            current = next;
            continue;
        }
        if !follow_trailing && unsafe_path.is_empty() {
            current = next;
            break;
        }
        walked += 1;
        if walked > MAX_SYMLINKS {
            return Err(Error::msg("too many links"));
        }
        let dest = vis.readlink(&full).map_err(|e| Error::path("readlink", &full, e))?;
        cb(&next, &dest);
        unsafe_path = format!("{dest}/{unsafe_path}");
        if dest.starts_with('/') {
            current.clear();
        }
    }
    let fin = join(&["/", &current]);
    Ok(join(&[root, &fin]))
}

/// filepath.Walk from `path`, recording every entry relative to `mp`.
/// The folders being walked are a stack, not a recursion.
fn walk(mp: &str, path: &str, st: Stat, out: &mut Vec<(Key, Record)>, vis: Visible) -> Result<(), Error> {
    // One entry recorded; a folder's names come back to walk next.
    let record = |path: &str, st: Stat, out: &mut Vec<(Key, Record)>| -> Result<Option<Vec<String>>, Error> {
        let rel = gopath::rel(mp, path).unwrap_or_else(|| ".".into());
        let mut k = to_key(&key_path(&rel));
        let mut r = Record::new(RecType::File);
        if st.is_symlink() {
            r.typ = RecType::Symlink;
            r.linkname = vis.readlink(path).map_err(|e| Error::path("readlink", path, e))?;
        }
        if st.is_dir() {
            r.typ = RecType::DirHeader;
            out.push((k.clone(), Record::new(RecType::Dir)));
            k.push(0);
        }
        out.push((k, r));
        if !st.is_dir() {
            return Ok(None);
        }
        vis.read_dir(path).map(Some).map_err(|e| Error::path("open", path, e).wrap(format!("failed to walk {path}")))
    };
    let mut stack: Vec<(String, std::vec::IntoIter<String>)> = Vec::new();
    if let Some(names) = record(path, st, out)? {
        stack.push((path.to_owned(), names.into_iter()));
    }
    while let Some((dir, names)) = stack.last_mut() {
        let Some(n) = names.next() else {
            stack.pop();
            continue;
        };
        let p = join(&[dir, &n]);
        let st = vis.lstat_raw(&p).map_err(|e| Error::path("lstat", &p, e).wrap(format!("failed to walk {p}")))?;
        // the folder was found visible on the way here (the first by the
        // scan's lstat): only the entry is asked about
        if vis.hides_entry(&p, st.is_dir()) {
            continue;
        }
        if let Some(names) = record(&p, st, out)? {
            stack.push((p, names.into_iter()));
        }
    }
    Ok(())
}

/// The result of [`plan_checksum`]: which entries a selector covers, with
/// their digests still to be computed.
pub struct ChecksumPlan {
    expr: Rc<Expr>,
    /// Where the files are read when the digest is made: the context's
    /// handle, or by path.
    root: String,
    ctx: Option<crate::context::Root>,
}

impl std::fmt::Debug for ChecksumPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChecksumPlan")
    }
}

impl ChecksumPlan {
    /// Hashes the covered files and returns the digest
    /// (`sha256:<hex>`). Files the copy hashed into `hashes`, and that
    /// have not changed since, are not read again.
    pub fn digest(&self, hashes: Option<&HashCache>) -> Result<String, Error> {
        let mut memo: HashMap<*const Expr, String> = HashMap::new();
        let vis = Visible::new(&self.root, None).in_context(self.ctx.as_ref());
        eval(&self.expr, hashes, &mut memo, vis)
    }
}

/// The digest of `e`, each shared part once (`memo`). An expression is
/// as deep as its tree: the lists being hashed are a stack, not a
/// recursion.
fn eval(e: &Rc<Expr>, hashes: Option<&HashCache>, memo: &mut HashMap<*const Expr, String>, vis: Visible) -> Result<String, Error> {
    struct Hashing {
        e: Rc<Expr>,
        next: usize,
        h: Sha256,
    }
    let mut stack: Vec<Hashing> = Vec::new();
    let mut want: Option<Rc<Expr>> = Some(Rc::clone(e));
    // the digest last made, for the list on top of the stack
    let mut got: Option<String> = None;
    loop {
        if let Some(x) = want.take() {
            let key = Rc::as_ptr(&x);
            if let Some(d) = memo.get(&key) {
                got = Some(d.clone());
            } else {
                match &*x {
                    Expr::Leaf { fp, p } => {
                        let d = prepare_digest(fp, p, hashes, vis)?;
                        memo.insert(key, d.clone());
                        got = Some(d);
                    }
                    Expr::List(_) => stack.push(Hashing { e: x, next: 0, h: Sha256::new() }),
                }
            }
        }
        let Some(top) = stack.last_mut() else { return Ok(got.expect("a digest")) };
        if let Some(d) = got.take() {
            top.h.update(d.as_bytes());
        }
        let Expr::List(parts) = &*top.e else { unreachable!("only lists are stacked") };
        while top.next < parts.len() && want.is_none() {
            match &parts[top.next] {
                Part::Bytes(b) => top.h.update(b),
                Part::Digest(d) => want = Some(Rc::clone(d)),
            }
            top.next += 1;
        }
        if want.is_none() {
            let done = stack.pop().expect("a list being hashed");
            let d = hex_digest(done.h);
            memo.insert(Rc::as_ptr(&done.e), d.clone());
            got = Some(d);
        }
    }
}

/// `prepareDigest`: header and bytes of one entry.
fn prepare_digest(fp: &str, p: &str, hashes: Option<&HashCache>, vis: Visible) -> Result<String, Error> {
    let st = vis.lstat_raw(fp).map_err(|e| Error::path("lstat", fp, e))?;
    if st.is_reg()
        && let Some(d) = hashes.and_then(|c| c.get(fp, &st)) {
            return Ok(d);
        }
    let hdr = file_header(fp, &st, vis).map_err(|e| e.wrap(format!("failed to create hash for {p}")))?;
    let mut h = Sha256::new();
    h.update(&hdr);
    let record = st.is_reg() && hashes.is_some_and(|c| c.records);
    if st.is_reg() && st.size() > 0 {
        use std::io::Read;
        let mut f = vis.open(fp).map_err(|e| Error::io("open", fp, &e).wrap(format!("failed to open {p}")))?;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = f.read(&mut buf).map_err(|e| Error::io("read", fp, &e).wrap(format!("failed to copy file data for {p}")))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
    }
    let d = hex_digest(h);
    // Kept only if the file still has the stat it was read at; the
    // caller drops what changed within a timestamp tick before keeping
    // it longer than this build.
    if record
        && let Some(c) = hashes
        && vis.lstat_raw(fp).is_ok_and(|now| now.identity() == st.identity())
    {
        c.insert(fp, &st, d.clone());
    }
    Ok(d)
}

/// The digest of one entry by itself (a file's header and bytes, a
/// symlink's or a directory's header), as a checksum puts it in its tree;
/// with the stat it was taken at, read again after, so a caller keeps it
/// only if the entry held still.
/// `fp` is a full path under `root`; with `ctx` (the context opened as the
/// build's caller) every read is made beneath its handle, as the caller.
pub(crate) fn entry_digest(root: &str, fp: &str, ctx: Option<&crate::context::Root>) -> Result<EntryDigest, Error> {
    let vis = Visible::new(root, None).in_context(ctx);
    let st = vis.lstat_raw(fp).map_err(|e| Error::path("lstat", fp, e))?;
    // prepare_digest's read, with the plain sha256 of the bytes beside it
    // for a layer writer (one read gives both).
    let hdr = file_header(fp, &st, vis).map_err(|e| e.wrap(format!("failed to create hash for {fp}")))?;
    let mut h = Sha256::new();
    h.update(&hdr);
    let mut plain = None;
    if st.is_reg() {
        let mut p = Sha256::new();
        let mut still = true;
        if st.size() > 0 {
            match ctx {
                // One open, one stat of the handle and as few reads as the
                // size allows; a small file's bytes kept for the layer
                // writer, which then does not open it again.
                Some(c) => {
                    let rel = fp.strip_prefix(root).unwrap_or(fp).trim_start_matches('/');
                    let keep = c.held().filter(|h| h.would_keep(st.size() as u64)).map_or(0, |_| crate::held::FILE_MAX + 1);
                    let (now, bytes) = c
                        .read_regular(rel.as_bytes(), keep, &mut |b| {
                            h.update(b);
                            p.update(b);
                        })
                        .map_err(|e| Error::io("open", fp, &e).wrap(format!("failed to open {fp}")))?;
                    // The handle's stat is the walk's: the digest may be
                    // kept past this build (else it is this build's only).
                    still = Stat(now).identity() == st.identity();
                    let plain: [u8; 32] = p.clone().finalize().into();
                    if let (Some(held), Some(bytes)) = (c.held(), bytes) {
                        held.offer(plain, bytes);
                    }
                }
                None => {
                    use std::io::Read;
                    let mut f = vis.open(fp).map_err(|e| Error::io("open", fp, &e).wrap(format!("failed to open {fp}")))?;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = f.read(&mut buf).map_err(|e| Error::io("read", fp, &e).wrap(format!("failed to copy file data for {fp}")))?;
                        if n == 0 {
                            break;
                        }
                        h.update(&buf[..n]);
                        p.update(&buf[..n]);
                    }
                }
            }
        }
        plain = Some(p.finalize().into());
        let still = still && vis.lstat_raw(fp).is_ok_and(|now| now.identity() == st.identity());
        return Ok(EntryDigest { digest: hex_digest(h), identity: st.identity(), still, plain });
    }
    let still = vis.lstat_raw(fp).is_ok_and(|now| now.identity() == st.identity());
    Ok(EntryDigest { digest: hex_digest(h), identity: st.identity(), still, plain })
}

/// One entry's own digest ([`entry_digest`]).
pub(crate) struct EntryDigest {
    /// `sha256:<hex>`, as the checksum puts it in its tree.
    pub digest: String,
    /// The stat it was taken at (`Stat::identity`).
    pub identity: [i64; 8],
    /// The stat was the same after the read.
    pub still: bool,
    /// A regular file's bytes, hashed alone.
    pub plain: Option<[u8; 32]>,
}

/// Works out what `selector` covers in `root` (`cacheContext.Checksum` up
/// to the point where files are read). A missing source fails here, with
/// BuildKit's text.
pub fn plan_checksum(root: &std::path::Path, selector: &str, opts: &ChecksumOpts) -> Result<ChecksumPlan, Error> {
    plan_checksum_filtered(root, selector, opts, None)
}

/// [`plan_checksum`] over a source tree seen through `filter` (see
/// [`super::copy_filtered`]); entries it hides are not in the checksum.
pub fn plan_checksum_filtered(root: &std::path::Path, selector: &str, opts: &ChecksumOpts, filter: Option<&super::SourceFilter>) -> Result<ChecksumPlan, Error> {
    plan_in(root, None, selector, opts, filter)
}

/// [`plan_checksum_filtered`] of the build context opened as `ctx`: every
/// file is read beneath its handle, as its caller.
pub fn plan_checksum_in(ctx: &crate::context::Root, selector: &str, opts: &ChecksumOpts, filter: Option<&super::SourceFilter>) -> Result<ChecksumPlan, Error> {
    plan_in(ctx.path(), Some(ctx), selector, opts, filter)
}

fn plan_in(root: &std::path::Path, ctx: Option<&crate::context::Root>, selector: &str, opts: &ChecksumOpts, filter: Option<&super::SourceFilter>) -> Result<ChecksumPlan, Error> {
    let mp = root.to_str().ok_or_else(|| Error::msg("root path is not UTF-8"))?.to_string();
    let plan = |expr| ChecksumPlan { expr, root: mp.clone(), ctx: ctx.cloned() };
    let mut cc = Context { mp: mp.clone(), vis: Visible::new(&mp, filter).in_context(ctx), tree: BTreeMap::new() };
    if !opts.wildcard && opts.include_patterns.is_empty() && opts.exclude_patterns.is_empty() {
        return Ok(plan(cc.lazy_checksum(selector, opts.follow_links)?));
    }
    let (prefix, mut included) = cc.included_paths(selector, opts)?;
    for w in included.iter_mut() {
        if w.follow_links && w.record.as_ref().is_some_and(|r| r.typ == RecType::Symlink) {
            let d = cc.lazy_checksum(&w.path, opts.follow_links)?;
            w.record = Some(Record { typ: RecType::File, linkname: String::new(), digest: Some(d) });
        }
    }
    if included.is_empty() {
        return Ok(plan(Rc::new(Expr::List(Vec::new()))));
    }
    if included.len() == 1 && gopath::base(selector) == gopath::base(&included[0].path) {
        return Ok(plan(included[0].record.as_ref().unwrap().digest.clone().unwrap()));
    }
    let mut parts = Vec::new();
    for w in &included {
        let path = w.path.strip_prefix(prefix.as_str()).unwrap_or(&w.path);
        let mut k = to_key(path);
        if k.is_empty() {
            k = vec![0];
        }
        parts.push(Part::Bytes(k));
        parts.push(Part::Digest(w.record.as_ref().unwrap().digest.clone().unwrap()));
    }
    Ok(plan(Rc::new(Expr::List(parts))))
}

/// The content checksum of `selector` in `root`, reading every file.
pub fn checksum(root: &std::path::Path, selector: &str, opts: &ChecksumOpts) -> Result<String, Error> {
    plan_checksum(root, selector, opts)?.digest(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Benchmarks, not tests: run them with
    //   cargo test --profile fast -p kiri-forge --lib copy -- --ignored bench --nocapture
    // and take the median of the runs printed.

    /// The prefix helpers are exactly the `format!`-built checks they
    /// replace.
    #[test]
    fn under_and_after_are_the_prefix_checks_they_replace() {
        let old_under = |p: &str, dir: &str| format!("{p}/").starts_with(&format!("{dir}/"));
        let old_after = |p: &str, dir: &str| {
            let cand = format!("{p}/");
            let cand = cand.strip_prefix(&format!("{dir}/")).unwrap_or(&cand).to_string();
            cand.strip_suffix('/').unwrap_or(&cand).to_string()
        };
        let paths = ["", "/", "a", "/a", "a/b", "/a/b", "ab", "/ab", "/a/", "/a/b/", "/src", "/src/f1", "/srcx/f", "/src/d0001", "/src/d0001/"];
        let dirs = ["", "/", "a", "/a", "/a/b", "ab", "/src", "/srcx", "/src/d0001"];
        for p in paths {
            for d in dirs {
                assert_eq!(under(p, d), old_under(p, d), "under({p:?}, {d:?})");
                assert_eq!(after(p, d), old_after(p, d), "after({p:?}, {d:?})");
            }
        }
    }

    /// One million digests formatted.
    #[test]
    #[ignore = "benchmark"]
    fn bench_hex_digest() {
        let base = Sha256::new();
        let t = std::time::Instant::now();
        let mut acc = 0usize;
        for _ in 0..1_000_000u32 {
            acc += std::hint::black_box(hex_digest(std::hint::black_box(base.clone()))).len();
        }
        eprintln!("bench_hex_digest: 1M digests in {:?} ({acc})", t.elapsed());
    }

    /// `included_paths` over 100k records with an exclude pattern.
    #[test]
    #[ignore = "benchmark"]
    fn bench_included_paths() {
        let mut tree: BTreeMap<Key, Record> = BTreeMap::new();
        // the root record: the benchmark tree is already scanned
        tree.insert(Vec::new(), Record::new(RecType::Dir));
        let src = to_key("/src");
        tree.insert(src.clone(), Record::new(RecType::Dir));
        let mut h = src;
        h.push(0);
        tree.insert(h, Record::new(RecType::DirHeader));
        for d in 0..1000 {
            let dir = format!("/src/d{d:04}");
            let k = to_key(&dir);
            tree.insert(k.clone(), Record::new(RecType::Dir));
            let mut h = k;
            h.push(0);
            tree.insert(h, Record::new(RecType::DirHeader));
            for f in 0..100 {
                let ext = if f % 10 == 0 { "log" } else { "txt" };
                tree.insert(to_key(&format!("{dir}/f{f:03}.{ext}")), Record::new(RecType::File));
            }
        }
        let opts = ChecksumOpts { exclude_patterns: vec!["*.log".into()], ..Default::default() };
        let mp = std::env::temp_dir().to_string_lossy().into_owned();
        let vis = Visible::new(&mp, None);
        let mut times = Vec::new();
        for _ in 0..3 {
            let mut cc = Context { mp: mp.clone(), vis, tree: tree.clone() };
            let t = std::time::Instant::now();
            let (prefix, included) = cc.included_paths("src", &opts).unwrap();
            times.push((t.elapsed(), included.len(), prefix));
        }
        eprintln!("bench_included_paths: {times:?}");
    }
}
