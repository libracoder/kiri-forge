//! The context walk: which entries of the folder are in the build context,
//! in which order, with which metadata.
//!
//! Ported from github.com/tonistiigi/fsutil v0.0.0-20260819142231-83cac42c1c52
//! (MIT): `filter.go` (`NewFilterFS`, `filterFS.Walk`,
//! `patternWithoutTrailingGlob`), `fs.go` (`fs.Walk` over
//! `filepath.WalkDir`), `followlinks.go` (`FollowLinks`, `symlinkResolver`,
//! `dedupePaths`), `stat.go` and `stat_unix.go` (`mkstat`, `setUnixOpt`),
//! `hardlinks.go` (`WithHardlinkReset`).
//!
//! The FS walked is the one a build client sends for a local context:
//! `NewFS(dir)`, wrapped in a filter whose map sets uid and gid to 0 (buildx
//! and BuildKit's client), wrapped in the include/exclude/follow-paths
//! filter the local source asks for.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! tonistiigi/fsutil is Copyright 2017 Tõnis Tiigi, licensed under the MIT
//! licence. Licence texts and upstream notices are in NOTICE, section "Code
//! ported into Kiri".

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::gostr::{base, clean, contains_wildcards, dir, fmt_list, join};
use super::pattern::{MatchInfo, Pattern, PatternError, PatternMatcher, go_match};
use crate::wire::{Reader, put};

/// What the local source asks for. Patterns and paths are bytes, as the
/// ignore file gives them. `exclude_patterns` are the `.dockerignore`
/// patterns first, then the source's own.
#[derive(Debug, Default, Clone)]
pub struct FilterOpt {
    pub include_patterns: Vec<Vec<u8>>,
    pub exclude_patterns: Vec<Vec<u8>>,
    pub follow_paths: Vec<Vec<u8>>,
}

/// The type of an entry as the context carries it. A socket is sent as a
/// regular file (fsutil clears the socket bit), with no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Fifo,
    CharDev,
    BlockDev,
}

/// One entry of the context, as the walk reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Relative to the context root, `/`-separated, no leading `./`.
    pub path: Vec<u8>,
    pub kind: Kind,
    /// Permission bits plus setuid, setgid and sticky (`0o7777`).
    pub mode: u32,
    /// Always 0: the client resets owners, so host ids never reach an image.
    pub uid: u32,
    pub gid: u32,
    /// lstat size; 0 for directories.
    pub size: u64,
    /// A symlink's target, or for the second and later paths of a
    /// hardlinked inode the first path the walk reached.
    pub linkname: Vec<u8>,
    pub mtime_ns: i64,
    pub dev_major: u64,
    pub dev_minor: u64,
    /// The rest of the lstat, for the stat index; not sent.
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub ctime_ns: i64,
    /// `st_mode` as is (type bits included).
    pub raw_mode: u32,
    /// Extended attributes, sorted by name, without `com.apple.*` or `security.selinux`.
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Entry {
    /// The path as a relative `Path`.
    pub fn rel_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.path))
    }

    /// A regular file whose bytes the context carries (not a socket, not
    /// the second path of a hardlink).
    pub fn has_data(&self) -> bool {
        self.kind == Kind::File && self.raw_mode & S_IFMT == S_IFREG && self.linkname.is_empty()
    }
}

pub(crate) const S_IFMT: u32 = 0o170000;

/// A stat time as nanoseconds since 1970, saturating past what 64 bits
/// hold (before 1678, after 2262). The walk, the stat index, the key's
/// tree and the copy's checks all take times through this, so a far
/// time is the same number everywhere (fl-meta-022).
pub fn time_ns(sec: i64, nsec: i64) -> i64 {
    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
}

/// What a stat must be for a read taken at it to stand: device, inode,
/// size (0 for a folder), mtime and ctime in ns, and the whole mode. The
/// walk, the warm walk, the stat index, the checksum and the digests it
/// keeps all key their saves by this.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct StatKey([i64; 6]);

impl StatKey {
    /// A key no walk gives: a digest taken while the entry changed.
    pub const NONE: StatKey = StatKey([-1; 6]);

    pub fn of(dev: i64, ino: i64, size: i64, mtime_ns: i64, ctime_ns: i64, mode: i64) -> StatKey {
        StatKey([dev, ino, size, mtime_ns, ctime_ns, mode])
    }

    /// The key of a walk entry.
    pub fn entry(e: &Entry) -> StatKey {
        StatKey::of(e.dev as i64, e.ino as i64, e.size as i64, e.mtime_ns, e.ctime_ns, e.raw_mode as i64)
    }

    /// The key of a raw lstat, its times in ns as the walk takes them.
    #[allow(clippy::unnecessary_cast)]
    pub fn raw(st: &libc::stat) -> StatKey {
        StatKey::of(
            st.st_dev as i64,
            st.st_ino as i64,
            st.st_size as i64,
            time_ns(st.st_mtime as i64, st.st_mtime_nsec as i64),
            time_ns(st.st_ctime as i64, st.st_ctime_nsec as i64),
            st.st_mode as i64,
        )
    }

    pub fn values(self) -> [i64; 6] {
        self.0
    }

    pub fn mtime_ns(self) -> i64 {
        self.0[3]
    }

    pub fn ctime_ns(self) -> i64 {
        self.0[4]
    }

    pub fn mode(self) -> i64 {
        self.0[5]
    }
}

impl From<[i64; 6]> for StatKey {
    fn from(v: [i64; 6]) -> StatKey {
        StatKey(v)
    }
}

pub(crate) const S_IFREG: u32 = 0o100000;

/// What the callback tells the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Continue,
    /// For a directory, do not enter it; for a file, skip the rest of its
    /// directory (Go's `filepath.SkipDir`).
    SkipDir,
}

#[derive(Debug)]
pub enum WalkError {
    /// The include or exclude patterns do not compile (the text names which,
    /// as BuildKit's does).
    Patterns(String),
    /// A pattern failed while matching.
    Match(String),
    Io { op: &'static str, path: PathBuf, err: io::Error },
    /// Returned by the callback.
    Callback(String),
    /// A path in the context longer than the system takes: the path, the
    /// length the system would be given and its limit ([`super::Root::too_long`]).
    TooDeep { path: Vec<u8>, len: usize, limit: usize },
}

impl WalkError {
    fn is_not_exist(&self) -> bool {
        match self {
            WalkError::Io { err, .. } => is_not_exist(err),
            _ => false,
        }
    }
}

fn is_not_exist(err: &io::Error) -> bool {
    // Go's isNotExist: ErrNotExist or ENOTDIR
    err.kind() == io::ErrorKind::NotFound || err.kind() == io::ErrorKind::NotADirectory
}

impl std::fmt::Display for WalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalkError::Patterns(s) | WalkError::Match(s) | WalkError::Callback(s) => f.write_str(s),
            WalkError::Io { path, err, .. } if err.raw_os_error() == Some(libc::ENAMETOOLONG) => f.write_str(&super::name_too_long(path.as_os_str().as_bytes())),
            WalkError::Io { op, path, err } => write!(f, "{op} {}: {}", path.display(), go_errno_text(err)),
            WalkError::TooDeep { path, len, limit } => f.write_str(&super::too_deep_at(path, *len, *limit)),
        }
    }
}

impl std::error::Error for WalkError {}

/// Go prints errno texts without Rust's " (os error N)".
fn go_errno_text(err: &io::Error) -> String {
    let s = err.to_string();
    match s.find(" (os error ") {
        Some(i) => s[..i].to_lowercase(),
        None => s,
    }
}

/// Walks the context folder `root` with `opt`, calling `f` for every entry
/// that is in the context, in BuildKit's order (lexical, depth first, a
/// directory before its children; a directory excluded but holding a
/// re-included path is reported just before the first such path).
pub fn walk(
    root: &Path,
    opt: &FilterOpt,
    f: impl FnMut(&Entry) -> Result<Control, WalkError>,
) -> Result<(), WalkError> {
    let r = super::Root::open(root, None, &[]).map_err(|e| match e {
        super::ContextError::Io(p, err) => WalkError::Io { op: "resolve", path: p, err },
        super::ContextError::Refused(p) => WalkError::Io { op: "resolve", path: p, err: io::Error::from_raw_os_error(libc::EPERM) },
        super::ContextError::Walk(w) => w,
    })?;
    walk_root(&r, opt, f)
}

/// [`walk`] of a folder opened as a [`super::Root`]: every lookup beneath
/// its handle, as its caller. The callback runs with the engine's own
/// credentials, between lookups.
pub fn walk_root(
    root: &super::Root,
    opt: &FilterOpt,
    f: impl FnMut(&Entry) -> Result<Control, WalkError>,
) -> Result<(), WalkError> {
    walk_known(root, opt, None, f)
}

/// What an earlier walk of the same folder read beyond the stat: each
/// entry's xattrs and a symlink's target, by path, with the stat they were
/// read at. An entry whose stat is the same again is given them without
/// reading: setting an xattr changes the ctime on Linux and macOS, and a
/// symlink's target cannot change without a new inode. Only entries that
/// did not change within a tick of that walk's start are kept
/// ([`Known::from_walk`]), the stat index's rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    by_path: HashMap<Vec<u8>, KnownEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownEntry {
    stat: StatKey,
    linkname: Vec<u8>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Known {
    /// The entries of a walk that started at `taken_ns`, those older than
    /// `tick_ns` before it, with a ctime.
    pub fn from_walk(entries: &[Entry], taken_ns: i64, tick_ns: i64) -> Known {
        let limit = taken_ns.saturating_sub(tick_ns);
        crate::timing::count("walk-known", entries.len() as u64);
        let by_path = entries
            .iter()
            .filter(|e| e.ctime_ns != 0 && e.ctime_ns < limit && e.mtime_ns < limit)
            .map(|e| {
                let linkname = if e.kind == Kind::Symlink { e.linkname.clone() } else { Vec::new() };
                (e.path.clone(), KnownEntry { stat: StatKey::entry(e), linkname, xattrs: e.xattrs.clone() })
            })
            .collect();
        Known { by_path }
    }

    pub fn len(&self) -> usize {
        self.by_path.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }

    fn get(&self, e: &Entry) -> Option<&KnownEntry> {
        self.by_path.get(&e.path).filter(|k| k.stat == StatKey::entry(e))
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut all: Vec<_> = self.by_path.iter().collect();
        all.sort_by(|a, b| a.0.cmp(b.0));
        out.extend_from_slice(&(all.len() as u64).to_le_bytes());
        for (p, k) in all {
            put(out, p);
            for v in k.stat.values() {
                out.extend_from_slice(&v.to_le_bytes());
            }
            put(out, &k.linkname);
            out.extend_from_slice(&(k.xattrs.len() as u32).to_le_bytes());
            for (n, v) in &k.xattrs {
                put(out, n);
                put(out, v);
            }
        }
    }

    pub fn decode(data: &[u8]) -> Option<Known> {
        let mut r = Reader(data);
        let n = r.u64()?;
        let mut by_path = HashMap::with_capacity(n.min(1 << 24) as usize);
        for _ in 0..n {
            let p = r.bytes()?.to_vec();
            let mut stat = [0i64; 6];
            for v in &mut stat {
                *v = r.i64()?;
            }
            let linkname = r.bytes()?.to_vec();
            let k = r.u32()?;
            let mut xattrs = Vec::new();
            for _ in 0..k {
                xattrs.push((r.bytes()?.to_vec(), r.bytes()?.to_vec()));
            }
            by_path.insert(p, KnownEntry { stat: StatKey::from(stat), linkname, xattrs });
        }
        r.0.is_empty().then_some(Known { by_path })
    }
}

/// [`walk_root`], taking from `known` what it holds for entries whose stat
/// is unchanged: one lstat per entry and nothing else for those.
pub fn walk_known(
    root: &super::Root,
    opt: &FilterOpt,
    known: Option<&Known>,
    mut f: impl FnMut(&Entry) -> Result<Control, WalkError>,
) -> Result<(), WalkError> {
    let st = root.lstat(b"").map_err(|err| WalkError::Io { op: "stat", path: root.path().into(), err })?;
    if !is_dir_mode(st.st_mode) {
        let err = io::Error::from(io::ErrorKind::NotADirectory);
        return Err(WalkError::Io { op: "stat", path: root.path().into(), err });
    }
    let filter = Filter::new(root, opt)?;
    let _walking = root.walking();
    let mut w = Walker { root, filter, parents: Vec::new(), seen: HashMap::new(), f: &mut f, known, last_skip: false, unreadable: None, pre: HashMap::new(), timed: (0, Duration::ZERO) };
    match w.walk_dir(b"", true) {
        Ok(()) | Err(Stop::Skip) => Ok(()),
        Err(Stop::Err(e)) => Err(e),
    }
}

/// The include patterns `opt` matches with, its follow paths resolved
/// in the folder as they are now.
pub(super) fn includes_of(root: &super::Root, opt: &FilterOpt) -> Result<Vec<Vec<u8>>, WalkError> {
    Ok(Filter::new(root, opt)?.includes)
}

/// A folder, and whether the patterns leave it out.
pub(super) type LeftOut = (Vec<u8>, Option<bool>);

/// For `dir` and each folder above it, whether the patterns leave it out
/// (it is sent only for what it holds); None for a folder the walk does
/// not go into.
pub(super) fn left_out_above(root: &super::Root, opt: &FilterOpt, dir: &[u8]) -> Result<Vec<LeftOut>, WalkError> {
    let filter = Filter::new(root, opt)?;
    let mut nothing = |_: &Entry| Ok(Control::Continue);
    let mut w = Walker { root, filter, parents: Vec::new(), seen: HashMap::new(), f: &mut nothing, known: None, last_skip: false, unreadable: None, pre: HashMap::new(), timed: (0, Duration::ZERO) };
    let mut out = Vec::new();
    let mut p = Vec::new();
    for part in dir.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if !p.is_empty() {
            p.push(b'/');
        }
        p.extend_from_slice(part);
        let e = mkstat(root, &p, None, None)?;
        match w.filter_visit(e, Some(true)) {
            Ok(()) => out.push((p.clone(), Some(w.last_skip))),
            Err(Stop::Skip) => {
                out.push((p.clone(), None));
                break;
            }
            Err(Stop::Err(e)) => return Err(e),
        }
    }
    Ok(out)
}

/// The walk of the names `added` to the folder `dir` (each with whether
/// it is a folder), and what they hold, as a whole walk with `opt`
/// reaches them: the folders above them are matched again as the walk
/// matched them (`called`: whether the walk gave that folder), then the
/// new names are walked. For what was added to a folder since its last
/// walk (`super::warm`).
pub(super) fn walk_added(root: &super::Root, opt: &FilterOpt, dir: &[u8], added: &[(Vec<u8>, bool)], called: &dyn Fn(&[u8]) -> bool, f: &mut dyn FnMut(&Entry) -> Result<Control, WalkError>) -> Result<(), WalkError> {
    let filter = Filter::new(root, opt)?;
    let _walking = root.walking();
    let mut w = Walker { root, filter, parents: Vec::new(), seen: HashMap::new(), f, known: None, last_skip: false, unreadable: None, pre: HashMap::new(), timed: (0, Duration::ZERO) };
    let mut p = Vec::new();
    for part in dir.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if !p.is_empty() {
            p.push(b'/');
        }
        p.extend_from_slice(part);
        let e = mkstat(root, &p, None, None)?;
        match w.filter_visit(e, Some(called(&p))) {
            Ok(()) => {}
            // the walk did not go into it: nothing new under it is sent
            Err(Stop::Skip) => return Ok(()),
            Err(Stop::Err(e)) => return Err(e),
        }
    }
    for (name, is_dir) in added {
        match w.walk_dir(&child(dir, name), *is_dir) {
            Ok(()) => {}
            Err(Stop::Skip) => break,
            Err(Stop::Err(e)) => return Err(e),
        }
    }
    Ok(())
}

#[allow(clippy::unnecessary_cast)]
fn is_dir_mode(m: libc::mode_t) -> bool {
    (m as u32) & S_IFMT == 0o040000
}

/// The full path of `rel`, for messages.
fn full_of(root: &super::Root, rel: &[u8]) -> PathBuf {
    if rel.is_empty() { root.path().to_path_buf() } else { root.path().join(OsStr::from_bytes(rel)) }
}

/// `WithHardlinkReset`, as `fsutil.Send` applies it to what the walk gives:
/// a hardlink whose first path was filtered out becomes the regular file,
/// and later links point at it.
pub fn hardlink_reset(entries: &mut [Entry]) {
    let mut seen: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for e in entries.iter_mut() {
        if e.kind == Kind::Dir || e.kind == Kind::Symlink {
            continue;
        }
        if !e.linkname.is_empty() {
            match seen.get(&e.linkname) {
                None => {
                    seen.insert(e.linkname.clone(), e.path.clone());
                    e.linkname.clear();
                }
                Some(v) if *v != e.path => e.linkname = v.clone(),
                Some(_) => {}
            }
        }
        seen.insert(e.path.clone(), e.path.clone());
    }
}

struct Filter {
    /// The include patterns with the follow paths resolved, as matched.
    includes: Vec<Vec<u8>>,
    include: Option<PatternMatcher>,
    exclude: Option<PatternMatcher>,
    only_prefix_includes: bool,
    only_prefix_exclude_exceptions: bool,
}

const PATTERN_CHARS: &[u8] = b"*[]?^\\";

fn without_trailing_glob(p: &Pattern) -> &[u8] {
    let s = p.text();
    let s = s.strip_suffix(b"/**").unwrap_or(s);
    s.strip_suffix(b"/*").unwrap_or(s)
}

impl Filter {
    /// `NewFilterFS`.
    fn new(root: &super::Root, opt: &FilterOpt) -> Result<Filter, WalkError> {
        let mut includes = opt.include_patterns.clone();
        if !opt.follow_paths.is_empty() {
            let targets = follow_links(root, &opt.follow_paths)?;
            if let Some(t) = targets {
                includes.extend(t);
                includes = dedupe_paths(&includes).unwrap_or_default();
            }
        }
        let wrap = |what: &str, l: &[Vec<u8>], e: PatternError| {
            WalkError::Patterns(format!("invalid {what}patterns: {}: {e}", fmt_list(l)))
        };
        let mut f = Filter { includes: includes.clone(), include: None, exclude: None, only_prefix_includes: true, only_prefix_exclude_exceptions: true };
        if !includes.is_empty() {
            let pm = PatternMatcher::new(&includes).map_err(|e| wrap("include", &includes, e))?;
            f.only_prefix_includes = !pm
                .patterns()
                .iter()
                .any(|p| !p.exclusion() && without_trailing_glob(p).iter().any(|c| PATTERN_CHARS.contains(c)));
            f.include = Some(pm);
        }
        if !opt.exclude_patterns.is_empty() {
            let pm = PatternMatcher::new(&opt.exclude_patterns).map_err(|e| wrap("exclude", &opt.exclude_patterns, e))?;
            f.only_prefix_exclude_exceptions = !pm
                .patterns()
                .iter()
                .any(|p| p.exclusion() && without_trailing_glob(p).iter().any(|c| PATTERN_CHARS.contains(c)));
            f.exclude = Some(pm);
        }
        Ok(f)
    }
}

/// Some pattern of `pm` (exceptions if `exceptions`, else the others) could
/// match something inside `dir`.
fn could_match_inside(pm: &PatternMatcher, dir_slash: &[u8], exceptions: bool) -> bool {
    pm.patterns().iter().filter(|p| p.exclusion() == exceptions).any(|p| {
        let mut s = without_trailing_glob(p).to_vec();
        s.push(b'/');
        s.starts_with(dir_slash)
    })
}

enum Stop {
    Skip,
    Err(WalkError),
}

impl From<WalkError> for Stop {
    fn from(e: WalkError) -> Stop {
        Stop::Err(e)
    }
}

struct VisitedDir {
    entry: Entry,
    path_with_sep: Vec<u8>,
    include_info: MatchInfo,
    exclude_info: MatchInfo,
    called_fn: bool,
    skip_fn: bool,
}

type Callback<'a> = dyn FnMut(&Entry) -> Result<Control, WalkError> + 'a;

struct Walker<'a, 'f> {
    root: &'a super::Root,
    filter: Filter,
    parents: Vec<VisitedDir>,
    /// inode -> first path, for hardlinks (`setUnixOpt`'s seenFiles).
    seen: HashMap<u64, Vec<u8>>,
    f: &'a mut Callback<'f>,
    known: Option<&'a Known>,
    /// Whether the last entry matched was left out by the patterns (a
    /// folder may still be sent for what it holds).
    last_skip: bool,
    /// The entry being matched could not be read (its open's error): it
    /// fails the walk only if the walk sends it (`entry_with`).
    unreadable: Option<io::Error>,
    /// The reads of the entries of the folder being walked, made at once
    /// on a slow file system ([`Walker::read_ahead`]), by path.
    pre: HashMap<Vec<u8>, Pre>,
    /// Entries read one at a time so far, and the time they took.
    timed: (u32, Duration),
}

/// What the walk reads of one entry, read ahead: its lstat, a link's
/// target and its xattrs (None where `known` holds them).
struct Pre {
    st: io::Result<libc::stat>,
    rest: Rest,
}

/// What [`Pre`] holds beyond the stat.
struct Rest {
    link: Option<io::Result<Vec<u8>>>,
    xattrs: Option<io::Result<Xattrs>>,
}

/// An entry's xattrs, by name, sorted.
type Xattrs = Vec<(Vec<u8>, Vec<u8>)>;

/// Reads ahead at once, on a slow file system.
const READ_AHEAD: usize = super::SLOW_THREADS;

fn child(rel: &[u8], name: &[u8]) -> Vec<u8> {
    if rel.is_empty() {
        return name.to_vec();
    }
    let mut p = Vec::with_capacity(rel.len() + 1 + name.len());
    p.extend_from_slice(rel);
    p.push(b'/');
    p.extend_from_slice(name);
    p
}

fn call(f: &mut Callback<'_>, e: &Entry) -> Result<(), Stop> {
    match f(e)? {
        Control::Continue => Ok(()),
        Control::SkipDir => Err(Stop::Skip),
    }
}

/// `mkstat` with the client's map: lstat, owners 0, hardlinks by inode.
#[allow(clippy::unnecessary_cast)]
fn mkstat(root: &super::Root, rel: &[u8], seen: Option<&mut HashMap<u64, Vec<u8>>>, known: Option<&Known>) -> Result<Entry, WalkError> {
    let md = root.lstat(rel).map_err(|err| WalkError::Io { op: "lstat", path: full_of(root, rel), err })?;
    crate::timing::count("walk-stat", 1);
    entry_of(root, rel, &md, seen, known)
}

/// [`mkstat`], with an entry the caller may not read given with its
/// open's error instead of failing (see [`entry_with`]).
fn mkstat_with(root: &super::Root, rel: &[u8], seen: Option<&mut HashMap<u64, Vec<u8>>>, known: Option<&Known>, pre: Option<Pre>) -> Result<(Entry, Option<io::Error>), WalkError> {
    let (md, pre) = match pre {
        Some(p) => {
            let md = p.st.map_err(|err| WalkError::Io { op: "lstat", path: full_of(root, rel), err })?;
            root.note_stat(rel, &md);
            (md, Some(p.rest))
        }
        None => (root.lstat(rel).map_err(|err| WalkError::Io { op: "lstat", path: full_of(root, rel), err })?, None),
    };
    crate::timing::count("walk-stat", 1);
    entry_with(root, rel, &md, seen, known, pre)
}

/// The entry for `rel` with lstat `md`: its link target and xattrs taken
/// from `known` when the stat is the one they were read at, else read.
pub(super) fn entry_of(root: &super::Root, rel: &[u8], md: &libc::stat, seen: Option<&mut HashMap<u64, Vec<u8>>>, known: Option<&Known>) -> Result<Entry, WalkError> {
    match entry_with(root, rel, md, seen, known, None)? {
        (e, None) => Ok(e),
        (_, Some(err)) => Err(WalkError::Io { op: "open", path: full_of(root, rel), err }),
    }
}

/// [`entry_of`], but an entry the caller may not read, whose xattrs could
/// not be listed for that (macOS asks for read access to list them), comes
/// back without xattrs and with its open's error: the walk fails with it
/// only if it sends the entry, as the client fails when it opens it, and
/// an entry the patterns leave out is never read (on Linux the list needs
/// no read access, so it is never refused for that).
#[allow(clippy::unnecessary_cast)]
fn entry_with(
    root: &super::Root,
    rel: &[u8],
    md: &libc::stat,
    seen: Option<&mut HashMap<u64, Vec<u8>>>,
    known: Option<&Known>,
    pre: Option<Rest>,
) -> Result<(Entry, Option<io::Error>), WalkError> {
    let full = || full_of(root, rel);
    let Rest { link: pre_link, xattrs: pre_xattrs } = pre.unwrap_or(Rest { link: None, xattrs: None });
    let mut e = plain_entry(rel, md);
    let kind = e.kind;
    let nlink = e.nlink;
    let ino = e.ino;
    if kind != Kind::Dir
        && let Some(seen) = seen
    {
        let mut linked = false;
        if nlink > 1
            && let Some(first) = seen.get(&ino)
        {
            e.linkname = first.clone();
            linked = true;
        }
        if !linked {
            seen.insert(ino, rel.to_vec());
        }
    }
    let k = known.and_then(|k| k.get(&e));
    crate::timing::count("walk-records", 1);
    if k.is_none() {
        crate::timing::count("walk-read", 1);
    }
    if kind == Kind::Symlink {
        e.linkname = match (k, pre_link) {
            (Some(k), _) => k.linkname.clone(),
            (None, Some(l)) => {
                let l = l.map_err(|err| WalkError::Io { op: "readlink", path: full(), err })?;
                root.note_link(rel, &l);
                l
            }
            (None, None) => root.readlink(rel).map_err(|err| WalkError::Io { op: "readlink", path: full(), err })?,
        };
    }
    if let Some(k) = k {
        root.note_known(rel, (kind == Kind::Symlink).then_some(k.linkname.as_slice()), &k.xattrs);
    }
    let read = match (k, pre_xattrs) {
        (Some(_), _) => None,
        (None, Some(Ok(x))) => {
            root.note_xattrs(rel, &x);
            Some(Ok(x))
        }
        (None, Some(Err(e))) => Some(Err(e)),
        (None, None) => Some(read_xattrs(root, rel)),
    };
    let mut unreadable = None;
    e.xattrs = match (k, read) {
        (Some(k), _) => k.xattrs.clone(),
        (None, Some(Ok(x))) => x,
        // An entry the caller may not read fails as the client's open of
        // it does (`open f: permission denied`), even where the xattr read
        // comes first and is refused first.
        (None, Some(Err(err))) if err.raw_os_error() == Some(libc::EACCES) => match root.can_open(rel) {
            Err(open) => {
                unreadable = Some(open);
                Vec::new()
            }
            Ok(()) => return Err(WalkError::Io { op: "failed to xattr", path: full(), err }),
        },
        (None, Some(Err(err))) => return Err(WalkError::Io { op: "failed to xattr", path: full(), err }),
        (None, None) => Vec::new(),
    };
    Ok((e, unreadable))
}

/// The entry for `rel` from its lstat alone: no hard link, link target or
/// xattrs yet.
#[allow(clippy::unnecessary_cast)]
fn plain_entry(rel: &[u8], md: &libc::stat) -> Entry {
    let mode = md.st_mode as u32;
    let kind = match mode & S_IFMT {
        0o040000 => Kind::Dir,
        0o120000 => Kind::Symlink,
        0o010000 => Kind::Fifo,
        0o020000 => Kind::CharDev,
        0o060000 => Kind::BlockDev,
        _ => Kind::File,
    };
    let mut e = Entry {
        path: rel.to_vec(),
        kind,
        mode: mode & 0o7777,
        uid: 0,
        gid: 0,
        size: 0,
        linkname: Vec::new(),
        mtime_ns: time_ns(md.st_mtime as i64, md.st_mtime_nsec as i64),
        dev_major: 0,
        dev_minor: 0,
        dev: md.st_dev as u64,
        ino: md.st_ino as u64,
        nlink: md.st_nlink as u64,
        ctime_ns: time_ns(md.st_ctime as i64, md.st_ctime_nsec as i64),
        raw_mode: mode,
        xattrs: Vec::new(),
    };
    if kind != Kind::Dir {
        if kind == Kind::CharDev || kind == Kind::BlockDev {
            // the old encoding fsutil uses (stat_unix.go major/minor)
            let rdev = md.st_rdev as u64;
            e.dev_major = (rdev >> 8) & 0xfff;
            e.dev_minor = (rdev & 0xff) | ((rdev >> 12) & 0xfff00);
        }
        e.size = md.st_size as u64;
    }
    e
}

/// `loadXattr`: macOS's own attributes stay behind, and so does the host's
/// SELinux label: it says how this machine's policy sees the file, is never
/// put in a layer, and would make the same context key differently on a
/// host that labels files (Fedora, RHEL) than on one that does not.
fn skip_xattr(name: &[u8]) -> bool {
    name.starts_with(b"com.apple.") || name == b"security.selinux"
}

/// The xattrs of the entry itself (a symlink's own, not its target's). A
/// file system without xattrs gives none; a value that cannot be read is
/// left out, as upstream does.
fn read_xattrs(root: &super::Root, rel: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let out = read_xattrs_unnoted(root, rel)?;
    root.note_xattrs(rel, &out);
    Ok(out)
}

/// [`read_xattrs`], not noted for the snapshot (the walk notes them in
/// its order).
fn read_xattrs_unnoted(root: &super::Root, rel: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    for name in root.list_xattrs(rel)? {
        if skip_xattr(&name) {
            continue;
        }
        if let Ok(v) = root.get_xattr(rel, &name) {
            out.push((name, v));
        }
    }
    out.sort();
    Ok(out)
}

/// A name in a folder and whether it is a folder.
type Child = (Vec<u8>, bool);

impl Walker<'_, '_> {
    /// `filepath.WalkDir`'s walkDir. The folders being walked are an
    /// explicit stack, not a recursion, so a context of any depth is walked
    /// on any thread's stack; a path longer than any the system takes is
    /// refused here, before anything reads it ([`super::MAX_PATH`]).
    fn walk_dir(&mut self, rel: &[u8], is_dir: bool) -> Result<(), Stop> {
        let mut stack: Vec<(Vec<u8>, std::vec::IntoIter<Child>)> = Vec::new();
        if let Some(children) = self.enter_dir(rel, is_dir)? {
            stack.push((rel.to_vec(), children.into_iter()));
        }
        while let Some((dir, children)) = stack.last_mut() {
            let Some((name, child_is_dir)) = children.next() else {
                stack.pop();
                continue;
            };
            let crel = child(dir, &name);
            match self.enter_dir(&crel, child_is_dir) {
                Ok(Some(children)) => stack.push((crel, children.into_iter())),
                Ok(None) => {}
                // the rest of the folder is skipped, as upstream's loop breaks
                Err(Stop::Skip) => {
                    stack.pop();
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// One entry of [`Walker::walk_dir`]: its callback, and for a folder
    /// the names to walk next (None when there is nothing to go into).
    fn enter_dir(&mut self, rel: &[u8], is_dir: bool) -> Result<Option<Vec<Child>>, Stop> {
        if let Some((len, limit)) = self.root.too_long(rel) {
            return Err(Stop::Err(WalkError::TooDeep { path: rel.to_vec(), len, limit }));
        }
        match self.visit(rel, None) {
            Ok(()) => {}
            Err(Stop::Skip) if is_dir => return Ok(None),
            Err(e) => return Err(e),
        }
        if !is_dir {
            return Ok(None);
        }
        match self.root.read_dir(rel) {
            Ok(c) => {
                self.read_ahead(rel, &c);
                Ok(Some(c))
            }
            Err(err) => match self.visit(rel, Some(err)) {
                Ok(()) => Ok(Some(Vec::new())),
                Err(Stop::Skip) => Ok(None),
                Err(e) => Err(e),
            },
        }
    }

    /// On a slow file system (the entries read so far took
    /// `SLOW_ENTRY` or more each), reads what the walk will read of each of
    /// `children` of `dir`, [`READ_AHEAD`] at a time: the walk then
    /// visits them in its order as before, from these reads. Each child of
    /// a folder the walk goes into is visited (or the rest of the folder
    /// is skipped, and what was read ahead for it is dropped), so the reads
    /// are the ones the walk would make, made at once.
    fn read_ahead(&mut self, dir: &[u8], children: &[Child]) {
        let (n, took) = self.timed;
        if children.len() < 8 || n < 2 || took < super::SLOW_ENTRY * n {
            return;
        }
        let root = self.root;
        let known = self.known;
        let paths: Vec<Vec<u8>> = children.iter().map(|(name, _)| child(dir, name)).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let one = |rel: &[u8]| -> Pre {
            let st = root.lstat_live(rel);
            let (mut link, mut xattrs) = (None, None);
            if let Ok(md) = &st {
                let e = plain_entry(rel, md);
                if known.and_then(|k| k.get(&e)).is_none() {
                    if e.kind == Kind::Symlink {
                        link = Some(root.readlink_live(rel));
                    }
                    xattrs = Some(read_xattrs_unnoted(root, rel));
                }
            }
            Pre { st, rest: Rest { link, xattrs } }
        };
        let read: Vec<(usize, Pre)> = std::thread::scope(|s| {
            // Read-ahead only: threads the system refuses leave those
            // paths to the walk, which reads what it finds unread.
            let workers: Vec<_> = (0..READ_AHEAD.min(paths.len()))
                .filter_map(|_| {
                    std::thread::Builder::new()
                        .name("kiri-walk-ahead".into())
                        .spawn_scoped(s, || {
                            let mut mine = Vec::new();
                            // A switch that fails leaves these unread: the walk
                            // then reads them itself and reports it.
                            let _ = root.scope(|| {
                                loop {
                                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    let Some(p) = paths.get(i) else { break };
                                    mine.push((i, one(p)));
                                }
                                Ok(())
                            });
                            mine
                        })
                        .ok()
                })
                .collect();
            workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect()
        });
        crate::timing::count("walk-read-ahead", read.len() as u64);
        for (i, p) in read {
            self.pre.insert(paths[i].clone(), p);
        }
    }

    /// The callback chain for one entry: fsutil's `fs.Walk` (root left out,
    /// not-exist errors become SkipDir), the map filter (stat, owners 0),
    /// then the pattern filter.
    fn visit(&mut self, rel: &[u8], walk_err: Option<io::Error>) -> Result<(), Stop> {
        if rel.is_empty() {
            return Ok(());
        }
        let r = (|| {
            if let Some(err) = walk_err {
                return Err(Stop::Err(WalkError::Io { op: "open", path: full_of(self.root, rel), err }));
            }
            let pre = self.pre.remove(rel);
            let t = pre.is_none().then(Instant::now);
            let (e, unreadable) = mkstat_with(self.root, rel, Some(&mut self.seen), self.known, pre)?;
            if let Some(t) = t {
                self.timed.0 = self.timed.0.saturating_add(1);
                self.timed.1 += t.elapsed();
            }
            self.unreadable = unreadable;
            let r = self.filter_visit(e, None);
            self.unreadable = None;
            r
        })();
        match r {
            Err(Stop::Err(e)) if e.is_not_exist() => Err(Stop::Skip),
            r => r,
        }
    }

    /// `filterFS.Walk`'s callback.
    /// With `replay`, a folder the walk went through already: matched
    /// and remembered as a parent as then, its callback taken as made
    /// (`Some(true)`) or not, and no callback made now.
    fn filter_visit(&mut self, entry: Entry, replay: Option<bool>) -> Result<(), Stop> {
        let path = entry.path.clone();
        let is_dir = entry.kind == Kind::Dir;
        let matchers = self.filter.include.is_some() || self.filter.exclude.is_some();
        let mut dir: Option<VisitedDir> = None;
        if matchers {
            while let Some(last) = self.parents.last() {
                if path.starts_with(&last.path_with_sep) {
                    break;
                }
                self.parents.pop();
            }
            if is_dir {
                dir = Some(VisitedDir {
                    entry: entry.clone(),
                    path_with_sep: child(&path, b""),
                    include_info: MatchInfo::default(),
                    exclude_info: MatchInfo::default(),
                    called_fn: false,
                    skip_fn: false,
                });
            }
        }
        let dir_slash = child(&path, b"");
        let mut skip = false;

        if let Some(inc) = &self.filter.include {
            let parent = self.parents.last().map(|d| d.include_info.clone()).unwrap_or_default();
            let (m, info) = inc
                .matches_using_parent_results(&path, &parent)
                .map_err(|e| WalkError::Match(format!("failed to match includepatterns: {e}")))?;
            if let Some(d) = &mut dir {
                d.include_info = info;
            }
            if !m {
                if is_dir && self.filter.only_prefix_includes && !could_match_inside(inc, &dir_slash, false) {
                    return Err(Stop::Skip);
                }
                skip = true;
            }
        }

        if let Some(exc) = &self.filter.exclude {
            let parent = self.parents.last().map(|d| d.exclude_info.clone()).unwrap_or_default();
            let (m, info) = exc
                .matches_using_parent_results(&path, &parent)
                .map_err(|e| WalkError::Match(format!("failed to match excludepatterns: {e}")))?;
            if let Some(d) = &mut dir {
                d.exclude_info = info;
            }
            if m {
                if is_dir
                    && self.filter.only_prefix_exclude_exceptions
                    && (!exc.exclusions() || !could_match_inside(exc, &dir_slash, true))
                {
                    return Err(Stop::Skip);
                }
                skip = true;
            }
        }

        // from here on the directory is remembered as a parent, whatever
        // the outcome (upstream's deferred append)
        self.last_skip = skip;
        let r = if let Some(called) = replay {
            if let Some(d) = &mut dir {
                d.called_fn = called;
            }
            Ok(())
        } else if skip {
            Ok(())
        } else if let Some(err) = self.unreadable.take() {
            return Err(Stop::Err(WalkError::Io { op: "open", path: full_of(self.root, &path), err }));
        } else {
            if let Some(d) = &mut dir {
                d.called_fn = true;
            }
            self.call_with_parents(&entry)
        };
        if let Some(d) = dir {
            self.parents.push(d);
        }
        r
    }

    /// Reports the parents not reported yet (excluded directories holding a
    /// re-included path), then the entry.
    fn call_with_parents(&mut self, entry: &Entry) -> Result<(), Stop> {
        for i in 0..self.parents.len() {
            if self.parents[i].skip_fn {
                return Err(Stop::Skip);
            }
            if self.parents[i].called_fn {
                continue;
            }
            self.parents[i].called_fn = true;
            match call(self.f, &self.parents[i].entry) {
                Ok(()) => {}
                Err(Stop::Skip) => {
                    self.parents[i].skip_fn = true;
                    return Err(Stop::Skip);
                }
                Err(e) => return Err(e),
            }
        }
        call(self.f, entry)
    }
}

// ---- follow paths ----

/// `FollowLinks`: the follow paths with every symlink on the way (and in a
/// wildcard last component) resolved inside the context, as include
/// patterns. `None` when one of them is the root: then nothing is filtered.
fn follow_links(root: &super::Root, paths: &[Vec<u8>]) -> Result<Option<Vec<Vec<u8>>>, WalkError> {
    let mut r = Resolver { root, resolved: std::collections::HashSet::new() };
    for p in paths {
        r.append(p)?;
    }
    let mut res: Vec<Vec<u8>> = r.resolved.into_iter().collect();
    res.sort();
    Ok(dedupe_paths(&res))
}

/// `dedupePaths`: drops paths under an earlier one; `None` if `.` is there.
fn dedupe_paths(paths: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut last: Vec<u8> = Vec::new();
    for s in paths {
        if s == b"." {
            return None;
        }
        let mut prefix = last.clone();
        prefix.push(b'/');
        if s.starts_with(&prefix) {
            continue;
        }
        out.push(s.clone());
        last = s.clone();
    }
    Some(out)
}

struct Resolver<'a> {
    root: &'a super::Root,
    resolved: std::collections::HashSet<Vec<u8>>,
}

impl Resolver<'_> {
    fn full(&self, rel: &[u8]) -> PathBuf {
        full_of(self.root, rel)
    }

    /// fsutil's `symlinkResolver.append`. Upstream recurses into each
    /// link target; a chain of links is input of any length, so the paths
    /// still to resolve are a stack here, taken in upstream's order (the
    /// first target and all it leads to before the second).
    fn append(&mut self, p: &[u8]) -> Result<(), WalkError> {
        let mut todo: Vec<Vec<u8>> = vec![p.to_vec()];
        while let Some(p) = todo.pop() {
            self.append_one(&p, &mut todo)?;
        }
        Ok(())
    }

    /// One path of [`Resolver::append`]; the link targets it leads to are
    /// pushed on `todo`, last first.
    fn append_one(&mut self, p: &[u8], todo: &mut Vec<Vec<u8>>) -> Result<(), WalkError> {
        let mut p = join(b".", p);
        let mut current: Vec<u8> = b".".to_vec();
        loop {
            let (first, rest) = match p.iter().position(|&c| c == b'/') {
                Some(i) => (p[..i].to_vec(), p[i + 1..].to_vec()),
                None => (p.clone(), Vec::new()),
            };
            current = join(&current, &first);
            let targets = self.read_symlink(&current, true)?;
            p = rest;
            if (p.is_empty() || targets.is_some()) && self.resolved.contains(&current) {
                return Ok(());
            }
            if let Some(targets) = targets {
                self.resolved.insert(current.clone());
                todo.extend(targets.iter().rev().map(|t| join(t, &p)));
                return Ok(());
            }
            if p.is_empty() {
                self.resolved.insert(current);
                return Ok(());
            }
        }
    }

    /// The targets of the symlink at `p` (or of every symlink a wildcard
    /// last component matches), each joined to `/` so `..` cannot leave the
    /// context. `None` when nothing there is a symlink.
    fn read_symlink(&self, p: &[u8], allow_wildcard: bool) -> Result<Option<Vec<Vec<u8>>>, WalkError> {
        let name = base(p);
        if allow_wildcard && contains_wildcards(name) {
            let parent = dir(p);
            let entries = match self.read_dir(&parent) {
                Ok(Some(e)) => e,
                Ok(None) => return Ok(None),
                Err(err) => return Err(WalkError::Io { op: "readdir: open", path: self.full(&parent), err }),
            };
            let mut out: Option<Vec<Vec<u8>>> = None;
            for n in entries {
                if go_match(name, &n).unwrap_or(false)
                    && let Some(t) = self.read_symlink(&join(&parent, &n), false)?
                {
                    out.get_or_insert_with(Vec::new).extend(t);
                }
            }
            return Ok(out);
        }
        let c = clean(p);
        if c == b"/" || c == b"." {
            return Ok(None);
        }
        let full = self.full(&c);
        let md = match self.root.lstat(&c) {
            Ok(m) => m,
            Err(err) if is_not_exist(&err) => return Ok(None),
            Err(err) => return Err(WalkError::Io { op: "lstat", path: full, err }),
        };
        #[allow(clippy::unnecessary_cast)]
        if (md.st_mode as u32) & S_IFMT != 0o120000 {
            return Ok(None);
        }
        let link = self.root.readlink(&c).map_err(|err| WalkError::Io { op: "readlink", path: full.clone(), err })?;
        let link = clean(&link);
        if link.first() == Some(&b'/') {
            return Ok(Some(vec![link]));
        }
        Ok(Some(vec![join(b"/", &join(&dir(p), &link))]))
    }

    /// Names in a directory of the context, sorted; `None` if it is not
    /// there or not a directory.
    fn read_dir(&self, rel: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
        let c = clean(rel);
        let c: &[u8] = if c == b"/" || c == b"." { b"" } else { &c };
        if !c.is_empty() {
            match self.root.lstat(c) {
                Ok(m) if is_dir_mode(m.st_mode) => {}
                Ok(_) => return Ok(None),
                Err(e) if is_not_exist(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        match self.root.read_dir(c) {
            Ok(l) => Ok(Some(l.into_iter().map(|(n, _)| n).collect())),
            Err(e) if is_not_exist(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A walk error from a path too long is the short text, the path cut.
    #[test]
    fn a_name_too_long_from_the_walk_is_said_short() {
        let path = std::path::PathBuf::from(format!("/ctx/{}f", "d/".repeat(3000)));
        let e = WalkError::Io { op: "failed to xattr", path, err: io::Error::from_raw_os_error(libc::ENAMETOOLONG) };
        let s = e.to_string();
        assert!(s.len() < 400 && s.starts_with("the path is too deep: /ctx/d/d/") && s.ends_with("file name too long"), "{s}");
    }

    fn set_xattr(p: &Path, name: &str, value: &[u8]) -> bool {
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        let n = std::ffi::CString::new(name).unwrap();
        // SAFETY: both strings are NUL-terminated and live across the call;
        // value is a valid buffer of its length.
        let r = unsafe {
            #[cfg(target_os = "linux")]
            {
                libc::lsetxattr(c.as_ptr(), n.as_ptr(), value.as_ptr().cast(), value.len(), 0)
            }
            #[cfg(target_os = "macos")]
            {
                libc::setxattr(c.as_ptr(), n.as_ptr(), value.as_ptr().cast(), value.len(), 0, libc::XATTR_NOFOLLOW)
            }
        };
        r == 0
    }

    #[test]
    fn xattrs_are_read_except_apple_ones() {
        let root = std::env::temp_dir().join(format!("kiri-forge-xattr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let f = root.join("f");
        std::fs::write(&f, b"x").unwrap();
        if !set_xattr(&f, "user.b", b"2") {
            eprintln!("no user xattrs on {}: not checked", root.display());
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        assert!(set_xattr(&f, "user.a", b"1"));
        set_xattr(&f, "user.com.apple.x", b"kept");
        let mut got = Vec::new();
        walk(&root, &FilterOpt::default(), |e| {
            got.push(e.xattrs.clone());
            Ok(Control::Continue)
        })
        .unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let want: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"user.a".to_vec(), b"1".to_vec()),
            (b"user.b".to_vec(), b"2".to_vec()),
            (b"user.com.apple.x".to_vec(), b"kept".to_vec()),
        ];
        assert_eq!(got, vec![want]);
        assert!(skip_xattr(b"com.apple.quarantine"));
        assert!(skip_xattr(b"security.selinux"));
        assert!(!skip_xattr(b"security.capability"));
    }

    #[test]
    fn dedupe() {
        let l = |v: &[&str]| v.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        assert_eq!(dedupe_paths(&l(&["a", "a/b", "ab", "c"])), Some(l(&["a", "ab", "c"])));
        assert_eq!(dedupe_paths(&l(&["a", "."])), None);
    }

    #[test]
    fn hardlink_reset_promotes_next_path() {
        let e = |p: &str, l: &str| Entry {
            path: p.into(),
            kind: Kind::File,
            mode: 0o644,
            uid: 0,
            gid: 0,
            size: 1,
            linkname: l.into(),
            mtime_ns: 0,
            dev_major: 0,
            dev_minor: 0,
            dev: 0,
            ino: 1,
            nlink: 3,
            ctime_ns: 0,
            raw_mode: S_IFREG | 0o644,
            xattrs: Vec::new(),
        };
        // "a" was filtered out: "b" becomes the file, "c" links to "b"
        let mut l = vec![e("b", "a"), e("c", "a")];
        hardlink_reset(&mut l);
        assert_eq!(l[0].linkname, b"");
        assert_eq!(l[1].linkname, b"b");
    }
}
