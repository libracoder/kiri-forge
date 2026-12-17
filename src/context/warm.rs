//! The walk of a rebuild, made from the last walk of the same folder.
//!
//! A walk's record ([`super::shot::Shot`]) holds every lstat, link target,
//! xattr list and folder listing it read. The next walk with the same
//! patterns and caller does not walk again: it takes one lstat of every
//! path in the record (in parallel, one credential switch per thread, the
//! folder's handle kept while the paths stay in it) and compares it with
//! the recorded one. Only paths whose stat differs, or was within a
//! timestamp tick of the last walk's start, are read again (link, xattrs);
//! only folders whose stat differs are listed again. What a listing adds
//! is walked as a walk would; what it drops leaves the record.
//!
//! The trust rules are the stat index's: a stat is the
//! same only if device, inode, mode, links, owner, size, mtime and ctime
//! are; a file changed in place keeps its folder's times, so every path is
//! looked at, never skipped by its folder's. A folder's names change only
//! with its mtime, so a folder whose stat is the same is not listed again.
//! An entry recorded within a tick of its walk's start is read again.
//!
//! What cannot be followed this way makes a whole walk instead, with the
//! same result and errors a walk always gives: a lookup that fails other
//! than by the path being gone, a path that changed type, a file with
//! more than one link (the walk names later links by the first path it
//! reached), and a listing that changed while include or exclude patterns
//! or follow paths are set (what they let through depends on more than
//! the name).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::shot::{Shot, subtree, walk_cmp, within};
use super::walk::{Control, Entry, FilterOpt, Known, Kind, WalkError, entry_of, includes_of, left_out_above, walk_added, walk_known};
use crate::copyindex::TICK_NS;

/// A finished walk: what it read, the entries it gave in walk order, and
/// when it started. Kept between builds to start the next walk from.
#[derive(Clone)]
pub struct Walked {
    /// Names this state of the folder: a walk that changed anything gets
    /// a new one.
    pub id: u64,
    pub(crate) shot: Arc<Shot>,
    pub entries: Arc<Vec<Entry>>,
    pub taken_ns: i64,
    /// The patterns and caller the walk was made with.
    fingerprint: Vec<u8>,
    /// The include patterns with the follow paths resolved: a link on
    /// the way that now points elsewhere makes a whole walk.
    includes: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Walked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Walked").field("id", &self.id).field("entries", &self.entries.len()).finish_non_exhaustive()
    }
}

/// What a walk found changed since the walk it was made from: paths of
/// entries it gives, in walk order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// The walk these are changes from; None for a whole walk.
    pub from: Option<u64>,
    /// Entries read again: their stat changed, or was too recent to trust.
    pub changed: Vec<Vec<u8>>,
    pub added: Vec<Vec<u8>>,
    pub removed: Vec<Vec<u8>>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty() && self.added.is_empty() && self.removed.is_empty()
    }
}

fn new_id() -> u64 {
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}

/// What the record depends on beyond the folder: the patterns and the
/// caller.
fn fingerprint(root: &super::Root, opt: &FilterOpt) -> Vec<u8> {
    format!("{opt:?}|{:?}", root.caller()).into_bytes()
}

/// Walks `root` with `opt`, from `prev` (the last walk of this folder)
/// when it was made the same way, else whole (`known` then saves the
/// link and xattr reads of entries whose stat is unchanged).
pub fn walk_warm(root: &super::Root, opt: &FilterOpt, prev: Option<Walked>, known: Option<&Known>, taken_ns: i64) -> Result<(Walked, Changes), WalkError> {
    let fp = fingerprint(root, opt);
    if let Some(mut p) = prev.filter(|p| p.fingerprint == fp) {
        let plain = opt.include_patterns.is_empty() && opt.exclude_patterns.is_empty() && opt.follow_paths.is_empty();
        let same_includes = opt.follow_paths.is_empty() || includes_of(root, opt).is_ok_and(|i| i == p.includes);
        if same_includes && let Some(c) = verify(root, opt, &mut p, plain, taken_ns)? {
            root.serve(Arc::clone(&p.shot));
            return Ok((p, c));
        }
        crate::timing::count("walk-whole", 1);
    }
    let mut entries = Vec::new();
    root.keep_snapshot();
    let r = root.scope(|| {
        Ok(walk_known(root, opt, known, |e| {
            entries.push(e.clone());
            Ok(Control::Continue)
        }))
    });
    r.map_err(|err| WalkError::Io { op: "lstat", path: root.path().into(), err })??;
    if !entries.windows(2).all(|w| walk_cmp(&w[0].path, &w[1].path).is_lt()) {
        entries.sort_by(|a, b| walk_cmp(&a.path, &b.path));
    }
    let shot = root.shot().unwrap_or_default();
    let includes = if opt.follow_paths.is_empty() { Vec::new() } else { includes_of(root, opt)? };
    Ok((Walked { id: new_id(), shot, entries: Arc::new(entries), taken_ns, fingerprint: fp, includes }, Changes::default()))
}

#[allow(clippy::unnecessary_cast)]
fn same(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_mode == b.st_mode
        && a.st_nlink == b.st_nlink
        && a.st_uid == b.st_uid
        && a.st_gid == b.st_gid
        && a.st_rdev == b.st_rdev
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

#[allow(clippy::unnecessary_cast)]
fn times(st: &libc::stat) -> (i64, i64) {
    (super::walk::time_ns(st.st_mtime as i64, st.st_mtime_nsec as i64), super::walk::time_ns(st.st_ctime as i64, st.st_ctime_nsec as i64))
}

#[allow(clippy::unnecessary_cast)]
fn kind_bits(st: &libc::stat) -> u32 {
    st.st_mode as u32 & super::walk::S_IFMT
}

const DIR: u32 = 0o040000;

/// Threads for the stat of every path: as many as the machine gives, up
/// to eight, for records big enough to share.
fn threads(n: usize) -> usize {
    if n < 4096 {
        return 1;
    }
    std::thread::available_parallelism().map_or(1, |t| t.get().min(8))
}

/// The paths of `shot` whose lstat is not the recorded one (or failed),
/// or whose record was taken within a tick of `limit`, with the new lstat.
fn restat(root: &super::Root, shot: &Shot, limit: i64) -> Result<Vec<(usize, std::io::Result<libc::stat>)>, WalkError> {
    let v = &shot.visits;
    let racy = |st: &libc::stat| {
        let (m, c) = times(st);
        c == 0 || m >= limit || c >= limit
    };
    let chunk = |lo: usize, hi: usize| -> Result<Vec<(usize, std::io::Result<libc::stat>)>, WalkError> {
        let mut out = Vec::new();
        let paths = (lo..hi).filter_map(|i| v[i].st.map(|_| (i, v[i].path.as_slice())));
        root.lstat_each(paths, &mut |i, r| {
            let old = v[i].st.as_ref();
            match (&r, old) {
                (Ok(st), Some(o)) if same(st, o) && !racy(o) => {}
                _ => out.push((i, r)),
            }
        })
        .map_err(|err| WalkError::Io { op: "lstat", path: root.path().into(), err })?;
        Ok(out)
    };
    let n = threads(v.len());
    crate::timing::count("walk-stat", v.iter().filter(|x| x.st.is_some()).count() as u64);
    if n == 1 {
        return chunk(0, v.len());
    }
    // Small runs from a shared counter: folders differ in cost.
    let step = (v.len() / (n * 8)).max(256);
    let next = AtomicU64::new(0);
    let work = || {
        let mut mine = Vec::new();
        loop {
            let k = next.fetch_add(1, Ordering::Relaxed) as usize;
            let lo = k * step;
            if lo >= v.len() {
                break;
            }
            mine.push((lo, chunk(lo, (lo + step).min(v.len()))));
        }
        mine
    };
    let parts: Vec<_> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..n).filter_map(|_| std::thread::Builder::new().name("kiri-warm".into()).spawn_scoped(s, work).ok()).collect();
        // threads the system refuses leave the work to those that started,
        // or, with none, to this one
        if workers.is_empty() {
            return work();
        }
        workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect()
    });
    let mut parts = parts;
    parts.sort_by_key(|(lo, _)| *lo);
    let mut out = Vec::new();
    for (_, p) in parts {
        out.extend(p?);
    }
    Ok(out)
}

/// Brings `p` up to date with the folder; None when a whole walk must be
/// made instead (see the module's notes).
fn verify(root: &super::Root, opt: &FilterOpt, p: &mut Walked, plain: bool, taken_ns: i64) -> Result<Option<Changes>, WalkError> {
    let limit = p.taken_ns.saturating_sub(TICK_NS);
    let found = restat(root, &p.shot, limit)?;
    let mut ch = Changes { from: Some(p.id), ..Changes::default() };
    if found.is_empty() {
        p.taken_ns = taken_ns;
        return Ok(Some(ch));
    }
    let shot = Arc::make_mut(&mut p.shot);
    let entries = Arc::make_mut(&mut p.entries);
    let mut vanished: Vec<Vec<u8>> = Vec::new();
    let mut gone: Vec<Vec<u8>> = Vec::new();
    let mut fresh: Vec<(Vec<u8>, super::shot::Names)> = Vec::new();
    for (i, r) in found {
        let path = shot.visits[i].path.clone();
        let Some(old) = shot.visits[i].st else { continue };
        let st = match r {
            Ok(st) => st,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => {
                vanished.push(path);
                continue;
            }
            Err(_) => return Ok(None),
        };
        if kind_bits(&old) != kind_bits(&st) {
            return Ok(None);
        }
        let is_dir = kind_bits(&st) == DIR;
        if !is_dir && (old.st_nlink > 1 || st.st_nlink > 1) {
            return Ok(None);
        }
        shot.visits[i].st = Some(st);
        if !path.is_empty() {
            // Read again as the walk reads an entry it has not seen.
            let Ok(e) = root.scope(|| Ok(entry_of(root, &path, &st, None, None))) else { return Ok(None) };
            let Ok(e) = e else { return Ok(None) };
            let v = &mut shot.visits[i];
            if e.kind == Kind::Symlink {
                v.link = Some(e.linkname.clone());
            }
            v.xattrs = Some(e.xattrs.clone());
            if let Ok(j) = entries.binary_search_by(|x| walk_cmp(&x.path, &path)) {
                entries[j] = e;
                ch.changed.push(path.clone());
            }
        }
        if is_dir && let Some(old_names) = shot.dir(&path) {
            let Ok(names) = root.read_dir_live(&path) else { return Ok(None) };
            if &names != old_names {
                let join = |n: &[u8]| if path.is_empty() { n.to_vec() } else { [&path[..], b"/", n].concat() };
                // Both lists are sorted by name: one merge finds what left
                // and what came, instead of a scan of one per name of the other.
                let mut new: Vec<(Vec<u8>, bool)> = Vec::new();
                let (mut i, mut j) = (0, 0);
                while i < old_names.len() || j < names.len() {
                    match (old_names.get(i), names.get(j)) {
                        (Some((n, d)), Some((m, e))) => match n.cmp(m) {
                            std::cmp::Ordering::Less => {
                                gone.push(join(n));
                                i += 1;
                            }
                            std::cmp::Ordering::Greater => {
                                new.push((m.clone(), *e));
                                j += 1;
                            }
                            std::cmp::Ordering::Equal => {
                                if e != d {
                                    return Ok(None);
                                }
                                i += 1;
                                j += 1;
                            }
                        },
                        (Some((n, _)), None) => {
                            gone.push(join(n));
                            i += 1;
                        }
                        (None, Some((m, e))) => {
                            new.push((m.clone(), *e));
                            j += 1;
                        }
                        (None, None) => break,
                    }
                }
                if !new.is_empty() {
                    fresh.push((path.clone(), new));
                }
                let k = shot.dirs.binary_search_by(|d| walk_cmp(&d.0, &path)).map_err(|_| WalkError::Io { op: "lstat", path: root.path().into(), err: std::io::Error::other("walk record out of order") })?;
                shot.dirs[k].1 = names;
            }
        }
    }
    if vanished.iter().any(|v| !gone.iter().any(|g| within(v, g))) {
        return Ok(None);
    }
    gone.sort_by(|a, b| walk_cmp(a, b));
    for g in &gone {
        let r = subtree(&shot.visits, |v| &v.path, g);
        shot.visits.drain(r);
        let r = subtree(&shot.dirs, |d| &d.0, g);
        shot.dirs.drain(r);
        let r = subtree(entries, |e| &e.path, g);
        ch.removed.extend(entries.drain(r).map(|e| e.path));
    }
    // Under patterns a folder the patterns leave out is sent only for
    // what it holds: one that no longer holds anything sent is no longer
    // sent itself, as a whole walk would not send it.
    if !plain {
        let mut above: Vec<Vec<u8>> = Vec::new();
        for g in &gone {
            if let Some(k) = g.iter().rposition(|b| *b == b'/') {
                above.push(g[..k].to_vec());
            }
        }
        above.sort_by(|a, b| walk_cmp(a, b));
        above.dedup();
        for dir in above {
            let Ok(Ok(flags)) = root.scope(|| Ok(left_out_above(root, opt, &dir))) else { return Ok(None) };
            for (d, left_out) in flags.into_iter().rev() {
                if left_out != Some(true) {
                    continue;
                }
                let Ok(i) = entries.binary_search_by(|e| walk_cmp(&e.path, &d)) else { continue };
                let holds = entries.get(i + 1).is_some_and(|n| within(&n.path, &d));
                if !holds {
                    entries.remove(i);
                    ch.removed.push(d.clone());
                    ch.changed.retain(|c| *c != d);
                }
            }
        }
        ch.removed.sort_by(|a, b| walk_cmp(a, b));
    }
    ch.changed.retain(|c| !gone.iter().any(|g| within(c, g)));
    fresh.sort_by(|a, b| walk_cmp(&a.0, &b.0));
    for (dir, names) in fresh {
        root.keep_snapshot();
        let mut got = Vec::new();
        let given = |q: &[u8]| entries.binary_search_by(|e| walk_cmp(&e.path, q)).is_ok();
        let r = root.scope(|| {
            Ok(walk_added(root, opt, &dir, &names, &given, &mut |e| {
                got.push(e.clone());
                Ok(Control::Continue)
            }))
        });
        match r {
            Ok(Ok(())) => {}
            // the whole walk gives the error as a walk does
            _ => return Ok(None),
        }
        if got.iter().any(|e| e.kind != Kind::Dir && e.nlink > 1) {
            return Ok(None);
        }
        // What the sub-walk looked at, the folders above the new names
        // again among it, in walk order. Each vector is merged as a whole:
        // both sides are already in walk order, so a stable sort joins them
        // and the duplicates go (a sub-walk's record of a path wins over
        // the old one, field by field, as settling a record does).
        let sub = root.shot().unwrap_or_default();
        let mut visits = std::mem::take(&mut shot.visits);
        visits.extend(sub.visits.iter().cloned());
        visits.sort_by(|a, b| walk_cmp(&a.path, &b.path));
        visits.dedup_by(|later, earlier| {
            if earlier.path != later.path {
                return false;
            }
            earlier.st = later.st.or(earlier.st.take());
            earlier.link = later.link.take().or(earlier.link.take());
            earlier.xattrs = later.xattrs.take().or(earlier.xattrs.take());
            true
        });
        shot.visits = visits;
        let mut dirs = std::mem::take(&mut shot.dirs);
        dirs.extend(sub.dirs.iter().cloned());
        dirs.sort_by(|a, b| walk_cmp(&a.0, &b.0));
        dirs.dedup_by(|later, earlier| {
            if earlier.0 != later.0 {
                return false;
            }
            earlier.1 = std::mem::take(&mut later.1);
            true
        });
        shot.dirs = dirs;
        for e in &got {
            if entries.binary_search_by(|x| walk_cmp(&x.path, &e.path)).is_err() {
                ch.added.push(e.path.clone());
            }
        }
        entries.extend(got);
        entries.sort_by(|a, b| walk_cmp(&a.path, &b.path));
        entries.dedup_by(|later, earlier| earlier.path == later.path);
    }
    ch.added.sort_by(|a, b| walk_cmp(a, b));
    p.id = new_id();
    p.taken_ns = taken_ns;
    Ok(Some(ch))
}
