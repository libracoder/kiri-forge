//! The content checksum of a COPY source (`copy::checksum`, BuildKit's
//! contenthash) made from the context walk's entries instead of a second
//! walk of the folder, with each entry's own digest kept between builds by
//! its stat.
//!
//! The port walks the folder again, looks every path up through its tree
//! and hashes each file, which cost about 15 us per entry even when every
//! file's digest came from a cache. Its digest is a plain function of the
//! entries, though: a directory's is the sha256 of `\0` and its header's
//! digest, then for each child in name order `\0<name>` and the child's
//! digest (digests as `sha256:<hex>` text); a file's, a symlink's and a
//! directory header's is the tarsum header with the bytes
//! (`copy::entry_digest`, the port's own code). So here the tree comes from
//! the walk, only entries whose stat changed are read, and the rest is a
//! few hashes per directory.
//!
//! It covers a selector that names the context's root, or a folder or
//! file reached through folders only, with no wildcard and no include,
//! exclude or required paths: `COPY . /src`, `COPY src/ /app/`. For
//! anything else [`checksum`] says so and the caller uses the port. The
//! two agree byte for byte (tests/walksum.rs compares them on generated
//! trees and on the golden vectors' sources).
//!
//! The walk must be the one the copy reads through: the same
//! `.dockerignore` and follow paths, so the entries are exactly what the
//! port's filtered walk would find.

use std::collections::HashMap;
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::context::{Entry, Kind, StatKey, subtree, walk_cmp, within};
use crate::copy::{ChecksumOpts, Error, entry_digest};
use crate::wire::{Reader, put};

/// Whether the stat an entry was hashed at (`copy::entry_digest`'s
/// identity) is the one the walk saw. A folder's identity size is not the
/// walk's (0), so it is taken from the walk there.
fn same_as_walked(id: &[i64; 8], e: &Entry) -> bool {
    let [dev, ino, size, ms, mn, cs, cn, mode] = *id;
    let dir = e.kind == Kind::Dir;
    let key = StatKey::of(dev, ino, if dir { e.size as i64 } else { size }, crate::context::time_ns(ms, mn), crate::context::time_ns(cs, cn), mode);
    key == StatKey::entry(e)
}

/// The stat a digest was taken at, the digest, and a file's plain sha256.
type Sum = (StatKey, [u8; 32], Option<[u8; 32]>);

/// Each entry's own digest by path, with the stat it was taken at, and a
/// regular file's plain sha256 (what a layer writer checks its bytes by).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sums {
    by_path: HashMap<Vec<u8>, Sum>,
}

impl Sums {
    pub fn len(&self) -> usize {
        self.by_path.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_path.is_empty()
    }

    fn get(&self, e: &Entry) -> Option<([u8; 32], Option<[u8; 32]>)> {
        self.by_path.get(&e.path).filter(|(k, ..)| *k == StatKey::entry(e)).map(|(_, d, p)| (*d, *p))
    }

    /// Every regular file held, under `root`: its full path, stat key,
    /// checksum digest and plain sha256 (for `copy::HashCache::vouch`).
    pub fn files(&self, root: &str) -> impl Iterator<Item = (String, StatKey, String, [u8; 32])> + '_ {
        let root = root.to_owned();
        self.by_path.iter().filter_map(move |(p, (k, d, plain))| Some((format!("{root}/{}", String::from_utf8_lossy(p)), *k, text(d), (*plain)?)))
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut all: Vec<_> = self.by_path.iter().collect();
        all.sort_by(|a, b| a.0.cmp(b.0));
        out.extend_from_slice(&(all.len() as u64).to_le_bytes());
        for (p, (k, d, plain)) in all {
            put(out, p);
            for v in k.values() {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(d);
            match plain {
                Some(x) => {
                    out.push(1);
                    out.extend_from_slice(x);
                }
                None => out.push(0),
            }
        }
    }

    pub fn decode(data: &[u8]) -> Option<Sums> {
        let mut r = Reader(data);
        let n = r.u64()?;
        let mut by_path = HashMap::with_capacity(n.min(1 << 24) as usize);
        for _ in 0..n {
            let p = r.bytes()?.to_vec();
            let mut k = [0i64; 6];
            for v in &mut k {
                *v = r.u64()? as i64;
            }
            let d: [u8; 32] = r.take(32)?.try_into().ok()?;
            let plain = match r.take(1)?[0] {
                0 => None,
                1 => Some(r.take(32)?.try_into().ok()?),
                _ => return None,
            };
            by_path.insert(p, (StatKey::from(k), d, plain));
        }
        r.0.is_empty().then_some(Sums { by_path })
    }
}

/// A checksum made from the walk.
#[derive(Debug)]
pub struct Walked {
    /// `sha256:<hex>`, as the port gives it.
    pub digest: String,
    /// The entry digests to keep for next time: those of entries that held
    /// still while read and did not change within a tick of the walk.
    pub keep: Sums,
    /// Every entry digest of this checksum, kept or read now, for this
    /// build's copy (racy ones included: within one build the layer
    /// writer's check of each body covers them).
    pub all: Sums,
    /// Entries read (their digest was not kept) and entries taken as kept.
    pub read: usize,
    pub reused: usize,
}

/// When the walk started (ns), the timestamp tick, and threads for reading.
#[derive(Debug, Clone, Copy)]
pub struct WalkTime {
    pub taken_ns: i64,
    pub tick_ns: i64,
    pub threads: usize,
}

/// Whether [`checksum`] can make the digest of this selector at all.
pub fn covers(selector: &str, opts: &ChecksumOpts) -> bool {
    !opts.wildcard && opts.include_patterns.is_empty() && opts.exclude_patterns.is_empty() && opts.required_paths.is_empty() && selector.starts_with('/')
}

/// The checksum of `selector` in `root` from the walk's `entries`, or
/// `None` where the port must make it (see [`covers`]; also a selector
/// through a symlink, a missing source, a name that is not UTF-8).
/// `kept` is what the last build kept. With `ctx` (the context opened as
/// the build's caller, at `root`) every read is made beneath its handle.
pub fn checksum(root: &Path, ctx: Option<&crate::context::Root>, entries: &[Entry], selector: &str, opts: &ChecksumOpts, kept: &Sums, at: WalkTime) -> Result<Option<Walked>, Error> {
    let sorted;
    let entries = if entries.windows(2).all(|w| walk_cmp(&w[0].path, &w[1].path).is_lt()) {
        entries
    } else {
        let mut v = entries.to_vec();
        v.sort_by(|a, b| walk_cmp(&a.path, &b.path));
        sorted = v;
        &sorted
    };
    let Some((tree, n)) = KeyTree::build(root, ctx, entries, selector, opts, kept, at, 0)? else { return Ok(None) };
    let keep = tree.sums(true);
    let all = tree.sums(false);
    Ok(Some(Walked { digest: tree.digest.clone(), keep, all, read: n.read, reused: n.reused }))
}

/// How many entry digests a checksum read and took as kept, and how many
/// folder digests it made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub read: usize,
    pub reused: usize,
    pub dirs: usize,
}

/// The checksum of one COPY source kept between builds: every entry's own
/// digest and every folder's digest, so a rebuild reads the entries that
/// changed and makes again only the digests of the folders that hold
/// them (a folder's is a hash of its children's, in name order).
#[derive(Debug, Clone)]
pub struct KeyTree {
    /// The walk (`context::Walked::id`) it was made from.
    pub walk: u64,
    target: Vec<u8>,
    nodes: HashMap<Vec<u8>, Node>,
    /// Entries whose digest is good for the build that read it only: read
    /// within a tick of their change, or changed while read.
    racy: Vec<Vec<u8>>,
    /// What the last update read: the entries whose content may differ
    /// from what the last build saw.
    last_read: Vec<Vec<u8>>,
    /// The walk the last update started from; None for a tree made
    /// afresh, which cannot say what changed since any walk.
    from: Option<u64>,
    pub digest: String,
}

#[derive(Debug, Clone)]
struct Node {
    stat: StatKey,
    own: [u8; 32],
    plain: Option<[u8; 32]>,
    dir: bool,
    /// A folder's children's names, sorted.
    children: Vec<Vec<u8>>,
    /// A folder's digest; anything else's own.
    sum: [u8; 32],
}

fn parent(p: &[u8]) -> &[u8] {
    p.iter().rposition(|b| *b == b'/').map_or(&p[..0], |k| &p[..k])
}

fn depth(p: &[u8]) -> usize {
    if p.is_empty() { 0 } else { 1 + p.iter().filter(|b| **b == b'/').count() }
}

fn find<'e>(entries: &'e [Entry], p: &[u8]) -> Option<&'e Entry> {
    entries.binary_search_by(|e| walk_cmp(&e.path, p)).ok().map(|i| &entries[i])
}

impl KeyTree {
    /// The checksum of `selector` in `root` from the walk's `entries` (in
    /// walk order), or `None` where the port must make it (see
    /// [`covers`]; also a selector through a symlink, a missing source, a
    /// name that is not UTF-8). `kept` is what the last build kept. With
    /// `ctx` (the context opened as the build's caller, at `root`) every
    /// read is made beneath its handle.
    #[allow(clippy::too_many_arguments)]
    pub fn build(root: &Path, ctx: Option<&crate::context::Root>, entries: &[Entry], selector: &str, opts: &ChecksumOpts, kept: &Sums, at: WalkTime, walk: u64) -> Result<Option<(KeyTree, Counts)>, Error> {
        if !covers(selector, opts) {
            return Ok(None);
        }
        let Some(root_s) = root.to_str() else { return Ok(None) };
        let target: Vec<&str> = selector.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
        if target.contains(&"..") || entries.iter().any(|e| std::str::from_utf8(&e.path).is_err()) {
            return Ok(None);
        }
        // Every folder on the way must be a folder; the target a folder or
        // a file, never a link (the port follows those its own way).
        let mut target_path = Vec::new();
        for (n, c) in target.iter().enumerate() {
            if !target_path.is_empty() {
                target_path.push(b'/');
            }
            target_path.extend_from_slice(c.as_bytes());
            match find(entries, &target_path) {
                Some(e) if e.kind == Kind::Dir => {}
                Some(e) if e.kind != Kind::Symlink && n + 1 == target.len() => {}
                _ => return Ok(None),
            }
        }
        let todo = &entries[subtree(entries, |e| &e.path, &target_path)];
        let mut tree = KeyTree { walk, target: target_path, nodes: HashMap::with_capacity(todo.len() + 1), racy: Vec::new(), last_read: Vec::new(), from: None, digest: String::new() };
        let mut misses = Vec::new();
        let mut n = Counts::default();
        for e in todo {
            match kept.get(e) {
                Some((d, plain)) => {
                    tree.nodes.insert(e.path.clone(), Node { stat: StatKey::entry(e), own: d, plain, dir: e.kind == Kind::Dir, children: Vec::new(), sum: d });
                    n.reused += 1;
                }
                None => misses.push(e),
            }
        }
        n.read = misses.len();
        tree.read_into(root_s, ctx, &misses, at)?;
        // Children by parent: in walk order a folder's children come in
        // name order.
        if tree.target.is_empty() {
            tree.nodes.insert(Vec::new(), Node { stat: StatKey::default(), own: [0; 32], plain: None, dir: true, children: Vec::new(), sum: [0; 32] });
        }
        for e in todo {
            if e.path == tree.target {
                continue;
            }
            let name = name(&e.path).to_vec();
            if let Some(p) = tree.nodes.get_mut(parent(&e.path)) {
                p.children.push(name);
            }
        }
        // Children after their folder in walk order: backwards, each
        // folder's children are done before it.
        for e in todo.iter().rev() {
            if e.kind == Kind::Dir {
                tree.fold(&e.path);
                n.dirs += 1;
            }
        }
        tree.finish(root_s, ctx)?;
        Ok(Some((tree, n)))
    }

    /// Brings the tree up to the walk `walk`, whose entries are `entries`
    /// and which found `changes` since the walk the tree was made from.
    /// None when the target itself changed type or went: the caller
    /// builds again.
    pub fn update(&mut self, root: &Path, ctx: Option<&crate::context::Root>, entries: &[Entry], changes: &crate::context::Changes, at: WalkTime, walk: u64) -> Result<Option<Counts>, Error> {
        let Some(root_s) = root.to_str() else { return Ok(None) };
        let target = self.target.clone();
        let inside = |p: &[u8]| within(p, &target);
        if !self.target.is_empty() && find(entries, &self.target).is_none_or(|e| (e.kind == Kind::Dir) != self.nodes.get(&self.target).is_some_and(|t| t.dir)) {
            return Ok(None);
        }
        if changes.removed.iter().chain(&changes.added).chain(&changes.changed).any(|p| std::str::from_utf8(p).is_err()) {
            return Ok(None);
        }
        let mut dirty: Vec<Vec<u8>> = Vec::new();
        for r in changes.removed.iter().filter(|p| inside(p) && **p != self.target) {
            if self.nodes.remove(r).is_some() {
                let name = name(r);
                if let Some(p) = self.nodes.get_mut(parent(r))
                    && let Ok(k) = p.children.binary_search_by(|c| c.as_slice().cmp(name))
                {
                    p.children.remove(k);
                }
                dirty.push(parent(r).to_vec());
            }
        }
        let mut todo: Vec<&Entry> = Vec::new();
        let racy = std::mem::take(&mut self.racy);
        let mut wanted: Vec<&[u8]> = changes.changed.iter().chain(&changes.added).chain(&racy).map(Vec::as_slice).filter(|p| inside(p)).collect();
        wanted.sort_by(|a, b| walk_cmp(a, b));
        wanted.dedup();
        for p in wanted {
            let Some(e) = find(entries, p) else { continue };
            let known = self.nodes.get(p).is_some_and(|nd| nd.stat == StatKey::entry(e)) && !racy.iter().any(|r| r.as_slice() == p);
            if !known {
                todo.push(e);
            }
        }
        let n = Counts { read: todo.len(), reused: 0, dirs: 0 };
        self.last_read = todo.iter().map(|e| e.path.clone()).collect();
        // New entries are linked in under their folder, which is either
        // there already or new itself and earlier in walk order.
        for e in &todo {
            if e.path != self.target && !self.nodes.contains_key(&e.path) {
                let name = name(&e.path).to_vec();
                if let Some(p) = self.nodes.get_mut(parent(&e.path))
                    && let Err(k) = p.children.binary_search(&name)
                {
                    p.children.insert(k, name);
                }
                // There now for what is new under it; read below.
                self.nodes.insert(e.path.clone(), Node { stat: StatKey::NONE, own: [0; 32], plain: None, dir: e.kind == Kind::Dir, children: Vec::new(), sum: [0; 32] });
            }
            dirty.push(e.path.clone());
            if e.path != self.target {
                dirty.push(parent(&e.path).to_vec());
            }
        }
        self.read_into(root_s, ctx, &todo, at)?;
        // Every folder from a change up to the target, deepest first.
        let mut folders: Vec<Vec<u8>> = Vec::new();
        for d in dirty {
            let mut p = d.as_slice();
            loop {
                if inside(p) && self.nodes.get(p).is_some_and(|nd| nd.dir) {
                    folders.push(p.to_vec());
                }
                if p.len() <= self.target.len() {
                    break;
                }
                p = parent(p);
            }
        }
        folders.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| a.cmp(b)));
        folders.dedup();
        let mut n = n;
        for f in &folders {
            self.fold(f);
            n.dirs += 1;
        }
        self.finish(root_s, ctx)?;
        self.from = Some(self.walk);
        self.walk = walk;
        Ok(Some(n))
    }

    /// Reads the own digest of each of `es`, keeping a new node for it (a
    /// folder keeps its children).
    fn read_into(&mut self, root_s: &str, ctx: Option<&crate::context::Root>, es: &[&Entry], at: WalkTime) -> Result<(), Error> {
        let limit = at.taken_ns.saturating_sub(at.tick_ns);
        let fp = |e: &Entry| format!("{root_s}/{}", String::from_utf8_lossy(&e.path));
        let idx: Vec<usize> = (0..es.len()).collect();
        let read_one = |i: usize| entry_digest(root_s, &fp(es[i]), ctx);
        for (i, r) in read_all(&idx, &read_one, at.threads, ctx) {
            let r = r?;
            let e = es[i];
            let d = crate::ports::digest_bytes(&r.digest).ok_or_else(|| Error::msg(format!("bad digest for {}", fp(e))))?;
            let held = r.still && same_as_walked(&r.identity, e);
            if !(held && e.ctime_ns != 0 && e.mtime_ns < limit && e.ctime_ns < limit) {
                self.racy.push(e.path.clone());
            }
            let children = self.nodes.remove(&e.path).map(|n| n.children).unwrap_or_default();
            // A digest of an entry that changed while read is this build's
            // only: a stat key no walk gives makes the next build read it.
            let stat = if held { StatKey::entry(e) } else { StatKey::NONE };
            self.nodes.insert(e.path.clone(), Node { stat, own: d, plain: r.plain, dir: e.kind == Kind::Dir, children, sum: d });
        }
        Ok(())
    }

    /// A folder's digest from its header's and its children's.
    fn fold(&mut self, path: &[u8]) {
        let Some(nd) = self.nodes.get(path) else { return };
        let mut h = Sha256::new();
        h.update([0u8]);
        h.update(text(&nd.own).as_bytes());
        let mut child = path.to_vec();
        for c in &nd.children {
            child.truncate(path.len());
            if !path.is_empty() {
                child.push(b'/');
            }
            child.extend_from_slice(c);
            h.update([0u8]);
            h.update(c);
            let sum = self.nodes.get(&child).map_or([0; 32], |n| n.sum);
            h.update(text(&sum).as_bytes());
        }
        let sum: [u8; 32] = h.finalize().into();
        if let Some(nd) = self.nodes.get_mut(path) {
            nd.sum = sum;
        }
    }

    /// The digest: the target's. The context's root is not one of the
    /// walk's entries; its header is read every time (one lstat), never
    /// kept.
    fn finish(&mut self, root_s: &str, ctx: Option<&crate::context::Root>) -> Result<(), Error> {
        if self.target.is_empty() {
            let header = crate::ports::digest_bytes(&entry_digest(root_s, root_s, ctx)?.digest).ok_or_else(|| Error::msg("bad digest for the root"))?;
            if let Some(r) = self.nodes.get_mut(&Vec::new()) {
                r.own = header;
            }
            self.fold(b"");
        }
        let sum = self.nodes.get(&self.target).map_or([0; 32], |n| n.sum);
        self.digest = text(&sum);
        Ok(())
    }

    /// The entry digests, for keeping on disk (`trusted`: those good past
    /// this build only) or for this build's copy.
    pub fn sums(&self, trusted: bool) -> Sums {
        let by_path = self
            .nodes
            .iter()
            .filter(|(p, n)| !(self.target.is_empty() && p.is_empty()) && n.stat != StatKey::NONE && !(trusted && self.racy.contains(p)))
            .map(|(p, n)| (p.clone(), (n.stat, n.own, n.plain)))
            .collect();
        Sums { by_path }
    }

    /// The digest and the plain sha256 of the regular file at `rel`, with
    /// the stat key they were taken at.
    pub fn file(&self, rel: &[u8]) -> Option<(StatKey, String, [u8; 32])> {
        let n = self.nodes.get(rel)?;
        Some((n.stat, text(&n.own), n.plain?))
    }

    /// Every regular file held, under `root`, as [`Sums::files`] gives them.
    pub fn files<'a>(&'a self, root: &str) -> impl Iterator<Item = (String, StatKey, String, [u8; 32])> + 'a {
        let root = root.to_owned();
        self.nodes.iter().filter(|(_, n)| n.stat != StatKey::NONE).filter_map(move |(p, n)| Some((format!("{root}/{}", String::from_utf8_lossy(p)), n.stat, text(&n.own), n.plain?)))
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// The paths the last [`KeyTree::update`] read, in walk order: what
    /// may differ from what the walk `from` saw. None for a tree made
    /// afresh or updated from another walk.
    pub fn read_since(&self, from: u64) -> Option<&[Vec<u8>]> {
        (self.from == Some(from)).then_some(self.last_read.as_slice())
    }

    /// The selector's path in the context, and whether it is a folder.
    pub fn target(&self) -> (&[u8], bool) {
        (&self.target, self.nodes.get(&self.target).is_some_and(|n| n.dir))
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

pub(crate) fn name(p: &[u8]) -> &[u8] {
    p.iter().rposition(|b| *b == b'/').map_or(p, |k| &p[k + 1..])
}

fn text(d: &[u8; 32]) -> String {
    crate::ports::digest_text(d)
}

type Read = Result<crate::copy::EntryDigest, Error>;

/// `read` (`copy::entry_digest`) of each entry at `todo`, on up to
/// `threads` threads, each holding the caller's credentials while it
/// reads (`Root::scope`).
fn read_all(todo: &[usize], read: &(dyn Fn(usize) -> Read + Sync), threads: usize, ctx: Option<&crate::context::Root>) -> Vec<(usize, Read)> {
    let one = |i: usize| (i, read(i));
    let scoped = |run: &dyn Fn() -> Vec<(usize, Read)>| match ctx {
        // A switch that fails is made again by each read, which reports it.
        Some(c) => c.scope(|| Ok(run())).unwrap_or_else(|_| run()),
        None => run(),
    };
    if threads <= 1 || todo.len() < 64 {
        return scoped(&|| todo.iter().map(|&i| one(i)).collect());
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || {
        scoped(&|| {
            let mut out = Vec::new();
            loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&i) = todo.get(k) else { break };
                out.push(one(i));
            }
            out
        })
    };
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads.min(todo.len())).filter_map(|_| std::thread::Builder::new().name("kiri-sum".into()).spawn_scoped(s, work).ok()).collect();
        // threads the system refuses leave the work to those that started,
        // or, with none, to this one
        if workers.is_empty() {
            return work();
        }
        workers.into_iter().flat_map(|w| w.join().unwrap_or_else(|_| vec![(usize::MAX, Err(Error::msg("a hashing thread failed")))])).collect()
    })
}
