//! COPY and ADD steps: the sources seen through the context's
//! `.dockerignore` or a stage's root, the files placed by the copy rules in
//! a fresh folder, and that folder turned into a layer.
//!
//! The folder starts with the destination's existing folders, so the copy
//! rules see what is there (a destination that is a folder in the stage is
//! copied into, not over), and the layer lists them as the overlay differ
//! would: with their own owner, mode and time, except that a folder that
//! got a new entry has the time of the change.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::context;
use crate::convert::plan;
use crate::copy::{self, ChownOpt, HashCache, TreeKind, User, UserOpt, sys};
use crate::copyindex::{self, CopyIndex, CopyKey};
use crate::ports::{Content, CopyEntry, CopyKind, CopyLayer, Digest, Error, ImageSource};
use crate::walksum;

/// The context as the build sees it: the folder and what `.dockerignore`
/// (and the plan's follow paths) leave visible.
pub(super) struct ContextView {
    /// The folder, opened as the build's caller: every read of it is made
    /// beneath this handle with the caller's rights.
    pub root: context::Root,
    /// Whether `.dockerignore` hides anything; a bind mount of the folder
    /// would show what it hides.
    ignores: bool,
    /// The walk: every visible path, in walk order (folders that are
    /// hidden but hold visible entries too, as the walk sends them), and
    /// what it found changed since the last build's walk.
    walked: context::Walked,
    changes: context::Changes,
    /// The digest of the walk, for the records on disk; made only when a
    /// record on disk is asked for.
    stamp: std::sync::OnceLock<copyindex::Stamp>,
    taken_ns: i64,
    /// Where the records of the next build go, and the walk's own name.
    index: Option<CopyIndex>,
    walk_key: CopyKey,
    ignore_bytes: Vec<u8>,
    follow: Vec<String>,
    root_id: (u64, u64),
    /// Digests made in this build, by source: the key and the copy ask
    /// for the same one.
    made: std::sync::Mutex<HashMap<CopyKey, String>>,
    /// The checksum trees behind each digest made from the walk; kept
    /// for the next build when this one ends.
    trees: std::sync::Mutex<HashMap<CopyKey, walksum::KeyTree>>,
    /// Reads of context files at once ([`io_threads`]).
    io_threads: usize,
}

impl Drop for ContextView {
    fn drop(&mut self) {
        self.root.release_build();
        let Some(index) = &self.index else { return };
        index.put_memo(
            &self.walk_key,
            self.walked.clone(),
            2 * self.walked.entries.len(),
        );
        for (k, t) in self.trees.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            let n = t.len();
            index.put_memo(&k, t, n);
        }
    }
}

impl ContextView {
    /// Walks the context once, with the patterns of `<dockerfile>.dockerignore`
    /// if there is one, else `.dockerignore`.
    pub fn open(
        path: &Path,
        dockerfile_name: &str,
        follow_paths: &[String],
        caller: Option<context::Caller>,
        refused: &[PathBuf],
        expected_dev_ino: Option<(u64, u64)>,
        index: Option<&CopyIndex>,
    ) -> Result<ContextView, Error> {
        let root = context::Root::open_verified(path, caller, refused, expected_dev_ino).map_err(|e| match e {
            context::ContextError::Io(p, e) => Error::Refused(format!(
                "unable to prepare context: {}: {}",
                p.display(),
                go_errno(&e)
            )),
            e => Error::Refused(e.to_string()),
        })?;
        // A .dockerignore that is a link is read through it, inside the
        // context, as the client reads it.
        let read = |name: &str| read_ignore_file(&root, name);
        let own = format!("{dockerfile_name}.dockerignore");
        // A file the caller may not read fails the build, as a client's
        // own read would; BuildKit takes it as absent and sends what it
        // should have left out.
        let data = match read(&own) {
            Ok(d) => d,
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(sender("open", own.as_bytes(), &e));
            }
            Err(_) => match read(".dockerignore") {
                Ok(d) => d,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(sender("open", b".dockerignore", &e)),
            },
        };
        let excludes = context::read_all(&data)
            .map_err(|e| Error::Refused(format!("failed to parse dockerignore: {e}")))?;
        let ignores = !excludes.is_empty();
        let opt = context::FilterOpt {
            exclude_patterns: excludes,
            follow_paths: follow_paths.iter().map(|p| p.as_bytes().to_vec()).collect(),
            ..context::FilterOpt::default()
        };
        let taken_ns = now_ns();
        // The opened folder's own stat (never a lookup of its path again).
        let st = root.lstat(b"")?;
        #[allow(clippy::unnecessary_cast)]
        let md = (st.st_dev as u64, st.st_ino as u64);
        let walk_key = CopyKey::new(
            root.path(),
            md.0,
            md.1,
            root.caller(),
            "",
            &copy::ChecksumOpts::default(),
            b"walk",
            &[],
        );
        // The last build's walk, kept in memory: only what changed since
        // is read. Else what the last walk on disk read beyond the stat:
        // an entry whose stat is the same again is not read again (no
        // xattr or link lookups).
        let prev = index.and_then(|i| i.take_memo::<context::Walked>(&walk_key));
        let known = match (&prev, index) {
            (None, Some(i)) => {
                let _t = crate::timing::span("walk-index-load");
                Some(i.known(&walk_key))
            }
            _ => None,
        };
        // The bytes of small files the key reads are kept for the layer
        // writer, which then does not read them again (`crate::held`).
        root.hold_bodies(crate::held::Held::new());
        // What the walk reads is what the key and the copies see after it.
        let began = std::time::Instant::now();
        let (walked, changes) = context::walk_warm(&root, &opt, prev, known.as_ref(), taken_ns)
            .map_err(|e| match e {
                // the client's walk fails the same way, naming the entry
                // relative to the context
                context::WalkError::Io { op, path, err } => {
                    let rel = path.strip_prefix(root.path()).unwrap_or(&path);
                    sender(op, rel.as_os_str().as_encoded_bytes(), &err)
                }
                // the client's walk failed: BuildKit names its sender
                e => as_is(format!("error from sender: {e}")),
            })?;
        // The copy rules name files as text; a name that is not UTF-8
        // goes to BuildKit with the whole build. A walk made from the last
        // one looks at what changed: the rest passed when it was made.
        let not_text = |e: &context::Entry| {
            std::str::from_utf8(&e.path).is_err() || std::str::from_utf8(&e.linkname).is_err()
        };
        let bad = match changes.from {
            None => walked.entries.iter().any(not_text),
            Some(_) => changes.changed.iter().chain(&changes.added).any(|p| {
                walked
                    .entries
                    .binary_search_by(|e| context::walk_cmp(&e.path, p))
                    .is_ok_and(|i| not_text(&walked.entries[i]))
                    || std::str::from_utf8(p).is_err()
            }),
        };
        if bad {
            return Err(Error::Unsupported(
                "a context file name that is not UTF-8".into(),
            ));
        }
        // A whole walk is kept on disk for an engine that starts again;
        // a walk made from the last one leaves the file as it is (older,
        // and still right: what it holds is used only for the same stat).
        if let (Some(index), Some(known), None) = (index, &known, changes.from) {
            let now = context::Known::from_walk(&walked.entries, taken_ns, copyindex::TICK_NS);
            if &now != known {
                let _t = crate::timing::span("walk-index-save");
                let _ = index.save_known(&walk_key, &now);
            }
        }
        let io_threads = io_threads(began.elapsed(), walked.entries.len());
        crate::timing::count("walk-entries", walked.entries.len() as u64);
        crate::timing::count(
            "walk-changed",
            (changes.changed.len() + changes.added.len() + changes.removed.len()) as u64,
        );
        Ok(ContextView {
            root,
            ignores,
            walked,
            changes,
            stamp: std::sync::OnceLock::new(),
            taken_ns,
            index: index.cloned(),
            walk_key,
            ignore_bytes: data,
            follow: follow_paths.to_vec(),
            root_id: md,
            made: Default::default(),
            trees: Default::default(),
            io_threads,
        })
    }

    /// The digest of the walk (`copyindex::Stamper`).
    fn stamp(&self) -> &copyindex::Stamp {
        self.stamp.get_or_init(|| {
            let mut s = copyindex::Stamper::new(self.taken_ns, copyindex::TICK_NS);
            for e in self.walked.entries.iter() {
                s.add(e);
            }
            s.finish()
        })
    }

    /// The digest of what `a` selects in the context, from the per-COPY index when the walk is the one it
    /// was made from, else from the walk with only changed entries read, else
    /// the port's.
    pub fn checksum(
        &self,
        a: &copy::CopyAction,
        index: Option<&CopyIndex>,
        filter: &copy::SourceFilter,
    ) -> Result<String, Error> {
        let src = Source {
            root: self.root.path(),
            ctx: Some(&self.root),
            filter: Some(filter),
        };
        let Some(index) = index else {
            return checksum(&src, a, None);
        };
        let (sel, opts) = copy::checksum_selector(a);
        let key = self.copy_key(a);
        if let Some(d) = self
            .made
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(d.clone());
        }
        let at = walksum::WalkTime {
            taken_ns: self.taken_ns,
            tick_ns: copyindex::TICK_NS,
            threads: self.io_threads,
        };
        let entries = &self.walked.entries;
        // The last build's tree, brought up to this walk: only the
        // entries the walk found changed (and those read too recently to
        // keep) are read, only the folders that hold them hashed again.
        if let Some(mut tree) = index.take_memo::<walksum::KeyTree>(&key) {
            let empty = context::Changes::default();
            let changes = if tree.walk == self.walked.id {
                Some(&empty)
            } else if self.changes.from == Some(tree.walk) {
                Some(&self.changes)
            } else {
                None
            };
            if let Some(changes) = changes
                && let Some(n) = tree
                    .update(
                        self.root.path(),
                        Some(&self.root),
                        entries,
                        changes,
                        at,
                        self.walked.id,
                    )
                    .map_err(|e| src.err(e))?
            {
                crate::timing::count("key-from-memory", 1);
                crate::timing::count("key-entries-read", n.read as u64);
                crate::timing::count("key-dirs", n.dirs as u64);
                let digest = tree.digest.clone();
                self.trees
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, tree);
                self.made
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, digest.clone());
                return Ok(digest);
            }
        }
        if let Some(d) = index.files_digest(&key, self.stamp()) {
            crate::timing::count("key-from-index", 1);
            return Ok(d);
        }
        let kept = {
            let _t = crate::timing::span("index-load");
            index.sums(&key)
        };
        let digest = match walksum::KeyTree::build(
            self.root.path(),
            Some(&self.root),
            entries,
            &sel,
            &opts,
            &kept,
            at,
            self.walked.id,
        )
        .map_err(|e| src.err(e))?
        {
            Some((tree, n)) => {
                crate::timing::count("key-entries-read", n.read as u64);
                crate::timing::count("key-entries-kept", n.reused as u64);
                crate::timing::count("key-dirs", n.dirs as u64);
                let _t = crate::timing::span("index-save");
                // The index only saves work: a write that fails is a
                // full read next time.
                let keep = tree.sums(true);
                if keep != kept {
                    let _ = index.save_sums(&key, &keep);
                }
                let digest = tree.digest.clone();
                self.trees
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, tree);
                digest
            }
            None => checksum(&src, a, None)?,
        };
        let _t = crate::timing::span("index-save");
        let _ = index.save_stamp(&key, self.stamp(), &digest);
        self.made
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, digest.clone());
        Ok(digest)
    }

    /// The hash cache for `a`'s copy: every file whose digest and bytes'
    /// sha256 the key was made from, at its stat, vouched for, so the copy
    /// takes it by path without reading it.
    pub fn copy_hashes(&self, a: &copy::CopyAction) -> HashCache {
        let hashes = HashCache::new();
        if let Some(tree) = self
            .trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.copy_key(a))
        {
            let root = self.root.path().to_string_lossy();
            for (p, k, d, sha) in tree.files(&root) {
                hashes.vouch(p, k, d, sha);
            }
            crate::timing::count("copy-vouched", tree.len() as u64);
        }
        hashes
    }

    /// Whether every file the copy took (`hashes`) has the digest the key
    /// was made of, when the key was made from the walk; None when it was
    /// not (the port's checksum then checks the copy).
    pub fn copy_matches_key(&self, a: &copy::CopyAction, hashes: &HashCache) -> Option<bool> {
        let trees = self.trees.lock().unwrap_or_else(|e| e.into_inner());
        let tree = trees.get(&self.copy_key(a))?;
        let root = format!("{}/", self.root.path().to_string_lossy());
        let held = hashes.held();
        crate::timing::count("copy-rechecked", held.len() as u64);
        Some(held.iter().all(|(p, _, d)| {
            p.strip_prefix(&root)
                .and_then(|rel| tree.file(rel.as_bytes()))
                .is_some_and(|(_, w, _)| &w == d)
        }))
    }

    /// The hash cache for a copy of `paths` only (relative, in the
    /// context): those files vouched for at the stat the key read them.
    pub fn copy_hashes_for(&self, a: &copy::CopyAction, paths: &[Vec<u8>]) -> HashCache {
        let hashes = HashCache::new();
        if let Some(tree) = self
            .trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.copy_key(a))
        {
            let root = self.root.path().to_string_lossy();
            for p in paths {
                if let Some((k, d, sha)) = tree.file(p) {
                    hashes.vouch(format!("{root}/{}", String::from_utf8_lossy(p)), k, d, sha);
                }
            }
        }
        hashes
    }

    /// What a copy of `a` made from the placement kept for the walk
    /// `from` must place again: the entries the walk found changed or new
    /// and those the key read again, inside `a`'s source folder; and the
    /// source paths gone. None when the walk was not made from `from`, the
    /// key has no tree, or the source is not a folder.
    pub fn patch(&self, a: &copy::CopyAction, from: u64) -> Option<Patch> {
        let trees = self.trees.lock().unwrap_or_else(|e| e.into_inner());
        let tree = trees.get(&self.copy_key(a))?;
        let (target, dir) = tree.target();
        if !dir || (self.changes.from != Some(from) && self.walked.id != from) {
            return None;
        }
        let read = tree.read_since(from)?;
        let inside = |p: &&Vec<u8>| context::within(p, target) && p.as_slice() != target;
        let mut place: Vec<Vec<u8>> = self
            .changes
            .changed
            .iter()
            .chain(&self.changes.added)
            .chain(read)
            .filter(inside)
            .cloned()
            .collect();
        place.sort_by(|x, y| context::walk_cmp(x, y));
        place.dedup();
        let removed = self
            .changes
            .removed
            .iter()
            .filter(inside)
            .cloned()
            .collect();
        Some((target.to_vec(), place, removed))
    }

    /// The copy rules' filter ([`ContextView::filter`]) narrowed to
    /// `paths` and the folders that hold them, and to `a`'s source folder
    /// and the folders above it: the copy rules look the source up first,
    /// also when nothing under it is placed again (a rebuild with nothing
    /// changed, or only removals).
    pub fn patch_filter(&self, a: &copy::CopyAction, paths: &[Vec<u8>]) -> Box<copy::SourceFilter> {
        use std::os::unix::ffi::OsStrExt as _;
        let base = self.filter();
        let mut want: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let target = self
            .trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.copy_key(a))
            .map(|t| t.target().0.to_vec());
        for p in target.iter().chain(paths) {
            let mut q = p.as_slice();
            want.insert(q.to_vec());
            while let Some(i) = q.iter().rposition(|b| *b == b'/') {
                q = &q[..i];
                if !want.insert(q.to_vec()) {
                    break;
                }
            }
        }
        Box::new(move |rel: &Path, is_dir: bool| {
            let b = rel.as_os_str().as_bytes();
            (b.is_empty() || b == b"." || want.contains(b)) && base(rel, is_dir)
        })
    }

    /// The name of the placement a copy of `a` onto the stage whose key
    /// is `stage` keeps for the next build (`Placed`).
    pub fn placed_key(&self, a: &copy::CopyAction, stage: &str, link: bool) -> CopyKey {
        self.copy_key(a)
            .derive(format!("placed|{stage}|{link}|{a:?}").as_bytes())
    }

    /// The walk this view was made from (`context::Walked::id`).
    pub fn walk_id(&self) -> u64 {
        self.walked.id
    }

    /// Where a copy of `a` placed the source folder's entries, if `layer`
    /// is exactly the walk's entries under the source folder, each at its
    /// path under that place, with no hard link and nothing of the stage
    /// below that place: then a later copy of the same source can be made
    /// from this layer and the entries that changed. One pass over the
    /// layer, made by a whole copy only.
    pub fn placed_dest(
        &self,
        a: &copy::CopyAction,
        layer: &CopyLayer,
        lower_root: &Path,
    ) -> Option<String> {
        let trees = self.trees.lock().unwrap_or_else(|e| e.into_inner());
        let (target, dir) = trees.get(&self.copy_key(a))?.target();
        let dest = clean_parts(&a.dest).join("/");
        if !dir || dest.is_empty() || a.attempt_unpack {
            return None;
        }
        let below = at(lower_root, &dest);
        match sys::lstat(&below) {
            Err(_) => {}
            Ok(m) if m.is_dir() && sys::read_dir(&below).is_ok_and(|n| n.is_empty()) => {}
            Ok(_) => return None,
        }
        let prefix = format!("{dest}/");
        let mut under = layer.entries.iter().filter(|e| e.path.starts_with(&prefix));
        for e in self.walked.entries[context::subtree(&self.walked.entries, |e| &e.path, target)]
            .iter()
            .filter(|e| e.path != target)
        {
            let l = under.next()?;
            if l.path.as_bytes() != map_path(&dest, target, &e.path).as_bytes()
                || matches!(l.kind, CopyKind::Hardlink { .. })
            {
                return None;
            }
        }
        (under.next().is_none() && layer.entries.iter().any(|e| e.path == dest)).then_some(dest)
    }
}

/// The source folder of a copy, the paths to place again and the paths
/// gone ([`ContextView::patch`]).
pub(super) type Patch = (Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// The layer a COPY of a context folder made, kept in memory for the next
/// build of the same COPY on the same stage: its entries as given to the
/// store, the walk they were made from, and the layer with where its
/// entries sit.
pub(super) struct Placed {
    pub walk: u64,
    pub entries: Vec<CopyEntry>,
    pub diff_id: Digest,
    pub bodies: Arc<crate::splice::Bodies>,
    pub dest: String,
}

/// The layer path of the source entry `src` (relative to the context) of
/// a copy of the folder `target` into `dest`.
pub(super) fn map_path(dest: &str, target: &[u8], src: &[u8]) -> String {
    let rest = if target.is_empty() {
        src
    } else {
        src.get(target.len() + 1..).unwrap_or_default()
    };
    format!("{dest}/{}", String::from_utf8_lossy(rest))
}

/// The kept layer's entries with `patch` (the entries a copy of the
/// changed paths placed) in place and `removed` (layer paths) taken out,
/// in tar order; and the runs of entries carried over unchanged, by their
/// index in the kept layer. The kept entries are moved, not copied.
pub(super) fn merge(
    prev: Vec<CopyEntry>,
    patch: Vec<CopyEntry>,
    removed: &[String],
) -> (Vec<CopyEntry>, Vec<crate::splice::Run>) {
    use std::cmp::Ordering;
    let cmp = |a: &str, b: &str| context::walk_cmp(a.as_bytes(), b.as_bytes());
    let gone = |p: &str| removed.binary_search_by(|r| cmp(r, p)).is_ok();
    let mut out = Vec::with_capacity(prev.len() + patch.len());
    let mut runs: Vec<crate::splice::Run> = Vec::new();
    let keep =
        |out: &mut Vec<CopyEntry>, runs: &mut Vec<crate::splice::Run>, j: usize, e: CopyEntry| {
            match runs.last_mut() {
                Some(r) if r.new + r.len == out.len() && r.prev + r.len == j => r.len += 1,
                _ => runs.push(crate::splice::Run {
                    new: out.len(),
                    prev: j,
                    len: 1,
                }),
            }
            out.push(e);
        };
    let mut patch = patch.into_iter().peekable();
    for (j, e) in prev.into_iter().enumerate() {
        while let Some(p) = patch.next_if(|p| cmp(&p.path, &e.path) == Ordering::Less) {
            out.push(p);
        }
        match patch.next_if(|p| p.path == e.path) {
            Some(p) if p == e => keep(&mut out, &mut runs, j, e),
            Some(p) => out.push(p),
            None if gone(&e.path) => {}
            None => keep(&mut out, &mut runs, j, e),
        }
    }
    out.extend(patch);
    (out, runs)
}

impl ContextView {
    /// The name of `a`'s source in the per-COPY index.
    pub fn copy_key(&self, a: &copy::CopyAction) -> CopyKey {
        let (sel, opts) = copy::checksum_selector(a);
        CopyKey::new(
            self.root.path(),
            self.root_id.0,
            self.root_id.1,
            self.root.caller(),
            &sel,
            &opts,
            &self.ignore_bytes,
            &self.follow,
        )
    }

    /// The bytes of the files the walk saw, as a client would send them.
    pub fn bytes(&self) -> u64 {
        self.walked.entries.iter().map(|e| e.size).sum()
    }

    /// Whether the context's `.dockerignore` has any pattern (as read
    /// when the view was opened, beneath the context).
    pub fn ignores(&self) -> bool {
        self.ignores
    }

    /// The host path a bind mount of `selector` shows, resolved inside the
    /// context. None when `.dockerignore` hides something (the mount would
    /// show it) or the path is not there. Everything under it is checked
    /// as the caller first: what the mount shows the caller's own client
    /// would have had to read and send, so a folder or file the caller may
    /// not read fails the build here, as a copy of it would.
    pub fn host_path(
        &self,
        selector: &str,
    ) -> Result<Option<(PathBuf, crate::ports::BindHandle)>, Error> {
        if self.ignores {
            return Ok(None);
        }
        let Some(rel) = resolve_in(&self.root, selector) else {
            return Ok(None);
        };
        let st = match self.root.lstat(rel.as_bytes()) {
            Ok(st) => st,
            Err(_) => return Ok(None),
        };
        // The handle is opened first and checked through: what is checked
        // is what is mounted.
        let handle = self
            .root
            .open_handle(rel.as_bytes())
            .map_err(|e| sender("open", rel.as_bytes(), &e))?;
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode as u32) & 0o170000 == 0o040000 {
            let below = self.root.below(handle.try_clone()?, rel.as_bytes());
            readable(&below, "", &rel)?;
        } else {
            readable(&self.root, &rel, "")?;
        }
        let path = if rel.is_empty() {
            self.root.path().to_path_buf()
        } else {
            self.root.path().join(&rel)
        };
        Ok(Some((path, crate::ports::BindHandle(Arc::new(handle)))))
    }

    /// The owner of what a bind of `selector` shows in place (see
    /// [`ContextView::host_path`]), or None where the bind is the filtered
    /// copy BuildKit's client would send (owners 0:0). Owners are not in a
    /// context checksum, as BuildKit's client sends them as root's, but a
    /// bind in place shows the host's to the step, so its key keeps the
    /// owner of the bound folder or file: a checkout chowned to someone
    /// else runs such a step again.
    pub fn bind_owner(&self, selector: &str) -> Option<(u32, u32)> {
        if self.ignores {
            return None;
        }
        let rel = resolve_in(&self.root, selector)?;
        let st = self.root.lstat(rel.as_bytes()).ok()?;
        #[allow(clippy::unnecessary_cast)]
        Some((st.st_uid as u32, st.st_gid as u32))
    }

    /// The copy rules' filter: true for what the build may see. It owns
    /// its set, as the copy module takes a filter that borrows nothing.
    ///
    /// The copy rules may ask for a path through a symlink of the context
    /// (`foo/sub` with `foo/sub -> ../bar`): BuildKit's client sent the
    /// link and its target, so the target decides.
    pub fn filter(&self) -> Box<copy::SourceFilter> {
        use std::os::unix::ffi::OsStrExt as _;
        let entries = Arc::clone(&self.walked.entries);
        let visible = move |b: &[u8]| {
            entries
                .binary_search_by(|e| context::walk_cmp(&e.path, b))
                .is_ok()
        };
        let root = self.root.clone();
        Box::new(move |rel: &Path, _is_dir: bool| {
            let b = rel.as_os_str().as_bytes();
            if b.is_empty() || b == b"." || visible(b) {
                return true;
            }
            resolve_in(&root, &String::from_utf8_lossy(b))
                .is_some_and(|r| r.is_empty() || visible(r.as_bytes()))
        })
    }
}

/// A `.dockerignore` (or `<Dockerfile>.dockerignore`) of the context,
/// read beneath it as the context's reader: a link followed only while it
/// stays inside, a regular file only (a fifo or device in its place is an
/// error, never waited on or read without end), at most BuildKit's limit.
fn read_ignore_file(root: &context::Root, name: &str) -> std::io::Result<Vec<u8>> {
    let rel = resolve_in(root, name).unwrap_or_else(|| name.to_owned());
    let f = root.open_file(Path::new(&rel))?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut d = Vec::new();
    f.take(MAX_IGNORE_FILE + 1).read_to_end(&mut d)?;
    if d.len() as u64 > MAX_IGNORE_FILE {
        return Err(std::io::Error::other(format!(
            "exceeds maximum allowed size of {MAX_IGNORE_FILE} bytes"
        )));
    }
    Ok(d)
}

/// The patterns of `<dockerfile>.dockerignore` or `.dockerignore`, read as
/// the caller, for the converter's CopyIgnoredFile check. A file that
/// cannot be read or parsed gives none here; the copy that reads the
/// context reports it.
pub(super) fn dockerignore_patterns(
    path: &Path,
    dockerfile_name: &str,
    caller: Option<context::Caller>,
    refused: &[PathBuf],
    expected_dev_ino: Option<(u64, u64)>,
) -> Vec<String> {
    let Ok(root) = context::Root::open_verified(path, caller, refused, expected_dev_ino) else {
        return Vec::new();
    };
    let read = |name: &str| read_ignore_file(&root, name);
    let data = match read(&format!("{dockerfile_name}.dockerignore")) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            read(".dockerignore").unwrap_or_default()
        }
        Err(_) => Vec::new(),
    };
    context::read_all(&data)
        .map(|p| {
            p.into_iter()
                .map(|p| String::from_utf8_lossy(&p).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// BuildKit's limit on a `.dockerignore` (GHSA-mgqf-486f-49vp).
const MAX_IGNORE_FILE: u64 = 16 << 20;

/// The error for a `.dockerignore` (or `<Dockerfile>.dockerignore`) over
/// BuildKit's limit, as its readfile.go words it. Looked at as the caller;
/// a file that cannot be looked at is reported when it is read.
pub(super) fn dockerignore_too_big(
    path: &Path,
    dockerfile_name: &str,
    caller: Option<context::Caller>,
    refused: &[PathBuf],
    expected_dev_ino: Option<(u64, u64)>,
) -> Option<String> {
    let root = context::Root::open_verified(path, caller, refused, expected_dev_ino).ok()?;
    let own = format!("{dockerfile_name}.dockerignore");
    let name = if root.lstat(own.as_bytes()).is_ok() {
        own
    } else {
        ".dockerignore".to_owned()
    };
    #[allow(clippy::unnecessary_cast)]
    let len = root.lstat(name.as_bytes()).ok()?.st_size as u64;
    (len > MAX_IGNORE_FILE)
        .then(|| format!("{name} exceeds maximum allowed size of {MAX_IGNORE_FILE} bytes"))
}

/// Every entry at and under `rel` read as the caller would read it to
/// send it: folders listed, files opened, depth first. Messages name each
/// entry under `shown` (its path in the context). The folders being read
/// are a stack, not a recursion: the context may be of any depth.
fn readable(root: &context::Root, rel: &str, shown: &str) -> Result<(), Error> {
    let fail = |op: &str, p: &str, e: std::io::Error| {
        let name = match (shown.is_empty(), p.is_empty()) {
            (true, _) => p.to_owned(),
            (false, true) => shown.to_owned(),
            (false, false) => format!("{shown}/{p}"),
        };
        sender(op, name.as_bytes(), &e)
    };
    // One entry: a folder's names come back to be read next.
    // a name in a folder and whether it is a folder
    type Child = (Vec<u8>, bool);
    let read = |rel: &str| -> Result<Option<Vec<Child>>, Error> {
        let st = root
            .lstat(rel.as_bytes())
            .map_err(|e| fail("lstat", rel, e))?;
        #[allow(clippy::unnecessary_cast)]
        match (st.st_mode as u32) & 0o170000 {
            0o040000 => {
                return Ok(Some(
                    root.read_dir(rel.as_bytes())
                        .map_err(|e| fail("open", rel, e))?,
                ));
            }
            0o100000 => drop(
                root.open_file(Path::new(rel))
                    .map_err(|e| fail("open", rel, e))?,
            ),
            _ => {}
        }
        Ok(None)
    };
    let mut stack: Vec<(String, std::vec::IntoIter<Child>)> = Vec::new();
    if let Some(names) = read(rel)? {
        stack.push((rel.to_owned(), names.into_iter()));
    }
    while let Some((dir, names)) = stack.last_mut() {
        let Some((name, _)) = names.next() else {
            stack.pop();
            continue;
        };
        let name = String::from_utf8_lossy(&name);
        let child = if dir.is_empty() {
            name.into_owned()
        } else {
            format!("{dir}/{name}")
        };
        if let Some(names) = read(&child)? {
            stack.push((child, names.into_iter()));
        }
    }
    Ok(())
}

/// A read of the context that failed, as BuildKit shows a failed read of
/// the client that sends it: `error from sender: open d: permission denied`.
fn sender(op: &str, rel: &[u8], e: &std::io::Error) -> Error {
    if e.raw_os_error() == Some(libc::ENAMETOOLONG) {
        return as_is(format!(
            "error from sender: {}",
            crate::context::name_too_long(rel)
        ));
    }
    as_is(format!(
        "error from sender: {op} {}: {}",
        String::from_utf8_lossy(rel),
        go_errno(e)
    ))
}

/// An error printed exactly as given, with no prefix of its own.
fn as_is(m: String) -> Error {
    Error::Io(std::io::Error::other(m))
}

/// An errno as Go prints it: lower case, no " (os error N)".
fn go_errno(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = s.split(" (os error ").next().unwrap_or(&s).to_owned();
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => s,
    }
}

/// Where one action reads from.
pub(super) struct Source<'a> {
    pub root: &'a Path,
    /// The context's handle, when the source is the context.
    pub ctx: Option<&'a context::Root>,
    pub filter: Option<&'a copy::SourceFilter>,
}

/// The copy module's action for a planned one.
pub(super) fn action(a: &plan::CopyAction) -> copy::CopyAction {
    let (mode, mode_str) = match &a.mode {
        None => (None, String::new()),
        Some(plan::Mode::Octal(m)) => (Some(*m), String::new()),
        Some(plan::Mode::Symbolic(s)) => (None, s.clone()),
    };
    copy::CopyAction {
        src: a.src.clone(),
        dest: a.dest.clone(),
        owner: chown_opt(&a.chown),
        mode,
        mode_str,
        follow_symlink: a.follow_symlinks,
        dir_copy_contents: a.dir_copy_contents,
        attempt_unpack: a.attempt_unpack,
        create_dest_path: a.create_dest_path,
        allow_wildcard: a.allow_wildcard,
        allow_empty_wildcard: a.allow_empty_wildcard,
        timestamp: None,
        include_patterns: a.include_patterns.clone(),
        exclude_patterns: a.exclude_patterns.clone(),
        required_paths: a.required_paths.clone(),
        always_replace_existing_dest_paths: false,
        source_owner: None,
        unpack_limits: None,
    }
}

/// `user[:group]` as LLB's ChownOpt: numbers by id, anything else by name.
pub(super) fn chown_opt(s: &str) -> Option<ChownOpt> {
    if s.is_empty() {
        return None;
    }
    // As LLB's parseUID: an int32, so `-1` is an id (4294967295, which
    // chown takes as no change) and a number past 2147483647 is a name.
    let one = |p: &str| match p.parse::<i32>() {
        _ if p == "root" => Some(UserOpt::ById(0)),
        Ok(n) => Some(UserOpt::ById(n as u32)),
        Err(_) => Some(UserOpt::ByName(p.to_owned())),
    };
    let (u, g) = match s.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (s, None),
    };
    // An empty group (`user:`) is a group named "", which LLB marshals
    // as gid 0, not the user's own group.
    let group = match g {
        Some("") => Some(UserOpt::ById(0)),
        g => g.and_then(one),
    };
    Some(ChownOpt {
        user: one(u),
        group,
    })
}

/// A `--chown` that names a user or group rather than giving its id.
pub(super) fn by_name(c: &ChownOpt) -> bool {
    matches!(c.user, Some(UserOpt::ByName(_))) || matches!(c.group, Some(UserOpt::ByName(_)))
}

/// The content digest of what an action selects.
pub(super) fn checksum(
    src: &Source<'_>,
    a: &copy::CopyAction,
    hashes: Option<&HashCache>,
) -> Result<String, Error> {
    let (sel, opts) = copy::checksum_selector(a);
    let plan = match src.ctx {
        Some(c) => copy::plan_checksum_in(c, &sel, &opts, src.filter),
        None => copy::plan_checksum_filtered(src.root, &sel, &opts, src.filter),
    };
    plan.and_then(|p| p.digest(hashes)).map_err(|e| src.err(e))
}

/// Copies what an action selects from `src` into `dest`.
pub(super) fn copy_from(
    src: &Source<'_>,
    dest: &Path,
    a: &copy::CopyAction,
    user: Option<User>,
    hashes: &HashCache,
) -> Result<(), Error> {
    match src.ctx {
        Some(c) => copy::copy_in_context(c, dest, a, user, Some(hashes), src.filter),
        None => copy::copy_filtered(src.root, dest, a, user, Some(hashes), src.filter),
    }
    .map_err(|e| src.err(e))
}

impl Source<'_> {
    /// A copy error; a context file the caller may not read fails as the
    /// client's own read would (BuildKit copies it as an empty file,).
    fn err(&self, e: copy::Error) -> Error {
        let Some(c) = self.ctx else {
            return match copy_err(e) {
                Error::Refused(m) => as_is(m),
                other => other,
            };
        };
        // A failed read of the context (a file the caller may not read, or
        // one that went away under the build) reads as the client's own.
        if let Some((op, path, errno)) = e.path_error() {
            let root = c.path().to_string_lossy();
            let rel = path
                .strip_prefix(root.as_ref())
                .unwrap_or(path)
                .trim_start_matches('/');
            return as_is(format!("error from sender: {op} {rel}: {errno}"));
        }
        match copy_err(e) {
            // BuildKit's own words (`"/a": not found`), with no prefix
            Error::Refused(m) => as_is(m),
            other => other,
        }
    }
}

pub(super) fn copy_err(e: copy::Error) -> Error {
    let m = e.to_string();
    if m.contains(copy::NO_DECOMPRESSOR) {
        // BuildKit runs a decompressor program for these; this build has
        // none built in, so BuildKit takes the whole build.
        return Error::Unsupported("ADD of a bzip2 or xz archive".into());
    }
    Error::Refused(m)
}

/// BuildKit's context is a snapshot whose root folder is made at build
/// time; the client never sends the root's own times. A copy of the whole
/// context gives its destination folder the root's time, so here that is
/// the build's time, not the folder's on disk.
pub(super) fn fresh_root_time(a: &copy::CopyAction, scratch: &Path, now: i64) -> Result<(), Error> {
    let src = a.src.trim_start_matches("./").trim_matches('/');
    if !(src.is_empty() || src == ".") {
        return Ok(());
    }
    let dest = at(scratch, a.dest.trim_start_matches('/'));
    if sys::stat(&dest).is_ok_and(|st| st.is_dir()) {
        let t = libc::timespec {
            tv_sec: now.max(0) as _,
            tv_nsec: 0,
        };
        sys::utimes(&dest, t, t).map_err(|e| errno_err("utimes", &dest, e))?;
    }
    Ok(())
}

/// `rel` inside `root` (a tree's handle or a folder), as the copy rules'
/// system calls take it.
fn at(root: &Path, rel: &str) -> String {
    let r = root.to_string_lossy();
    let rel = rel.trim_matches('/');
    if rel.is_empty() {
        r.into_owned()
    } else {
        format!("{r}/{rel}")
    }
}

fn errno_err(op: &str, p: &str, e: i32) -> Error {
    Error::Io(std::io::Error::new(
        std::io::Error::from_raw_os_error(e).kind(),
        format!("{op} {p}: {}", std::io::Error::from_raw_os_error(e)),
    ))
}

/// Makes the missing folders of `rel` inside `root`, 0755 and root's.
fn mkdir_parents(root: &Path, rel: &str) -> Result<(), Error> {
    let mut done = String::new();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        if !done.is_empty() {
            done.push('/');
        }
        done.push_str(part);
        let p = at(root, &done);
        if sys::lstat(&p).is_err() {
            sys::mkdir(&p, 0o755).map_err(|e| errno_err("mkdir", &p, e))?;
        }
    }
    Ok(())
}

/// Makes a heredoc's files (and folders) in the tree at `dir`.
pub(super) fn prepare(dir: &Path, actions: &[plan::FileAction]) -> Result<(), Error> {
    for a in actions {
        match a {
            plan::FileAction::Mkfile { path, mode, data } => {
                let rel = path.trim_start_matches('/');
                mkdir_parents(dir, rel.rsplit_once('/').map_or("", |(p, _)| p))?;
                let p = at(dir, rel);
                sys::create(&p, 0o644, false)?.write_all(data)?;
                sys::chmod(&p, *mode & 0o7777).map_err(|e| errno_err("chmod", &p, e))?;
            }
            plan::FileAction::Mkdir {
                path,
                mode,
                uid,
                gid,
            } => {
                mkdir_parents(dir, path)?;
                let p = at(dir, path);
                sys::chmod(&p, *mode & 0o7777).map_err(|e| errno_err("chmod", &p, e))?;
                sys::lchown(&p, *uid, *gid).map_err(|e| errno_err("lchown", &p, e))?;
            }
        }
    }
    Ok(())
}

// --- ADD <url> --------------------------------------------------------------

/// `ADD <url>`: the download as BuildKit's HTTP source leaves it in its
/// own snapshot (source/http/source.go `save`): one file named by
/// `SafeFileName` of `filename`, mode 0600, root's, its time the
/// `Last-Modified` header or the Unix epoch, and `--checksum` checked
/// against its sha256. Returns the header as sent, for the step's key.
/// The body goes straight to the file, within the build's download
/// bounds (`fetch::Limits::download`, `download_time`) and its cancel.
pub(super) fn download(
    dir: &Path,
    filename: &str,
    url: &str,
    checksum: &str,
    source: &dyn ImageSource,
    limits: &crate::fetch::Limits,
    cancel: &crate::ports::Cancel,
) -> Result<Option<String>, Error> {
    let p = at(dir, &safe_file_name(filename));
    let file = sys::create(&p, 0o600, false)?;
    let mut out = Hashing {
        inner: file,
        sha: Sha256::new(),
    };
    let reply = crate::fetch::fetch_bounded(source, url, &mut out, limits, cancel).map_err(
        |e| match e {
            Error::Unsupported(m) => Error::Unsupported(m),
            e => as_is(e.to_string()),
        },
    )?;
    if !(200..400).contains(&reply.status) {
        return Err(as_is(format!("invalid response status {}", reply.status)));
    }
    out.inner.flush()?;
    let got = Digest::from_hash(&out.sha.finalize());
    if !checksum.is_empty() && got.as_str() != checksum {
        return Err(as_is(format!(
            "digest mismatch for {}: {got} (expected: {checksum})",
            redact(url)
        )));
    }
    sys::chmod(&p, 0o600).map_err(|e| errno_err("chmod", &p, e))?;
    let secs = reply
        .last_modified
        .as_deref()
        .and_then(http_time)
        .unwrap_or(0);
    let t = libc::timespec {
        tv_sec: secs as _,
        tv_nsec: 0,
    };
    sys::lutimes(&p, t, t).map_err(|e| errno_err("utimes", &p, e))?;
    Ok(reply.last_modified)
}

struct Hashing {
    inner: Box<dyn std::io::Write>,
    sha: Sha256,
}

impl std::io::Write for Hashing {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(b)?;
        self.sha.update(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// BuildKit's `pathutil.SafeFileName`: the base name, trimmed; `download`
/// for an empty, `.` or `..` name or one with a control character.
pub(super) fn safe_file_name(s: &str) -> String {
    let t = s.trim();
    let base = t.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    // filepath.Base of "" or all slashes
    let name = if t.is_empty() {
        "."
    } else if base.is_empty() {
        "/"
    } else {
        base
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name == "/"
        || name.chars().any(|c| c == '\0' || c.is_control())
    {
        return "download".into();
    }
    name.to_owned()
}

/// `urlutil.RedactCredentials`: a password in the URL shown as `xxxxx`.
pub(crate) fn redact(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rsplit_once('@') {
        Some((user, host)) => {
            let user = match user.split_once(':') {
                Some((u, _)) => format!("{u}:xxxxx"),
                None => user.to_owned(),
            };
            format!("{scheme}://{user}@{host}{}", &rest[end..])
        }
        None => url.to_owned(),
    }
}

/// Go's `http.ParseTime`: RFC 1123 (`Mon, 02 Jan 2006 15:04:05 GMT`), RFC
/// 850 (`Monday, 02-Jan-06 15:04:05 GMT`) or ANSI C (`Mon Jan  2 15:04:05
/// 2006`), as seconds since the epoch.
pub fn http_time(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = |m: &str| MONTHS.iter().position(|x| *x == m).map(|i| i as u32 + 1);
    let clock = |t: &str| -> Option<(u32, u32, u32)> {
        let mut it = t.split(':');
        let (h, m, s) = (it.next()?, it.next()?, it.next()?);
        if it.next().is_some() || h.len() != 2 || m.len() != 2 || s.len() != 2 {
            return None;
        }
        Some((h.parse().ok()?, m.parse().ok()?, s.parse().ok()?))
    };
    let parts: Vec<&str> = s.split(' ').collect();
    let (y, mo, d, hms) = match parts.as_slice() {
        // RFC 1123
        [wd, d, mo, y, t, "GMT"] if wd.ends_with(',') && d.len() == 2 && y.len() == 4 => (
            y.parse::<i64>().ok()?,
            month(mo)?,
            d.parse::<u32>().ok()?,
            clock(t)?,
        ),
        // RFC 850
        [wd, date, t, "GMT"] if wd.ends_with(',') => {
            let mut it = date.split('-');
            let (d, mo, y) = (it.next()?, it.next()?, it.next()?);
            if d.len() != 2 || y.len() != 2 {
                return None;
            }
            let y: i64 = y.parse().ok()?;
            // Go's two-digit years: 69..99 are 19xx, else 20xx
            (
                if y >= 69 { 1900 + y } else { 2000 + y },
                month(mo)?,
                d.parse().ok()?,
                clock(t)?,
            )
        }
        // ANSI C, with a space-padded day
        [_, mo, "", d, t, y] if d.len() == 1 => {
            (y.parse().ok()?, month(mo)?, d.parse().ok()?, clock(t)?)
        }
        [_, mo, d, t, y] if d.len() == 2 => {
            (y.parse().ok()?, month(mo)?, d.parse().ok()?, clock(t)?)
        }
        _ => return None,
    };
    let days_in = [
        31,
        if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
            29
        } else {
            28
        },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d == 0 || d > days_in[mo as usize - 1] || hms.0 > 23 || hms.1 > 59 || hms.2 > 59 {
        return None;
    }
    // days from the civil date (Howard Hinnant's algorithm)
    let (yy, m) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * m as i64 + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hms.0) * 3600 + i64::from(hms.1) * 60 + i64::from(hms.2))
}

/// A fresh tree to place files in. Owners, modes, times, xattrs and
/// special files are held in it, never asked of a host folder (the daemon
/// runs as the user on macOS); only file bodies are host files.
pub(super) struct Scratch(copy::Tree);

impl Scratch {
    pub fn new(work: &Path) -> Result<Scratch, Error> {
        Ok(Scratch(copy::Tree::new(work)))
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

/// What the lower root has at the folders a step writes into.
#[derive(Default)]
pub(super) struct Lower {
    /// Folders that exist below, by relative path, with their mode, owner
    /// and time there.
    dirs: HashMap<String, (u32, u32, u32, i64)>,
    /// Symlinks below on the way to a destination, with their targets.
    links: HashMap<String, String>,
}

impl Lower {
    /// Copies the existing folders on the way to `dest` (and `dest` itself
    /// if it is a folder) from `root` into `scratch`, and remembers them. A
    /// symlink on the way is copied as it is and followed inside the root,
    /// as the copy rules resolve the destination, so the files land where
    /// they would in the stage.
    pub fn prepare(&mut self, root: &Path, dest: &str, scratch: &Path) -> Result<(), Error> {
        let mut parts: Vec<String> = clean_parts(dest);
        let mut links = 0;
        let mut done: Vec<String> = Vec::new();
        // Making a folder changes its parent's time: the times of the
        // folders made here are set again once all of them exist.
        let mut made = Vec::new();
        while !parts.is_empty() {
            let part = parts.remove(0);
            let rel = if done.is_empty() {
                part.clone()
            } else {
                format!("{}/{part}", done.join("/"))
            };
            let below = at(root, &rel);
            match sys::lstat(&below) {
                Ok(md) if md.is_symlink() => {
                    links += 1;
                    if links > 40 {
                        return Err(Error::Refused(format!(
                            "{dest}: too many levels of symbolic links"
                        )));
                    }
                    let t = sys::readlink(&below).map_err(|e| errno_err("readlink", &below, e))?;
                    let p = at(scratch, &rel);
                    if sys::lstat(&p).is_err() {
                        sys::symlink(&t, &p).map_err(|e| errno_err("symlink", &p, e))?;
                        // Making the link is not a change to its folder.
                        if let Some(&(_, _, _, mtime)) = self.dirs.get(&done.join("/")) {
                            let d = at(scratch, &done.join("/"));
                            let t = libc::timespec {
                                tv_sec: mtime as _,
                                tv_nsec: 0,
                            };
                            sys::utimes(&d, t, t).map_err(|e| errno_err("utimes", &d, e))?;
                        }
                    }
                    self.links.insert(rel.clone(), t.clone());
                    // Resolved as the kernel would inside the root: absolute
                    // from the root, relative from the link's folder, `..`
                    // stopping at the root.
                    let base = if t.starts_with('/') {
                        String::new()
                    } else {
                        done.join("/")
                    };
                    let mut next = clean_parts(&format!("{base}/{t}"));
                    next.extend(parts);
                    parts = next;
                    done.clear();
                }
                Ok(md) if md.is_dir() => {
                    // The folder as an overlay copies it up: its own mode,
                    // owner and time, which the copy rules and the new
                    // entries then change as they would in the stage.
                    let p = at(scratch, &rel);
                    if sys::stat(&p).is_err() {
                        mkdir_parents(scratch, &rel)?;
                        sys::chmod(&p, md.perm()).map_err(|e| errno_err("chmod", &p, e))?;
                        sys::lchown(&p, md.uid(), md.gid())
                            .map_err(|e| errno_err("lchown", &p, e))?;
                        sys::lutimes(&p, md.atime(), md.mtime())
                            .map_err(|e| errno_err("utimes", &p, e))?;
                        made.push((p, md.atime(), md.mtime()));
                    }
                    self.dirs.insert(
                        rel.clone(),
                        (md.perm(), md.uid(), md.gid(), md.mtime().tv_sec),
                    );
                    done.push(part);
                }
                _ => break,
            }
        }
        for (p, atime, mtime) in made {
            sys::lutimes(&p, atime, mtime).map_err(|e| errno_err("utimes", &p, e))?;
        }
        Ok(())
    }

    /// Mirrors every symlink below `dest` in the lower root into `scratch`
    /// (with the folders on the way, and the folders they point at), so
    /// that a copy or an archive written there follows them as it would
    /// in the stage (`/var/run -> /run`). Mirrored links that stay as they
    /// are, and folders that only held them, leave no entry.
    pub fn mirror_links(&mut self, root: &Path, dest: &str, scratch: &Path) -> Result<(), Error> {
        let start = clean_parts(dest).join("/");
        if !sys::lstat(&at(root, &start)).is_ok_and(|m| m.is_dir()) {
            return Ok(());
        }
        let mut links = Vec::new();
        let mut stack = vec![start];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(names) = sys::read_dir(&at(root, &dir)) else {
                continue;
            };
            for name in names {
                seen += 1;
                // A huge tree is not walked whole; copies into it are rare.
                if seen > 200_000 {
                    return Ok(());
                }
                let rel = if dir.is_empty() {
                    name
                } else {
                    format!("{dir}/{name}")
                };
                match sys::lstat(&at(root, &rel)) {
                    Ok(t) if t.is_symlink() => links.push(rel),
                    Ok(t) if t.is_dir() => stack.push(rel),
                    _ => {}
                }
            }
        }
        for rel in links {
            let parent = rel.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
            self.prepare(root, &parent, scratch)?;
            // Through the link: makes it, and the folder it points at.
            self.prepare(root, &format!("{rel}/"), scratch)?;
        }
        Ok(())
    }

    /// A symlink copied from below that is still the same link: no change.
    fn unchanged_link(&self, rel: &str, now: &str) -> bool {
        self.links.get(rel).is_some_and(|t| t == now)
    }
}

/// `rel` with every symlink on the way resolved inside `root`, as the
/// copy rules resolve a source path; None past 40 links.
pub(super) fn resolve_in(root: &context::Root, rel: &str) -> Option<String> {
    let mut parts = clean_parts(rel);
    let mut done: Vec<String> = Vec::new();
    let mut links = 0;
    while !parts.is_empty() {
        let part = parts.remove(0);
        let here = if done.is_empty() {
            part.clone()
        } else {
            format!("{}/{part}", done.join("/"))
        };
        match root.readlink(here.as_bytes()) {
            Ok(t) => {
                links += 1;
                if links > 40 {
                    return None;
                }
                let t = String::from_utf8_lossy(&t).into_owned();
                let base = if t.starts_with('/') {
                    String::new()
                } else {
                    done.join("/")
                };
                let mut next = clean_parts(&format!("{base}/{t}"));
                next.extend(parts);
                parts = next;
                done.clear();
            }
            Err(_) => done.push(part),
        }
    }
    Some(done.join("/"))
}

/// The parts of a path, `.` dropped and `..` taking one off, never above
/// the root.
fn clean_parts(p: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x.to_owned()),
        }
    }
    out
}

/// What the copy would do to the stage that BuildKit's copy refuses: a
/// folder where the stage has a file, or a file where it has a folder
/// (`cannot copy to non-directory: /x`, `cannot replace to directory /d
/// with file`). The folders copied up from below are no conflict.
pub(super) fn conflicts(scratch: &Scratch, lower: &Lower, lower_root: &Path) -> Result<(), Error> {
    for e in scratch.0.entries() {
        if e.path.is_empty() || lower.dirs.contains_key(&e.path) {
            continue;
        }
        let Ok(below) = sys::lstat(&at(lower_root, &e.path)) else {
            continue;
        };
        let is_dir = matches!(e.kind, TreeKind::Dir);
        if is_dir && !below.is_dir() && !below.is_symlink() {
            return Err(as_is(format!("cannot copy to non-directory: /{}", e.path)));
        }
        if !is_dir && below.is_dir() {
            return Err(as_is(format!(
                "cannot replace to directory /{} with file",
                e.path
            )));
        }
    }
    Ok(())
}

/// The tree's entries as a layer, parents before children, in byte order.
/// Each file's sha256 is the one its copy read gave (a context file) or
/// is read from the tree's own body once.
pub(super) fn layer_of(
    scratch: &Scratch,
    lower: &Lower,
    lower_root: &Path,
) -> Result<CopyLayer, Error> {
    let tree = &scratch.0;
    let mut entries = Vec::new();
    let mut placed = 0u64;
    for e in tree.entries() {
        if e.path.is_empty() {
            continue;
        }
        placed += 1;
        let kind = match &e.kind {
            TreeKind::Dir => CopyKind::Dir,
            TreeKind::Symlink { target } if lower.unchanged_link(&e.path, target) => continue,
            TreeKind::Symlink { target } => CopyKind::Symlink {
                target: target.clone(),
            },
            TreeKind::Hardlink { target } => CopyKind::Hardlink {
                target: target.clone(),
            },
            TreeKind::File(b) => match b.as_inline() {
                Some(bytes) => CopyKind::File(Content::Inline(bytes.to_vec())),
                None => match b.in_context() {
                    Some((root, rel, sha)) => CopyKind::File(Content::InContext {
                        root: root.clone(),
                        rel: rel.to_path_buf(),
                        sha256: Digest::from_hash(&sha),
                    }),
                    None => {
                        let (path, sha) = tree.body_file(b)?;
                        CopyKind::File(Content::Context {
                            path,
                            sha256: Digest::from_hash(&sha),
                        })
                    }
                },
            },
            TreeKind::Char { major, minor } => CopyKind::Device {
                block: false,
                major: *major,
                minor: *minor,
            },
            TreeKind::Block { major, minor } => CopyKind::Device {
                block: true,
                major: *major,
                minor: *minor,
            },
            TreeKind::Fifo => CopyKind::Fifo,
            TreeKind::Socket => {
                return Err(Error::Unsupported(format!("COPY of a socket ({})", e.path)));
            }
        };
        // All of them, as the port takes them; the layer writer keeps only
        // the capability.
        entries.push(CopyEntry {
            path: e.path.clone(),
            mode: e.mode,
            uid: e.uid,
            gid: e.gid,
            mtime: i64::try_from(e.mtime.div_euclid(1_000_000_000)).unwrap_or(i64::MAX),
            kind,
            xattrs: e.xattrs.clone(),
        });
    }
    // What BuildKit's differ leaves out: an entry the same as the one below
    // (a file copied again over itself), and a folder from below whose
    // mode and owner are unchanged unless it holds a change; a change of
    // its time alone is not one.
    let mut keep = vec![true; entries.len()];
    for i in (0..entries.len()).rev() {
        let e = &entries[i];
        let below_path = at(lower_root, &e.path);
        let Ok(below) = sys::lstat(&below_path) else {
            continue;
        };
        keep[i] = match &e.kind {
            CopyKind::Dir if below.is_dir() => {
                let prefix = format!("{}/", e.path);
                let holds = entries
                    .iter()
                    .zip(&keep)
                    .skip(i + 1)
                    .any(|(c, k)| *k && c.path.starts_with(&prefix));
                holds || (e.mode, e.uid, e.gid) != (below.perm(), below.uid(), below.gid())
            }
            kind => !same_as_below(e, kind, &below, &below_path),
        };
    }
    let mut k = keep.into_iter();
    entries.retain(|_| k.next().unwrap_or(true));
    crate::timing::count("copy-placed", placed);
    Ok(CopyLayer { entries })
}

/// Same type, mode, owner, time and contents as the entry below.
fn same_as_below(e: &CopyEntry, kind: &CopyKind, below: &sys::Stat, below_path: &str) -> bool {
    if (e.mode, e.uid, e.gid, e.mtime)
        != (below.perm(), below.uid(), below.gid(), below.mtime().tv_sec)
    {
        return false;
    }
    let read = |r: std::io::Result<Box<dyn std::io::Read + Send>>| -> Option<Vec<u8>> {
        let mut v = Vec::new();
        r.ok()?.read_to_end(&mut v).ok()?;
        Some(v)
    };
    match kind {
        CopyKind::Symlink { target } => {
            below.is_symlink() && sys::readlink(below_path).is_ok_and(|t| t == *target)
        }
        CopyKind::File(Content::InContext { root, rel, .. }) => {
            let Ok(f) = root.open_file(rel) else {
                return false;
            };
            below.is_reg()
                && f.metadata()
                    .is_ok_and(|m| m.is_file() && m.len() == below.size() as u64)
                && read(Ok(
                    Box::new(f.take(below.size() as u64)) as Box<dyn std::io::Read + Send>
                )) == read(sys::open_read(below_path).map(|(_, r)| r))
        }
        CopyKind::File(Content::Context { path, .. }) => {
            // The context file by its real path, no link on the way, a
            // regular file of the same size only (never a fifo waited on).
            let Ok(f) = context::open_real(path) else {
                return false;
            };
            below.is_reg()
                && f.metadata()
                    .is_ok_and(|m| m.is_file() && m.len() == below.size() as u64)
                && read(Ok(
                    Box::new(f.take(below.size() as u64)) as Box<dyn std::io::Read + Send>
                )) == read(sys::open_read(below_path).map(|(_, r)| r))
        }
        _ => false,
    }
}

fn now_ns() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Threads for reading context files: four, as the stat index found best
/// on a local disk (0.8 s on four against 1.9 s on one for 100k files),
/// where reading is hashing; on a file system whose every call is a round
/// trip (the walk took [`context::SLOW_ENTRY`] or more an entry: a Windows drive in
/// WSL is 9p, about a millisecond) waiting is most of a read, so
/// [`context::SLOW_THREADS`] read at once.
fn io_threads(walk: std::time::Duration, entries: usize) -> usize {
    let fast = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    if entries >= 64 && walk >= context::SLOW_ENTRY * u32::try_from(entries).unwrap_or(u32::MAX) {
        context::SLOW_THREADS
    } else {
        fast
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sender's error for a path too long is the short text too.
    #[test]
    fn a_name_too_long_from_the_sender_is_said_short() {
        let rel = format!("{}f", "d/".repeat(3000));
        let s = sender(
            "lstat",
            rel.as_bytes(),
            &std::io::Error::from_raw_os_error(libc::ENAMETOOLONG),
        )
        .to_string();
        assert!(
            s.len() < 400
                && s.contains("error from sender: the path is too deep: d/d/")
                && s.ends_with("file name too long"),
            "{s}"
        );
    }

    #[test]
    fn chown_ids_are_int32_as_llb_parses_them() {
        let id = |s: &str| chown_opt(s).and_then(|c| c.user);
        assert!(matches!(id("1000"), Some(UserOpt::ById(1000))));
        assert!(matches!(id("2147483647"), Some(UserOpt::ById(2147483647))));
        assert!(matches!(id("2147483648"), Some(UserOpt::ByName(n)) if n == "2147483648"));
        assert!(matches!(id("-1"), Some(UserOpt::ById(u32::MAX))));
        assert!(matches!(id("root"), Some(UserOpt::ById(0))));
        assert!(matches!(id("app"), Some(UserOpt::ByName(n)) if n == "app"));
        assert!(matches!(
            chown_opt("1000:").and_then(|c| c.group),
            Some(UserOpt::ById(0))
        ));
    }

    #[test]
    fn http_times_as_go_parses_them() {
        assert_eq!(
            http_time("Thu, 02 Jan 2020 03:04:05 GMT"),
            Some(1_577_934_245)
        );
        assert_eq!(
            http_time("Thursday, 02-Jan-20 03:04:05 GMT"),
            Some(1_577_934_245)
        );
        assert_eq!(http_time("Thu Jan  2 03:04:05 2020"), Some(1_577_934_245));
        assert_eq!(
            http_time("Mon, 06 May 2019 07:08:09 GMT"),
            Some(1_557_126_489)
        );
        for bad in [
            "",
            "yesterday",
            "Thu, 02 Jan 2020 03:04:05 UTC",
            "Thu, 31 Feb 2020 03:04:05 GMT",
            "Thu, 2 Jan 2020 03:04:05 GMT",
        ] {
            assert_eq!(http_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn download_names_and_redacted_urls() {
        assert_eq!(safe_file_name("foo"), "foo");
        assert_eq!(safe_file_name(" foo "), "foo");
        assert_eq!(safe_file_name(".."), "download");
        assert_eq!(safe_file_name("a\nb"), "download");
        assert_eq!(safe_file_name("__unnamed__"), "__unnamed__");
        assert_eq!(redact("https://u:pw@h/x?y"), "https://u:xxxxx@h/x?y");
        assert_eq!(redact("https://h/x"), "https://h/x");
    }
}
