//! Writing a COPY layer's tar from the previous layer of the same COPY plus
//! the files that changed.
//!
//! A store writes the tar as always, header by header, through a
//! [`Splicer`]; for each context file's body it calls
//! [`Splicer::context_body`]. When the previous layer holds a body with
//! the same sha256 and size, those bytes are copied from the previous
//! layer's tar, checked against the sha256 as they go, and the context
//! file is not opened. Otherwise the file is read once, hashed in the same
//! read, and refused if it is not the content the cache
//! key was made of. The tar's bytes do not depend on where a body came
//! from, so the layer is byte for byte the one a full copy writes, and its
//! diff_id is the store's one hash of the stream.
//!
//! The splicer records where each body sits in the new tar ([`Bodies`]),
//! kept beside the COPY's record (`copyindex`) for the next build.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::copyindex::Reader;
use crate::ports::{Digest, Error};

/// Each entry of a layer's tar: where its header and body sit and their
/// sha256s, for the next layer of the same COPY (a body found by its
/// sha256, a run of unchanged entries copied whole) and for the delta a
/// guest that has this layer needs ([`delta`]).
#[derive(Debug, Clone, Default)]
pub struct Bodies {
    entries: Vec<EntryRec>,
    /// Where the end blocks start.
    end: u64,
    /// Each body by its sha256: its offset and size. Made from the
    /// entries the first time a body is looked up by sha256 (a layer
    /// written from runs never looks one up).
    by_sha: std::sync::OnceLock<HashMap<[u8; 32], (u64, u64)>>,
}

impl PartialEq for Bodies {
    fn eq(&self, o: &Bodies) -> bool {
        self.entries == o.entries && self.end == o.end
    }
}

impl Eq for Bodies {}

/// One entry of a written tar: its path (no `/` at either end), its
/// typeflag, the sha256 of its header bytes and of its body (zero for
/// none), where its header starts and where its body starts and ends.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EntryRec {
    path: std::sync::Arc<[u8]>,
    kind: u8,
    header: [u8; 32],
    body: [u8; 32],
    start: u64,
    body_at: u64,
    size: u64,
}

impl EntryRec {
    fn has_body(&self) -> bool {
        self.body != [0; 32]
    }
}

/// Entries `new..new + len` of a new layer are entries `prev..prev + len`
/// of the previous layer of the same COPY, unchanged: their bytes are
/// copied from its tar as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub new: usize,
    pub prev: usize,
    pub len: usize,
}

/// What a guest that has the previous layer unpacked needs to make the new
/// one: the base's paths that are gone (or changed type), and the byte
/// ranges of the new tar holding every folder entry and every new or
/// changed entry, in tar order; the delta tar is those ranges and the end
/// blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delta {
    pub removed: Vec<String>,
    pub ranges: Vec<(u64, u64)>,
    /// Entries left out of the delta: they are linked from the base.
    pub unchanged: usize,
}

/// The delta from the layer `prev` describes to the one `new` describes.
/// None when either record has no entries (a store that wrote no headers
/// through [`Splicer::header`]).
pub fn delta(prev: &Bodies, new: &Bodies) -> Option<Delta> {
    if new.entries.is_empty() && new.end > 0 {
        return None;
    }
    crate::timing::count(
        "delta-entries",
        (prev.entries.len() + new.entries.len()) as u64,
    );
    let old: HashMap<&[u8], &EntryRec> = prev.entries.iter().map(|e| (&*e.path, e)).collect();
    let here: HashMap<&[u8], &EntryRec> = new.entries.iter().map(|e| (&*e.path, e)).collect();
    let mut d = Delta::default();
    for e in &prev.entries {
        let gone = match here.get(&*e.path) {
            None => true,
            Some(n) => n.kind != e.kind,
        };
        if gone {
            d.removed
                .push(String::from_utf8_lossy(&e.path).into_owned());
        }
    }
    for (i, e) in new.entries.iter().enumerate() {
        // Folders are always sent (the guest makes them anew), and so are
        // hard links: the file they name may have changed under an
        // unchanged header.
        let same = e.kind != b'5'
            && e.kind != b'1'
            && old
                .get(&*e.path)
                .is_some_and(|o| o.header == e.header && o.body == e.body);
        if same {
            d.unchanged += 1;
            continue;
        }
        let end = new.entries.get(i + 1).map_or(new.end, |n| n.start);
        match d.ranges.last_mut() {
            Some(r) if r.1 == e.start => r.1 = end,
            _ => d.ranges.push((e.start, end)),
        }
    }
    Some(d)
}

/// The delta from the layer `prev` describes to the one `new` describes,
/// when `new` was written from `prev` with `runs` of unchanged entries:
/// [`delta`]'s result, found by looking at the changed entries only (and
/// at every folder, which is always sent).
pub fn delta_runs(prev: &Bodies, new: &Bodies, runs: &[Run]) -> Option<Delta> {
    if new.entries.is_empty() && new.end > 0 {
        return None;
    }
    let mut d = Delta::default();
    // What the runs do not carry over is gone, unless the new layer has
    // it again with the same type.
    let mut covered: Vec<(usize, usize)> = runs.iter().map(|r| (r.prev, r.prev + r.len)).collect();
    covered.sort();
    let mut at = 0;
    let gone = |lo: usize, hi: usize, d: &mut Delta| {
        for e in &prev.entries[lo..hi] {
            if find(new, &e.path).is_none_or(|n| n.kind != e.kind) {
                d.removed
                    .push(String::from_utf8_lossy(&e.path).into_owned());
            }
        }
    };
    for (lo, hi) in covered {
        if lo > at {
            gone(at, lo, &mut d);
        }
        at = at.max(hi);
    }
    gone(at.min(prev.entries.len()), prev.entries.len(), &mut d);
    let mut changed = 0u64;
    let mut runs_sorted = runs.to_vec();
    runs_sorted.sort_by_key(|r| r.new);
    let mut next_run = 0;
    let mut i = 0;
    while i < new.entries.len() {
        if let Some(r) = runs_sorted.get(next_run).filter(|r| r.new == i) {
            // A run's folders and hard links are sent; its other entries
            // are linked from the base.
            for k in r.new..r.new + r.len {
                let e = &new.entries[k];
                if e.kind == b'5' || e.kind == b'1' {
                    push_range(&mut d, new, k);
                } else {
                    d.unchanged += 1;
                }
            }
            i = r.new + r.len;
            next_run += 1;
            continue;
        }
        let e = &new.entries[i];
        let same = e.kind != b'5'
            && e.kind != b'1'
            && find(prev, &e.path).is_some_and(|o| o.header == e.header && o.body == e.body);
        if same {
            d.unchanged += 1;
        } else {
            changed += 1;
            push_range(&mut d, new, i);
        }
        i += 1;
    }
    crate::timing::count("delta-entries", changed + d.removed.len() as u64);
    Some(d)
}

fn find<'b>(b: &'b Bodies, p: &[u8]) -> Option<&'b EntryRec> {
    b.entries
        .binary_search_by(|e| crate::context::walk_cmp(&e.path, p))
        .ok()
        .map(|i| &b.entries[i])
}

fn push_range(d: &mut Delta, new: &Bodies, i: usize) {
    let e = &new.entries[i];
    let end = new.entries.get(i + 1).map_or(new.end, |n| n.start);
    match d.ranges.last_mut() {
        Some(r) if r.1 == e.start => r.1 = end,
        _ => d.ranges.push((e.start, end)),
    }
}

impl Bodies {
    fn index(&self) -> &HashMap<[u8; 32], (u64, u64)> {
        self.by_sha.get_or_init(|| {
            let mut m = HashMap::with_capacity(self.entries.len());
            for e in self.entries.iter().filter(|e| e.has_body()) {
                m.entry(e.body).or_insert((e.body_at, e.size));
            }
            m
        })
    }

    /// The number of distinct bodies.
    pub fn len(&self) -> usize {
        self.index().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(|e| !e.has_body())
    }

    /// The number of entries.
    pub fn entries(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, sha256: &[u8; 32]) -> Option<(u64, u64)> {
        self.index().get(sha256).copied()
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for e in &self.entries {
            crate::copyindex::put(out, &e.path);
            out.push(e.kind);
            out.extend_from_slice(&e.header);
            out.extend_from_slice(&e.body);
            for v in [e.start, e.body_at, e.size] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.end.to_le_bytes());
    }

    pub(crate) fn decode(data: &[u8]) -> Option<Bodies> {
        let mut r = Reader(data);
        let n = r.u64()?;
        let mut entries = Vec::with_capacity(n.min(1 << 24) as usize);
        for _ in 0..n {
            let path = r.bytes()?.into();
            let kind = r.take(1)?[0];
            let header = r.take(32)?.try_into().ok()?;
            let body = r.take(32)?.try_into().ok()?;
            entries.push(EntryRec {
                path,
                kind,
                header,
                body,
                start: r.u64()?,
                body_at: r.u64()?,
                size: r.u64()?,
            });
        }
        let end = r.u64()?;
        r.0.is_empty().then_some(Bodies {
            entries,
            end,
            by_sha: std::sync::OnceLock::new(),
        })
    }
}

/// The previous layer of the same COPY: its tar and where its bodies are.
pub struct Previous<'a> {
    pub tar: &'a File,
    pub bodies: &'a Bodies,
}

impl std::fmt::Debug for Previous<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Previous")
            .field("bodies", &self.bodies.len())
            .finish_non_exhaustive()
    }
}

/// What a splice did: bodies copied from the previous layer, files read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Spliced {
    pub reused: u64,
    pub read: u64,
    pub bytes: u64,
    /// Entries carried over in runs ([`Splicer::copy_run`]).
    pub carried: u64,
    /// Bodies taken from the bytes the key's read kept ([`crate::held`]).
    pub held: u64,
}

/// A tar being written, with bodies taken from a previous layer where it
/// has them.
pub struct Splicer<'a> {
    out: BufWriter<&'a mut dyn Write>,
    pos: u64,
    prev: Option<Previous<'a>>,
    bodies: Bodies,
    stats: Spliced,
    /// A run of the previous tar held in memory: bodies are asked for in
    /// tar order, so one read serves many of them.
    window: Vec<u8>,
    window_at: u64,
    /// The context files to read, read ahead in order ([`write_entries`]).
    ahead: Option<std::sync::Arc<Ahead>>,
}

/// How much of the previous tar one read takes.
const WINDOW: usize = 1 << 20;

impl std::fmt::Debug for Splicer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Splicer")
            .field("pos", &self.pos)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<'a> Splicer<'a> {
    pub fn new(out: &'a mut dyn Write, prev: Option<Previous<'a>>) -> Splicer<'a> {
        Splicer {
            out: BufWriter::with_capacity(1 << 20, out),
            pos: 0,
            prev,
            bodies: Bodies::default(),
            stats: Spliced::default(),
            window: Vec::new(),
            window_at: 0,
            ahead: None,
        }
    }

    /// The header bytes (PAX records included) of the entry named `name`
    /// in the tar (`dir/` for a folder): written as given, and recorded
    /// for the delta.
    pub fn header(&mut self, name: &[u8], b: &[u8]) -> io::Result<()> {
        crate::timing::count("layer-headers", 1);
        let path = name.strip_suffix(b"/").unwrap_or(name).to_vec();
        // The typeflag of the main header, the last block (PAX records
        // come before it).
        let kind = b
            .len()
            .checked_sub(512)
            .and_then(|i| b.get(i + 156))
            .copied()
            .unwrap_or(0);
        self.bodies.entries.push(EntryRec {
            path: path.into(),
            kind,
            header: Sha256::digest(b).into(),
            body: [0; 32],
            start: self.pos,
            body_at: 0,
            size: 0,
        });
        self.raw(b)
    }

    /// The end blocks: written as given; where they start is recorded.
    pub fn end(&mut self, b: &[u8]) -> io::Result<()> {
        self.bodies.end = self.pos;
        self.raw(b)
    }

    /// Padding (and anything else between entries): written as given.
    pub fn raw(&mut self, b: &[u8]) -> io::Result<()> {
        self.out.write_all(b)?;
        self.pos += b.len() as u64;
        Ok(())
    }

    /// Bytes the build made itself (a heredoc).
    pub fn inline_body(&mut self, b: &[u8]) -> io::Result<()> {
        self.note(Sha256::digest(b).into(), b.len() as u64);
        self.raw(b)
    }

    fn note(&mut self, sha: [u8; 32], size: u64) {
        let at = self.pos;
        if let Some(e) = self.bodies.entries.last_mut() {
            e.body = sha;
            e.body_at = at;
            e.size = size;
        }
    }

    /// Entries `prev..prev + len` of the previous layer, copied from its
    /// tar as they are (headers, bodies and padding): the entries the
    /// caller found unchanged. Each entry's header and body are checked
    /// against the sha256s recorded when they were written, as a body
    /// taken from the previous layer always is; a mismatch fails the
    /// layer (the caller then writes it whole).
    pub fn copy_run(&mut self, prev: usize, len: usize) -> Result<(), Error> {
        let Some(p) = &self.prev else {
            return Err(Error::Mismatch(
                "no previous layer to copy a run from".into(),
            ));
        };
        let recs = p
            .bodies
            .entries
            .get(prev..prev + len)
            .ok_or_else(|| Error::Mismatch("a run past the previous layer's entries".into()))?;
        let end_of = |k: usize| {
            p.bodies
                .entries
                .get(k + 1)
                .map_or(p.bodies.end, |n| n.start)
        };
        let (lo, hi) = (recs.first().map_or(0, |r| r.start), end_of(prev + len - 1));
        let shift = self.pos as i128 - lo as i128;
        let tar = p.tar;
        let mut out = Vec::with_capacity(len);
        let mut at = lo;
        let mut buf = std::mem::take(&mut self.window);
        let mut k = prev;
        while at < hi {
            let want = usize::try_from((hi - at).min(4 << 20)).unwrap_or(4 << 20);
            buf.resize(want, 0);
            read_full(tar, &mut buf, at)?;
            // Entries wholly inside this chunk; the rest is read again
            // with the next one.
            let mut used = 0usize;
            while k < prev + len {
                let r = &p.bodies.entries[k];
                let e = end_of(k);
                if e > at + buf.len() as u64 {
                    break;
                }
                let s = (r.start - at) as usize;
                let hend = if r.has_body() { r.body_at } else { e };
                let hb = &buf[s..(hend - at) as usize];
                let body_ok = !r.has_body() || {
                    let b0 = (r.body_at - at) as usize;
                    Sha256::digest(&buf[b0..b0 + r.size as usize]).as_slice() == r.body
                };
                if Sha256::digest(hb).as_slice() != r.header || !body_ok {
                    self.window = buf;
                    return Err(Error::Mismatch(format!(
                        "the previous layer's bytes for {} are not the ones recorded",
                        String::from_utf8_lossy(&r.path)
                    )));
                }
                let mv = |x: u64| (x as i128 + shift) as u64;
                out.push(EntryRec {
                    start: mv(r.start),
                    body_at: if r.has_body() { mv(r.body_at) } else { 0 },
                    ..r.clone()
                });
                used = (e - at) as usize;
                k += 1;
            }
            if used == 0 {
                // One entry bigger than the chunk: read it whole.
                let e = end_of(k);
                buf.resize(
                    usize::try_from(e - at)
                        .map_err(|_| Error::Mismatch("an entry too big to hold".into()))?,
                    0,
                );
                continue;
            }
            self.out.write_all(&buf[..used])?;
            self.pos += used as u64;
            at += used as u64;
        }
        // The window no longer holds what window_at says.
        self.window = buf;
        self.window.clear();
        self.window_at = 0;
        crate::timing::count("layer-runs", 1);
        self.stats.carried += len as u64;
        self.bodies.entries.extend(out);
        Ok(())
    }

    /// The size of the body with this sha256 in the previous layer, or of
    /// the bytes the key's read kept ([`crate::held`]), for a header
    /// written before its body: such a body is taken from there and
    /// checked, so the file itself need not be looked at.
    pub fn known_size(&self, sha256: &Digest) -> Option<u64> {
        let sha = sha_bytes(sha256).ok()?;
        if let Some(n) = self
            .prev
            .as_ref()
            .and_then(|p| p.bodies.get(&sha))
            .map(|(_, n)| n)
        {
            return Some(n);
        }
        if let Some(b) = crate::held::find(&sha) {
            return Some(b.len() as u64);
        }
        self.ahead.as_ref()?.peek(&sha).map(|b| b.len() as u64)
    }

    /// The body of a context file whose header said `size` and whose
    /// content the key was made of is `sha256`.
    pub fn context_body(&mut self, path: &Path, sha256: &Digest, size: u64) -> Result<(), Error> {
        let sha = sha_bytes(sha256)?;
        if self.copy_previous(&sha, size)? {
            self.stats.reused += 1;
        } else if self.copy_held(&sha, size)? {
            self.stats.held += 1;
        } else if self.copy_ahead(&sha, size)? {
            self.stats.read += 1;
        } else {
            self.read_file(path, &sha, size)?;
            self.stats.read += 1;
        }
        self.stats.bytes += size;
        Ok(())
    }

    /// [`Splicer::context_body`] for a file inside an open [`crate::context::Root`],
    /// read beneath its handle as the build's caller.
    pub fn in_context_body(
        &mut self,
        root: &crate::context::Root,
        rel: &Path,
        sha256: &Digest,
        size: u64,
    ) -> Result<(), Error> {
        let sha = sha_bytes(sha256)?;
        if self.copy_previous(&sha, size)? {
            self.stats.reused += 1;
        } else if self.copy_held(&sha, size)? {
            self.stats.held += 1;
        } else if self.copy_ahead(&sha, size)? {
            self.stats.read += 1;
        } else {
            self.read_in_context(root, rel, &sha, size)?;
            self.stats.read += 1;
        }
        self.stats.bytes += size;
        Ok(())
    }

    /// Copies the body from the previous layer if it has these bytes;
    /// false if it has not (or what it has is not them: then the file is
    /// read instead).
    fn copy_previous(&mut self, sha: &[u8; 32], size: u64) -> io::Result<bool> {
        let Some(prev) = &self.prev else {
            return Ok(false);
        };
        let Some((off, n)) = prev.bodies.get(sha) else {
            return Ok(false);
        };
        if n != size {
            return Ok(false);
        }
        let Ok(len) = usize::try_from(size) else {
            return Ok(false);
        };
        let held = off >= self.window_at && off + size <= self.window_at + self.window.len() as u64;
        if !held {
            self.window.resize(len.max(WINDOW), 0);
            let mut got = 0;
            while got < self.window.len() {
                match prev.tar.read_at(&mut self.window[got..], off + got as u64) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            self.window.truncate(got);
            self.window_at = off;
            if got < len {
                return Ok(false);
            }
        }
        let at = (off - self.window_at) as usize;
        let body = &self.window[at..at + len];
        if Sha256::digest(body).as_slice() != sha {
            return Ok(false);
        }
        self.out.write_all(body)?;
        self.note(*sha, size);
        self.pos += size;
        Ok(true)
    }

    /// Writes the body from the bytes the key's read kept, if it kept
    /// these: checked against the sha256 as a body from the previous layer
    /// is.
    fn copy_held(&mut self, sha: &[u8; 32], size: u64) -> io::Result<bool> {
        let Some(body) = crate::held::find(sha) else {
            return Ok(false);
        };
        if body.len() as u64 != size || Sha256::digest(&body).as_slice() != sha {
            return Ok(false);
        }
        self.out.write_all(&body)?;
        self.note(*sha, size);
        self.pos += size;
        Ok(true)
    }

    /// Writes the body from the file's bytes read ahead, if they are these
    /// (each was checked against its sha256 when it was read).
    fn copy_ahead(&mut self, sha: &[u8; 32], size: u64) -> io::Result<bool> {
        let Some(body) = self.ahead.as_ref().and_then(|a| a.take(sha)) else {
            return Ok(false);
        };
        if body.len() as u64 != size {
            return Ok(false);
        }
        self.out.write_all(&body)?;
        self.note(*sha, size);
        self.pos += size;
        Ok(true)
    }

    fn read_file(&mut self, path: &Path, sha: &[u8; 32], size: u64) -> Result<(), Error> {
        let walked = walked_entry(path)?;
        self.note(*sha, size);
        let mut counted = Counted {
            out: &mut self.out,
            n: 0,
            limit: size,
        };
        let hashed = crate::context::hash_file(path, &walked, &mut counted)?;
        let n = counted.n;
        self.pos += n;
        if n != size || &hashed.digest != sha {
            return Err(Error::Mismatch(format!(
                "{} changed after it was hashed",
                path.display()
            )));
        }
        Ok(())
    }

    fn read_in_context(
        &mut self,
        root: &crate::context::Root,
        rel: &Path,
        sha: &[u8; 32],
        size: u64,
    ) -> Result<(), Error> {
        let walked = walked_in_context(root, rel)?;
        self.note(*sha, size);
        let mut counted = Counted {
            out: &mut self.out,
            n: 0,
            limit: size,
        };
        let hashed = crate::context::hash_in(root, rel, &walked, &mut counted)?;
        let n = counted.n;
        self.pos += n;
        if n != size || &hashed.digest != sha {
            return Err(Error::Mismatch(format!(
                "{}/{} changed after it was hashed",
                root.path().display(),
                rel.display()
            )));
        }
        Ok(())
    }

    /// Flushes the tar; where its bodies are, and what was copied or read.
    pub fn finish(mut self) -> io::Result<(Bodies, Spliced)> {
        self.out.flush()?;
        Ok((self.bodies, self.stats))
    }
}

/// Writes `entries` through `s`: each run copied from the previous layer
/// ([`Splicer::copy_run`]), every other entry by `one` (the store's own
/// header and body writer). A run whose first or last path is not the
/// previous layer's entry there is refused: the caller's runs do not
/// describe this previous layer.
pub fn write_entries(
    s: &mut Splicer<'_>,
    entries: &[crate::ports::CopyEntry],
    runs: &[Run],
    one: &mut dyn FnMut(&mut Splicer<'_>, &crate::ports::CopyEntry) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut runs: Vec<Run> = runs.iter().copied().filter(|r| r.len > 0).collect();
    runs.sort_by_key(|r| r.new);
    // The context files this layer must read (not in the previous layer,
    // not held from the key's read), in the order they are written.
    let in_run = |i: usize| runs.iter().any(|r| i >= r.new && i < r.new + r.len);
    let mut want = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if in_run(i) {
            continue;
        }
        let item = match &e.kind {
            crate::ports::CopyKind::File(crate::ports::Content::Context { path, sha256 }) => {
                Some((AheadSource::Path(path.clone()), sha256))
            }
            crate::ports::CopyKind::File(crate::ports::Content::InContext {
                root,
                rel,
                sha256,
            }) => Some((AheadSource::InContext(root.clone(), rel.clone()), sha256)),
            _ => None,
        };
        if let Some((src, sha256)) = item
            && let Ok(sha) = sha_bytes(sha256)
            && s.prev.as_ref().and_then(|p| p.bodies.get(&sha)).is_none()
            && crate::held::find(&sha).is_none()
        {
            want.push((src, sha));
        }
    }
    if want.len() < AHEAD_FROM {
        return write_in_order(s, entries, &runs, one);
    }
    // Read ahead, many at once, while the entries are written in order.
    let ahead = std::sync::Arc::new(Ahead::new(want));
    s.ahead = Some(std::sync::Arc::clone(&ahead));
    let r = std::thread::scope(|sc| {
        let mut started = 0;
        for _ in 0..AHEAD_THREADS {
            let a = std::sync::Arc::clone(&ahead);
            // a helper the system refuses is one fewer reading ahead
            started += usize::from(
                std::thread::Builder::new()
                    .name("kiri-read-ahead".into())
                    .spawn_scoped(sc, move || a.work())
                    .is_ok(),
            );
        }
        if started == 0 {
            ahead.stop();
            s.ahead = None;
        }
        let r = write_in_order(s, entries, &runs, one);
        ahead.stop();
        r
    });
    s.ahead = None;
    crate::timing::count("layer-read-ahead", ahead.len() as u64);
    r
}

/// [`write_entries`]' loop, with the runs sorted.
fn write_in_order(
    s: &mut Splicer<'_>,
    entries: &[crate::ports::CopyEntry],
    runs: &[Run],
    one: &mut dyn FnMut(&mut Splicer<'_>, &crate::ports::CopyEntry) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut i = 0;
    let mut next = 0;
    while i < entries.len() {
        if let Some(r) = runs.get(next).filter(|r| r.new == i) {
            let prev = s.prev.as_ref().map(|p| &p.bodies.entries);
            let same = |n: usize, p: usize| {
                prev.and_then(|v| v.get(p)).is_some_and(|rec| {
                    entries
                        .get(n)
                        .is_some_and(|e| *rec.path == *e.path.as_bytes())
                })
            };
            if !same(r.new, r.prev) || !same(r.new + r.len - 1, r.prev + r.len - 1) {
                return Err(Error::Mismatch(
                    "a run that is not the previous layer's entries".into(),
                ));
            }
            s.copy_run(r.prev, r.len)?;
            i += r.len;
            next += 1;
            continue;
        }
        one(s, &entries[i])?;
        i += 1;
    }
    Ok(())
}

/// The fewest files to read before they are read ahead.
const AHEAD_FROM: usize = 16;

/// Files read at once ahead of the writer: enough to hide a slow file
/// system's round trips, as the key's reads do.
const AHEAD_THREADS: usize = crate::context::SLOW_THREADS;

/// How far ahead of the writer files are read: so many files of at most
/// [`crate::held::FILE_MAX`] each held at once.
const AHEAD_FILES: usize = 64;

/// Context files read ahead of a layer writer that takes them in order:
/// each file opened (never through a link at its end, never waiting on a
/// fifo), checked to be a regular file, read whole if it is at most
/// [`crate::held::FILE_MAX`], and kept only if its bytes have the sha256
/// the key was made of. Anything else is left for the writer to read
/// itself, which reports what is wrong.
enum AheadSource {
    Path(std::path::PathBuf),
    InContext(crate::context::Root, std::path::PathBuf),
}

pub(crate) struct Ahead {
    want: Vec<(AheadSource, [u8; 32])>,
    next: std::sync::atomic::AtomicUsize,
    state: std::sync::Mutex<AheadState>,
    cv: std::sync::Condvar,
}

struct AheadState {
    /// What was read for each wanted file: Some(None) when it is not to be
    /// taken from here.
    got: Vec<Option<Option<std::sync::Arc<[u8]>>>>,
    /// The writer's place in `want`.
    at: usize,
    stop: bool,
}

impl Ahead {
    fn new(want: Vec<(AheadSource, [u8; 32])>) -> Ahead {
        let n = want.len();
        Ahead {
            want,
            next: Default::default(),
            state: std::sync::Mutex::new(AheadState {
                got: vec![None; n],
                at: 0,
                stop: false,
            }),
            cv: std::sync::Condvar::new(),
        }
    }

    fn len(&self) -> usize {
        self.want.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AheadState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A reader: takes the next file, no further than [`AHEAD_FILES`]
    /// past the writer.
    fn work(&self) {
        loop {
            let i = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if i >= self.want.len() {
                return;
            }
            {
                let mut st = self.lock();
                while !st.stop && i >= st.at + AHEAD_FILES {
                    st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                if st.stop {
                    return;
                }
            }
            let (src, sha) = &self.want[i];
            let got = match src {
                AheadSource::Path(path) => read_whole(path),
                AheadSource::InContext(root, rel) => read_whole_in_context(root, rel),
            }
            .filter(|b| Sha256::digest(b).as_slice() == sha)
            .map(std::sync::Arc::from);
            self.lock().got[i] = Some(got);
            self.cv.notify_all();
        }
    }

    fn stop(&self) {
        self.lock().stop = true;
        self.cv.notify_all();
    }

    /// The bytes read for the writer's next wanted file, if it has this
    /// sha256 and they were read; waits for them.
    fn wait_next(&self, sha: &[u8; 32]) -> Option<(std::sync::MutexGuard<'_, AheadState>, usize)> {
        let mut st = self.lock();
        let at = st.at;
        if self.want.get(at).is_none_or(|(_, w)| w != sha) {
            return None;
        }
        while st.got[at].is_none() && !st.stop {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        Some((st, at))
    }

    /// [`Ahead::wait_next`]'s bytes, left in place.
    fn peek(&self, sha: &[u8; 32]) -> Option<std::sync::Arc<[u8]>> {
        let (st, at) = self.wait_next(sha)?;
        st.got[at].clone().flatten()
    }

    /// [`Ahead::wait_next`]'s bytes, taken: the writer moves on.
    fn take(&self, sha: &[u8; 32]) -> Option<std::sync::Arc<[u8]>> {
        let (mut st, at) = self.wait_next(sha)?;
        let b = st.got[at].take().flatten();
        st.at += 1;
        drop(st);
        self.cv.notify_all();
        b
    }
}

/// The file at `path` whole, if it is a regular file of at most
/// [`crate::held::FILE_MAX`] bytes: one open, one stat of the handle, as
/// few reads as the size allows.
fn read_whole(path: &Path) -> Option<Vec<u8>> {
    // As `hash_file` opens it: no link anywhere on the path, and no wait
    // on a fifo or device that took the file's place.
    let f = crate::context::open_real(path).ok()?;
    let r = crate::context::read_open(&f, crate::held::FILE_MAX + 1, None);
    let _p = crate::context::probe::call(crate::context::probe::Op::Close);
    drop(f);
    r.ok()?.1
}

fn read_whole_in_context(root: &crate::context::Root, rel: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt as _;
    root.read_regular(
        rel.as_os_str().as_bytes(),
        crate::held::FILE_MAX + 1,
        &mut |_| {},
    )
    .ok()?
    .1
}

/// Fills `buf` from `f` at `off`; short only at the file's end, which is
/// an error here (the record says the bytes are there).
fn read_full(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match f.read_at(&mut buf[got..], off + got as u64) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the previous layer is shorter than its record",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn sha_bytes(d: &Digest) -> Result<[u8; 32], Error> {
    let hex = d.hex();
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| Error::Refused(format!("not a sha256 digest: {d}")))?;
    }
    Ok(out)
}

#[allow(clippy::unnecessary_cast)]
fn walked_in_context(root: &crate::context::Root, rel: &Path) -> io::Result<crate::context::Entry> {
    use std::os::unix::ffi::OsStrExt as _;
    let st = root.lstat(rel.as_os_str().as_bytes())?;
    Ok(crate::context::Entry {
        path: Vec::new(),
        kind: crate::context::Kind::File,
        mode: (st.st_mode as u32) & 0o7777,
        uid: 0,
        gid: 0,
        size: st.st_size as u64,
        linkname: Vec::new(),
        mtime_ns: crate::context::time_ns(st.st_mtime, st.st_mtime_nsec),
        dev_major: 0,
        dev_minor: 0,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
        ctime_ns: crate::context::time_ns(st.st_ctime, st.st_ctime_nsec),
        raw_mode: st.st_mode as u32,
        xattrs: Vec::new(),
    })
}

/// The stat of a context file as the walk records it, for `hash_file`'s
/// check that the file it reads is this one.
fn walked_entry(path: &Path) -> io::Result<crate::context::Entry> {
    let m = {
        let _p = crate::context::probe::call(crate::context::probe::Op::Stat);
        std::fs::symlink_metadata(path)?
    };
    Ok(crate::context::Entry {
        path: Vec::new(),
        kind: crate::context::Kind::File,
        mode: m.mode() & 0o7777,
        uid: 0,
        gid: 0,
        size: m.size(),
        linkname: Vec::new(),
        mtime_ns: crate::context::time_ns(m.mtime(), m.mtime_nsec()),
        dev_major: 0,
        dev_minor: 0,
        dev: m.dev(),
        ino: m.ino(),
        nlink: m.nlink(),
        ctime_ns: crate::context::time_ns(m.ctime(), m.ctime_nsec()),
        raw_mode: m.mode(),
        xattrs: Vec::new(),
    })
}

/// Passes on at most `limit` bytes and counts them; more is an error, as
/// the header said the size already.
struct Counted<'a, W: Write> {
    out: &'a mut W,
    n: u64,
    limit: u64,
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.n + buf.len() as u64 > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the file grew after it was looked at",
            ));
        }
        let n = self.out.write(buf)?;
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_round_trip() {
        let mut b = Bodies::default();
        b.entries.push(EntryRec {
            path: b"a".to_vec().into(),
            kind: b'0',
            header: [3; 32],
            body: [1; 32],
            start: 0,
            body_at: 512,
            size: 3,
        });
        b.entries.push(EntryRec {
            path: b"b".to_vec().into(),
            kind: b'5',
            header: [4; 32],
            body: [0; 32],
            start: 1024,
            body_at: 0,
            size: 0,
        });
        b.end = 1536;
        let mut out = Vec::new();
        b.encode(&mut out);
        assert_eq!(Bodies::decode(&out), Some(b.clone()));
        assert_eq!(b.get(&[1; 32]), Some((512, 3)));
        assert_eq!(b.len(), 1);
        assert_eq!(Bodies::decode(&out[..out.len() - 1]), None);
    }
}
