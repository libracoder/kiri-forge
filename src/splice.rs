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

use crate::ports::{Digest, Error};
use crate::wire::{Reader, put};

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
        push_range(&mut d, new, i);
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
            put(out, &e.path);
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
        // Each entry takes at least 4 (path len) + 1 + 32 + 32 + 24 = 93
        // bytes, plus 8 at the end: bound the reserve by the input's length.
        let max_entries = r.0.len().checked_sub(8)? / 93;
        let cap = usize::try_from(n).ok().filter(|&n| n <= max_entries)?;
        let mut entries = Vec::with_capacity(cap.min(1 << 24));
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
    /// Of `read`, the files taken from those read ahead of the writer
    /// ([`write_entries`]).
    pub ahead: u64,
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

/// The most of the previous tar held at once to copy a run of entries
/// ([`Splicer::copy_run`]) or one body bigger than this: an entry of any
/// size is copied in pieces of at most this many bytes.
const CHUNK: usize = 4 << 20;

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
    /// taken from the previous layer always is, and the padding after a
    /// body must be zeros up to the next 512-byte block, as a writer pads
    /// it; a mismatch fails the
    /// layer (the caller then writes it whole), and so does a record
    /// whose offsets do not fit together or point past the tar's end.
    ///
    /// The run is read in pieces of at most [`CHUNK`] bytes, each read
    /// once, whatever the size of its entries: an entry's sha256s are
    /// taken across the pieces that hold it and checked where it ends.
    /// Bytes of an entry still being checked may already be written; a
    /// mismatch fails the layer all the same.
    pub fn copy_run(&mut self, prev: usize, len: usize) -> Result<(), Error> {
        let Some(p) = &self.prev else { return Err(Error::Mismatch("no previous layer to copy a run from".into())) };
        let stop = prev.checked_add(len).ok_or_else(|| Error::Mismatch("a run past the previous layer's entries".into()))?;
        let recs = p.bodies.entries.get(prev..stop).ok_or_else(|| Error::Mismatch("a run past the previous layer's entries".into()))?;
        let Some(first) = recs.first() else { return Ok(()) };
        let end_of = |k: usize| p.bodies.entries.get(k + 1).map_or(p.bodies.end, |n| n.start);
        // Each entry is a tar's: a header of whole blocks, then its body,
        // then exactly the padding to the next block, and the next entry
        // (or the end blocks) right after. So the run's entries follow one
        // another, every offset is at least the run's start, nothing below
        // is read or written out of place, and the padding, which no
        // sha256 covers, is the length a writer gives it.
        for (k, r) in (prev..stop).zip(recs) {
            let e = end_of(k);
            let fits = if r.has_body() {
                let pad = (512 - r.size % 512) % 512;
                r.start < r.body_at && (r.body_at - r.start) % 512 == 0 && r.body_at.checked_add(r.size).and_then(|b| b.checked_add(pad)) == Some(e)
            } else {
                r.start < e && (e - r.start) % 512 == 0
            };
            if !fits {
                return Err(Error::Mismatch(format!("the previous layer's record of {} does not fit together", String::from_utf8_lossy(&r.path))));
            }
        }
        let (lo, hi) = (first.start, end_of(stop - 1));
        let tar = p.tar;
        // Inside the tar, checked before anything is read or written: a
        // short tar would fail only after its first pieces were copied,
        // and an offset past i64::MAX is a read the system refuses (an
        // I/O error, where this is a mismatch).
        if hi > tar.metadata()?.len() {
            return Err(Error::Mismatch("the previous layer is shorter than its record".into()));
        }
        let base = self.pos;
        // Where the run ends in the new tar: every offset of it, and the
        // position after each piece, is at most this.
        base.checked_add(hi - lo).ok_or_else(|| Error::Mismatch("a run past the largest offset".into()))?;
        let mv = |x: u64| base + (x - lo);
        let mut out = Vec::with_capacity(len);
        let mut buf = std::mem::take(&mut self.window);
        // The window no longer holds what window_at says, however this
        // ends.
        self.window_at = 0;
        let (mut head, mut body, mut zeros) = (Sha256::new(), Sha256::new(), true);
        let mut k = prev;
        let mut at = lo;
        loop {
            let n = usize::try_from((hi - at).min(CHUNK as u64)).unwrap_or(CHUNK);
            sized(&mut buf, n);
            read_full(tar, &mut buf, at).map_err(short_is_mismatch)?;
            let to = at + n as u64;
            // Each entry's header, body and padding as far as this piece
            // holds them; an entry that ends in it is checked.
            while k < stop {
                let r = &p.bodies.entries[k];
                let e = end_of(k);
                let hend = if r.has_body() { r.body_at } else { e };
                head.update(part(&buf, at, r.start, hend));
                if r.has_body() {
                    body.update(part(&buf, at, r.body_at, r.body_at + r.size));
                    zeros &= part(&buf, at, r.body_at + r.size, e).iter().all(|&b| b == 0);
                }
                if e > to {
                    break;
                }
                let same = head.finalize_reset().as_slice() == r.header && (!r.has_body() || body.finalize_reset().as_slice() == r.body) && std::mem::replace(&mut zeros, true);
                if !same {
                    return Err(Error::Mismatch(format!("the previous layer's bytes for {} are not the ones recorded", String::from_utf8_lossy(&r.path))));
                }
                out.push(EntryRec { start: mv(r.start), body_at: if r.has_body() { mv(r.body_at) } else { 0 }, ..r.clone() });
                k += 1;
            }
            self.out.write_all(&buf)?;
            self.pos += n as u64;
            at = to;
            if at >= hi {
                break;
            }
        }
        // The last piece ends where the last entry does.
        debug_assert_eq!(k, stop);
        self.window = buf;
        self.window.clear();
        crate::timing::count("layer-runs", 1);
        self.stats.carried += len as u64;
        self.bodies.entries.extend(out);
        Ok(())
    }

    /// The size of the body with this sha256 in the previous layer, or of
    /// the bytes the key's read kept ([`crate::held`]), for a header
    /// written before its body: such a body is taken from there by its
    /// sha256 and its length checked, so the file itself need not be
    /// looked at.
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
    /// content the key was made of is `sha`: copied from the previous
    /// layer, from the bytes the key's read kept, or from those read
    /// ahead, else written by `read`. The stats are the same whichever it
    /// came from.
    fn body(
        &mut self,
        sha: &[u8; 32],
        size: u64,
        read: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.copy_previous(sha, size)? {
            self.stats.reused += 1;
        } else if self.copy_held(sha, size)? {
            self.stats.held += 1;
        } else if self.copy_ahead(sha, size)? {
            self.stats.read += 1;
            self.stats.ahead += 1;
        } else {
            read(self)?;
            self.stats.read += 1;
        }
        self.stats.bytes += size;
        Ok(())
    }

    /// The body of a context file whose header said `size` and whose
    /// content the key was made of is `sha256`.
    pub fn context_body(&mut self, path: &Path, sha256: &Digest, size: u64) -> Result<(), Error> {
        let sha = sha_bytes(sha256)?;
        self.body(&sha, size, |s| s.read_file(path, &sha, size))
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
        self.body(&sha, size, |s| s.read_in_context(root, rel, &sha, size))
    }

    /// Copies the body from the previous layer if it has these bytes;
    /// false if it has not (or what it has is not them: then the file is
    /// read instead). A body bigger than [`CHUNK`] is checked as it is
    /// written, so bytes that are not these fail the layer with a
    /// mismatch (the caller then writes it without the previous layer).
    fn copy_previous(&mut self, sha: &[u8; 32], size: u64) -> Result<bool, Error> {
        let Some(prev) = &self.prev else { return Ok(false) };
        let Some((off, n)) = prev.bodies.get(sha) else { return Ok(false) };
        if n != size {
            return Ok(false);
        }
        let Some(end) = off.checked_add(size) else { return Ok(false) };
        if size > CHUNK as u64 {
            // Too big to hold: copied in pieces in one pass, each hashed
            // as it is written. Bytes that are not these are found only
            // after some are written, so they fail the layer. A body past
            // the tar's end is found first, and the file is read instead.
            let tar = prev.tar;
            if !tar.metadata().is_ok_and(|m| end <= m.len()) {
                return Ok(false);
            }
            self.window.clear();
            self.window_at = 0;
            let mut h = Sha256::new();
            let out = &mut self.out;
            let copied = in_pieces(tar, &mut self.window, off, size, |b| {
                h.update(b);
                out.write_all(b)
            });
            self.window.clear();
            copied?;
            if h.finalize().as_slice() != sha {
                return Err(Error::Mismatch("the previous layer's bytes for a body are not the ones recorded".into()));
            }
            self.note(*sha, size);
            self.pos += size;
            return Ok(true);
        }
        let len = size as usize;
        let held = off >= self.window_at && end <= self.window_at.saturating_add(self.window.len() as u64);
        if !held {
            sized(&mut self.window, len.max(WINDOW));
            let mut got = 0;
            while got < self.window.len() {
                let Some(pos) = off.checked_add(got as u64) else { break };
                match prev.tar.read_at(&mut self.window[got..], pos) {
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
    /// these: they are under the sha256 the key was made of, so only
    /// their length is checked, as for a body read ahead (a debug build
    /// rehashes them).
    fn copy_held(&mut self, sha: &[u8; 32], size: u64) -> io::Result<bool> {
        let Some(body) = crate::held::find(sha) else {
            return Ok(false);
        };
        if body.len() as u64 != size {
            return Ok(false);
        }
        // The read hashed these bytes under this key, so rehashing in
        // release would cost what holding them saved; debug builds and
        // tests pay it to catch a body filed under the wrong key.
        debug_assert_eq!(
            Sha256::digest(&body).as_slice(),
            sha,
            "the held body is not the one under its key"
        );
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
        self.read_hashed(sha, size, path.display(), |counted| {
            crate::context::hash_file(path, &walked, counted)
        })
    }

    fn read_in_context(
        &mut self,
        root: &crate::context::Root,
        rel: &Path,
        sha: &[u8; 32],
        size: u64,
    ) -> Result<(), Error> {
        let walked = walked_in_context(root, rel)?;
        self.read_hashed(
            sha,
            size,
            format_args!("{}/{}", root.path().display(), rel.display()),
            |counted| crate::context::hash_in(root, rel, &walked, counted),
        )
    }

    /// Reads the body of `sha` through `hash`, counting it, and refuses it
    /// unless it is exactly `size` bytes with that sha256: a file that
    /// changed after it was hashed.
    fn read_hashed(
        &mut self,
        sha: &[u8; 32],
        size: u64,
        what: impl std::fmt::Display,
        hash: impl FnOnce(&mut dyn Write) -> io::Result<crate::context::Hashed>,
    ) -> Result<(), Error> {
        self.note(*sha, size);
        let mut counted = Counted {
            out: &mut self.out,
            n: 0,
            limit: size,
        };
        let hashed = hash(&mut counted)?;
        let n = counted.n;
        self.pos += n;
        if n != size || &hashed.digest != sha {
            return Err(Error::Mismatch(format!(
                "{what} changed after it was hashed"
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
    // One pass over the sorted runs, as over the entries: a run that ends
    // before an entry ends before every later one.
    let mut next_run = 0;
    /// What is to be read ahead, borrowed from the entries: the sources are
    /// made only when read-ahead actually starts.
    enum WantRef<'a> {
        Path(&'a Path),
        InContext(&'a crate::context::Root, &'a Path),
    }
    let mut want: Vec<(WantRef<'_>, [u8; 32])> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        while runs
            .get(next_run)
            .is_some_and(|r| r.new.saturating_add(r.len) <= i)
        {
            next_run += 1;
        }
        if runs.get(next_run).is_some_and(|r| r.new <= i) {
            continue;
        }
        let item = match &e.kind {
            crate::ports::CopyKind::File(crate::ports::Content::Context { path, sha256 }) => {
                Some((WantRef::Path(path), sha256))
            }
            crate::ports::CopyKind::File(crate::ports::Content::InContext {
                root,
                rel,
                sha256,
            }) => Some((WantRef::InContext(root, rel), sha256)),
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
    let want: Vec<(AheadSource, [u8; 32])> = want
        .into_iter()
        .map(|(src, sha)| {
            let src = match src {
                WantRef::Path(p) => AheadSource::Path(p.to_owned()),
                WantRef::InContext(root, rel) => {
                    AheadSource::InContext(root.clone(), rel.to_owned())
                }
            };
            (src, sha)
        })
        .collect();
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
            let last = r
                .len
                .checked_sub(1)
                .and_then(|k| Some((r.new.checked_add(k)?, r.prev.checked_add(k)?)));
            if !same(r.new, r.prev) || !last.is_some_and(|(n, p)| same(n, p)) {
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

/// Passes `[off, off + n)` of `f` to `each` in pieces of at most
/// [`CHUNK`] bytes, read into `buf`; the caller has checked that
/// `off + n` does not overflow. A piece that cannot be read is a
/// mismatch: the previous layer is not what its record says. What `each`
/// fails with is passed on as it is.
fn in_pieces(f: &File, buf: &mut Vec<u8>, off: u64, n: u64, mut each: impl FnMut(&[u8]) -> io::Result<()>) -> Result<(), Error> {
    let mut done = 0;
    while done < n {
        let k = usize::try_from((n - done).min(CHUNK as u64)).unwrap_or(CHUNK);
        sized(buf, k);
        read_full(f, buf, off + done).map_err(|e| Error::Mismatch(format!("the previous layer cannot be read: {e}")))?;
        each(buf)?;
        done += k as u64;
    }
    Ok(())
}

/// `buf` made `n` bytes long for the caller to fill whole (what it held
/// is not kept). Storage that must grow is a fresh allocation, not a copy
/// of bytes no one reads, at least doubled so that a run of growing reads
/// allocates a few times only, and never past [`CHUNK`] unless `n` is:
/// what the splicer holds of the previous tar stays within a piece.
fn sized(buf: &mut Vec<u8>, n: usize) {
    if n > buf.capacity() {
        *buf = Vec::with_capacity(n.max(buf.capacity().saturating_mul(2).min(CHUNK)));
    }
    buf.resize(n, 0);
}

/// A previous layer shorter than its record is a mismatch (the caller
/// writes the layer whole); other read errors are what they are.
fn short_is_mismatch(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::UnexpectedEof { Error::Mismatch(e.to_string()) } else { e.into() }
}

/// The bytes `[lo, hi)` of a tar as far as `piece`, which holds the
/// tar's bytes from `at`, has them (none when they are all outside it).
fn part(piece: &[u8], at: u64, lo: u64, hi: u64) -> &[u8] {
    let end = at + piece.len() as u64;
    let (lo, hi) = (lo.clamp(at, end), hi.clamp(at, end));
    if lo >= hi { &[] } else { &piece[(lo - at) as usize..(hi - at) as usize] }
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

    /// Runs `f` on a thread of its own and fails the test when it has not
    /// finished within `secs`: a copy that loops fails, never hangs.
    fn within(secs: u64, f: impl FnOnce() + Send + 'static) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
            Ok(()) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("did not finish within {secs} s"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("failed (its panic is above)"),
        }
    }

    /// `n` bytes made from `seed`.
    fn bytes(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// A header of `blocks` 512-byte blocks for `name` (the typeflag in
    /// the last one, as in a tar): the splicer only hashes it.
    fn head(name: &str, blocks: usize) -> Vec<u8> {
        let mut h = vec![0u8; 512 * blocks];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[512 * (blocks - 1) + 156] = b'0';
        h
    }

    /// A tar written through a splicer: each entry a header of so many
    /// blocks, its body and padding. Its bytes and record.
    fn tar_of(entries: &[(String, usize, Vec<u8>)]) -> (Vec<u8>, Bodies) {
        let mut tar = Vec::new();
        let mut s = Splicer::new(&mut tar, None);
        for (name, blocks, body) in entries {
            s.header(name.as_bytes(), &head(name, *blocks)).unwrap();
            s.inline_body(body).unwrap();
            s.raw(&[0u8; 512][..(512 - body.len() % 512) % 512]).unwrap();
        }
        s.end(&[0; 1024]).unwrap();
        let (bodies, _) = s.finish().unwrap();
        (tar, bodies)
    }

    /// `bytes` as an open file (already unlinked).
    fn file_of(bytes: &[u8], tag: &str) -> File {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("kiri-splice-{tag}-{}-{n}", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        let f = File::open(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        f
    }

    #[test]
    fn a_big_body_from_the_previous_layer_is_held_a_piece_at_a_time() {
        within(120, || {
            let big = bytes(3 * CHUNK + 777, 1);
            let (tar, bodies) = tar_of(&[("a".into(), 1, b"small".to_vec()), ("big".into(), 1, big.clone())]);
            let f = file_of(&tar, "big-body");
            let mut out = Vec::new();
            let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &bodies }));
            s.header(b"big", &head("big", 1)).unwrap();
            s.context_body(Path::new("/nowhere"), &Digest::of(&big), big.len() as u64).unwrap();
            assert!(s.window.capacity() <= CHUNK, "{} bytes held", s.window.capacity());
            let (_, st) = s.finish().unwrap();
            assert_eq!((st.reused, st.read), (1, 0));
            assert!(out[512..] == big[..]);
        });
    }

    /// Entries around the piece's size, with headers of one to four
    /// blocks, among small ones and empty ones.
    fn around_the_piece() -> Vec<(String, usize, Vec<u8>)> {
        let sizes = [10, CHUNK - 1, 0, CHUNK, 700, CHUNK + 1, CHUNK - 512, 5, CHUNK - 1024, 2 * CHUNK, 3 * CHUNK + 333, 1, 513];
        sizes.iter().enumerate().map(|(i, &n)| (format!("e{i}"), 1 + i % 4, bytes(n, i as u64 + 10))).collect()
    }

    #[test]
    fn a_run_from_any_entry_is_its_bytes_held_a_piece_at_a_time() {
        within(300, || {
            let entries = around_the_piece();
            let (tar, bodies) = tar_of(&entries);
            let f = file_of(&tar, "runs");
            let n = entries.len();
            // From each entry to the end, and the whole tar after bytes
            // of the new layer's own: the pieces fall elsewhere each time.
            for (from, before) in [(0, 0), (0, 512), (1, 0), (2, 1024), (3, 0), (5, 0), (6, 0), (7, 512), (9, 0), (10, 0), (12, 0)] {
                let mut out = Vec::new();
                let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &bodies }));
                s.raw(&vec![0u8; before]).unwrap();
                s.copy_run(from, n - from).unwrap();
                assert!(s.window.capacity() <= CHUNK, "{} bytes held", s.window.capacity());
                s.end(&[0; 1024]).unwrap();
                let (got, st) = s.finish().unwrap();
                assert_eq!(st.carried, (n - from) as u64);
                let lo = bodies.entries[from].start as usize;
                assert!(out[before..] == tar[lo..], "the run from entry {from} is not the tar's bytes");
                for (g, w) in got.entries.iter().zip(&bodies.entries[from..]) {
                    let mv = |x: u64| x - lo as u64 + before as u64;
                    assert_eq!((g.start, g.body_at, g.size, g.header, g.body), (mv(w.start), mv(w.body_at), w.size, w.header, w.body));
                }
                assert_eq!(got.entries.len(), n - from);
            }
        });
    }

    #[test]
    fn an_empty_run_writes_nothing() {
        within(60, || {
            let (tar, bodies) = tar_of(&[("a".into(), 1, b"x".to_vec()), ("b".into(), 1, b"y".to_vec())]);
            let f = file_of(&tar, "empty-run");
            let mut out = Vec::new();
            let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &bodies }));
            for prev in 0..=2 {
                s.copy_run(prev, 0).unwrap();
            }
            assert!(s.copy_run(3, 0).is_err(), "past the entries");
            let (got, st) = s.finish().unwrap();
            assert_eq!((out.len(), got.entries.len(), st.carried), (0, 0, 0));
        });
    }

    #[test]
    fn a_record_that_does_not_fit_together_fails_the_run() {
        within(60, || {
            let (tar, bodies) = tar_of(&[("a".into(), 1, bytes(1000, 1)), ("b".into(), 2, bytes(CHUNK + 1, 2)), ("c".into(), 1, bytes(3, 3))]);
            let f = file_of(&tar, "bad-record");
            let bad: [&dyn Fn(&mut Bodies); 7] = [
                // a body past its entry's end, or before its header
                &|b| b.entries[1].size += 512,
                &|b| b.entries[1].body_at = b.entries[1].start - 1,
                &|b| b.entries[1].size = u64::MAX,
                &|b| b.entries[1].body_at = u64::MAX - 1,
                // entries out of order, or past the end blocks
                &|b| b.entries[2].start = b.entries[1].start - 512,
                &|b| b.end = b.entries[2].start - 1,
                // a tar shorter than its record
                &|b| {
                    b.end += 1 << 30;
                },
            ];
            for (i, spoil) in bad.iter().enumerate() {
                let mut b = bodies.clone();
                spoil(&mut b);
                let mut out = Vec::new();
                let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &b }));
                let r = s.copy_run(0, 3);
                assert!(matches!(r, Err(Error::Mismatch(_))), "record {i}: {r:?}");
            }
            let mut out = Vec::new();
            let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &bodies }));
            assert!(matches!(s.copy_run(1, usize::MAX), Err(Error::Mismatch(_))));
            assert!(matches!(s.copy_run(usize::MAX, 2), Err(Error::Mismatch(_))));
            s.copy_run(0, 3).unwrap();
        });
    }

    #[test]
    fn a_record_whose_padding_is_not_the_tars_fails_the_run() {
        within(60, || {
            // A folder (no body), then files whose bodies need 24, 511 and
            // 509 bytes of padding.
            let mut tar = Vec::new();
            let mut s = Splicer::new(&mut tar, None);
            let mut h = head("d/", 1);
            h[156] = b'5';
            s.header(b"d/", &h).unwrap();
            for (name, n) in [("a", 1000), ("b", CHUNK + 1), ("c", 3)] {
                s.header(name.as_bytes(), &head(name, 1)).unwrap();
                s.inline_body(&bytes(n, n as u64)).unwrap();
                s.raw(&[0u8; 512][..(512 - n % 512) % 512]).unwrap();
            }
            s.end(&[0; 1024]).unwrap();
            let (bodies, _) = s.finish().unwrap();
            let f = file_of(&tar, "bad-padding");
            // Each a run whose last padding is longer or shorter than the
            // tar's: the bytes around it are zeros, so only its length
            // tells. The last two end the run before an entry of the
            // previous layer.
            type Spoil = dyn Fn(&mut Bodies);
            let bad: [(&Spoil, usize); 6] = [
                (&|b| b.end -= 1, 4),
                (&|b| b.end -= 509, 4),
                (&|b| b.end += 512, 4),
                (&|b| b.end += 1024, 4),
                (&|b| b.entries[3].start -= 1, 3),
                (&|b| b.entries[1].start += 512, 1),
            ];
            for (i, (spoil, len)) in bad.iter().enumerate() {
                let mut b = bodies.clone();
                spoil(&mut b);
                let mut out = Vec::new();
                let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &b }));
                let r = s.copy_run(0, *len);
                assert!(matches!(r, Err(Error::Mismatch(_))), "record {i}: {r:?}");
            }
            let mut out = Vec::new();
            let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &bodies }));
            s.copy_run(0, 4).unwrap();
            s.end(&[0; 1024]).unwrap();
            s.finish().unwrap();
            assert!(out == tar);
        });
    }

    #[test]
    fn a_record_past_the_tars_end_fails_before_anything_is_written() {
        within(60, || {
            let (tar, bodies) = tar_of(&[("a".into(), 1, bytes(1000, 1)), ("b".into(), 2, bytes(CHUNK + 1, 2)), ("c".into(), 1, bytes(3, 3))]);
            // The record of a longer tar than the file: the first piece is
            // there, the rest is not.
            let short = file_of(&tar[..CHUNK + 100], "short");
            // Offsets the system refuses to read at (past i64::MAX), laid
            // out as a tar's.
            let mut far = bodies.clone();
            for e in &mut far.entries {
                e.start += 1 << 63;
                e.body_at += 1 << 63;
            }
            far.end += 1 << 63;
            let whole = file_of(&tar, "whole");
            for (what, f, b) in [("a short tar", &short, &bodies), ("offsets past i64::MAX", &whole, &far)] {
                let mut out = Vec::new();
                let mut s = Splicer::new(&mut out, Some(Previous { tar: f, bodies: b }));
                let r = s.copy_run(0, 3);
                assert!(matches!(r, Err(Error::Mismatch(_))), "{what}: {r:?}");
                drop(s);
                assert!(out.is_empty(), "{what}: {} bytes written", out.len());
            }
        });
    }

    #[test]
    fn a_run_that_would_pass_the_largest_offset_fails() {
        within(60, || {
            let (tar, bodies) = tar_of(&[("a".into(), 1, bytes(1000, 1)), ("b".into(), 1, bytes(3, 2))]);
            let f = file_of(&tar, "largest");
            let run = bodies.end - bodies.entries[0].start;
            let mut out = Vec::new();
            let mut s = Splicer::new(&mut out, Some(Previous { tar: &f, bodies: &bodies }));
            // Every entry's new offsets fit; the run's end does not.
            s.pos = u64::MAX - run + 1;
            let r = s.copy_run(0, 2);
            assert!(matches!(r, Err(Error::Mismatch(_))), "{r:?}");
            assert_eq!(s.pos, u64::MAX - run + 1);
            drop(s);
            assert!(out.is_empty(), "{} bytes written", out.len());
        });
    }

    #[test]
    fn a_buffer_grows_by_doubling_but_never_past_a_piece() {
        let mut v = Vec::new();
        sized(&mut v, 1000);
        v.clear();
        sized(&mut v, 1500);
        assert_eq!(v.len(), 1500);
        assert!(v.capacity() >= 2000, "grown to {} for 1500 after 1000: not doubled", v.capacity());
        for n in [10, WINDOW, 3 << 20, CHUNK - 1, 5, CHUNK] {
            sized(&mut v, n);
            assert_eq!(v.len(), n);
            assert!(v.capacity() <= CHUNK, "{} bytes held for {n}", v.capacity());
        }
    }

    #[test]
    fn in_context_entries_between_runs_are_counted_as_read_ahead() {
        let dir = std::env::temp_dir().join(format!("kiri-splice-inctx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first_files: Vec<(String, usize, Vec<u8>)> = (0..40)
            .map(|i| (format!("f{i:02}.txt"), 1, format!("before {i}\n").into_bytes()))
            .collect();
        let (prev_tar, prev_bodies) = tar_of(&first_files);
        let prev_file = file_of(&prev_tar, "in-context-ahead");
        let mut entries = Vec::new();
        let mut runs = Vec::new();
        let root = crate::context::Root::open(&dir, None, &[]).unwrap();
        for (i, (name, _, before)) in first_files.iter().enumerate() {
            let data = if i % 2 == 0 { format!("after {i}, edited\n").into_bytes() } else { before.clone() };
            std::fs::write(dir.join(name), &data).unwrap();
            if i % 2 == 1 {
                runs.push(Run { new: i, prev: i, len: 1 });
            }
            entries.push(crate::ports::CopyEntry {
                path: name.clone(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                kind: crate::ports::CopyKind::File(crate::ports::Content::InContext {
                    root: root.clone(),
                    rel: name.into(),
                    sha256: Digest::of(&data),
                }),
                xattrs: Vec::new(),
            });
        }
        let write_one = |out: &mut Splicer<'_>, e: &crate::ports::CopyEntry| -> Result<(), Error> {
            let crate::ports::CopyKind::File(crate::ports::Content::InContext { root, rel, sha256 }) = &e.kind else {
                unreachable!();
            };
            let size = out.known_size(sha256).unwrap();
            out.header(e.path.as_bytes(), &head(&e.path, 1))?;
            out.in_context_body(root, rel, sha256, size)?;
            out.raw(&[0u8; 512][..((512 - size % 512) % 512) as usize])?;
            Ok(())
        };
        let mut spliced = Vec::new();
        let mut s = Splicer::new(&mut spliced, Some(Previous { tar: &prev_file, bodies: &prev_bodies }));
        write_entries(&mut s, &entries, &runs, &mut |out, e| write_one(out, e)).unwrap();
        s.end(&[0; 1024]).unwrap();
        let (got_bodies, st) = s.finish().unwrap();

        let mut full = Vec::new();
        let mut fs = Splicer::new(&mut full, None);
        write_entries(&mut fs, &entries, &[], &mut |out, e| write_one(out, e)).unwrap();
        fs.end(&[0; 1024]).unwrap();
        let (full_bodies, _) = fs.finish().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((st.read, st.ahead, st.carried), (20, 20, 20), "{st:?}");
        assert_eq!(spliced, full);
        assert_eq!(got_bodies, full_bodies);
    }

    /// `copy_held` takes a body from the context view's held bytes by its
    /// sha256, checking its length and (in debug builds) its hash; a missing
    /// key or a different length must leave the layer untouched.
    #[test]
    fn copy_held_takes_the_held_body_by_its_sha256() {
        let held = crate::held::Held::new();
        let body = b"the bytes the context read hashed".to_vec();
        let sha: [u8; 32] = Sha256::digest(&body).into();
        held.offer(sha, body.clone());
        let mut out = Vec::new();
        let mut s = Splicer::new(&mut out, None);
        assert!(s.copy_held(&sha, body.len() as u64).unwrap());
        s.finish().unwrap();
        assert_eq!(out, body);

        let mut out = Vec::new();
        let mut s = Splicer::new(&mut out, None);
        assert!(!s.copy_held(&sha, body.len() as u64 + 1).unwrap(), "a different length is not this body");
        assert!(!s.copy_held(&[0xab; 32], body.len() as u64).unwrap(), "no body under this key");
        s.finish().unwrap();
        assert!(out.is_empty(), "refused bodies must not be written");
    }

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

    #[test]
    fn bodies_decode_rejects_short_input_claiming_millions_of_entries() {
        for claimed in [1u64, 1 << 24, u64::MAX] {
            let mut crafted = Vec::with_capacity(52);
            crafted.extend_from_slice(&claimed.to_le_bytes());
            crafted.resize(52, 0);
            assert_eq!(Bodies::decode(&crafted), None, "claimed {claimed}");
        }
        assert_eq!(Bodies::decode(&0u64.to_le_bytes()), None, "missing end offset");

        let mut sink = Vec::new();
        let mut s = Splicer::new(&mut sink, None);
        let entries = [crate::ports::CopyEntry {
            path: "a".into(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            kind: crate::ports::CopyKind::Dir,
        }];
        let bad = [Run { prev: usize::MAX, new: 0, len: 2 }];
        let err = write_entries(&mut s, &entries, &bad, &mut |_, _| Ok(())).unwrap_err();
        assert!(matches!(err, Error::Mismatch(_)), "{err:?}");
    }

    /// How long finding a held body takes for 10k files of 64 KiB whose
    /// bytes the key's read kept: a first build's COPY of a big context.
    /// Ignored: it is a benchmark, run by hand with
    /// `cargo test --profile fast -p kiri-forge --lib -- --ignored --nocapture bench_held`.
    #[test]
    #[ignore]
    fn bench_held_find() {
        use std::time::Instant;
        const FILES: usize = 10_000;
        const SIZE: usize = 64 << 10;
        // How many builds are live at once (each its own store), as a
        // build server has: HELD_BUILDS=8.
        let builds: usize = std::env::var("HELD_BUILDS").ok().and_then(|v| v.parse().ok()).filter(|&n| n > 0 && FILES.is_multiple_of(n)).unwrap_or(1);
        let each = FILES / builds;
        let stores: Vec<_> = (0..builds).map(|_| crate::held::Held::new()).collect();
        let mut shas = Vec::new();
        for (k, h) in stores.iter().enumerate() {
            shas.extend(h.fill_for_bench(k * each, each, SIZE));
        }
        let mut rounds = Vec::new();
        for _ in 0..10 {
            let t = Instant::now();
            for _ in 0..10 {
                for sha in &shas {
                    assert!(crate::held::find(sha).is_some());
                }
            }
            rounds.push(t.elapsed());
        }
        rounds.sort();
        eprintln!("{FILES} held bodies of {SIZE} B in {builds} live builds: find {:?} per {} calls", rounds[5], FILES * 10);
    }

    #[test]
    #[ignore]
    fn bench_held_copy() {
        use std::time::Instant;
        const FILES: usize = 10_000;
        const SIZE: usize = 64 << 10;
        let held = crate::held::Held::new();
        let shas = held.fill_for_bench(0, FILES, SIZE);
        let mut rounds = Vec::new();
        for _ in 0..3 {
            let mut out = io::sink();
            let mut s = Splicer::new(&mut out, None);
            let t = Instant::now();
            for sha in &shas {
                assert!(s.copy_held(sha, SIZE as u64).unwrap());
            }
            rounds.push(t.elapsed());
            s.finish().unwrap();
        }
        rounds.sort();
        eprintln!("{FILES} held bodies of {SIZE} B: copy_held {:?}", rounds[1]);
    }
}
