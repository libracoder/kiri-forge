//! The bytes of small context files, kept from the read that made their key
//! for the layer writer, so a first build reads each file once.
//!
//! The key of a COPY from the context reads every file it covers (as the
//! build's caller, beneath the context's handle) and hashes its bytes. The
//! layer writer then needs the same bytes. On a fast disk reading them again
//! costs little; on a file system where every call is a round trip (a
//! Windows drive in WSL) the second open, stat and read of every file was
//! most of a first build. So the key's read keeps the bytes of each file of
//! at most [`FILE_MAX`], by their sha256, within [`TOTAL_MAX`] for the whole
//! process; the writer ([`crate::splice::Splicer`]) takes a body from here
//! when its sha256 is the one the key was made of (the bytes are under that
//! sha256, as bytes read ahead are), and opens the file only when the bytes
//! are not held.
//!
//! A store of held bytes ([`Held`]) belongs to one build's context view and
//! goes with it; the writer, which is given only paths and sha256s through
//! the store port, finds every live one through [`find`]. Bytes with the
//! same sha256 are the same bytes, whichever build read them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The largest file whose bytes are kept.
pub const FILE_MAX: usize = 1 << 20;

/// The most bytes kept at once by every build of the process together.
pub const TOTAL_MAX: usize = 256 << 20;

static USED: AtomicUsize = AtomicUsize::new(0);
static LIVE: Mutex<Vec<Weak<Held>>> = Mutex::new(Vec::new());

/// The bytes kept for one build.
#[derive(Default)]
pub struct Held {
    map: Mutex<HashMap<[u8; 32], Arc<[u8]>>>,
    used: AtomicUsize,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held").field("bytes", &self.used.load(Ordering::Relaxed)).finish()
    }
}

impl Held {
    /// A new store, found by [`find`] while it lives.
    pub fn new() -> Arc<Held> {
        let h = Arc::new(Held::default());
        let mut live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|w| w.strong_count() > 0);
        live.push(Arc::downgrade(&h));
        h
    }

    /// Whether `len` bytes would be kept now (the caller then reads the
    /// file into memory whole, else it streams it).
    pub fn would_keep(&self, len: u64) -> bool {
        len <= FILE_MAX as u64 && USED.load(Ordering::Relaxed) + len as usize <= TOTAL_MAX
    }

    /// Keeps `bytes`, whose sha256 is `sha`, if they fit.
    pub fn offer(&self, sha: [u8; 32], bytes: Vec<u8>) {
        let len = bytes.len();
        if len > FILE_MAX {
            return;
        }
        if USED.fetch_add(len, Ordering::Relaxed) + len > TOTAL_MAX {
            USED.fetch_sub(len, Ordering::Relaxed);
            return;
        }
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&sha) {
            drop(map);
            USED.fetch_sub(len, Ordering::Relaxed);
            return;
        }
        map.insert(sha, bytes.into());
        self.used.fetch_add(len, Ordering::Relaxed);
    }

    fn get(&self, sha: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).get(sha).cloned()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        USED.fetch_sub(*self.used.get_mut(), Ordering::Relaxed);
    }
}

/// The bytes whose sha256 is `sha`, if a live build holds them.
pub fn find(sha: &[u8; 32]) -> Option<Arc<[u8]>> {
    let live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    live.iter().find_map(|w| w.upgrade().and_then(|h| h.get(sha)))
}

/// The bytes held by every live build, for tests.
pub fn held_bytes() -> usize {
    USED.load(Ordering::Relaxed)
}

#[cfg(test)]
impl Held {
    /// Fills this store with `n` bodies of `len` bytes for the indexes
    /// `first..first + n`, each different, past the process-wide cap
    /// [`offer`](Held::offer) keeps (a benchmark is not about it), and
    /// gives their sha256s.
    pub fn fill_for_bench(&self, first: usize, n: usize, len: usize) -> Vec<[u8; 32]> {
        use sha2::{Digest as _, Sha256};
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        (first..first + n)
            .map(|i| {
                let mut body = vec![0x5a; len];
                body[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let sha: [u8; 32] = Sha256::digest(&body).into();
                map.insert(sha, body.into());
                sha
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    #[test]
    fn find_gives_a_held_body_by_its_sha256_while_its_build_lives() {
        let body = b"the bytes of a held body, kept from the read that made its key".to_vec();
        let sha: [u8; 32] = Sha256::digest(&body).into();
        let h = Held::new();
        h.offer(sha, body.clone());
        assert_eq!(find(&sha).as_deref(), Some(&body[..]));
        assert!(find(&[0xab; 32]).is_none(), "no body under another sha256");
        drop(h);
        assert!(find(&sha).is_none(), "a store that is gone holds nothing");
    }
}
