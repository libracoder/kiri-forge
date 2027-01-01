//! The build context: `.dockerignore`, the walk and the stat index.

pub(crate) mod gostr;
mod beneath;
mod ignorefile;
mod index;
mod pattern;
pub mod probe;
mod shot;
mod walk;
mod warm;

pub use ignorefile::{ReadError, read_all};
pub use pattern::{MatchInfo, Pattern, PatternError, PatternMatcher};
pub(crate) use pattern::go_match;
pub use beneath::{Caller, Root, read_as, read_as_checked, read_as_checked_verified};
pub(crate) use beneath::read_open;
pub use warm::{Changes, Walked, walk_warm};
pub(crate) use shot::{subtree, walk_cmp, within};
pub use walk::{time_ns, Control, Entry, FilterOpt, Known, Kind, StatKey, WalkError, hardlink_reset, walk, walk_known, walk_root};
pub use index::{ContextError, Hash, Hashed, IndexEntry, Scan, ScanOptions, StatIndex, check_root, hash_file, hash_in, lexical_virtual_fs, open_real, scan};

/// The time a walk takes an entry (its stat and xattr list) on a slow
/// file system, at the least: a local disk takes a few microseconds, a
/// Windows drive in WSL (9p, every call a round trip) about a millisecond.
pub const SLOW_ENTRY: std::time::Duration = std::time::Duration::from_micros(50);

/// Reads of context files made at once on a slow file system, where
/// waiting is most of a read.
pub const SLOW_THREADS: usize = 32;

/// The longest path (in bytes, relative to the context or to a root) a
/// build takes: PATH_MAX less its NUL. Every system call takes at most
/// this much, so a build client cannot send a longer path in its context,
/// and BuildKit refuses one (`lstat ...: file name too long`) wherever
/// it meets it. Deeper trees are refused with [`too_deep`].
pub const MAX_PATH: usize = 4095;

/// The longest full path the build's own system calls take on this
/// system: PATH_MAX less its NUL (4095 on Linux, 1023 on macOS). Linux
/// reads a context beneath its handle, by relative paths; macOS has no
/// handle-relative xattr calls, so there a context's paths are used whole
/// and the folder's own path counts too ([`Root::too_long`]).
pub const HOST_PATH_MAX: usize = libc::PATH_MAX as usize - 1;

/// The error for a path longer than [`MAX_PATH`]: short, whatever the
/// path's length, with its start and its end.
pub fn too_deep(path: &[u8]) -> String {
    too_deep_at(path, path.len(), MAX_PATH)
}

/// The error for `path` when the path the system would be given is `len`
/// bytes, more than `limit`. The same short text everywhere, ending as the
/// system's own error does, so that what a client matches on ("file name
/// too long") is there; never the whole path.
pub fn too_deep_at(path: &[u8], len: usize, limit: usize) -> String {
    let p = String::from_utf8_lossy(path);
    let shown = if p.chars().count() > 80 {
        let head: String = p.chars().take(40).collect();
        let tail: String = p.chars().rev().take(30).collect::<Vec<_>>().into_iter().rev().collect();
        format!("{head}...{tail}")
    } else {
        p.into_owned()
    };
    format!("the path is too deep: {shown} ({len} bytes, more than the {limit} a path can hold): file name too long")
}

/// [`too_deep_at`] for a call on `path` that failed with ENAMETOOLONG.
pub fn name_too_long(path: &[u8]) -> String {
    too_deep_at(path, path.len(), HOST_PATH_MAX)
}
