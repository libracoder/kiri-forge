//! Reading the context folder as the user who asked for the build, and
//! never anything outside it.
//!
//! A build client reads its context with its own user's rights and sends
//! symlinks as symlinks. Here the engine reads the folder in place, often
//! as root, so every read of it goes through a [`Root`]:
//!
//! - Each system call that looks up a name in the context (open, lstat,
//!   readlink, list, xattrs) runs with the file-system credentials of the
//!   caller: `setfsuid`, `setfsgid` and the caller's supplementary groups,
//!   on the calling thread only, and back to the engine's own right after.
//!   The kernel decides what may be read (mode bits, ACLs, LSMs), as it
//!   would for the client. Nothing in between writes: the switch wraps the
//!   lookup and nothing else, so no thread ever writes the engine's own
//!   state (copies, layers, the cache) with the caller's credentials.
//!   A short-lived helper process would also do, but it would have to hand
//!   every descriptor back over a socket; a per-thread switch around one
//!   system call costs a few more system calls and nothing else.
//!   `setgroups` is called raw: the C library's wrapper changes every
//!   thread of the process, the system call only the one that makes it.
//! - Every name is looked up beneath the folder's handle, never by a full
//!   path: `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS |
//!   RESOLVE_NO_SYMLINKS` where the kernel has it (5.6), else one `openat`
//!   per component with `O_NOFOLLOW`. A relative path that holds `..` is
//!   refused before any lookup. Callers resolve the context's own symlinks
//!   themselves, within the folder, as BuildKit does (`copy::rootpath`);
//!   what reaches here has no link on the way, so a link found on the way
//!   is a folder swapped for one since, and the read fails instead of
//!   following it out.
//!
//! On macOS the engine runs as the user, so no switch is made and the
//! kernel's checks apply as they are; the lookups refuse links with
//! `O_NOFOLLOW_ANY` (macOS 11).

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::index::{ContextError, refused_root};
use super::shot::{Shot, Xattrs};

/// Who asked for the build: the user at the other end of the engine's
/// socket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups, as the kernel reports them for the caller.
    pub groups: Vec<u32>,
}

/// An open context folder: the handle every read of it is made beneath.
#[derive(Clone)]
pub struct Root(Arc<Inner>);

struct Inner {
    fd: OwnedFd,
    /// The folder's real path, for messages and the refused check.
    path: PathBuf,
    /// None when no switch is needed (the engine already is this user).
    caller: Option<Caller>,
    /// During a walk only ([`Root::walking`]): the folder the last lookup
    /// went through, still open. A walk looks up every entry of a folder in
    /// a row, and opening the folder again for each was most of its time.
    /// Each lookup through the handle is still checked against the
    /// caller's rights; the walk's own lookups race a swap the same way
    /// with or without it. After the walk every lookup starts from the
    /// root again, so a folder moved out of the context since is not read.
    last_parent: std::sync::Mutex<Option<(Vec<u8>, Arc<OwnedFd>)>>,
    walking: std::sync::atomic::AtomicBool,
    /// Where the bytes of small files read for the key are kept for the
    /// layer writer ([`crate::held`]), when the build keeps them.
    held: std::sync::Mutex<Option<Arc<crate::held::Held>>>,
    /// What the build's walk read, when the build asked for it
    /// ([`Root::keep_snapshot`]); see [`Snapshot`].
    snap: std::sync::RwLock<Snapshot>,
}

/// The metadata a walk read, served back to the reads after it.
///
/// A build walks the context once and then reads it again for its key and
/// its copies: every entry's lstat, xattrs, link target and every folder's
/// names, by path, as the caller. On a large context those lookups were
/// most of the build. With a snapshot, the metadata the walk saw is what
/// the copy rules see: one consistent picture of the folder, as a build
/// client's single send is. File bytes are never served from it: they are
/// read through the handle, as the caller, and checked against the hash
/// the key was made of.
#[derive(Default)]
struct Snapshot {
    recording: bool,
    serving: bool,
    shot: Arc<Shot>,
}

impl std::fmt::Debug for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Root")
            .field("path", &self.0.path)
            .field("caller", &self.0.caller)
            .finish()
    }
}

impl PartialEq for Root {
    fn eq(&self, other: &Self) -> bool {
        self.0.path == other.0.path && self.0.caller == other.0.caller
    }
}

impl Eq for Root {}

fn cstr(b: &[u8]) -> io::Result<CString> {
    CString::new(b).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn last() -> io::Error {
    io::Error::last_os_error()
}

/// Descriptor-relative fallback for Linux kernels older than 5.6 (or seccomp
/// environments where `openat2` returns `ENOSYS`/`EPERM`). Walks `path`
/// component by component holding an open directory descriptor (`O_PATH`),
/// reads each symlink directly from its `O_PATH | O_NOFOLLOW` descriptor via
/// `readlinkat(fd, "")`, rejects any intermediate or final `/proc`, `/dev`, or
/// `/sys` path (both lexically and by `fstatfs`), and returns the validated
/// descriptor directly (or opens with `openat(..., flags | O_NOFOLLOW)` and
/// confirms matching `(st_dev, st_ino)` for readable opens) so no path-swap
/// TOCTOU exists between validation and opening.
#[cfg(target_os = "linux")]
fn open_no_magiclinks_fallback(path: &Path, flags: libc::c_int) -> io::Result<OwnedFd> {
    use std::collections::VecDeque;
    use std::ffi::OsStr;
    use std::path::Component;

    if super::index::lexical_virtual_fs(path) {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }

    let check_virtual_fs = |fd: &OwnedFd| -> io::Result<()> {
        // SAFETY: zeroed statfs buffer; valid fd.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut fs) } != 0 {
            return Err(last());
        }
        const SYSFS_MAGIC: i64 = 0x6265_6572;
        #[allow(clippy::unnecessary_cast)]
        if matches!(fs.f_type as i64, x if x == libc::PROC_SUPER_MAGIC as i64 || x == SYSFS_MAGIC) {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        Ok(())
    };

    let fstat_fd = |fd: &OwnedFd| -> io::Result<libc::stat> {
        // SAFETY: zeroed stat buffer; valid fd.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(last());
        }
        Ok(st)
    };

    let readlink_fd = |fd: &OwnedFd| -> io::Result<PathBuf> {
        let mut buf = vec![0u8; 4096];
        loop {
            // SAFETY: Linux 2.6.39+ supports empty pathname on O_PATH|O_NOFOLLOW symlink fd.
            let n = unsafe {
                libc::readlinkat(
                    fd.as_raw_fd(),
                    c"".as_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(last());
            }
            let n = n as usize;
            if n < buf.len() {
                return Ok(PathBuf::from(OsStr::from_bytes(&buf[..n])));
            }
            if buf.len() >= 65_536 {
                return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }
            buf.resize(buf.len() * 2, 0);
        }
    };

    let mut queue: VecDeque<std::ffi::OsString> = VecDeque::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => queue.push_back("..".into()),
            Component::Normal(s) => queue.push_back(s.to_os_string()),
            Component::Prefix(p) => queue.push_back(p.as_os_str().to_os_string()),
        }
    }

    let dir_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let (mut dir_fd, mut cur) = if path.is_absolute() {
        // SAFETY: NUL-terminated literal.
        let root_fd = own(unsafe { libc::open(c"/".as_ptr(), dir_flags) })?;
        (root_fd, PathBuf::from("/"))
    } else {
        // SAFETY: NUL-terminated literal.
        let cwd_fd = own(unsafe { libc::open(c".".as_ptr(), dir_flags) })?;
        (cwd_fd, std::env::current_dir()?)
    };

    let mut hops = 0usize;
    while let Some(part) = queue.pop_front() {
        if part == ".." {
            cur.pop();
            if super::index::lexical_virtual_fs(&cur) {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            // SAFETY: valid dir_fd and NUL-terminated literal.
            let next_dir = own(unsafe { libc::openat(dir_fd.as_raw_fd(), c"..".as_ptr(), dir_flags) })?;
            check_virtual_fs(&next_dir)?;
            dir_fd = next_dir;
            continue;
        }

        let candidate_path = cur.join(&part);
        if super::index::lexical_virtual_fs(&candidate_path) {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let c_part = cstr(part.as_bytes())?;
        // SAFETY: valid dir_fd and NUL-terminated c_part.
        let entry_fd = own(unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let st = fstat_fd(&entry_fd)?;
        #[allow(clippy::unnecessary_cast)]
        let kind = (st.st_mode as u32) & (libc::S_IFMT as u32);
        #[allow(clippy::unnecessary_cast)]
        if kind == libc::S_IFLNK as u32 {
            hops += 1;
            if hops > 40 {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            let target = readlink_fd(&entry_fd)?;
            let next_base = if target.is_absolute() {
                PathBuf::from("/")
            } else {
                cur.clone()
            };
            if super::index::lexical_virtual_fs(&next_base.join(&target)) {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            let mut rest = VecDeque::new();
            for c in target.components() {
                match c {
                    Component::RootDir | Component::CurDir => {}
                    Component::ParentDir => rest.push_back("..".into()),
                    Component::Normal(s) => rest.push_back(s.to_os_string()),
                    Component::Prefix(p) => rest.push_back(p.as_os_str().to_os_string()),
                }
            }
            while let Some(p) = queue.pop_front() {
                rest.push_back(p);
            }
            if target.is_absolute() {
                // SAFETY: NUL-terminated literal.
                dir_fd = own(unsafe { libc::open(c"/".as_ptr(), dir_flags) })?;
                cur = PathBuf::from("/");
            }
            queue = rest;
            continue;
        }

        check_virtual_fs(&entry_fd)?;
        if queue.is_empty() {
            if (flags & libc::O_PATH) != 0 {
                #[allow(clippy::unnecessary_cast)]
                if (flags & libc::O_DIRECTORY) != 0 && kind != libc::S_IFDIR as u32 {
                    return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                }
                return Ok(entry_fd);
            }
            // SAFETY: valid dir_fd and NUL-terminated c_part; O_NOFOLLOW blocks symlink swaps.
            let opened = own(unsafe {
                libc::openat(dir_fd.as_raw_fd(), c_part.as_ptr(), flags | libc::O_NOFOLLOW)
            })?;
            let st2 = fstat_fd(&opened)?;
            if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            check_virtual_fs(&opened)?;
            return Ok(opened);
        }

        #[allow(clippy::unnecessary_cast)]
        if kind != libc::S_IFDIR as u32 {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        cur = candidate_path;
        dir_fd = entry_fd;
    }

    // Reached when the path (or its final symlink) resolved to `dir_fd` itself (e.g. `/` or `.`).
    check_virtual_fs(&dir_fd)?;
    if (flags & libc::O_PATH) != 0 {
        return Ok(dir_fd);
    }
    // SAFETY: valid dir_fd and NUL-terminated literal.
    own(unsafe { libc::openat(dir_fd.as_raw_fd(), c".".as_ptr(), flags | libc::O_NOFOLLOW) })
}

impl Root {
    /// Opens the context folder `path` as `caller` (links in `path` itself
    /// are followed, as the client follows them, except procfs/fd magic links),
    /// and refuses it if it is, holds or lies in `/proc`, `/dev`, `/sys` or
    /// one of `refused`.
    pub fn open(
        path: &Path,
        caller: Option<Caller>,
        refused: &[PathBuf],
    ) -> Result<Root, ContextError> {
        Self::open_verified(path, caller, refused, None)
    }

    /// Like [`Root::open`], and when `expected_dev_ino` is `Some((dev, ino))`,
    /// verifies with `fstat` that the opened descriptor matches the exact
    /// device and inode checked by the engine (closing path-swap races).
    pub fn open_verified(
        path: &Path,
        caller: Option<Caller>,
        refused: &[PathBuf],
        expected_dev_ino: Option<(u64, u64)>,
    ) -> Result<Root, ContextError> {
        if super::index::lexical_virtual_fs(path) {
            return Err(ContextError::Refused(path.to_path_buf()));
        }
        let caller = caller.filter(needs_switch);
        let c = cstr(path.as_os_str().as_bytes()).map_err(|e| ContextError::Io(path.into(), e))?;
        let flags = ROOT_FLAGS | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = with(caller.as_ref(), || {
            #[cfg(target_os = "linux")]
            let fd = {
                // SAFETY: zeroed storage is a valid open_how.
                let mut how: libc::open_how = unsafe { std::mem::zeroed() };
                how.flags = flags as u64;
                how.resolve = libc::RESOLVE_NO_MAGICLINKS;
                // SAFETY: NUL-terminated path and valid open_how pointer.
                let r = unsafe {
                    libc::syscall(
                        libc::SYS_openat2,
                        libc::AT_FDCWD,
                        c.as_ptr(),
                        &how as *const libc::open_how,
                        std::mem::size_of::<libc::open_how>(),
                    )
                };
                match own(r as libc::c_int) {
                    Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                        // Before Linux 5.6: walk component by component with open
                        // directory descriptors so no symlink can traverse `/proc`,
                        // `/dev`, or `/sys` and no path-swap TOCTOU exists.
                        open_no_magiclinks_fallback(path, flags)?
                    }
                    r => r?,
                }
            };
            #[cfg(not(target_os = "linux"))]
            // SAFETY: c is NUL-terminated; checked by own.
            let fd = own(unsafe { libc::open(c.as_ptr(), flags) })?;
            #[cfg(target_os = "linux")]
            {
                // SAFETY: zeroed storage for fstatfs.
                let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
                // SAFETY: valid descriptor and out pointer.
                if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut fs) } != 0 {
                    return Err(last());
                }
                const SYSFS_MAGIC: i64 = 0x6265_6572;
                #[allow(clippy::unnecessary_cast)]
                if matches!(fs.f_type as i64, x if x == libc::PROC_SUPER_MAGIC as i64 || x == SYSFS_MAGIC) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "virtual filesystem cannot be a build context",
                    ));
                }
            }
            if let Some((exp_dev, exp_ino)) = expected_dev_ino {
                // SAFETY: zeroed stat buffer; valid descriptor.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
                    return Err(last());
                }
                if (st.st_dev as u64, st.st_ino as u64) != (exp_dev, exp_ino) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "build context changed between mount-namespace check and open",
                    ));
                }
            }
            Ok(fd)
        })
        .map_err(|e| ContextError::Io(path.into(), e))?;
        let real = real_path(&fd)
            .or_else(|_| with(caller.as_ref(), || std::fs::canonicalize(path)))
            .map_err(|e| ContextError::Io(path.into(), e))?;
        if refused_root(&real, refused) {
            return Err(ContextError::Refused(real));
        }
        Ok(Root(Arc::new(Inner {
            fd,
            path: real,
            caller,
            last_parent: std::sync::Mutex::new(None),
            walking: std::sync::atomic::AtomicBool::new(false),
            held: Default::default(),
            snap: Default::default(),
        })))
    }

    /// Keeps the last folder looked up through open until the guard goes:
    /// for a walk, which looks up a folder's entries one after another.
    pub(super) fn walking(&self) -> Walking<'_> {
        self.0
            .walking
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Walking(self)
    }

    /// Records what the next walk reads, and serves it to every read after
    /// that walk ([`Snapshot`]). For a build, which walks once.
    pub fn keep_snapshot(&self) {
        let mut s = self.0.snap.write().unwrap_or_else(|e| e.into_inner());
        *s = Snapshot {
            recording: true,
            ..Snapshot::default()
        };
    }

    /// The walk is over: what it read is served from now on.
    pub(super) fn walked(&self) {
        let mut s = self.0.snap.write().unwrap_or_else(|e| e.into_inner());
        if s.recording {
            Arc::make_mut(&mut s.shot).settle();
            s.recording = false;
            s.serving = true;
        }
    }

    /// What the walk read, while it is served.
    pub(super) fn shot(&self) -> Option<Arc<Shot>> {
        let s = self.0.snap.read().unwrap_or_else(|e| e.into_inner());
        s.serving.then(|| Arc::clone(&s.shot))
    }

    /// Serves `shot` (a walk's record brought up to date) from now on.
    pub(super) fn serve(&self, shot: Arc<Shot>) {
        let mut s = self.0.snap.write().unwrap_or_else(|e| e.into_inner());
        *s = Snapshot {
            recording: false,
            serving: true,
            shot,
        };
    }

    /// What a walk took from its last walk instead of reading it (an
    /// entry whose stat is unchanged), for the snapshot.
    pub(super) fn note_known(
        &self,
        rel: &[u8],
        link: Option<&[u8]>,
        xattrs: &[(Vec<u8>, Vec<u8>)],
    ) {
        self.record(|s| {
            let v = s.recording(rel);
            if let Some(l) = link {
                v.link = Some(l.to_vec());
            }
            v.xattrs = Some(xattrs.to_vec());
        });
    }

    /// The lstat a walk read ahead for `rel`, for the snapshot.
    pub(super) fn note_stat(&self, rel: &[u8], st: &libc::stat) {
        let st = *st;
        self.record(|s| s.recording(rel).st = Some(st));
    }

    /// The link target a walk read ahead for `rel`, for the snapshot.
    pub(super) fn note_link(&self, rel: &[u8], link: &[u8]) {
        self.record(|s| s.recording(rel).link = Some(link.to_vec()));
    }

    /// The xattrs a walk read for `rel` (com.apple.* left out, as a build
    /// client leaves them out), for the snapshot.
    pub(super) fn note_xattrs(&self, rel: &[u8], xattrs: &[(Vec<u8>, Vec<u8>)]) {
        self.record(|s| s.recording(rel).xattrs = Some(xattrs.to_vec()));
    }

    fn served<T>(&self, f: impl FnOnce(&Shot) -> Option<T>) -> Option<T> {
        let s = self.0.snap.read().unwrap_or_else(|e| e.into_inner());
        if s.serving { f(&s.shot) } else { None }
    }

    fn record(&self, f: impl FnOnce(&mut Shot)) {
        if !self
            .0
            .snap
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .recording
        {
            return;
        }
        let mut s = self.0.snap.write().unwrap_or_else(|e| e.into_inner());
        if s.recording {
            f(Arc::make_mut(&mut s.shot));
        }
    }

    /// The folder's real path.
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// When `rel` is longer than the system takes, the length the system
    /// would be given and its limit, so that it is refused before any call
    /// fails on it. Linux reads beneath the handle by the relative path
    /// alone ([`super::MAX_PATH`]); macOS reads xattrs by the whole path,
    /// the folder's own included ([`super::HOST_PATH_MAX`]).
    pub fn too_long(&self, rel: &[u8]) -> Option<(usize, usize)> {
        #[cfg(target_os = "linux")]
        let (len, limit) = (rel.len(), super::MAX_PATH);
        #[cfg(not(target_os = "linux"))]
        let (len, limit) = (
            self.0.path.as_os_str().len() + 1 + rel.len(),
            super::HOST_PATH_MAX,
        );
        (len > limit).then_some((len, limit))
    }

    /// The caller reads are made as, if a switch is made at all.
    pub fn caller(&self) -> Option<&Caller> {
        self.0.caller.as_ref()
    }

    fn fd(&self) -> RawFd {
        self.0.fd.as_raw_fd()
    }

    /// `f` with the caller's file-system credentials on this thread.
    fn as_caller<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        with(self.0.caller.as_ref(), f)
    }

    /// `f` with the caller's credentials held throughout: every lookup in
    /// it is made as the caller without a switch of its own. Each switch
    /// is about a dozen system calls, more than the lookup it wraps, so a
    /// walk or a batch of reads holds one. `f` must do nothing but read
    /// the context and work in memory: anything it wrote would be the
    /// caller's.
    pub fn scope<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        with(self.0.caller.as_ref(), f)
    }

    /// The lstat of each path, as `out(i, result)`, each looked up beneath
    /// its folder's handle, as the caller, with one switch for the lot and
    /// the folder kept open while the paths stay in it (they come in walk
    /// order, so they do).
    pub(super) fn lstat_each<'p>(
        &self,
        paths: impl Iterator<Item = (usize, &'p [u8])>,
        out: &mut dyn FnMut(usize, io::Result<libc::stat>),
    ) -> io::Result<()> {
        self.as_caller(|| {
            let mut dir: Option<(Vec<u8>, OwnedFd)> = None;
            let mut name = Vec::with_capacity(256);
            for (i, rel) in paths {
                let (parent, base) = match rel.iter().rposition(|&b| b == b'/') {
                    Some(k) => (&rel[..k], &rel[k + 1..]),
                    None => (&b""[..], rel),
                };
                // SAFETY: zeroed storage for fstat to fill.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if rel.is_empty() {
                    let _p = super::probe::call(super::probe::Op::Stat);
                    // SAFETY: a valid descriptor and out pointer.
                    let r = unsafe { libc::fstat(self.fd(), &mut st) };
                    out(i, if r == 0 { Ok(st) } else { Err(last()) });
                    continue;
                }
                let d = if parent.is_empty() {
                    self.fd()
                } else {
                    if dir.as_ref().is_none_or(|(p, _)| p.as_slice() != parent) {
                        match open_beneath(self.fd(), parent, DIR_FLAGS) {
                            Ok(fd) => dir = Some((parent.to_vec(), fd)),
                            Err(e) => {
                                dir = None;
                                out(i, Err(e));
                                continue;
                            }
                        }
                    }
                    dir.as_ref().map_or(self.fd(), |(_, fd)| fd.as_raw_fd())
                };
                name.clear();
                name.extend_from_slice(base);
                name.push(0);
                if base.contains(&0) {
                    out(i, Err(io::Error::from_raw_os_error(libc::EINVAL)));
                    continue;
                }
                let _p = super::probe::call(super::probe::Op::Stat);
                // SAFETY: a valid descriptor, a NUL-terminated name, an out pointer.
                let r = unsafe {
                    libc::fstatat(d, name.as_ptr().cast(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                };
                out(i, if r == 0 { Ok(st) } else { Err(last()) });
            }
            Ok(())
        })
    }

    /// The folder holding `rel`'s last component, and that component.
    /// Runs as the caller already.
    fn parent<'r>(&self, rel: &'r [u8]) -> io::Result<(Option<Arc<OwnedFd>>, &'r [u8])> {
        let rel = check_rel(rel)?;
        let Some(i) = rel.iter().rposition(|&b| b == b'/') else {
            return Ok((None, rel));
        };
        let dir = &rel[..i];
        if !self.0.walking.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok((
                Some(Arc::new(open_beneath(self.fd(), dir, DIR_FLAGS)?)),
                &rel[i + 1..],
            ));
        }
        let mut last = self.0.last_parent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((p, fd)) = last.as_ref()
            && p.as_slice() == dir
        {
            return Ok((Some(Arc::clone(fd)), &rel[i + 1..]));
        }
        let fd = Arc::new(open_beneath(self.fd(), dir, DIR_FLAGS)?);
        *last = Some((dir.to_vec(), Arc::clone(&fd)));
        Ok((Some(fd), &rel[i + 1..]))
    }

    /// Keeps the bytes of small files [`Root::read_regular`] reads in
    /// `held`, for the layer writer.
    pub fn hold_bodies(&self, held: Arc<crate::held::Held>) {
        *self.0.held.lock().unwrap_or_else(|e| e.into_inner()) = Some(held);
    }

    /// Drops the build-scoped held file bodies and walk snapshot once the
    /// build's [`ContextView`] ends, even if a [`Placed`] memo still holds
    /// the folder handle.
    pub fn release_build(&self) {
        *self.0.held.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.0.snap.write().unwrap_or_else(|e| e.into_inner()) = Snapshot::default();
        *self.0.last_parent.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Where read bytes are kept, if they are.
    pub(crate) fn held(&self) -> Option<Arc<crate::held::Held>> {
        self.0.held.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reads the regular file at `rel` whole, in one open, one stat and as
    /// few reads as its size allows: opened beneath the folder as the
    /// caller, never through a link (the last component included) and
    /// without waiting on a fifo or device that took the file's place;
    /// the stat is of the handle, and anything but a regular file there is
    /// refused (`NotFound`, as a file gone is). `each` is given every run
    /// of bytes read; when the file has at most `keep` bytes they come back
    /// whole too. The handle's stat comes back with them.
    pub fn read_regular(
        &self,
        rel: &[u8],
        keep: usize,
        each: &mut dyn FnMut(&[u8]),
    ) -> io::Result<(libc::stat, Option<Vec<u8>>)> {
        use super::probe::{Op, call};
        let fd = self.as_caller(|| {
            let rel = check_rel(rel)?;
            if rel.is_empty() {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            }
            open_beneath(self.fd(), rel, libc::O_RDONLY | libc::O_NONBLOCK)
        })?;
        let f = std::fs::File::from(fd);
        let r = read_open(&f, keep, Some(each));
        let _p = call(Op::Close);
        drop(f);
        r
    }

    /// Opens the regular file (or whatever is there: the caller checks)
    /// at `rel` for reading, not following a link anywhere on the way.
    pub fn open_file(&self, rel: &Path) -> io::Result<std::fs::File> {
        let rel = rel.as_os_str().as_bytes();
        self.as_caller(|| {
            let rel = check_rel(rel)?;
            if rel.is_empty() {
                return Err(io::Error::from_raw_os_error(libc::EISDIR));
            }
            // Without waiting on a fifo or device that took a file's place.
            let fd = open_beneath(self.fd(), rel, libc::O_RDONLY | libc::O_NONBLOCK)?;
            Ok(std::fs::File::from(fd))
        })
    }

    /// lstat of `rel` (the folder itself for an empty path).
    pub fn lstat(&self, rel: &[u8]) -> io::Result<libc::stat> {
        if let Some(st) = self.served(|s| s.visit(rel).and_then(|v| v.st)) {
            return Ok(st);
        }
        let st = self.lstat_live(rel)?;
        self.record(|s| s.recording(rel).st = Some(st));
        Ok(st)
    }

    pub(super) fn lstat_live(&self, rel: &[u8]) -> io::Result<libc::stat> {
        self.as_caller(|| {
            // SAFETY: zeroed storage for fstat to fill.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let (dir, name) = self.parent(rel)?;
            let _p = super::probe::call(super::probe::Op::Stat);
            let r = if name.is_empty() {
                // SAFETY: a valid descriptor and out pointer.
                unsafe { libc::fstat(self.fd(), &mut st) }
            } else {
                let n = cstr(name)?;
                let d = dir.as_ref().map_or(self.fd(), AsRawFd::as_raw_fd);
                // SAFETY: valid descriptor, NUL-terminated name, out pointer.
                unsafe { libc::fstatat(d, n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            };
            if r != 0 {
                return Err(last());
            }
            Ok(st)
        })
    }

    /// Whether the caller may open `rel` as a client sending it would (a
    /// file for reading, a folder to list it); the error if not.
    pub fn can_open(&self, rel: &[u8]) -> io::Result<()> {
        let st = self.lstat(rel)?;
        if is_dir_mode(st.st_mode) {
            self.as_caller(|| {
                let rel = check_rel(rel)?;
                open_beneath(
                    self.fd(),
                    if rel.is_empty() { b"." } else { rel },
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )
                .map(drop)
            })
        } else if (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
            self.open_file(Path::new(OsStr::from_bytes(rel))).map(drop)
        } else {
            Ok(())
        }
    }

    /// A handle on `rel` itself (a folder or a file), opened beneath the
    /// folder as the caller, for a bind mount: what the mount shows is the
    /// object this handle holds, whatever the path names later. On Linux
    /// an `O_PATH` handle, on macOS one opened for reading.
    pub fn open_handle(&self, rel: &[u8]) -> io::Result<OwnedFd> {
        self.as_caller(|| {
            let rel = check_rel(rel)?;
            open_beneath(
                self.fd(),
                if rel.is_empty() { b"." } else { rel },
                HANDLE_FLAGS,
            )
        })
    }

    /// The folder a handle from [`Root::open_handle`] holds, as a root of
    /// its own (`rel` names it in messages), read as the same caller.
    pub fn below(&self, handle: OwnedFd, rel: &[u8]) -> Root {
        let path = if rel.is_empty() {
            self.0.path.clone()
        } else {
            self.0.path.join(OsStr::from_bytes(rel))
        };
        Root(Arc::new(Inner {
            fd: handle,
            path,
            caller: self.0.caller.clone(),
            last_parent: std::sync::Mutex::new(None),
            walking: std::sync::atomic::AtomicBool::new(false),
            held: Default::default(),
            snap: Default::default(),
        }))
    }

    /// The target of the symlink at `rel`.
    pub fn readlink(&self, rel: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(l) = self.served(|s| s.visit(rel).and_then(|v| v.link.clone())) {
            return Ok(l);
        }
        let l = self.readlink_live(rel)?;
        self.record(|s| s.recording(rel).link = Some(l.clone()));
        Ok(l)
    }

    pub(super) fn readlink_live(&self, rel: &[u8]) -> io::Result<Vec<u8>> {
        self.as_caller(|| {
            let (dir, name) = self.parent(rel)?;
            if name.is_empty() {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            let n = cstr(name)?;
            let d = dir.as_ref().map_or(self.fd(), AsRawFd::as_raw_fd);
            let mut buf = vec![0u8; 256];
            loop {
                let _p = super::probe::call(super::probe::Op::Link);
                // SAFETY: valid descriptor and name; buf has room for its length.
                let k =
                    unsafe { libc::readlinkat(d, n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
                if k < 0 {
                    return Err(last());
                }
                let k = k as usize;
                if k < buf.len() {
                    buf.truncate(k);
                    return Ok(buf);
                }
                let more = buf.len() * 2;
                buf.resize(more, 0);
            }
        })
    }

    /// The names in the folder at `rel`, sorted, with whether each is a
    /// folder (from the directory entry, or an lstat where the file system
    /// does not say).
    pub fn read_dir(&self, rel: &[u8]) -> io::Result<Vec<(Vec<u8>, bool)>> {
        if let Some(d) = self.served(|s| s.dir(rel).cloned()) {
            return Ok(d);
        }
        let d = self.read_dir_live(rel)?;
        self.record(|s| s.record_dir(rel, &d));
        Ok(d)
    }

    pub(super) fn read_dir_live(&self, rel: &[u8]) -> io::Result<Vec<(Vec<u8>, bool)>> {
        self.as_caller(|| {
            let rel = check_rel(rel)?;
            let fd = open_beneath(
                self.fd(),
                if rel.is_empty() { b"." } else { rel },
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?;
            let raw = fd.into_raw_fd();
            // SAFETY: raw is an open directory descriptor; fdopendir takes it over.
            let dir = unsafe { libc::fdopendir(raw) };
            if dir.is_null() {
                let e = last();
                // SAFETY: fdopendir failed, so raw is still ours to close.
                unsafe { libc::close(raw) };
                return Err(e);
            }
            let dir = Dir(dir);
            let _p = super::probe::call(super::probe::Op::List);
            let mut out = Vec::new();
            loop {
                clear_errno();
                // SAFETY: dir is an open DIR stream.
                let ent = unsafe { libc::readdir(dir.0) };
                if ent.is_null() {
                    let e = last();
                    if e.raw_os_error().is_some_and(|n| n != 0) {
                        return Err(e);
                    }
                    break;
                }
                // SAFETY: readdir returned an entry valid until the next call.
                let (name, dtype) = unsafe {
                    (
                        std::ffi::CStr::from_ptr((*ent).d_name.as_ptr())
                            .to_bytes()
                            .to_vec(),
                        (*ent).d_type,
                    )
                };
                if name == b"." || name == b".." {
                    continue;
                }
                let is_dir = if dtype == libc::DT_UNKNOWN {
                    // SAFETY: zeroed storage for fstatat to fill.
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    let n = cstr(&name)?;
                    let _p = super::probe::call(super::probe::Op::Stat);
                    // SAFETY: the stream's descriptor, a NUL-terminated name, an out pointer.
                    if unsafe {
                        libc::fstatat(
                            libc::dirfd(dir.0),
                            n.as_ptr(),
                            &mut st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                    {
                        return Err(last());
                    }
                    is_dir_mode(st.st_mode)
                } else {
                    dtype == libc::DT_DIR
                };
                out.push((name, is_dir));
            }
            out.sort();
            Ok(out)
        })
    }

    /// The extended attribute names of `rel` itself (not a link's target),
    /// without macOS's own `com.apple.*`. `trusted.*` ones are left out
    /// when reading as the caller, who could not list them.
    pub fn list_xattrs(&self, rel: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        if let Some(x) = self.served(|s| {
            s.visit(rel)
                .and_then(|v| v.xattrs.as_ref())
                .map(|x| x.iter().map(|(n, _)| n.clone()).collect())
        }) {
            return Ok(x);
        }
        self.as_caller(|| {
            #[cfg(test)]
            if XATTR_DENIED.with(std::cell::Cell::get) {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
            let (_dir, at) = self.xattr_path(rel)?;
            let raw = {
                let _p = super::probe::call(super::probe::Op::Xattr);
                xattr_call(|buf, len| xattr::list(&at, buf, len))?
            };
            let switched = self.0.caller.is_some();
            // macOS's own `com.apple.*` stay behind, as the walk's do
            // (`skip_xattr`) and the snapshot's: the copy and the checksum
            // see what the walk saw. No Linux name has that form.
            Ok(raw
                .split(|&b| b == 0)
                .filter(|n| {
                    !(n.is_empty()
                        || n.starts_with(b"com.apple.")
                        || (switched && n.starts_with(b"trusted.")))
                })
                .map(<[u8]>::to_vec)
                .collect())
        })
    }

    /// One extended attribute of `rel` itself.
    pub fn get_xattr(&self, rel: &[u8], name: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(r) = self.served(|s| {
            s.visit(rel)
                .and_then(|v| v.xattrs.as_ref())
                .map(|x: &Xattrs| x.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()))
        }) {
            return r.ok_or_else(|| io::Error::from_raw_os_error(NOATTR));
        }
        self.as_caller(|| {
            let (_dir, at) = self.xattr_path(rel)?;
            let n = cstr(name)?;
            let _p = super::probe::call(super::probe::Op::Xattr);
            xattr_call(|buf, len| xattr::get(&at, &n, buf, len))
        })
    }

    /// A path that names `rel` through the handle of its folder, so the
    /// lookup cannot leave it: `/proc/self/fd/<folder>/<name>` on Linux.
    /// The folder's handle is returned too and must outlive the path.
    #[cfg(target_os = "linux")]
    fn xattr_path(&self, rel: &[u8]) -> io::Result<(Option<Arc<OwnedFd>>, xattr::At)> {
        let (dir, name) = self.parent(rel)?;
        let d = dir.as_ref().map_or(self.fd(), AsRawFd::as_raw_fd);
        let mut p = format!("/proc/self/fd/{d}").into_bytes();
        if name.is_empty() {
            // the folder itself: follow the handle's link to it
            return Ok((
                dir,
                xattr::At {
                    path: cstr(&p)?,
                    follow: true,
                },
            ));
        }
        p.push(b'/');
        p.extend_from_slice(name);
        Ok((
            dir,
            xattr::At {
                path: cstr(&p)?,
                follow: false,
            },
        ))
    }

    /// macOS has no handle-relative xattr calls; the path is the folder's
    /// own. Its folder is first opened beneath the root, as every other
    /// lookup is, so a link on the way out of the context is refused as on
    /// Linux (the xattr call itself follows links in all but the last
    /// part). What is left is a swap between that open and the call; the
    /// engine runs as the user there, so it can show nothing the user
    /// could not read anyway.
    #[cfg(not(target_os = "linux"))]
    fn xattr_path(&self, rel: &[u8]) -> io::Result<(Option<Arc<OwnedFd>>, xattr::At)> {
        let rel = check_rel(rel)?;
        let (dir, _) = self.parent(rel)?;
        let p = if rel.is_empty() {
            self.0.path.clone()
        } else {
            self.0.path.join(OsStr::from_bytes(rel))
        };
        Ok((
            dir,
            xattr::At {
                path: cstr(p.as_os_str().as_bytes())?,
                follow: false,
            },
        ))
    }
}

#[cfg(target_os = "linux")]
const NOATTR: i32 = libc::ENODATA;
#[cfg(not(target_os = "linux"))]
const NOATTR: i32 = libc::ENOATTR;

/// A walk in progress on a [`Root`]; the kept folder is closed on drop.
pub(super) struct Walking<'a>(&'a Root);

impl Drop for Walking<'_> {
    fn drop(&mut self) {
        self.0
            .0
            .walking
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.0.walked();
        *self
            .0
            .0
            .last_parent
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Reads the file at `path` (anywhere, following links, as a client reading
/// a file named on its command line does) as `caller`: at most `limit`
/// bytes and one more, so the caller can tell a file over its limit.
///
/// The engine reading it is root and long-lived, where a client is
/// neither, so only a regular file is read: /dev/zero or /dev/urandom
/// would grow the engine until the system kills it, and a fifo nobody
/// writes would hold it forever. Nothing under /proc or /sys either, and
/// no magic link (`/proc/self/fd/N`, `/dev/fd/N`) on the way: there "self"
/// is the engine, whose own files a client never had.
pub fn read_as(caller: Option<&Caller>, path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    read_as_checked(caller, path, &[], limit)
}

/// Reads a regular file as `caller`, additionally refusing any path whose
/// lexical or resolved location lies in `/proc`, `/dev`, `/sys` or `refused`.
pub fn read_as_checked(
    caller: Option<&Caller>,
    path: &Path,
    refused: &[PathBuf],
    limit: u64,
) -> io::Result<Vec<u8>> {
    read_as_checked_verified(caller, path, refused, None, limit)
}

/// Like [`read_as_checked`], and when `expected_dev_ino` is `Some((dev, ino))`,
/// verifies with `fstat` that the opened file matches the exact inode verified
/// by the engine (closing path-swap races).
pub fn read_as_checked_verified(
    caller: Option<&Caller>,
    path: &Path,
    refused: &[PathBuf],
    expected_dev_ino: Option<(u64, u64)>,
    limit: u64,
) -> io::Result<Vec<u8>> {
    if super::index::lexical_virtual_fs(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let caller = caller.filter(|c| needs_switch(c));
    let f = with(caller, || open_named(path))?;
    if let Some((exp_dev, exp_ino)) = expected_dev_ino {
        // SAFETY: zeroed stat buffer; valid descriptor.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(last());
        }
        if (st.st_dev as u64, st.st_ino as u64) != (exp_dev, exp_ino) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dockerfile changed between mount-namespace check and open",
            ));
        }
    }
    if !refused.is_empty() {
        #[cfg(target_os = "linux")]
        let resolved = {
            let fd = f.as_raw_fd();
            std::fs::read_link(format!("/proc/self/fd/{fd}"))
                .or_else(|_| with(caller, || std::fs::canonicalize(path)))
        };
        #[cfg(not(target_os = "linux"))]
        let resolved = with(caller, || std::fs::canonicalize(path));
        let real = resolved?;
        if refused_root(&real, refused) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} cannot be read", real.display()),
            ));
        }
    }
    let mut out = Vec::new();
    io::Read::read_to_end(&mut io::Read::take(&f, limit.saturating_add(1)), &mut out)?;
    Ok(out)
}

/// Opens a file named by the user for reading (see [`read_as`]).
fn open_named(path: &Path) -> io::Result<std::fs::File> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    // Never waits on a fifo or a device; no terminal becomes ours.
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let c = cstr(path.as_os_str().as_bytes())?;
    #[cfg(target_os = "linux")]
    let fd = {
        // SAFETY: zeroed storage is a valid open_how.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = flags as u64;
        how.resolve = libc::RESOLVE_NO_MAGICLINKS;
        // SAFETY: a NUL-terminated path and a how of the stated size.
        let r = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                c.as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        match own(r as libc::c_int) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                // Before Linux 5.6: descriptor-relative traversal blocks `/proc`,
                // `/sys`, and `/dev` hops without a check-then-open TOCTOU while
                // preserving genuine `ENOENT`/`EACCES` errors.
                open_no_magiclinks_fallback(path, flags).map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        not_regular()
                    } else {
                        e
                    }
                })?
            }
            r => r?,
        }
    };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: a NUL-terminated path; checked by own.
    let fd = own(unsafe { libc::open(c.as_ptr(), flags) })?;
    // SAFETY: zeroed storage for fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor and out pointer.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(last());
    }
    #[allow(clippy::unnecessary_cast)]
    if (st.st_mode as u32) & (libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        return Err(not_regular());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: zeroed storage for fstatfs.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: a valid descriptor and out pointer.
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut fs) } != 0 {
            return Err(last());
        }
        const SYSFS_MAGIC: i64 = 0x6265_6572;
        // f_type and the magic are i64 on some targets, not on others
        #[allow(clippy::unnecessary_cast)]
        if matches!(fs.f_type as i64, x if x == libc::PROC_SUPER_MAGIC as i64 || x == SYSFS_MAGIC) {
            return Err(not_regular());
        }
    }
    Ok(std::fs::File::from(fd))
}

/// [`Root::read_regular`]'s stat and reads of an open file. Without
/// `each`, a file longer than `keep` is not read at all (None).
#[allow(clippy::type_complexity)]
pub(crate) fn read_open(
    f: &std::fs::File,
    keep: usize,
    mut each: Option<&mut dyn FnMut(&[u8])>,
) -> io::Result<(libc::stat, Option<Vec<u8>>)> {
    use super::probe::{Op, call};
    use std::io::Read as _;
    // SAFETY: zeroed storage for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    {
        let _p = call(Op::Stat);
        // SAFETY: an open descriptor and an out pointer.
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(last());
        }
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no longer a regular file",
        ));
    }
    let size = u64::try_from(st.st_size).unwrap_or(0);
    let mut read = |buf: &mut [u8]| -> io::Result<usize> {
        loop {
            let _p = call(Op::Read);
            match (&*f).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => return r,
            }
        }
    };
    if size < keep as u64 {
        // One read for the whole file, one byte more than its size asked
        // for: fewer back than asked is the end, so no second read is made
        // to find it. A file that grew gives that byte, and is read on.
        let mut v = vec![0u8; size as usize + 1];
        let mut got = 0;
        loop {
            if got == v.len() {
                if v.len() > keep {
                    // grew past what is kept: the rest is streamed
                    let Some(each) = each else {
                        return Ok((st, None));
                    };
                    each(&v[..got]);
                    return stream(&mut read, each).map(|()| (st, None));
                }
                v.resize((v.len() * 2).min(keep + 1), 0);
            }
            let asked = v.len() - got;
            let n = read(&mut v[got..])?;
            got += n;
            if n == 0 || (n < asked && got as u64 >= size) {
                break;
            }
        }
        v.truncate(got);
        if let Some(each) = each.as_mut() {
            each(&v);
        }
        return Ok((st, Some(v)));
    }
    match each {
        Some(each) => stream(&mut read, each).map(|()| (st, None)),
        None => Ok((st, None)),
    }
}

/// The rest of a file, through `each`, until a read gives nothing.
fn stream(
    read: &mut dyn FnMut(&mut [u8]) -> io::Result<usize>,
    each: &mut dyn FnMut(&[u8]),
) -> io::Result<()> {
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        each(&buf[..n]);
    }
}

struct Dir(*mut libc::DIR);

impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: an open DIR stream, closed once.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(target_os = "linux")]
fn clear_errno() {
    // SAFETY: the thread's own errno.
    unsafe { *libc::__errno_location() = 0 };
}

#[cfg(not(target_os = "linux"))]
fn clear_errno() {
    // SAFETY: the thread's own errno.
    unsafe { *libc::__error() = 0 };
}

#[allow(clippy::unnecessary_cast)]
fn is_dir_mode(m: libc::mode_t) -> bool {
    (m as u32) & (libc::S_IFMT as u32) == (libc::S_IFDIR as u32)
}

/// `rel` without a leading `./`; refused if absolute or holding `..`.
/// Empty (or `.`) is the folder itself.
fn check_rel(rel: &[u8]) -> io::Result<&[u8]> {
    let mut rel = rel;
    while let Some(r) = rel.strip_prefix(b"./") {
        rel = r;
    }
    if rel == b"." {
        return Ok(b"");
    }
    if rel.first() == Some(&b'/') || rel.split(|&b| b == b'/').any(|c| c == b"..") {
        return Err(io::Error::from_raw_os_error(libc::EXDEV));
    }
    Ok(rel)
}

#[cfg(target_os = "linux")]
const ROOT_FLAGS: libc::c_int = libc::O_PATH;
#[cfg(target_os = "linux")]
const HANDLE_FLAGS: libc::c_int = libc::O_PATH;
#[cfg(not(target_os = "linux"))]
const HANDLE_FLAGS: libc::c_int = libc::O_RDONLY;
#[cfg(not(target_os = "linux"))]
const ROOT_FLAGS: libc::c_int = libc::O_RDONLY;

/// How a folder on the way is opened: for lookups only.
#[cfg(target_os = "linux")]
const DIR_FLAGS: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
#[cfg(not(target_os = "linux"))]
const DIR_FLAGS: libc::c_int = libc::O_SEARCH;

fn own(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(last());
    }
    // SAFETY: a descriptor just returned by the kernel, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens `rel` (no `..`, not absolute) beneath `dirfd`, refusing any
/// symlink on the way, the last component included.
pub(crate) fn open_beneath(dirfd: RawFd, rel: &[u8], flags: libc::c_int) -> io::Result<OwnedFd> {
    let rel = check_rel(rel)?;
    let _p = super::probe::call(super::probe::Op::Open);
    let rel: &[u8] = if rel.is_empty() { b"." } else { rel };
    #[cfg(target_os = "linux")]
    if !walk_only() {
        match openat2(dirfd, rel, flags) {
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                OPENAT2.store(false, std::sync::atomic::Ordering::Relaxed)
            }
            // a seccomp filter that does not know it
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => {}
            r => return r,
        }
    }
    #[cfg(not(target_os = "linux"))]
    if !walk_only() {
        let c = cstr(rel)?;
        // SAFETY: valid descriptor and NUL-terminated path; checked by own.
        match own(unsafe {
            libc::openat(
                dirfd,
                c.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            )
        }) {
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
            r => return r,
        }
    }
    open_by_components(dirfd, rel, flags)
}

/// The fallback: one `openat` per component, none followed if a link.
fn open_by_components(dirfd: RawFd, rel: &[u8], flags: libc::c_int) -> io::Result<OwnedFd> {
    let parts: Vec<&[u8]> = rel
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    let Some((last_part, dirs)) = parts.split_last() else {
        let c = cstr(b".")?;
        // SAFETY: valid descriptor and NUL-terminated path.
        return own(unsafe { libc::openat(dirfd, c.as_ptr(), flags | libc::O_CLOEXEC) });
    };
    let mut cur: Option<OwnedFd> = None;
    for d in dirs {
        let c = cstr(d)?;
        let at = cur.as_ref().map_or(dirfd, AsRawFd::as_raw_fd);
        // SAFETY: valid descriptor and NUL-terminated name.
        cur = Some(own(unsafe {
            libc::openat(
                at,
                c.as_ptr(),
                DIR_FLAGS | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?);
    }
    let c = cstr(last_part)?;
    let at = cur.as_ref().map_or(dirfd, AsRawFd::as_raw_fd);
    // SAFETY: valid descriptor and NUL-terminated name.
    own(unsafe { libc::openat(at, c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) })
}

#[cfg(target_os = "linux")]
static OPENAT2: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

#[cfg(target_os = "linux")]
fn openat2(dirfd: RawFd, rel: &[u8], flags: libc::c_int) -> io::Result<OwnedFd> {
    if !OPENAT2.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(io::Error::from_raw_os_error(libc::ENOSYS));
    }
    let c = cstr(rel)?;
    // SAFETY: open_how is plain data; zero is a valid start.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: valid descriptor, NUL-terminated path and a how of the stated size.
    let r = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            c.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    own(r as libc::c_int)
}

thread_local! {
    /// Tests force the component walk on their thread, to check it the
    /// same way.
    static WALK_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn walk_only() -> bool {
    WALK_ONLY.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    /// Tests make the xattr read fail first, as it does on macOS for a
    /// file the caller cannot read.
    static XATTR_DENIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn deny_xattrs(on: bool) {
    XATTR_DENIED.with(|w| w.set(on));
}

#[cfg(test)]
pub(crate) fn force_component_walk(on: bool) {
    WALK_ONLY.with(|w| w.set(on));
}

/// The real path of an open folder.
#[cfg(target_os = "linux")]
fn real_path(fd: &OwnedFd) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

#[cfg(not(target_os = "linux"))]
fn real_path(fd: &OwnedFd) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes into buf.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
        return Err(last());
    }
    let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf.truncate(n);
    Ok(PathBuf::from(OsStr::from_bytes(&buf)))
}

/// Asks for the size, then the bytes; again if they grew in between.
fn xattr_call(mut f: impl FnMut(*mut libc::c_void, usize) -> isize) -> io::Result<Vec<u8>> {
    loop {
        let n = f(std::ptr::null_mut(), 0);
        if n < 0 {
            let e = last();
            if e.raw_os_error() == Some(libc::ENOTSUP) {
                return Ok(Vec::new());
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; n as usize];
        let m = f(buf.as_mut_ptr().cast(), buf.len());
        if m < 0 {
            let e = last();
            if e.raw_os_error() == Some(libc::ERANGE) {
                continue;
            }
            return Err(e);
        }
        buf.truncate(m as usize);
        return Ok(buf);
    }
}

mod xattr {
    use std::ffi::{CStr, CString};

    pub(super) struct At {
        pub(super) path: CString,
        /// Follow the last component (the folder's own handle link).
        pub(super) follow: bool,
    }

    #[cfg(target_os = "linux")]
    pub(super) fn list(at: &At, buf: *mut libc::c_void, len: usize) -> isize {
        // SAFETY: path is NUL-terminated; buf is null with len 0, or len bytes.
        unsafe {
            if at.follow {
                libc::listxattr(at.path.as_ptr(), buf.cast(), len)
            } else {
                libc::llistxattr(at.path.as_ptr(), buf.cast(), len)
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn get(at: &At, name: &CStr, buf: *mut libc::c_void, len: usize) -> isize {
        // SAFETY: as in list; name is NUL-terminated.
        unsafe {
            if at.follow {
                libc::getxattr(at.path.as_ptr(), name.as_ptr(), buf, len)
            } else {
                libc::lgetxattr(at.path.as_ptr(), name.as_ptr(), buf, len)
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn list(at: &At, buf: *mut libc::c_void, len: usize) -> isize {
        let opt = if at.follow { 0 } else { libc::XATTR_NOFOLLOW };
        // SAFETY: path is NUL-terminated; buf is null with len 0, or len bytes.
        unsafe { libc::listxattr(at.path.as_ptr(), buf.cast(), len, opt) }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn get(at: &At, name: &CStr, buf: *mut libc::c_void, len: usize) -> isize {
        let opt = if at.follow { 0 } else { libc::XATTR_NOFOLLOW };
        // SAFETY: as in list; name is NUL-terminated.
        unsafe { libc::getxattr(at.path.as_ptr(), name.as_ptr(), buf, len, 0, opt) }
    }
}

// ---- the credential switch ----

/// Whether reading as `c` needs a switch: not when the engine already is
/// that user (macOS, or an engine not run as root).
fn needs_switch(c: &Caller) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    // root reads everything anyway; an engine not run as root can only
    // be its own user, and switching to anyone else fails (and refuses)
    c.uid != euid
}

thread_local! {
    /// The caller this thread is switched to, inside a [`Root::scope`] or
    /// a single lookup: a lookup inside makes no switch of its own.
    static SWITCHED: std::cell::RefCell<Option<Caller>> = const { std::cell::RefCell::new(None) };
}

fn with<T>(caller: Option<&Caller>, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    match caller {
        None => f(),
        Some(c) if SWITCHED.with(|s| s.borrow().as_ref() == Some(c)) => f(),
        Some(c) => {
            let _back = creds::Switched::enter(c)?;
            let before = SWITCHED.with(|s| s.borrow_mut().replace(c.clone()));
            struct Restore(Option<Caller>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let b = self.0.take();
                    SWITCHED.with(|s| *s.borrow_mut() = b);
                }
            }
            let _restore = Restore(before);
            f()
        }
    }
}

#[cfg(target_os = "linux")]
mod creds {
    use std::io;

    use super::Caller;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct CapData {
        pub(super) effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    pub(super) const CAP_SYS_PTRACE_BIT: u32 = 1 << 19;

    pub(super) fn capget() -> io::Result<[CapData; 2]> {
        let mut hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        // SAFETY: `hdr` and `data` match the kernel v3 capability ABI for this thread (pid 0).
        if unsafe { libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, data.as_mut_ptr()) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(data)
    }

    fn capset(data: &[CapData; 2]) -> io::Result<()> {
        let hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        // SAFETY: `hdr` and `data` match the kernel v3 capability ABI for this thread (pid 0).
        if unsafe { libc::syscall(libc::SYS_capset, &hdr as *const CapHeader, data.as_ptr()) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The thread's own credentials, put back on drop.
    pub(super) struct Switched {
        fsuid: u32,
        fsgid: u32,
        /// The groups to put back, once they were changed.
        groups: Option<Vec<libc::gid_t>>,
        /// Saved capabilities when `CAP_SYS_PTRACE` was dropped from effective.
        caps: Option<[CapData; 2]>,
    }

    fn setfsuid(id: u32) -> u32 {
        // SAFETY: setfsuid only changes this thread's credentials; it
        // returns the previous fsuid whether it changed or not.
        (unsafe { libc::syscall(libc::SYS_setfsuid, id as libc::c_long) }) as u32
    }

    fn setfsgid(id: u32) -> u32 {
        // SAFETY: as setfsuid.
        (unsafe { libc::syscall(libc::SYS_setfsgid, id as libc::c_long) }) as u32
    }

    /// The raw system call: this thread only, unlike the C library's
    /// wrapper, which changes every thread.
    fn setgroups(g: &[libc::gid_t]) -> io::Result<()> {
        // SAFETY: g is valid for g.len() ids.
        if unsafe { libc::syscall(libc::SYS_setgroups, g.len() as libc::c_long, g.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn groups() -> io::Result<Vec<libc::gid_t>> {
        // SAFETY: a null buffer of size 0 asks for the count.
        let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut g = vec![0; n as usize];
        // SAFETY: g has room for n ids.
        let m = unsafe { libc::getgroups(n, g.as_mut_ptr()) };
        if m < 0 {
            return Err(io::Error::last_os_error());
        }
        g.truncate(m as usize);
        Ok(g)
    }

    /// The current value, unchanged: an id of -1 is never set.
    const QUERY: u32 = u32::MAX;

    impl Switched {
        pub(super) fn enter(c: &Caller) -> io::Result<Switched> {
            let saved = groups()?;
            let refuse = || {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("cannot read the build context as uid {}", c.uid),
                )
            };
            let saved_caps = capget().map_err(|_| refuse())?;
            // Groups and gid first: setting them needs the capabilities a
            // fsuid other than 0 takes away. Nothing has changed if the
            // groups cannot be set; from then on, drop puts everything back.
            let (fsuid, fsgid) = (setfsuid(QUERY), setfsgid(QUERY));
            setgroups(&c.groups).map_err(|_| refuse())?;
            let mut back = Switched {
                fsuid,
                fsgid,
                groups: Some(saved),
                caps: None,
            };
            setfsgid(c.gid);
            if setfsgid(QUERY) != c.gid {
                return Err(refuse());
            }
            setfsuid(c.uid);
            if setfsuid(QUERY) != c.uid {
                return Err(refuse());
            }
            // `setfsuid` clears `CAP_FS_MASK`, not `CAP_SYS_PTRACE`. Drop
            // `CAP_SYS_PTRACE` from the thread's effective set while switched
            // so another user's `/proc/<pid>/root` or `/cwd` cannot be opened.
            if (saved_caps[0].effective & CAP_SYS_PTRACE_BIT) != 0 {
                let mut cur = capget().map_err(|_| refuse())?;
                cur[0].effective &= !CAP_SYS_PTRACE_BIT;
                capset(&cur).map_err(|_| refuse())?;
                back.caps = Some(saved_caps);
            }
            Ok(back)
        }
    }

    impl Drop for Switched {
        fn drop(&mut self) {
            setfsuid(self.fsuid);
            setfsgid(self.fsgid);
            let caps_err = self.caps.as_ref().is_some_and(|c| capset(c).is_err());
            // A thread that cannot get its own credentials back must not
            // go on to write anything.
            if setfsuid(QUERY) != self.fsuid
                || setfsgid(QUERY) != self.fsgid
                || self.groups.as_ref().is_some_and(|g| setgroups(g).is_err())
                || caps_err
            {
                std::process::abort();
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod creds {
    use std::io;

    use super::Caller;

    pub(super) struct Switched;

    impl Switched {
        pub(super) fn enter(_c: &Caller) -> io::Result<Switched> {
            Ok(Switched)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{Control, FilterOpt, walk_root};
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::process::Command::new("chmod")
                .args(["-R", "u+rwx"])
                .arg(&self.0)
                .status();
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("kiri-beneath-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }

    /// A context `ctx` with `a/f`, and next to it `outside/f` holding bytes
    /// that must never come out.
    fn tree(t: &Tmp) -> PathBuf {
        let ctx = t.0.join("ctx");
        std::fs::create_dir_all(ctx.join("a")).unwrap();
        std::fs::write(ctx.join("a/f"), b"inside").unwrap();
        std::fs::create_dir_all(t.0.join("outside")).unwrap();
        std::fs::write(t.0.join("outside/f"), b"SECRET").unwrap();
        ctx
    }

    fn read(r: &Root, rel: &str) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        io::Read::read_to_end(&mut r.open_file(Path::new(rel))?, &mut out)?;
        Ok(out)
    }

    /// Both lookups: openat2 where the kernel has it, and the component walk.
    fn both(f: impl Fn()) {
        f();
        force_component_walk(true);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&f));
        force_component_walk(false);
        r.unwrap();
    }

    #[test]
    fn dotdot_and_links_out_are_refused() {
        let t = tmp("dotdot");
        let ctx = tree(&t);
        symlink(t.0.join("outside"), ctx.join("abs")).unwrap();
        symlink("../outside", ctx.join("up")).unwrap();
        symlink("a", ctx.join("inner")).unwrap();
        let r = Root::open(&ctx, None, &[]).unwrap();
        both(|| {
            assert_eq!(read(&r, "a/f").unwrap(), b"inside");
            assert_eq!(read(&r, "./a/f").unwrap(), b"inside");
            for p in [
                "../outside/f",
                "a/../../outside/f",
                "a/../a/f",
                "/etc/passwd",
                "abs/f",
                "up/f",
                "inner/f",
                "abs",
                "up",
            ] {
                let got = read(&r, p);
                assert!(got.is_err(), "{p} was read: {got:?}");
            }
            for p in ["abs/f", "up/f", "../outside"] {
                assert!(r.lstat(p.as_bytes()).is_err(), "lstat {p}");
                assert!(r.read_dir(p.as_bytes()).is_err(), "read_dir {p}");
                assert!(r.list_xattrs(p.as_bytes()).is_err(), "xattrs {p}");
            }
            // a link inside the context is still there as a link
            let st = r.lstat(b"abs").unwrap();
            assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFLNK);
            assert_eq!(r.readlink(b"up").unwrap(), b"../outside");
            let names: Vec<_> = r
                .read_dir(b"")
                .unwrap()
                .into_iter()
                .map(|(n, _)| n)
                .collect();
            assert_eq!(names, [&b"a"[..], b"abs", b"inner", b"up"]);
        });
    }

    /// macOS refuses the xattr list of a file the caller cannot read, so
    /// the walk meets that before any open; the error is still the open's.
    #[test]
    fn an_unreadable_entry_fails_as_its_open_even_when_its_xattrs_fail_first() {
        if is_root() {
            return;
        }
        let t2 = tmp("xattrfirst2");
        let ctx2 = t2.0.join("ctx");
        std::fs::create_dir_all(&ctx2).unwrap();
        std::fs::write(ctx2.join("noread.txt"), b"SECRET").unwrap();
        std::fs::set_permissions(
            ctx2.join("noread.txt"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let r2 = Root::open(&ctx2, None, &[]).unwrap();
        deny_xattrs(true);
        let got = walk_root(&r2, &FilterOpt::default(), |_| Ok(Control::Continue));
        deny_xattrs(false);
        assert_eq!(
            got.unwrap_err().to_string(),
            format!(
                "open {}: permission denied",
                r2.path().join("noread.txt").display()
            )
        );
    }

    /// What the patterns leave out is never read (BuildKit's client stats
    /// an entry only when it sends it), so an unreadable file or folder
    /// there does not fail the walk, even where the xattr read comes first
    /// and is refused (macOS).
    #[test]
    fn an_unreadable_entry_left_out_is_not_read_even_when_its_xattrs_fail_first() {
        if is_root() {
            return;
        }
        let t = tmp("xattrleftout");
        let ctx = t.0.join("ctx");
        std::fs::create_dir_all(ctx.join("d")).unwrap();
        std::fs::write(ctx.join("d/f"), b"SECRET").unwrap();
        std::fs::write(ctx.join("secret"), b"SECRET").unwrap();
        for p in ["secret", "d"] {
            std::fs::set_permissions(ctx.join(p), std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let r = Root::open(&ctx, None, &[]).unwrap();
        let opt = FilterOpt {
            exclude_patterns: vec![b"secret".to_vec(), b"d".to_vec()],
            ..Default::default()
        };
        let mut sent = Vec::new();
        deny_xattrs(true);
        let got = walk_root(&r, &opt, |e| {
            sent.push(e.path.clone());
            Ok(Control::Continue)
        });
        deny_xattrs(false);
        got.unwrap();
        assert!(sent.is_empty(), "{sent:?}");
    }

    #[test]
    fn a_folder_swapped_for_a_link_after_the_walk_gives_an_error_not_its_bytes() {
        both(|| {
            let t = tmp("swap");
            let ctx = tree(&t);
            let r = Root::open(&ctx, None, &[]).unwrap();
            let mut walked = Vec::new();
            walk_root(&r, &FilterOpt::default(), |e| {
                walked.push(e.clone());
                Ok(Control::Continue)
            })
            .unwrap();
            let f = walked.iter().find(|e| e.path == b"a/f").unwrap().clone();
            // between the walk and the read: `a` becomes a link out
            std::fs::rename(ctx.join("a"), t.0.join("a.old")).unwrap();
            symlink(t.0.join("outside"), ctx.join("a")).unwrap();
            assert!(read(&r, "a/f").is_err());
            assert!(r.lstat(b"a/f").is_err());
            assert!(r.read_dir(b"a").is_err());
            assert!(r.readlink(b"a/f").is_err());
            assert!(r.list_xattrs(b"a/f").is_err());
            let mut sink = Vec::new();
            assert!(super::super::hash_in(&r, Path::new("a/f"), &f, &mut sink).is_err());
            assert!(sink.is_empty());
            // and a relative link the same
            std::fs::remove_file(ctx.join("a")).unwrap();
            symlink("../outside", ctx.join("a")).unwrap();
            assert!(read(&r, "a/f").is_err());
        });
    }

    #[test]
    fn the_copy_reads_no_bytes_through_a_folder_swapped_mid_copy() {
        let t = tmp("copyswap");
        let ctx = tree(&t);
        let dest = t.0.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let r = Root::open(&ctx, None, &[]).unwrap();
        // The filter runs while the copy walks: when it is asked about
        // `a/f`, `a` is turned into a link out of the context.
        let (ctx2, out2) = (ctx.clone(), t.0.clone());
        let swapped = std::sync::atomic::AtomicBool::new(false);
        let filter = move |rel: &Path, _dir: bool| {
            if rel == Path::new("a/f") && !swapped.swap(true, std::sync::atomic::Ordering::SeqCst) {
                std::fs::rename(ctx2.join("a"), out2.join("a.old")).unwrap();
                symlink(out2.join("outside"), ctx2.join("a")).unwrap();
            }
            true
        };
        let act = crate::copy::CopyAction {
            src: "/".into(),
            dest: "/".into(),
            dir_copy_contents: true,
            create_dest_path: true,
            allow_wildcard: true,
            ..Default::default()
        };
        let r2 = crate::copy::copy_in_context(&r, &dest, &act, None, None, Some(&filter));
        let got = std::fs::read(dest.join("a/f")).unwrap_or_default();
        assert_ne!(got, b"SECRET", "bytes from outside the context were copied");
        assert!(r2.is_err(), "the copy went on through the swapped folder");
    }

    // SAFETY (the calls below): plain system calls on this thread.
    #[cfg(target_os = "linux")]
    fn fsuid() -> u32 {
        (unsafe { libc::syscall(libc::SYS_setfsuid, u32::MAX as libc::c_long) }) as u32
    }

    fn is_root() -> bool {
        // SAFETY: no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// Linux only: on macOS the engine runs as the user and never switches
    /// (`needs_switch`), so there is no caller it cannot become; the test
    /// below checks that.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_caller_the_engine_cannot_become_is_refused_not_read_as_the_engine() {
        if is_root() {
            return;
        }
        let t = tmp("refuse");
        let ctx = tree(&t);
        // SAFETY: no preconditions.
        let me = unsafe { libc::geteuid() };
        let other = Caller {
            uid: me + 1,
            gid: me + 1,
            groups: vec![],
        };
        assert!(Root::open(&ctx, Some(other.clone()), &[]).is_err());
        assert!(read_as(Some(&other), &ctx.join("a/f"), 1 << 20).is_err());
        // the engine's own user needs no switch
        let r = Root::open(
            &ctx,
            Some(Caller {
                uid: me,
                gid: me,
                groups: vec![],
            }),
            &[],
        )
        .unwrap();
        assert_eq!(read(&r, "a/f").unwrap(), b"inside");
    }

    /// macOS: the engine runs as the user and makes no switch
    /// (`needs_switch`): a caller is read as the engine is.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn on_macos_every_caller_is_read_as_the_engine_with_no_switch() {
        let t = tmp("noswitch");
        let ctx = tree(&t);
        // SAFETY: no preconditions.
        let me = unsafe { libc::geteuid() };
        let other = Caller {
            uid: me + 1,
            gid: me + 1,
            groups: vec![],
        };
        let r = Root::open(&ctx, Some(other.clone()), &[]).unwrap();
        assert_eq!(r.caller(), None);
        assert_eq!(read(&r, "a/f").unwrap(), b"inside");
        assert_eq!(
            read_as(Some(&other), &ctx.join("a/f"), 1 << 20).unwrap(),
            b"inside"
        );
    }

    /// A file named on the command line (`-f`) is read by the engine,
    /// which is root and long-lived, not by a client: only a regular file
    /// outside /proc and /sys, never more than the limit (one byte over,
    /// so the caller can say it is too big). /dev/zero, /dev/urandom or a
    /// fifo nobody writes would otherwise exhaust or hold the engine, and
    /// /proc/self would be the engine's own.
    #[test]
    fn a_named_file_is_read_only_when_regular_and_bounded() {
        let t = tmp("named");
        let t = &t.0;
        std::fs::write(t.join("f"), b"0123456789").unwrap();
        assert_eq!(read_as(None, &t.join("f"), 100).unwrap(), b"0123456789");
        assert_eq!(read_as(None, &t.join("f"), 4).unwrap(), b"01234");
        // a link to a regular file is followed, as a client follows it
        std::os::unix::fs::symlink(t.join("f"), t.join("l")).unwrap();
        assert_eq!(read_as(None, &t.join("l"), 100).unwrap(), b"0123456789");
        // a fifo nobody writes is refused at once, never waited on
        let p = cstr(t.join("p").as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(p.as_ptr(), 0o644) }, 0);
        let began = std::time::Instant::now();
        assert!(read_as(None, &t.join("p"), 100).is_err());
        assert!(
            began.elapsed() < std::time::Duration::from_secs(2),
            "waited on the fifo"
        );
        for dev in ["/dev/zero", "/dev/urandom"] {
            let e = read_as(None, Path::new(dev), 100).unwrap_err();
            assert!(e.to_string().contains("not a regular file"), "{dev}: {e}");
        }
        #[cfg(target_os = "linux")]
        {
            assert!(
                read_as(None, Path::new("/proc/self/status"), 1 << 20).is_err(),
                "the engine's own /proc"
            );
            // a magic link to one of the engine's own descriptors, directly and through a link
            let f = std::fs::File::open(t.join("f")).unwrap();
            let magic = PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
            assert!(read_as(None, &magic, 100).is_err(), "{}", magic.display());
            std::os::unix::fs::symlink(&magic, t.join("m")).unwrap();
            assert!(read_as(None, &t.join("m"), 100).is_err());
            std::os::unix::fs::symlink("/proc/self/environ", t.join("e")).unwrap();
            assert!(read_as(None, &t.join("e"), 1 << 20).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    const U: u32 = 4243;
    #[cfg(target_os = "linux")]
    const G: u32 = 4242;

    #[cfg(target_os = "linux")]
    fn chown(p: &Path, uid: u32, gid: u32) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::lchown(c.as_ptr(), uid, gid) }, 0);
    }

    #[cfg(target_os = "linux")]
    fn mode(p: &Path, m: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }

    /// The kernel decides, as the caller: mode bits, supplementary groups,
    /// an ACL. Run as root only (the engine's case); as anyone else there
    /// is no switch to test.
    #[test]
    #[cfg(target_os = "linux")]
    fn reads_are_the_callers_by_the_kernel() {
        if !is_root() {
            return;
        }
        let t = tmp("caller");
        let ctx = tree(&t);
        mode(&t.0, 0o755);
        std::fs::write(ctx.join("open"), b"o").unwrap();
        std::fs::write(ctx.join("secret"), b"s").unwrap();
        mode(&ctx.join("secret"), 0o600);
        std::fs::write(ctx.join("grp"), b"g").unwrap();
        chown(&ctx.join("grp"), 0, G);
        mode(&ctx.join("grp"), 0o640);
        std::fs::create_dir_all(ctx.join("closed/x")).unwrap();
        mode(&ctx.join("closed"), 0o700);
        std::fs::create_dir_all(ctx.join("nosearch")).unwrap();
        std::fs::write(ctx.join("nosearch/f"), b"n").unwrap();
        mode(&ctx.join("nosearch"), 0o744);
        let with_group = Caller {
            uid: U,
            gid: U,
            groups: vec![G],
        };
        let without = Caller {
            uid: U,
            gid: U,
            groups: vec![],
        };
        let r = Root::open(&ctx, Some(with_group.clone()), &[]).unwrap();
        let denied =
            |e: io::Result<Vec<u8>>| e.err().and_then(|e| e.raw_os_error()) == Some(libc::EACCES);
        assert_eq!(read(&r, "open").unwrap(), b"o");
        assert!(denied(read(&r, "secret")));
        assert_eq!(read(&r, "grp").unwrap(), b"g");
        assert!(r.read_dir(b"closed").is_err());
        assert!(r.lstat(b"nosearch/f").is_err());
        assert!(r.read_dir(b"nosearch").is_ok());
        assert_eq!(fsuid(), 0, "the thread is back to the engine's own");
        let r2 = Root::open(&ctx, Some(without), &[]).unwrap();
        assert!(denied(read(&r2, "grp")));
        // an ACL that leaves this one user out (system.posix_acl_access:
        // version 2, then tag, perm, id per entry)
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 6u16, u32::MAX),
            (0x02, 0, U),
            (0x04, 4, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 4, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        std::fs::write(ctx.join("acl"), b"a").unwrap();
        mode(&ctx.join("acl"), 0o644);
        let c = CString::new(ctx.join("acl").as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-terminated path and name, a buffer of its length.
        let set = unsafe {
            libc::setxattr(
                c.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        if set == 0 {
            assert!(denied(read(&r, "acl")), "the ACL was not applied");
            let other = Root::open(
                &ctx,
                Some(Caller {
                    uid: U + 1,
                    gid: U + 1,
                    groups: vec![],
                }),
                &[],
            )
            .unwrap();
            assert_eq!(read(&other, "acl").unwrap(), b"a");
        } else {
            eprintln!(
                "no POSIX ACLs on this file system: {}",
                io::Error::last_os_error()
            );
        }
    }

    /// Only the thread making a lookup runs as the caller, and only for
    /// that call: a thread writing at the same time (as the layer store
    /// does) creates its files as the engine.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_writer_thread_never_has_the_callers_credentials() {
        if !is_root() {
            return;
        }
        let t = tmp("writer");
        let ctx = tree(&t);
        mode(&t.0, 0o755);
        let r = Root::open(
            &ctx,
            Some(Caller {
                uid: U,
                gid: U,
                groups: vec![G],
            }),
            &[],
        )
        .unwrap();
        let out = t.0.join("store");
        std::fs::create_dir_all(&out).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let w = s.spawn(|| {
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    assert_eq!(fsuid(), 0);
                    std::fs::write(out.join(n.to_string()), b"x").unwrap();
                    n += 1;
                }
                n
            });
            for _ in 0..2000 {
                r.lstat(b"a/f").unwrap();
                read(&r, "a/f").unwrap();
                assert_eq!(fsuid(), 0);
                // and the same thread writes as the engine right after
                std::fs::write(t.0.join("own"), b"x").unwrap();
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(w.join().unwrap() > 0);
        });
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(t.0.join("own")).unwrap().uid(), 0);
        for e in std::fs::read_dir(&out).unwrap() {
            let md = e.unwrap().metadata().unwrap();
            assert_eq!((md.uid(), md.gid()), (0, 0));
        }
    }

    #[test]
    fn root_open_refuses_proc_magic_links_and_lexical_virtual_fs() {
        assert!(super::super::index::lexical_virtual_fs(Path::new("/proc/self/root/tmp")));
        assert!(super::super::index::lexical_virtual_fs(Path::new("/tmp/../proc/1/root")));
        assert!(super::super::index::lexical_virtual_fs(Path::new("/sys/fs/cgroup")));
        assert!(!super::super::index::lexical_virtual_fs(Path::new("/tmp/proc-data")));

        assert!(matches!(
            Root::open(Path::new("/proc/self/root/tmp"), None, &[]),
            Err(ContextError::Refused(_))
        ));

        #[cfg(target_os = "linux")]
        {
            let t = tmp("magiclink");
            let link = t.0.join("hop");
            std::os::unix::fs::symlink("/proc/self/root/tmp", &link).unwrap();
            let err = Root::open(&link, None, &[]).unwrap_err();
            assert!(
                matches!(err, ContextError::Io(_, _) | ContextError::Refused(_)),
                "symlink through /proc/self/root must be refused, got {err:?}"
            );
            // Relative and chained symlinks must also be refused by open_no_magiclinks_fallback.
            let rel_link = t.0.join("rel-hop");
            std::os::unix::fs::symlink("../../../../../../../../../../proc/self/root/tmp", &rel_link)
                .unwrap();
            assert_eq!(
                open_no_magiclinks_fallback(&rel_link, ROOT_FLAGS | libc::O_DIRECTORY | libc::O_CLOEXEC)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP)
            );
            let chain = t.0.join("chain-hop");
            std::os::unix::fs::symlink(&rel_link, &chain).unwrap();
            assert_eq!(
                open_no_magiclinks_fallback(&chain, ROOT_FLAGS | libc::O_DIRECTORY | libc::O_CLOEXEC)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ELOOP)
            );
            // Valid directory and regular file open cleanly via the fallback.
            let ok_file = t.0.join("ok.df");
            std::fs::write(&ok_file, b"FROM scratch\n").unwrap();
            assert!(
                open_no_magiclinks_fallback(&t.0, ROOT_FLAGS | libc::O_DIRECTORY | libc::O_CLOEXEC)
                    .is_ok()
            );
            assert!(
                open_no_magiclinks_fallback(&ok_file, libc::O_RDONLY | libc::O_CLOEXEC).is_ok()
            );
            // Genuine missing file preserves ENOENT.
            assert_eq!(
                open_no_magiclinks_fallback(&t.0.join("missing.df"), libc::O_RDONLY | libc::O_CLOEXEC)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
    }

    #[test]
    fn read_as_checked_refuses_dockerfile_in_refused_dir_and_symlinks() {
        let t = tmp("df-refused");
        let secret_dir = t.0.join("engine-state");
        std::fs::create_dir_all(&secret_dir).unwrap();
        let secret_file = secret_dir.join("secret.txt");
        std::fs::write(&secret_file, b"top-secret").unwrap();
        let link = t.0.join("Dockerfile");
        std::os::unix::fs::symlink(&secret_file, &link).unwrap();

        let err1 = read_as_checked(None, &secret_file, std::slice::from_ref(&secret_dir), 4096)
            .unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::PermissionDenied);

        let err2 = read_as_checked(None, &link, std::slice::from_ref(&secret_dir), 4096)
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::PermissionDenied);

        let ok_file = t.0.join("ok.df");
        std::fs::write(&ok_file, b"FROM scratch\n").unwrap();
        assert_eq!(
            read_as_checked(None, &ok_file, std::slice::from_ref(&secret_dir), 4096).unwrap(),
            b"FROM scratch\n"
        );
        // Mismatched expected (dev, ino) refuses both Root::open_verified and read_as_checked_verified.
        assert!(Root::open_verified(&t.0, None, &[], Some((0, 0))).is_err());
        let err3 = read_as_checked_verified(None, &ok_file, &[], Some((0, 0)), 4096).unwrap_err();
        assert_eq!(err3.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn switched_drops_cap_sys_ptrace_and_restores_on_exit() {
        if !is_root() {
            return;
        }
        let before = super::creds::capget().unwrap();
        let had_ptrace = (before[0].effective & super::creds::CAP_SYS_PTRACE_BIT) != 0;
        let caller = Caller {
            uid: U,
            gid: U,
            groups: vec![G],
        };
        let inside_has_ptrace = with(Some(&caller), || {
            let cur = super::creds::capget()?;
            Ok((cur[0].effective & super::creds::CAP_SYS_PTRACE_BIT) != 0)
        })
        .unwrap();
        assert!(!inside_has_ptrace, "CAP_SYS_PTRACE must be cleared while switched");
        let after = super::creds::capget().unwrap();
        assert_eq!(
            (after[0].effective & super::creds::CAP_SYS_PTRACE_BIT) != 0,
            had_ptrace,
            "CAP_SYS_PTRACE must be restored on drop"
        );
    }
}
