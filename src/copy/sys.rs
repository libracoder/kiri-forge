//! The system calls the file actions make, on string paths, with the errno
//! kept so errors read like Go's.

use std::ffi::CString;

use std::io::{Read, Write};

use super::error::Error;
use super::tree::{self, Tree};

pub(crate) type SysResult<T> = Result<T, i32>;

// File type bits as u32 on every platform (mode_t is u16 on macOS).
#[allow(clippy::unnecessary_cast)]
mod ifmt {
    pub(crate) const S_IFMT: u32 = libc::S_IFMT as u32;
    pub(crate) const S_IFDIR: u32 = libc::S_IFDIR as u32;
    pub(crate) const S_IFREG: u32 = libc::S_IFREG as u32;
    pub(crate) const S_IFLNK: u32 = libc::S_IFLNK as u32;
    pub(crate) const S_IFCHR: u32 = libc::S_IFCHR as u32;
    pub(crate) const S_IFBLK: u32 = libc::S_IFBLK as u32;
    pub(crate) const S_IFIFO: u32 = libc::S_IFIFO as u32;
    pub(crate) const S_IFSOCK: u32 = libc::S_IFSOCK as u32;
}
pub(crate) use ifmt::*;

/// A device number from its parts.
#[cfg(target_os = "linux")]
pub(crate) fn makedev(major: u32, minor: u32) -> u64 {
    libc::makedev(major, minor)
}

/// A device number from its parts (macOS: 8 bits major, 24 bits minor).
#[cfg(not(target_os = "linux"))]
pub(crate) fn makedev(major: u32, minor: u32) -> u64 {
    (((major & 0xff) << 24) | (minor & 0xff_ffff)) as u64
}

/// The parts of a device number (Linux encoding).
#[cfg(target_os = "linux")]
pub(crate) fn major(dev: u64) -> u32 {
    libc::major(dev as libc::dev_t)
}
#[cfg(target_os = "linux")]
pub(crate) fn minor(dev: u64) -> u32 {
    libc::minor(dev as libc::dev_t)
}

/// The parts of a device number (macOS encoding).
#[cfg(not(target_os = "linux"))]
pub(crate) fn major(dev: u64) -> u32 {
    ((dev >> 24) & 0xff) as u32
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn minor(dev: u64) -> u32 {
    (dev & 0xff_ffff) as u32
}

/// Where a path goes: a tree's (with the rest of the path), or the host.
/// A path under a handle that is no longer live goes nowhere.
enum At<'p> {
    Tree(Tree, &'p str),
    Host,
}

fn at(p: &str) -> SysResult<At<'_>> {
    match tree::find(p) {
        Some((t, rest)) => Ok(At::Tree(t, rest)),
        None if tree::is_handle(p) => Err(libc::ENOENT),
        None => Ok(At::Host),
    }
}

/// Two paths for one call: both in the same tree, or both on the host.
fn at2<'p>(a: &'p str, b: &'p str) -> SysResult<Option<(Tree, &'p str, &'p str)>> {
    match (at(a)?, at(b)?) {
        (At::Host, At::Host) => Ok(None),
        (At::Tree(t, x), At::Tree(u, y)) if t.path() == u.path() => Ok(Some((t, x, y))),
        _ => Err(libc::EXDEV),
    }
}

fn cstr(p: &str) -> SysResult<CString> {
    CString::new(p).map_err(|_| libc::EINVAL)
}

fn last() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// File status from lstat or stat.
#[derive(Clone, Copy)]
pub(crate) struct Stat(pub(crate) libc::stat);

impl std::fmt::Debug for Stat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Stat(mode={:o})", self.0.st_mode)
    }
}

// The casts are no-ops on Linux and needed on macOS, where the stat
// fields have other widths.
#[allow(clippy::unnecessary_cast)]
impl Stat {
    pub(crate) fn fmt(&self) -> u32 {
        self.mode() & S_IFMT
    }
    /// The whole mode, type bits included.
    pub(crate) fn mode(&self) -> u32 {
        self.0.st_mode as u32
    }
    pub(crate) fn is_dir(&self) -> bool {
        self.fmt() == S_IFDIR
    }
    pub(crate) fn is_symlink(&self) -> bool {
        self.fmt() == S_IFLNK
    }
    pub(crate) fn is_reg(&self) -> bool {
        self.fmt() == S_IFREG
    }
    /// Permission bits plus setuid, setgid and sticky.
    pub(crate) fn perm(&self) -> u32 {
        self.mode() & 0o7777
    }
    pub(crate) fn uid(&self) -> u32 {
        self.0.st_uid
    }
    pub(crate) fn gid(&self) -> u32 {
        self.0.st_gid
    }
    pub(crate) fn size(&self) -> i64 {
        self.0.st_size as i64
    }
    pub(crate) fn ino(&self) -> u64 {
        self.0.st_ino as u64
    }
    pub(crate) fn nlink(&self) -> u64 {
        self.0.st_nlink as u64
    }
    pub(crate) fn rdev(&self) -> u64 {
        self.0.st_rdev as u64
    }
    pub(crate) fn atime(&self) -> libc::timespec {
        libc::timespec {
            tv_sec: self.0.st_atime,
            tv_nsec: self.0.st_atime_nsec,
        }
    }
    pub(crate) fn mtime(&self) -> libc::timespec {
        libc::timespec {
            tv_sec: self.0.st_mtime,
            tv_nsec: self.0.st_mtime_nsec,
        }
    }
    /// What must be unchanged for a hash of the file's bytes to stay valid.
    pub(crate) fn identity(&self) -> [i64; 8] {
        let s = &self.0;
        [
            s.st_dev as i64,
            s.st_ino as i64,
            s.st_size as i64,
            s.st_mtime as i64,
            s.st_mtime_nsec as i64,
            s.st_ctime as i64,
            s.st_ctime_nsec as i64,
            s.st_mode as i64,
        ]
    }
}

pub(crate) fn lstat(p: &str) -> SysResult<Stat> {
    if let At::Tree(t, r) = at(p)? {
        return t.lstat(r);
    }
    let c = cstr(p)?;
    // SAFETY: an all-zero stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated and st is writable.
    if unsafe { libc::lstat(c.as_ptr(), &mut st) } != 0 {
        return Err(last());
    }
    Ok(Stat(st))
}

pub(crate) fn stat(p: &str) -> SysResult<Stat> {
    if let At::Tree(t, r) = at(p)? {
        return t.stat(r);
    }
    let c = cstr(p)?;
    // SAFETY: an all-zero stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: c is NUL-terminated and st is writable.
    if unsafe { libc::stat(c.as_ptr(), &mut st) } != 0 {
        return Err(last());
    }
    Ok(Stat(st))
}

fn check(r: libc::c_int) -> SysResult<()> {
    if r != 0 { Err(last()) } else { Ok(()) }
}

pub(crate) fn mkdir(p: &str, mode: u32) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.mkdir(r, mode);
    }
    let c = cstr(p)?;
    // SAFETY: c is NUL-terminated.
    check(unsafe { libc::mkdir(c.as_ptr(), mode as libc::mode_t) })
}

pub(crate) fn chmod(p: &str, mode: u32) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.chmod(r, mode);
    }
    let c = cstr(p)?;
    // SAFETY: c is NUL-terminated.
    check(unsafe { libc::chmod(c.as_ptr(), mode as libc::mode_t) })
}

pub(crate) fn lchown(p: &str, uid: u32, gid: u32) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.lchown(r, uid, gid);
    }
    let c = cstr(p)?;
    // SAFETY: c is NUL-terminated.
    check(unsafe { libc::lchown(c.as_ptr(), uid, gid) })
}

/// utimensat with AT_SYMLINK_NOFOLLOW.
pub(crate) fn lutimes(p: &str, atime: libc::timespec, mtime: libc::timespec) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.utimes(r, atime, mtime, false);
    }
    let c = cstr(p)?;
    let t = [atime, mtime];
    // SAFETY: c is NUL-terminated and t holds two timespecs.
    check(unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            t.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })
}

/// utimensat following a symlink (Go's os.Chtimes).
pub(crate) fn utimes(p: &str, atime: libc::timespec, mtime: libc::timespec) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.utimes(r, atime, mtime, true);
    }
    let c = cstr(p)?;
    let t = [atime, mtime];
    // SAFETY: c is NUL-terminated and t holds two timespecs.
    check(unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), t.as_ptr(), 0) })
}

pub(crate) fn mknod(p: &str, mode: u32, dev: u64) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.mknod(r, mode, dev);
    }
    let c = cstr(p)?;
    // SAFETY: c is NUL-terminated.
    check(unsafe { libc::mknod(c.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) })
}

pub(crate) fn symlink(target: &str, p: &str) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.symlink(target, r);
    }
    let (t, c) = (cstr(target)?, cstr(p)?);
    // SAFETY: both are NUL-terminated.
    check(unsafe { libc::symlink(t.as_ptr(), c.as_ptr()) })
}

pub(crate) fn link(old: &str, new: &str) -> SysResult<()> {
    if let Some((t, o, n)) = at2(old, new)? {
        return t.link(o, n);
    }
    let (o, n) = (cstr(old)?, cstr(new)?);
    // SAFETY: both are NUL-terminated.
    check(unsafe { libc::link(o.as_ptr(), n.as_ptr()) })
}

pub(crate) fn rename(old: &str, new: &str) -> SysResult<()> {
    if let Some((t, o, n)) = at2(old, new)? {
        return t.rename(o, n);
    }
    let (o, n) = (cstr(old)?, cstr(new)?);
    // SAFETY: both are NUL-terminated.
    check(unsafe { libc::rename(o.as_ptr(), n.as_ptr()) })
}

pub(crate) fn unlink(p: &str) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.unlink(r);
    }
    let c = cstr(p)?;
    // SAFETY: c is NUL-terminated.
    check(unsafe { libc::unlink(c.as_ptr()) })
}

pub(crate) fn rmdir(p: &str) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.rmdir(r);
    }
    let c = cstr(p)?;
    // SAFETY: c is NUL-terminated.
    check(unsafe { libc::rmdir(c.as_ptr()) })
}

pub(crate) fn readlink(p: &str) -> SysResult<String> {
    if let At::Tree(t, r) = at(p)? {
        return t.readlink(r);
    }
    let t = std::fs::read_link(p).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    t.into_os_string().into_string().map_err(|_| libc::EILSEQ)
}

/// Names in a directory, sorted bytewise as Go's os.ReadDir returns them.
pub(crate) fn read_dir(p: &str) -> SysResult<Vec<String>> {
    if let At::Tree(t, r) = at(p)? {
        return t.read_dir(r);
    }
    let rd = std::fs::read_dir(p).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    let mut names = Vec::new();
    for e in rd {
        let e = e.map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        // Paths are handled as text like the Go code does; a name that is
        // not UTF-8 is refused rather than mangled.
        names.push(e.file_name().into_string().map_err(|_| libc::EILSEQ)?);
    }
    names.sort();
    Ok(names)
}

/// Go's os.Remove: unlink, and rmdir when that says it is a directory.
pub(crate) fn remove(p: &str) -> Result<(), Error> {
    match unlink(p) {
        Ok(()) => Ok(()),
        Err(e1) => match rmdir(p) {
            Ok(()) => Ok(()),
            Err(e2) => Err(Error::path(
                "remove",
                p,
                if e2 == libc::ENOTDIR { e1 } else { e2 },
            )),
        },
    }
}

/// Go's os.RemoveAll: removes `p` and everything below it; a missing path
/// is not an error. Symlinks are removed, never followed. The folders
/// being emptied are a stack, not a recursion: a tree of any depth is
/// removed on any thread's stack.
pub(crate) fn remove_all(p: &str) -> Result<(), Error> {
    let mut emptying: Vec<(String, std::vec::IntoIter<String>)> = Vec::new();
    let mut next = Some(p.to_owned());
    loop {
        if let Some(p) = next.take() {
            let st = match lstat(&p) {
                Ok(st) => Some(st),
                Err(libc::ENOENT) => None,
                Err(e) => return Err(Error::path("lstat", &p, e)),
            };
            if st.is_none() {
                // gone already: nothing to remove
            } else if st.is_some_and(|st| st.is_dir()) {
                let names = read_dir(&p).map_err(|e| Error::path("open", &p, e))?;
                emptying.push((p, names.into_iter()));
            } else {
                unlink(&p).or_else(|e| {
                    if e == libc::ENOENT {
                        Ok(())
                    } else {
                        Err(Error::path("unlinkat", &p, e))
                    }
                })?;
            }
        }
        let Some((dir, names)) = emptying.last_mut() else {
            return Ok(());
        };
        match names.next() {
            Some(n) => next = Some(format!("{dir}/{n}")),
            None => {
                let (dir, _) = emptying.pop().expect("a folder being emptied");
                rmdir(&dir).or_else(|e| {
                    if e == libc::ENOENT {
                        Ok(())
                    } else {
                        Err(Error::path("unlinkat", &dir, e))
                    }
                })?;
            }
        }
    }
}

// The xattr calls on a symlink itself: the l* calls on Linux, the plain
// ones with XATTR_NOFOLLOW on macOS.
//
// SAFETY (all six): the callers pass NUL-terminated names and a buffer
// valid for `n` bytes (or null with n = 0).
#[cfg(target_os = "linux")]
unsafe fn x_list(p: *const libc::c_char, b: *mut libc::c_char, n: usize) -> isize {
    // SAFETY: see above.
    unsafe { libc::llistxattr(p, b, n) }
}
#[cfg(target_os = "linux")]
unsafe fn x_get(
    p: *const libc::c_char,
    k: *const libc::c_char,
    b: *mut libc::c_void,
    n: usize,
) -> isize {
    // SAFETY: see above.
    unsafe { libc::lgetxattr(p, k, b, n) }
}
#[cfg(target_os = "linux")]
unsafe fn x_set(
    p: *const libc::c_char,
    k: *const libc::c_char,
    b: *const libc::c_void,
    n: usize,
) -> libc::c_int {
    // SAFETY: see above.
    unsafe { libc::lsetxattr(p, k, b, n, 0) }
}
#[cfg(target_os = "macos")]
unsafe fn x_list(p: *const libc::c_char, b: *mut libc::c_char, n: usize) -> isize {
    // SAFETY: see above.
    unsafe { libc::listxattr(p, b, n, libc::XATTR_NOFOLLOW) }
}
#[cfg(target_os = "macos")]
unsafe fn x_get(
    p: *const libc::c_char,
    k: *const libc::c_char,
    b: *mut libc::c_void,
    n: usize,
) -> isize {
    // SAFETY: see above.
    unsafe { libc::getxattr(p, k, b, n, 0, libc::XATTR_NOFOLLOW) }
}
#[cfg(target_os = "macos")]
unsafe fn x_set(
    p: *const libc::c_char,
    k: *const libc::c_char,
    b: *const libc::c_void,
    n: usize,
) -> libc::c_int {
    // SAFETY: see above.
    unsafe { libc::setxattr(p, k, b, n, 0, libc::XATTR_NOFOLLOW) }
}

/// Extended attribute names of `p`, not following a symlink.
pub(crate) fn llistxattr(p: &str) -> SysResult<Vec<String>> {
    if let At::Tree(t, r) = at(p)? {
        return t.listxattr(r);
    }
    let c = cstr(p)?;
    // SAFETY: a null buffer of size 0 asks for the size.
    let n = unsafe { x_list(c.as_ptr(), std::ptr::null_mut(), 0) };
    if n < 0 {
        let e = last();
        return if e == libc::ENOTSUP {
            Ok(Vec::new())
        } else {
            Err(e)
        };
    }
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; n as usize];
    // SAFETY: buf has room for n bytes.
    let n = unsafe { x_list(c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(last());
    }
    buf.truncate(n as usize);
    // macOS's own attributes (`com.apple.provenance` is on every file a
    // process makes there) stay behind, as BuildKit's client leaves them
    // (`loadXattr`) and as the context walk does. No Linux name has that
    // form: every one there starts with its namespace.
    Ok(buf
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty() && !s.starts_with(b"com.apple."))
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

pub(crate) fn lgetxattr(p: &str, name: &str) -> SysResult<Vec<u8>> {
    if let At::Tree(t, r) = at(p)? {
        return t.getxattr(r, name);
    }
    let (c, k) = (cstr(p)?, cstr(name)?);
    // SAFETY: a null buffer of size 0 asks for the size.
    let n = unsafe { x_get(c.as_ptr(), k.as_ptr(), std::ptr::null_mut(), 0) };
    if n < 0 {
        return Err(last());
    }
    let mut buf = vec![0u8; n as usize];
    // SAFETY: buf has room for n bytes.
    let n = unsafe { x_get(c.as_ptr(), k.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(last());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

pub(crate) fn lsetxattr(p: &str, name: &str, value: &[u8]) -> SysResult<()> {
    if let At::Tree(t, r) = at(p)? {
        return t.setxattr(r, name, value);
    }
    let (c, k) = (cstr(p)?, cstr(name)?);
    // SAFETY: both are NUL-terminated and value is a valid buffer.
    check(unsafe { x_set(c.as_ptr(), k.as_ptr(), value.as_ptr().cast(), value.len()) })
}

fn io_err(e: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(e)
}

/// Opens a file to read, following a symlink, with its status (fstat of
/// what was opened). A tree's folder or special file reads as empty.
pub(crate) fn open_read(p: &str) -> std::io::Result<(Stat, Box<dyn Read + Send>)> {
    if let At::Tree(t, r) = at(p).map_err(io_err)? {
        return t.open(r).map_err(io_err);
    }
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open(p)?;
    // SAFETY: an all-zero stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the fd is open for the life of f and st is writable.
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((Stat(st), Box::new(f)))
}

/// open(2) with O_WRONLY|O_CREAT|O_TRUNC, plus O_EXCL with `excl`; a new
/// file gets `mode` less the umask.
pub(crate) fn create(p: &str, mode: u32, excl: bool) -> std::io::Result<Box<dyn Write>> {
    if let At::Tree(t, r) = at(p).map_err(io_err)? {
        return t.create(r, mode, excl);
    }
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).mode(mode);
    if excl {
        o.create_new(true);
    } else {
        o.create(true).truncate(true);
    }
    Ok(Box::new(o.open(p)?))
}

/// A callback that sees the bytes of a copy as they are read.
pub(crate) type Chunks<'a> = &'a mut dyn FnMut(&[u8]);

/// What [`copy_file`] failed at: the op (`open`, `read`, `write`), whether
/// on the source, and the error.
pub(crate) struct CopyFail {
    pub(crate) op: &'static str,
    pub(crate) on_source: bool,
    pub(crate) err: std::io::Error,
}

/// `src` into the tree file `dst` by path, unread, with the size and
/// sha256 an index vouches for; false (nothing done) when `dst` is not in
/// a tree or `src` is.
pub(crate) fn put_vouched(
    src: &str,
    ctx: Option<(crate::context::Root, std::path::PathBuf)>,
    dst: &str,
    size: u64,
    sha256: [u8; 32],
) -> Result<bool, CopyFail> {
    let fail = |op, on_source| move |err| CopyFail { op, on_source, err };
    let At::Tree(t, r) = at(dst).map_err(io_err).map_err(fail("open", false))? else {
        return Ok(false);
    };
    if matches!(
        at(src).map_err(io_err).map_err(fail("open", true))?,
        At::Tree(..)
    ) {
        return Ok(false);
    }
    t.put_vouched_file(r, src, ctx, size, sha256)
        .map_err(io_err)
        .map_err(fail("open", false))?;
    Ok(true)
}

/// The bytes of `src` into a new or truncated file `dst` (0666 less the
/// umask when new), read once; `each`, when given, sees every chunk. Into
/// a tree nothing is written: a tree's file shares the source's bytes (read
/// only for `each`), and a host file is kept by path with the sha256 of
/// what was read.
/// `open_src` opens the source as the copy reads it (beneath the context's
/// handle for the build context).
pub(crate) fn copy_file(
    src: &str,
    ctx: Option<(crate::context::Root, std::path::PathBuf)>,
    open_src: &dyn Fn() -> std::io::Result<Box<dyn Read + Send>>,
    dst: &str,
    mut each: Option<Chunks<'_>>,
) -> Result<(), CopyFail> {
    let fail = |op, on_source| move |err| CopyFail { op, on_source, err };
    if let At::Tree(t, r) = at(dst).map_err(io_err).map_err(fail("open", false))? {
        if let At::Tree(s, sr) = at(src).map_err(io_err).map_err(fail("open", true))? {
            let body = s.body(sr).map_err(io_err).map_err(fail("open", true))?;
            if let Some(each) = each {
                let mut rd = body.open().map_err(fail("open", true))?;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = rd.read(&mut buf).map_err(fail("read", true))?;
                    if n == 0 {
                        break;
                    }
                    each(&buf[..n]);
                }
            }
            return t
                .put_body(r, 0o666, false, body)
                .map_err(io_err)
                .map_err(fail("open", false));
        }
        let mut sink = |b: &[u8]| {
            if let Some(e) = each.as_mut() {
                e(b);
            }
        };
        let rd = open_src().map_err(fail("open", true))?;
        return t.put_host_file(r, src, ctx, rd, 0o666, &mut sink);
    }
    let mut s = open_src().map_err(fail("open", true))?;
    let mut d = create(dst, 0o666, false).map_err(fail("open", false))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = s.read(&mut buf).map_err(fail("read", true))?;
        if n == 0 {
            break;
        }
        d.write_all(&buf[..n]).map_err(fail("write", false))?;
        if let Some(e) = each.as_mut() {
            e(&buf[..n]);
        }
    }
    Ok(())
}

/// Which entries of a source tree a copy may see: everything, or what the
/// caller's filter (a `.dockerignore` matcher, say) lets through. A hidden
/// entry looks like a missing one; a hidden directory hides all below it.
///
/// It is also how the source tree is read. For the build context (`ctx`)
/// every lookup goes beneath the folder's handle as the build's caller
/// (`context::Root`); a stage's root or a destination is read by path.
#[derive(Clone, Copy)]
pub(crate) struct Visible<'a> {
    root: &'a str,
    f: Option<&'a super::SourceFilter>,
    ctx: Option<&'a crate::context::Root>,
}

fn errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

impl<'a> Visible<'a> {
    pub(crate) const ALL: Visible<'static> = Visible {
        root: "",
        f: None,
        ctx: None,
    };

    pub(crate) fn new(root: &'a str, f: Option<&'a super::SourceFilter>) -> Visible<'a> {
        Visible { root, f, ctx: None }
    }

    /// Reads the source through the context's handle.
    pub(crate) fn in_context(mut self, ctx: Option<&'a crate::context::Root>) -> Visible<'a> {
        self.ctx = ctx;
        self
    }

    /// Whether the source is the build context (read through its handle).
    pub(crate) fn reads_context(&self) -> bool {
        self.ctx.is_some()
    }

    /// `p` paired with the context's open handle, when reading from one.
    pub(crate) fn context_file(
        &self,
        p: &str,
    ) -> SysResult<Option<(crate::context::Root, std::path::PathBuf)>> {
        match self.ctx {
            None => Ok(None),
            Some(c) => Ok(Some((c.clone(), std::path::PathBuf::from(self.rel(p)?)))),
        }
    }

    /// Whether `p` (a full path) is hidden, given whether it is a directory.
    pub(crate) fn hides(&self, p: &str, is_dir: bool) -> bool {
        let Some(f) = self.f else { return false };
        let Some(rel) = p.strip_prefix(self.root).and_then(|r| r.strip_prefix('/')) else {
            return false;
        };
        if rel.is_empty() {
            return false;
        }
        let parts: Vec<&str> = rel.split('/').collect();
        for i in 1..parts.len() {
            if !f(std::path::Path::new(&parts[..i].join("/")), true) {
                return true;
            }
        }
        !f(std::path::Path::new(rel), is_dir)
    }

    /// [`Visible::hides`] for an entry of a folder already found visible
    /// (so every folder above it is): only the entry itself is asked
    /// about. The walks of a tree check each entry as they reach it, so
    /// asking about every folder above each one again would make a deep
    /// tree's walk cost the square of its depth for every entry.
    pub(crate) fn hides_entry(&self, p: &str, is_dir: bool) -> bool {
        let Some(f) = self.f else { return false };
        let Some(rel) = p.strip_prefix(self.root).and_then(|r| r.strip_prefix('/')) else {
            return false;
        };
        !rel.is_empty() && !f(std::path::Path::new(rel), is_dir)
    }

    /// `p` relative to the context, for a read through its handle; a path
    /// that is not inside it is refused.
    fn rel<'p>(&self, p: &'p str) -> SysResult<&'p str> {
        let rest = p.strip_prefix(self.root).ok_or(libc::EXDEV)?;
        if rest.is_empty() {
            return Ok("");
        }
        // the copy's joins can leave `//` after the root
        rest.strip_prefix('/')
            .map(|r| r.trim_start_matches('/').trim_end_matches('/'))
            .ok_or(libc::EXDEV)
    }

    /// lstat that reports a hidden entry as missing.
    pub(crate) fn lstat(&self, p: &str) -> SysResult<Stat> {
        let st = self.lstat_raw(p)?;
        if self.hides(p, st.is_dir()) {
            return Err(libc::ENOENT);
        }
        Ok(st)
    }

    /// lstat of a source entry, hidden or not.
    pub(crate) fn lstat_raw(&self, p: &str) -> SysResult<Stat> {
        match self.ctx {
            None => lstat(p),
            Some(c) => c.lstat(self.rel(p)?.as_bytes()).map(Stat).map_err(errno),
        }
    }

    /// stat of a source folder. Through the context's handle a link is
    /// not followed: the paths a copy reaches have their links resolved.
    pub(crate) fn stat(&self, p: &str) -> SysResult<Stat> {
        match self.ctx {
            None => stat(p),
            Some(_) => self.lstat_raw(p),
        }
    }

    pub(crate) fn readlink(&self, p: &str) -> SysResult<String> {
        match self.ctx {
            None => readlink(p),
            Some(c) => String::from_utf8(c.readlink(self.rel(p)?.as_bytes()).map_err(errno)?)
                .map_err(|_| libc::EILSEQ),
        }
    }

    pub(crate) fn read_dir(&self, p: &str) -> SysResult<Vec<String>> {
        match self.ctx {
            None => read_dir(p),
            Some(c) => {
                let mut names = Vec::new();
                for (n, _) in c.read_dir(self.rel(p)?.as_bytes()).map_err(errno)? {
                    names.push(String::from_utf8(n).map_err(|_| libc::EILSEQ)?);
                }
                Ok(names)
            }
        }
    }

    /// Opens a source file for reading.
    pub(crate) fn open(&self, p: &str) -> std::io::Result<Box<dyn Read + Send>> {
        match self.ctx {
            None => Ok(open_read(p)?.1),
            Some(c) => {
                let rel = self.rel(p).map_err(std::io::Error::from_raw_os_error)?;
                Ok(Box::new(c.open_file(std::path::Path::new(rel))?))
            }
        }
    }

    pub(crate) fn llistxattr(&self, p: &str) -> SysResult<Vec<String>> {
        match self.ctx {
            None => llistxattr(p),
            Some(c) => Ok(c
                .list_xattrs(self.rel(p)?.as_bytes())
                .map_err(errno)?
                .into_iter()
                .map(|s| String::from_utf8_lossy(&s).into_owned())
                .collect()),
        }
    }

    pub(crate) fn lgetxattr(&self, p: &str, name: &str) -> SysResult<Vec<u8>> {
        match self.ctx {
            None => lgetxattr(p, name),
            Some(c) => c
                .get_xattr(self.rel(p)?.as_bytes(), name.as_bytes())
                .map_err(errno),
        }
    }
}
