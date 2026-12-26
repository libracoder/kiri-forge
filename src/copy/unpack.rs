//! ADD's archive unpacking: a source that is a tar (plain, gzip or zstd),
//! found by its content, is extracted into the destination instead of
//! copied.
//!
//! Ported from github.com/moby/buildkit solver/llbsolver/file/unpack.go
//! (unpack, isArchivePath), v0.33.1, and github.com/moby/go-archive
//! archive.go, archive_unix.go and compression/ (Unpack, createTarFile,
//! createImpliedDirectories, DecompressStream, Detect), at the versions
//! BuildKit v0.33.1 pins. Apache-2.0, Copyright The BuildKit Authors and
//! Docker, Inc.
//!
//! BuildKit extracts inside a chroot at the destination. Here every entry's
//! parent is resolved inside the destination instead, with the same
//! effect: a symlink already there, or one the archive made, cannot send a
//! write outside it. go-archive's breakout checks then run against the
//! chroot's `/`, as they do in BuildKit (so `../x` is `/x` and a relative
//! link climbing above the destination is kept as written), and errors
//! name paths as seen from that `/`, never the engine's own folders.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0; moby/go-archive is the work of the Moby authors, licensed
//! under the Apache License 2.0. Licence texts and upstream notices are in
//! NOTICE, section "Code ported into Kiri".

use std::io::{BufRead, BufReader, Read, Write};

use super::error::Error;
use super::fsutil::{mkdir_all, timespec};
use super::gopath::{self, clean, join};
use super::rootpath::{root_path, root_path_scoped, root_path_v};
use super::sys::{self, Visible};
use super::tar::{self, Header, Reader, TarError};
use super::User;

/// Extracts `src` (inside `src_root`) into `dest` (inside `dest_root`) when
/// it is an archive. Returns false when it is not one, and the caller
/// copies it as a file. The unpack stays within `limits` (the build's, as
/// a URL context's archive gets them; the defaults when None): entries,
/// bytes of the decompressed stream, time and the build's cancel.
#[allow(clippy::too_many_arguments)]
pub(crate) fn unpack(src_root: &str, src: &str, dest_root: &str, dest: &str, user: Option<User>, tm: Option<i64>, vis: Visible, limits: Option<&ContextLimits>) -> Result<bool, Error> {
    let src = root_path_v(src_root, src, vis)?;
    if vis.lstat(&src).is_err() || !is_archive_path(&src, vis)? {
        return Ok(false);
    }
    let fallback;
    let limits = match limits {
        Some(l) => l,
        None => {
            fallback = ContextLimits::default();
            &fallback
        }
    };
    let what = format!("the archive {}", gopath::base(&src));
    let budget = Budget::new(limits, &what);
    let dest = root_path(dest_root, dest)?;
    mkdir_all(&dest, 0o755, user, tm)?;
    let f = vis.open(&src).map_err(|e| Error::io("open", &src, &e))?;
    let r = budget.reader(decompress(f)?);
    let dest = clean(&dest);
    // the destination as the image has it, for the length of what lands
    let in_image = gopath::rel(&clean(dest_root), &dest).unwrap_or_default();
    let mut entries = 0u64;
    untar(r, &dest, &in_image, user, &mut |made| budget.count(&mut entries, &made))?;
    Ok(true)
}

/// A URL build context that is an archive (`load remote build context`):
/// the download, a file the engine saved in a folder of its own, unpacked
/// into the root of `tree` as BuildKit's dockerui unpacks it
/// (`llb.Copy(context, "/context", "/", AttemptUnpack)` onto scratch),
/// with the same unpacker as ADD: owners, modes, times and devices land in
/// the tree, never on the host, and no entry can reach outside it.
///
/// It stays within `limits` (bytes of the decompressed stream, entries,
/// time, cancel), failing with a message that says which. Returns the newest time of a regular file in it, as
/// BuildKit's `archiveMaxTimeFromRef` reads it for SOURCE_DATE_EPOCH=context.
pub fn unpack_context(archive: &std::path::Path, tree: &super::Tree, limits: &ContextLimits) -> Result<Option<i64>, Error> {
    let shown = archive.to_string_lossy().into_owned();
    let budget = Budget::new(limits, "the build context archive");
    let f = std::fs::File::open(archive).map_err(|e| Error::io("open", &shown, &e))?;
    let r = budget.reader(decompress(f)?);
    let dest = clean(&tree.path().to_string_lossy());
    let mut max: Option<i64> = None;
    let mut entries = 0u64;
    untar(r, &dest, "", None, &mut |made| {
        budget.count(&mut entries, &made)?;
        if let Made::Entry(hdr) = made
            && (hdr.typeflag == tar::TYPE_REG || hdr.typeflag == 0)
        {
            let secs = hdr.mtime.div_euclid(1_000_000_000) as i64;
            if max.is_none_or(|m| secs > m) {
                max = Some(secs);
            }
        }
        Ok(())
    })?;
    Ok(max)
}

/// The bounds of an archive's unpack (a URL context's, an ADD's): bytes
/// of the decompressed stream, entries made (each folder an entry implies
/// and each link counted too), the time it may take, and the build's
/// cancel.
#[derive(Debug, Clone)]
pub struct ContextLimits {
    pub bytes: u64,
    pub entries: u64,
    pub time: std::time::Duration,
    pub cancel: crate::ports::Cancel,
}

impl Default for ContextLimits {
    /// The defaults of [`crate::fetch::Limits`], with a cancel of its own.
    fn default() -> ContextLimits {
        ContextLimits::of(&crate::fetch::Limits::default(), &crate::ports::Cancel::default())
    }
}

impl ContextLimits {
    /// A build's unpack bounds, from its limits and its cancel.
    pub fn of(l: &crate::fetch::Limits, cancel: &crate::ports::Cancel) -> ContextLimits {
        ContextLimits { bytes: l.bytes, entries: l.entries, time: l.total_time, cancel: cancel.clone() }
    }
}

/// One unpack's budget in use: its deadline, and what the errors call the
/// archive.
struct Budget<'a> {
    limits: &'a ContextLimits,
    deadline: Option<std::time::Instant>,
    what: String,
}

impl<'a> Budget<'a> {
    fn new(limits: &'a ContextLimits, what: &str) -> Budget<'a> {
        Budget { limits, deadline: std::time::Instant::now().checked_add(limits.time), what: what.to_owned() }
    }

    /// Cancelled or out of time: the error saying which.
    fn stop(&self) -> Option<String> {
        if self.limits.cancel.is_cancelled() {
            return Some(crate::fetch::CANCELED.into());
        }
        if self.deadline.is_none_or(|d| std::time::Instant::now() >= d) {
            return Some(format!("{} took longer than the limit of {} s to unpack", self.what, self.limits.time.as_secs()));
        }
        None
    }

    /// The decompressed stream, bounded in bytes and checked for the
    /// cancel and the deadline on every read, so one large file is
    /// stopped too.
    fn reader(&self, inner: Box<dyn Read>) -> Box<dyn Read> {
        Box::new(Capped { inner, left: self.limits.bytes, limit: self.limits.bytes, what: self.what.clone(), cancel: self.limits.cancel.clone(), deadline: self.deadline, time: self.limits.time })
    }

    /// Counts what the unpack is about to make against the entry budget.
    fn count(&self, entries: &mut u64, made: &Made<'_>) -> Result<(), Error> {
        if let Some(m) = self.stop() {
            return Err(Error::msg(m));
        }
        *entries = entries.saturating_add(match made {
            Made::Entry(_) => 1,
            Made::Folders(n) => *n,
        });
        if *entries > self.limits.entries {
            return Err(Error::msg(format!("{} has more than {} entries", self.what, self.limits.entries)));
        }
        Ok(())
    }
}

/// A reader that fails once more than `limit` bytes came through it, the
/// build is cancelled, or its deadline has passed.
struct Capped {
    inner: Box<dyn Read>,
    left: u64,
    limit: u64,
    what: String,
    cancel: crate::ports::Cancel,
    deadline: Option<std::time::Instant>,
    time: std::time::Duration,
}

impl Read for Capped {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::other(crate::fetch::CANCELED));
        }
        if self.deadline.is_none_or(|d| std::time::Instant::now() >= d) {
            return Err(std::io::Error::other(format!("{} took longer than the limit of {} s to unpack", self.what, self.time.as_secs())));
        }
        let n = self.inner.read(buf)?;
        self.left = self.left.checked_sub(n as u64).ok_or_else(|| std::io::Error::other(format!("{} unpacks to more than {} bytes", self.what, self.limit)))?;
        Ok(n)
    }
}

/// Compression of a stream by its first bytes (`compression.Detect`).
#[derive(Debug, PartialEq, Eq)]
enum Compression {
    None,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

fn detect(b: &[u8]) -> Compression {
    if b.starts_with(&[0x42, 0x5a, 0x68]) {
        return Compression::Bzip2;
    }
    if b.starts_with(&[0x1f, 0x8b, 0x08]) {
        return Compression::Gzip;
    }
    if b.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        return Compression::Xz;
    }
    if b.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Compression::Zstd;
    }
    if b.len() >= 8 && u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0xffff_fff0 == 0x184d_2a50 {
        return Compression::Zstd;
    }
    Compression::None
}

/// The text of the error for a compression this build has no decoder for.
/// BuildKit fails the same way when it cannot run `xz`.
pub const NO_DECOMPRESSOR: &str = "no decompressor built in for";

/// `compression.DecompressStream`.
fn decompress<R: Read + 'static>(r: R) -> Result<Box<dyn Read>, Error> {
    let mut br = BufReader::with_capacity(64 * 1024, r);
    let head = br.fill_buf().map_err(|e| Error::msg(e.to_string()))?;
    let head = head[..head.len().min(10)].to_vec();
    Ok(match detect(&head) {
        Compression::None => Box::new(br),
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(br)),
        Compression::Zstd => Box::new(ZstdReader::new(br)),
        Compression::Bzip2 => return Err(Error::msg(format!("{NO_DECOMPRESSOR} bzip2"))),
        Compression::Xz => return Err(Error::msg(format!("{NO_DECOMPRESSOR} xz"))),
    })
}

/// ruzstd's decoder made lazy, so that a stream that only looks like zstd
/// fails on read (and is then no archive) rather than on open.
struct ZstdReader<R: Read> {
    src: Option<R>,
    dec: Option<ruzstd::decoding::StreamingDecoder<R, ruzstd::decoding::FrameDecoder>>,
}

impl<R: Read> ZstdReader<R> {
    fn new(r: R) -> ZstdReader<R> {
        ZstdReader { src: Some(r), dec: None }
    }
}

impl<R: Read> Read for ZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.dec.is_none() {
            let Some(src) = self.src.take() else { return Err(std::io::Error::other("zstd stream failed")) };
            let d = ruzstd::decoding::StreamingDecoder::new(src).map_err(|e| std::io::Error::other(e.to_string()))?;
            self.dec = Some(d);
        }
        match self.dec.as_mut() {
            Some(d) => d.read(buf),
            None => Err(std::io::Error::other("zstd stream failed")),
        }
    }
}

/// BuildKit's `archiveutil.IsArchive` on the first bytes of a download
/// (it reads 1024): a gzip, bzip2, xz or zstd stream, or a tar whose first
/// header reads. How a URL build context tells an archive (the context)
/// from a Dockerfile.
pub fn is_archive(header: &[u8]) -> bool {
    let header = &header[..header.len().min(1024)];
    detect(header) != Compression::None || Reader::new(header).next().is_ok()
}

/// The newest time of a regular file in an archive (plain, gzip or zstd),
/// as BuildKit's `archiveMaxTimeFromRef` reads a SOURCE_DATE_EPOCH
/// stage's download: Ok(None) when it is no archive or holds no regular
/// file, Err for a compression with no decoder here.
pub(crate) fn archive_max_time<R: Read + 'static>(data: R) -> Result<Option<i64>, Error> {
    let r = match decompress(data) {
        Ok(r) => r,
        Err(e) if e.to_string().starts_with(NO_DECOMPRESSOR) => return Err(e),
        Err(_) => return Ok(None),
    };
    let mut tr = Reader::new(r);
    let mut max: Option<i64> = None;
    loop {
        let hdr = match tr.next() {
            Ok(h) => h,
            Err(TarError::Eof) => return Ok(max),
            // allowNonArchive: a stream that stops being a tar is no time.
            Err(_) => return Ok(None),
        };
        // Go's FileInfo().Mode().IsRegular(): '0' and the old '\0'.
        if hdr.typeflag != tar::TYPE_REG && hdr.typeflag != 0 {
            continue;
        }
        let secs = hdr.mtime.div_euclid(1_000_000_000) as i64;
        if max.is_none_or(|m| secs > m) {
            max = Some(secs);
        }
    }
}

/// `isArchivePath`: a regular file whose (decompressed) content starts
/// with a valid tar header.
fn is_archive_path(path: &str, vis: Visible) -> Result<bool, Error> {
    match vis.lstat_raw(path) {
        Ok(st) if st.is_reg() => {}
        _ => return Ok(false),
    }
    let Ok(f) = vis.open(path) else { return Ok(false) };
    let r = match decompress(f) {
        Ok(r) => r,
        // a missing decoder fails the ADD, as an xz that cannot be run does
        Err(e) if e.to_string().starts_with(NO_DECOMPRESSOR) => return Err(e),
        Err(_) => return Ok(false),
    };
    Ok(Reader::new(r).next().is_ok())
}

fn tar_err(e: TarError) -> Error {
    Error::msg(e.to_string())
}

/// `archive.Unpack` into `dest` with BuildKit's options for ADD: best
/// effort xattrs and, with `--chown`, that owner on every entry.
///
/// An entry whose path in the image is longer than any path the system
/// takes is refused, as BuildKit's unpack fails on it (`file name too
/// long`); the tree here would hold it, but no layer could be unpacked.
/// What an unpack is about to make, for its caller to count and stop:
/// an entry, then the folders its path implied and that were made.
enum Made<'a> {
    Entry(&'a Header),
    Folders(u64),
}

fn untar(r: Box<dyn Read>, dest: &str, in_image: &str, chown: Option<User>, seen: &mut dyn FnMut(Made<'_>) -> Result<(), Error>) -> Result<(), Error> {
    let mut tr = Reader::new(r);
    // Folders get their times once everything is in them: only the name
    // and times are kept per folder, not its header (whose PAX records
    // may be large).
    let mut dirs: Vec<(String, (libc::timespec, libc::timespec))> = Vec::new();
    loop {
        let mut hdr = match tr.next() {
            Ok(h) => h,
            Err(TarError::Eof) => break,
            Err(e) => return Err(tar_err(e)),
        };
        seen(Made::Entry(&hdr))?;
        if hdr.typeflag == tar::TYPE_XGLOBAL {
            continue;
        }
        hdr.name = clean(&hdr.name);
        if in_image.len() + 1 + hdr.name.len() > crate::context::MAX_PATH {
            return Err(Error::msg(crate::context::too_deep(join(&[in_image, &hdr.name]).as_bytes())));
        }
        let skip = (|| {
            let (parent, made) = implied_parent(dest, &hdr)?;
            if made > 0 {
                seen(Made::Folders(made))?;
            }
            // The entry's path in the chroot, where the destination is `/`.
            let lexical = join(&["/", &hdr.name]);
            let rel = gopath::rel("/", &lexical).unwrap_or_default();
            if rel.starts_with("../") {
                return Err(Error::msg(format!("{:?} is outside of {:?}", hdr.name, "/")));
            }
            let path = join(&[&parent, &gopath::base(&lexical)]);
            if let Ok(fi) = sys::lstat(&path) {
                if fi.is_dir() && hdr.name == "." {
                    return Ok(true);
                }
                if !fi.is_dir() || hdr.typeflag != tar::TYPE_DIR {
                    sys::remove_all(&path)?;
                }
            }
            create_tar_file(&path, &lexical, dest, &hdr, &mut tr, chown)?;
            Ok(false)
        })()
        .map_err(|e| e.in_root(dest))?;
        if !skip && hdr.typeflag == tar::TYPE_DIR {
            let times = entry_times(&hdr);
            dirs.push((hdr.name, times));
        }
    }
    for (name, (a, m)) in dirs {
        let path = confined(dest, &name)?;
        sys::utimes(&path, a, m).map_err(|e| Error::path("chtimes", &path, e).in_root(dest))?;
    }
    Ok(())
}

/// Where an entry lands: its parent resolved inside `dest`, its own name
/// taken literally (as a chroot at `dest` would see it).
fn confined(dest: &str, name: &str) -> Result<String, Error> {
    let full = join(&["/", name]);
    if full == "/" {
        return Ok(dest.to_string());
    }
    let parent = root_path_scoped(dest, &gopath::dir(&full))?;
    Ok(join(&[&parent, &gopath::base(&full)]))
}

/// The folders above an entry that are missing, made, and the entry's
/// parent resolved once inside `dest`; returns the parent and how many
/// folders were made. In a tree they are made in one walk (linear in the
/// depth).
fn implied_parent(dest: &str, hdr: &Header) -> Result<(String, u64), Error> {
    let full = join(&["/", &hdr.name]);
    let parent = root_path_scoped(dest, &gopath::dir(&full))?;
    if hdr.name.ends_with('/') {
        return Ok((parent, 0));
    }
    if let Err(libc::ENOENT) = sys::lstat(&parent) {
        if let Some((t, r)) = super::tree::find(&parent) {
            let made = t.mkdir_parents(r, 0o755).map_err(|e| Error::path("mkdir", &parent, e))?;
            return Ok((parent, made));
        }
        // MkdirAllAndChown(0755, root, WithOnlyNew): only what is created
        // gets the mode and owner
        let mut missing = Vec::new();
        let mut p = parent.clone();
        while p.len() > dest.len() && sys::stat(&p).is_err() {
            missing.push(p.clone());
            p = gopath::dir(&p);
        }
        for d in missing.iter().rev() {
            match sys::mkdir(d, 0o755) {
                Ok(()) | Err(libc::EEXIST) => {}
                Err(e) => return Err(Error::path("mkdir", d, e)),
            }
            sys::chmod(d, 0o755).map_err(|e| Error::path("chmod", d, e))?;
            sys::lchown(d, 0, 0).map_err(|e| Error::path("lchown", d, e))?;
        }
        return Ok((parent, missing.len() as u64));
    }
    Ok((parent, 0))
}

/// Access and modification time of an entry, bounded as go-archive does.
fn entry_times(hdr: &Header) -> (libc::timespec, libc::timespec) {
    let bound = |t: i128| -> i128 {
        let max = ((1i128 << 33) - 1) * 1_000_000_000 + 999_999_999;
        if !(0..=max).contains(&t) { 0 } else { t }
    };
    let m = hdr.mtime;
    let a = match hdr.atime {
        Some(a) if a > m => a,
        _ => m,
    };
    (timespec(bound(a) as i64), timespec(bound(m) as i64))
}

/// `lexical` is the entry's path in the chroot; `extract_dir` the real
/// destination the entry's parents are resolved in.
fn create_tar_file<R: Read>(path: &str, lexical: &str, extract_dir: &str, hdr: &Header, tr: &mut Reader<R>, chown: Option<User>) -> Result<(), Error> {
    let mode = (hdr.mode & 0o7777) as u32;
    match hdr.typeflag {
        tar::TYPE_DIR => {
            if !sys::lstat(path).is_ok_and(|st| st.is_dir()) {
                sys::mkdir(path, mode).map_err(|e| Error::path("mkdir", path, e))?;
            }
        }
        tar::TYPE_REG => {
            // O_CREAT without O_TRUNC, as go-archive: what was at the path
            // was removed above
            let mut f = sys::create(path, mode, false).map_err(|e| Error::io("open", path, &e))?;
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = tr.read(&mut buf).map_err(tar_err)?;
                if n == 0 {
                    break;
                }
                f.write_all(&buf[..n]).map_err(|e| Error::io("write", path, &e))?;
            }
        }
        tar::TYPE_BLOCK | tar::TYPE_CHAR | tar::TYPE_FIFO => {
            let kind = match hdr.typeflag {
                tar::TYPE_BLOCK => sys::S_IFBLK,
                tar::TYPE_CHAR => sys::S_IFCHR,
                _ => sys::S_IFIFO,
            };
            let dev = sys::makedev(hdr.devmajor as u32, hdr.devminor as u32);
            sys::mknod(path, mode | kind, dev).map_err(|e| Error::path("mknod", path, e))?;
        }
        tar::TYPE_LINK => {
            // As in the chroot: the target is looked up from its `/`.
            let target = join(&["/", &hdr.linkname]);
            if !target.starts_with('/') {
                return Err(Error::msg(format!("invalid hardlink {:?} -> {:?}", target, hdr.linkname)));
            }
            let target = confined(extract_dir, &clean(&format!("/{}", hdr.linkname)))?;
            sys::link(&target, path).map_err(|e| Error::link("link", &target, path, e))?;
        }
        tar::TYPE_SYMLINK => {
            let target = join(&[&gopath::dir(lexical), &hdr.linkname]);
            if !target.starts_with('/') {
                return Err(Error::msg(format!("invalid symlink {:?} -> {:?}", lexical, hdr.linkname)));
            }
            sys::symlink(&hdr.linkname, path).map_err(|e| Error::link("symlink", &hdr.linkname, path, e))?;
        }
        t => return Err(Error::msg(format!("unhandled tar header type {t}"))),
    }
    let (uid, gid) = match chown {
        Some(u) => (u.uid, u.gid),
        None => (hdr.uid as u32, hdr.gid as u32),
    };
    if let Err(e) = sys::lchown(path, uid, gid) {
        return Err(Error::msg(format!("failed to Lchown {:?} for UID {}, GID {}: {}", path, hdr.uid, hdr.gid, super::error::errno_text(e))));
    }
    for (k, v) in &hdr.pax {
        // trusted.* are the kernel's records, overlayfs's among them: an
        // archive never sets them in a layer (trusted_xattrs_... test)
        if let Some(x) = k.strip_prefix("SCHILY.xattr.")
            && !x.starts_with("trusted.")
            && let Err(e) = sys::lsetxattr(path, x, v) {
                if e == libc::ENOTSUP || e == libc::EPERM {
                    continue;
                }
                return Err(Error::path("lsetxattr", path, e));
            }
    }
    // A hardlink's own mode and times are applied only when its target is
    // found relative to the process's working directory (go-archive looks
    // up hdr.Linkname as given); in practice they are not, and the inode
    // keeps the first entry's metadata.
    if hdr.typeflag != tar::TYPE_LINK {
        if hdr.typeflag != tar::TYPE_SYMLINK {
            sys::chmod(path, mode).map_err(|e| Error::path("chmod", path, e))?;
        }
        let (a, m) = entry_times(hdr);
        if hdr.typeflag == tar::TYPE_SYMLINK {
            match sys::lutimes(path, a, m) {
                Ok(()) | Err(libc::ENOSYS) => {}
                Err(e) => return Err(Error::path("lchtimes", path, e)),
            }
        } else {
            sys::utimes(path, a, m).map_err(|e| Error::path("chtimes", path, e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    enum Kind {
        File,
        Symlink(&'static str),
        Hardlink(&'static str),
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-unpack-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/b/dest")).unwrap();
        d
    }

    // Names and link targets are written into the header as they are: the
    // tar crate's own setters refuse `..`, which is what is tested here.
    fn archive(entries: &[(&str, Kind)]) -> Vec<u8> {
        let mut b = ::tar::Builder::new(Vec::new());
        for (name, kind) in entries {
            let mut h = ::tar::Header::new_old();
            h.set_mode(0o644);
            h.set_mtime(1_600_000_000);
            // SAFETY: getuid and getgid cannot fail.
            h.set_uid(u64::from(unsafe { libc::getuid() }));
            // SAFETY: as above.
            h.set_gid(u64::from(unsafe { libc::getgid() }));
            let old = h.as_old_mut();
            old.name[..name.len()].copy_from_slice(name.as_bytes());
            let (ty, link, data): (_, &str, &[u8]) = match kind {
                Kind::File => (::tar::EntryType::Regular, "", b"x\n"),
                Kind::Symlink(t) => (::tar::EntryType::Symlink, t, b""),
                Kind::Hardlink(t) => (::tar::EntryType::Link, t, b""),
            };
            let old = h.as_old_mut();
            old.linkname[..link.len()].copy_from_slice(link.as_bytes());
            h.set_entry_type(ty);
            h.set_size(data.len() as u64);
            h.set_cksum();
            b.append(&h, data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn run(d: &Path, bytes: Vec<u8>) -> Result<(), Error> {
        let dest = d.join("a/b/dest");
        untar(Box::new(std::io::Cursor::new(bytes)), dest.to_str().unwrap(), "", None, &mut |_| Ok(()))
    }

    // BuildKit unpacks in a chroot at the destination, so go-archive's
    // breakout checks compare against "/": a relative link that climbs
    // above the destination is kept as it is, as on the reference.
    #[test]
    fn relative_symlink_above_the_destination_is_kept() {
        let d = scratch("sym");
        run(&d, archive(&[("symlink", Kind::Symlink("../tmp/symlink-target"))])).unwrap();
        assert_eq!(std::fs::read_link(d.join("a/b/dest/symlink")).unwrap(), Path::new("../tmp/symlink-target"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    // In the chroot "../x" is "/x": it lands in the destination.
    #[test]
    fn dotdot_entry_lands_in_the_destination() {
        let d = scratch("dotdot");
        run(&d, archive(&[("../../x", Kind::File)])).unwrap();
        assert_eq!(std::fs::read(d.join("a/b/dest/x")).unwrap(), b"x\n");
        assert!(!d.join("a/x").exists() && !d.join("x").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    // A hardlink naming "../../f" is "/f" of the chroot.
    #[test]
    fn hardlink_above_the_destination_points_inside() {
        let d = scratch("hard");
        std::fs::write(d.join("a/f"), b"outside\n").unwrap();
        run(&d, archive(&[("f", Kind::File), ("h", Kind::Hardlink("../../f"))])).unwrap();
        assert_eq!(std::fs::read(d.join("a/b/dest/h")).unwrap(), b"x\n");
        assert_eq!(std::fs::read(d.join("a/f")).unwrap(), b"outside\n");
        std::fs::remove_dir_all(&d).unwrap();
    }

    // An archive's trusted.* xattrs are the kernel's own records (overlayfs
    // reads trusted.overlay.opaque, redirect and metacopy on its layers):
    // the engine unpacks as root and could write them, Docker's store holds
    // none, and no layer carries them. Others are kept.
    #[test]
    fn trusted_xattrs_from_an_archive_are_not_written() {
        let w = std::env::temp_dir().join(format!("kiri-unpack-trusted-{}", std::process::id()));
        std::fs::create_dir_all(&w).unwrap();
        let t = super::super::tree::Tree::new(&w);
        let mut b = ::tar::Builder::new(Vec::new());
        b.append_pax_extensions([
            ("SCHILY.xattr.trusted.overlay.opaque", &b"y"[..]),
            ("SCHILY.xattr.trusted.overlay.redirect", &b"/etc"[..]),
            ("SCHILY.xattr.user.kept", &b"1"[..]),
            ("SCHILY.xattr.security.capability", &[0u8, 0, 0, 2][..]),
        ])
        .unwrap();
        let mut h = ::tar::Header::new_ustar();
        h.set_path("d/").unwrap();
        h.set_entry_type(::tar::EntryType::Directory);
        h.set_mode(0o755);
        h.set_size(0);
        h.set_cksum();
        b.append(&h, &[][..]).unwrap();
        let bytes = b.into_inner().unwrap();
        untar(Box::new(std::io::Cursor::new(bytes)), t.path().to_str().unwrap(), "", None, &mut |_| Ok(())).unwrap();
        let d = t.entries().into_iter().find(|e| e.path == "d").unwrap();
        let names: Vec<&str> = d.xattrs.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["security.capability", "user.kept"]);
        let _ = std::fs::remove_dir_all(&w);
    }

    // Errors name the entry, never the engine's folders.
    #[test]
    fn errors_do_not_name_the_engine_folder() {
        let d = scratch("err");
        let e = run(&d, archive(&[("h", Kind::Hardlink("missing"))])).unwrap_err().to_string();
        assert!(!e.contains(d.to_str().unwrap()), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A URL context's archive lands in a tree with the tar's owners and
    /// times (never on the host as itself), links stay inside it, and the
    /// newest regular file's time comes back (folders and links do not
    /// count, as in BuildKit's archiveMaxTimeFromRef).
    #[test]
    fn a_url_context_archive_unpacks_into_a_tree_with_its_owners() {
        let d = scratch("ctx");
        let mut b = ::tar::Builder::new(Vec::new());
        let mut put = |name: &str, ty: ::tar::EntryType, link: &str, data: &[u8], mtime: u64, uid: u64| {
            let mut h = ::tar::Header::new_ustar();
            h.set_path(name).unwrap();
            h.set_entry_type(ty);
            if !link.is_empty() {
                h.set_link_name(link).unwrap();
            }
            h.set_mode(0o640);
            h.set_mtime(mtime);
            h.set_uid(uid);
            h.set_gid(uid + 1);
            h.set_size(data.len() as u64);
            h.set_cksum();
            b.append(&h, data).unwrap();
        };
        put("Dockerfile", ::tar::EntryType::Regular, "", b"FROM scratch\n", 1_700_000_100, 1000);
        put("sub/", ::tar::EntryType::Directory, "", b"", 1_800_000_000, 0);
        put("sub/foo", ::tar::EntryType::Regular, "", b"bar", 1_700_000_302, 7);
        put("etc/", ::tar::EntryType::Directory, "", b"", 1_800_000_000, 0);
        put("up", ::tar::EntryType::Symlink, "../../../etc", b"", 1_900_000_000, 0);
        put("up/passwd", ::tar::EntryType::Regular, "", b"x", 1_600_000_000, 0);
        let file = d.join("context");
        std::fs::write(&file, b.into_inner().unwrap()).unwrap();
        let tree = crate::copy::Tree::new(&d);
        assert_eq!(unpack_context(&file, &tree, &limits(1 << 20, 100)).unwrap(), Some(1_700_000_302));
        let e = tree.lookup("sub/foo").unwrap();
        assert_eq!((e.uid, e.gid, e.mode & 0o7777), (7, 8, 0o640), "{e:?}");
        // The link's target is resolved in the tree: the file lands there.
        assert!(tree.lookup("etc/passwd").is_some(), "{:?}", tree.entries());
        assert!(!d.join("etc").exists());
        // Read back through the tree, links resolved inside it only.
        assert_eq!(tree.read_file("Dockerfile").unwrap(), b"FROM scratch\n");
        assert_eq!(tree.read_file("up/passwd").unwrap(), b"x");
        assert_eq!(tree.read_file("../../../up/passwd").unwrap(), b"x");
        assert_eq!(tree.read_file("sub").unwrap_err().raw_os_error(), Some(libc::EISDIR));
        // Past the limits it fails, saying which.
        let small = crate::copy::Tree::new(&d);
        assert!(unpack_context(&file, &small, &limits(1024, 100)).unwrap_err().to_string().contains("unpacks to more than 1024 bytes"));
        let few = crate::copy::Tree::new(&d);
        assert!(unpack_context(&file, &few, &limits(1 << 20, 2)).unwrap_err().to_string().contains("more than 2 entries"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A stream that cancels the build once `after` bytes were read.
    struct CancelAfter {
        inner: std::io::Cursor<Vec<u8>>,
        read: u64,
        after: u64,
        cancel: crate::ports::Cancel,
    }

    impl Read for CancelAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read >= self.after {
                self.cancel.cancel();
            }
            let k = buf.len().min(4096);
            let n = self.inner.read(&mut buf[..k])?;
            self.read += n as u64;
            Ok(n)
        }
    }

    #[test]
    fn a_cancel_stops_an_unpack_inside_one_large_file() {
        let d = scratch("cancel-mid");
        let mut b = ::tar::Builder::new(Vec::new());
        let mut h = ::tar::Header::new_ustar();
        h.set_size(8 << 20);
        h.set_mode(0o644);
        h.set_entry_type(::tar::EntryType::Regular);
        b.append_data(&mut h, "big", &vec![0u8; 8 << 20][..]).unwrap();
        let data = b.into_inner().unwrap();
        let l = limits(1 << 30, 100);
        let budget = Budget::new(&l, "the archive a.tar");
        let src = CancelAfter { inner: std::io::Cursor::new(data), read: 0, after: 1 << 20, cancel: l.cancel.clone() };
        let r = budget.reader(Box::new(src));
        let tree = crate::copy::Tree::new(&d);
        let dest = clean(&tree.path().to_string_lossy());
        let mut entries = 0;
        let e = untar(r, &dest, "", None, &mut |m| budget.count(&mut entries, &m)).unwrap_err();
        assert!(e.to_string().contains(crate::fetch::CANCELED), "{e}");
        // Stopped within a read of the cancel, not at the end of the file.
        let got = tree.lookup("big").map(|e| match e.kind { crate::copy::TreeKind::File(b) => b.len(), _ => 0 }).unwrap_or(0);
        assert!(got < 2 << 20, "{got} bytes written after the cancel");
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn limits(bytes: u64, entries: u64) -> ContextLimits {
        ContextLimits { bytes, entries, time: std::time::Duration::from_secs(600), cancel: crate::ports::Cancel::default() }
    }

    /// A GNU long-name entry (and long link) as a hostile archive writes
    /// one: names of any length, past what the tar crate's setters take.
    fn long_entry(b: &mut ::tar::Builder<Vec<u8>>, name: &str, ty: ::tar::EntryType, link: &str) {
        let long = |b: &mut ::tar::Builder<Vec<u8>>, t: ::tar::EntryType, s: &str| {
            let mut l = ::tar::Header::new_gnu();
            l.set_entry_type(t);
            l.set_size(s.len() as u64 + 1);
            l.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
            l.set_cksum();
            let mut d = s.as_bytes().to_vec();
            d.push(0);
            b.append(&l, &d[..]).unwrap();
        };
        if !link.is_empty() {
            long(b, ::tar::EntryType::GNULongLink, link);
        }
        long(b, ::tar::EntryType::GNULongName, name);
        let mut h = ::tar::Header::new_gnu();
        h.set_entry_type(ty);
        h.set_mode(0o644);
        h.set_size(0);
        h.set_cksum();
        b.append(&h, &b""[..]).unwrap();
    }

    fn context_of(d: &Path, b: ::tar::Builder<Vec<u8>>) -> PathBuf {
        let file = d.join("context");
        std::fs::write(&file, b.into_inner().unwrap()).unwrap();
        file
    }

    /// What an entry creates is charged, not only the entry: one file
    /// four folders deep is five entries of the budget.
    #[test]
    fn implied_folders_are_charged_to_the_entry_budget() {
        let d = scratch("charge");
        let mut b = ::tar::Builder::new(Vec::new());
        long_entry(&mut b, "a/b/c/d/f", ::tar::EntryType::Regular, "");
        let file = context_of(&d, b);
        let e = unpack_context(&file, &crate::copy::Tree::new(&d), &limits(1 << 20, 4)).unwrap_err();
        assert!(e.to_string().contains("more than 4 entries"), "{e}");
        let tree = crate::copy::Tree::new(&d);
        unpack_context(&file, &tree, &limits(1 << 20, 5)).unwrap();
        assert!(tree.lookup("a/b/c/d/f").is_some());
        // Links are charged too: 4 folders of the name, the link, the file.
        let mut b = ::tar::Builder::new(Vec::new());
        long_entry(&mut b, "x/y/z/w/f", ::tar::EntryType::Regular, "");
        long_entry(&mut b, "l", ::tar::EntryType::Symlink, "x/y/z/w");
        long_entry(&mut b, "l/g", ::tar::EntryType::Regular, "");
        let file = context_of(&d, b);
        assert!(unpack_context(&file, &crate::copy::Tree::new(&d), &limits(1 << 20, 6)).is_err());
        unpack_context(&file, &crate::copy::Tree::new(&d), &limits(1 << 20, 7)).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The unpack ends on the build's cancel and at its time limit,
    /// checked as it creates, not only between entries.
    #[test]
    fn a_cancelled_or_late_unpack_stops() {
        let d = scratch("stop");
        let mut b = ::tar::Builder::new(Vec::new());
        long_entry(&mut b, &format!("{}f", "a/".repeat(1000)), ::tar::EntryType::Regular, "");
        let file = context_of(&d, b);
        let l = limits(1 << 30, 1 << 20);
        l.cancel.cancel();
        let e = unpack_context(&file, &crate::copy::Tree::new(&d), &l).unwrap_err();
        assert_eq!(e.to_string(), "context canceled");
        let mut l = limits(1 << 30, 1 << 20);
        l.time = std::time::Duration::ZERO;
        let e = unpack_context(&file, &crate::copy::Tree::new(&d), &l).unwrap_err();
        assert!(e.to_string().contains("took longer than the limit of 0 s"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Creating an entry's missing folders is linear in their number: no
    /// missing parent walks the whole path again. The same entries four
    /// times as deep cost about four times as much, not sixteen (least of
    /// three).
    #[test]
    fn deep_names_unpack_in_time_linear_in_their_depth() {
        let d = scratch("deep");
        let run = |depth: usize| {
            let mut b = ::tar::Builder::new(Vec::new());
            for i in 0..8 {
                long_entry(&mut b, &format!("{i:04}/{}f", "a/".repeat(depth)), ::tar::EntryType::Regular, "");
            }
            let file = context_of(&d, b);
            (0..3)
                .map(|_| {
                    let tree = crate::copy::Tree::new(&d);
                    let t = std::time::Instant::now();
                    unpack_context(&file, &tree, &limits(1 << 30, 1 << 20)).unwrap();
                    let took = t.elapsed();
                    assert!(tree.lookup(&format!("0007/{}f", "a/".repeat(depth))).is_some());
                    took
                })
                .min()
                .unwrap()
        };
        let (small, big) = (run(500), run(2000));
        let ratio = big.as_secs_f64() / small.as_secs_f64();
        assert!(ratio < 8.0, "500 deep {small:?}, 2000 deep {big:?}: {ratio:.1}x for 4x the folders");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Benchmark (not a test): unpacking a deep archive. Run with
    /// `cargo test --profile fast -p kiri-forge --lib copy -- --ignored bench_deep --nocapture`
    /// and take the median of the runs printed.
    #[test]
    #[ignore = "benchmark"]
    fn bench_deep_unpack() {
        let d = scratch("deep-bench");
        let depth = 2000;
        let mut b = ::tar::Builder::new(Vec::new());
        for i in 0..8 {
            long_entry(&mut b, &format!("{i:04}/{}f", "a/".repeat(depth)), ::tar::EntryType::Regular, "");
        }
        let file = context_of(&d, b);
        let mut times = Vec::new();
        for _ in 0..3 {
            let tree = crate::copy::Tree::new(&d);
            let t = std::time::Instant::now();
            unpack_context(&file, &tree, &limits(1 << 30, 1 << 20)).unwrap();
            times.push(t.elapsed());
            assert!(tree.lookup(&format!("0007/{}f", "a/".repeat(depth))).is_some());
        }
        eprintln!("bench_deep_unpack depth {depth}: {times:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Each way out of the tree, one archive each:
    /// nothing is written on the host outside the tree's folder and
    /// nothing of the host is read.
    #[test]
    fn no_entry_of_a_url_context_reaches_the_host() {
        use crate::copy::TreeKind;
        use ::tar::EntryType as T;
        let d = scratch("confine");
        std::fs::create_dir_all(d.join("w")).unwrap();
        let victim = d.join("victim");
        std::fs::write(&victim, b"host secret").unwrap();
        let v = victim.to_str().unwrap().to_owned();
        let dd = d.to_str().unwrap().to_owned();
        let put = |b: &mut ::tar::Builder<Vec<u8>>, name: &str, ty: T, link: &str, data: &[u8]| {
            let mut h = ::tar::Header::new_gnu();
            h.set_entry_type(ty);
            h.set_mode(0o644);
            h.set_size(data.len() as u64);
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            h.as_gnu_mut().unwrap().linkname[..link.len()].copy_from_slice(link.as_bytes());
            h.set_cksum();
            b.append(&h, data).unwrap();
        };
        type Case<'a> = (&'a str, Vec<(&'a str, T, String, &'a [u8])>);
        let cases: Vec<Case> = vec![
            ("dotdot", vec![("../../escape", T::Regular, String::new(), b"x")]),
            ("absolute", vec![("/escape", T::Regular, String::new(), b"x")]),
            ("link to a host folder, file through it", vec![("out", T::Symlink, dd.clone(), b""), ("out/escape", T::Regular, String::new(), b"x")]),
            ("link up, file through it", vec![("up", T::Symlink, "../../..".into(), b""), ("up/escape", T::Regular, String::new(), b"x")]),
            ("link to a host file, written through", vec![("f", T::Symlink, v.clone(), b""), ("f", T::Regular, String::new(), b"overwritten")]),
            ("hard link to a host file", vec![("hard", T::Link, v.clone(), b"")]),
            ("hard link up to a host file", vec![("hard", T::Link, "../victim".into(), b"")]),
            ("Dockerfile linked to a host file", vec![("Dockerfile", T::Symlink, v.clone(), b"")]),
            ("Dockerfile linked up", vec![("Dockerfile", T::Symlink, "../victim".into(), b"")]),
            ("device node", vec![("mem", T::Char, String::new(), b"")]),
            ("same name twice", vec![("a", T::Regular, String::new(), b"1"), ("a", T::Regular, String::new(), b"22")]),
            ("file then folder of that name", vec![("a", T::Regular, String::new(), b"1"), ("a/b", T::Regular, String::new(), b"2")]),
        ];
        for (what, entries) in cases {
            let mut b = ::tar::Builder::new(Vec::new());
            for (n, t, l, data) in &entries {
                put(&mut b, n, *t, l, data);
            }
            let work = d.join("w");
            let file = context_of(&work, b);
            let tree = crate::copy::Tree::new(&work);
            let _ = unpack_context(&file, &tree, &limits(1 << 20, 1000));
            let df = tree.read_file("Dockerfile").ok();
            let hard = tree.lookup("hard").and_then(|e| match e.kind {
                TreeKind::File(b) => {
                    let mut s = Vec::new();
                    std::io::Read::read_to_end(&mut b.open().unwrap(), &mut s).unwrap();
                    Some(s)
                }
                _ => None,
            });
            assert_eq!(std::fs::read(&victim).unwrap(), b"host secret", "{what}");
            assert!(df.as_deref() != Some(b"host secret") && hard.as_deref() != Some(b"host secret"), "{what}");
            for p in [d.join("escape"), d.parent().unwrap().join("escape"), "/escape".into(), "/tmp/escape".into()] {
                assert!(!p.exists(), "{what}: {}", p.display());
            }
            let host: Vec<String> = std::fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            assert!(host.iter().all(|n| ["w", "victim", "a"].contains(&n.as_str())), "{what}: {host:?}");
            for f in ["/etc/passwd", "../../../../etc/passwd", v.as_str(), "../victim"] {
                assert!(tree.read_file(f).map_or(true, |b| b != b"host secret" && !b.starts_with(b"#")), "{what}: -f {f}");
            }
            drop(tree);
            let _ = std::fs::remove_file(&file);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
