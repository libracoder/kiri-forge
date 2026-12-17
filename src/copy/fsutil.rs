//! The copy itself and the other file actions.
//!
//! Ported from github.com/tonistiigi/fsutil copy/copy.go, copy_linux.go,
//! copy_nowindows.go, hardlink.go, mkdir.go and mkdir_unix.go (Copy,
//! ResolveWildcards, the copier, MkdirAll), at the version BuildKit v0.33.1
//! pins, and from github.com/moby/buildkit solver/llbsolver/file/backend.go
//! (docopy, mkdir, mkfile, rm, symlink, cleanPath), v0.33.1. fsutil: MIT,
//! Copyright 2017 Tõnis Tiigi. BuildKit: Apache-2.0, Copyright The
//! BuildKit Authors.
//!
//! The order of the steps is BuildKit's on purpose: which metadata wins,
//! which directories are created with which owner and mode, and the error
//! texts all follow from it.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! tonistiigi/fsutil is Copyright 2017 Tõnis Tiigi, licensed under the MIT
//! licence; BuildKit is Copyright The BuildKit Authors, licensed under the
//! Apache License 2.0. Licence texts and upstream notices are in NOTICE,
//! section "Code ported into Kiri".

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use super::checksum::{FileHasher, HashCache};
use super::error::Error;
use super::gopath::{self, clean, join, split};
use super::mode::ModeSet;
use super::pattern::{MatchInfo, PatternMatcher};
use super::rootpath::{root_path, root_path_follow};
use super::sys::{self, Stat, Visible};
use super::{
    CopyAction, MkdirAction, MkfileAction, RmAction, SourceFilter, SymlinkAction, User, unpack,
};

const DEFAULT_DIRECTORY_MODE: u32 = 0o755;

/// The extended attributes of a file: name and value, as `listxattr` and
/// `getxattr` return them.
type Xattrs = Vec<(String, Vec<u8>)>;

pub(crate) fn path_str(p: &Path) -> Result<&str, Error> {
    p.to_str()
        .ok_or_else(|| Error::msg(format!("path is not UTF-8: {}", p.display())))
}

pub(crate) fn timespec(ns: i64) -> libc::timespec {
    libc::timespec {
        tv_sec: ns.div_euclid(1_000_000_000),
        tv_nsec: ns.rem_euclid(1_000_000_000),
    }
}

/// `copy.Utimes`: atime and mtime to `tm`, not following a symlink.
pub(crate) fn utimes(p: &str, tm: Option<i64>) -> Result<(), Error> {
    let Some(tm) = tm else { return Ok(()) };
    let t = timespec(tm);
    sys::lutimes(p, t, t).map_err(|e| {
        Error::msg(format!(
            "failed to utime {p}: {}",
            super::error::errno_text(e)
        ))
    })
}

/// `copy.Chown` with BuildKit's chowner: a `--chown` user replaces any
/// owner; without one the old owner is kept, and nothing is done when there
/// is no old owner (a directory the copy creates stays the daemon's, root).
pub(crate) fn chown(p: &str, old: Option<User>, user: Option<User>) -> Result<(), Error> {
    if let Some(u) = user.or(old) {
        sys::lchown(p, u.uid, u.gid).map_err(|e| Error::path("lchown", p, e))?;
    }
    Ok(())
}

/// `copy.MkdirAll`: creates `path` and missing parents with `perm` (the
/// permission bits only, as Go's os.FileMode of a plain int gives), owned
/// by `user`, with `tm` as their times. Returns the directories created.
pub(crate) fn mkdir_all(
    path: &str,
    perm: u32,
    user: Option<User>,
    tm: Option<i64>,
) -> Result<Vec<String>, Error> {
    let perm = perm & 0o777;
    // Upstream recurses into the parent first; the folders missing on the
    // way up are gathered instead (the deepest first), then made from the
    // top, so a path of any length takes no stack.
    let mut missing: Vec<&str> = Vec::new();
    let mut cur = path;
    loop {
        match sys::stat(cur) {
            Ok(st) if st.is_dir() => break,
            Ok(_) => return Err(Error::path("mkdir", cur, libc::ENOTDIR)),
            Err(_) => {}
        }
        missing.push(cur);
        let b = cur.as_bytes();
        let mut i = b.len();
        while i > 0 && b[i - 1] == b'/' {
            i -= 1;
        }
        let mut j = i;
        while j > 0 && b[j - 1] != b'/' {
            j -= 1;
        }
        if j <= 1 {
            break;
        }
        cur = &cur[..j - 1];
    }
    let mut created = Vec::new();
    for path in missing.into_iter().rev() {
        if sys::lstat(path).is_ok_and(|st| st.is_dir()) {
            continue;
        }
        if let Err(e) = sys::mkdir(path, perm) {
            if sys::lstat(path).is_ok_and(|st| st.is_dir()) {
                continue;
            }
            return Err(Error::path("mkdir", path, e));
        }
        // the umask must not take bits off the requested mode
        sys::chmod(path, perm).map_err(|e| Error::path("chmod", path, e))?;
        created.push(path.to_string());
        chown(path, None, user)?;
        utimes(path, tm)?;
    }
    Ok(created)
}

fn fix_created_parent_dirs(dirs: &[String], tm: Option<i64>) {
    if tm.is_some() {
        for d in dirs.iter().rev() {
            // as upstream, the error of this deferred fix-up is dropped
            let _ = utimes(d, tm);
        }
    }
}

/// fsutil's `containsWildcards` on Linux: `*`, `?` or `[` not escaped by `\`.
pub(crate) fn contains_wildcards(name: &str) -> bool {
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'*' | b'?' | b'[' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn split_wildcards(p: &str) -> (String, String) {
    let joined = join(&[p]);
    let mut p1: Vec<&str> = Vec::new();
    let mut p2: Vec<&str> = Vec::new();
    let mut found = false;
    for part in joined.split('/') {
        if !found && contains_wildcards(part) {
            found = true;
        }
        let part = if part.is_empty() { "/" } else { part };
        if found {
            p2.push(part);
        } else {
            p1.push(part);
        }
    }
    (join(&p1), join(&p2))
}

/// `copy.ResolveWildcards`: the paths (relative to `root`) matching `src`.
pub(crate) fn resolve_wildcards(
    root: &str,
    src: &str,
    follow: bool,
    vis: Visible,
) -> Result<Vec<String>, Error> {
    let (d1, d2) = split_wildcards(src);
    if d2.is_empty() {
        return Ok(vec![d1]);
    }
    let base = root_path_follow(root, &d1, follow, vis)?;
    let mut out = Vec::new();
    // filepath.Walk: Lstat, lexical order, a matched directory is not
    // entered (SkipDir), any error ends the walk.
    let st = vis
        .lstat(&base)
        .map_err(|e| Error::path("lstat", &base, e))?;
    walk_match(&base, &base, st, &d2, &mut out, vis)?;
    let mut rels = Vec::new();
    for m in out {
        rels.push(
            gopath::rel(root, &m)
                .ok_or_else(|| Error::msg(format!("Rel: can't make {m} relative to {root}")))?,
        );
    }
    Ok(rels)
}

fn walk_match(
    base: &str,
    path: &str,
    st: Stat,
    comp: &str,
    out: &mut Vec<String>,
    vis: Visible,
) -> Result<(), Error> {
    // One path: matched, or a folder whose names come back to walk next.
    let visit =
        |path: &str, st: Stat, out: &mut Vec<String>| -> Result<Option<Vec<String>>, Error> {
            let rel = gopath::rel(base, path).unwrap_or_default();
            if rel != "." && gopath::match_pattern(comp, &rel).unwrap_or(false) {
                out.push(path.to_string());
                return Ok(None);
            }
            if !st.is_dir() {
                return Ok(None);
            }
            vis.read_dir(path)
                .map(Some)
                .map_err(|e| Error::path("open", path, e))
        };
    // The folders being walked are a stack, not a recursion.
    let mut stack: Vec<(String, std::vec::IntoIter<String>)> = Vec::new();
    if let Some(names) = visit(path, st, out)? {
        stack.push((path.to_owned(), names.into_iter()));
    }
    while let Some((dir, names)) = stack.last_mut() {
        let Some(n) = names.next() else {
            stack.pop();
            continue;
        };
        let p = join(&[dir, &n]);
        let st = vis.lstat_raw(&p).map_err(|e| Error::path("lstat", &p, e))?;
        // hidden by the source filter: not there for the walk either (the
        // folder it is in was found visible on the way here)
        if vis.hides_entry(&p, st.is_dir()) {
            continue;
        }
        if let Some(names) = visit(&p, st, out)? {
            stack.push((p, names.into_iter()));
        }
    }
    Ok(())
}

/// `cleanPath` of the file backend: joined to `/` and cleaned, but a
/// trailing `/` or `/.` is kept, because it means "a directory".
pub(crate) fn clean_path(s: &str) -> String {
    let mut s2 = join(&["/", s]);
    if s.ends_with("/.") {
        if s2 != "/" {
            s2.push('/');
        }
        s2.push('.');
    } else if s.ends_with('/') && s2 != "/" {
        s2.push('/');
    }
    s2
}

/// What the copier needs from a copy action.
struct CopyInfo<'a> {
    user: Option<User>,
    utime: Option<i64>,
    mode: Option<u32>,
    mode_str: &'a str,
    copy_dir_contents: bool,
    follow_links: bool,
    include: &'a [String],
    exclude: &'a [String],
    always_replace: bool,
    source_owner: Option<User>,
}

/// `docopy`: one copy action from `src_root` into `dest_root`.
pub(crate) fn docopy(
    src_root: &Path,
    dest_root: &Path,
    a: &CopyAction,
    user: Option<User>,
    hashes: Option<&HashCache>,
    filter: Option<&SourceFilter>,
) -> Result<(), Error> {
    docopy_in(src_root, None, dest_root, a, user, hashes, filter)
}

/// [`docopy`], reading the source through `ctx` when it is the context.
#[allow(clippy::too_many_arguments)]
pub(crate) fn docopy_in(
    src_root: &Path,
    ctx: Option<&crate::context::Root>,
    dest_root: &Path,
    a: &CopyAction,
    user: Option<User>,
    hashes: Option<&HashCache>,
    filter: Option<&SourceFilter>,
) -> Result<(), Error> {
    let src = path_str(src_root)?;
    let vis = Visible::new(src, filter).in_context(ctx);
    let dest = path_str(dest_root)?;
    let src_path = clean_path(&a.src);
    let dest_path = clean_path(&a.dest);
    if !a.create_dest_path {
        let p = root_path(dest, &join(&["/", &a.dest]))?;
        let d = gopath::dir(&p);
        if let Err(e) = sys::lstat(&d) {
            return Err(Error::path("lstat", &d, e).wrap(format!("failed to stat {}", a.dest)));
        }
    }
    let ci = CopyInfo {
        user,
        utime: a.timestamp,
        mode: if a.mode_str.is_empty() { a.mode } else { None },
        mode_str: &a.mode_str,
        copy_dir_contents: a.dir_copy_contents,
        follow_links: a.follow_symlink,
        include: &a.include_patterns,
        exclude: &a.exclude_patterns,
        always_replace: a.always_replace_existing_dest_paths,
        source_owner: a.source_owner,
    };
    let run = || -> Result<(), Error> {
        let m = if !a.allow_wildcard {
            vec![src_path.clone()]
        } else {
            let m = resolve_wildcards(src, &src_path, a.follow_symlink, vis)?;
            if m.is_empty() {
                if a.allow_empty_wildcard {
                    return Ok(());
                }
                return Err(Error::msg(format!("{src_path} not found")));
            }
            m
        };
        for s in &m {
            if a.attempt_unpack
                && unpack::unpack(
                    src,
                    s,
                    dest,
                    &dest_path,
                    user,
                    a.timestamp,
                    vis,
                    a.unpack_limits.as_ref(),
                )?
            {
                continue;
            }
            copy_one(src, s, dest, &dest_path, &ci, hashes, vis)?;
        }
        Ok(())
    };
    run().map_err(|e| e.trim_path(src).trim_path(dest))
}

/// `copy.Copy` for one resolved source.
fn copy_one(
    src_root: &str,
    src: &str,
    dst_root: &str,
    dst: &str,
    ci: &CopyInfo,
    hashes: Option<&HashCache>,
    vis: Visible,
) -> Result<(), Error> {
    let mut ensure = dst.to_string();
    let (d, f) = split(dst);
    if !f.is_empty() && f != "." {
        ensure = d.to_string();
    }
    let mut created_all: Vec<Vec<String>> = Vec::new();
    let r = (|| {
        if !ensure.is_empty() {
            let p = root_path(dst_root, &ensure)?;
            let perm = ci.mode.unwrap_or(DEFAULT_DIRECTORY_MODE);
            created_all.push(mkdir_all(&p, perm, ci.user, ci.utime)?);
        }
        let mode_set = if ci.mode_str.is_empty() {
            None
        } else {
            Some(ModeSet::parse(ci.mode_str, 0).map_err(Error::msg)?)
        };
        let dst = root_path(dst_root, &clean(dst))?;
        let mut c = Copier::new(ci, mode_set, hashes, vis)?;
        let src_followed = root_path_follow(src_root, src, ci.follow_links, vis)?;
        let (dst, created) =
            c.prepare_target_dir(&src_followed, src, &dst, ci.copy_dir_contents)?;
        created_all.push(created);
        c.copy(
            &src_followed,
            "",
            &dst,
            false,
            &MatchInfo::default(),
            &MatchInfo::default(),
        )
    })();
    // Go defers these: they run on error too, last created first.
    for created in created_all.iter().rev() {
        fix_created_parent_dirs(created, ci.utime);
    }
    r
}

struct ParentDir {
    src: String,
    dst: String,
    copied: bool,
}

/// A folder being copied: what [`Copier::leave`] needs once its names
/// (still to copy) are done.
struct OpenDir {
    src: String,
    comps: String,
    target: String,
    names: std::vec::IntoIter<String>,
    inc: MatchInfo,
    exc: MatchInfo,
    fi: Stat,
    target_existed: bool,
    overwrite_meta: bool,
    include: bool,
    created: bool,
}

struct Copier<'a> {
    user: Option<User>,
    utime: Option<i64>,
    mode: Option<u32>,
    mode_set: Option<ModeSet>,
    inodes: HashMap<u64, String>,
    include: Option<PatternMatcher>,
    exclude: Option<PatternMatcher>,
    parent_dirs: Vec<ParentDir>,
    always_replace: bool,
    source_owner: Option<User>,
    hashes: Option<&'a HashCache>,
    vis: Visible<'a>,
}

impl<'a> Copier<'a> {
    fn new(
        ci: &CopyInfo,
        mode_set: Option<ModeSet>,
        hashes: Option<&'a HashCache>,
        vis: Visible<'a>,
    ) -> Result<Copier<'a>, Error> {
        let include = if ci.include.is_empty() {
            None
        } else {
            Some(PatternMatcher::new(ci.include).map_err(|e| {
                Error::msg(e).wrap(format!(
                    "invalid includepatterns: [{}]",
                    ci.include.join(" ")
                ))
            })?)
        };
        let exclude = if ci.exclude.is_empty() {
            None
        } else {
            Some(PatternMatcher::new(ci.exclude).map_err(|e| {
                Error::msg(e).wrap(format!(
                    "invalid excludepatterns: [{}]",
                    ci.exclude.join(" ")
                ))
            })?)
        };
        Ok(Copier {
            user: ci.user,
            utime: ci.utime,
            mode: ci.mode,
            mode_set,
            inodes: HashMap::new(),
            include,
            exclude,
            parent_dirs: Vec::new(),
            always_replace: ci.always_replace,
            source_owner: ci.source_owner,
            hashes,
            vis,
        })
    }

    fn prepare_target_dir(
        &self,
        src_followed: &str,
        src: &str,
        dest: &str,
        copy_dir_contents: bool,
    ) -> Result<(String, Vec<String>), Error> {
        let fi_src = self
            .vis
            .lstat(src_followed)
            .map_err(|e| Error::path("lstat", src_followed, e))?;
        let fi_dest = match sys::stat(dest) {
            Ok(st) => Some(st),
            Err(libc::ENOENT) => None,
            Err(e) => {
                return Err(Error::path("stat", dest, e).wrap("failed to lstat destination path"));
            }
        };
        let mut dest = dest.to_string();
        if (!copy_dir_contents && fi_src.is_dir() && fi_dest.is_some())
            || (!fi_src.is_dir() && fi_dest.is_some_and(|d| d.is_dir()))
        {
            dest = join(&[&dest, &gopath::base(src)]);
        }
        let mut target = gopath::dir(&dest);
        if copy_dir_contents && fi_src.is_dir() && fi_dest.is_none() {
            target = dest.clone();
        }
        let mode = self.mode.unwrap_or(DEFAULT_DIRECTORY_MODE);
        let created = mkdir_all(&target, mode, self.user, self.utime)?;
        Ok((dest, created))
    }

    fn matches(
        m: &Option<PatternMatcher>,
        what: &str,
        path: &str,
        parent: &MatchInfo,
    ) -> Result<(Option<bool>, MatchInfo), Error> {
        match m {
            None => Ok((None, MatchInfo::default())),
            Some(pm) => {
                let (ok, info) = pm
                    .matches_using_parent_results(path, parent)
                    .map_err(|e| Error::msg(e).wrap(format!("failed to match {what}")))?;
                Ok((Some(ok), info))
            }
        }
    }

    /// The copy of `src` (and, for a folder, everything in it) to
    /// `target`. Upstream recurses once per folder level; here the folders
    /// being copied are an explicit stack, so a tree of any depth is copied
    /// on any thread's stack, in the same order with the same results.
    fn copy(
        &mut self,
        src: &str,
        comps: &str,
        target: &str,
        overwrite_meta: bool,
        parent_inc: &MatchInfo,
        parent_exc: &MatchInfo,
    ) -> Result<(), Error> {
        let mut stack: Vec<OpenDir> = Vec::new();
        if let Some(d) = self.enter(src, comps, target, overwrite_meta, parent_inc, parent_exc)? {
            stack.push(d);
        }
        while let Some(top) = stack.last_mut() {
            let Some(n) = top.names.next() else {
                let d = stack.pop().expect("a folder on the stack");
                self.leave(d)?;
                continue;
            };
            let child = join(&[&top.src, &n]);
            // the folder was found visible on the way here (the source by
            // prepare_target_dir's lstat): only the entry is asked about
            if let Ok(st) = self.vis.lstat_raw(&child)
                && self.vis.hides_entry(&child, st.is_dir())
            {
                continue;
            }
            let (comps, target) = (join(&[&top.comps, &n]), join(&[&top.target, &n]));
            let entered = self.enter(&child, &comps, &target, true, &top.inc, &top.exc)?;
            if let Some(d) = entered {
                stack.push(d);
            }
        }
        Ok(())
    }

    /// Upstream's `copy` up to the recursion: an entry that is not a folder
    /// is copied whole; a folder is made and returned with its names, for
    /// [`Copier::leave`] once they are all copied.
    #[allow(clippy::too_many_arguments)]
    fn enter(
        &mut self,
        src: &str,
        comps: &str,
        target: &str,
        overwrite_meta: bool,
        parent_inc: &MatchInfo,
        parent_exc: &MatchInfo,
    ) -> Result<Option<OpenDir>, Error> {
        let mut include = true;
        let mut excluded = false;
        let mut inc_info = MatchInfo::default();
        let mut exc_info = MatchInfo::default();
        if !comps.is_empty() {
            let (m, info) = Self::matches(&self.include, "includepatterns", comps, parent_inc)?;
            inc_info = info;
            include = m.unwrap_or(true);
            let (m, info) = Self::matches(&self.exclude, "excludepatterns", comps, parent_exc)?;
            exc_info = info;
            if m == Some(true) {
                include = false;
                excluded = true;
            }
            let can_skip = !include
                && self.include.is_none()
                && self.exclude.as_ref().is_none_or(|e| !e.exclusions());
            if can_skip {
                return Ok(None);
            }
        }
        let fi = self
            .vis
            .lstat_raw(src)
            .map_err(|e| Error::path("lstat", src, e).wrap(format!("failed to stat {src}")))?;
        if !include && !fi.is_dir() {
            return Ok(None);
        }
        let target_fi = match sys::lstat(target) {
            Ok(st) => Some(st),
            Err(libc::ENOENT) => None,
            Err(e) => {
                return Err(Error::path("lstat", target, e).wrap(format!("failed to stat {target}")));
            }
        };
        if include {
            self.remove_target_if_needed(target, &fi, target_fi.as_ref())?;
            self.create_parent_dirs(src, overwrite_meta)?;
        }
        if !fi.is_dir() {
            if !include {
                return Ok(None);
            }
            ensure_empty_file_target(target)?;
        }
        // The xattrs a regular file's copy read, if it copied one: the
        // same list is written to the target (None when unreadable).
        let mut file_xattrs: Option<Option<Xattrs>> = None;
        match fi.fmt() {
            sys::S_IFDIR => {
                let (created, names) =
                    self.open_directory(src, target, &fi, overwrite_meta, include, excluded)?;
                return Ok(Some(OpenDir {
                    src: src.to_owned(),
                    comps: comps.to_owned(),
                    target: target.to_owned(),
                    names: names.into_iter(),
                    inc: inc_info,
                    exc: exc_info,
                    fi,
                    target_existed: target_fi.is_some(),
                    overwrite_meta,
                    include,
                    created,
                }));
            }
            sys::S_IFREG => {
                let link = self.link_source(target, &fi);
                if let Some(link) = link {
                    sys::link(&link, target).map_err(|e| {
                        Error::link("link", &link, target, e).wrap("failed to create hard link")
                    })?;
                } else {
                    file_xattrs = Some(
                        self.copy_file(src, target, &fi)
                            .map_err(|e| e.wrap("failed to copy files"))?,
                    );
                }
            }
            sys::S_IFLNK => {
                let link = self.vis.readlink(src).map_err(|e| {
                    Error::path("readlink", src, e).wrap(format!("failed to read link: {src}"))
                })?;
                sys::symlink(&link, target).map_err(|e| {
                    Error::link("symlink", &link, target, e)
                        .wrap(format!("failed to create symlink: {target}"))
                })?;
            }
            _ => {
                // devices, fifos and sockets: a socket becomes a plain stub
                let mut mode = fi.mode();
                mode &= !sys::S_IFSOCK;
                let fmt = fi.fmt();
                let rdev = if fmt == sys::S_IFCHR || fmt == sys::S_IFBLK {
                    fi.rdev()
                } else {
                    0
                };
                sys::mknod(target, mode, rdev).map_err(|e| {
                    Error::msg(super::error::errno_text(e)).wrap("failed to create device")
                })?;
            }
        }
        if include {
            self.copy_file_info(&fi, target)
                .map_err(|e| e.wrap("failed to copy file info"))?;
            match &file_xattrs {
                Some(x) => copy_xattr_values(target, x.as_deref()),
                None => copy_xattrs(target, src, self.vis),
            }
        }
        Ok(None)
    }

    /// The rest of upstream's `copy` for a folder whose names are all
    /// copied: its metadata, now that nothing more is written in it.
    fn leave(&mut self, d: OpenDir) -> Result<(), Error> {
        self.parent_dirs.pop();
        let (mut copy_file_info, mut restore_timestamp) = (d.include, false);
        if !d.overwrite_meta {
            copy_file_info = d.created;
            restore_timestamp = !d.created;
        }
        if copy_file_info {
            self.copy_file_info(&d.fi, &d.target)
                .map_err(|e| e.wrap("failed to copy file info"))?;
            copy_xattrs(&d.target, &d.src, self.vis);
        } else if restore_timestamp && d.target_existed {
            self.copy_file_timestamp(&d.fi, &d.target)
                .map_err(|e| e.wrap("failed to restore file timestamp"))?;
        }
        Ok(())
    }

    fn link_source(&mut self, target: &str, fi: &Stat) -> Option<String> {
        if fi.is_dir() || fi.nlink() <= 1 {
            return None;
        }
        match self.inodes.get(&fi.ino()) {
            Some(p) => Some(p.clone()),
            None => {
                self.inodes.insert(fi.ino(), target.to_string());
                None
            }
        }
    }

    fn remove_target_if_needed(
        &self,
        target: &str,
        src_fi: &Stat,
        target_fi: Option<&Stat>,
    ) -> Result<(), Error> {
        if !self.always_replace {
            return Ok(());
        }
        let Some(t) = target_fi else { return Ok(()) };
        if src_fi.is_dir() && t.is_dir() {
            return Ok(());
        }
        sys::remove_all(target)
    }

    /// Parent directories held back by include patterns are created once a
    /// child turns out to be included.
    fn create_parent_dirs(&mut self, src: &str, overwrite_meta: bool) -> Result<(), Error> {
        for i in 0..self.parent_dirs.len() {
            if self.parent_dirs[i].copied {
                continue;
            }
            let (psrc, pdst) = (
                self.parent_dirs[i].src.clone(),
                self.parent_dirs[i].dst.clone(),
            );
            let fi = self
                .vis
                .stat(&psrc)
                .map_err(|e| Error::path("stat", &psrc, e).wrap(format!("failed to stat {src}")))?;
            if !fi.is_dir() {
                return Err(Error::msg(format!("{psrc} is not a directory")));
            }
            let created = copy_directory_only(&pdst, &fi, overwrite_meta)?;
            if created {
                self.copy_file_info(&fi, &pdst)
                    .map_err(|e| e.wrap("failed to copy file info"))?;
                copy_xattrs(&pdst, &psrc, self.vis);
            }
            self.parent_dirs[i].copied = true;
        }
        Ok(())
    }

    /// Upstream's `copyDirectory` before its loop: the folder made (when
    /// included), remembered as a parent, and its names, none when it is
    /// excluded with no exception that could bring anything in it back.
    /// Returns whether the folder was made, as upstream's result.
    fn open_directory(
        &mut self,
        src: &str,
        dst: &str,
        stat: &Stat,
        overwrite_meta: bool,
        include: bool,
        excluded: bool,
    ) -> Result<(bool, Vec<String>), Error> {
        let mut created = false;
        let mut pd = ParentDir {
            src: src.to_string(),
            dst: dst.to_string(),
            copied: false,
        };
        if include {
            created = copy_directory_only(dst, stat, overwrite_meta)?;
            pd.copied = true;
        }
        self.parent_dirs.push(pd);
        if excluded && self.exclude.as_ref().is_none_or(|e| !e.exclusions()) {
            // upstream returns false here, whether or not it made the folder
            return Ok((false, Vec::new()));
        }
        let names = self
            .vis
            .read_dir(src)
            .map_err(|e| Error::path("open", src, e).wrap(format!("failed to read {src}")))?;
        Ok((created, names))
    }

    fn copy_file(
        &self,
        source: &str,
        target: &str,
        fi: &Stat,
    ) -> Result<Option<Xattrs>, Error> {
        let ctx_file = self
            .vis
            .context_file(source)
            .map_err(|e| Error::path("open", source, e))?;
        // The source's xattrs are read once: the header hash and the copy
        // both use them (None when they cannot be read: no cached hash
        // then, and a copy that cannot set xattrs is not an error).
        let xattrs: Option<Xattrs> = self.vis.llistxattr(source).ok().map(|keys| {
            keys.into_iter()
                .filter_map(|k| self.vis.lgetxattr(source, &k).ok().map(|v| (k, v)))
                .collect()
        });
        // A file an index vouches for at this stat is taken by path, not
        // read: its digest is the one the key was made of, and the layer
        // writer checks its bytes against the vouched sha256.
        if let Some(cache) = self.hashes
            && let Some((d, sha)) = cache.vouched(source, fi)
            && sys::put_vouched(source, ctx_file.clone(), target, fi.size() as u64, sha)
                .map_err(|f| Error::io(f.op, target, &f.err))?
        {
            cache.insert(source, fi, d);
            return Ok(xattrs);
        }
        // The bytes that are copied are the bytes that are hashed: one
        // read feeds both, so a cache key can never describe other content
        // than what the layer holds.
        let mut hasher = self
            .hashes
            .map(|_| FileHasher::with_xattrs(source, fi, self.vis, xattrs.as_deref()));
        let mut each = |b: &[u8]| {
            if let Some(h) = &mut hasher {
                h.update(b);
            }
        };
        let each: Option<sys::Chunks<'_>> = if self.hashes.is_some() {
            Some(&mut each)
        } else {
            None
        };
        let vis = self.vis;
        sys::copy_file(source, ctx_file, &|| vis.open(source), target, each).map_err(|f| {
            let at = if f.on_source { source } else { target };
            let e = Error::io(f.op, at, &f.err);
            match (f.op, f.on_source) {
                ("open", true) => e.wrap(format!("failed to open source {source}")),
                ("open", false) => e.wrap(format!("failed to open target {target}")),
                _ => e.wrap("userspace copy failed"),
            }
        })?;
        if let (Some(cache), Some(h)) = (self.hashes, hasher) {
            // kept only if the file did not change while it was read
            if let Ok(after) = self.vis.lstat_raw(source)
                && after.identity() == fi.identity()
                && after.uid() == fi.uid()
                && after.gid() == fi.gid()
                && let Some(d) = h.finish()
            {
                cache.insert(source, fi, d);
            }
        }
        Ok(xattrs)
    }

    fn copy_file_info(&self, fi: &Stat, name: &str) -> Result<(), Error> {
        let old = self.source_owner.unwrap_or(User {
            uid: fi.uid(),
            gid: fi.gid(),
        });
        chown(name, Some(old), self.user).map_err(|e| e.wrap(format!("failed to chown {name}")))?;
        let mut m = fi.perm();
        if let Some(ms) = &self.mode_set {
            m = ms.apply(m, fi.is_dir());
        } else if let Some(mode) = self.mode {
            m = mode & 0o7777;
        }
        if !fi.is_symlink() {
            sys::chmod(name, m).map_err(|e| {
                Error::path("chmod", name, e).wrap(format!("failed to chmod {name}"))
            })?;
        }
        self.copy_file_timestamp(fi, name)
    }

    fn copy_file_timestamp(&self, fi: &Stat, name: &str) -> Result<(), Error> {
        if self.utime.is_some() {
            return utimes(name, self.utime);
        }
        let (atime, mtime) = if self.vis.reads_context() {
            (as_sent(fi.atime()), as_sent(fi.mtime()))
        } else {
            (fi.atime(), fi.mtime())
        };
        sys::lutimes(name, atime, mtime).map_err(|e| {
            Error::msg(format!(
                "failed to utime {name}: {}",
                super::error::errno_text(e)
            ))
        })
    }
}

/// A context file's time as BuildKit's copy of it gets it: the client
/// sends it as int64 nanoseconds (Go's `UnixNano`, which wraps past
/// 2262), and the snapshot it is written into is ext4, which holds no
/// time before 1901 and sets the earliest it holds instead (9300000000 s
/// comes out as -2147483648).
fn as_sent(t: libc::timespec) -> libc::timespec {
    #[allow(clippy::unnecessary_cast)]
    let ns = (t.tv_sec as i64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(t.tv_nsec as i64);
    let (sec, nsec) = (ns.div_euclid(1_000_000_000), ns.rem_euclid(1_000_000_000));
    const EXT4_MIN: i64 = -(1 << 31);
    if sec < EXT4_MIN {
        return libc::timespec {
            tv_sec: EXT4_MIN as _,
            tv_nsec: 0,
        };
    }
    libc::timespec {
        tv_sec: sec as _,
        tv_nsec: nsec as _,
    }
}

fn copy_directory_only(dst: &str, stat: &Stat, overwrite_meta: bool) -> Result<bool, Error> {
    match sys::lstat(dst) {
        Err(libc::ENOENT) => {
            sys::mkdir(dst, stat.perm())
                .map_err(|e| Error::path("mkdir", dst, e).wrap(format!("failed to mkdir {dst}")))?;
            Ok(true)
        }
        Err(e) => Err(Error::path("lstat", dst, e)),
        Ok(st) if !st.is_dir() => Err(Error::msg(format!("cannot copy to non-directory: {dst}"))),
        Ok(_) => {
            if overwrite_meta {
                sys::chmod(dst, stat.perm()).map_err(|e| {
                    Error::path("chmod", dst, e).wrap(format!("failed to chmod on {dst}"))
                })?;
            }
            Ok(false)
        }
    }
}

fn ensure_empty_file_target(dst: &str) -> Result<(), Error> {
    match sys::lstat(dst) {
        Err(libc::ENOENT) => Ok(()),
        Err(e) => Err(Error::path("lstat", dst, e).wrap("failed to lstat file target")),
        Ok(st) if st.is_dir() => Err(Error::msg(format!(
            "cannot replace to directory {dst} with file"
        ))),
        Ok(_) => sys::remove(dst),
    }
}

/// Every xattr of `src` onto `dst`. Failures are only logged by BuildKit's
/// handler and never fail the copy, so they are dropped here.
fn copy_xattrs(dst: &str, src: &str, vis: Visible) {
    let Ok(keys) = vis.llistxattr(src) else {
        return;
    };
    for k in keys {
        if let Ok(v) = vis.lgetxattr(src, &k) {
            let _ = sys::lsetxattr(dst, &k, &v);
        }
    }
}

/// [`copy_xattrs`] from a source's xattrs already read (by its copy).
fn copy_xattr_values(dst: &str, xattrs: Option<&[(String, Vec<u8>)]>) {
    for (k, v) in xattrs.unwrap_or_default() {
        let _ = sys::lsetxattr(dst, k, v);
    }
}

// ---- the other file actions (solver/llbsolver/file/backend.go) ----

pub(crate) fn mkdir_action(root: &Path, a: &MkdirAction, user: Option<User>) -> Result<(), Error> {
    let d = path_str(root)?;
    let r = (|| {
        let p = root_path(d, &a.path)?;
        if a.make_parents {
            mkdir_all(&p, a.mode & 0o777, user, a.timestamp)?;
        } else {
            match sys::mkdir(&p, a.mode & 0o777) {
                Err(libc::EEXIST) => return Ok(()),
                Err(e) => return Err(Error::path("mkdir", &p, e)),
                Ok(()) => {}
            }
            chown(&p, None, user)?;
            utimes(&p, a.timestamp)?;
        }
        Ok(())
    })();
    r.map_err(|e| e.trim_path(d))
}

pub(crate) fn symlink_action(
    root: &Path,
    a: &SymlinkAction,
    user: Option<User>,
) -> Result<(), Error> {
    let d = path_str(root)?;
    let r = (|| {
        let newpath = root_path(d, &join(&["/", &a.newpath]))?;
        sys::symlink(&a.oldpath, &newpath)
            .map_err(|e| Error::link("symlink", &a.oldpath, &newpath, e))?;
        chown(&newpath, None, user)?;
        utimes(&newpath, a.timestamp)
    })();
    r.map_err(|e| e.trim_path(d))
}

pub(crate) fn mkfile_action(
    root: &Path,
    a: &MkfileAction,
    user: Option<User>,
) -> Result<(), Error> {
    let d = path_str(root)?;
    let r = (|| {
        let target = join(&["/", &a.path]);
        let p = root_path(d, &target)?;
        if p == d {
            return Err(Error::path("mkfile", &target, libc::EISDIR));
        }
        replace_with_file(&p, &a.data, a.mode & 0o777, user, a.timestamp)
            .map_err(|e| e.set_path(&p))
    })();
    r.map_err(|e| e.trim_path(d))
}

/// Writes the data to a new file next to `p` and renames it into place, so
/// an inode already at `p` (a device node, say) is replaced, never opened.
fn replace_with_file(
    p: &str,
    dt: &[u8],
    mode: u32,
    user: Option<User>,
    tm: Option<i64>,
) -> Result<(), Error> {
    let dir = gopath::dir(p);
    let (tmp, mut f) = create_temp(&dir, ".tmp-mkfile")?;
    let r = (|| {
        f.write_all(dt).map_err(|e| Error::io("write", &tmp, &e))?;
        drop(f);
        sys::chmod(&tmp, mode).map_err(|e| Error::path("chmod", &tmp, e))?;
        chown(&tmp, None, user)?;
        if let Some(tm) = tm {
            let t = timespec(tm);
            sys::utimes(&tmp, t, t).map_err(|e| Error::path("chtimes", &tmp, e))?;
        }
        sys::rename(&tmp, p).map_err(|e| Error::path("rename", p, e))
    })();
    if r.is_err() {
        let _ = sys::unlink(&tmp);
    }
    r
}

fn create_temp(dir: &str, prefix: &str) -> Result<(String, Box<dyn Write>), Error> {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for i in 0..10000u128 {
        let n = (seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(i * 1442695040888963407))
            % 1_000_000_000;
        let p = join(&[dir, &format!("{prefix}{n}")]);
        match sys::create(&p, 0o600, true) {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::io("createtemp", &format!("{dir}/{prefix}*"), &e)),
        }
    }
    Err(Error::path(
        "createtemp",
        &format!("{dir}/{prefix}*"),
        libc::EEXIST,
    ))
}

pub(crate) fn rm_action(root: &Path, a: &RmAction) -> Result<(), Error> {
    let d = path_str(root)?;
    let r = (|| {
        if a.allow_wildcard {
            for s in resolve_wildcards(d, &clean_path(&a.path), false, Visible::ALL)? {
                rm_path(d, &s, a.allow_not_found)?;
            }
            return Ok(());
        }
        rm_path(d, &a.path, a.allow_not_found)
    })();
    r.map_err(|e| e.trim_path(d))
}

fn rm_path(root: &str, src: &str, allow_not_found: bool) -> Result<(), Error> {
    let src = join(&["/", src]);
    let (dir, base) = split(&src);
    if base.is_empty() {
        return Err(Error::msg("rmPath: invalid empty path"));
    }
    let dir = root_path(root, dir)?;
    let p = join(&[&dir, base]);
    if !allow_not_found && let Err(libc::ENOENT) = sys::stat(&p) {
        return Err(Error::path("stat", &p, libc::ENOENT));
    }
    sys::remove_all(&p)
}

#[cfg(test)]
mod sent_tests {
    use super::as_sent;
    use crate::copy::{CopyAction, HashCache};

    #[test]
    fn context_times_come_out_as_buildkit_sets_them() {
        let t = |s: i64| {
            as_sent(libc::timespec {
                tv_sec: s as _,
                tv_nsec: 0,
            })
            .tv_sec
        };
        assert_eq!(t(-86400), -86400);
        assert_eq!(t(2147483648), 2147483648);
        assert_eq!(t(8589934592), 8589934592);
        assert_eq!(t(9300000000), -2147483648);
        assert_eq!(t(-3_000_000_000), -2147483648);
    }

    /// Benchmark (not a test): the xattr calls a copy of N files with K
    /// xattrs each makes on its source, read through a context handle (so
    /// the probe counts them). Run alone, for quiet counts:
    /// `cargo test --profile fast -p kiri-forge --lib -- --ignored --exact copy::fsutil::sent_tests::bench_xattr_calls_of_a_copy --nocapture --test-threads=1`
    /// and take the median of the runs printed.
    #[test]
    #[ignore = "benchmark"]
    fn bench_xattr_calls_of_a_copy() {
        const N: usize = 500;
        const K: usize = 2;
        let base = std::env::temp_dir().join(format!("kiri-xattr-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(src.join("m")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        for i in 0..N {
            let p = src.join(format!("m/f{i:03}"));
            std::fs::write(&p, format!("{i}\n")).unwrap();
            let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
            for k in 0..K {
                let n = std::ffi::CString::new(format!("user.bench{k}")).unwrap();
                let v = [b'v'; 4];
                // SAFETY: both strings are NUL-terminated and v is a valid buffer.
                let r = unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
                assert_eq!(r, 0, "setxattr: {}", std::io::Error::last_os_error());
            }
        }
        let root = crate::context::Root::open(&src, None, &[]).unwrap();
        let action = CopyAction { src: ".".into(), dest: ".".into(), dir_copy_contents: true, create_dest_path: true, ..Default::default() };
        for run in 0..3 {
            let d = dst.join(format!("run{run}"));
            std::fs::create_dir_all(&d).unwrap();
            crate::context::probe::start(std::time::Duration::ZERO);
            crate::copy::copy_in_context(&root, &d, &action, None, Some(&HashCache::new()), None).unwrap();
            let n = crate::context::probe::take();
            eprintln!("bench_xattr run {run}: {} xattr calls for {N} files with {K} xattrs each ({n:?})", n.xattr);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
