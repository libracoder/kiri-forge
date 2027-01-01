//! Tar headers byte for byte as Go's `archive/tar` writes them for a layer,
//! which is what BuildKit's differ (containerd's `ChangeWriter`, header
//! format PAX requested) puts in every layer it makes.
//! A layer's diff_id is the sha256 of these bytes, so a step built here only
//! hits the same cache and gets the same image id if every byte matches.
//!
//! The `tar` crate is not used for this: it writes the checksum field as
//! seven digits and a NUL where Go writes six, a NUL and a space, and it
//! splits and normalises names by its own rules.
//!
//! What Go does, in the order it decides it (archive/tar `writer.go`
//! `writeUSTARHeader`, `writePAXHeader`, `templateV7Plus`, `writeRawFile`;
//! `common.go` `allowedFormats`; `format.go` `setFormat`):
//! - USTAR whenever every field fits: an ASCII name of up to 100 bytes, or
//!   one up to 256 that splits at a `/` into a prefix of up to 155 and a
//!   name of up to 100; an ASCII link name of up to 100; uid and gid below
//!   8^7; size below 8^11; mtime from 0 to 8^11 - 1; no xattr.
//! - Otherwise PAX: an `x` header named `<dir>/PaxHeaders.0/<base>` holding
//!   the records, sorted by key, then the main header with the name cut to
//!   100 bytes of its ASCII, no prefix, and 0 in any number that did not fit.
//!
//! Notice: this file was written from the Go `archive/tar` writer functions
//! named above, to give the same bytes, so it is a changed version of that
//! code and not the original. The Go standard library is Copyright 2009 The
//! Go Authors, licensed under a BSD 3-clause licence. Licence texts and
//! upstream notices are in NOTICE, section "Ported code".

use std::io::Write;
use std::os::unix::ffi::OsStrExt as _;

use crate::ports::{Content, CopyKind, CopyLayer, Error};
use crate::splice::{Bodies, Previous, Run, Spliced, Splicer};

pub const BLOCK: usize = 512;

/// What Go's `Writer.Close` writes after the last entry.
pub const END: [u8; 2 * BLOCK] = [0; 2 * BLOCK];

/// The tar typeflag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    HardLink,
    Symlink,
    Char,
    Block,
    Dir,
    Fifo,
}

impl Kind {
    fn flag(self) -> u8 {
        match self {
            Kind::File => b'0',
            Kind::HardLink => b'1',
            Kind::Symlink => b'2',
            Kind::Char => b'3',
            Kind::Block => b'4',
            Kind::Dir => b'5',
            Kind::Fifo => b'6',
        }
    }
}

/// One entry's header fields, as containerd fills them in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Relative, `/`-separated; a directory's ends in `/`.
    pub name: &'a [u8],
    pub kind: Kind,
    pub link: &'a [u8],
    /// Permission bits plus setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    /// 0 for anything but a regular file's body.
    pub size: u64,
    /// Whole seconds.
    pub mtime: i64,
    pub devmajor: u32,
    pub devminor: u32,
    /// Extra PAX records (`SCHILY.xattr.security.capability`); any forces PAX.
    pub records: &'a [(&'a str, &'a [u8])],
}

impl Entry<'_> {
    /// A whiteout as containerd writes one: mode 0, owner 0, time 0.
    pub fn whiteout(name: &[u8]) -> Entry<'_> {
        Entry {
            name,
            kind: Kind::File,
            link: b"",
            mode: 0,
            uid: 0,
            gid: 0,
            size: 0,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            records: &[],
        }
    }
}

/// Bytes of zeros after a body of `size` bytes, up to the next block.
pub fn padding(size: u64) -> usize {
    ((BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64) as usize
}

fn fits_octal(width: usize, x: i128) -> bool {
    x >= 0 && x < (1i128 << ((width - 1) * 3))
}

/// Go's `formatString`: the bytes, NUL-terminated if shorter than the field.
/// A name too long for its field whose cut ends in `/` loses that slash, so
/// no reader takes a file for a directory.
fn put_str(field: &mut [u8], s: &[u8]) {
    let n = s.len().min(field.len());
    field[..n].copy_from_slice(&s[..n]);
    if s.len() < field.len() {
        field[s.len()] = 0;
    }
    if s.len() > field.len() && field[field.len() - 1] == b'/' {
        let kept = field.len()
            - 1
            - s[..field.len() - 1]
                .iter()
                .rev()
                .take_while(|&&b| b == b'/')
                .count();
        field[kept] = 0;
    }
}

/// Go's `formatOctal`: zero-padded to the field less one byte, then as a
/// string; 0 when it does not fit.
fn put_octal(field: &mut [u8], x: i128) {
    let x = if fits_octal(field.len(), x) { x } else { 0 };
    let mut digits = Vec::with_capacity(24);
    let mut v = x;
    loop {
        digits.push(b'0' + (v % 8) as u8);
        v /= 8;
        if v == 0 {
            break;
        }
    }
    while digits.len() < field.len() - 1 {
        digits.push(b'0');
    }
    digits.reverse();
    put_str(field, &digits);
}

fn ascii(s: &[u8]) -> bool {
    s.iter().all(|b| *b < 0x80)
}

/// Go's `splitUSTARPath`.
fn split_ustar(name: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut len = name.len();
    if len <= 100 || !ascii(name) {
        return None;
    } else if len > 156 {
        len = 156;
    } else if name[len - 1] == b'/' {
        len -= 1;
    }
    let i = name[..len].iter().rposition(|b| *b == b'/')?;
    let (nlen, plen) = (name.len() - i - 1, i);
    if i == 0 || nlen > 100 || nlen == 0 || plen > 155 {
        return None;
    }
    Some((&name[..i], &name[i + 1..]))
}

/// Magic, version and checksum, as Go's `setFormat` for USTAR and PAX.
fn seal(b: &mut [u8; BLOCK]) {
    b[257..263].copy_from_slice(b"ustar\0");
    b[263..265].copy_from_slice(b"00");
    b[148..156].fill(b' ');
    let sum: u32 = b.iter().map(|&x| u32::from(x)).sum();
    put_octal(&mut b[148..155], i128::from(sum));
    b[155] = b' ';
}

/// `put_str`, cutting to ASCII first only when the header is PAX's (the
/// USTAR header is all ASCII already, so the common case copies once).
fn put_clean(field: &mut [u8], s: &[u8], to_ascii: bool) {
    if !to_ascii || ascii(s) {
        return put_str(field, s);
    }
    let cut: Vec<u8> = s.iter().copied().filter(|c| *c < 0x80).collect();
    put_str(field, &cut);
}

/// Go's `templateV7Plus`.
fn template(e: &Entry<'_>, name: &[u8], to_ascii: bool) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    put_clean(&mut b[0..100], name, to_ascii);
    put_octal(&mut b[100..108], i128::from(e.mode));
    put_octal(&mut b[108..116], i128::from(e.uid));
    put_octal(&mut b[116..124], i128::from(e.gid));
    put_octal(&mut b[124..136], i128::from(e.size));
    put_octal(&mut b[136..148], i128::from(e.mtime));
    b[156] = e.kind.flag();
    put_clean(&mut b[157..257], e.link, to_ascii);
    // uname and gname stay empty: names are never looked up.
    b[265] = 0;
    b[297] = 0;
    put_octal(&mut b[329..337], i128::from(e.devmajor));
    put_octal(&mut b[337..345], i128::from(e.devminor));
    b
}

/// Go's `formatPAXRecord`: `<len> <key>=<value>\n`, the length counting itself.
fn pax_record(out: &mut Vec<u8>, key: &str, value: &[u8]) {
    let base = key.len() + value.len() + 3;
    let mut size = base + decimal_len(base);
    if decimal_len(size) + base != size {
        size = base + decimal_len(size);
    }
    out.extend_from_slice(size.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(key.as_bytes());
    out.push(b'=');
    out.extend_from_slice(value);
    out.push(b'\n');
}

fn decimal_len(n: usize) -> usize {
    n.to_string().len()
}

/// Go's `path.Join(path.Split(name)...)` with `PaxHeaders.0` between, as
/// `writePAXHeader` names the extended header, then `writeRawFile`'s cut.
fn pax_name(name: &[u8]) -> Vec<u8> {
    let (dir, base) = match name.iter().rposition(|b| *b == b'/') {
        Some(i) => (&name[..=i], &name[i + 1..]),
        None => (&name[..0], name),
    };
    let mut parts: Vec<&[u8]> = Vec::new();
    for p in dir
        .split(|b| *b == b'/')
        .chain([&b"PaxHeaders.0"[..], base])
    {
        match p {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut joined = parts.join(&b'/');
    joined.retain(|b| *b < 0x80);
    joined.truncate(100);
    while joined.last() == Some(&b'/') {
        joined.pop();
    }
    joined
}

/// Appends the header block(s) of `e` to `out`: the PAX header and its
/// records first when Go would need them. The body (for a regular file,
/// `e.size` bytes) and its [`padding`] are the caller's to write.
pub fn header(out: &mut Vec<u8>, e: &Entry<'_>) {
    let mut pax: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut ustar = e.records.is_empty();
    let name_long = e.name.len() > 100;
    if !ascii(e.name) || name_long {
        if split_ustar(e.name).is_none() {
            ustar = false;
        }
        pax.push(("path", e.name.to_vec()));
    }
    if !ascii(e.link) || e.link.len() > 100 {
        ustar = false;
        pax.push(("linkpath", e.link.to_vec()));
    }
    for (key, v, width) in [
        ("uid", i128::from(e.uid), 8),
        ("gid", i128::from(e.gid), 8),
        ("size", i128::from(e.size), 12),
    ] {
        if !fits_octal(width, v) {
            ustar = false;
            pax.push((key, v.to_string().into_bytes()));
        }
    }
    if !fits_octal(12, i128::from(e.mtime)) {
        ustar = false;
        pax.push(("mtime", e.mtime.to_string().into_bytes()));
    }
    if ustar {
        let (prefix, name) = split_ustar(e.name).unwrap_or((b"", e.name));
        let mut b = template(e, name, false);
        put_str(&mut b[345..500], prefix);
        seal(&mut b);
        out.extend_from_slice(&b);
        return;
    }
    for (k, v) in e.records {
        if !pax.iter().any(|(have, _)| have == k) {
            pax.push((k, v.to_vec()));
        }
    }
    pax.sort_by(|a, b| a.0.cmp(b.0));
    let mut data = Vec::new();
    for (k, v) in &pax {
        pax_record(&mut data, k, v);
    }
    let mut x = [0u8; BLOCK];
    put_str(&mut x[0..100], &pax_name(e.name));
    put_octal(&mut x[100..108], 0);
    put_octal(&mut x[108..116], 0);
    put_octal(&mut x[116..124], 0);
    put_octal(&mut x[124..136], data.len() as i128);
    put_octal(&mut x[136..148], 0);
    x[156] = b'x';
    seal(&mut x);
    out.extend_from_slice(&x);
    let pad = padding(data.len() as u64);
    out.extend_from_slice(&data);
    out.resize(out.len() + pad, 0);
    let mut b = template(e, e.name, true);
    seal(&mut b);
    out.extend_from_slice(&b);
}

/// Refuses a layer entry name that carries a `.wh.` whiteout marker: a
/// whiteout is applied when a layer is unpacked, never kept in one.
pub fn check_entry_name(path: &str) -> Result<(), Error> {
    if path.split('/').any(|part| part.starts_with(".wh.")) {
        return Err(Error::Refused(format!(
            "/{path}: names starting .wh. cannot be kept in a layer"
        )));
    }
    Ok(())
}

/// Writes a COPY or ADD layer tar to `out`, splicing unchanged bodies and runs
/// from `previous` where available and verifying every context file's sha256
/// in the same read that copies it.
pub fn write_spliced(
    copy: &CopyLayer,
    out: &mut dyn Write,
    previous: Option<Previous<'_>>,
    runs: &[Run],
) -> Result<(Bodies, Spliced), Error> {
    let mut s = Splicer::new(out, previous);
    let mut head = Vec::with_capacity(3 * BLOCK);
    crate::splice::write_entries(&mut s, &copy.entries, runs, &mut |out, e| {
        check_entry_name(&e.path)?;
        if e.path.is_empty()
            || e.path.starts_with('/')
            || e.path.ends_with('/')
            || e.path
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(Error::Refused(format!("bad path in a copy: {:?}", e.path)));
        }
        // known_size parses the digest and looks through the previous layer,
        // the held bytes and the read-ahead: ask it once, not twice.
        let known = match &e.kind {
            CopyKind::File(Content::Context { sha256, .. } | Content::InContext { sha256, .. }) => {
                out.known_size(sha256)
            }
            _ => None,
        };
        let (kind, link, size, name) = match (known, &e.kind) {
            (_, CopyKind::Dir) => (Kind::Dir, &b""[..], 0, format!("{}/", e.path)),
            (_, CopyKind::File(Content::Inline(bytes))) => {
                (Kind::File, &b""[..], bytes.len() as u64, e.path.clone())
            }
            (Some(size), CopyKind::File(Content::Context { .. } | Content::InContext { .. })) => {
                (Kind::File, &b""[..], size, e.path.clone())
            }
            (_, CopyKind::File(Content::Context { path, .. })) => {
                let _p = crate::context::probe::call(crate::context::probe::Op::Stat);
                let m = std::fs::symlink_metadata(path)?;
                if !m.is_file() {
                    return Err(Error::Mismatch(format!(
                        "{} is no longer a file",
                        path.display()
                    )));
                }
                (Kind::File, &b""[..], m.len(), e.path.clone())
            }
            (_, CopyKind::File(Content::InContext { root, rel, .. })) => {
                let st = root.lstat(rel.as_os_str().as_bytes())?;
                #[allow(clippy::unnecessary_cast)]
                let is_file = (st.st_mode as u32 & libc::S_IFMT as u32) == (libc::S_IFREG as u32);
                if !is_file {
                    return Err(Error::Mismatch(format!(
                        "{}/{} is no longer a file",
                        root.path().display(),
                        rel.display()
                    )));
                }
                #[allow(clippy::unnecessary_cast)]
                let size = st.st_size as u64;
                (Kind::File, &b""[..], size, e.path.clone())
            }
            (_, CopyKind::Symlink { target }) => {
                (Kind::Symlink, target.as_bytes(), 0, e.path.clone())
            }
            (_, CopyKind::Hardlink { target }) => {
                (Kind::HardLink, target.as_bytes(), 0, e.path.clone())
            }
            (_, CopyKind::Device { block, .. }) => (
                if *block { Kind::Block } else { Kind::Char },
                &b""[..],
                0,
                e.path.clone(),
            ),
            (_, CopyKind::Fifo) => (Kind::Fifo, &b""[..], 0, e.path.clone()),
        };
        let (devmajor, devminor) = match e.kind {
            CopyKind::Device { major, minor, .. } => (major, minor),
            _ => (0, 0),
        };
        head.clear();
        // Of the source's xattrs only the capability reaches a layer tar.
        let records: Vec<(&str, &[u8])> = e
            .xattrs
            .iter()
            .filter(|(k, v)| k == "security.capability" && !v.is_empty())
            .map(|(_, v)| ("SCHILY.xattr.security.capability", &v[..]))
            .collect();
        let entry = Entry {
            name: name.as_bytes(),
            kind,
            link,
            mode: e.mode & 0o7777,
            uid: u64::from(e.uid),
            gid: u64::from(e.gid),
            size,
            mtime: e.mtime,
            devmajor,
            devminor,
            records: &records,
        };
        header(&mut head, &entry);
        out.header(name.as_bytes(), &head)?;
        match &e.kind {
            CopyKind::File(Content::Inline(bytes)) => out.inline_body(bytes)?,
            CopyKind::File(Content::Context { path, sha256 }) => {
                out.context_body(path, sha256, size)?
            }
            CopyKind::File(Content::InContext { root, rel, sha256 }) => {
                out.in_context_body(root, rel, sha256, size)?
            }
            _ => {}
        }
        out.raw(&[0u8; BLOCK][..padding(size)])?;
        Ok(())
    })?;
    s.end(&END)?;
    Ok(s.finish()?)
}

/// Writes a COPY or ADD layer tar to `out` without a previous layer.
pub fn write_copy_layer(copy: &CopyLayer, out: &mut dyn Write) -> Result<(), Error> {
    write_spliced(copy, out, None, &[]).map(|_| ())
}

/// Extended attributes beyond `security.capability` (`user.*`), formatted as
/// `<path>\t<key>\t<hex_value>` lines for engines that keep unpacked layers.
pub fn non_cap_xattr_lines(copy: &CopyLayer) -> Vec<String> {
    copy.entries
        .iter()
        .filter(|e| !matches!(e.kind, CopyKind::Symlink { .. }))
        .flat_map(|e| {
            e.xattrs
                .iter()
                .filter(|(k, _)| k != "security.capability")
                .map(move |(k, v)| format!("{}\t{k}\t{}", e.path, crate::ports::hex(v)))
        })
        .filter(|l| !l.contains('\n'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{CopyEntry, Digest};
    #[cfg(feature = "bench-alloc")]
    use crate::testalloc::ALLOCS;
    use std::io::Read as _;

    fn file<'a>(name: &'a [u8], size: u64) -> Entry<'a> {
        Entry {
            name,
            kind: Kind::File,
            link: b"",
            mode: 0o644,
            uid: 0,
            gid: 0,
            size,
            mtime: 1_700_000_000,
            devmajor: 0,
            devminor: 0,
            records: &[],
        }
    }

    fn one(e: &Entry<'_>) -> Vec<u8> {
        let mut v = Vec::new();
        header(&mut v, e);
        v
    }

    #[test]
    fn a_plain_file_is_one_ustar_block_as_go_writes_it() {
        let b = one(&file(b"hello.txt", 6));
        assert_eq!(b.len(), BLOCK);
        assert_eq!(&b[0..10], b"hello.txt\0");
        assert_eq!(&b[100..108], b"0000644\0");
        assert_eq!(&b[108..116], b"0000000\0");
        assert_eq!(&b[124..136], b"00000000006\0");
        assert_eq!(&b[136..148], b"14524770400\0");
        assert_eq!(b[156], b'0');
        assert_eq!(&b[257..265], b"ustar\x0000");
        assert_eq!(&b[329..345], b"0000000\x000000000\x00");
        assert_eq!(b[154], 0);
        assert_eq!(b[155], b' ');
        let mut copy = b.clone();
        copy[148..156].fill(b' ');
        let sum: u32 = copy.iter().map(|&x| u32::from(x)).sum();
        assert_eq!(
            std::str::from_utf8(&b[148..154]).unwrap(),
            format!("{sum:06o}")
        );
    }

    #[test]
    fn a_whiteout_has_mode_owner_and_time_zero() {
        let b = one(&Entry::whiteout(b"etc/.wh.gone"));
        assert_eq!(&b[100..108], b"0000000\0");
        assert_eq!(&b[136..148], b"00000000000\0");
        assert_eq!(b[156], b'0');
    }

    #[test]
    fn a_long_name_splits_into_the_prefix_when_it_can() {
        let name = format!("{}/{}", "d".repeat(120), "f".repeat(50));
        let b = one(&file(name.as_bytes(), 0));
        assert_eq!(b.len(), BLOCK, "no PAX header");
        assert_eq!(&b[0..51], format!("{}\0", "f".repeat(50)).as_bytes());
        assert_eq!(&b[345..466], format!("{}\0", "d".repeat(120)).as_bytes());
    }

    #[test]
    fn an_unsplittable_or_non_ascii_name_goes_in_a_pax_record() {
        let name = "x".repeat(130);
        let b = one(&file(name.as_bytes(), 0));
        assert_eq!(b.len(), 3 * BLOCK);
        assert_eq!(&b[0..13], b"PaxHeaders.0/");
        assert_eq!(b[156], b'x');
        let rec = format!("140 path={name}\n");
        assert_eq!(&b[BLOCK..BLOCK + rec.len()], rec.as_bytes());
        assert_eq!(&b[2 * BLOCK..2 * BLOCK + 100], &name.as_bytes()[..100]);
        assert_eq!(
            &b[2 * BLOCK + 345..2 * BLOCK + 346],
            b"\0",
            "no prefix in PAX mode"
        );

        let b = one(&file("café".as_bytes(), 0));
        assert_eq!(b.len(), 3 * BLOCK);
        assert_eq!(&b[0..18], b"PaxHeaders.0/caf\0\0");
        assert_eq!(&b[2 * BLOCK..2 * BLOCK + 4], b"caf\0");
    }

    #[test]
    fn a_capability_forces_pax_with_records_sorted() {
        let cap: &[u8] = &[1, 0, 0, 2, 0, 0x20, 0, 0];
        let records = [("SCHILY.xattr.security.capability", cap)];
        let mut e = file(b"usr/bin/ping", 0);
        e.records = &records;
        let b = one(&e);
        assert_eq!(&b[0..25], b"usr/bin/PaxHeaders.0/ping");
        let len = 32 + 8 + 3;
        let rec = [
            format!("{} SCHILY.xattr.security.capability=", len + 2).as_bytes(),
            cap,
            b"\n",
        ]
        .concat();
        assert_eq!(&b[BLOCK..BLOCK + rec.len()], &rec[..]);
        assert_eq!(&b[2 * BLOCK..2 * BLOCK + 13], b"usr/bin/ping\0");
    }

    #[test]
    fn big_ids_and_negative_times_go_in_records_and_zero_in_the_header() {
        let mut e = file(b"f", 0);
        e.uid = 3_000_000;
        e.mtime = -5;
        let b = one(&e);
        let text = std::str::from_utf8(&b[BLOCK..2 * BLOCK]).unwrap();
        assert!(
            text.starts_with("12 mtime=-5\n15 uid=3000000\n"),
            "{text:?}"
        );
        assert_eq!(&b[2 * BLOCK + 108..2 * BLOCK + 116], b"0000000\0");
        assert_eq!(&b[2 * BLOCK + 136..2 * BLOCK + 148], b"00000000000\0");
    }

    #[test]
    fn pax_record_lengths_count_their_own_digits() {
        let mut v = Vec::new();
        pax_record(&mut v, "path", b"abcd");
        assert_eq!(v, b"13 path=abcd\n");
        v.clear();
        pax_record(&mut v, "path", &[b'a'; 89]);
        assert_eq!(&v[..3], b"98 ");
        v.clear();
        pax_record(&mut v, "path", &[b'a'; 91]);
        assert_eq!(&v[..4], b"101 ");
        assert_eq!(v.len(), 101);
    }

    #[test]
    fn directory_pax_header_names_drop_the_slash() {
        assert_eq!(pax_name(b"a/b/"), b"a/b/PaxHeaders.0");
        assert_eq!(pax_name(b"top"), b"PaxHeaders.0/top");
    }

    #[test]
    fn padding_reaches_the_next_block() {
        assert_eq!(padding(0), 0);
        assert_eq!(padding(1), 511);
        assert_eq!(padding(512), 0);
    }

    fn copy_entry(path: &str, kind: CopyKind) -> CopyEntry {
        CopyEntry {
            path: path.into(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 1_700_000_000,
            kind,
            xattrs: Vec::new(),
        }
    }

    fn tar_names(tar_bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        tar::Archive::new(tar_bytes)
            .entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let mut body = Vec::new();
                e.read_to_end(&mut body).unwrap();
                (String::from_utf8_lossy(&e.path_bytes()).into_owned(), body)
            })
            .collect()
    }

    #[test]
    fn a_copy_layer_holds_its_entries_in_order_and_ends_with_two_zero_blocks() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("kiri-forge-copylayer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ctx"), b"from the context").unwrap();
        std::fs::write(dir.join("inctx"), b"beneath root").unwrap();
        let root = crate::context::Root::open(&dir, None, &[]).unwrap();
        let copy = CopyLayer {
            entries: vec![
                copy_entry("app", CopyKind::Dir),
                copy_entry("app/a", CopyKind::File(Content::Inline(b"inline".to_vec()))),
                copy_entry(
                    "app/b",
                    CopyKind::File(Content::Context {
                        path: dir.join("ctx"),
                        sha256: Digest::of(b"from the context"),
                    }),
                ),
                copy_entry(
                    "app/c",
                    CopyKind::File(Content::InContext {
                        root,
                        rel: std::path::PathBuf::from("inctx"),
                        sha256: Digest::of(b"beneath root"),
                    }),
                ),
                copy_entry("app/d", CopyKind::Symlink { target: "a".into() }),
            ],
        };
        let mut out = Vec::new();
        write_copy_layer(&copy, &mut out).unwrap();
        assert_eq!(&out[out.len() - 1024..], &[0u8; 1024][..]);
        let got = tar_names(&out);
        assert_eq!(
            got.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(),
            ["app/", "app/a", "app/b", "app/c", "app/d"]
        );
        assert_eq!(got[2].1, b"from the context");
        assert_eq!(got[3].1, b"beneath root");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_context_file_that_changed_since_it_was_hashed_is_a_mismatch() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("kiri-forge-copylayer-mm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ctx"), b"new bytes").unwrap();
        let copy = CopyLayer {
            entries: vec![copy_entry(
                "f",
                CopyKind::File(Content::Context {
                    path: dir.join("ctx"),
                    sha256: Digest::of(b"old bytes"),
                }),
            )],
        };
        assert!(matches!(
            write_copy_layer(&copy, &mut Vec::new()),
            Err(Error::Mismatch(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wh_name_or_a_path_out_of_the_layer_is_refused() {
        for p in [".wh.x", "a/.wh..wh..opq", "../x", "/abs", "a//b"] {
            let copy = CopyLayer {
                entries: vec![copy_entry(p, CopyKind::File(Content::Inline(Vec::new())))],
            };
            assert!(
                matches!(
                    write_copy_layer(&copy, &mut Vec::new()),
                    Err(Error::Refused(_))
                ),
                "{p}"
            );
        }
    }

    #[test]
    fn only_the_capability_of_a_copied_file_reaches_the_layer() {
        let cap = vec![
            1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut e = copy_entry("ping", CopyKind::File(Content::Inline(b"x".to_vec())));
        e.xattrs = vec![
            ("security.capability".into(), cap.clone()),
            ("user.note".into(), b"hi".to_vec()),
        ];
        let copy = CopyLayer { entries: vec![e] };
        assert_eq!(non_cap_xattr_lines(&copy), vec!["ping\tuser.note\t6869"]);
        let mut out = Vec::new();
        write_copy_layer(&copy, &mut out).unwrap();
        let mut a = tar::Archive::new(&out[..]);
        let mut entries = a.entries().unwrap();
        let mut first = entries.next().unwrap().unwrap();
        let recs: Vec<(String, Vec<u8>)> = first
            .pax_extensions()
            .unwrap()
            .unwrap()
            .map(|r| r.unwrap())
            .map(|r| (r.key().unwrap().to_owned(), r.value_bytes().to_vec()))
            .collect();
        assert_eq!(
            recs,
            vec![("SCHILY.xattr.security.capability".to_owned(), cap)]
        );
    }

    #[test]
    fn devices_and_fifos_are_written_with_their_numbers() {
        let copy = CopyLayer {
            entries: vec![
                copy_entry(
                    "dev/null",
                    CopyKind::Device {
                        block: false,
                        major: 1,
                        minor: 3,
                    },
                ),
                copy_entry(
                    "dev/loop9",
                    CopyKind::Device {
                        block: true,
                        major: 7,
                        minor: 9,
                    },
                ),
                copy_entry("pipe", CopyKind::Fifo),
            ],
        };
        let mut out = Vec::new();
        write_copy_layer(&copy, &mut out).unwrap();
        let mut a = tar::Archive::new(&out[..]);
        let got: Vec<(u8, Option<u32>, Option<u32>, u64)> = a
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let h = e.header();
                (
                    h.entry_type().as_byte(),
                    h.device_major().unwrap(),
                    h.device_minor().unwrap(),
                    h.size().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (b'3', Some(1), Some(3), 0),
                (b'4', Some(7), Some(9), 0),
                (b'6', Some(0), Some(0), 0)
            ]
        );
    }

    /// Times `header()` and counts its allocations: `N` calls per sample,
    /// `SAMPLES` samples, the output buffer reused as the layer writer
    /// reuses it; the median sample is printed (one run of this machine
    /// varies by ten percent or more).
    #[cfg(feature = "bench-alloc")]
    fn measure(what: &str, e: &Entry<'_>) {
        const N: usize = 1_000_000;
        const SAMPLES: usize = 5;
        let mut out = Vec::with_capacity(3 * BLOCK);
        header(&mut out, std::hint::black_box(e));
        let mut times = Vec::with_capacity(SAMPLES);
        let mut allocs = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            out.clear();
            let a = ALLOCS.load(std::sync::atomic::Ordering::Relaxed);
            let start = std::time::Instant::now();
            let mut len = 0;
            for _ in 0..N {
                out.clear();
                header(&mut out, std::hint::black_box(e));
                len += out.len();
            }
            times.push(start.elapsed());
            allocs.push(ALLOCS.load(std::sync::atomic::Ordering::Relaxed) - a);
            std::hint::black_box(len);
        }
        times.sort();
        allocs.sort();
        println!(
            "{what}: median {:.1} ns/header over {SAMPLES} x {N}, {:.1} allocs/header",
            times[SAMPLES / 2].as_nanos() as f64 / N as f64,
            allocs[SAMPLES / 2] as f64 / N as f64
        );
    }

    #[cfg(feature = "bench-alloc")]
    #[test]
    #[ignore = "benchmark: cargo test --profile fast -p kiri-forge --lib bench_header -- --ignored --nocapture"]
    fn bench_header() {
        let mut link = file(b"usr/lib/x86_64-linux-gnu/libc.so.6", 0);
        link.kind = Kind::Symlink;
        link.link = b"libc-2.39.so";
        measure("file", &file(b"usr/lib/x86_64-linux-gnu/libc.so.6", 4096));
        measure("symlink", &link);
    }

    #[test]
    fn an_empty_copy_is_the_empty_layer() {
        let mut out = Vec::new();
        write_copy_layer(
            &CopyLayer {
                entries: Vec::new(),
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(
            Digest::of(&out).as_str(),
            "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
        );
    }
}
