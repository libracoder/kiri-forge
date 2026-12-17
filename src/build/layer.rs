//! Layers the driver makes itself, without a step container: WORKDIR's
//! folders.
//!
//! A layer holds what changed, as the overlay differ sees it: the folders
//! created, and above them the folders that already existed, with their own
//! owner, mode and time, except that the one a new folder was made in has
//! the time of the change.

use std::path::Path;

use crate::convert::plan::Mkdir;
use crate::ports::{CopyEntry, CopyKind, CopyLayer, Error};

/// The layer of `WORKDIR <path>` on the root seen at `root`; `now` is the
/// time of the step (seconds). With SOURCE_DATE_EPOCH (`epoch`) only the
/// folder named gets that time, as BuildKit's mkdir sets it on that one
/// alone: the parents it makes on the way, and an existing folder a new
/// one is made in, change at the time of the step.
pub(super) fn mkdir(root: &Path, m: &Mkdir, now: i64, epoch: Option<i64>) -> Result<CopyLayer, Error> {
    // USER names are looked up in the stage's own /etc/passwd and /etc/group.
    let owner = super::files::chown_opt(&m.user);
    let user = crate::copy::read_user(owner.as_ref(), Some(root), Some(root)).map_err(super::files::copy_err)?;
    let (uid, gid) = user.map_or((0, 0), |u| (u.uid, u.gid));
    let parts: Vec<&str> = m.path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.contains(&"..") {
        return Err(Error::Refused(format!("WORKDIR {} leaves the root", m.path)));
    }
    let mut entries = Vec::new();
    let mut rel = String::new();
    // The parent's mode and group: a folder made in a setgid folder takes
    // the bit and the group, as mkdir(2) gives them.
    let mut parent = lstat(root, "").map(|md| (md.perm(), md.gid())).unwrap_or((0o755, 0));
    for (i, part) in parts.iter().enumerate() {
        if !rel.is_empty() {
            rel.push('/');
        }
        rel.push_str(part);
        match lstat(root, &rel) {
            Ok(md) if md.is_symlink() => return Err(Error::Unsupported("WORKDIR through a symlink".into())),
            Ok(md) if md.is_dir() => {
                let next_is_new = parts.get(i + 1).is_some_and(|n| lstat(root, &format!("{rel}/{n}")).is_err());
                parent = (md.perm(), md.gid());
                entries.push(CopyEntry {
                    path: rel.clone(),
                    mode: md.perm(),
                    uid: md.uid(),
                    gid: md.gid(),
                    mtime: if next_is_new { now } else { md.mtime().tv_sec },
                    kind: CopyKind::Dir,
                    xattrs: Vec::new(),
                });
            }
            Ok(_) => return Err(Error::Refused(format!("mkdir {}: not a directory", m.path))),
            Err(_) => {
                let mtime = if i + 1 == parts.len() { epoch.unwrap_or(now) } else { now };
                let (mode, gid) = if parent.0 & 0o2000 != 0 { (m.mode | 0o2000, parent.1) } else { (m.mode, gid) };
                parent = (mode, gid);
                entries.push(CopyEntry { path: rel.clone(), mode, uid, gid, mtime, kind: CopyKind::Dir, xattrs: Vec::new() });
            }
        }
    }
    // A folder that was there already is no change at all.
    if entries.iter().all(|e| lstat(root, &e.path).is_ok()) {
        entries.clear();
    }
    Ok(CopyLayer { entries })
}

/// The entry at `rel` in the root, through the copy rules' system calls,
/// so a root held as a tree reads its own owners and times.
fn lstat(root: &Path, rel: &str) -> Result<crate::copy::sys::Stat, i32> {
    crate::copy::sys::lstat(&format!("{}/{rel}", root.to_string_lossy()))
}

/// Writes a layer's tar with every time later than `epoch` set to it, as
/// BuildKit's exporter does with `rewrite-timestamp=true`
/// (util/converter `rewriteTimestampInTarHeader`): the ustar mtime field
/// and the `mtime`, `atime` and `ctime` records of PAX headers. Everything
/// else passes through as it is. Fed in any chunks; `finish` flushes.
pub(super) struct RewriteTimes<W: std::io::Write> {
    out: W,
    epoch: i64,
    buf: Vec<u8>,
    /// Bytes of the current entry's body (with padding) still to pass.
    body: u64,
    /// A PAX header being read: its header block and body size.
    pax: Option<([u8; 512], usize)>,
}

impl<W: std::io::Write> RewriteTimes<W> {
    pub fn new(out: W, epoch: i64) -> Self {
        RewriteTimes { out, epoch, buf: Vec::new(), body: 0, pax: None }
    }

    pub fn finish(mut self) -> std::io::Result<W> {
        let rest = std::mem::take(&mut self.buf);
        self.out.write_all(&rest)?;
        self.out.flush()?;
        Ok(self.out)
    }

    /// Handles the units that are whole in the buffer from `at`: writes
    /// them out and returns where the next unit starts. None when the unit
    /// at `at` is not all there yet.
    fn consume(&mut self, mut at: usize) -> std::io::Result<Option<usize>> {
        let start = at;
        loop {
            if self.body > 0 {
                let n = (self.body as usize).min(self.buf.len() - at);
                if n == 0 {
                    break;
                }
                self.out.write_all(&self.buf[at..at + n])?;
                at += n;
                self.body -= n as u64;
                continue;
            }
            if let Some((hdr, size)) = self.pax {
                let padded = size.div_ceil(512) * 512;
                if self.buf.len() - at < padded {
                    break;
                }
                let body = rewrite_pax(&self.buf[at..at + size], self.epoch);
                at += padded;
                let mut hdr = hdr;
                set_octal(&mut hdr[124..136], body.len() as u64);
                checksum(&mut hdr);
                self.out.write_all(&hdr)?;
                self.out.write_all(&body)?;
                self.out
                    .write_all(&vec![0u8; body.len().div_ceil(512) * 512 - body.len()])?;
                self.pax = None;
                continue;
            }
            if self.buf.len() - at < 512 {
                break;
            }
            let mut hdr = [0u8; 512];
            hdr.copy_from_slice(&self.buf[at..at + 512]);
            at += 512;
            if hdr.iter().all(|b| *b == 0) {
                self.out.write_all(&hdr)?;
                continue;
            }
            let size = read_number(&hdr[124..136]);
            if matches!(hdr[156], b'x' | b'g') {
                self.pax = Some((hdr, size as usize));
                continue;
            }
            let mtime = read_number(&hdr[136..148]) as i64;
            if mtime > self.epoch {
                set_octal(&mut hdr[136..148], self.epoch.max(0) as u64);
                checksum(&mut hdr);
            }
            self.out.write_all(&hdr)?;
            // links, folders and devices have no body
            if !matches!(hdr[156], b'1' | b'2' | b'3' | b'4' | b'5' | b'6') {
                self.body = size.div_ceil(512) * 512;
            }
        }
        Ok(if at == start { None } else { Some(at) })
    }
}

impl<W: std::io::Write> std::io::Write for RewriteTimes<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        let mut at = 0;
        while let Some(next) = self.consume(at)? {
            at = next;
        }
        // Once a write: what is left from `at` waits for the next chunk.
        self.buf.drain(..at);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// A tar number field: octal, or base-256 when the top bit is set.
fn read_number(f: &[u8]) -> u64 {
    if f[0] & 0x80 != 0 {
        return f[1..].iter().fold(u64::from(f[0] & 0x7f), |n, b| (n << 8) | u64::from(*b));
    }
    let s: String = f.iter().take_while(|b| **b != 0 && **b != b' ').map(|b| *b as char).collect();
    u64::from_str_radix(s.trim(), 8).unwrap_or(0)
}

fn set_octal(f: &mut [u8], v: u64) {
    let w = f.len() - 1;
    let s = format!("{v:0w$o}");
    f[..w].copy_from_slice(&s.as_bytes()[s.len() - w..]);
    f[w] = 0;
}

fn checksum(h: &mut [u8; 512]) {
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
}

/// PAX records (`<len> <key>=<value>\n`) with the times past `epoch` set
/// to it; each record's length is made again.
fn rewrite_pax(body: &[u8], epoch: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|b| *b == b' ') else { break };
        let Ok(len) = std::str::from_utf8(&rest[..sp]).unwrap_or("").parse::<usize>() else { break };
        if len > rest.len() || len <= sp + 1 {
            break;
        }
        let rec = &rest[sp + 1..len - 1];
        rest = &rest[len..];
        let (k, v) = match rec.iter().position(|b| *b == b'=') {
            Some(i) => (&rec[..i], &rec[i + 1..]),
            None => (rec, &b""[..]),
        };
        let late = matches!(k, b"mtime" | b"atime" | b"ctime")
            && std::str::from_utf8(v).ok().and_then(|v| v.split('.').next()?.parse::<i64>().ok()).is_some_and(|s| s > epoch || (s == epoch && v.contains(&b'.') && v.iter().skip_while(|b| **b != b'.').skip(1).any(|b| *b != b'0')));
        let v = if late { epoch.to_string().into_bytes() } else { v.to_vec() };
        let mut line = Vec::new();
        line.extend_from_slice(k);
        line.push(b'=');
        line.extend_from_slice(&v);
        line.push(b'\n');
        // the length counts its own digits
        let mut n = line.len() + 2;
        while n.to_string().len() + 1 + line.len() != n {
            n = n.to_string().len() + 1 + line.len();
        }
        out.extend_from_slice(format!("{n} ").as_bytes());
        out.extend_from_slice(&line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pax_times_past_the_epoch_are_set_to_it() {
        let body = b"30 mtime=1700000000.123456789\n19 atime=900000000\n12 path=abc\n";
        let out = rewrite_pax(body, 1_000_000_000);
        assert_eq!(out, b"20 mtime=1000000000\n19 atime=900000000\n12 path=abc\n");
    }

    /// A/B: 100 MB of tar through `RewriteTimes` in 32 KiB chunks. Each
    /// 512-byte header used to be drained from the front of the buffer.
    #[test]
    #[ignore = "benchmark: run with --ignored --nocapture"]
    fn bench_rewrite_times_100_mb() {
        use std::io::Write as _;
        let mut h = [0u8; 512];
        h[..1].copy_from_slice(b"f");
        set_octal(&mut h[100..108], 0o644);
        set_octal(&mut h[124..136], 0);
        set_octal(&mut h[136..148], 2_000_000_000);
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        checksum(&mut h);
        let mut tar = Vec::with_capacity(100 << 20);
        while tar.len() < (100 << 20) {
            tar.extend_from_slice(&h);
        }
        let mut times = Vec::new();
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let mut w = RewriteTimes::new(std::io::sink(), 1_000_000_000);
            for chunk in tar.chunks(32 << 10) {
                w.write_all(chunk).unwrap();
            }
            w.finish().unwrap();
            times.push(t.elapsed());
        }
        times.sort();
        eprintln!("bench RewriteTimes 100 MB in 32 KiB chunks: {:?}", times[1]);
    }

    #[test]
    fn a_header_split_across_writes_is_rewritten_once() {
        use std::io::Write as _;
        let mut h = [0u8; 512];
        h[..1].copy_from_slice(b"f");
        set_octal(&mut h[100..108], 0o644);
        set_octal(&mut h[124..136], 3);
        set_octal(&mut h[136..148], 2_000_000_000);
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        checksum(&mut h);
        let mut tar = h.to_vec();
        tar.extend_from_slice(b"abc");
        tar.resize(1024 + 1024, 0);
        let mut w = RewriteTimes::new(Vec::new(), 1_000_000_000);
        for chunk in tar.chunks(100) {
            w.write_all(chunk).unwrap();
        }
        let out = w.finish().unwrap();
        assert_eq!(out.len(), tar.len());
        assert_eq!(read_number(&out[136..148]), 1_000_000_000);
        assert_eq!(&out[512..515], b"abc");
        let mut again = [0u8; 512];
        again.copy_from_slice(&out[..512]);
        let sum = read_number(&again[148..156]);
        checksum(&mut again);
        assert_eq!(read_number(&again[148..156]), sum);
    }
}
