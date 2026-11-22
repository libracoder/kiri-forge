//! A COPY layer written from the previous layer plus the changed files is
//! byte for byte the layer a full copy writes, through edits, new files,
//! deletions, mode changes, a changed link and a damaged previous layer.

mod support;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use kiri_forge::context::{Control, FilterOpt, Kind, walk};
use kiri_forge::ports::{Content, CopyEntry, CopyKind, CopyLayer, Digest, Error, LayerId};
use kiri_forge::splice::{Bodies, Spliced};
use support::TempDir;
use support::store::DirStore;

/// `COPY . /src` as the copy rules place it: every entry of the context
/// under `src/`, owned by root, at its own mode and time.
fn copy_layer(ctx: &Path) -> CopyLayer {
    let mut entries = vec![CopyEntry { path: "src".into(), mode: 0o755, uid: 0, gid: 0, mtime: 1_700_000_000, kind: CopyKind::Dir, xattrs: Vec::new() }];
    walk(ctx, &FilterOpt::default(), |e| {
        let rel = String::from_utf8(e.path.clone()).unwrap();
        let full = ctx.join(&rel);
        let kind = match e.kind {
            Kind::Dir => CopyKind::Dir,
            Kind::Symlink => CopyKind::Symlink { target: String::from_utf8(e.linkname.clone()).unwrap() },
            _ => CopyKind::File(Content::Context { sha256: Digest::of(&fs::read(&full).unwrap()), path: full }),
        };
        entries.push(CopyEntry { path: format!("src/{rel}"), mode: e.mode, uid: 0, gid: 0, mtime: e.mtime_ns.div_euclid(1_000_000_000), kind, xattrs: Vec::new() });
        Ok(Control::Continue)
    })
    .unwrap();
    CopyLayer { entries }
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

struct Case {
    _dir: TempDir,
    ctx: std::path::PathBuf,
    full: DirStore,
    spliced: DirStore,
}

impl Case {
    fn new() -> Case {
        let dir = TempDir::new("splice");
        let ctx = dir.path().join("ctx");
        for i in 0..60 {
            write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 6)), format!("file {i}\n").repeat(i * 7 + 1).as_bytes());
        }
        write(&ctx.join("bin/run.sh"), b"#!/bin/sh\necho hi\n");
        fs::set_permissions(ctx.join("bin/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        write(&ctx.join("empty"), b"");
        write(&ctx.join("big.bin"), &vec![7u8; 300_000]);
        std::os::unix::fs::symlink("tree/d1/f1.txt", ctx.join("link")).unwrap();
        let full = DirStore::open(&dir.path().join("full")).unwrap();
        let spliced = DirStore::open(&dir.path().join("spliced")).unwrap();
        Case { ctx, full, spliced, _dir: dir }
    }
}

#[test]
fn a_spliced_layer_is_the_full_layer_byte_for_byte() {
    let c = Case::new();
    let (first, bodies, s) = c.spliced.copy_layer_spliced(copy_layer(&c.ctx), None).unwrap();
    assert_eq!(s.reused, 0);
    assert_eq!(s.read, 63, "every file read on a first copy");

    // One file edited, one added, one removed, a mode changed, a link
    // pointed elsewhere, a folder added, a file now the same as another (f6 over with f0).
    write(&c.ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&c.ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(c.ctx.join("tree/d4/f4.txt")).unwrap();
    fs::set_permissions(c.ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(c.ctx.join("link")).unwrap();
    std::os::unix::fs::symlink("big.bin", c.ctx.join("link")).unwrap();
    fs::copy(c.ctx.join("tree/d0/f0.txt"), c.ctx.join("tree/d0/f6.txt")).unwrap();

    let layer = copy_layer(&c.ctx);
    let (full, _, fs_) = c.full.copy_layer_spliced(layer.clone(), None).unwrap();
    let (spl, _, ss) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();
    assert_eq!(c.full.layer_bytes(&full.id), c.spliced.layer_bytes(&spl.id));
    assert_eq!(full.id, spl.id, "same diff_id");
    assert_eq!(fs_.read, 63);
    // Only the edited and the added file are read; the mode change and the
    // copy of an existing body come from the previous layer.
    assert_eq!((ss.read, ss.reused), (2, 61));
}

#[test]
fn a_damaged_previous_layer_is_read_around() {
    let c = Case::new();
    let (first, bodies, _) = c.spliced.copy_layer_spliced(copy_layer(&c.ctx), None).unwrap();
    // A changed byte inside one body of the previous tar.
    let tar = c.spliced.layer_bytes(&first.id);
    let at = tar.windows(9).position(|w| w == b"file 10\nf").unwrap();
    let path = std::fs::read_dir(c._dir.path().join("spliced/layers")).unwrap().map(|e| e.unwrap().path()).find(|p| p.to_string_lossy().contains(first.id.0.trim_start_matches("sha256:"))).unwrap();
    let mut damaged = tar.clone();
    damaged[at] ^= 1;
    let mode = fs::metadata(&path).unwrap().mode();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&path, &damaged).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();

    let layer = copy_layer(&c.ctx);
    let (full, _, _) = c.full.copy_layer_spliced(layer.clone(), None).unwrap();
    let (spl, _, s) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();
    assert_eq!(full.id, spl.id);
    assert_eq!(s.read, 1, "the damaged body is read from the context");
}

#[test]
fn a_layer_always_holds_the_bytes_its_key_was_made_of() {
    let c = Case::new();
    let (first, bodies, _) = c.spliced.copy_layer_spliced(copy_layer(&c.ctx), None).unwrap();
    let layer = copy_layer(&c.ctx);
    let keyed = c.spliced.layer_bytes(&first.id);
    // Changed after the layer's entries (and the key) were made.
    write(&c.ctx.join("tree/d2/f2.txt"), b"later, same size?\n");
    // Read from the context, the file is not what the key says: refused.
    let r = c.full.copy_layer_spliced(layer.clone(), None);
    assert!(matches!(r, Err(Error::Mismatch(_))), "{r:?}");
    // Taken from the previous layer, checked by its sha256: the keyed
    // bytes, never the changed file.
    let (again, _, s) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();
    assert_eq!(s.read, 0);
    assert_eq!(c.spliced.layer_bytes(&again.id), keyed);
}

/// Each entry of a tar by path: its header block and body.
fn tar_entries(bytes: &[u8]) -> std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>)> {
    let mut out = std::collections::BTreeMap::new();
    let mut a = tar::Archive::new(bytes);
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let path = String::from_utf8_lossy(&e.path_bytes()).trim_end_matches('/').to_owned();
        let h = e.header().as_bytes().to_vec();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut body).unwrap();
        out.insert(path, (h, body));
    }
    out
}

#[test]
fn the_delta_and_the_base_make_the_new_layer() {
    let c = Case::new();
    fs::hard_link(c.ctx.join("tree/d2/f2.txt"), c.ctx.join("tree/d2/hard.txt")).unwrap();
    let mut first_layer = copy_layer(&c.ctx);
    // The second path of the inode as a hard link to the first, as the
    // copy rules make it.
    for e in &mut first_layer.entries {
        if e.path == "src/tree/d2/hard.txt" {
            e.kind = CopyKind::Hardlink { target: "src/tree/d2/f2.txt".into() };
        }
    }
    let (first, bodies, _) = c.spliced.copy_layer_spliced(first_layer.clone(), None).unwrap();

    write(&c.ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&c.ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(c.ctx.join("tree/d4/f4.txt")).unwrap();
    fs::remove_dir_all(c.ctx.join("tree/d1")).unwrap();
    write(&c.ctx.join("tree/d1"), b"a file where a folder was\n");
    fs::set_permissions(c.ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    // The hard link's target changes; the link's own header does not.
    let _ = fs::remove_file(c.ctx.join("tree/d2/hard.txt"));
    write(&c.ctx.join("tree/d2/f2.txt"), b"new target\n");
    fs::remove_file(c.ctx.join("link")).unwrap();
    std::os::unix::fs::symlink("big.bin", c.ctx.join("link")).unwrap();
    let mut layer = copy_layer(&c.ctx);
    let at = layer.entries.iter().position(|e| e.path == "src/tree/d2/f2.txt").unwrap();
    let mut link = layer.entries[at].clone();
    link.path = "src/tree/d2/hard.txt".into();
    link.kind = CopyKind::Hardlink { target: "src/tree/d2/f2.txt".into() };
    layer.entries.insert(at + 1, link);
    let (new, new_bodies, _) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();

    let d = kiri_forge::splice::delta(&bodies, &new_bodies).unwrap();
    let new_tar = c.spliced.layer_bytes(&new.id);
    let mut delta_tar = Vec::new();
    for (a, b) in &d.ranges {
        delta_tar.extend_from_slice(&new_tar[*a as usize..*b as usize]);
    }
    delta_tar.extend_from_slice(&[0; 1024]);
    assert!(delta_tar.len() < new_tar.len() / 4, "the delta is small: {} of {}", delta_tar.len(), new_tar.len());
    assert!(d.removed.contains(&"src/tree/d4/f4.txt".to_string()));
    assert!(d.removed.contains(&"src/tree/d1".to_string()), "a folder that became a file");

    // What the guest does: the base without what is removed (a removed
    // folder takes what is under it), then the delta over it.
    let mut got = tar_entries(&c.spliced.layer_bytes(&first.id));
    got.retain(|p, _| !d.removed.iter().any(|r| p == r || p.starts_with(&format!("{r}/"))));
    got.extend(tar_entries(&delta_tar));
    let want = tar_entries(&new_tar);
    assert_eq!(got.keys().collect::<Vec<_>>(), want.keys().collect::<Vec<_>>());
    assert_eq!(got, want);
    assert!(tar_entries(&delta_tar).contains_key("src/tree/d2/hard.txt"), "hard links always go");
    assert!(d.unchanged > 40, "{d:?}");
}

/// Runs of entries the new layer has unchanged from `prev`, by index, as
/// the driver finds them.
fn runs_of(prev: &CopyLayer, new: &CopyLayer) -> Vec<kiri_forge::splice::Run> {
    let mut runs: Vec<kiri_forge::splice::Run> = Vec::new();
    for (i, e) in new.entries.iter().enumerate() {
        let Some(j) = prev.entries.iter().position(|p| p == e) else { continue };
        match runs.last_mut() {
            Some(r) if r.new + r.len == i && r.prev + r.len == j => r.len += 1,
            _ => runs.push(kiri_forge::splice::Run { new: i, prev: j, len: 1 }),
        }
    }
    runs
}

#[test]
fn a_layer_written_from_runs_is_the_whole_layer_and_its_delta_the_same() {
    let c = Case::new();
    let before = copy_layer(&c.ctx);
    let (first, bodies, _) = c.spliced.copy_layer_spliced(before.clone(), None).unwrap();
    write(&c.ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&c.ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(c.ctx.join("tree/d4/f4.txt")).unwrap();
    fs::remove_dir_all(c.ctx.join("tree/d1")).unwrap();
    write(&c.ctx.join("tree/d1"), b"a file where a folder was\n");
    fs::set_permissions(c.ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    let after = copy_layer(&c.ctx);
    let runs = runs_of(&before, &after);
    assert!(runs.iter().map(|r| r.len).sum::<usize>() > after.entries.len() / 2, "{runs:?}");
    let (from_runs, run_bodies, s) = c.spliced.copy_layer_runs(&after, Some((&first.id, &bodies)), &runs).unwrap();
    assert!(s.carried > 0 && s.read < 10, "{s:?}");
    let (whole, whole_bodies, _) = c.full.copy_layer_spliced(after.clone(), None).unwrap();
    assert_eq!(c.spliced.layer_bytes(&from_runs.id), c.full.layer_bytes(&whole.id), "the same bytes");
    assert_eq!(from_runs.id, whole.id);
    assert_eq!(run_bodies, whole_bodies, "the same record");
    assert_eq!(kiri_forge::splice::delta_runs(&bodies, &run_bodies, &runs), kiri_forge::splice::delta(&bodies, &whole_bodies));

    // Runs that do not describe the previous layer are refused, and so
    // are bytes of it that are not the recorded ones.
    let wrong = vec![kiri_forge::splice::Run { new: 0, prev: 1, len: 2 }];
    assert!(matches!(c.spliced.copy_layer_runs(&after, Some((&first.id, &bodies)), &wrong), Err(Error::Mismatch(_))));
    let tar = c.spliced.layer_path_of(&first.id);
    let mut data = fs::read(&tar).unwrap();
    let n = data.len();
    data[n / 2] ^= 1;
    fs::set_permissions(&tar, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&tar, data).unwrap();
    assert!(matches!(c.spliced.copy_layer_runs(&after, Some((&first.id, &bodies)), &runs), Err(Error::Mismatch(_))));
}

/// Runs `f` on a thread of its own and fails the test when it has not
/// finished within `secs`: a splice that loops is a failed test, not a
/// hung run.
fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(v) => v,
        Err(RecvTimeoutError::Timeout) => panic!("{what} did not finish within {secs} s"),
        Err(RecvTimeoutError::Disconnected) => panic!("{what} failed (its panic is above)"),
    }
}

/// `n` bytes no two calls with another `seed` share: a file no other
/// body of the layer is the same as.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(n);
    out
}

/// The layer of a context as it was, written by the store that writes the
/// next one from it: the previous layer of a rebuild.
struct First {
    store: DirStore,
    layer: CopyLayer,
    id: LayerId,
    bodies: Bodies,
}

fn first_build(dir: &Path, ctx: &Path) -> First {
    let store = DirStore::open(&dir.join("spliced")).unwrap();
    let layer = copy_layer(ctx);
    let (made, bodies, _) = store.copy_layer_spliced(layer.clone(), None).unwrap();
    First { store, layer, id: made.id, bodies }
}

/// The layer of `after` written from `first` with the runs of entries
/// they share is the full layer of `after`, byte for byte, with the same
/// record and delta; what the splice did.
fn splice_matches_full(dir: &Path, first: &First, after: &CopyLayer) -> Spliced {
    let full = DirStore::open(&dir.join("full")).unwrap();
    let runs = runs_of(&first.layer, after);
    assert!(!runs.is_empty());
    let (from_runs, run_bodies, s) = first.store.copy_layer_runs(after, Some((&first.id, &first.bodies)), &runs).unwrap();
    let (whole, whole_bodies, _) = full.copy_layer_spliced(after.clone(), None).unwrap();
    assert!(first.store.layer_bytes(&from_runs.id) == full.layer_bytes(&whole.id), "the spliced layer is not the full layer's bytes");
    assert_eq!(from_runs.id, whole.id);
    assert_eq!(run_bodies, whole_bodies, "the same record");
    assert_eq!(kiri_forge::splice::delta_runs(&first.bodies, &run_bodies, &runs), kiri_forge::splice::delta(&first.bodies, &whole_bodies));
    s
}

/// The reported hang: `COPY . .` of a context with an unchanged file of
/// 4 MiB or more, built again after a small file changed. The big file's
/// entry is carried over in a run bigger than the piece a run is read in;
/// it used to read the same 4 MiB again forever.
#[test]
fn a_run_holding_a_file_of_4_mib_or_more_is_carried_over() {
    within(120, "the rebuild after a small edit", || {
        let dir = TempDir::new("splice-big");
        let ctx = dir.path().join("ctx");
        write(&ctx.join("Dockerfile"), b"FROM scratch\nCOPY . .\n");
        write(&ctx.join("a.txt"), b"a\n");
        write(&ctx.join("big.bin"), &noise(6_000_000, 1));
        write(&ctx.join("exact.bin"), &noise(4 << 20, 2));
        write(&ctx.join("z.txt"), b"z\n");
        let first = first_build(dir.path(), &ctx);
        write(&ctx.join("a.txt"), b"a\nanother line\n");
        let s = splice_matches_full(dir.path(), &first, &copy_layer(&ctx));
        assert_eq!(s.read, 1, "only the edited file is read: {s:?}");
        assert!(s.carried >= 3, "the big files and z.txt are carried over: {s:?}");
    });
}

/// The piece of the previous tar a splice holds at once.
const CHUNK: usize = 4 << 20;

/// Writes `data` over a layer file of `store`, as a bad disk would.
fn overwrite_layer(store: &DirStore, id: &LayerId, data: &[u8]) {
    let path = store.layer_path_of(id);
    let mode = fs::metadata(&path).unwrap().mode();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&path, data).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A body bigger than the piece, taken from the previous layer by its
/// sha256 (no runs: a layer written from the previous one's bodies) is
/// copied in pieces in one pass, and the layer is the full layer's bytes.
/// When the previous layer's copy is damaged past its first piece, some
/// of it is written before that is found: the layer fails with a
/// mismatch and nothing of it is kept (the driver then writes it without
/// the previous layer). A previous layer too short to hold the body is
/// found before any of it is written, and the file is read instead.
#[test]
fn a_big_body_taken_by_its_sha256_is_copied_in_pieces_or_fails_the_layer_when_damaged() {
    within(120, "the rebuild from bodies", || {
        let dir = TempDir::new("splice-big-body");
        let ctx = dir.path().join("ctx");
        let big = noise(3 * CHUNK + 777, 3);
        write(&ctx.join("a.txt"), b"a\n");
        write(&ctx.join("big.bin"), &big);
        let first = first_build(dir.path(), &ctx);
        write(&ctx.join("a.txt"), b"a, edited\n");
        let layer = copy_layer(&ctx);
        let full = DirStore::open(&dir.path().join("full")).unwrap();
        let (whole, whole_bodies, _) = full.copy_layer_spliced(layer.clone(), None).unwrap();
        let (spl, spl_bodies, s) = first.store.copy_layer_spliced(layer.clone(), Some((&first.id, &first.bodies))).unwrap();
        assert!(first.store.layer_bytes(&spl.id) == full.layer_bytes(&whole.id), "the spliced layer is not the full layer's bytes");
        assert_eq!(spl.id, whole.id);
        assert_eq!(spl_bodies, whole_bodies);
        assert_eq!((s.reused, s.read), (1, 1), "{s:?}");

        let tar = first.store.layer_bytes(&first.id);
        let at = tar.windows(64).position(|w| w == &big[..64]).unwrap();
        let mut damaged = tar.clone();
        damaged[at + 2 * CHUNK + 5] ^= 1;
        overwrite_layer(&first.store, &first.id, &damaged);
        let r = first.store.copy_layer_spliced(layer.clone(), Some((&first.id, &first.bodies)));
        assert!(matches!(r, Err(Error::Mismatch(_))), "a damaged big body: {:?}", r.map(|_| ()));
        let count = |d: &str| fs::read_dir(dir.path().join("spliced").join(d)).unwrap().count();
        assert_eq!((count("tmp"), count("layers")), (0, 2), "nothing of the refused layer is kept");

        overwrite_layer(&first.store, &first.id, &tar[..at + 2 * CHUNK]);
        let (again, _, s) = first.store.copy_layer_spliced(layer, Some((&first.id, &first.bodies))).unwrap();
        assert_eq!(again.id, whole.id);
        assert_eq!((s.reused, s.read), (0, 2), "the body past the short layer's end is read from the context: {s:?}");
    });
}

/// A context in segments, each a file edited before the rebuild and then
/// the files of one run (`(name, size)`), so that each run starts at an
/// entry of its own choosing and its pieces fall where the sizes put
/// them. Names keep the segments and their files in order.
fn segmented(ctx: &Path, segments: &[Vec<(String, usize)>]) {
    for (i, files) in segments.iter().enumerate() {
        write(&ctx.join(format!("s{i:02}-000-edit.txt")), format!("before {i}\n").as_bytes());
        for (k, (name, n)) in files.iter().enumerate() {
            write(&ctx.join(format!("s{i:02}-{:03}-{name}", k + 1)), &noise(*n, (i * 1000 + k) as u64 + 7));
        }
    }
}

fn edit_segments(ctx: &Path, segments: &[Vec<(String, usize)>]) {
    for i in 0..segments.len() {
        write(&ctx.join(format!("s{i:02}-000-edit.txt")), format!("after {i}, edited\n").as_bytes());
    }
}

/// Entries around the size of the piece a run is read in, each at the
/// start of a run: bodies of a piece less a byte, a piece, a piece and a
/// byte, two pieces, three and some; whole entries (a 512-byte header,
/// the body, its padding) of a piece less a block, a piece, a piece and
/// a block; three-block headers (a PAX path) that a piece's end falls
/// before, after the first and after the second block of, and after;
/// one such header with a big body; and one big entry among many small
/// ones. Carried over, every run is the full layer's bytes.
#[test]
fn runs_of_entries_around_the_piece_size_are_the_full_layer() {
    within(600, "the rebuild", || {
        let dir = TempDir::new("splice-pieces");
        let ctx = dir.path().join("ctx");
        let long = "n".repeat(120);
        let mut segments: Vec<Vec<(String, usize)>> = Vec::new();
        for n in [CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 777] {
            segments.push(vec![("big".into(), n), ("after".into(), 100)]);
        }
        for n in [CHUNK - 1024, CHUNK - 512, CHUNK - 511] {
            segments.push(vec![("entry".into(), n), ("after".into(), 100)]);
        }
        for j in 0..4 {
            segments.push(vec![("filler".into(), CHUNK - 512 * (j + 1)), (long.clone(), 1000), ("after".into(), 100)]);
        }
        segments.push(vec![("filler".into(), CHUNK - 1024), (long.clone(), 2 * CHUNK + 5), ("after".into(), 0)]);
        let mut many: Vec<(String, usize)> = (0..150).map(|i| (format!("small-{i:03}"), (i * 37) % 3000)).collect();
        many.push(("big".into(), 3 * CHUNK + 333));
        many.extend((0..150).map(|i| (format!("small-{i:03}"), (i * 53) % 3000)));
        segments.push(many);
        segmented(&ctx, &segments);
        let first = first_build(dir.path(), &ctx);
        edit_segments(&ctx, &segments);
        let s = splice_matches_full(dir.path(), &first, &copy_layer(&ctx));
        let files: usize = segments.iter().map(Vec::len).sum();
        assert_eq!(s.read, segments.len() as u64, "only the edited files are read: {s:?}");
        assert_eq!(s.carried, files as u64 + 1, "every other entry is carried over: {s:?}");
    });
}

/// A run whose previous bytes are not the recorded ones fails the layer
/// (the driver then writes it whole), wherever the damage is in a big
/// entry: in a header block before a piece's end or after it, deep in a
/// body, in the padding after it; and so does a previous layer cut short
/// inside one.
#[test]
fn a_damaged_or_short_previous_layer_fails_a_run_of_big_entries() {
    within(300, "the rebuilds", || {
        let dir = TempDir::new("splice-pieces-damaged");
        let ctx = dir.path().join("ctx");
        let long = "n".repeat(120);
        // The long name's three header blocks start two blocks before
        // the first piece's end; its body runs over three more pieces.
        let segments = vec![vec![("filler".into(), CHUNK - 1536), (long.clone(), 2 * CHUNK + 5), ("after".into(), 10)]];
        segmented(&ctx, &segments);
        let first = first_build(dir.path(), &ctx);
        edit_segments(&ctx, &segments);
        let after = copy_layer(&ctx);
        let runs = runs_of(&first.layer, &after);
        let tar = first.store.layer_bytes(&first.id);
        // The long name's header: a PAX header block, the PAX block
        // naming the file, then the main header; then the body.
        let path = format!("path=src/s00-002-{long}");
        let h = tar.windows(path.len()).position(|w| w == path.as_bytes()).unwrap() / 512 * 512 - 512;
        let lo = h - (CHUNK - 1024);
        assert_eq!((lo % 512, &tar[lo..lo + 20]), (0, &b"src/s00-001-filler\0\0"[..]), "where the run starts");
        for (what, at) in [
            ("the PAX header block", h + 100),
            ("the PAX block naming the file", h + 512 + 20),
            ("the main header, past the first piece", h + 1024 + 100),
            ("the body, three pieces on", h + 1536 + 2 * CHUNK),
            ("the padding after the body", h + 1536 + 2 * CHUNK + 100),
        ] {
            let mut damaged = tar.clone();
            damaged[at] ^= 1;
            overwrite_layer(&first.store, &first.id, &damaged);
            let r = first.store.copy_layer_runs(&after, Some((&first.id, &first.bodies)), &runs);
            assert!(matches!(r, Err(Error::Mismatch(_))), "a damaged byte in {what}: {:?}", r.map(|_| ()));
        }
        overwrite_layer(&first.store, &first.id, &tar[..h + 1536 + CHUNK + 3]);
        let r = first.store.copy_layer_runs(&after, Some((&first.id, &first.bodies)), &runs);
        assert!(matches!(r, Err(Error::Mismatch(_))), "a previous layer cut short in a body: {:?}", r.map(|_| ()));
        overwrite_layer(&first.store, &first.id, &tar);
        splice_matches_full(dir.path(), &first, &after);
    });
}

/// Every other file edited: as many runs as edits, and enough files to
/// read that they are read ahead. Each edited file is taken from those
/// read ahead (a wrong list of files to read ahead leaves the writer
/// reading them itself), the files the runs carry over are not read, and
/// the layer is the full layer's bytes.
#[test]
fn many_runs_between_files_read_ahead_are_the_full_layer() {
    within(120, "the rebuild", || {
        let dir = TempDir::new("splice-many-runs");
        let ctx = dir.path().join("ctx");
        for i in 0..80 {
            write(&ctx.join(format!("f{i:03}.txt")), format!("file {i}\n").repeat(i + 1).as_bytes());
        }
        let first = first_build(dir.path(), &ctx);
        for i in (0..80).step_by(2) {
            write(&ctx.join(format!("f{i:03}.txt")), format!("file {i}, edited\n").as_bytes());
        }
        let after = copy_layer(&ctx);
        assert_eq!(runs_of(&first.layer, &after).len(), 41);
        let s = splice_matches_full(dir.path(), &first, &after);
        assert_eq!((s.read, s.ahead, s.carried), (40, 40, 41), "{s:?}");
    });
}
