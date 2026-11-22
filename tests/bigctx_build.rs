//! Rebuilds of a COPY from a big context through the driver: nothing
//! changed is answered from the per-COPY index without a checksum, and a
//! layer written from the previous one plus the changed files is the layer
//! a full build writes, through edits, new and removed files, a mode
//! change and a changed link.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use kiri_forge::build::{self, Event, Options, Outcome, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::ports::{self, Digest, Error, LayerId, LayerStore, Platform};
use support::TempDir;
use support::oci::{OciLayout, write_layout};
use support::runner::FakeRunner;
use support::store::DirStore;

const DOCKERFILE: &[u8] = b"FROM scratch\nCOPY . /src\n";

struct Engine {
    source: OciLayout,
    store: DirStore,
    runner: FakeRunner,
    steps: std::path::PathBuf,
    opts: Options,
}

impl Engine {
    fn new(dir: &Path) -> Engine {
        write_layout(&dir.join("layout"), &[], None);
        fs::create_dir_all(dir.join("copies")).unwrap();
        Engine {
            source: OciLayout::open(&dir.join("layout")),
            store: DirStore::open(&dir.join("store")).unwrap(),
            runner: FakeRunner::new(&dir.join("work")),
            steps: dir.join("cache/steps"),
            opts: Options {
                host: Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() },
                dockerfile_name: "Dockerfile".into(),
                work: dir.join("copies"),
                ..Options::default()
            },
        }
    }

    /// Builds; the COPY's layer and the stage timings.
    fn build(&self, ctx: &Path) -> (LayerId, kiri_forge::timing::Stages) {
        self.build_file(DOCKERFILE, ctx)
    }

    fn build_file(&self, dockerfile: &[u8], ctx: &Path) -> (LayerId, kiri_forge::timing::Stages) {
        self.build_through(&self.store, dockerfile, ctx)
    }

    /// [`Engine::build_file`] through `store`, which keeps its layers in
    /// this engine's store.
    fn build_through(&self, store: &dyn LayerStore, dockerfile: &[u8], ctx: &Path) -> (LayerId, kiri_forge::timing::Stages) {
        let cache = StepCache::open(&self.steps).unwrap();
        let ports = Ports { runner: &self.runner, store, images: &self.source, cache: &cache };
        kiri_forge::timing::start();
        let r = build::build(dockerfile, ctx, &self.opts, ports, &mut |_: Event<'_>| {});
        let st = kiri_forge::timing::take().unwrap();
        let Ok(Outcome::Built(b)) = r else { panic!("{r:?}") };
        let rec = self.store.image(&b.id).unwrap();
        (LayerId(rec["layers"][0].as_str().unwrap().into()), st)
    }
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// Each entry of a tar: path, header with the mtime field blanked for the
/// copy's own root folder (it gets the build's time), and the body.
fn entries(tar_bytes: &[u8]) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    entries_made_at(tar_bytes, &["src/"])
}

/// [`entries`], with the times of the folders `made` (the folders a COPY
/// makes for its destination: the build's time) blanked.
fn entries_made_at(tar_bytes: &[u8], made: &[&str]) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut a = tar::Archive::new(tar_bytes);
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        let mut h = e.header().as_bytes().to_vec();
        if made.contains(&path.as_str()) {
            h[136..148].fill(0);
            h[148..156].fill(0);
        }
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut body).unwrap();
        out.push((path, h, body));
    }
    out
}

#[test]
fn a_rebuild_reads_what_changed_and_writes_the_full_builds_layer() {
    let dir = TempDir::new("bigctx-build");
    let ctx = dir.path().join("ctx");
    for i in 0..300 {
        write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 10)), format!("file {i}\n").repeat(i % 50 + 1).as_bytes());
    }
    write(&ctx.join("bin/run.sh"), b"#!/bin/sh\n");
    std::os::unix::fs::symlink("tree/d1/f1.txt", ctx.join("link")).unwrap();
    // Older than the index's tick, as files edited a while ago are.
    std::thread::sleep(std::time::Duration::from_millis(2200));

    let inc = Engine::new(&dir.path().join("inc"));
    let (first, st) = inc.build(&ctx);
    assert!(st.get("key-entries-read").is_some_and(|s| s.count > 300), "{st}");
    assert_eq!(inc.store.spliced().last().unwrap().reused, 0);

    // Nothing changed: the key comes from the last build's tree in
    // memory, nothing is read; the walk did one lstat per entry (and the
    // root): no xattr list, no readlink.
    let (again, st) = inc.build(&ctx);
    assert_eq!(again, first);
    assert_eq!(st.get("key-from-memory").map(|s| s.count), Some(1), "{st}");
    assert_eq!(st.get("key-entries-read").map_or(0, |s| s.count), 0, "{st}");
    assert!(st.get("walk-read").is_none(), "{st}");
    assert_eq!(st.get("walk-stat").map(|s| s.count), st.get("walk-entries").map(|s| s.count + 1), "{st}");
    // An engine that starts again has only the records on disk: the key
    // comes from the index, no checksum is made, the walk reads nothing
    // beyond the stat.
    kiri_forge::copyindex::forget_memos(&dir.path().join("inc"));
    let (again, st) = inc.build(&ctx);
    assert_eq!(again, first);
    assert_eq!(st.get("key-from-index").map(|s| s.count), Some(1), "{st}");
    assert!(st.get("key-entries-read").is_none(), "{st}");
    assert!(st.get("walk-read").is_none(), "{st}");
    assert_eq!(st.get("walk-stat").map(|s| s.count), st.get("walk-entries").map(|s| s.count), "{st}");

    write(&ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(ctx.join("tree/d4/f4.txt")).unwrap();
    fs::set_permissions(ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(ctx.join("link")).unwrap();
    std::os::unix::fs::symlink("bin/run.sh", ctx.join("link")).unwrap();

    let (changed, st) = inc.build(&ctx);
    assert_ne!(changed, first);
    // Only the changed entries (files and the folders around them) are
    // read for the key, only changed bodies for the layer.
    let read = st.get("key-entries-read").unwrap().count;
    assert!(read <= 16, "{read} entries read for the key: {st}");
    let s = *inc.store.spliced().last().unwrap();
    // The two changed bodies are the bytes the key's read of them kept:
    // no file is opened again for the layer.
    assert_eq!((s.read, s.held, s.reused), (0, 2, 299), "{s:?}");

    // A full build of the same context, on an engine with nothing kept.
    let full = Engine::new(&dir.path().join("full"));
    let (whole, _) = full.build(&ctx);
    assert_eq!(full.store.spliced().last().unwrap().reused, 0);
    let a = inc.store.layer_bytes(&changed);
    let b = full.store.layer_bytes(&whole);
    assert_eq!(entries(&a), entries(&b), "the same entries, headers and bodies");
    // Built within the same second (the root folder's time is the build's),
    // the two are the same bytes and the same diff_id.
    if a[..512] == b[..512] {
        assert_eq!(a, b);
        assert_eq!(changed, whole);
    }
}

/// The piece of the previous tar a splice holds at once.
const CHUNK: usize = 4 << 20;

/// `n` bytes no other body of these layers is the same as.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A store that trusts its index when a layer is looked up, as a real one
/// does, instead of hashing the layer's file every time as [`DirStore`]
/// does (which would forget a damaged layer before a build could use it).
struct Trusting<'a>(&'a DirStore);

impl LayerStore for Trusting<'_> {
    fn find_layer(&self, d: &Digest) -> Result<Option<LayerId>, Error> {
        let id = LayerId(d.to_string());
        Ok(self.0.diff_id(&id).is_ok().then_some(id))
    }
    fn diff_id(&self, l: &LayerId) -> Result<Digest, Error> {
        self.0.diff_id(l)
    }
    fn read_layer(&self, l: &LayerId, out: &mut dyn std::io::Write) -> Result<u64, Error> {
        self.0.read_layer(l, out)
    }
    fn take_step_layer(&self, f: ports::WritableFolder, lower: &[LayerId]) -> Result<ports::NewLayer, Error> {
        self.0.take_step_layer(f, lower)
    }
    fn take_copy_layer(&self, c: ports::CopyLayer) -> Result<ports::NewLayer, Error> {
        self.0.take_copy_layer(c)
    }
    fn take_copy_layer_from(&self, c: ports::CopyLayer, previous: Option<ports::PreviousLayer>) -> Result<(ports::NewLayer, Option<kiri_forge::splice::Bodies>), Error> {
        self.0.take_copy_layer_from(c, previous)
    }
    fn take_copy_layer_patched(&self, c: &ports::CopyLayer, previous: ports::PreviousLayer, runs: &[kiri_forge::splice::Run]) -> Result<(ports::NewLayer, Option<kiri_forge::splice::Bodies>), Error> {
        self.0.take_copy_layer_patched(c, previous, runs)
    }
    fn import_layer(&self, d: &Digest, fill: &mut dyn FnMut(&mut dyn std::io::Write) -> Result<(), Error>) -> Result<LayerId, Error> {
        self.0.import_layer(d, fill)
    }
    fn record_image(&self, i: ports::ImageRecord) -> Result<Digest, Error> {
        self.0.record_image(i)
    }
    fn root_view(&self, layers: &[LayerId], times: &[&[ports::FolderTime]], work: &Path) -> Result<ports::RootView, Error> {
        self.0.root_view(layers, times, work)
    }
}

/// A rebuild after an engine restart takes an unchanged body bigger than
/// the piece from the last layer by its sha256, copying and checking it
/// as it is written. When the last layer's copy of it is damaged, the
/// store refuses the layer it was writing and keeps nothing of it, and
/// the build writes the layer again without the last one: the build
/// does not fail, and its layer is the one a fresh engine writes.
#[test]
fn a_damaged_big_body_taken_by_its_sha256_gives_the_whole_layer_not_a_failed_build() {
    let dir = TempDir::new("bigctx-big-body-damaged");
    let ctx = dir.path().join("ctx");
    let big = noise(3 * CHUNK + 777);
    write(&ctx.join("a.txt"), b"a\n");
    write(&ctx.join("big.bin"), &big);
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let inc = Engine::new(&dir.path().join("inc"));
    let store = Trusting(&inc.store);
    inc.build_through(&store, DOCKERFILE, &ctx);
    // An engine started again keeps no memo: the layer is written from
    // the last one's bodies, the big one taken by its sha256.
    kiri_forge::copyindex::forget_memos(&dir.path().join("inc"));
    write(&ctx.join("a.txt"), b"a, edited\n");
    let (second, _) = inc.build_through(&store, DOCKERFILE, &ctx);
    let s = *inc.store.spliced().last().unwrap();
    assert_eq!(s.reused, 1, "the big body is taken from the last layer: {s:?}");

    // The big body of that layer damaged two pieces in, as a bad disk
    // would.
    let path = inc.store.layer_path_of(&second);
    let mut tar = fs::read(&path).unwrap();
    let at = tar.windows(64).position(|w| w == &big[..64]).unwrap();
    tar[at + 2 * CHUNK + 5] ^= 1;
    let mode = fs::metadata(&path).unwrap().permissions();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&path, &tar).unwrap();
    fs::set_permissions(&path, mode).unwrap();

    kiri_forge::copyindex::forget_memos(&dir.path().join("inc"));
    write(&ctx.join("a.txt"), b"a, edited again\n");
    let (third, _) = inc.build_through(&store, DOCKERFILE, &ctx);
    let s = *inc.store.spliced().last().unwrap();
    assert_eq!((s.reused, s.read), (0, 1), "written whole, the big file read from the context: {s:?}");
    let full = Engine::new(&dir.path().join("full"));
    let (whole, _) = full.build(&ctx);
    assert_eq!(entries(&inc.store.layer_bytes(&third)), entries(&full.store.layer_bytes(&whole)));
    // Nothing of the refused write is left: no temp file, no layer.
    let count = |d: &str| fs::read_dir(dir.path().join("inc/store").join(d)).unwrap().count();
    assert_eq!((count("tmp"), count("layers")), (0, 3), "the temp files and the layers");
}

/// Stages that may count one item per entry of the context in a one-file
/// rebuild: the walk's list of entries and its one stat of each. Every
/// other count (entries placed, headers written, digests taken or kept,
/// records built) must follow the change, not the context.
const PER_ENTRY_ALLOWED: &[&str] = &["walk-entries", "walk-stat"];

fn proportional_to_context(st: &kiri_forge::timing::Stages, limit: u64) -> Vec<String> {
    st.stages
        .iter()
        .filter(|s| !PER_ENTRY_ALLOWED.contains(&s.name) && s.count > limit)
        .map(|s| format!("{}={}", s.name, s.count))
        .collect()
}

#[test]
fn a_one_file_rebuild_does_no_counted_work_per_context_entry() {
    let dir = TempDir::new("bigctx-per-entry");
    let ctx = dir.path().join("ctx");
    const N: usize = 3000;
    for i in 0..N {
        write(&ctx.join(format!("tree/d{:02}/f{i}.txt", i % 30)), format!("file {i}\n").as_bytes());
    }
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let inc = Engine::new(&dir.path().join("inc"));
    let (first, _) = inc.build(&ctx);
    let (again, st) = inc.build(&ctx);
    assert_eq!(again, first);
    assert_eq!(proportional_to_context(&st, 64), Vec::<String>::new(), "no change: {st}");

    // An edit in place, then a new file, then a removal: each a rebuild
    // whose counted work is a few entries.
    write(&ctx.join("tree/d07/f7.txt"), b"edited\n");
    let (one, st) = inc.build(&ctx);
    assert_ne!(one, first);
    assert!(st.get("walk-stat").is_some_and(|s| s.count as usize >= N), "the walk stats every entry: {st}");
    assert_eq!(proportional_to_context(&st, 64), Vec::<String>::new(), "one file edited: {st}");
    write(&ctx.join("tree/d08/new.txt"), b"new\n");
    let (two, st) = inc.build(&ctx);
    assert_eq!(proportional_to_context(&st, 64), Vec::<String>::new(), "one file added: {st}");
    fs::remove_file(ctx.join("tree/d09/f9.txt")).unwrap();
    let (three, st) = inc.build(&ctx);
    assert_eq!(proportional_to_context(&st, 64), Vec::<String>::new(), "one file removed: {st}");

    // Each is the layer a build with nothing kept writes.
    let full = Engine::new(&dir.path().join("full"));
    let (whole, _) = full.build(&ctx);
    let a = inc.store.layer_bytes(&three);
    let b = full.store.layer_bytes(&whole);
    assert_eq!(entries(&a), entries(&b));
    assert_ne!(two, three);

    // The layer written from runs passes the export's check of every
    // layer's bytes against its diff_id (verify mode).
    let mut verify = Engine::new(&dir.path().join("verify"));
    verify.opts.verify_layers = true;
    verify.build(&ctx);
    write(&ctx.join("tree/d10/f10.txt"), b"edited for verify\n");
    let (_, st) = verify.build(&ctx);
    assert!(st.get("layer-runs").is_some(), "made from runs: {st}");
}

/// A file time past what nanoseconds since 1970 hold in 64 bits (year
/// 2264): the walk, the key and the copy's check take it the same way
/// (fl-meta-022).
#[test]
fn a_file_time_past_2262_builds_and_rebuilds() {
    let dir = TempDir::new("bigctx-far-time");
    let ctx = dir.path().join("ctx");
    write(&ctx.join("far.txt"), b"far\n");
    write(&ctx.join("near.txt"), b"near\n");
    let far = std::time::UNIX_EPOCH + std::time::Duration::from_secs(9_300_000_000);
    fs::File::options().write(true).open(ctx.join("far.txt")).unwrap().set_modified(far).unwrap();
    let inc = Engine::new(&dir.path().join("inc"));
    let (first, _) = inc.build(&ctx);
    write(&ctx.join("near.txt"), b"near 2\n");
    let (second, _) = inc.build(&ctx);
    assert_ne!(second, first);
}

/// A COPY made from the last build's layer and the changed paths is the
/// layer a build with nothing kept makes, for each form of COPY that can
/// be made so, through edits, new and removed files and folders.
#[test]
fn copies_made_from_the_last_layer_are_whole_copies() {
    // Each with the folders it makes for its destination.
    let forms: &[(&[u8], &[&str])] = &[
        (b"FROM scratch\nCOPY --chmod=600 tree /app\n", &["app/"]),
        (b"FROM scratch\nCOPY --chown=7:8 . /src\n", &["src/"]),
        (b"FROM scratch\nCOPY tree/d1/ /x/y/\n", &["x/", "x/y/"]),
        (b"FROM scratch\nCOPY --link . /src\n", &["src/"]),
        (b"FROM scratch\nCOPY . /a/b/c\n", &["a/", "a/b/", "a/b/c/"]),
    ];
    for (n, (df, made)) in forms.iter().enumerate() {
        let dir = TempDir::new(&format!("bigctx-forms-{n}"));
        let ctx = dir.path().join("ctx");
        for i in 0..200 {
            write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 4)), format!("file {i}\n").as_bytes());
        }
        std::thread::sleep(std::time::Duration::from_millis(2200));
        let inc = Engine::new(&dir.path().join("inc"));
        inc.build_file(df, &ctx);
        let steps: [&dyn Fn(); 5] = [
            &|| write(&ctx.join("tree/d1/f1.txt"), b"edited\n"),
            &|| write(&ctx.join("tree/d1/new.txt"), b"new\n"),
            &|| fs::remove_file(ctx.join("tree/d1/f5.txt")).unwrap(),
            &|| write(&ctx.join("tree/d1/sub/deep/z.txt"), b"z\n"),
            &|| fs::remove_dir_all(ctx.join("tree/d1/sub")).unwrap(),
        ];
        for (k, step) in steps.iter().enumerate() {
            step();
            let (got, st) = inc.build_file(df, &ctx);
            // A step back to content built before (the folder added,
            // then removed) is a cache hit: the layer of that build, its
            // folder times then. Anything else is made from runs.
            if st.get("layer-store").is_none() {
                continue;
            }
            assert!(st.get("layer-runs").is_some(), "{} step {k}: made from runs: {st}", String::from_utf8_lossy(df));
            let full = Engine::new(&dir.path().join(format!("full{k}")));
            let (want, _) = full.build_file(df, &ctx);
            let (a, b) = (inc.store.layer_bytes(&got), full.store.layer_bytes(&want));
            assert_eq!(entries_made_at(&a, made), entries_made_at(&b, made), "{} step {k}", String::from_utf8_lossy(df));
        }
    }
}

/// Index records of the earlier format (owners in their digests, the
/// version before the owner rule) are not taken: the key is read again
/// from the files, through the read-once path, so no file is opened a
/// second time for the layer, and the layer is the one a fresh engine
/// writes. Records of the current format are taken again afterwards.
#[test]
fn records_of_the_earlier_index_format_are_read_again_once() {
    let dir = TempDir::new("bigctx-oldfmt");
    let ctx = dir.path().join("ctx");
    for i in 0..300 {
        write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 10)), format!("file {i}\n").repeat(i % 50 + 1).as_bytes());
    }
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let inc = Engine::new(&dir.path().join("inc"));
    let (first, _) = inc.build(&ctx);
    // Every record of a bumped format back to its earlier version.
    let mut old = 0;
    let mut stack = vec![dir.path().join("inc")];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let mut b = fs::read(&p).unwrap();
            if b.len() >= 8 && matches!(&b[..8], b"KIRICPS2" | b"KIRICPH2" | b"KIRICPW2") {
                b[7] = b'1';
                fs::write(&p, &b).unwrap();
                old += 1;
            }
        }
    }
    assert!(old > 0, "the build kept index records");
    kiri_forge::copyindex::forget_memos(&dir.path().join("inc"));
    let (again, st) = inc.build(&ctx);
    assert_eq!(again, first);
    assert!(st.get("key-from-index").is_none(), "an earlier format was taken: {st}");
    assert!(st.get("key-entries-read").is_some_and(|s| s.count >= 300), "{st}");
    let s = *inc.store.spliced().last().unwrap();
    assert_eq!(s.read, 0, "a file opened again for the layer: {s:?}");
    write(&ctx.join("tree/d3/f3.txt"), b"edited\n");
    kiri_forge::copyindex::forget_memos(&dir.path().join("inc"));
    let (changed, _) = inc.build(&ctx);
    let full = Engine::new(&dir.path().join("full"));
    let (whole, _) = full.build(&ctx);
    assert_eq!(entries(&inc.store.layer_bytes(&changed)), entries(&full.store.layer_bytes(&whole)));
    kiri_forge::copyindex::forget_memos(&dir.path().join("inc"));
    let (_, st) = inc.build(&ctx);
    // The edited file is younger than the index's tick, so it is read
    // again; every other entry comes from the current-format records.
    assert!(st.get("key-entries-kept").is_some_and(|s| s.count >= 299), "the current format is taken: {st}");
    assert!(st.get("key-entries-read").is_some_and(|s| s.count <= 2), "{st}");
}

/// A Dockerfile, the folders its COPY makes, a `.dockerignore`, and
/// whether a rebuild is made from the last layer.
type Form<'a> = (&'a [u8], &'a [&'a str], &'a [u8], bool);

/// A COPY of a context folder run again with nothing to place again (no
/// cache, the context as it was; or only removals) is made from the last
/// layer like any other: the source folder itself is always looked up, so
/// the copy rules find it. It was hidden from them when no changed path
/// named it, and every second `--no-cache` build failed with `lstat src`.
#[test]
fn a_copy_run_again_with_nothing_changed_finds_its_source_folder() {
    // Each with the folders it makes for its destination, a
    // `.dockerignore`, and whether it is made from the last layer (an ADD
    // and a source through a link are made whole).
    let forms: &[Form] = &[
        (b"FROM scratch\nWORKDIR /app\nCOPY src /app/src\n", &["app/", "app/src/"], b"", true),
        (b"FROM scratch\nCOPY tree/d1/ /x/y/\n", &["x/", "x/y/"], b"", true),
        (b"FROM scratch\nCOPY --link tree /t\n", &["t/"], b"", true),
        // a hidden sibling of the source, and hidden files inside it
        (b"FROM scratch\nCOPY src /app/src\n", &["app/", "app/src/"], b"tree\nsrc/f1*\n", true),
        (b"FROM scratch\nADD src /app/src\n", &["app/", "app/src/"], b"", false),
        // through a link to the folder: made whole, as ADD
        (b"FROM scratch\nCOPY lnk /app/src\n", &["app/", "app/src/"], b"", false),
        (b"FROM scratch\nCOPY lnk/ /app/src\n", &["app/", "app/src/"], b"", false),
    ];
    for (n, (df, made, ignore, runs)) in forms.iter().enumerate() {
        let dir = TempDir::new(&format!("bigctx-again-{n}"));
        let ctx = dir.path().join("ctx");
        for i in 0..40 {
            write(&ctx.join(format!("src/f{i}.rs")), format!("fn f{i}() {{}}\n").as_bytes());
            write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 4)), format!("file {i}\n").as_bytes());
        }
        std::os::unix::fs::symlink("src", ctx.join("lnk")).unwrap();
        if !ignore.is_empty() {
            write(&ctx.join(".dockerignore"), ignore);
        }
        // Older than the index's tick: nothing is read again for being new.
        std::thread::sleep(std::time::Duration::from_millis(2200));
        let mut inc = Engine::new(&dir.path().join("inc"));
        inc.opts.no_cache = true;
        let name = String::from_utf8_lossy(df);
        let (first, _) = inc.build_file(df, &ctx);
        // Three in a row: the second is made from the first's layer, the
        // third from the second's.
        for k in 0..2 {
            let (got, st) = inc.build_file(df, &ctx);
            assert_eq!(st.get("layer-runs").is_some(), *runs, "{name} again {k}: made from runs: {st}");
            assert_eq!(entries_made_at(&inc.store.layer_bytes(&got), made), entries_made_at(&inc.store.layer_bytes(&first), made), "{name} again {k}");
        }
        // Only a removal: nothing to place again either.
        let gone = if df.windows(4).any(|w| w == b"tree") { "tree/d1/f5.txt" } else { "src/f3.rs" };
        fs::remove_file(ctx.join(gone)).unwrap();
        let (got, st) = inc.build_file(df, &ctx);
        assert_eq!(st.get("layer-runs").is_some(), *runs, "{name} after a removal: made from runs: {st}");
        let full = Engine::new(&dir.path().join("full"));
        let (want, _) = full.build_file(df, &ctx);
        assert_eq!(entries_made_at(&inc.store.layer_bytes(&got), made), entries_made_at(&full.store.layer_bytes(&want), made), "{name} after a removal");
    }
}

/// `--no-cache-filter` naming the stage takes the same rebuild path as
/// `--no-cache`: the COPY of a context folder, run again with nothing to
/// place again, is made from the last layer and finds its source folder;
/// after a removal it is the layer a fresh engine writes.
#[test]
fn a_no_cache_filter_rebuild_is_made_from_the_last_layer_too() {
    let dir = TempDir::new("bigctx-filter-again");
    let ctx = dir.path().join("ctx");
    for i in 0..40 {
        write(&ctx.join(format!("src/f{i}.rs")), format!("fn f{i}() {{}}\n").as_bytes());
        write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 4)), format!("file {i}\n").as_bytes());
    }
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let df: &[u8] = b"FROM scratch AS other\nCOPY tree /t\nFROM scratch AS s\nWORKDIR /app\nCOPY src /app/src\nCOPY --from=other /t /t\n";
    let made: &[&str] = &["app/", "app/src/", "t/"];
    let mut inc = Engine::new(&dir.path().join("inc"));
    let (first, _) = inc.build_file(df, &ctx);
    inc.opts.no_cache_filter = vec!["S".into()];
    for k in 0..2 {
        let (got, st) = inc.build_file(df, &ctx);
        assert!(st.get("layer-runs").is_some(), "again {k}: made from runs: {st}");
        assert_eq!(entries_made_at(&inc.store.layer_bytes(&got), made), entries_made_at(&inc.store.layer_bytes(&first), made), "again {k}");
    }
    fs::remove_file(ctx.join("src/f3.rs")).unwrap();
    let (got, st) = inc.build_file(df, &ctx);
    assert!(st.get("layer-runs").is_some(), "after a removal: made from runs: {st}");
    let full = Engine::new(&dir.path().join("full"));
    let (want, _) = full.build_file(df, &ctx);
    assert_eq!(entries_made_at(&inc.store.layer_bytes(&got), made), entries_made_at(&full.store.layer_bytes(&want), made), "after a removal");
}
