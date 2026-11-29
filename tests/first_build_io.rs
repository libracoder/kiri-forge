//! A first build of a big context on a slow file system (a Windows drive in
//! WSL: 9p, a millisecond or more for every call) is decided by how many
//! calls each context file costs and how many are in flight at once. The
//! context probe (`kiri_forge::context::probe`) counts every call the walk,
//! the key and the layer writer make on context files, and here makes each
//! one take a fixed extra time, as such a file system's would.
//!
//! The probe is the process's own: the tests here take turns ([`PROBE`]).

mod support;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use kiri_forge::build::{self, Event, Options, Outcome, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::context::probe;
use kiri_forge::ports::{Content, CopyEntry, CopyKind, CopyLayer, Digest, Error, LayerId, Platform};
use support::TempDir;
use support::oci::{OciLayout, write_layout};
use support::runner::FakeRunner;
use support::store::DirStore;

static PROBE: std::sync::Mutex<()> = std::sync::Mutex::new(());

const DOCKERFILE: &[u8] = b"FROM scratch\nCOPY src /src\n";

/// As many files as the Windows measurement's context has per folder
/// (20 folders), fewer of them.
const FILES: usize = 1000;
const FOLDERS: usize = 20;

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

    fn build(&self, ctx: &Path) -> (LayerId, kiri_forge::timing::Stages) {
        let cache = StepCache::open(&self.steps).unwrap();
        let ports = Ports { runner: &self.runner, store: &self.store, images: &self.source, cache: &cache };
        kiri_forge::timing::start();
        let r = build::build(DOCKERFILE, ctx, &self.opts, ports, &mut |_: Event<'_>| {});
        let st = kiri_forge::timing::take().unwrap();
        let Ok(Outcome::Built(b)) = r else { panic!("{r:?}") };
        let rec = self.store.image(&b.id).unwrap();
        (LayerId(rec["layers"][0].as_str().unwrap().into()), st)
    }
}

fn make(ctx: &Path) {
    for i in 0..FILES {
        let d = ctx.join(format!("src/m{}", i % FOLDERS));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(format!("f{i}.txt")), format!("{i}\n").repeat(i % 40 + 1)).unwrap();
    }
    fs::write(ctx.join("Dockerfile"), DOCKERFILE).unwrap();
}

/// One first build on a fresh engine with every context call `delay`
/// long: the layer, the counts, the time.
fn first_build(dir: &Path, ctx: &Path, name: &str, delay: Duration) -> (Vec<u8>, probe::Counts, Duration, kiri_forge::timing::Stages) {
    let e = Engine::new(&dir.join(name));
    probe::start(delay);
    let t = Instant::now();
    let (layer, st) = e.build(ctx);
    let took = t.elapsed();
    let n = probe::take();
    (e.store.layer_bytes(&layer), n, took, st)
}

#[test]
fn a_first_build_makes_few_calls_per_file_and_many_at_once() {
    let _turn = PROBE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("first-build-io");
    let ctx = dir.path().join("ctx");
    make(&ctx);
    // Older than the index's tick, as files edited a while ago are.
    std::thread::sleep(Duration::from_millis(2200));

    // A fast file system: what each file costs.
    let (fast, n, fast_took, st) = first_build(dir.path(), &ctx, "fast", Duration::ZERO);
    let per_file = n.total() as f64 / FILES as f64;
    eprintln!("fast: {per_file:.2} calls per file: {n:?}\n{st}");
    // The walk's stat and xattr list, then one open, one fstat on the
    // handle, one read and one close; the rest is per folder.
    assert!(per_file <= 6.2, "{per_file:.2} calls per context file on a first build: {n:?}");
    // The file's bytes are read once, for the key and the layer both.
    assert!(n.open as usize <= FILES + 4 * FOLDERS, "files opened more than once: {n:?}");

    // A slow one: 500 us a call. Six calls a file one after another
    // would be 3 s; many in flight, a small part of that (beyond what the
    // same build takes without the delay).
    let delay = Duration::from_micros(500);
    let (slow, n, took, st) = first_build(dir.path(), &ctx, "slow", delay);
    eprintln!("slow: {took:?}, {n:?}\n{st}");
    assert!(n.max_in_flight >= 16, "at most {} calls in flight: {n:?}", n.max_in_flight);
    let serial = n.slept.max(delay * u32::try_from(n.total()).unwrap());
    let waited = took.saturating_sub(fast_took);
    assert!(waited < serial / 5, "{took:?} ({fast_took:?} without the delay) for {} calls of {delay:?} ({serial:?} one after another)", n.total());

    // The same layer either way.
    assert_eq!(fast.len(), slow.len());
    let entries = |b: &[u8]| -> Vec<(String, Vec<u8>)> {
        let mut a = tar::Archive::new(b);
        a.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let p = String::from_utf8_lossy(&e.path_bytes()).into_owned();
                let mut body = Vec::new();
                std::io::Read::read_to_end(&mut e, &mut body).unwrap();
                (p, body)
            })
            .collect()
    };
    let (a, b) = (entries(&fast), entries(&slow));
    assert_eq!(a.len(), FILES + FOLDERS + 1);
    assert_eq!(a, b);
}

/// A layer whose files the key's read did not keep (an engine that started
/// again since the key was made, files over the size kept, or more of
/// them than are kept at once): the writer reads them many at once, ahead
/// of where it writes, in one open, one stat, one read and one close each,
/// and the layer is the one a reader of one file at a time writes.
#[test]
fn a_layer_of_files_not_kept_reads_them_ahead_many_at_once() {
    let _turn = PROBE.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("layer-ahead");
    let ctx = dir.path().join("ctx");
    let mut entries = vec![CopyEntry { path: "src".into(), mode: 0o755, uid: 0, gid: 0, mtime: 1_700_000_000, kind: CopyKind::Dir, xattrs: Vec::new() }];
    const N: usize = 300;
    for i in 0..N {
        let p = ctx.join(format!("f{i:03}"));
        fs::create_dir_all(&ctx).unwrap();
        let body = format!("{i}\n").repeat(i % 50 + 1);
        fs::write(&p, &body).unwrap();
        entries.push(CopyEntry { path: format!("src/f{i:03}"), mode: 0o644, uid: 0, gid: 0, mtime: 1_700_000_000, kind: CopyKind::File(Content::Context { sha256: Digest::of(body.as_bytes()), path: p }), xattrs: Vec::new() });
    }
    let layer = CopyLayer { entries };
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let delay = Duration::from_micros(500);
    probe::start(delay);
    let t = Instant::now();
    let (made, _, stats) = store.copy_layer_spliced(layer.clone(), None).unwrap();
    let took = t.elapsed();
    let n = probe::take();
    eprintln!("{took:?} {n:?} {stats:?}");
    assert_eq!(stats.read, N as u64);
    assert!(n.total() <= 4 * N as u64, "{} calls for {N} files: {n:?}", n.total());
    assert!(n.max_in_flight >= 16, "{n:?}");
    let serial = n.slept.max(delay * u32::try_from(n.total()).unwrap());
    assert!(took < serial / 6, "{took:?} ({serial:?} one after another): {n:?}");
    let bytes = store.layer_bytes(&made.id);

    // One file at a time (too few to read ahead) gives the same bytes.
    let one_by_one = DirStore::open(&dir.path().join("store2")).unwrap();
    let mut tar = Vec::new();
    for (k, chunk) in layer.entries.chunks(8).enumerate() {
        let (m, _, _) = one_by_one.copy_layer_spliced(CopyLayer { entries: chunk.to_vec() }, None).unwrap();
        if k == 0 {
            tar = one_by_one.layer_bytes(&m.id);
        }
    }
    assert_eq!(&bytes[..tar.len() - 1024], &tar[..tar.len() - 1024], "the first entries are the same bytes");

    // A file that is not what its key was made of is refused, read ahead
    // or not, and the readers stop.
    let mut bad = layer.clone();
    if let CopyKind::File(Content::Context { sha256, .. }) = &mut bad.entries[150].kind {
        *sha256 = Digest::of(b"other bytes");
    }
    let err = store.copy_layer_spliced(bad, None).unwrap_err();
    assert!(matches!(err, Error::Mismatch(_)), "{err:?}");
}
