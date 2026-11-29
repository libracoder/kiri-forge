//! Where a COPY of a big context spends its time, stage by stage, on the
//! local store: the walk, the key checksum, the placement copy, the
//! second checksum, the layer write; then the same with the per-COPY index
//! and a spliced layer. Not a check: run by hand on an idle machine with
//! `BIGCTX_FILES=20000 cargo test --profile fast -j 2 -p kiri-forge --test bigctx_bench -- --ignored --nocapture`.

mod support;

use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kiri_forge::build::{self, Event, Options, Outcome, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::context::{Control, FilterOpt, walk};
use kiri_forge::copy::{self, CopyAction, HashCache};
use kiri_forge::copyindex::{CopyIndex, CopyKey, Stamper, TICK_NS};
use kiri_forge::ports::{Content, CopyEntry, CopyKind, CopyLayer, Digest, Platform};
use support::TempDir;
use support::oci::{OciLayout, write_layout};
use support::runner::FakeRunner;
use support::store::DirStore;

fn files() -> usize {
    std::env::var("BIGCTX_FILES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000)
}

fn make(ctx: &Path, n: usize) {
    for i in 0..n {
        let d = ctx.join(format!("tree/d{:03}", i / 100));
        if i % 100 == 0 {
            fs::create_dir_all(&d).unwrap();
        }
        let line = format!("{i:08}-0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n");
        fs::write(
            d.join(format!("f{:02}.txt", i % 100)),
            &line.repeat(1024 / line.len() + 1).as_bytes()[..1024],
        )
        .unwrap();
    }
    fs::create_dir_all(ctx.join("src")).unwrap();
    fs::write(ctx.join("src/change.txt"), "start\n").unwrap();
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

/// The layer the copy rules' folder gives, as `layer_of` would list it.
fn layer_of(dir: &Path) -> CopyLayer {
    let mut entries = Vec::new();
    walk(dir, &FilterOpt::default(), |e| {
        let rel = String::from_utf8(e.path.clone()).unwrap();
        let full = dir.join(&rel);
        let kind = match e.kind {
            kiri_forge::context::Kind::Dir => CopyKind::Dir,
            _ => CopyKind::File(Content::Context {
                sha256: Digest::of(&fs::read(&full).unwrap()),
                path: full,
            }),
        };
        entries.push(CopyEntry {
            path: rel,
            mode: e.mode,
            uid: 0,
            gid: 0,
            mtime: e.mtime_ns / 1_000_000_000,
            kind,
            xattrs: Vec::new(),
        });
        Ok(Control::Continue)
    })
    .unwrap();
    CopyLayer { entries }
}

#[test]
#[ignore]
fn stages() {
    let n = files();
    let tmp = TempDir::new("bigctx");
    let ctx = tmp.path().join("ctx");
    make(&ctx, n);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    eprintln!(
        "{n} files of 1 KiB, page cache warm, load {}",
        fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );

    let t = Instant::now();
    let mut k = 0;
    walk(&ctx, &FilterOpt::default(), |_| {
        k += 1;
        Ok(Control::Continue)
    })
    .unwrap();
    eprintln!(
        "walk (lstat + xattrs):          {:>8.1} ms ({k} entries)",
        ms(t)
    );

    let a = CopyAction {
        src: ".".into(),
        dest: "/src/".into(),
        ..CopyAction::default()
    };
    let (sel, opts) = copy::checksum_selector(&a);
    let t = Instant::now();
    let d0 = copy::checksum(&ctx, &sel, &opts).unwrap();
    eprintln!("key checksum, every file read:  {:>8.1} ms", ms(t));

    let scratch = tmp.path().join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let hashes = HashCache::new();
    let t = Instant::now();
    copy::copy(&ctx, &scratch, &a, None, Some(&hashes)).unwrap();
    eprintln!("placement copy into a folder:   {:>8.1} ms", ms(t));
    let t = Instant::now();
    let d1 = copy::plan_checksum(&ctx, &sel, &opts)
        .unwrap()
        .digest(Some(&hashes))
        .unwrap();
    assert_eq!(d0, d1);
    eprintln!("second checksum, from the copy: {:>8.1} ms", ms(t));
    let t = Instant::now();
    let layer = layer_of(&scratch);
    eprintln!("layer entries (walk + read):    {:>8.1} ms", ms(t));
    let store = DirStore::open(&tmp.path().join("store")).unwrap();
    let t = Instant::now();
    let (first, bodies, _) = store.copy_layer_spliced(layer, None).unwrap();
    eprintln!("layer tar + digest + fsync:     {:>8.1} ms", ms(t));

    // With the per-COPY index.
    let idx = CopyIndex::open(&tmp.path().join("index")).unwrap();
    let key = CopyKey::new(&ctx, 1, 2, None, &sel, &opts, b"", &[]);
    let stamp = |taken| {
        let mut s = Stamper::new(taken, TICK_NS);
        walk(&ctx, &FilterOpt::default(), |e| {
            s.add(e);
            Ok(Control::Continue)
        })
        .unwrap();
        s.finish()
    };
    let taken = now_ns();
    let s = stamp(taken);
    let cache = idx.hashes(&key);
    let d = copy::plan_checksum(&ctx, &sel, &opts)
        .unwrap()
        .digest(Some(&cache))
        .unwrap();
    let t = Instant::now();
    idx.save_hashes(&key, &cache, taken, TICK_NS).unwrap();
    idx.save_stamp(&key, &s, &d).unwrap();
    eprintln!("index save:                     {:>8.1} ms", ms(t));
    let t = Instant::now();
    let s2 = stamp(now_ns());
    let hit = idx.files_digest(&key, &s2);
    assert_eq!(hit.as_deref(), Some(d.as_str()));
    eprintln!("NO CHANGE: walk + stamp:        {:>8.1} ms", ms(t));

    fs::write(ctx.join("src/change.txt"), "changed\n").unwrap();
    let t = Instant::now();
    let s3 = stamp(now_ns());
    assert!(idx.files_digest(&key, &s3).is_none());
    eprintln!("ONE CHANGE: walk + stamp:       {:>8.1} ms", ms(t));
    let t = Instant::now();
    let cache = idx.hashes(&key);
    eprintln!("ONE CHANGE: index load:         {:>8.1} ms", ms(t));
    let t = Instant::now();
    let plan = copy::plan_checksum(&ctx, &sel, &opts).unwrap();
    eprintln!("ONE CHANGE: checksum plan:      {:>8.1} ms", ms(t));
    let t = Instant::now();
    let d3 = plan.digest(Some(&cache)).unwrap();
    eprintln!(
        "ONE CHANGE: checksum digest:    {:>8.1} ms ({} reused)",
        ms(t),
        cache.hits()
    );
    assert_eq!(d3, copy::checksum(&ctx, &sel, &opts).unwrap());
    // The new layer's entries, as a placement that writes no files would
    // give them: here straight from the context.
    let layer = layer_of(&ctx);
    let t = Instant::now();
    let (_, _, sp) = store
        .copy_layer_spliced(layer, Some((&first.id, &bodies)))
        .unwrap();
    eprintln!(
        "ONE CHANGE: spliced layer:      {:>8.1} ms ({} copied, {} read)",
        ms(t),
        sp.reused,
        sp.read
    );
}

/// Whole builds through the driver on the local store.
#[test]
#[ignore]
fn builds() {
    let n = files();
    let tmp = TempDir::new("bigctx-build");
    let ctx = tmp.path().join("ctx");
    make(&ctx, n);
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nCOPY . /src\n").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    write_layout(&tmp.path().join("layout"), &[], None);
    let source = OciLayout::open(&tmp.path().join("layout"));
    let store = DirStore::open(&tmp.path().join("store")).unwrap();
    let runner = FakeRunner::new(&tmp.path().join("work"));
    fs::create_dir_all(tmp.path().join("copies")).unwrap();
    let opts = Options {
        host: Platform {
            os: "linux".into(),
            architecture: "amd64".into(),
            variant: String::new(),
        },
        dockerfile_name: "Dockerfile".into(),
        work: tmp.path().join("copies"),
        ..Options::default()
    };
    let run = |what: &str| {
        let cache = StepCache::open(&tmp.path().join("steps")).unwrap();
        let ports = Ports {
            runner: &runner,
            store: &store,
            images: &source,
            cache: &cache,
        };
        let t = Instant::now();
        kiri_forge::timing::start();
        let r = build::build(
            b"FROM scratch\nCOPY . /src\n",
            &ctx,
            &opts,
            ports,
            &mut |_: Event<'_>| {},
        );
        let stages = kiri_forge::timing::take().unwrap_or_default();
        assert!(matches!(r, Ok(Outcome::Built(_))), "{r:?}");
        eprintln!("{what:<12} {:>8.1} ms  {stages}", ms(t));
    };
    eprintln!(
        "{n} files, load {}",
        fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    run("first");
    run("no change");
    run("no change");
    fs::write(ctx.join("src/change.txt"), "changed\n").unwrap();
    run("one change");
}
