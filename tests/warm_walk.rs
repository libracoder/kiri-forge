//! A walk made from the last walk of the folder gives the entries a whole
//! walk gives, and serves the same metadata after it; the checksum tree
//! brought up to it gives the digest a tree made afresh gives (and the
//! port's), through edits, new and removed files and folders, a mode
//! change, a relinked symlink, and with patterns set.

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kiri_forge::context::{Changes, FilterOpt, Root, Walked, walk_warm};
use kiri_forge::copy::{self, CopyAction};
use kiri_forge::walksum::{KeyTree, Sums, WalkTime};
use support::TempDir;

fn now_ns() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as i64
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn walk(ctx: &Path, opt: &FilterOpt, prev: Option<Walked>) -> (Root, Walked, Changes) {
    let root = Root::open(ctx, None, &[]).unwrap();
    let (w, c) = walk_warm(&root, opt, prev, None, now_ns()).unwrap();
    (root, w, c)
}

const SELECTORS: &[&str] = &["/", "/tree", "/tree/d1", "/top.txt"];

fn at() -> WalkTime {
    WalkTime { taken_ns: now_ns(), tick_ns: 2_000_000_000, threads: 2 }
}

fn tree(root: &Root, w: &Walked, sel: &str) -> Option<KeyTree> {
    let a = CopyAction { src: sel.into(), dest: "/x/".into(), ..CopyAction::default() };
    let (sel, opts) = copy::checksum_selector(&a);
    KeyTree::build(root.path(), Some(root), &w.entries, &sel, &opts, &Sums::default(), at(), w.id).unwrap().map(|(t, _)| t)
}

/// The port's digest of `sel` read as the build context (owners as 0:0,
/// as BuildKit's client sends them).
fn port(ctx: &Path, sel: &str) -> String {
    let a = CopyAction { src: sel.into(), dest: "/x/".into(), ..CopyAction::default() };
    let (sel, opts) = copy::checksum_selector(&a);
    let root = kiri_forge::context::Root::open(ctx, None, &[]).unwrap();
    copy::plan_checksum_in(&root, &sel, &opts, None).unwrap().digest(None).unwrap()
}

#[test]
fn a_walk_from_the_last_one_is_a_whole_walk() {
    let dir = TempDir::new("warm-walk");
    let ctx = dir.path().join("ctx");
    for i in 0..400 {
        write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 8)), format!("file {i}\n").as_bytes());
    }
    write(&ctx.join("top.txt"), b"top\n");
    std::os::unix::fs::symlink("tree/d1/f1.txt", ctx.join("link")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let opt = FilterOpt::default();
    let (root, mut w, c) = walk(&ctx, &opt, None);
    assert_eq!(c.from, None);
    let mut trees: Vec<KeyTree> = SELECTORS.iter().map(|s| tree(&root, &w, s).unwrap()).collect();
    drop(root);

    type Step = (&'static str, Box<dyn Fn(&Path)>);
    let steps: Vec<Step> = vec![
        ("nothing", Box::new(|_: &Path| {})),
        ("edit", Box::new(|c: &Path| write(&c.join("tree/d1/f9.txt"), b"edited\n"))),
        ("add", Box::new(|c: &Path| write(&c.join("tree/d2/new.txt"), b"new\n"))),
        ("add folder", Box::new(|c: &Path| {
            write(&c.join("tree/d3/sub/a.txt"), b"a\n");
            write(&c.join("tree/d3/sub/deeper/b.txt"), b"b\n");
        })),
        ("remove", Box::new(|c: &Path| fs::remove_file(c.join("tree/d4/f4.txt")).unwrap())),
        ("remove folder", Box::new(|c: &Path| fs::remove_dir_all(c.join("tree/d5")).unwrap())),
        ("mode", Box::new(|c: &Path| fs::set_permissions(c.join("tree/d6/f6.txt"), fs::Permissions::from_mode(0o600)).unwrap())),
        ("relink", Box::new(|c: &Path| {
            fs::remove_file(c.join("link")).unwrap();
            std::os::unix::fs::symlink("top.txt", c.join("link")).unwrap();
        })),
        ("edit top", Box::new(|c: &Path| write(&c.join("top.txt"), b"top 2\n"))),
        ("nothing again", Box::new(|_: &Path| {})),
    ];
    for (what, change) in steps {
        change(&ctx);
        let before = w.id;
        let (root, now, c) = walk(&ctx, &opt, Some(w));
        let (fresh_root, whole, _) = walk(&ctx, &opt, None);
        assert!(c.from.is_some(), "{what}: made from the last walk");
        assert_eq!(*now.entries, *whole.entries, "{what}: the entries a whole walk gives");
        // Before any change nothing is read again; later, what changed
        // within a tick of the last walk is read again however it looks.
        if what == "nothing" {
            assert!(c.is_empty(), "{what}: {c:?}");
            assert_eq!(now.id, before);
        }
        // What is served after the walk is what the folder has now.
        for e in now.entries.iter() {
            assert_eq!(root.lstat(&e.path).unwrap().st_mtime, fresh_root.lstat(&e.path).unwrap().st_mtime, "{what}: {:?}", String::from_utf8_lossy(&e.path));
        }
        assert_eq!(root.read_dir(b"tree").unwrap(), fresh_root.read_dir(b"tree").unwrap(), "{what}");
        for (t, sel) in trees.iter_mut().zip(SELECTORS) {
            let n = t.update(root.path(), Some(&root), &now.entries, &c, at(), now.id).unwrap();
            assert!(n.is_some(), "{what} {sel}");
            let fresh = tree(&fresh_root, &whole, sel).unwrap();
            assert_eq!(t.digest, fresh.digest, "{what} {sel}: the digest a new tree gives");
            assert_eq!(t.digest, port(&ctx, sel), "{what} {sel}: the port's");
        }
        w = now;
    }
}

/// A/B benchmark: one folder of many files, one name added, warm walk
/// timed. Run with `--ignored --exact bench_one_added_file --nocapture`.
#[test]
#[ignore = "benchmark"]
fn bench_one_added_file() {
    use std::time::Instant;
    const N: usize = 50_000;
    let dir = TempDir::new("warm-bench");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    for i in 0..N {
        fs::write(ctx.join(format!("f{i:05}.txt")), b"x").unwrap();
    }
    // Older than a tick, so nothing is read again just for being recent.
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let opt = FilterOpt::default();
    let (root, base, _) = walk(&ctx, &opt, None);
    let mut times = Vec::new();
    for r in 0..3 {
        let name = format!("added-{r}.txt");
        write(&ctx.join(&name), b"new\n");
        let shot = base.clone();
        let start = Instant::now();
        let (w, c) = walk_warm(&root, &opt, Some(shot), None, now_ns()).unwrap();
        let ms = start.elapsed().as_secs_f64() * 1e3;
        assert!(c.from.is_some());
        assert!(c.added.iter().any(|p| p == name.as_bytes()), "{c:?}");
        times.push(ms);
        std::hint::black_box(w);
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("bench one added file in {N}: median {:.1} ms (runs {times:?})", times[1]);
}

#[test]
fn under_patterns_edits_new_names_and_removals_are_what_a_whole_walk_gives() {
    let dir = TempDir::new("warm-walk-ignore");
    let ctx = dir.path().join("ctx");
    for i in 0..100 {
        write(&ctx.join(format!("src/d{}/f{i}.txt", i % 4)), b"x\n");
        write(&ctx.join(format!("node_modules/m{i}/index.js")), b"y\n");
    }
    write(&ctx.join("node_modules/keep/README"), b"z\n");
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let opt = FilterOpt { exclude_patterns: vec![b"node_modules".to_vec(), b"!node_modules/keep".to_vec(), b"**/*.tmp".to_vec()], ..FilterOpt::default() };
    let (_, w, _) = walk(&ctx, &opt, None);

    write(&ctx.join("src/d1/f1.txt"), b"edited\n");
    write(&ctx.join("node_modules/keep/README"), b"edited\n");
    let (_, w2, c) = walk(&ctx, &opt, Some(w));
    let (_, whole, _) = walk(&ctx, &opt, None);
    assert!(c.from.is_some());
    assert_eq!(*w2.entries, *whole.entries);
    assert_eq!(c.changed, vec![b"node_modules/keep/README".to_vec(), b"src/d1/f1.txt".to_vec()]);

    // New names, hidden and not, under patterns: walked as a whole walk
    // reaches them.
    write(&ctx.join("src/d2/new.tmp"), b"hidden\n");
    write(&ctx.join("src/d2/new.txt"), b"seen\n");
    write(&ctx.join("node_modules/keep/more/x.js"), b"kept\n");
    write(&ctx.join("node_modules/m1/new.js"), b"hidden\n");
    let (_, w3, c) = walk(&ctx, &opt, Some(w2));
    let (_, whole, _) = walk(&ctx, &opt, None);
    assert!(c.from.is_some(), "new names under patterns: made from the last walk");
    assert_eq!(*w3.entries, *whole.entries);
    assert!(c.added.contains(&b"src/d2/new.txt".to_vec()) && !c.added.iter().any(|p| p.ends_with(b".tmp")), "{c:?}");

    // Removals; the last re-included entry gone, its hidden folder is no
    // longer sent.
    fs::remove_file(ctx.join("src/d3/f3.txt")).unwrap();
    fs::remove_dir_all(ctx.join("node_modules/keep")).unwrap();
    let (_, w4, c) = walk(&ctx, &opt, Some(w3));
    let (_, whole, _) = walk(&ctx, &opt, None);
    assert!(c.from.is_some(), "removals under patterns: made from the last walk");
    assert_eq!(*w4.entries, *whole.entries);
    assert!(c.removed.contains(&b"node_modules".to_vec()), "{c:?}");
    assert!(!w4.entries.iter().any(|e| e.path.starts_with(b"node_modules")));
}

/// A/B benchmark of the sub-walk merge in `warm` (not a correctness test):
/// a large record, then a new folder whose names sort before almost all of
/// it, so every new path goes into the middle of the sorted vectors.
/// Run with `--ignored --nocapture` and compare the medians of the two
/// versions.
#[test]
#[ignore = "benchmark, not a check: run with --ignored --nocapture"]
fn bench_warm_subwalk_merge() {
    let dir = TempDir::new("warm-walk-bench");
    let ctx = dir.path().join("ctx");
    for d in 0..200 {
        for f in 0..100 {
            write(&ctx.join(format!("d{d:03}/f{f:03}.txt")), b"x\n");
        }
    }
    // Older than a tick: the warm walk trusts them instead of reading every
    // one again, so the runs measure the merge, not the re-reads.
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let opt = FilterOpt::default();
    let (_, mut w, _) = walk(&ctx, &opt, None);
    let mut times = Vec::new();
    for run in 0..3 {
        for f in 0..4000 {
            write(&ctx.join(format!("aaa/r{run}/f{f:04}.txt")), b"y\n");
        }
        let t = std::time::Instant::now();
        let (_, now, c) = walk(&ctx, &opt, Some(w));
        times.push(t.elapsed());
        assert!(c.from.is_some());
        assert!(c.added.len() >= 4000, "{}", c.added.len());
        w = now;
    }
    times.sort();
    eprintln!("bench_warm_subwalk_merge: median {:?}, all {times:?}", times[1]);
}
