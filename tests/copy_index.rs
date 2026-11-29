//! The per-COPY index: a walk with nothing changed gives back the files
//! digest without a checksum, and a checksum with the kept file checksums
//! reads only the files that changed and gives the digest a full read gives.

mod support;

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kiri_forge::context::{Control, FilterOpt, walk};
use kiri_forge::copy::{self, CopyAction};
use kiri_forge::copyindex::{CopyIndex, CopyKey, Stamp, Stamper, TICK_NS};
use support::TempDir;

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

fn stamp(ctx: &Path, taken: i64) -> Stamp {
    let mut s = Stamper::new(taken, TICK_NS);
    walk(ctx, &FilterOpt::default(), |e| {
        s.add(e);
        Ok(Control::Continue)
    })
    .unwrap();
    s.finish()
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

#[test]
fn only_changed_files_are_read_and_the_digest_is_the_full_one() {
    let dir = TempDir::new("copyindex");
    let ctx = dir.path().join("ctx");
    for i in 0..40 {
        write(
            &ctx.join(format!("d{}/f{i}", i % 4)),
            format!("{i}\n").as_bytes(),
        );
    }
    let idx = CopyIndex::open(&dir.path().join("index")).unwrap();
    let a = CopyAction {
        src: ".".into(),
        dest: "/src/".into(),
        ..CopyAction::default()
    };
    let (sel, opts) = copy::checksum_selector(&a);
    let key = CopyKey::new(&ctx, 1, 2, None, &sel, &opts, b"", &[]);
    let full = |ctx: &Path| copy::checksum(ctx, &sel, &opts).unwrap();

    // The files are older than a tick as far as the index can tell: the
    // walk is taken to start three ticks from now (ctime cannot be set back).
    let later = now_ns() + 3 * TICK_NS;
    let s1 = stamp(&ctx, later);
    assert!(s1.trusted);
    let cache = idx.hashes(&key);
    let d1 = copy::plan_checksum(&ctx, &sel, &opts)
        .unwrap()
        .digest(Some(&cache))
        .unwrap();
    assert_eq!(d1, full(&ctx));
    assert_eq!(cache.hits(), 0, "nothing kept yet");
    assert_eq!(idx.save_hashes(&key, &cache, later, TICK_NS).unwrap(), 40);
    idx.save_stamp(&key, &s1, &d1).unwrap();

    // Nothing changed: the same stamp gives the digest back.
    assert_eq!(
        idx.files_digest(&key, &stamp(&ctx, later)).as_deref(),
        Some(d1.as_str())
    );

    // One file changed: another stamp, and a checksum that reads one file.
    write(&ctx.join("d1/f5"), b"changed\n");
    let s2 = stamp(&ctx, later);
    assert_ne!(s2.digest, s1.digest);
    assert_eq!(idx.files_digest(&key, &s2), None);
    let cache = idx.hashes(&key);
    let d2 = copy::plan_checksum(&ctx, &sel, &opts)
        .unwrap()
        .digest(Some(&cache))
        .unwrap();
    assert_eq!(d2, full(&ctx));
    assert_ne!(d2, d1);
    assert_eq!(cache.hits(), 39);

    // A removed file and a mode change are seen too.
    fs::remove_file(ctx.join("d2/f6")).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(ctx.join("d3/f7"), fs::Permissions::from_mode(0o600)).unwrap();
    assert_ne!(stamp(&ctx, later).digest, s2.digest);
    let d3 = copy::plan_checksum(&ctx, &sel, &opts)
        .unwrap()
        .digest(Some(&idx.hashes(&key)))
        .unwrap();
    assert_eq!(d3, full(&ctx));
}

#[test]
fn checksums_of_files_changed_within_a_tick_are_not_kept() {
    let dir = TempDir::new("copyindex-racy");
    let ctx = dir.path().join("ctx");
    write(&ctx.join("a"), b"a");
    let idx = CopyIndex::open(&dir.path().join("index")).unwrap();
    let (sel, opts) = copy::checksum_selector(&CopyAction {
        src: ".".into(),
        dest: "/".into(),
        ..CopyAction::default()
    });
    let key = CopyKey::new(&ctx, 1, 2, None, &sel, &opts, b"", &[]);
    let cache = idx.hashes(&key);
    copy::plan_checksum(&ctx, &sel, &opts)
        .unwrap()
        .digest(Some(&cache))
        .unwrap();
    assert_eq!(idx.save_hashes(&key, &cache, now_ns(), TICK_NS).unwrap(), 0);
    assert!(!stamp(&ctx, now_ns()).trusted);
}

#[test]
fn copy_index_records_are_isolated_per_caller() {
    use kiri_forge::context::Caller;
    let dir = TempDir::new("copyindex-caller");
    let ctx = dir.path().join("ctx");
    write(&ctx.join("secret.txt"), b"top-secret\n");
    let idx = CopyIndex::open(&dir.path().join("index")).unwrap();
    let a = CopyAction {
        src: ".".into(),
        dest: "/src/".into(),
        ..CopyAction::default()
    };
    let (sel, opts) = copy::checksum_selector(&a);
    let later = now_ns() + 3 * TICK_NS;
    let s = stamp(&ctx, later);
    assert!(s.trusted);

    let alice = Caller {
        uid: 1000,
        gid: 1000,
        groups: vec![1000],
    };
    let bob = Caller {
        uid: 1001,
        gid: 1001,
        groups: vec![1001],
    };
    let root_key = CopyKey::new(&ctx, 1, 2, None, &sel, &opts, b"", &[]);
    let alice_key = CopyKey::new(&ctx, 1, 2, Some(&alice), &sel, &opts, b"", &[]);
    let bob_key = CopyKey::new(&ctx, 1, 2, Some(&bob), &sel, &opts, b"", &[]);

    idx.save_stamp(&alice_key, &s, "sha256:aaaa").unwrap();
    assert_eq!(
        idx.files_digest(&alice_key, &s).as_deref(),
        Some("sha256:aaaa")
    );
    assert_eq!(
        idx.files_digest(&bob_key, &s),
        None,
        "bob must never hit alice's stamp"
    );
    assert_eq!(
        idx.files_digest(&root_key, &s),
        None,
        "root must never hit alice's stamp"
    );
}
