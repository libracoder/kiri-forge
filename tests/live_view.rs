//! `--progress`: the live view where it is asked for, the plain log where
//! scripts read the output.

use std::path::Path;
use std::process::Command;

fn build(dir: &Path, progress: &[&str]) -> (String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_kfg"))
        .args(["build", "--standalone", "-t", "live-view:test"])
        .args(progress)
        .arg(dir.join("ctx"))
        .env("KIRI_FORGE_STATE", dir.join("state"))
        .env("NO_COLOR", "1")
        .env_remove("CI")
        .output()
        .expect("run kfg");
    (String::from_utf8_lossy(&out.stderr).into_owned(), out.status.code().unwrap_or(-1))
}

fn project(case: &str, dockerfile: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("live-view-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ctx")).unwrap();
    std::fs::write(dir.join("ctx/Dockerfile"), dockerfile).unwrap();
    std::fs::write(dir.join("ctx/a.txt"), "a\n").unwrap();
    dir
}

#[test]
fn tty_draws_the_ledger_and_ends_on_what_was_built() {
    let dir = project("ok", "FROM scratch AS build\nCOPY a.txt /a.txt\nFROM scratch\nCOPY --from=build /a.txt /a.txt\n");
    let (err, code) = build(&dir, &["--progress", "tty"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("◆ Kiri Forge  live-view:test · linux/"), "{err}");
    assert!(err.contains("2 of 2 steps"), "{err}");
    assert!(err.contains("✓ Built live-view:test in "), "{err}");
    assert!(err.contains(" kB · 1 layer"), "the image's size and layers: {err}");
    assert!(!err.contains("[internal]"), "housekeeping has no row: {err}");
    let last = err.rsplit("◆ Kiri Forge").next().unwrap_or_default();
    assert!(last.find("build   COPY a.txt").unwrap_or(usize::MAX) < last.find("stage-1 COPY --from=build").unwrap_or(0), "the build stage stands before the one that reads it: {last}");

    // Built again, nothing runs: one row.
    let (err, code) = build(&dir, &["--progress", "tty"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("✓ 2 steps, all cached"), "{err}");
    assert!(err.contains("✓ Up to date: live-view:test in "), "{err}");
}

#[test]
fn a_failed_step_is_a_row_and_the_error_still_follows() {
    let dir = project("bad", "FROM scratch\nCOPY missing.txt /m\n");
    let (err, code) = build(&dir, &["--progress", "tty"]);
    assert_ne!(code, 0);
    assert!(err.contains("✗ COPY missing.txt /m"), "{err}");
    assert!(err.contains("✗ Build failed after "), "{err}");
    assert!(err.contains("ERROR: failed to build"), "{err}");
}

#[test]
fn piped_output_stays_the_plain_log() {
    let dir = project("plain", "FROM scratch\nCOPY a.txt /a.txt\n");
    for progress in [&[][..], &["--progress", "auto"], &["--progress", "plain"]] {
        let (err, code) = build(&dir, progress);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("#1 [internal] load build definition from Dockerfile"), "{progress:?}: {err}");
        assert!(!err.contains("Kiri Forge") && !err.contains('\u{1b}'), "{progress:?}: {err}");
    }
}
