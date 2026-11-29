//! `kfg` and `kiri-forge` are one program under two names.
//!
//! `kfg` is the name people type; `kiri-forge` is the long name, which Kiri's
//! engine finds and runs the builder under. Help and messages show the name
//! the program was run under. What a machine reads (`version --json`) names
//! the product, `kiri-forge`, under both.

use std::path::{Path, PathBuf};
use std::process::Command;

const KFG: &str = env!("CARGO_BIN_EXE_kfg");
const KIRI_FORGE: &str = env!("CARGO_BIN_EXE_kiri-forge");

struct Ran {
    out: String,
    err: String,
    code: i32,
}

fn run(bin: &Path, args: &[&str]) -> Ran {
    let o = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run {}: {e}", bin.display()));
    Ran {
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
        code: o.status.code().unwrap_or(-1),
    }
}

/// A link called `name` to `target`, in a folder of its own.
fn link(case: &str, name: &str, target: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kfg-name-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::os::unix::fs::symlink(target, &path).unwrap();
    path
}

/// Every place the program prints its own name, checked for `name`.
fn shows_name(bin: &Path, name: &str, other: &str) {
    let version = env!("CARGO_PKG_VERSION");

    let r = run(bin, &["--help"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.starts_with(&format!("Usage:  {name} <command> [options]\n")), "{}", r.out);
    assert!(!r.out.contains(other), "help for {name} names {other}:\n{}", r.out);

    for sub in ["build", "images", "rmi", "du", "prune", "worker"] {
        let r = run(bin, &[sub, "--help"]);
        assert_eq!(r.code, 0, "{sub}: {}", r.err);
        assert!(r.out.starts_with(&format!("Usage:  {name} {sub}")), "{sub}: {}", r.out);
        assert!(!r.out.contains(other), "{sub} help for {name} names {other}:\n{}", r.out);
        // `help <command>` is the same text.
        assert_eq!(run(bin, &["help", sub]).out, r.out, "{sub}");
    }

    let r = run(bin, &["version"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.starts_with(&format!("{name} {version} (")), "{}", r.out);
    assert_eq!(run(bin, &["--version"]).out, r.out);
    assert_eq!(run(bin, &["version", "--help"]).out, format!("Usage:  {name} version [--json]\n"));

    let r = run(bin, &["no-such-command"]);
    assert_eq!(r.code, 1);
    assert_eq!(
        r.err,
        format!("{name}: unknown command \"no-such-command\"\nRun '{name} --help' for usage.\n")
    );

    let r = run(bin, &["rmi"]);
    assert_ne!(r.code, 0);
    assert!(r.err.starts_with(&format!("{name} rmi: ")), "{}", r.err);
}

#[test]
fn kfg_shows_kfg() {
    shows_name(Path::new(KFG), "kfg", "kiri-forge");
}

#[test]
fn kiri_forge_shows_kiri_forge() {
    shows_name(Path::new(KIRI_FORGE), "kiri-forge", "kfg");
}

/// A release that ships one file can offer the other name as a link: the name
/// shown follows the link, not the file it points at.
#[test]
fn a_link_shows_the_name_of_the_link() {
    shows_name(&link("short", "kfg", KIRI_FORGE), "kfg", "kiri-forge");
    shows_name(&link("long", "kiri-forge", KFG), "kiri-forge", "kfg");
}

/// Under any other name (an alias such as `forge`) it is `kfg`.
#[test]
fn any_other_name_shows_kfg() {
    shows_name(&link("alias", "forge", KIRI_FORGE), "kfg", "kiri-forge");
}

/// Kiri checks `"name": "kiri-forge"` before it trusts a builder binary, so
/// the product's name must not follow the command's.
#[test]
fn version_json_names_the_product_under_both_names() {
    let mut seen = Vec::new();
    for bin in [KFG, KIRI_FORGE] {
        let r = run(Path::new(bin), &["version", "--json"]);
        assert_eq!(r.code, 0, "{}", r.err);
        let v: serde_json::Value = serde_json::from_str(r.out.trim()).unwrap_or_else(|e| panic!("{e}: {}", r.out));
        assert_eq!(v["name"], "kiri-forge", "{bin}");
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"), "{bin}");
        seen.push(r.out);
    }
    assert_eq!(seen[0], seen[1], "the two names answer `version --json` differently");
}
