use std::path::Path;
use std::process::Command;

/// Runs git and returns its trimmed stdout; None outside git or on failure.
fn git(args: &[&str]) -> Option<String> {
    let o = Command::new("git").args(args).output().ok().filter(|o| o.status.success())?;
    let s = String::from_utf8(o.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Asks the build to rerun when `git rev-parse --git-path <what>` exists.
/// `--git-path` is right in a worktree, where `.git` is a file.
fn watch(what: &str) {
    if let Some(p) = git(&["rev-parse", "--git-path", what])
        && Path::new(&p).exists()
    {
        println!("cargo:rerun-if-changed={p}");
    }
}

fn main() {
    let commit = git(&["rev-parse", "--short=12", "HEAD"]).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=KIRI_FORGE_GIT_COMMIT={commit}");
    println!("cargo:rerun-if-changed=build.rs");
    watch("HEAD");
    // On a branch a commit moves the ref, not HEAD.
    if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watch(&r);
        watch("packed-refs");
    }
}
