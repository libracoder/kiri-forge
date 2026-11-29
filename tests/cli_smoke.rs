//! End-to-end CLI smoke test for `kfg` and `kiri-forge` standalone builds.
//!
//! Exercises standalone `FROM scratch` builds, step-cache hits, one-file
//! layer-splice rebuilds with an unchanged file >= 4 MiB, `local`/`oci`/`docker`
//! outputs, and store management (`images`, `du`, `rmi`, `prune`) across both
//! binary names without needing network access or root privileges.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const KFG: &str = env!("CARGO_BIN_EXE_kfg");
const KIRI_FORGE: &str = env!("CARGO_BIN_EXE_kiri-forge");

struct SmokeDir(PathBuf);

impl SmokeDir {
    fn new(name: &str) -> Self {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cli-smoke-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SmokeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_with_state(bin: &str, state: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin)
        .env("KIRI_FORGE_STATE", state)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run {bin}: {e}"));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn standalone_build_splice_outputs_and_store_lifecycle() {
    let tmp = SmokeDir::new("lifecycle");
    let state = tmp.path().join("state");
    let ctx = tmp.path().join("ctx");
    fs::create_dir_all(ctx.join("sub")).unwrap();

    // Include an unchanged file over the 4 MiB splice chunk size so every CI
    // run exercises large-entry layer splicing through the compiled CLI.
    let big: Vec<u8> = (0..(4 * 1024 * 1024 + 65_537))
        .map(|i| ((i * 131 + 17) & 0xff) as u8)
        .collect();
    fs::write(ctx.join("a.txt"), b"first\n").unwrap();
    fs::write(ctx.join("big.bin"), &big).unwrap();
    fs::write(ctx.join("sub/z.txt"), b"tail\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "FROM scratch\nENV APP_ENV=smoke\nLABEL org.example.suite=cli-smoke\nCOPY . /app/\nCMD [\"/app/a.txt\"]\n",
    )
    .unwrap();

    let iid = tmp.path().join("iid.txt");
    let (code, _, err) = run_with_state(
        KFG,
        &state,
        &[
            "build",
            "--standalone",
            "-t",
            "smoke:v1",
            "--iidfile",
            iid.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "first build failed:\n{err}");
    let id1 = fs::read_to_string(&iid).unwrap();
    assert!(id1.trim().starts_with("sha256:"), "unexpected iid: {id1}");

    // Second build with no edits hits the step cache and produces the same image id.
    let iid_cached = tmp.path().join("iid-cached.txt");
    let (code, _, err) = run_with_state(
        KFG,
        &state,
        &[
            "build",
            "--standalone",
            "-t",
            "smoke:v1",
            "--iidfile",
            iid_cached.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "cached rebuild failed:\n{err}");
    assert_eq!(fs::read_to_string(&iid_cached).unwrap().trim(), id1.trim());

    // Edit one small file, rebuild, and unpack to a folder to check spliced bytes.
    fs::write(ctx.join("a.txt"), b"second\n").unwrap();
    let unpacked = tmp.path().join("unpacked");
    let local_out = format!("type=local,dest={}", unpacked.display());
    let (code, _, err) = run_with_state(
        KFG,
        &state,
        &[
            "build",
            "--standalone",
            "-t",
            "smoke:v2",
            "-o",
            &local_out,
            ctx.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "spliced rebuild failed:\n{err}");
    assert_eq!(fs::read(unpacked.join("app/a.txt")).unwrap(), b"second\n");
    assert_eq!(fs::read(unpacked.join("app/sub/z.txt")).unwrap(), b"tail\n");
    assert_eq!(fs::read(unpacked.join("app/big.bin")).unwrap(), big);

    // Export both OCI tar and Docker tar archives.
    let oci_tar = tmp.path().join("smoke-oci.tar");
    let docker_tar = tmp.path().join("smoke-docker.tar");
    let (code, _, err) = run_with_state(
        KFG,
        &state,
        &[
            "build",
            "--standalone",
            "-t",
            "smoke:v2",
            "-o",
            &format!("type=oci,dest={}", oci_tar.display()),
            ctx.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "oci export failed:\n{err}");
    assert!(fs::metadata(&oci_tar).unwrap().len() > big.len() as u64);

    let (code, _, err) = run_with_state(
        KFG,
        &state,
        &[
            "build",
            "--standalone",
            "-t",
            "smoke:v2",
            "-o",
            &format!("type=docker,dest={}", docker_tar.display()),
            ctx.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "docker tar export failed:\n{err}");
    assert!(fs::metadata(&docker_tar).unwrap().len() > big.len() as u64);

    // `kfg` and `kiri-forge` share the same store; test images, du, rmi and prune.
    let (code, out, err) = run_with_state(KIRI_FORGE, &state, &["images"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("smoke:v1") && out.contains("smoke:v2"), "{out}");

    let (code, out, err) = run_with_state(KFG, &state, &["du"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Layers:"), "{out}");

    let (code, _, err) = run_with_state(KFG, &state, &["rmi", "smoke:v1"]);
    assert_eq!(code, 0, "{err}");

    let (code, _, err) = run_with_state(KFG, &state, &["prune", "-f"]);
    assert_eq!(code, 0, "{err}");
}
