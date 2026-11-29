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

#[test]
fn update_cli_help_check_origins_and_atomic_self_update() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{Arc, Mutex};

    const TEST_PGP_PUBKEY_ASC: &str = "\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsFNBGVT8QABEADy5T5Y97GCefRyXJ8U1Wqj+yq1EQdmtwU0rQdo9Przf55HVeXR
vo/0xPFDR2RnnVDh/1uiKAFjDbNe4E3TuVupIkd1rqXkRp3WolwbLCCoMeusfo2o
/vfw1JxsN2ubIICdfSdfisgts8kwRGopEeoFDzdb+ttbrHO+xqa/fWirS6u+ELo+
DEOKgwLtKLptZrOoRLJIjWm16yVc4PBh8Jmfy2SjUomVs5qQmBnh4bFWNurDrKYk
EcbkBcZ6ghkqBSF+m2V0/2BzYDvOM2VGKNJg1R69INBW8VAlfZfpkeBANkr7EnFb
hnJ63Ho/tYP4PRB6gPbuRcg2VgY+HdfyGJnBub+5RdLQXZl8KRuMc8PtLXOlLsNL
ptsRfXbc1sPS7lJnwb/ZxlhWs/w313oefL3XOqNX2vBduKK3H6InXw/omm3in8S+
jHMCBPnj1vtIvv5CPMeURuVDTD1xgt3iKxY0usICpUTlFjlkoaWfy1YkgObNWtWA
o9CuIc3QCFRTdo/BpbqvYOL/jJT/iMXGeL5Yj0rK0aR9TY+hMlH5AeWGrxS9R4Ut
rSsJQU84WAVNvnAMGEr3qQlhJ76hdQN5Pku3rLpjBPsfjTGT/R9HO6MJ2Z3W8xdj
XbuU48CE8HBG29V/1oYf5etn3kzNYBYtFOx4XtwxK4SIoi7L8hytzeUPIwARAQAB
=cSmZ
-----END PGP PUBLIC KEY BLOCK-----
";

    const MOCK_99_TGZ_B64: &str = "\
H4sIAAAAAAAC/+3SsU7DMBRAUc/+iodB7UJaJ6iKGsSXAENBDjUFu3IMQkL8O5aFMrAwwcI9y7Ou\
pefFB598M8b04NSvsUW/2dRZfJ+26+a7r973F1aJVX/gZcq7VJ5U/9PpyfrOh/W0136UazFnrZEr\
Ma8uTT4GI7eyWNTe1d40j1PNl5L3LmiRY/Ihj7J8N2H37MxgDvOPMufznsFstyu7siUdU8zxPj6Z\
of24Ccuywr35LFaPXtdTqxUAAAAAAAAAAAAAAAAA4Cef8ysKfQAoAAA=";

    const MOCK_99_SHA256: &str = "2535ef102edab4b47f2692101e0d843414561c9664331774ca195f0815f6192b";

    const MOCK_99_SUMS_ASC: &str = "\
-----BEGIN PGP SIGNATURE-----

wsFzBAABCgAdBQJlU/EAFiEEFmMwixsmdx+Zy6vTMjhBZuWetpwACgkQMjhBZuWe
tpzHVA//d0rebjeG1gBirZFJG8fWFjkmJoOtO2Oz/PcDuAH8hJhoQhyMIDaM9sMy
85vLAxs8iLTSts6x5LIycIPGX16GazB1maYY+QqaKfyNzFc2gBCXzLqPwdTd7LMp
q5MYyt2A2peTk2P+X8KyAuL4SO3SHTSy2UNntcyXP27cJqi6Err2yB2pM4ynabXg
oOfscDMxx7A1grd4i11Vb4Pck6Arm+hvcD61N3beE/YG65tlPiU8g2FItzSyqsWt
vmx/EWAGZIx2naenEZGm/9y/3LfGsW/KBAG90N4zgCiSa/Y2tQe7u+ibQgTjSw4z
E1D8vdrRKaUT+6kqqAA1YkcQyPgr/YetcNms8vHx0hQNUtbyNa0nb3nwCUrY90Ki
1H4stjt3uVWmb6dajY5mWIWWtYqtpWPaZcQXcqtB0D7h1d1rQ3ie7Gbl87tlj8vh
BlZWPBJVUKohbTELrNW4kodwxXrEgm0zYHnub9B5ffWTWKc4j/ELMpyQyqSbpR0p
NlMkSp8W6c53kMLWfFpVNnvY9lZAqR5msnXIk9/cjx3wIEfm7Lj+H2I0FF095o+D
YIibX8G7hfFwgDEaIxZ8n4pV2xENIEet5q6NIl7T9cvIPWWjoVKTCPExMQ06NSF7
HMnze/rND7kvAt1Ws4GjV1Yio/HkakcLdm3fI/JXLZIOKfLvVJE=
=v+hB
-----END PGP SIGNATURE-----
";

    let tmp = SmokeDir::new("update");

    // 1. Help text respects argv[0] (`kfg` vs `kiri-forge`).
    let (code, kfg_help, _) = run_with_state(KFG, tmp.path(), &["--help"]);
    assert_eq!(code, 0);
    assert!(kfg_help.contains("update     Check for or install a newer kfg release"), "{kfg_help}");
    let (code, kfg_upd_help, _) = run_with_state(KFG, tmp.path(), &["update", "--help"]);
    assert_eq!(code, 0);
    assert!(kfg_upd_help.contains("Usage:  kfg update [OPTIONS]"), "{kfg_upd_help}");
    let (code, kf_upd_help, _) = run_with_state(KIRI_FORGE, tmp.path(), &["help", "update"]);
    assert_eq!(code, 0);
    assert!(kf_upd_help.contains("Usage:  kiri-forge update [OPTIONS]"), "{kf_upd_help}");

    // 2. Spin up a local loopback feed + OpenPGP checksum + tarball server.
    let tgz_bytes = kiri_forge::rpc::b64::decode(MOCK_99_TGZ_B64).unwrap();
    let sums_bytes = format!("{MOCK_99_SHA256}  kiri-forge-99.0.0-test.tar.gz\n").into_bytes();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let feed_version = Arc::new(Mutex::new("99.0.0".to_owned()));
    let serve_asc = Arc::new(Mutex::new(MOCK_99_SUMS_ASC.to_owned()));
    let serve_tgz = Arc::new(Mutex::new(tgz_bytes.clone()));
    let feed_ver_srv = Arc::clone(&feed_version);
    let asc_srv = Arc::clone(&serve_asc);
    let tgz_srv = Arc::clone(&serve_tgz);
    let base_srv = base_url.clone();

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut req = [0u8; 2048];
            let n = stream.read(&mut req).unwrap_or(0);
            let head = String::from_utf8_lossy(&req[..n]);
            if head.starts_with("GET /feed.json ") {
                let ver = feed_ver_srv.lock().unwrap().clone();
                let body = serde_json::json!({
                    "version": ver,
                    "url": format!("{base_srv}/forge/99.0.0/kiri-forge-99.0.0-test.tar.gz"),
                    "sha256": MOCK_99_SHA256,
                })
                .to_string();
                let h = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(h.as_bytes());
            } else if head.starts_with("GET /forge/99.0.0/SHA256SUMS.asc ") {
                let body = asc_srv.lock().unwrap().clone();
                let h = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(h.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            } else if head.starts_with("GET /forge/99.0.0/SHA256SUMS ") {
                let h = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    sums_bytes.len()
                );
                let _ = stream.write_all(h.as_bytes());
                let _ = stream.write_all(&sums_bytes);
            } else if head.starts_with("GET /forge/99.0.0/kiri-forge-99.0.0-test.tar.gz ") {
                let body = tgz_srv.lock().unwrap().clone();
                let h = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(h.as_bytes());
                let _ = stream.write_all(&body);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            let _ = stream.flush();
        }
    });

    let feed_url = format!("{base_url}/feed.json");
    let cur_ver = env!("CARGO_PKG_VERSION");

    // 3. Plain HTTP loopback feed MUST be refused unless KIRI_FORGE_INSECURE_TEST_FEED=1.
    let out = Command::new(KFG)
        .env("KIRI_FORGE_FEED_URL", &feed_url)
        .env_remove("KIRI_FORGE_INSECURE_TEST_FEED")
        .args(["update", "--check"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "expected plain HTTP refusal without test flag");

    let run_test_feed = |bin: &Path, args: &[&str]| -> (i32, String, String) {
        let out = Command::new(bin)
            .env("KIRI_FORGE_FEED_URL", &feed_url)
            .env("KIRI_FORGE_INSECURE_TEST_FEED", "1")
            .env("KIRI_FORGE_TEST_PGP_KEY", TEST_PGP_PUBKEY_ASC)
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // 4. Homebrew Cellar installation: `--check` works, `update` refuses to clobber Cellar.
    let cellar_bin_dir = tmp.path().join("opt/homebrew/Cellar/kiri-forge/0.1.0/bin");
    let brew_link_dir = tmp.path().join("opt/homebrew/bin");
    fs::create_dir_all(&cellar_bin_dir).unwrap();
    fs::create_dir_all(&brew_link_dir).unwrap();
    let cellar_exe = cellar_bin_dir.join("kiri-forge");
    fs::copy(KIRI_FORGE, &cellar_exe).unwrap();
    let brew_kfg = brew_link_dir.join("kfg");
    std::os::unix::fs::symlink(&cellar_exe, &brew_kfg).unwrap();

    let (code, stdout, stderr) = run_test_feed(&brew_kfg, &["update", "--check", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let j: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(j["install_kind"], "homebrew");
    assert_eq!(j["update_available"], true);
    assert_eq!(j["upgrade_command"], "brew upgrade kiri-forge");

    let (code, _stdout, stderr) = run_test_feed(&brew_kfg, &["update"]);
    assert_eq!(code, 1, "Homebrew update should exit 1 when an update requires brew");
    assert!(stderr.contains("brew upgrade kiri-forge"), "{stderr}");

    // When already up to date, Homebrew `kfg update` exits 0 cleanly.
    *feed_version.lock().unwrap() = cur_ver.to_owned();
    let (code, stdout, stderr) = run_test_feed(&brew_kfg, &["update"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("already up to date"), "{stdout}");

    // 5. Kiri-managed `.app` installation: refuses to overwrite inside `Kiri.app`.
    *feed_version.lock().unwrap() = "99.0.0".to_owned();
    let app_res = tmp.path().join("Kiri.app/Contents/Resources");
    fs::create_dir_all(&app_res).unwrap();
    let app_exe = app_res.join("kiri-forge");
    fs::copy(KIRI_FORGE, &app_exe).unwrap();
    let (code, _stdout, stderr) = run_test_feed(&app_exe, &["update"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("kiri builder update"), "{stderr}");

    // 6. Standalone installation in tempdir (`kfg -> kiri-forge`).
    let standalone_dir = tmp.path().join("standalone-bin");
    fs::create_dir_all(&standalone_dir).unwrap();
    let standalone_exe = standalone_dir.join("kiri-forge");
    fs::copy(KIRI_FORGE, &standalone_exe).unwrap();
    let standalone_kfg = standalone_dir.join("kfg");
    std::os::unix::fs::symlink("kiri-forge", &standalone_kfg).unwrap();

    // 6a. `--check` reports update without modifying binary.
    let (code, stdout, stderr) = run_test_feed(&standalone_kfg, &["update", "--check"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains(&format!("kfg 99.0.0 is available (current: {cur_ver}). Run 'kfg update' to install it.")),
        "{stdout}"
    );

    // 6b. Older feed version (`0.0.1`) is treated as up-to-date (never downgrades).
    *feed_version.lock().unwrap() = "0.0.1".to_owned();
    let (code, stdout, stderr) = run_test_feed(&standalone_kfg, &["update"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains(&format!("kfg {cur_ver} is already up to date.")), "{stdout}");

    // 6c. Non-writable directory gives crisp `sudo kfg update` guidance before downloading.
    *feed_version.lock().unwrap() = "99.0.0".to_owned();
    // SAFETY: `geteuid` is a thread-safe read-only POSIX syscall.
    if unsafe { libc::geteuid() } != 0 {
        fs::set_permissions(&standalone_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let (code, _stdout, stderr) = run_test_feed(&standalone_kfg, &["update"]);
        fs::set_permissions(&standalone_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code, 1);
        assert!(stderr.contains("run: sudo kfg update"), "{stderr}");
    }

    // 6d. Tampered SHA256SUMS.asc must be rejected before touching the installed binary.
    *serve_asc.lock().unwrap() = MOCK_99_SUMS_ASC.replace("wsFzBAAB", "wsFzBAAC");
    let (code, _stdout, stderr) = run_test_feed(&standalone_kfg, &["update"]);
    *serve_asc.lock().unwrap() = MOCK_99_SUMS_ASC.to_owned();
    assert_eq!(code, 1);
    assert!(stderr.contains("OpenPGP") || stderr.contains("SHA256SUMS.asc"), "{stderr}");

    // 6e. Corrupted archive (wrong SHA-256) must be rejected and leave zero temp files behind.
    *serve_tgz.lock().unwrap() = b"corrupted-tgz-payload".to_vec();
    let (code, _stdout, stderr) = run_test_feed(&standalone_kfg, &["update"]);
    *serve_tgz.lock().unwrap() = tgz_bytes;
    assert_eq!(code, 1);
    assert!(stderr.contains("SHA-256 mismatch"), "{stderr}");
    let mut names: Vec<_> = fs::read_dir(&standalone_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["kfg".to_owned(), "kiri-forge".to_owned()]);

    // 6f. macOS Developer ID signature check rejects unsigned and non-Developer-ID binaries.
    #[cfg(target_os = "macos")]
    {
        let unsigned_script = tmp.path().join("unsigned-kiri-forge");
        fs::write(&unsigned_script, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&unsigned_script, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(kiri_forge::update::verify_macos_codesign(&unsigned_script, &standalone_exe).is_err());
        assert!(kiri_forge::update::verify_macos_codesign(Path::new("/bin/ls"), &standalone_exe).is_err());
    }

    // 6g. Full verified standalone self-update replaces `kiri-forge` atomically.
    let (code, stdout, stderr) = run_test_feed(&standalone_kfg, &["update"]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout, format!("Updated kfg {cur_ver} -> 99.0.0.\n"));

    let ver_out = Command::new(&standalone_kfg)
        .args(["version", "--json"])
        .output()
        .unwrap();
    assert!(ver_out.status.success());
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver_json["version"], "99.0.0");
}
