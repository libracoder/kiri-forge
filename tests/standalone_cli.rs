//! Integration tests invoking the compiled `kiri-forge` standalone CLI binary.

mod support;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use kiri_forge::ports::{Digest, Platform};
use kiri_forge::rpc::PROTOCOL_VERSION;
use support::TempDir;
use support::oci::{TestImage, write_layout};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kiri-forge")
}

fn short_sock(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let root = if Path::new("/private/tmp").is_dir() {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    root.join(format!(
        "kf-cli-{tag}-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn unpack_tar_map(tar_bytes: &[u8]) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    for entry in tar::Archive::new(tar_bytes).entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry
            .path()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches("./")
            .to_owned();
        let mut body = Vec::new();
        if entry.header().entry_type().is_file() {
            entry.read_to_end(&mut body).unwrap();
        }
        out.insert(path, body);
    }
    out
}

fn docker_save_tar(os: &str, architecture: &str) -> Vec<u8> {
    let mut layer = tar::Builder::new(Vec::new());
    let payload = b"daemon base\n";
    let mut h = tar::Header::new_ustar();
    h.set_mode(0o644);
    h.set_size(payload.len() as u64);
    h.set_mtime(1_700_000_000);
    h.set_cksum();
    layer.append_data(&mut h, "base.txt", payload.as_slice()).unwrap();
    let layer = layer.into_inner().unwrap();
    let diff_id = Digest::of(&layer);
    let config = serde_json::to_vec(&json!({
        "os": os,
        "architecture": architecture,
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [diff_id.as_str()]},
    }))
    .unwrap();
    let manifest = serde_json::to_vec(&json!([{
        "Config": "config.json",
        "RepoTags": ["daemonbase:1"],
        "Layers": ["layer.tar"],
    }]))
    .unwrap();
    let mut out = tar::Builder::new(Vec::new());
    for (path, data) in [("config.json", config), ("layer.tar", layer), ("manifest.json", manifest)] {
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        out.append_data(&mut h, path, data.as_slice()).unwrap();
    }
    out.into_inner().unwrap()
}

fn read_engine_request(reader: &mut BufReader<std::os::unix::net::UnixStream>) -> (String, String, Vec<u8>) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut content_len = 0usize;
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    (method, path, body)
}

fn write_engine_response(stream: &mut std::os::unix::net::UnixStream, status: &str, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
}

#[test]
fn cli_version_and_help_commands() {
    for flag in ["--version", "-V", "version"] {
        let out = Command::new(bin()).arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.starts_with("kiri-forge 0.1.4 (") && text.trim_end().ends_with(')'),
            "unexpected version output: {text:?}"
        );
    }

    let out = Command::new(bin())
        .args(["version", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["name"], "kiri-forge");
    assert_eq!(v["version"], "0.1.4");
    assert_eq!(v["protocol"], PROTOCOL_VERSION);
    assert!(!v["os"].as_str().unwrap().is_empty());
    assert!(!v["arch"].as_str().unwrap().is_empty());

    for help in [&["--help"][..], &["build", "--help"], &["worker", "--help"]] {
        let out = Command::new(bin()).args(help).output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("Usage:"));
    }
}

#[test]
fn cli_standalone_builds_docker_tar_and_oci_tar_respecting_dockerignore() {
    let dir = TempDir::new("standalone-cli");
    let ctx = dir.path().join("ctx");
    let state = dir.path().join("forge-state");
    fs::create_dir_all(ctx.join("src/nested")).unwrap();
    fs::create_dir_all(ctx.join("node_modules/pkg")).unwrap();

    fs::write(
        ctx.join(".dockerignore"),
        "node_modules\n**/*.secret\n!src/keep.secret\n",
    )
    .unwrap();
    fs::write(ctx.join("src/main.txt"), b"hello standalone forge\n").unwrap();
    fs::write(ctx.join("src/nested/config.json"), br#"{"ok":true}"#).unwrap();
    fs::write(ctx.join("src/drop.secret"), b"never-in-layer").unwrap();
    fs::write(ctx.join("src/keep.secret"), b"explicitly-kept").unwrap();
    fs::write(ctx.join("node_modules/pkg/index.js"), b"ignored").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM scratch
ARG APP_ENV=production
ENV APP_ENV=${APP_ENV}
LABEL org.opencontainers.image.title=\"demo-app\"
WORKDIR /srv/app
COPY src/ ./src/
CMD [\"/srv/app/run\"]
",
    )
    .unwrap();

    // 1. Export Docker `type=tar` archive.
    let docker_tar = dir.path().join("out-docker.tar");
    let iid_file = dir.path().join("docker.iid");
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .args([
            "build",
            "--standalone",
            "-t",
            "demo-app:v1",
            "--build-arg",
            "APP_ENV=staging",
            "--label",
            "team=core",
            "--iidfile",
            iid_file.to_str().unwrap(),
            "-o",
            &format!("type=tar,dest={}", docker_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "docker tar build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let iid = fs::read_to_string(&iid_file).unwrap();
    let archive = unpack_tar_map(&fs::read(&docker_tar).unwrap());
    let manifest: Value = serde_json::from_slice(&archive["manifest.json"]).unwrap();
    assert_eq!(manifest[0]["Config"], "config.json");
    assert_eq!(manifest[0]["RepoTags"], json!(["demo-app:v1"]));

    let cfg_bytes = &archive["config.json"];
    assert_eq!(Digest::of(cfg_bytes).as_str(), iid.trim());
    let cfg: Value = serde_json::from_slice(cfg_bytes).unwrap();
    assert_eq!(cfg["config"]["Labels"]["team"], "core");
    assert_eq!(
        cfg["config"]["Labels"]["org.opencontainers.image.title"],
        "demo-app"
    );
    assert!(
        cfg["config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "APP_ENV=staging")
    );

    let diff_ids: Vec<String> = cfg["rootfs"]["diff_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let manifest_layers: Vec<String> = manifest[0]["Layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(diff_ids.len(), manifest_layers.len());
    for (layer_rel, want_diff) in manifest_layers.iter().zip(&diff_ids) {
        let layer_bytes = &archive[layer_rel];
        assert_eq!(Digest::of(layer_bytes).as_str(), want_diff);
    }

    // Check the COPY layer's files & `.dockerignore` filtering.
    let copy_entries = unpack_tar_map(&archive[manifest_layers.last().unwrap()]);
    assert_eq!(
        copy_entries.get("srv/app/src/main.txt").map(Vec::as_slice),
        Some(&b"hello standalone forge\n"[..])
    );
    assert_eq!(
        copy_entries
            .get("srv/app/src/nested/config.json")
            .map(Vec::as_slice),
        Some(&br#"{"ok":true}"#[..])
    );
    assert_eq!(
        copy_entries
            .get("srv/app/src/keep.secret")
            .map(Vec::as_slice),
        Some(&b"explicitly-kept"[..])
    );
    assert!(!copy_entries.contains_key("srv/app/src/drop.secret"));
    assert!(
        !copy_entries.keys().any(|k| k.contains("node_modules")),
        "node_modules must be excluded by .dockerignore"
    );

    // 2. Export OCI Image Layout `type=oci` archive (also testing `-q`).
    let oci_tar = dir.path().join("out-oci.tar");
    let out2 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .args([
            "build",
            "--standalone",
            "-q",
            "-t",
            "demo-app:oci",
            "--build-arg",
            "APP_ENV=staging",
            "--label",
            "team=core",
            "-o",
            &format!("type=oci,dest={}", oci_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "oci tar build failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), iid.trim());

    let oci_map = unpack_tar_map(&fs::read(&oci_tar).unwrap());
    let layout: Value = serde_json::from_slice(&oci_map["oci-layout"]).unwrap();
    assert_eq!(layout["imageLayoutVersion"], "1.0.0");

    let index: Value = serde_json::from_slice(&oci_map["index.json"]).unwrap();
    let m_desc = &index["manifests"][0];
    assert_eq!(
        m_desc["annotations"]["org.opencontainers.image.ref.name"],
        "demo-app:oci"
    );
    let m_digest = Digest::parse(m_desc["digest"].as_str().unwrap()).unwrap();
    let m_blob = &oci_map[&format!("blobs/sha256/{}", m_digest.hex())];
    assert_eq!(Digest::of(m_blob), m_digest);

    let oci_manifest: Value = serde_json::from_slice(m_blob).unwrap();
    let c_digest = Digest::parse(oci_manifest["config"]["digest"].as_str().unwrap()).unwrap();
    assert_eq!(c_digest.as_str(), iid.trim());
    let c_blob = &oci_map[&format!("blobs/sha256/{}", c_digest.hex())];
    assert_eq!(Digest::of(c_blob), c_digest);
    let oci_cfg: Value = serde_json::from_slice(c_blob).unwrap();
    assert_eq!(oci_cfg["rootfs"]["diff_ids"], cfg["rootfs"]["diff_ids"]);

    for (idx, l_desc) in oci_manifest["layers"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let l_digest = Digest::parse(l_desc["digest"].as_str().unwrap()).unwrap();
        assert_eq!(l_digest.as_str(), diff_ids[idx]);
        let l_blob = &oci_map[&format!("blobs/sha256/{}", l_digest.hex())];
        assert_eq!(Digest::of(l_blob), l_digest);
    }
}

#[test]
fn cli_builds_from_local_oci_dir_without_daemon() {
    let dir = TempDir::new("oci-dir-copy");
    let oci_dir = dir.path().join("oci-layout");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    let base_layer = {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o755);
        h.set_size(0);
        b.append_data(&mut h, "data/", &[][..]).unwrap();
        let mut h = tar::Header::new_ustar();
        let seed = b"seed-line\n";
        h.set_size(seed.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, "data/seed.txt", &seed[..]).unwrap();
        b.into_inner().unwrap()
    };
    write_layout(
        &oci_dir,
        &[TestImage {
            name: "localbase:1".into(),
            platform: Platform {
                os: "linux".into(),
                architecture: arch.into(),
                variant: if arch == "arm64" {
                    "v8".into()
                } else {
                    String::new()
                },
            },
            layers: vec![base_layer],
            gzip: true,
            env: vec!["PATH=/usr/bin:/bin".into()],
            on_build: Vec::new(),
        }],
        None,
    );

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("extra.txt"), b"added-layer\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM localbase:1
WORKDIR /data
COPY extra.txt ./out.txt
",
    )
    .unwrap();

    let out_tar = dir.path().join("built.tar");
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", "unix:///nonexistent")
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-o",
            &format!("type=tar,dest={}", out_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "local OCI COPY build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let archive = unpack_tar_map(&fs::read(&out_tar).unwrap());
    let manifest: Value = serde_json::from_slice(&archive["manifest.json"]).unwrap();
    let last_layer = manifest[0]["Layers"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .as_str()
        .unwrap();
    let step_entries = unpack_tar_map(&archive[last_layer]);
    assert_eq!(
        step_entries.get("data/out.txt").map(Vec::as_slice),
        Some(&b"added-layer\n"[..])
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn non_linux_refuses_standalone_run_without_ever_spawning_host_process() {
    use std::sync::Arc;
    use kiri_forge::ports::{Error, Network, StepRequest, StepRunner};
    use kiri_forge::standalone::{LocalStore, StandaloneStepRunner};

    let dir = TempDir::new("refuse-host-run");
    let canary = dir.path().join("MUST_NEVER_EXIST_ON_HOST");

    // 1. Direct `StandaloneStepRunner` API check: returns `Error::Refused` immediately.
    let store = Arc::new(LocalStore::open(&dir.path().join("store")).unwrap());
    let runner = StandaloneStepRunner::new(
        dir.path().join("work"),
        Arc::clone(&store),
        None,
        Platform {
            os: "linux".into(),
            architecture: "arm64".into(),
            variant: "v8".into(),
        },
    );
    let err = runner
        .run(
            StepRequest {
                root_layers: Vec::new(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    format!("touch {}", canary.display()),
                ],
                env: vec!["PATH=/usr/bin:/bin".into()],
                user: String::new(),
                workdir: "/".into(),
                network: Network::Default,
                mounts: Vec::new(),
                hostname: String::new(),
                ulimits: Vec::new(),
                cancel: Default::default(),
                insecure: false,
            },
            &mut |_, _| {},
        )
        .unwrap_err();
    assert!(
        matches!(&err, Error::Refused(msg) if msg.contains("requires Linux namespaces")),
        "expected Error::Refused, got {err:?}"
    );
    assert!(
        !canary.exists(),
        "CRITICAL: host command must NEVER be executed on non-Linux!"
    );

    // 2. End-to-end CLI check (`kiri-forge build --standalone` with no engine socket).
    let oci_dir = dir.path().join("oci-layout");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    let base_layer = {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o755);
        h.set_size(0);
        b.append_data(&mut h, "bin/", &[][..]).unwrap();
        b.into_inner().unwrap()
    };
    write_layout(
        &oci_dir,
        &[TestImage {
            name: "localbase:1".into(),
            platform: Platform {
                os: "linux".into(),
                architecture: arch.into(),
                variant: if arch == "arm64" {
                    "v8".into()
                } else {
                    String::new()
                },
            },
            layers: vec![base_layer],
            gzip: true,
            env: vec!["PATH=/usr/bin:/bin".into()],
            on_build: Vec::new(),
        }],
        None,
    );

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        format!(
            "FROM localbase:1\nRUN /bin/sh -c 'touch {}'\n",
            canary.display()
        ),
    )
    .unwrap();

    let out_tar = dir.path().join("built.tar");
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", "unix:///nonexistent")
        .env("KIRI_SOCKET", "/nonexistent")
        .args([
            "build",
            "--standalone",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-o",
            &format!("type=tar,dest={}", out_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "standalone RUN without Linux namespaces must fail cleanly"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("requires Linux namespaces"),
        "expected clear refusal message, got:\n{stderr}"
    );
    assert!(
        !canary.exists(),
        "CRITICAL: host command must NEVER be executed on non-Linux!"
    );
}

/// Without Linux namespaces, `RUN` steps go to a container engine, which is
/// given no agent: a step asking for `--mount=type=ssh` with `--ssh` set is
/// refused before anything runs, in one plain sentence, rather than started
/// with `SSH_AUTH_SOCK` naming a socket that is not there.
#[cfg(target_os = "macos")]
#[test]
fn macos_refuses_ssh_mount_up_front_when_steps_go_to_an_engine() {
    let dir = TempDir::new("refuse-ssh-engine");
    let oci_dir = dir.path().join("oci-layout");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    write_layout(
        &oci_dir,
        &[TestImage {
            name: "localbase:1".into(),
            platform: Platform {
                os: "linux".into(),
                architecture: arch.into(),
                variant: if arch == "arm64" { "v8".into() } else { String::new() },
            },
            layers: Vec::new(),
            gzip: true,
            env: vec!["PATH=/usr/bin:/bin".into()],
            on_build: Vec::new(),
        }],
        None,
    );
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM localbase:1\nRUN --mount=type=ssh true\n").unwrap();
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let agent = short_sock("agent");
    let _remove = RemoveOnDrop(agent.clone());
    let _listener = UnixListener::bind(&agent).unwrap();

    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", "unix:///nonexistent")
        .env("KIRI_SOCKET", "/nonexistent")
        .env("SSH_AUTH_SOCK", &agent)
        .args([
            "build",
            "--standalone",
            "--progress",
            "plain",
            "--ssh",
            "default",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-o",
            &format!("type=tar,dest={}", dir.path().join("built.tar").display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("ERROR: failed to build: SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS"),
        "expected the plain refusal, got:\n{stderr}"
    );
    assert!(!stderr.contains("1/2] RUN") && !stderr.contains("requires Linux namespaces"), "the step must not start:\n{stderr}");
}

/// On Apple silicon, `RUN` steps go to the engine's Linux VM, which runs
/// linux/amd64 programs (Rosetta or QEMU, as `docker run --platform` does),
/// so a build for amd64 is not refused before it starts. Without the engine
/// fallback the steps cannot run at all, and nothing extra is claimed.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn apple_silicon_engine_steps_run_linux_amd64() {
    use std::sync::Arc;
    use kiri_forge::ports::StepRunner;
    use kiri_forge::standalone::{LocalStore, StandaloneStepRunner};

    let dir = TempDir::new("engine-platforms");
    let store = Arc::new(LocalStore::open(&dir.path().join("store")).unwrap());
    let host = Platform { os: "linux".into(), architecture: "arm64".into(), variant: "v8".into() };
    let amd64 = Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() };
    let runner = StandaloneStepRunner::new(dir.path().join("work"), Arc::clone(&store), None, host.clone());
    assert_eq!(runner.platforms(), Vec::<Platform>::new());
    let runner = runner.with_macos_engine_fallback(true);
    assert_eq!(runner.platforms(), vec![amd64]);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_overlay_upper_tar_extraction_preserves_whiteouts_opaque_hardlinks_and_symlinks() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use kiri_forge::ports::{LayerStore, Removals, WritableFolder};
    use kiri_forge::standalone::LocalStore;

    let dir = TempDir::new("linux-ovl-upper");
    let store = LocalStore::open(&dir.path().join("store")).unwrap();
    let upper = dir.path().join("upper");
    fs::create_dir_all(upper.join("etc/apk")).unwrap();
    fs::create_dir_all(upper.join("usr/bin")).unwrap();

    // Mark `etc/apk` opaque via `user.overlay.opaque = "y"`.
    let apk_c = CString::new(upper.join("etc/apk").as_os_str().as_bytes()).unwrap();
    unsafe {
        libc::lsetxattr(
            apk_c.as_ptr(),
            c"user.overlay.opaque".as_ptr(),
            b"y".as_ptr().cast(),
            1,
            0,
        );
    }
    fs::write(upper.join("etc/apk/world"), b"ca-certificates\n").unwrap();

    // Mark `etc/old.conf` as an xattr whiteout (`user.overlay.whiteout`).
    let old_p = upper.join("etc/old.conf");
    fs::write(&old_p, b"").unwrap();
    let old_c = CString::new(old_p.as_os_str().as_bytes()).unwrap();
    unsafe {
        libc::lsetxattr(
            old_c.as_ptr(),
            c"user.overlay.whiteout".as_ptr(),
            b"".as_ptr().cast(),
            0,
            0,
        );
    }

    // Hardlinked pair + symlink in `usr/bin`.
    let bin_a = upper.join("usr/bin/app");
    let bin_b = upper.join("usr/bin/app-hardlink");
    fs::write(&bin_a, b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&bin_a, fs::Permissions::from_mode(0o755)).unwrap();
    fs::hard_link(&bin_a, &bin_b).unwrap();
    std::os::unix::fs::symlink("app", upper.join("usr/bin/app-link")).unwrap();

    let nl = store
        .take_step_layer(
            WritableFolder {
                path: upper,
                removals: Removals::Overlay,
            },
            &[],
        )
        .unwrap();

    let mut tar_bytes = Vec::new();
    store.read_layer(&nl.id, &mut tar_bytes).unwrap();
    let entries: Vec<(String, tar::EntryType)> = tar::Archive::new(tar_bytes.as_slice())
        .entries()
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.path().unwrap().to_string_lossy().into_owned(),
                e.header().entry_type(),
            )
        })
        .collect();

    assert!(entries.contains(&("etc/apk/.wh..wh..opq".into(), tar::EntryType::Regular)));
    assert!(entries.contains(&("etc/.wh.old.conf".into(), tar::EntryType::Regular)));
    assert!(entries.contains(&("usr/bin/app".into(), tar::EntryType::Regular)));
    assert!(entries.contains(&("usr/bin/app-hardlink".into(), tar::EntryType::Link)));
    assert!(entries.contains(&("usr/bin/app-link".into(), tar::EntryType::Symlink)));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_take_step_layer_mode_ephemeral_and_pipelined_fast_path() {
    use kiri_forge::ports::{LayerStore, Removals, StepLayerMode, WritableFolder};
    use kiri_forge::standalone::LocalStore;

    let dir = TempDir::new("linux-step-mode-fastpath");
    let store_root = dir.path().join("store");
    let real_d = {
        let store = LocalStore::open(&store_root).unwrap();

        // 1. Ephemeral staged upper -> O(1) rename into `unpacked/eph-*` without writing `.tar`.
        let staged_eph = store_root.join("tmp/staged-eph");
        let unpacked_root = store_root.join("unpacked");
        fs::create_dir_all(staged_eph.join("opt/tool")).unwrap();
        fs::write(staged_eph.join("opt/tool/bin"), b"ephemeral-binary\n").unwrap();
        let out_eph = dir.path().join("out-eph");
        fs::create_dir_all(&out_eph).unwrap();
        fs::write(
            out_eph.join(".staged_upper.json"),
            json!({
                "upper": staged_eph.to_string_lossy(),
                "unpacked_root": unpacked_root.to_string_lossy(),
            })
            .to_string(),
        )
        .unwrap();

        let eph_nl = store
            .take_step_layer_mode(
                WritableFolder {
                    path: out_eph,
                    removals: Removals::Overlay,
                },
                &[],
                StepLayerMode::Ephemeral,
            )
            .unwrap();
        assert!(
            store.layers_list().is_empty(),
            "Ephemeral mode must NOT write layer tar to layers.index"
        );
        let synth_dig = store.diff_id(&eph_nl.id).unwrap();
        assert!(store.find_layer(&synth_dig).unwrap().is_none());
        let eph_dir = unpacked_root.join(format!("eph-{}", synth_dig.hex()));
        assert_eq!(
            fs::read(eph_dir.join("opt/tool/bin")).unwrap(),
            b"ephemeral-binary\n"
        );
        // Lazy `read_layer` fallback works on demand if tree_view ever needs it.
        let mut tar_out = Vec::new();
        store.read_layer(&eph_nl.id, &mut tar_out).unwrap();
        assert!(!tar_out.is_empty());

        // 2. Pipelined staged upper -> immediate return + background tar commit + drop promotion.
        let staged_pipe = store_root.join("tmp/staged-pipe");
        fs::create_dir_all(staged_pipe.join("etc")).unwrap();
        fs::write(staged_pipe.join("etc/piped.conf"), b"fast=1\n").unwrap();
        let out_pipe = dir.path().join("out-pipe");
        fs::create_dir_all(&out_pipe).unwrap();
        fs::write(
            out_pipe.join(".staged_upper.json"),
            json!({
                "upper": staged_pipe.to_string_lossy(),
                "unpacked_root": unpacked_root.to_string_lossy(),
            })
            .to_string(),
        )
        .unwrap();

        let pipe_nl = store
            .take_step_layer_mode(
                WritableFolder {
                    path: out_pipe,
                    removals: Removals::Overlay,
                },
                &[],
                StepLayerMode::Pipelined,
            )
            .unwrap();
        let d = store.diff_id(&pipe_nl.id).unwrap();
        assert!(store.layers_list().contains(&d));
        assert!(store_root.join("layers").join(format!("{}.tar", d.hex())).is_file());
        (d, eph_dir)
    };

    let (real_d, eph_dir) = real_d;
    assert!(
        !eph_dir.exists(),
        "Drop must remove Ephemeral unpacked directory"
    );
    assert!(
        store_root
            .join("unpacked")
            .join(real_d.hex())
            .join("etc/piped.conf")
            .is_file(),
        "Drop must promote completed Pipelined upperdir into unpacked/<hex>"
    );
    assert!(
        store_root
            .join("unpacked")
            .join(format!("{}.done", real_d.hex()))
            .is_file()
    );
}

#[test]
fn cli_talks_to_kiri_daemon_and_falls_back_to_dockerd_load_on_404() {
    let dir = TempDir::new("daemon-modes");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("hello.txt"), b"via-daemon").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "FROM scratch\nCOPY hello.txt /hello.txt\n",
    )
    .unwrap();

    // Case A: Native Kiri socket answering `POST /kiri/build`.
    let kiri_sock = short_sock("kiri");
    let _ = fs::remove_file(&kiri_sock);
    let listener = UnixListener::bind(&kiri_sock).unwrap();
    let want_id = format!("sha256:{}", "7".repeat(64));
    let want_id_srv = want_id.clone();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut req_line = String::new();
        r.read_line(&mut req_line).unwrap();
        assert!(req_line.starts_with("POST /kiri/build "));
        let mut len = 0usize;
        loop {
            let mut h = String::new();
            r.read_line(&mut h).unwrap();
            if h == "\r\n" || h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                len = v.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["builder"], "forge");
        let lines = format!(
            "{}\n{}\n",
            json!({"stream": "#1 [1/1] COPY hello.txt /hello.txt\n"}),
            json!({"aux": {"ID": want_id_srv}}),
        );
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{lines}",
            lines.len()
        )
        .unwrap();
    });

    let out = Command::new(bin())
        .env("DOCKER_HOST", format!("unix://{}", kiri_sock.display()))
        .args(["build", "-q", "-t", "kiri-native:1", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    srv.join().unwrap();
    let _ = fs::remove_file(&kiri_sock);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want_id);

    // Case B: Plain `dockerd` socket returning 404 on `/kiri/build`, then receiving `POST /images/load`.
    let docker_sock = short_sock("dockerd");
    let _ = fs::remove_file(&docker_sock);
    let listener = UnixListener::bind(&docker_sock).unwrap();
    let srv_docker = std::thread::spawn(move || -> Vec<u8> {
        // 1st connection: `POST /kiri/build` -> 404 Not Found.
        // Drain the request body before closing so Linux af_unix does not turn
        // unread request bytes into ECONNRESET on the client's 404 read.
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            if len > 0 {
                let mut req_body = vec![0u8; len];
                let _ = r.read_exact(&mut req_body);
            }
            s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 29\r\n\r\n{\"message\":\"page not found\"}\n")
                .unwrap();
            let _ = s.flush();
        }
        // 2nd connection: `POST /images/load?quiet=1` -> capture loaded image tar!
        let (mut s, _) = listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut first = String::new();
        r.read_line(&mut first).unwrap();
        assert!(first.starts_with("POST /images/load"), "{first:?}");
        let mut len = 0usize;
        loop {
            let mut h = String::new();
            r.read_line(&mut h).unwrap();
            if h == "\r\n" || h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                len = v.trim().parse().unwrap();
            }
        }
        let mut tar_body = vec![0u8; len];
        r.read_exact(&mut tar_body).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"stream\":\"Loaded\"}\n")
            .unwrap();
        tar_body
    });

    let out2 = Command::new(bin())
        .env("DOCKER_HOST", format!("unix://{}", docker_sock.display()))
        .env("KIRI_FORGE_STATE", dir.path().join("state2"))
        .args(["build", "-q", "-t", "dockerd-app:1", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    let loaded_tar = srv_docker.join().unwrap();
    let _ = fs::remove_file(&docker_sock);
    assert!(
        out2.status.success(),
        "dockerd fallback failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let loaded_map = unpack_tar_map(&loaded_tar);
    let loaded_manifest: Value = serde_json::from_slice(&loaded_map["manifest.json"]).unwrap();
    assert_eq!(loaded_manifest[0]["RepoTags"], json!(["dockerd-app:1"]));
}

#[test]
fn standalone_load_fails_when_no_engine_answers_and_loads_when_one_does() {
    // A live system socket would be found whatever the test sets, so the
    // "no engine" cases can only be checked on a machine without one.
    let system_engine = ["/run/kiri/docker.sock", "/var/run/docker.sock", "/run/docker.sock"]
        .iter()
        .any(|p| std::os::unix::net::UnixStream::connect(p).is_ok());

    let dir = TempDir::new("load-no-engine");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("hello.txt"), b"hi").unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nCOPY hello.txt /hello.txt\n").unwrap();
    let home = dir.path().join("home");
    let dead_sock = short_sock("dead");
    let meta = home.join(".docker/contexts/meta/a");
    fs::create_dir_all(&meta).unwrap();
    fs::write(
        meta.join("meta.json"),
        serde_json::to_vec(&json!({
            "Name": "nowhere",
            "Endpoints": {"docker": {"Host": format!("unix://{}", dead_sock.display())}}
        }))
        .unwrap(),
    )
    .unwrap();
    let build = |docker_host: Option<&str>, context: Option<&str>| {
        let mut cmd = Command::new(bin());
        cmd.env("HOME", &home)
            .env("KIRI_FORGE_STATE", dir.path().join("state"))
            .env_remove("DOCKER_HOST")
            .env_remove("KIRI_SOCKET")
            .env_remove("DOCKER_CONFIG")
            .env_remove("DOCKER_CONTEXT")
            .args(["build", "--standalone", "-t", "load-app:1", "--load", ctx.to_str().unwrap()]);
        if let Some(h) = docker_host {
            cmd.env("DOCKER_HOST", h);
        }
        if let Some(c) = context {
            cmd.env("DOCKER_CONTEXT", c);
        }
        cmd.output().unwrap()
    };

    if !system_engine {
        for (docker_host, context) in [(None, None), (Some("tcp://127.0.0.1:1"), None), (None, Some("nowhere"))] {
            let out = build(docker_host, context);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "--load with no engine ({docker_host:?}, {context:?}) exited 0: {stderr}");
            assert!(
                stderr.contains("load-app:1 was built but not loaded") && stderr.contains("/var/run/docker.sock"),
                "{stderr}"
            );
            if let Some(h) = docker_host {
                assert!(stderr.contains(&format!("DOCKER_HOST={h} (not a Unix socket)")), "{stderr}");
            }
            if context.is_some() {
                assert!(stderr.contains(&format!("{} (docker context)", dead_sock.display())), "{stderr}");
            }
        }
    }

    let missing_sock = short_sock("missing");
    let missing = format!("unix://{}", missing_sock.display());
    let out = build(Some(&missing), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("load-app:1 was built but not loaded into the engine at"), "{stderr}");
    assert!(stderr.contains(&missing_sock.display().to_string()), "{stderr}");

    // An engine that answers still gets the image.
    let engine_sock = short_sock("engine");
    let listener = UnixListener::bind(&engine_sock).unwrap();
    let srv = std::thread::spawn(move || {
        let (mut ping, _) = listener.accept().unwrap();
        let mut ping_reader = BufReader::new(ping.try_clone().unwrap());
        let (ping_method, ping_path, _) = read_engine_request(&mut ping_reader);
        assert_eq!((ping_method.as_str(), ping_path.as_str()), ("GET", "/_ping"));
        write_engine_response(&mut ping, "200 OK", b"OK");

        let (mut s, _) = listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let (method, path, body) = read_engine_request(&mut r);
        write_engine_response(&mut s, "200 OK", b"{\"stream\":\"Loaded\"}\n");
        (format!("{method} {path}"), body)
    });
    let out = build(Some(&format!("unix://{}", engine_sock.display())), None);
    let (first, body) = srv.join().unwrap();
    let _ = fs::remove_file(&engine_sock);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(first.starts_with("POST /images/load"), "{first:?}");
    let manifest: Value = serde_json::from_slice(&unpack_tar_map(&body)["manifest.json"]).unwrap();
    assert_eq!(manifest[0]["RepoTags"], json!(["load-app:1"]));
}

#[test]
fn standalone_load_resolves_a_daemon_base_image_for_the_requested_platform() {
    let dir = TempDir::new("load-daemon-base");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("hello.txt"), b"hello\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "FROM docker.io/library/daemonbase:1\nCOPY hello.txt /hello.txt\n",
    )
    .unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let engine_sock = short_sock("daemon-base");
    let listener = UnixListener::bind(&engine_sock).unwrap();
    let image_tar = docker_save_tar("linux", "amd64");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (method, path, body) = read_engine_request(&mut reader);
            tx.send((method.clone(), path.clone(), body)).unwrap();
            if method == "GET" && path == "/_ping" {
                write_engine_response(&mut stream, "200 OK", b"OK");
            } else if method == "GET" && path.starts_with("/images/docker.io%2Flibrary%2Fdaemonbase%3A1/json") {
                write_engine_response(&mut stream, "200 OK", b"{}");
            } else if method == "GET" && path.starts_with("/images/docker.io%2Flibrary%2Fdaemonbase%3A1/get") {
                write_engine_response(&mut stream, "200 OK", &image_tar);
            } else if method == "POST" && path.starts_with("/images/load") {
                write_engine_response(&mut stream, "200 OK", b"{\"stream\":\"Loaded\"}\n");
            } else {
                write_engine_response(&mut stream, "404 Not Found", b"");
            }
        }
    });

    let out = Command::new(bin())
        .env("HOME", &home)
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", format!("unix://{}", engine_sock.display()))
        .env_remove("KIRI_SOCKET")
        .env_remove("DOCKER_CONFIG")
        .env_remove("DOCKER_CONTEXT")
        .args([
            "build",
            "--standalone",
            "--platform",
            "linux/amd64",
            "-t",
            "daemon-app:1",
            "--load",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let requests: Vec<(String, String, Vec<u8>)> = (0..4)
        .map(|_| rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap())
        .collect();
    assert_eq!(requests[0].0, "GET");
    assert_eq!(requests[0].1, "/_ping");
    assert_eq!(requests[1].0, "GET");
    assert!(requests[1].1.starts_with("/images/docker.io%2Flibrary%2Fdaemonbase%3A1/json"), "{:?}", requests[1]);
    assert_eq!(requests[2].0, "GET");
    assert!(requests[2].1.starts_with("/images/docker.io%2Flibrary%2Fdaemonbase%3A1/get?platform="), "{:?}", requests[2]);
    assert!(requests[2].1.contains("%22amd64%22"), "platform query must name amd64: {:?}", requests[2]);
    assert!(requests[2].1.contains("%22linux%22"), "platform query must name linux: {:?}", requests[2]);
    assert_eq!(requests[3].0, "POST");
    assert!(requests[3].1.starts_with("/images/load"), "{:?}", requests[3]);
    let loaded = unpack_tar_map(&requests[3].2);
    let manifest: Value = serde_json::from_slice(&loaded["manifest.json"]).unwrap();
    assert_eq!(manifest[0]["RepoTags"], json!(["daemon-app:1"]));
    let _ = fs::remove_file(&engine_sock);
}
