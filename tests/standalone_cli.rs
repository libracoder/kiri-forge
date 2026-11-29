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

#[test]
fn cli_version_and_help_commands() {
    for flag in ["--version", "-V", "version"] {
        let out = Command::new(bin()).arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.starts_with("kiri-forge 0.1.0 (") && text.trim_end().ends_with(')'),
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
    assert_eq!(v["version"], "0.1.0");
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
fn cli_builds_from_local_oci_dir_and_executes_local_run_step() {
    let dir = TempDir::new("oci-dir-run");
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
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM localbase:1
WORKDIR /data
RUN /bin/sh -c 'echo generated > out.txt'
",
    )
    .unwrap();

    let out_tar = dir.path().join("built.tar");
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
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
        "local RUN build failed: {}",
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
        Some(&b"generated\n"[..])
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
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 29\r\n\r\n{\"message\":\"page not found\"}\n")
                .unwrap();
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
