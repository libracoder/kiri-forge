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
        stderr.contains("ERROR: failed to build: SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS; with Kiri running, build without --standalone and Kiri forwards the agent\n"),
        "expected the plain refusal, got:\n{stderr}"
    );
    assert!(!stderr.contains("1/2] RUN") && !stderr.contains("requires Linux namespaces"), "the step must not start:\n{stderr}");
}

/// One request the mock engine was sent.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    body: Vec<u8>,
}

/// A stand-in for an engine on a Unix socket: records each request, then
/// answers it with `answer(method, path, body)`.
#[cfg(target_os = "macos")]
fn mock_engine(
    sock: &Path,
    answer: impl Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<Seen>>> {
    let _ = fs::remove_file(sock);
    let listener = UnixListener::bind(sock).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_srv = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_owned();
            let path = parts.next().unwrap_or_default().to_owned();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            seen_srv.lock().unwrap().push(Seen { method: method.clone(), path: path.clone(), body: body.clone() });
            let (status, reply) = answer(&method, &path, &body);
            let mut out = stream;
            let _ = write!(out, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n", reply.len());
            let _ = out.write_all(&reply);
        }
    });
    seen
}

/// A one-layer linux image for `arch` as an engine saves it: the archive
/// and the image's config.
#[cfg(target_os = "macos")]
fn engine_archive(arch: &str) -> (Vec<u8>, Vec<u8>) {
    let file = |b: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]| {
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_size(data.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, name, data).unwrap();
    };
    let mut layer = tar::Builder::new(Vec::new());
    file(&mut layer, "cloned.txt", format!("cloned with the forwarded agent for {arch}").as_bytes());
    let layer = layer.into_inner().unwrap();
    let diff_id = Digest::of(&layer);
    let config = serde_json::to_vec(&json!({
        "architecture": arch,
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [diff_id.as_str()]},
    }))
    .unwrap();
    let config_path = format!("blobs/sha256/{}", Digest::of(&config).hex());
    let layer_path = format!("blobs/sha256/{}", diff_id.hex());
    let manifest = json!([{"Config": config_path, "RepoTags": [], "Layers": [layer_path]}]);
    let mut b = tar::Builder::new(Vec::new());
    file(&mut b, "manifest.json", &serde_json::to_vec(&manifest).unwrap());
    file(&mut b, &config_path, &config);
    file(&mut b, &layer_path, &layer);
    (b.into_inner().unwrap(), config)
}

/// Gives `cmd` a home of its own in `dir`, so that the user's
/// `~/.docker` (`daemon.json`, credential helpers) and engine choices are
/// not read; the test names the engine with `DOCKER_HOST`.
#[cfg(target_os = "macos")]
fn isolated<'a>(cmd: &'a mut Command, dir: &Path) -> &'a mut Command {
    let home = dir.join("home");
    fs::create_dir_all(home.join(".docker")).unwrap();
    cmd.env("HOME", &home)
        .env("DOCKER_CONFIG", home.join(".docker"))
        .env_remove("KIRI_SOCKET")
        .env_remove("DOCKER_CONTEXT")
        .env_remove("KIRI_FORGE_INSECURE_REGISTRIES")
}

/// On macOS a build that forwards the SSH agent and also writes a file
/// (or pushes, or names several platforms) is built in Kiri, which gives
/// RUN steps the agent, then taken out of the engine for Forge to write;
/// the cache flags are skipped with one warning, Forge's temporary name is
/// removed once the image is out, and `--load` puts the user's tag in the
/// engine.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_that_writes_a_file_is_built_in_kiri_then_taken_out() {
    let dir = TempDir::new("ssh-kiri-export");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    // A base of no image: nothing is fetched, here or by the unfixed build.
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nRUN --mount=type=ssh git clone git@example.com:x.git\n").unwrap();
    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let agent = short_sock("agent");
    let kiri = short_sock("kiri");
    let _remove = RemoveOnDrop(vec![agent.clone(), kiri.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    let (archive, config) = engine_archive("arm64");
    let image_id = Digest::of(&config);
    let id_srv = image_id.clone();
    let seen = mock_engine(&kiri, move |method, path, _| match (method, path) {
        ("POST", "/kiri/build/ssh") => (200, br#"{"session":"s-1"}"#.to_vec()),
        ("POST", "/kiri/build") => {
            let lines = format!(
                "{}\n{}\n",
                json!({"stream": "#1 [2/2] RUN --mount=type=ssh git clone git@example.com:x.git\n"}),
                json!({"aux": {"ID": id_srv.as_str()}})
            );
            (200, lines.into_bytes())
        }
        ("GET", p) if p.starts_with("/images/kiri-forge-export-") && p.ends_with("/get") => (200, archive.clone()),
        ("POST", p) if p.starts_with("/images/load") => (200, br#"{"stream":"Loaded"}"#.to_vec()),
        ("DELETE", p) if p.starts_with("/images/") => (200, b"[]".to_vec()),
        _ => (404, br#"{"message":"page not found"}"#.to_vec()),
    });
    let out_tar = dir.path().join("out.tar");
    let iid = dir.path().join("iid");
    let out = isolated(&mut Command::new(bin()), dir.path())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", format!("unix://{}", kiri.display()))
        .env("SSH_AUTH_SOCK", &agent)
        .args([
            "build",
            "--progress",
            "plain",
            "--ssh",
            "default",
            "--cache-from",
            &format!("type=local,src={}", dir.path().join("cache").display()),
            "-o",
            &format!("type=oci,dest={}", out_tar.display()),
            "--load",
            "--iidfile",
            iid.to_str().unwrap(),
            "-t",
            "app:1",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("SSH agent forwarding (--ssh) is not available"), "{stderr}");
    assert_eq!(
        stderr.matches("WARNING: a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which is not given these flags, so it is built without them: --cache-from\n").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains("RUN --mount=type=ssh git clone"), "Kiri's log is shown:\n{stderr}");

    // The image ID and the file are the image Kiri built.
    assert_eq!(fs::read_to_string(&iid).unwrap(), image_id.as_str());
    let files = unpack_tar_map(&fs::read(&out_tar).unwrap());
    assert_eq!(files[&format!("blobs/sha256/{}", image_id.hex())], config);
    assert!(files.contains_key("index.json"), "{:?}", files.keys());

    let requests = seen.lock().unwrap().clone();
    let lines: Vec<String> = requests.iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    let build = requests.iter().find(|r| r.path == "/kiri/build").expect("built in Kiri");
    let body: Value = serde_json::from_slice(&build.body).unwrap();
    let name = body["tags"][0].as_str().unwrap().to_owned();
    assert!(name.starts_with("kiri-forge-export-") && name.ends_with(":tmp"), "{body}");
    assert_eq!(body["tags"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["ssh"]["session"], "s-1");
    let encoded = name.replace(':', "%3A");
    assert_eq!(
        lines,
        [
            "POST /kiri/build/ssh".to_owned(),
            "POST /kiri/build".to_owned(),
            format!("GET /images/{encoded}/get"),
            format!("DELETE /images/{encoded}?noprune=1"),
            "POST /images/load?quiet=1".to_owned(),
        ],
        "the temporary name goes once the image is out of the engine, and nothing else is removed"
    );
    let loaded = requests.iter().find(|r| r.path.starts_with("/images/load")).unwrap();
    let manifest: Value = serde_json::from_slice(&unpack_tar_map(&loaded.body)["manifest.json"]).unwrap();
    assert_eq!(manifest[0]["RepoTags"], json!(["app:1"]));
}

/// When Kiri cannot take such a build, the refusal says what is true for
/// a build without `--standalone`: never "build without --standalone".
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_refusal_without_standalone_names_the_real_reason() {
    let dir = TempDir::new("refuse-ssh-no-standalone");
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
    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let agent = short_sock("agent");
    let docker = short_sock("docker");
    let _remove = RemoveOnDrop(vec![agent.clone(), docker.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    // Plain Docker: it answers, but 404 on every /kiri/ path.
    let seen = mock_engine(&docker, |method, path, _| match (method, path) {
        ("GET", "/_ping") => (200, b"OK".to_vec()),
        _ => (404, br#"{"message":"page not found"}"#.to_vec()),
    });
    let build = |docker_host: &str, kiri_socket: Option<&str>| {
        let mut cmd = Command::new(bin());
        isolated(&mut cmd, dir.path())
            .env("KIRI_FORGE_STATE", dir.path().join("state"))
            .env("DOCKER_HOST", docker_host)
            .env("SSH_AUTH_SOCK", &agent)
            .args([
                "build",
                "--progress",
                "plain",
                "--ssh",
                "default",
                "--oci-dir",
                oci_dir.to_str().unwrap(),
                "-o",
                &format!("type=tar,dest={}", dir.path().join("built.tar").display()),
                ctx.to_str().unwrap(),
            ]);
        if let Some(k) = kiri_socket {
            cmd.env("KIRI_SOCKET", k);
        }
        cmd.output().unwrap()
    };

    let out = build(&format!("unix://{}", docker.display()), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("ERROR: failed to build: SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and the engine in use is not Kiri 0.3.0 or newer; with Kiri 0.3.0 or newer as the engine, Kiri forwards the agent\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("--standalone"), "{stderr}");
    assert!(!seen.lock().unwrap().iter().any(|r| r.path == "/kiri/build" || r.method == "DELETE"), "nothing built or removed in plain Docker");

    let out = build("unix:///nonexistent", Some("/nonexistent"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("ERROR: failed to build: SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and no engine is running; start Kiri and build again, and Kiri forwards the agent\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("--standalone"), "{stderr}");

    // With Kiri, the base is still refused: Kiri would look localbase:1 up
    // itself, not in the --oci-dir layout, so nothing is built.
    let kiri = short_sock("kiri");
    let _remove_kiri = RemoveOnDrop(vec![kiri.clone()]);
    let seen = mock_engine(&kiri, |method, path, _| match (method, path) {
        ("POST", "/kiri/build/ssh") => (200, br#"{"session":"s-1"}"#.to_vec()),
        _ => (404, br#"{"message":"page not found"}"#.to_vec()),
    });
    let out = build(&format!("unix://{}", kiri.display()), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("ERROR: failed to build: the Dockerfile builds from localbase:1, which is in the --oci-dir layout {}, and a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read it there and would look localbase:1 up itself, so it could build from a different image; build without --ssh, or push localbase:1 to a registry and build from it there\n", oci_dir.display())),
        "{stderr}"
    );
    let lines: Vec<String> = seen.lock().unwrap().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    assert_eq!(lines, ["POST /kiri/build/ssh"], "nothing built or named in the engine");
}

/// A build that forwards an agent but has no RUN that mounts it is built by
/// Forge, as before Kiri could take such builds: the engine is never asked
/// for an SSH session or a build, and the cache flags are honoured.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_without_an_ssh_mount_is_built_by_forge_as_before() {
    let dir = TempDir::new("ssh-no-mount");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("a.txt"), "a").unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch AS keys\nRUN --mount=type=ssh true\nFROM scratch\nCOPY a.txt /a.txt\n").unwrap();
    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let agent = short_sock("agent");
    let kiri = short_sock("kiri");
    let _remove = RemoveOnDrop(vec![agent.clone(), kiri.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    // A Kiri that would take the build, if asked.
    let seen = mock_engine(&kiri, |method, path, _| match (method, path) {
        ("POST", "/kiri/build/ssh") => (200, br#"{"session":"s-1"}"#.to_vec()),
        _ => (404, br#"{"message":"page not found"}"#.to_vec()),
    });
    let out_tar = dir.path().join("out.tar");
    let cache = dir.path().join("cache");
    let out = isolated(&mut Command::new(bin()), dir.path())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", format!("unix://{}", kiri.display()))
        .env("SSH_AUTH_SOCK", &agent)
        .args([
            "build",
            "--progress",
            "plain",
            "--ssh",
            "default",
            "--pull",
            "--cache-to",
            &format!("type=local,dest={}", cache.display()),
            "-o",
            &format!("type=oci,dest={}", out_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("WARNING: a build that forwards the SSH agent"), "{stderr}");
    assert!(!seen.lock().unwrap().iter().any(|r| r.path.starts_with("/kiri/")), "Kiri is not asked");
    assert!(cache.join("index.json").is_file(), "--cache-to is honoured");
    let files = unpack_tar_map(&fs::read(&out_tar).unwrap());
    assert!(files.contains_key("index.json"), "{:?}", files.keys());
}

/// A stand-in for Kiri: offers SSH sessions, builds what `/kiri/build` asks
/// for under the name it is given, saves it on `GET .../get`, and removes
/// names on `DELETE`, except names with `keep` in them, which it refuses.
/// It holds no image of any other name (`GET .../json` answers 404).
#[cfg(target_os = "macos")]
fn mock_kiri(sock: &Path, keep: &'static str) -> std::sync::Arc<std::sync::Mutex<Vec<Seen>>> {
    mock_kiri_holding(sock, keep, Vec::new())
}

/// As [`mock_kiri`], holding besides an image under each name in `held`,
/// with the ID given, which `GET /images/{name}/json` answers.
#[cfg(target_os = "macos")]
fn mock_kiri_holding(sock: &Path, keep: &'static str, held: Vec<(String, String)>) -> std::sync::Arc<std::sync::Mutex<Vec<Seen>>> {
    let built = std::sync::Arc::new(std::sync::Mutex::new(HashMap::<String, String>::new()));
    mock_engine(sock, move |method, path, body| match (method, path) {
        ("GET", p) if p.starts_with("/images/") && p.ends_with("/json") => {
            let name = p.trim_start_matches("/images/").trim_end_matches("/json").replace("%3A", ":").replace("%2F", "/");
            match held.iter().find(|(n, _)| *n == name) {
                Some((_, id)) => (200, json!({"Id": id, "Os": "linux", "Architecture": host_arch()}).to_string().into_bytes()),
                None => (404, format!(r#"{{"message":"No such image: {name}"}}"#).into_bytes()),
            }
        }
        ("POST", "/kiri/build/ssh") => (200, br#"{"session":"s-1"}"#.to_vec()),
        ("POST", "/kiri/build") => {
            let v: Value = serde_json::from_slice(body).unwrap();
            let name = v["tags"][0].as_str().unwrap().to_owned();
            let arch = v["platform"].as_str().unwrap_or("linux/arm64").split('/').nth(1).unwrap().to_owned();
            let id = Digest::of(&engine_archive(&arch).1);
            built.lock().unwrap().insert(name.replace(':', "%3A"), arch);
            let lines = format!("{}\n{}\n", json!({"stream": "#1 [1/1] RUN --mount=type=ssh true\n"}), json!({"aux": {"ID": id.as_str()}}));
            (200, lines.into_bytes())
        }
        ("GET", p) if p.ends_with("/get") => {
            let name = p.trim_start_matches("/images/").trim_end_matches("/get");
            match built.lock().unwrap().get(name) {
                Some(arch) => (200, engine_archive(arch).0),
                None => (404, br#"{"message":"No such image"}"#.to_vec()),
            }
        }
        ("DELETE", p) if !keep.is_empty() && p.contains(keep) => (409, br#"{"message":"image is in use by a container"}"#.to_vec()),
        ("DELETE", p) if p.starts_with("/images/") => (200, b"[]".to_vec()),
        _ => (404, br#"{"message":"page not found"}"#.to_vec()),
    })
}

/// The manifests a [`mock_registry`] was sent, as `(path, body)`.
#[cfg(target_os = "macos")]
type PushedManifests = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

/// What a [`mock_registry`] was asked, as `METHOD path` lines.
#[cfg(target_os = "macos")]
type RegistryRequests = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// A registry on 127.0.0.1 that takes every push: blobs are said to be
/// there once an upload starts, and manifests are recorded. It answers a
/// `GET` of each `(path, content type, body)` in `served`, and 404 to any
/// other manifest or blob.
#[cfg(target_os = "macos")]
fn mock_registry(served: Vec<(String, &'static str, Vec<u8>)>) -> (String, PushedManifests, RegistryRequests) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let manifests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&manifests);
    let requests = RegistryRequests::default();
    let asked = std::sync::Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (method, path) = (parts.next().unwrap_or_default().to_owned(), parts.next().unwrap_or_default().to_owned());
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            asked.lock().unwrap().push(format!("{method} {path}"));
            let mut out = stream;
            if method == "GET"
                && let Some((_, content_type, reply)) = served.iter().find(|(p, _, _)| *p == path)
            {
                let _ = write!(out, "HTTP/1.1 200 X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
                let _ = out.write_all(reply);
                continue;
            }
            let status = match method.as_str() {
                "GET" if path == "/v2/" => 200,
                "POST" if path.contains("/blobs/uploads/") => 201,
                "PUT" if path.contains("/manifests/") => {
                    seen.lock().unwrap().push((path, body));
                    201
                }
                _ => 404,
            };
            let _ = write!(out, "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    (addr, manifests, requests)
}

/// A build that forwards the agent and pushes two platforms is built in
/// Kiri one platform at a time, each image under its own temporary name,
/// removed as soon as the image is out of the engine; Forge pushes the
/// index of both.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_two_platform_push_is_built_in_kiri_and_each_temporary_name_removed() {
    let dir = TempDir::new("ssh-kiri-push");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nRUN --mount=type=ssh true\n").unwrap();
    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let agent = short_sock("agent");
    let kiri = short_sock("kiri");
    let _remove = RemoveOnDrop(vec![agent.clone(), kiri.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    let seen = mock_kiri(&kiri, "");
    let (registry, manifests, _) = mock_registry(Vec::new());
    let tag = format!("{registry}/app:1");
    let out = isolated(&mut Command::new(bin()), dir.path())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", format!("unix://{}", kiri.display()))
        .env("SSH_AUTH_SOCK", &agent)
        .args(["build", "--progress", "plain", "--ssh", "default", "--platform", "linux/amd64,linux/arm64", "--push", "-t", &tag, ctx.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");

    let requests = seen.lock().unwrap().clone();
    let names: Vec<String> = requests
        .iter()
        .filter(|r| r.path == "/kiri/build")
        .map(|r| serde_json::from_slice::<Value>(&r.body).unwrap()["tags"][0].as_str().unwrap().replace(':', "%3A"))
        .collect();
    assert_eq!(names.len(), 2, "{requests:?}");
    assert!(names[0].starts_with("kiri-forge-export-amd64-") && names[1].starts_with("kiri-forge-export-arm64-"), "{names:?}");
    let lines: Vec<String> = requests.iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    let mut want = Vec::new();
    for n in &names {
        want.extend([
            "POST /kiri/build/ssh".to_owned(),
            "POST /kiri/build".to_owned(),
            format!("GET /images/{n}/get"),
            format!("DELETE /images/{n}?noprune=1"),
        ]);
    }
    assert_eq!(lines, want, "each temporary name removed once its image is out, and nothing else");

    // The index of both platforms is pushed under the tag.
    let pushed = manifests.lock().unwrap().clone();
    let (_, index) = pushed.iter().find(|(p, _)| p == "/v2/app/manifests/1").unwrap_or_else(|| panic!("{pushed:?}"));
    let index: Value = serde_json::from_slice(index).unwrap();
    let archs: Vec<&str> = index["manifests"].as_array().unwrap().iter().map(|m| m["platform"]["architecture"].as_str().unwrap()).collect();
    assert_eq!(archs, ["amd64", "arm64"], "{index}");
}

/// A temporary name the engine will not remove is named in one warning, so
/// that it can be removed by hand; the build still succeeds, and no removal
/// is forced.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_warns_once_about_a_temporary_name_the_engine_keeps() {
    let dir = TempDir::new("ssh-kiri-keep");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nRUN --mount=type=ssh true\n").unwrap();
    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let agent = short_sock("agent");
    let kiri = short_sock("kiri");
    let _remove = RemoveOnDrop(vec![agent.clone(), kiri.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    let seen = mock_kiri(&kiri, "kiri-forge-export-");
    let out_tar = dir.path().join("out.tar");
    let out = isolated(&mut Command::new(bin()), dir.path())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", format!("unix://{}", kiri.display()))
        .env("SSH_AUTH_SOCK", &agent)
        .args(["build", "--progress", "plain", "--ssh", "default", "--platform", "linux/arm64", "-o", &format!("type=oci,dest={}", out_tar.display()), ctx.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let requests = seen.lock().unwrap().clone();
    let deletes: Vec<&Seen> = requests.iter().filter(|r| r.method == "DELETE").collect();
    assert_eq!(deletes.len(), 1, "tried once: {requests:?}");
    assert!(!deletes[0].path.contains("force"), "never forced: {}", deletes[0].path);
    let name = deletes[0].path.trim_start_matches("/images/").trim_end_matches("?noprune=1").replace("%3A", ":");
    let warning = format!("WARNING: the temporary image {name} could not be removed from the engine (the engine answered HTTP 409: image is in use by a container); remove it with: docker rmi {name}\n");
    assert_eq!(stderr.matches(&warning).count(), 1, "{stderr}");
    assert!(fs::read(&out_tar).is_ok_and(|b| unpack_tar_map(&b).contains_key("index.json")));
}

/// The config of an empty linux image for `arch`, told apart by `mark`.
#[cfg(target_os = "macos")]
fn base_config(arch: &str, mark: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "architecture": arch,
        "os": "linux",
        "config": {"Env": [format!("MARK={mark}")]},
        "rootfs": {"type": "layers", "diff_ids": []},
    }))
    .unwrap()
}

/// What a registry serves for `base:1` as an index of an amd64 and an
/// arm64 image whose configs carry `mark`, for [`mock_registry`].
#[cfg(target_os = "macos")]
fn base_index(mark: &str) -> Vec<(String, &'static str, Vec<u8>)> {
    const INDEX: &str = "application/vnd.oci.image.index.v1+json";
    const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
    let mut served = Vec::new();
    let mut entries = Vec::new();
    for arch in ["amd64", "arm64"] {
        let config = base_config(arch, mark);
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": Digest::of(&config).as_str(), "size": config.len()},
            "layers": [],
        }))
        .unwrap();
        let digest = Digest::of(&manifest);
        entries.push(json!({"mediaType": MANIFEST, "digest": digest.as_str(), "size": manifest.len(), "platform": {"os": "linux", "architecture": arch}}));
        served.push((format!("/v2/base/manifests/{}", digest.as_str()), MANIFEST, manifest));
    }
    let index = serde_json::to_vec(&json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": entries})).unwrap();
    served.push(("/v2/base/manifests/1".to_owned(), INDEX, index));
    served
}

/// The architecture Forge builds for on this Mac.
#[cfg(target_os = "macos")]
fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        a => a,
    }
}

/// One `kfg build --ssh default --push` of an image built from
/// `<registry>/base:1` with a RUN step that mounts the agent, against a
/// Kiri stand-in and a registry stand-in that serves `served`; before it,
/// Forge's store records an image of config `stored` under
/// `<registry>/base:1` when one is given, and the engine holds an image of
/// config `in_engine` under that name when one is given. Returns the
/// build's output, what the engine and the registry were asked, and the
/// base image's name.
#[cfg(target_os = "macos")]
fn ssh_push_from_base(
    dir: &Path,
    served: Vec<(String, &'static str, Vec<u8>)>,
    stored: Option<Vec<u8>>,
    in_engine: Option<Vec<u8>>,
) -> (std::process::Output, Vec<String>, Vec<String>, String) {
    use kiri_forge::ports::{ImageRecord, LayerStore as _};
    use kiri_forge::standalone::LocalStore;

    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let (registry, _, asked) = mock_registry(served);
    let base = format!("{registry}/base:1");
    let ctx = dir.join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), format!("FROM {base}\nRUN --mount=type=ssh true\n")).unwrap();
    if let Some(config) = stored {
        let store = LocalStore::open(&dir.join("state/store")).unwrap();
        store.record_image(ImageRecord { config, layers: Vec::new(), names: vec![base.clone()] }).unwrap();
    }
    let agent = short_sock("agent");
    let kiri = short_sock("kiri");
    let _remove = RemoveOnDrop(vec![agent.clone(), kiri.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    let held = in_engine.map(|config| (base.clone(), Digest::of(&config).as_str().to_owned())).into_iter().collect();
    let seen = mock_kiri_holding(&kiri, "", held);
    let out = isolated(&mut Command::new(bin()), dir)
        .env("KIRI_FORGE_STATE", dir.join("state"))
        .env("DOCKER_HOST", format!("unix://{}", kiri.display()))
        .env("SSH_AUTH_SOCK", &agent)
        .args(["build", "--progress", "plain", "--ssh", "default", "--push", "-t", &format!("{registry}/app:1"), ctx.to_str().unwrap()])
        .output()
        .unwrap();
    let engine: Vec<String> = seen.lock().unwrap().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    let registry_asked = asked.lock().unwrap().clone();
    (out, engine, registry_asked, base)
}

/// The request asking the engine stand-in which image it holds under `name`.
#[cfg(target_os = "macos")]
fn engine_inspect(name: &str) -> String {
    format!("GET /images/{}/json", name.replace(':', "%3A").replace('/', "%2F"))
}

/// A base image in Forge's store that the registry holds as the same image
/// (as after `kfg build --push` of it), and the engine does not hold, does
/// not stop a build sent to Kiri; the engine, then the registry, is asked
/// only once the name is in the store.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_from_a_base_the_registry_holds_unchanged_goes_to_kiri() {
    let dir = TempDir::new("ssh-base-same");
    // Not in the store: neither the engine nor the registry is asked.
    let (out, engine, asked, base) = ssh_push_from_base(dir.path(), base_index("pushed"), None, None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(engine.contains(&"POST /kiri/build".to_owned()), "{engine:?}");
    assert!(!engine.contains(&engine_inspect(&base)), "{engine:?}");
    assert!(!asked.iter().any(|l| l.starts_with("GET /v2/base/")), "{asked:?}");

    // In the store, not in the engine, and the same image as the
    // registry's for this platform, in its index: built in Kiri.
    let dir = TempDir::new("ssh-base-same2");
    let (out, engine, asked, base) = ssh_push_from_base(dir.path(), base_index("pushed"), Some(base_config(host_arch(), "pushed")), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("ERROR"), "{stderr}");
    assert!(engine.starts_with(&["POST /kiri/build/ssh".to_owned(), engine_inspect(&base), "POST /kiri/build".to_owned()]), "{engine:?}");
    assert!(asked.contains(&"GET /v2/base/manifests/1".to_owned()), "{asked:?}");
}

/// A base image in Forge's store that differs from the registry's under
/// the same name, when the engine holds none, is refused before anything
/// is built, naming both ways out.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_from_a_base_that_differs_from_the_registrys_is_refused() {
    let dir = TempDir::new("ssh-base-differs");
    let stored = base_config(host_arch(), "local");
    let local_id = Digest::of(&stored);
    let remote_id = Digest::of(&base_config(host_arch(), "pushed"));
    let (out, engine, _, base) = ssh_push_from_base(dir.path(), base_index("pushed"), Some(stored), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    let want = format!(
        "ERROR: failed to build: the Dockerfile builds from {base}, and the image Forge's own image store holds under that name (ID {}) differs from the one its registry holds for linux/{} (ID {}); a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read Forge's store and would look {base} up itself, so it could build from an image other than Forge's; push Forge's image first (build {base} again with --push), or pass --pull to build from the one Kiri looks up (the registry's, unless the engine holds an image of that name)\n",
        &local_id.hex()[..12],
        host_arch(),
        &remote_id.hex()[..12],
    );
    assert!(stderr.contains(&want), "{stderr}");
    assert_eq!(engine, ["POST /kiri/build/ssh".to_owned(), engine_inspect(&base)], "nothing built or named in the engine");
}

/// A base image only in Forge's store, not in the engine or the registry,
/// is refused before anything is built: it is to be pushed first.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_from_a_base_the_registry_does_not_hold_is_refused() {
    let dir = TempDir::new("ssh-base-absent");
    let (out, engine, asked, base) = ssh_push_from_base(dir.path(), Vec::new(), Some(base_config(host_arch(), "local")), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    let want = format!(
        "ERROR: failed to build: the Dockerfile builds from {base}, which is in Forge's own image store but not in its registry for linux/{}; a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read Forge's store and would look {base} up itself, so it could build from a different image or find none; push {base} first (build it again with --push)\n",
        host_arch(),
    );
    assert!(stderr.contains(&want), "{stderr}");
    assert!(asked.contains(&"GET /v2/base/manifests/1".to_owned()), "{asked:?}");
    assert_eq!(engine, ["POST /kiri/build/ssh".to_owned(), engine_inspect(&base)], "nothing built or named in the engine");
}

/// A base image in Forge's store that the engine holds as the same image
/// goes to Kiri, which builds from the engine's copy, without asking the
/// registry, even when the registry holds another image under that name.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_from_a_base_the_engine_holds_unchanged_goes_to_kiri_without_asking_the_registry() {
    let dir = TempDir::new("ssh-base-engine-same");
    let stored = base_config(host_arch(), "local");
    let (out, engine, asked, base) = ssh_push_from_base(dir.path(), base_index("pushed"), Some(stored.clone()), Some(stored));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("ERROR"), "{stderr}");
    assert!(engine.starts_with(&["POST /kiri/build/ssh".to_owned(), engine_inspect(&base), "POST /kiri/build".to_owned()]), "{engine:?}");
    assert!(!asked.iter().any(|l| l.starts_with("GET /v2/base/")), "the registry is not asked about the base: {asked:?}");
}

/// A base image in Forge's store that differs from the one the engine holds
/// under the same name is refused before anything is built, whatever the
/// registry holds: Kiri would build from the engine's copy.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_from_a_base_that_differs_from_the_engines_is_refused() {
    let dir = TempDir::new("ssh-base-engine-differs");
    let stored = base_config(host_arch(), "local");
    let local_id = Digest::of(&stored);
    let in_engine = base_config(host_arch(), "engine");
    let engine_id = Digest::of(&in_engine);
    // The registry holds Forge's image: only the engine's differs.
    let (out, engine, asked, base) = ssh_push_from_base(dir.path(), base_index("local"), Some(stored), Some(in_engine));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    let want = format!(
        "ERROR: failed to build: the Dockerfile builds from {base}, and the engine holds an image under that name (ID {}) that differs from the one Forge's own image store holds for linux/{} (ID {}); a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read Forge's store and would look {base} up itself, finding the engine's first, so it would build from an image other than Forge's; remove the engine's copy (docker rmi {base}) so that Kiri pulls {base} from its registry, or put Forge's image in the engine (build {base} again with --standalone --load)\n",
        &engine_id.hex()[..12],
        host_arch(),
        &local_id.hex()[..12],
    );
    assert!(stderr.contains(&want), "{stderr}");
    assert!(!stderr.contains("--pull"), "{stderr}");
    assert_eq!(engine, ["POST /kiri/build/ssh".to_owned(), engine_inspect(&base)], "nothing built or named in the engine");
    assert!(!asked.iter().any(|l| l.starts_with("GET /v2/base/")), "{asked:?}");
}

/// A local folder whose name reads as a git reference (`github.com/org/repo`)
/// is a local context: a build from it that forwards the agent is sent to
/// Kiri with the folder, not refused as a remote context.
#[cfg(target_os = "macos")]
#[test]
fn macos_ssh_build_from_a_local_folder_named_like_a_git_reference_is_built_in_kiri() {
    let dir = TempDir::new("ssh-github-folder");
    let ctx = dir.path().join("github.com/org/repo");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch\nRUN --mount=type=ssh true\n").unwrap();
    struct RemoveOnDrop(Vec<PathBuf>);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let agent = short_sock("agent");
    let kiri = short_sock("kiri");
    let _remove = RemoveOnDrop(vec![agent.clone(), kiri.clone()]);
    let _agent = UnixListener::bind(&agent).unwrap();
    let seen = mock_kiri(&kiri, "");
    let out_tar = dir.path().join("out.tar");
    let out = isolated(&mut Command::new(bin()), dir.path())
        .current_dir(dir.path())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env("DOCKER_HOST", format!("unix://{}", kiri.display()))
        .env("SSH_AUTH_SOCK", &agent)
        .args(["build", "--progress", "plain", "--ssh", "default", "--platform", "linux/arm64", "-o", &format!("type=oci,dest={}", out_tar.display()), "github.com/org/repo"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("remote context") && !stderr.contains("remote git context"), "{stderr}");
    let requests = seen.lock().unwrap().clone();
    let build = requests.iter().find(|r| r.path == "/kiri/build").unwrap_or_else(|| panic!("built in Kiri: {requests:?}"));
    let body: Value = serde_json::from_slice(&build.body).unwrap();
    let sent = PathBuf::from(body["context"].as_str().unwrap());
    assert_eq!(sent.canonicalize().unwrap(), ctx.canonicalize().unwrap(), "{body}");
    assert!(fs::read(&out_tar).is_ok_and(|b| unpack_tar_map(&b).contains_key("index.json")));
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
        let (mut s, _) = listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut first = String::new();
        r.read_line(&mut first).unwrap();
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
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"stream\":\"Loaded\"}\n")
            .unwrap();
        (first, body)
    });
    let out = build(Some(&format!("unix://{}", engine_sock.display())), None);
    let (first, body) = srv.join().unwrap();
    let _ = fs::remove_file(&engine_sock);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(first.starts_with("POST /images/load"), "{first:?}");
    let manifest: Value = serde_json::from_slice(&unpack_tar_map(&body)["manifest.json"]).unwrap();
    assert_eq!(manifest[0]["RepoTags"], json!(["load-app:1"]));
}
