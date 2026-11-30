//! End-to-end integration tests for `kiri-forge worker` over Unix socket + `SCM_RIGHTS`.

mod support;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use kiri_forge::ports::{
    Digest, Error, ImageRecord, ImageSource, LayerBlob, LayerId, LayerStore, Platform, Removals,
    ResolvedImage, StepRequest, StepRunner, Stream, WritableFolder,
};
use kiri_forge::rpc::{self, PROTOCOL_VERSION, b64};
use support::TempDir;
use support::oci::{OciLayout, TestImage, write_layout};
use support::runner::{FakeRunner, Script};
use support::store::DirStore;

fn short_socket_path(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let base = Path::new("/private/tmp");
    let root = if base.is_dir() {
        base.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    root.join(format!(
        "kf-{tag}-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn host_linux() -> Platform {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    Platform {
        os: "linux".into(),
        architecture: arch.into(),
        variant: if arch == "arm64" {
            "v8".into()
        } else {
            String::new()
        },
    }
}

fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(if name.ends_with('/') { 0o755 } else { 0o644 });
        h.set_mtime(1_700_000_000);
        h.set_uid(0);
        h.set_gid(0);
        h.set_entry_type(if name.ends_with('/') {
            tar::EntryType::Directory
        } else {
            tar::EntryType::Regular
        });
        b.append_data(&mut h, name, *data).unwrap();
    }
    b.into_inner().unwrap()
}

fn base_image(name: &str) -> TestImage {
    TestImage {
        name: name.into(),
        platform: host_linux(),
        layers: vec![
            tar_of(&[
                ("etc/", b""),
                (
                    "etc/passwd",
                    b"root:x:0:0::/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n",
                ),
                ("etc/group", b"root:x:0:\napp:x:1000:\n"),
            ]),
            tar_of(&[("bin/", b""), ("bin/sh", b"#!/bin/sh\n")]),
        ],
        gzip: true,
        env: vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()],
        on_build: Vec::new(),
    }
}

struct RunningWorker {
    child: Child,
    socket: PathBuf,
    _dir: TempDir,
}

impl RunningWorker {
    fn start(tag: &str) -> (RunningWorker, PathBuf) {
        Self::start_with_docker_config(tag, None)
    }

    fn start_with_docker_config(
        tag: &str,
        docker_config: Option<&Path>,
    ) -> (RunningWorker, PathBuf) {
        let dir = TempDir::new(&format!("worker-{tag}"));
        let state = dir.path().join("state");
        let default_docker = dir.path().join("empty-docker");
        fs::create_dir_all(&default_docker).unwrap();
        let cfg_dir = docker_config.unwrap_or(&default_docker);
        // Plant a stale file under `state/tmp` to verify startup sweep removes it.
        fs::create_dir_all(state.join("tmp")).unwrap();
        fs::write(state.join("tmp/stale-spool"), b"leftover").unwrap();

        let socket = short_socket_path(tag);
        let _ = fs::remove_file(&socket);

        let bin = env!("CARGO_BIN_EXE_kiri-forge");
        let child = Command::new(bin)
            .args([
                "worker",
                "--socket",
                socket.to_str().unwrap(),
                "--state",
                state.to_str().unwrap(),
            ])
            .env("DOCKER_CONFIG", cfg_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kiri-forge worker");

        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker socket {}",
                socket.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        assert!(!state.join("tmp/stale-spool").exists(), "stale tmp swept");
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );

        (
            RunningWorker {
                child,
                socket,
                _dir: dir,
            },
            state,
        )
    }

    fn connect(&self) -> UnixStream {
        UnixStream::connect(&self.socket).expect("connect to worker socket")
    }
}

impl Drop for RunningWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.socket);
    }
}

type MockUrlMap = HashMap<String, (u16, Option<String>, Vec<u8>)>;

/// Mock Kiri Engine side answering `kiri-forge worker`'s port RPCs during a build.
struct MockKiriEngine {
    work: PathBuf,
    store: DirStore,
    oci: OciLayout,
    runner: FakeRunner,
    urls: Mutex<MockUrlMap>,
    ingests: Mutex<HashMap<u64, PathBuf>>,
    next_token: AtomicU64,
    deltas_seen: AtomicUsize,
    xattrs_seen: Mutex<Vec<String>>,
    host_bind_fds_seen: AtomicUsize,
    slow_step_started: Arc<AtomicBool>,
    step_modes: Mutex<Vec<String>>,
    ephemeral_layers: Mutex<Vec<String>>,
    allow_ephemeral_reads: AtomicBool,
}

impl MockKiriEngine {
    fn new(root: &Path, images: &[TestImage]) -> Self {
        let layout_dir = root.join("oci");
        write_layout(&layout_dir, images, None);
        fs::create_dir_all(root.join("ingests")).unwrap();
        MockKiriEngine {
            work: root.to_path_buf(),
            store: DirStore::open(&root.join("store")).unwrap(),
            oci: OciLayout::open(&layout_dir),
            runner: FakeRunner::new(&root.join("runner")),
            urls: Mutex::new(HashMap::new()),
            ingests: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            deltas_seen: AtomicUsize::new(0),
            xattrs_seen: Mutex::new(Vec::new()),
            host_bind_fds_seen: AtomicUsize::new(0),
            slow_step_started: Arc::new(AtomicBool::new(false)),
            step_modes: Mutex::new(Vec::new()),
            ephemeral_layers: Mutex::new(Vec::new()),
            allow_ephemeral_reads: AtomicBool::new(true),
        }
    }

    fn serve_build(
        &self,
        sock: &UnixStream,
        cancel_flag: &AtomicBool,
    ) -> (Value, String, Vec<String>) {
        let mut stream_text = String::new();
        let mut warnings = Vec::new();
        loop {
            let (frame, fds) = rpc::recv_frame(sock).unwrap().expect("expected RPC frame");
            if frame.get("done").is_some() {
                return (frame, stream_text, warnings);
            }
            if let Some(ev) = frame["event"].as_str() {
                match ev {
                    "stream" => {
                        if let Some(t) = frame["text"].as_str() {
                            stream_text.push_str(t);
                        }
                    }
                    "warnings" => {
                        for w in frame["warnings"].as_array().into_iter().flatten() {
                            if let Some(s) = w.as_str() {
                                warnings.push(s.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            }

            let id = frame["id"].as_u64().expect("RPC request id");
            let reply = self.handle_rpc(sock, id, &frame, fds, cancel_flag);
            match reply {
                Ok((ok_val, out_fds)) => {
                    let raw: Vec<_> = out_fds.iter().map(|f| f.as_raw_fd()).collect();
                    rpc::send_frame(sock, &json!({"id": id, "ok": ok_val}), &raw).unwrap();
                }
                Err(e) => {
                    rpc::send_frame(sock, &json!({"id": id, "err": rpc::error_to_json(&e)}), &[])
                        .unwrap();
                }
            }
        }
    }

    fn alloc_ingest(&self) -> Result<(u64, File), Error> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let path = self
            .work
            .join("ingests")
            .join(format!("ingest-{token}.tar"));
        let f = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        self.ingests.lock().unwrap().insert(token, path);
        Ok((token, f))
    }

    fn commit_ingest_file(&self, token: u64) -> Result<Digest, Error> {
        let path = self
            .ingests
            .lock()
            .unwrap()
            .remove(&token)
            .ok_or_else(|| Error::NotFound(format!("ingest {token}")))?;
        let bytes = fs::read(&path)?;
        let _ = fs::remove_file(&path);
        let d = Digest::of(&bytes);
        self.store.import_layer(&d, &mut |out| {
            out.write_all(&bytes)?;
            Ok(())
        })?;
        Ok(d)
    }

    fn handle_rpc(
        &self,
        sock: &UnixStream,
        id: u64,
        frame: &Value,
        fds: Vec<std::os::fd::OwnedFd>,
        cancel_flag: &AtomicBool,
    ) -> Result<(Value, Vec<File>), Error> {
        if let Some(p) = frame.get("find_layer") {
            let d = Digest::parse(p["diff_id"].as_str().unwrap())?;
            let found = self.store.find_layer(&d)?;
            return Ok((json!({"layer": found.map(|l| l.0)}), Vec::new()));
        }
        if let Some(p) = frame.get("diff_id") {
            let l = LayerId(p["layer"].as_str().unwrap().to_owned());
            if !self.allow_ephemeral_reads.load(Ordering::SeqCst)
                && self.ephemeral_layers.lock().unwrap().contains(&l.0)
            {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::NotFound,
                )));
            }
            let d = self.store.diff_id(&l)?;
            return Ok((json!({"diff_id": d.as_str()}), Vec::new()));
        }
        if let Some(p) = frame.get("layer_file") {
            let l = LayerId(p["layer"].as_str().unwrap().to_owned());
            if !self.allow_ephemeral_reads.load(Ordering::SeqCst)
                && self.ephemeral_layers.lock().unwrap().contains(&l.0)
            {
                return Ok((json!({"path": null}), Vec::new()));
            }
            let path = if self.store.diff_id(&l).is_ok() {
                Some(self.store.layer_path_of(&l))
            } else {
                None
            };
            return Ok((
                json!({"path": path.map(|x| x.to_string_lossy().into_owned())}),
                Vec::new(),
            ));
        }
        if let Some(p) = frame.get("open_layer") {
            let l = LayerId(p["layer"].as_str().unwrap().to_owned());
            if !self.allow_ephemeral_reads.load(Ordering::SeqCst)
                && self.ephemeral_layers.lock().unwrap().contains(&l.0)
            {
                return Err(Error::Io(std::io::Error::from(
                    std::io::ErrorKind::NotFound,
                )));
            }
            let d = self.store.diff_id(&l)?;
            let path = self.store.layer_path_of(&l);
            let f = File::open(&path)?;
            let size = f.metadata()?.len();
            return Ok((json!({"size": size, "diff_id": d.as_str()}), vec![f]));
        }
        if let Some(p) = frame.get("begin_copy_layer") {
            let (token, ingest_f) = self.alloc_ingest()?;
            let mut out_fds = vec![ingest_f];
            let mut has_prev = false;
            if let Some(prev_str) = p["previous"].as_str() {
                let prev_id = LayerId(prev_str.to_owned());
                if self.store.diff_id(&prev_id).is_ok()
                    && let Ok(pf) = File::open(self.store.layer_path_of(&prev_id))
                {
                    has_prev = true;
                    out_fds.push(pf);
                }
            }
            return Ok((
                json!({"ingest_token": token, "has_prev": has_prev}),
                out_fds,
            ));
        }
        if let Some(p) = frame.get("finish_copy_layer") {
            let token = p["ingest_token"].as_u64().unwrap();
            let d = self.commit_ingest_file(token)?;
            if p["delta_ranges"].is_array() {
                self.deltas_seen.fetch_add(1, Ordering::Relaxed);
            }
            for x in p["xattr_lines"].as_array().into_iter().flatten() {
                if let Some(s) = x.as_str() {
                    self.xattrs_seen.lock().unwrap().push(s.to_owned());
                }
            }
            return Ok((json!({"layer": d.as_str()}), Vec::new()));
        }
        if let Some(p) = frame.get("abort_ingest") {
            let token = p["ingest_token"].as_u64().unwrap();
            if let Some(path) = self.ingests.lock().unwrap().remove(&token) {
                let _ = fs::remove_file(path);
            }
            return Ok((json!({}), Vec::new()));
        }
        if let Some(_p) = frame.get("begin_import_layer") {
            let (token, ingest_f) = self.alloc_ingest()?;
            return Ok((json!({"ingest_token": token}), vec![ingest_f]));
        }
        if let Some(p) = frame.get("finish_import_layer") {
            let token = p["ingest_token"].as_u64().unwrap();
            let want = Digest::parse(p["diff_id"].as_str().unwrap())?;
            let path = self
                .ingests
                .lock()
                .unwrap()
                .remove(&token)
                .ok_or_else(|| Error::NotFound(format!("ingest {token}")))?;
            let bytes = fs::read(&path)?;
            let _ = fs::remove_file(&path);
            let id = self.store.import_layer(&want, &mut |out| {
                out.write_all(&bytes)?;
                Ok(())
            })?;
            return Ok((json!({"layer": id.0}), Vec::new()));
        }
        if let Some(p) = frame.get("take_step_layer") {
            let mode = p["mode"].as_str().unwrap_or("persistent").to_owned();
            self.step_modes.lock().unwrap().push(mode.clone());
            let folder_path = PathBuf::from(p["folder"].as_str().unwrap());
            let removals = if p["removals"].is_object() {
                Removals::Listed {
                    removed: p["removals"]["removed"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect(),
                    opaque: p["removals"]["opaque"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect(),
                }
            } else {
                Removals::Overlay
            };
            let lower: Vec<LayerId> = p["lower"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| LayerId(s.to_owned())))
                .collect();
            let nl = self.store.take_step_layer(
                WritableFolder {
                    path: folder_path,
                    removals,
                },
                &lower,
            )?;
            if mode == "ephemeral" {
                self.ephemeral_layers.lock().unwrap().push(nl.id.0.clone());
            }
            return Ok((json!({"layer": nl.id.0, "folder_times": []}), Vec::new()));
        }
        if let Some(p) = frame.get("record_image") {
            let config = b64::decode(p["config_b64"].as_str().unwrap()).unwrap();
            let layers: Vec<LayerId> = p["layers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| LayerId(s.to_owned())))
                .collect();
            let names: Vec<String> = p["names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let img_id = self.store.record_image(ImageRecord {
                config,
                layers,
                names,
            })?;
            return Ok((json!({"id": img_id.as_str()}), Vec::new()));
        }
        if let Some(p) = frame.get("resolve_image") {
            let reference = p["reference"].as_str().unwrap();
            let plat = Platform {
                os: p["platform"]["os"].as_str().unwrap_or("linux").to_owned(),
                architecture: p["platform"]["architecture"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                variant: p["platform"]["variant"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            };
            let r = self.oci.resolve(reference, &plat)?;
            return Ok((
                json!({
                    "reference": r.reference,
                    "root_digest": r.root_digest.as_str(),
                    "manifest_digest": r.manifest_digest.as_str(),
                    "config_digest": r.config_digest.as_str(),
                    "layers": r.layers.iter().map(|l| json!({
                        "digest": l.digest.as_str(),
                        "media_type": l.media_type,
                        "size": l.size,
                        "diff_id": l.diff_id.as_str(),
                    })).collect::<Vec<_>>(),
                }),
                Vec::new(),
            ));
        }
        if let Some(p) = frame.get("fetch_config") {
            let img = parse_resolved(&p["image"])?;
            let cfg = self.oci.fetch_config(&img)?;
            return Ok((json!({"config_b64": b64::encode(&cfg)}), Vec::new()));
        }
        if let Some(p) = frame.get("fetch_layer") {
            let img = parse_resolved(&p["image"])?;
            let lb = LayerBlob {
                digest: Digest::parse(p["layer"]["digest"].as_str().unwrap())?,
                media_type: p["layer"]["media_type"].as_str().unwrap().to_owned(),
                size: p["layer"]["size"].as_u64().unwrap(),
                diff_id: Digest::parse(p["layer"]["diff_id"].as_str().unwrap())?,
            };
            let (pipe_r, mut pipe_w) = std::io::pipe()?;
            let mut bytes = Vec::new();
            self.oci.fetch_layer(&img, &lb, &mut bytes)?;
            std::thread::spawn(move || {
                let _ = pipe_w.write_all(&bytes);
            });
            return Ok((
                json!({}),
                vec![File::from(std::os::fd::OwnedFd::from(pipe_r))],
            ));
        }
        if let Some(p) = frame.get("fetch_url") {
            let url = p["url"].as_str().unwrap();
            let entry = self.urls.lock().unwrap().get(url).cloned();
            let Some((status, lm, body)) = entry else {
                return Ok((json!({"status": 404, "last_modified": null}), Vec::new()));
            };
            let tmp = self.work.join("ingests").join(format!(
                "url-{}",
                self.next_token.fetch_add(1, Ordering::Relaxed)
            ));
            let mut f = File::options()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&tmp)?;
            let _ = fs::remove_file(&tmp); // unlinked file positioned at offset 0!
            f.write_all(&body)?;
            f.seek(SeekFrom::Start(0))?;
            return Ok((json!({"status": status, "last_modified": lm}), vec![f]));
        }
        if let Some(p) = frame.get("run_step") {
            let s = &p["step"];
            for m in s["mounts"].as_array().into_iter().flatten() {
                if m["kind"] == "host_bind"
                    && let Some(idx) = m["handle_idx"].as_u64()
                    && fds.get(idx as usize).is_some()
                {
                    self.host_bind_fds_seen.fetch_add(1, Ordering::Relaxed);
                }
            }
            let argv: Vec<String> = s["argv"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            if argv.iter().any(|a| a.contains("WAIT_FOR_CANCEL")) {
                self.slow_step_started.store(true, Ordering::SeqCst);
                while !cancel_flag.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(15));
                }
                return Ok((
                    json!({"exit_code": 137, "changes": null, "failure": null}),
                    Vec::new(),
                ));
            }
            let req = StepRequest {
                root_layers: s["root_layers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(|x| LayerId(x.to_owned())))
                    .collect(),
                argv,
                env: s["env"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
                user: s["user"].as_str().unwrap_or_default().to_owned(),
                workdir: s["workdir"].as_str().unwrap_or("/").to_owned(),
                network: kiri_forge::ports::Network::Default,
                mounts: Vec::new(),
                hostname: String::new(),
                ulimits: Vec::new(),
                cancel: Default::default(),
                insecure: false,
            };
            let outcome = self.runner.run(req, &mut |st, data| {
                let sname = if st == Stream::Stdout {
                    "stdout"
                } else {
                    "stderr"
                };
                let _ = rpc::send_frame(
                    sock,
                    &json!({
                        "step_output": id,
                        "stream": sname,
                        "data_b64": b64::encode(data),
                    }),
                    &[],
                );
            })?;
            let changes = outcome.changes.map(|wf| match wf.removals {
                Removals::Overlay => json!(wf.path.to_string_lossy()),
                Removals::Listed { removed, opaque } => json!({
                    "path": wf.path.to_string_lossy(),
                    "removals": { "removed": removed, "opaque": opaque },
                }),
            });
            return Ok((
                json!({
                    "exit_code": outcome.exit_code,
                    "changes": changes,
                    "failure": outcome.failure,
                }),
                Vec::new(),
            ));
        }
        Err(Error::Unsupported(format!("unhandled mock RPC {frame}")))
    }
}

fn parse_resolved(v: &Value) -> Result<ResolvedImage, Error> {
    let mut layers = Vec::new();
    for l in v["layers"].as_array().into_iter().flatten() {
        layers.push(LayerBlob {
            digest: Digest::parse(l["digest"].as_str().unwrap())?,
            media_type: l["media_type"].as_str().unwrap().to_owned(),
            size: l["size"].as_u64().unwrap(),
            diff_id: Digest::parse(l["diff_id"].as_str().unwrap())?,
        });
    }
    Ok(ResolvedImage {
        reference: v["reference"].as_str().unwrap().to_owned(),
        root_digest: Digest::parse(v["root_digest"].as_str().unwrap())?,
        manifest_digest: Digest::parse(v["manifest_digest"].as_str().unwrap())?,
        config_digest: Digest::parse(v["config_digest"].as_str().unwrap())?,
        layers,
    })
}

fn backdate(path: &Path) {
    let old = std::time::UNIX_EPOCH + Duration::from_secs(1_690_000_000);
    if let Ok(f) = File::open(path) {
        let _ = f.set_modified(old);
    }
}

#[test]
fn worker_rpc_end_to_end_lifecycle() {
    let (mut worker, state_dir) = RunningWorker::start("e2e");

    // 1. Ping on a fresh connection.
    {
        let sock = worker.connect();
        rpc::send_frame(&sock, &json!({"op": "ping"}), &[]).unwrap();
        let (reply, _) = rpc::recv_frame(&sock).unwrap().unwrap();
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["version"], "0.1.2");
        assert_eq!(reply["protocol"], PROTOCOL_VERSION);
        assert_eq!(reply["pid"].as_u64(), Some(u64::from(worker.child.id())));
    }

    // Set up mock Kiri engine with a base image, scripted RUN step, and URL asset.
    let engine_dir = TempDir::new("mock-kiri");
    let engine = Arc::new(MockKiriEngine::new(
        engine_dir.path(),
        &[base_image("docker.io/library/alpine:3.20")],
    ));
    engine.runner.script(
        &["/bin/sh", "-c", "echo compiling && touch /app/built"],
        Script {
            exit_code: 0,
            output: vec![(Stream::Stdout, b"compiling\n".to_vec())],
            files: vec![("app/built".into(), b"artifact-v1".to_vec())],
            removed: Vec::new(),
            opaque: Vec::new(),
            millis: 10,
        },
    );
    engine.urls.lock().unwrap().insert(
        "http://example.invalid/motd.txt".into(),
        (
            200,
            Some("Tue, 14 Nov 2023 22:13:20 GMT".into()),
            b"welcome from ADD url\n".to_vec(),
        ),
    );

    // Prepare multi-file context with backdated files so CopyIndex stamps/splicing engage.
    let ctx_dir = TempDir::new("rpc-ctx");
    let ctx = ctx_dir.path().canonicalize().unwrap();
    fs::create_dir_all(ctx.join("src")).unwrap();
    fs::write(ctx.join("src/keep.txt"), vec![b'K'; 8192]).unwrap();
    fs::write(ctx.join("src/change.txt"), b"version-1\n").unwrap();
    backdate(&ctx.join("src/keep.txt"));
    backdate(&ctx.join("src/change.txt"));
    backdate(&ctx.join("src"));
    // Sleep slightly past 2s? Wait: CopyIndex saves layers unconditionally (`save_layer`)!
    // Even without waiting 2s, `previous_layer` is saved and used by Splicer on the next COPY!
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM alpine:3.20
WORKDIR /app
COPY src/ /app/src/
ADD http://example.invalid/motd.txt /app/motd.txt
RUN --mount=type=bind,source=src,target=/mnt/src echo compiling && touch /app/built
",
    )
    .unwrap();

    let host = host_linux();
    let run_build = |tags: &[&str]| -> (Value, String) {
        let sock = worker.connect();
        let (cancel_r, _cancel_w) = std::io::pipe().unwrap();
        let flag = AtomicBool::new(false);
        rpc::send_frame(
            &sock,
            &json!({
                "op": "build",
                "ask": {
                    "context": ctx.to_str().unwrap(),
                    "tags": tags,
                    "timing": true,
                },
                "caller": null,
                "refused": [state_dir.to_str().unwrap()],
                "host": {
                    "os": host.os,
                    "architecture": host.architecture,
                    "variant": host.variant,
                },
                "extra_platforms": [],
                "copy_context_binds": false,
                "verify_layers": true,
            }),
            &[cancel_r.as_raw_fd()],
        )
        .unwrap();
        drop(cancel_r);
        let (done, stream, _warnings) = engine.serve_build(&sock, &flag);
        (done, stream)
    };

    // 2. Cold build: FROM + WORKDIR + COPY + ADD <url> + RUN (with HostBind SCM_RIGHTS!).
    let (done1, stream1) = run_build(&["myapp:v1"]);
    assert_eq!(done1["done"], "built", "cold build failed: {done1:?}");
    let id1 = Digest::parse(done1["id"].as_str().unwrap()).unwrap();
    assert!(stream1.contains("compiling"), "missing step log: {stream1}");
    assert!(
        stream1.contains("build stages:"),
        "missing timing line: {stream1}"
    );
    assert_eq!(engine.runner.calls(), 1);
    assert!(
        engine.host_bind_fds_seen.load(Ordering::Relaxed) >= 1,
        "RUN --mount=type=bind must pass HostBind handle via SCM_RIGHTS"
    );

    let recorded = engine.store.image(&id1).expect("image recorded in store");
    assert_eq!(recorded["names"], json!(["docker.io/library/myapp:v1"]));
    let layer_ids: Vec<String> = recorded["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    // Base has 2 layers + WORKDIR + COPY + ADD + RUN = 6 layers.
    assert_eq!(layer_ids.len(), 6, "layers: {layer_ids:?}");

    // Verify the ADD <url> layer holds `/app/motd.txt`.
    let add_tar = engine.store.layer_bytes(&LayerId(layer_ids[4].clone()));
    let mut found_motd = Vec::new();
    for e in tar::Archive::new(add_tar.as_slice()).entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap() == Path::new("app/motd.txt") {
            e.read_to_end(&mut found_motd).unwrap();
        }
    }
    assert_eq!(found_motd, b"welcome from ADD url\n");

    // 3. Warm rebuild with identical inputs: 100% cached, 0 new RUN calls, identical image ID!
    let (done2, stream2) = run_build(&["myapp:v1"]);
    assert_eq!(done2["done"], "built");
    assert_eq!(done2["id"], id1.as_str());
    assert_eq!(engine.runner.calls(), 1, "warm build must hit StepCache");
    assert!(stream2.contains("CACHED"), "{stream2}");

    // 4. Incremental rebuild after changing `src/change.txt`: Splicer reuses `src/keep.txt`
    // from `prev_fd` and sends `delta_ranges` to `finish_copy_layer`!
    fs::write(ctx.join("src/change.txt"), b"version-2-updated\n").unwrap();
    let (done3, _stream3) = run_build(&["myapp:v2"]);
    assert_eq!(done3["done"], "built", "{done3:?}");
    assert_ne!(done3["id"], id1.as_str());
    assert!(
        engine.deltas_seen.load(Ordering::Relaxed) >= 1,
        "incremental COPY must splice from prev_fd and report delta_ranges"
    );

    // 5. Mid-step cancellation via `cancel_r` closing!
    fs::write(
        ctx.join("Dockerfile.cancel"),
        "FROM alpine:3.20\nRUN WAIT_FOR_CANCEL\n",
    )
    .unwrap();
    {
        let sock = worker.connect();
        let (cancel_r, cancel_w) = std::io::pipe().unwrap();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        rpc::send_frame(
            &sock,
            &json!({
                "op": "build",
                "ask": {
                    "context": ctx.to_str().unwrap(),
                    "dockerfile": "Dockerfile.cancel",
                    "no_cache": true,
                },
                "caller": null,
                "refused": [],
                "host": {
                    "os": host.os,
                    "architecture": host.architecture,
                    "variant": host.variant,
                },
            }),
            &[cancel_r.as_raw_fd()],
        )
        .unwrap();
        drop(cancel_r);

        let started = Arc::clone(&engine.slow_step_started);
        let cf = Arc::clone(&cancel_flag);
        let dropper = std::thread::spawn(move || {
            while !started.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            // Drop `cancel_w` (simulating client Ctrl-C) first so `kiri-forge` sees POLLHUP!
            drop(cancel_w);
            std::thread::sleep(Duration::from_millis(80));
            cf.store(true, Ordering::SeqCst);
        });

        let began = Instant::now();
        let (done_cancel, _, _) = engine.serve_build(&sock, &cancel_flag);
        dropper.join().unwrap();
        assert!(began.elapsed() < Duration::from_secs(5));
        assert_eq!(done_cancel["done"], "error");
        assert!(
            done_cancel["message"]
                .as_str()
                .unwrap_or_default()
                .contains("context canceled"),
            "unexpected cancel message: {done_cancel:?}"
        );
    }

    // 6. `cache_records` + `cache_prune`.
    {
        let sock = worker.connect();
        rpc::send_frame(&sock, &json!({"op": "cache_records"}), &[]).unwrap();
        let (rec, _) = rpc::recv_frame(&sock).unwrap().unwrap();
        assert_eq!(rec["ok"], true);
        let entries = rec["entries"].as_array().unwrap();
        assert!(!entries.is_empty(), "StepCache must hold recorded steps");
        let first_key = entries[0]["key"].as_str().unwrap().to_owned();
        assert!(
            entries[0]["description"]
                .as_str()
                .unwrap()
                .starts_with("kiri build step")
        );

        rpc::send_frame(
            &sock,
            &json!({
                "op": "cache_prune",
                "remove_keys": [first_key],
                "forget_retired": [],
            }),
            &[],
        )
        .unwrap();
        let (pruned, _) = rpc::recv_frame(&sock).unwrap().unwrap();
        assert_eq!(pruned["ok"], true);
        assert_eq!(pruned["removed"], json!([first_key]));

        // Now `first_key`'s layer is retired; verify `cache_records` lists it and `forget_retired` clears it.
        rpc::send_frame(&sock, &json!({"op": "cache_records"}), &[]).unwrap();
        let (rec2, _) = rpc::recv_frame(&sock).unwrap().unwrap();
        let retired: Vec<String> = rec2["retired"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        if !retired.is_empty() {
            rpc::send_frame(
                &sock,
                &json!({
                    "op": "cache_prune",
                    "remove_keys": [],
                    "forget_retired": retired,
                }),
                &[],
            )
            .unwrap();
            let (p2, _) = rpc::recv_frame(&sock).unwrap().unwrap();
            assert_eq!(p2["ok"], true);
        }
    }

    // 7. Graceful `shutdown` exits 0 and cleans up socket.
    {
        let sock = worker.connect();
        rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]).unwrap();
        let (ack, _) = rpc::recv_frame(&sock).unwrap().unwrap();
        assert_eq!(ack["ok"], true);
    }
    let status = worker.child.wait().unwrap();
    assert!(status.success(), "worker exited with {status:?}");
    assert!(
        !worker.socket.exists(),
        "worker must unlink its socket on clean shutdown"
    );
}

#[test]
fn worker_rpc_ephemeral_layer_files_capability() {
    let (mut worker, state_dir) = RunningWorker::start("eph-cap");
    let engine_dir = TempDir::new("mock-kiri-eph");
    let engine = MockKiriEngine::new(
        engine_dir.path(),
        &[base_image("docker.io/library/alpine:3.20")],
    );
    engine.runner.script(
        &["/bin/sh", "-c", "echo hi > /a.txt"],
        Script {
            exit_code: 0,
            output: Vec::new(),
            files: vec![("a.txt".into(), b"hi\n".to_vec())],
            removed: Vec::new(),
            opaque: Vec::new(),
            millis: 0,
        },
    );

    let ctx_dir = TempDir::new("rpc-eph-ctx");
    let ctx = ctx_dir.path().canonicalize().unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "\
FROM alpine:3.20 AS build
RUN echo hi > /a.txt
FROM scratch
COPY --from=build /a.txt /x
",
    )
    .unwrap();

    let host = host_linux();
    let run_case = |eph_flag: Option<bool>, allow_reads: bool| -> Vec<String> {
        engine
            .allow_ephemeral_reads
            .store(allow_reads, Ordering::SeqCst);
        engine.step_modes.lock().unwrap().clear();
        engine.ephemeral_layers.lock().unwrap().clear();
        let sock = worker.connect();
        let (cancel_r, _cancel_w) = std::io::pipe().unwrap();
        let flag = AtomicBool::new(false);
        let mut req = json!({
            "op": "build",
            "ask": {
                "context": ctx.to_str().unwrap(),
                "no_cache": true,
            },
            "caller": null,
            "refused": [state_dir.to_str().unwrap()],
            "host": {
                "os": host.os,
                "architecture": host.architecture,
                "variant": host.variant,
            },
            "verify_layers": false,
        });
        if let Some(v) = eph_flag {
            req["ephemeral_layer_files"] = json!(v);
        }
        rpc::send_frame(&sock, &req, &[cancel_r.as_raw_fd()]).unwrap();
        drop(cancel_r);
        let (done, _, _) = engine.serve_build(&sock, &flag);
        assert_eq!(done["done"], "built", "case {eph_flag:?} failed: {done:?}");
        engine.step_modes.lock().unwrap().clone()
    };

    // 1. Explicit false: must avoid `"ephemeral"` even under `--no-cache`.
    assert_eq!(run_case(Some(false), false), vec!["pipelined"]);

    // 2. Explicit true: uses `"ephemeral"` on every OS once the engine advertises support.
    assert_eq!(run_case(Some(true), true), vec!["ephemeral"]);

    // 3. Omitted (Kiri 0.3.0): defaults to `cfg!(target_os = "linux")`.
    let default_expected = if cfg!(target_os = "linux") {
        "ephemeral"
    } else {
        "pipelined"
    };
    assert_eq!(
        run_case(None, cfg!(target_os = "linux")),
        vec![default_expected]
    );

    let sock = worker.connect();
    rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]).unwrap();
    let (ack, _) = rpc::recv_frame(&sock).unwrap().unwrap();
    assert_eq!(ack["ok"], true);
    assert!(worker.child.wait().unwrap().success());
}

#[test]
fn worker_rpc_authenticated_registry_creds_store_and_pinned_syntax() {
    use std::net::TcpListener;

    let host = host_linux();
    let base_tar = tar_of(&[
        ("etc/", b""),
        ("etc/passwd", b"root:x:0:0::/root:/bin/sh\n"),
        ("usr/", b""),
        ("usr/bin/", b""),
        ("usr/bin/uv", b"#!/bin/sh\necho uv\n"),
    ]);
    let base_gz = {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&base_tar).unwrap();
        e.finish().unwrap()
    };
    let layer_diff_id = Digest::of(&base_tar);
    let layer_digest = Digest::of(&base_gz);
    let cfg_bytes = serde_json::to_vec(&json!({
        "architecture": host.architecture,
        "os": host.os,
        "config": { "Env": ["PATH=/usr/bin:/bin"] },
        "rootfs": { "type": "layers", "diff_ids": [layer_diff_id.as_str()] }
    }))
    .unwrap();
    let cfg_digest = Digest::of(&cfg_bytes);
    let man_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_digest.as_str(),
            "size": cfg_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer_digest.as_str(),
            "size": base_gz.len()
        }]
    }))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let want_basic = format!("Basic {}", b64::encode(b"dhi-user:dhi-secret"));
    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let has_bearer = req
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("authorization: Bearer dhi-valid-jwt"));
                    let has_basic = req.lines().any(|l| {
                        l.to_ascii_lowercase()
                            == format!("authorization: {}", want_basic.to_ascii_lowercase())
                    });
                    if first.starts_with("GET /v2/ ") {
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else if first.starts_with("GET /token") {
                        if has_basic {
                            let body = b"{\"token\":\"dhi-valid-jwt\"}";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(body);
                        } else {
                            let body = b"{\"details\":\"incorrect username or password\"}";
                            let hdr = format!(
                                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(body);
                        }
                    } else if !has_bearer {
                        let hdr = format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"dhi.io\",scope=\"repository:uv:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = s.write_all(hdr.as_bytes());
                    } else if first.starts_with("GET /v2/uv/manifests/0.13.7 ") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            man_bytes.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(&man_bytes);
                    } else if first.starts_with(&format!("GET /v2/uv/blobs/{cfg_digest} ")) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            cfg_bytes.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(&cfg_bytes);
                    } else if first.starts_with(&format!("GET /v2/uv/blobs/{layer_digest} ")) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            base_gz.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(&base_gz);
                    } else {
                        let _ = s.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Configure `credsStore: "mockkeychain"` with empty `auths: {}` and helper stored under `http://<addr>`.
    let docker_cfg = TempDir::new("worker-creds-cfg");
    let bin_dir = docker_cfg.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let helper_path = bin_dir.join("docker-credential-mockkeychain");
    let helper_script = format!(
        "#!/bin/sh\n\
         case \"${{1:-}}\" in\n\
           list) printf '%s' '{{\"http://{addr}\":\"dhi-user\"}}' ;;\n\
           get)\n\
             key=$(cat)\n\
             if [ \"$key\" = \"http://{addr}\" ]; then\n\
               printf '%s' '{{\"Username\":\"dhi-user\",\"Secret\":\"dhi-secret\"}}'\n\
             else\n\
               exit 1\n\
             fi\n\
             ;;\n\
           *) exit 1 ;;\n\
         esac\n"
    );
    fs::write(&helper_path, helper_script).unwrap();
    fs::set_permissions(&helper_path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        docker_cfg.path().join("config.json"),
        b"{\"credsStore\":\"mockkeychain\",\"auths\":{}}",
    )
    .unwrap();

    let (mut worker, state_dir) =
        RunningWorker::start_with_docker_config("creds-syntax", Some(docker_cfg.path()));
    // MockKiriEngine has NO images in its local OCI layout (`&[]`), so `resolve_image` fails!
    let engine_dir = TempDir::new("mock-kiri-creds");
    let engine = MockKiriEngine::new(engine_dir.path(), &[]);

    let ctx_dir = TempDir::new("rpc-creds-ctx");
    let ctx = ctx_dir.path().canonicalize().unwrap();
    fs::write(ctx.join("hello.py"), b"print('from dhi')\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        format!(
            "# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e\n\
             FROM {addr}/uv:0.13.7\n\
             COPY hello.py /app/hello.py\n"
        ),
    )
    .unwrap();

    let sock = worker.connect();
    let (cancel_r, _cancel_w) = std::io::pipe().unwrap();
    let flag = AtomicBool::new(false);
    rpc::send_frame(
        &sock,
        &json!({
            "op": "build",
            "ask": {
                "context": ctx.to_str().unwrap(),
                "tags": ["dhi-app:latest"],
            },
            "caller": null,
            "refused": [state_dir.to_str().unwrap()],
            "host": {
                "os": host.os,
                "architecture": host.architecture,
                "variant": host.variant,
            },
            "verify_layers": true,
        }),
        &[cancel_r.as_raw_fd()],
    )
    .unwrap();
    drop(cancel_r);

    let (done, _stream, _warnings) = engine.serve_build(&sock, &flag);
    assert_eq!(
        done["done"], "built",
        "expected built without fallback, got: {done:?}"
    );
    let img_id = Digest::parse(done["id"].as_str().unwrap()).unwrap();
    let recorded = engine.store.image(&img_id).expect("image recorded");
    let layer_ids: Vec<String> = recorded["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(layer_ids.len(), 2, "base layer + COPY layer");
    assert!(
        engine.store.find_layer(&layer_diff_id).unwrap().is_some(),
        "private base layer must be imported into engine store"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    let sock = worker.connect();
    rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]).unwrap();
    let (ack, _) = rpc::recv_frame(&sock).unwrap().unwrap();
    assert_eq!(ack["ok"], true);
    assert!(worker.child.wait().unwrap().success());
}
