#![cfg(feature = "bundled")]

mod support;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use kiri_forge::cache::StepCache;
use kiri_forge::cache_export::{
    CacheBuildData, CacheMode, RegistryCacheBackend, parse_cache_from, parse_cache_to,
};
use kiri_forge::gha_cache::GhaOptions;
use kiri_forge::ports::Digest;
use kiri_forge::standalone::LocalStore;
use support::TempDir;

#[derive(Default)]
struct State {
    entries: BTreeMap<String, Vec<u8>>,
    reserved: HashMap<String, BTreeMap<String, Vec<u8>>>,
    staged: HashMap<String, Vec<u8>>,
    requests: Vec<(String, String)>,
    rate_limits: usize,
    expire_once: bool,
    fail_upload: bool,
    malformed: bool,
    oversized: bool,
    wrong_key: bool,
}

struct Server {
    rpc: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

struct Request {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn request(stream: &TcpStream) -> Option<Request> {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.into();
    let target = parts.next()?.into();
    let mut headers = HashMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        if line.is_empty() {
            return None;
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.trim().split_once(':') {
            headers.insert(name.to_ascii_lowercase(), value.trim().into());
        }
    }
    let size = headers
        .get("content-length")
        .map(|s: &String| s.parse::<usize>().unwrap())
        .unwrap_or(0);
    let mut body = vec![0; size];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        target,
        headers,
        body,
    })
}

fn respond(mut stream: TcpStream, status: u16, bytes: &[u8], headers: &str) {
    let label = match status {
        200 => "OK",
        201 => "Created",
        401 => "Unauthorized",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {label}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        bytes.len()
    );
    let _ = stream.write_all(bytes);
}

fn decode(s: &str) -> String {
    s.replace("%2B", "+")
        .replace("%2F", "/")
        .replace("%3D", "=")
}

impl Server {
    fn new() -> Self {
        let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let storage_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc = format!("http://{}", rpc_listener.local_addr().unwrap());
        let storage = format!("http://{}", storage_listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for (is_rpc, listener) in [(true, rpc_listener), (false, storage_listener)] {
            listener.set_nonblocking(true).unwrap();
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            let storage = storage.clone();
            threads.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let (stream, _) = match listener.accept() {
                        Ok(s) => s,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => { std::thread::sleep(Duration::from_millis(2)); continue; }
                        Err(_) => break,
                    };
                    let Some(Request { method, target, headers, body }) = request(&stream) else { continue; };
                    let mut state = state.lock().unwrap();
                    state.requests.push((target.clone(), headers.get("authorization").cloned().unwrap_or_default()));
                    if is_rpc {
                        assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer test-runtime-token"));
                        if state.rate_limits > 0 {
                            state.rate_limits -= 1;
                            respond(stream, 429, br#"{"code":"resource_exhausted"}"#, "Retry-After: 0\r\n");
                            continue;
                        }
                        if state.malformed { respond(stream, 200, b"not json", ""); continue; }
                        if state.oversized { respond(stream, 200, &vec![b'x'; 70 * 1024], ""); continue; }
                        let payload: Value = serde_json::from_slice(&body).unwrap();
                        assert!(payload["version"].as_str().unwrap().len() == 64);
                        let key = payload["key"].as_str().unwrap();
                        let response = if target.ends_with("GetCacheEntryDownloadURL") {
                            let entry = state.entries.keys().rfind(|k| *k == key || payload["restore_keys"].as_array().is_some_and(|keys| keys.iter().any(|p| k.starts_with(p.as_str().unwrap()))));
                            if let Some(entry) = entry {
                                json!({"ok":true, "matched_key": if state.wrong_key { "wrong-key" } else { entry }, "signed_download_url":format!("{storage}/blob/{entry}?sig=secret-signed-url")})
                            } else { json!({"ok":false}) }
                        } else if target.ends_with("CreateCacheEntry") {
                            if state.entries.contains_key(key) || state.reserved.contains_key(key) {
                                respond(stream, 409, br#"{"code":"already_exists","msg":"secret-server-error"}"#, "");
                                continue;
                            }
                            state.reserved.insert(key.into(), BTreeMap::new());
                            json!({"ok":true, "signed_upload_url":format!("{storage}/upload/{key}?sig=secret-signed-url")})
                        } else if target.ends_with("FinalizeCacheEntryUpload") {
                            let data = state.staged.remove(key).unwrap();
                            assert_eq!(data.len() as u64, payload["size_bytes"].as_u64().unwrap());
                            state.reserved.remove(key);
                            state.entries.insert(key.into(), data);
                            json!({"ok":true,"entry_id":"1"})
                        } else { panic!("unexpected RPC {target}"); };
                        respond(stream, 200, &serde_json::to_vec(&response).unwrap(), "");
                    } else {
                        assert!(!headers.contains_key("authorization"), "runtime token reached signed storage");
                        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                        let key = path.split('/').nth(2).unwrap();
                        if method == "GET" {
                            if state.expire_once { state.expire_once = false; respond(stream, 401, b"expired", ""); }
                            else { respond(stream, 200, &state.entries[key], ""); }
                        } else if method == "PUT" {
                            if state.fail_upload { respond(stream, 500, b"secret-signed-url", ""); continue; }
                            if let Some(id) = query.split('&').find_map(|p| p.strip_prefix("blockid=")) {
                                state.reserved.get_mut(key).unwrap().insert(decode(id), body);
                            } else if query.contains("comp=blocklist") {
                                let xml = String::from_utf8(body).unwrap();
                                let mut data = Vec::new();
                                for part in xml.split("<Latest>").skip(1) {
                                    let id = part.split("</Latest>").next().unwrap();
                                    data.extend_from_slice(&state.reserved[key][id]);
                                }
                                state.staged.insert(key.into(), data);
                            } else { panic!("unexpected upload {target}"); }
                            respond(stream, 201, b"", "");
                        } else { panic!("unexpected storage method {method}"); }
                    }
                }
            }));
        }
        Self {
            rpc,
            state,
            stop,
            threads,
        }
    }

    fn options(&self, scope: &str) -> GhaOptions {
        GhaOptions::parse(BTreeMap::from([
            ("scope".into(), scope.into()),
            ("url_v2".into(), self.rpc.clone()),
            ("token".into(), "test-runtime-token".into()),
        ]))
        .unwrap()
    }

    fn spec(&self, scope: &str) -> String {
        format!(
            "type=gha,scope={scope},url_v2={},token=test-runtime-token",
            self.rpc
        )
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
    }
}

fn cli(ctx: &Path, state: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kiri-forge"));
    cmd.env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .env("KIRI_FORGE_STATE", state)
        .args(["build", "--standalone", "--progress=plain"])
        .arg(ctx);
    cmd
}

#[test]
fn cli_round_trip_incremental_scope_and_modes() {
    let server = Server::new();
    let temp = TempDir::new("gha-cli");
    let ctx = temp.path().join("ctx");
    fs::create_dir(&ctx).unwrap();
    fs::write(ctx.join("payload"), "one").unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch AS builder\nCOPY payload /payload\nFROM scratch\nCOPY --from=builder /payload /result\n").unwrap();
    let first = cli(&ctx, &temp.path().join("a"))
        .arg("--cache-to")
        .arg(format!("{},mode=max", server.spec("image")))
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let second = cli(&ctx, &temp.path().join("b"))
        .arg("--cache-from")
        .arg(server.spec("image"))
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(String::from_utf8_lossy(&second.stderr).contains("CACHED"));
    let absent = cli(&ctx, &temp.path().join("c"))
        .arg("--cache-from")
        .arg(server.spec("other"))
        .output()
        .unwrap();
    assert!(absent.status.success());
    assert!(!String::from_utf8_lossy(&absent.stderr).contains("CACHED"));
    fs::write(ctx.join("payload"), "two").unwrap();
    let updated = cli(&ctx, &temp.path().join("d"))
        .arg("--cache-from")
        .arg(server.spec("image"))
        .arg("--cache-to")
        .arg(format!("{},mode=max", server.spec("image")))
        .output()
        .unwrap();
    assert!(
        updated.status.success(),
        "{}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let latest = cli(&ctx, &temp.path().join("e"))
        .arg("--cache-from")
        .arg(server.spec("image"))
        .output()
        .unwrap();
    assert!(latest.status.success());
    assert!(String::from_utf8_lossy(&latest.stderr).contains("CACHED"));
    let state = server.state.lock().unwrap();
    assert_eq!(
        state
            .entries
            .keys()
            .filter(|k| k.contains("-index-"))
            .count(),
        2
    );
    assert!(
        state
            .requests
            .iter()
            .filter(|(path, _)| path.starts_with("/blob/") || path.starts_with("/upload/"))
            .all(|(_, token)| token.is_empty())
    );
}

#[test]
fn mounted_caches_round_trip_without_unrelated_state() {
    let server = Server::new();
    let temp = TempDir::new("gha-mounts");
    let mounts_a = temp.path().join("mounts-a");
    fs::create_dir(&mounts_a).unwrap();
    let id = "npm";
    let folder = mounts_a.join(Digest::of(id.as_bytes()).hex());
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("package.tgz"), "cached-package").unwrap();
    fs::create_dir(mounts_a.join(Digest::of(b"unrelated").hex())).unwrap();
    fs::write(
        mounts_a.join(Digest::of(b"unrelated").hex()).join("secret"),
        "do-not-upload",
    )
    .unwrap();
    let store = LocalStore::open(&temp.path().join("store")).unwrap();
    let work = temp.path().join("work");
    fs::create_dir(&work).unwrap();
    let options = server.options("mounts");
    options
        .resolve()
        .unwrap()
        .export(
            CacheMode::Max,
            &CacheBuildData::default(),
            &store,
            (&mounts_a, &work),
            &[id.into()],
            false,
        )
        .unwrap();
    let mounts_b = temp.path().join("mounts-b");
    let cache = StepCache::open(&temp.path().join("steps")).unwrap();
    Arc::new(options.resolve().unwrap())
        .import(&store, &cache, &mut HashMap::new(), &mounts_b, &work, false)
        .unwrap();
    assert_eq!(
        fs::read_to_string(
            mounts_b
                .join(Digest::of(id.as_bytes()).hex())
                .join("package.tgz")
        )
        .unwrap(),
        "cached-package"
    );
    assert!(!mounts_b.join(Digest::of(b"unrelated").hex()).exists());
    fs::write(
        mounts_b
            .join(Digest::of(id.as_bytes()).hex())
            .join("package.tgz"),
        "local-newer",
    )
    .unwrap();
    Arc::new(options.resolve().unwrap())
        .import(&store, &cache, &mut HashMap::new(), &mounts_b, &work, false)
        .unwrap();
    assert_eq!(
        fs::read_to_string(
            mounts_b
                .join(Digest::of(id.as_bytes()).hex())
                .join("package.tgz")
        )
        .unwrap(),
        "local-newer"
    );
    let index: Value = serde_json::from_slice(
        server
            .state
            .lock()
            .unwrap()
            .entries
            .iter()
            .find(|(key, _)| key.contains("-index-"))
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(index["kiriForgeMounts"].as_array().unwrap().len(), 1);
}

#[test]
fn retries_expired_urls_corruption_and_error_redaction() {
    let server = Server::new();
    let options = server.options("errors");
    let backend = options.resolve().unwrap();
    server.state.lock().unwrap().rate_limits = 2;
    assert!(backend.fetch_manifest("gha").unwrap().is_none());
    let bytes = b"blob-data";
    let digest = Digest::of(bytes);
    assert!(!backend.has_blob("gha", &digest).unwrap());
    backend
        .push_blob(
            "gha",
            &digest,
            bytes.len() as u64,
            "",
            &mut bytes.as_slice(),
        )
        .unwrap();
    assert!(backend.has_blob("gha", &digest).unwrap());
    server.state.lock().unwrap().expire_once = true;
    let mut restored = Vec::new();
    backend.fetch_blob("gha", &digest, &mut restored).unwrap();
    assert_eq!(restored, bytes);
    {
        let mut state = server.state.lock().unwrap();
        let key = state.entries.keys().next().unwrap().clone();
        state.entries.insert(key, b"corrupt".to_vec());
    }
    assert!(backend.fetch_blob("gha", &digest, &mut Vec::new()).is_err());
    server.state.lock().unwrap().wrong_key = true;
    assert!(backend.fetch_blob("gha", &digest, &mut Vec::new()).is_err());
    server.state.lock().unwrap().wrong_key = false;
    server.state.lock().unwrap().malformed = true;
    let err = backend.fetch_manifest("gha").unwrap_err().to_string();
    assert!(!err.contains("test-runtime-token"));
    assert!(!err.contains("secret-signed-url"));
    assert!(!format!("{backend:?}").contains("test-runtime-token"));
    server.state.lock().unwrap().malformed = false;
    server.state.lock().unwrap().oversized = true;
    assert!(backend.fetch_manifest("gha").is_err());
}

#[test]
fn failed_export_keeps_previous_index_and_ignore_error_works() {
    let server = Server::new();
    let temp = TempDir::new("gha-failed-export");
    let ctx = temp.path().join("ctx");
    fs::create_dir(&ctx).unwrap();
    fs::write(ctx.join("payload"), "one").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "FROM scratch\nCOPY payload /payload\n",
    )
    .unwrap();
    let first = cli(&ctx, &temp.path().join("a"))
        .arg("--cache-to")
        .arg(server.spec("failure"))
        .output()
        .unwrap();
    assert!(first.status.success());
    server.state.lock().unwrap().fail_upload = true;
    fs::write(ctx.join("payload"), "different").unwrap();
    let failed = cli(&ctx, &temp.path().join("b"))
        .arg("--cache-to")
        .arg(server.spec("failure"))
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("secret-signed-url"));
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .entries
            .keys()
            .filter(|k| k.contains("-index-"))
            .count(),
        1
    );
    server.state.lock().unwrap().fail_upload = false;
    fs::write(ctx.join("payload"), "one").unwrap();
    let restored = cli(&ctx, &temp.path().join("c"))
        .arg("--cache-from")
        .arg(server.spec("failure"))
        .output()
        .unwrap();
    assert!(restored.status.success());
    assert!(String::from_utf8_lossy(&restored.stderr).contains("CACHED"));
    server.state.lock().unwrap().malformed = true;
    let ignored = cli(&ctx, &temp.path().join("d"))
        .arg("--cache-from")
        .arg(format!("{},ignore-error=true", server.spec("failure")))
        .output()
        .unwrap();
    assert!(ignored.status.success());
    assert!(String::from_utf8_lossy(&ignored.stderr).contains("WARNING"));
}

#[test]
fn min_max_and_multi_platform_exports() {
    let server = Server::new();
    let temp = TempDir::new("gha-modes");
    let ctx = temp.path().join("ctx");
    fs::create_dir(&ctx).unwrap();
    fs::write(ctx.join("payload"), "payload").unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM scratch AS builder\nCOPY payload /payload\nFROM scratch\nCOPY --from=builder /payload /result\n").unwrap();
    for mode in ["min", "max"] {
        let output = cli(&ctx, &temp.path().join(mode))
            .arg("--cache-to")
            .arg(format!("{},mode={mode}", server.spec(mode)))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let counts: Vec<usize> = {
        let state = server.state.lock().unwrap();
        state
            .entries
            .iter()
            .filter(|(key, _)| key.contains("-index-"))
            .map(|(_, bytes)| {
                let manifest: Value = serde_json::from_slice(bytes).unwrap();
                let hex = manifest["config"]["digest"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("sha256:")
                    .unwrap();
                let config = state
                    .entries
                    .iter()
                    .find(|(key, _)| key.ends_with(hex))
                    .unwrap()
                    .1;
                serde_json::from_slice::<Value>(config).unwrap()["records"]
                    .as_array()
                    .unwrap()
                    .len()
            })
            .collect()
    };
    assert!(counts.contains(&1));
    assert!(counts.contains(&2));
    let first = cli(&ctx, &temp.path().join("multi-a"))
        .arg("--platform=linux/amd64,linux/arm64")
        .arg("--cache-to")
        .arg(format!("{},mode=max", server.spec("multi")))
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let second = cli(&ctx, &temp.path().join("multi-b"))
        .arg("--platform=linux/amd64,linux/arm64")
        .arg("--cache-from")
        .arg(server.spec("multi"))
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(String::from_utf8_lossy(&second.stderr).contains("CACHED"));
}

#[test]
fn deadlines_and_unfinished_reservations_are_errors() {
    let server = Server::new();
    let mut options = server.options("deadline");
    options.timeout = Duration::from_millis(10);
    let backend = options.resolve().unwrap();
    server.state.lock().unwrap().rate_limits = 5;
    assert!(backend.fetch_manifest("gha").is_err());
    server.state.lock().unwrap().rate_limits = 0;
    let bytes = b"reserved-blob";
    let digest = Digest::of(bytes);
    let first = server.options("conflict").resolve().unwrap();
    assert!(!first.has_blob("gha", &digest).unwrap());
    let second = server.options("conflict").resolve().unwrap();
    assert!(second.has_blob("gha", &digest).is_err());
    first
        .push_blob(
            "gha",
            &digest,
            bytes.len() as u64,
            "",
            &mut bytes.as_slice(),
        )
        .unwrap();
    assert!(second.has_blob("gha", &digest).unwrap());
}

#[test]
fn options_are_native_and_credentials_are_redacted() {
    let from = parse_cache_from("type=gha,scope=image,version=2,token=secret").unwrap();
    let to =
        parse_cache_to("type=gha,scope=image,mode=max,version=2,ignore-error=true,token=secret")
            .unwrap();
    assert!(!format!("{from:?}").contains("secret"));
    assert!(!format!("{to:?}").contains("secret"));
    assert!(parse_cache_from("type=gha,version=1").is_err());
    assert!(parse_cache_to("type=gha,mode=all").is_err());
    assert!(parse_cache_to("type=gha,token=secret,broken").is_err_and(|e| !e.contains("secret")));
}

#[test]
#[cfg(target_os = "linux")]
fn real_run_restores_mount_after_layer_invalidation() {
    let server = Server::new();
    let temp = TempDir::new("gha-real-run");
    let ctx = temp.path().join("ctx");
    fs::create_dir(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), "FROM public.ecr.aws/docker/library/alpine:3\nRUN --mount=type=cache,id=packages,target=/cache echo warm > /cache/package\n").unwrap();
    let first = cli(&ctx, &temp.path().join("a"))
        .arg("--cache-to")
        .arg(server.spec("real"))
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    fs::write(ctx.join("Dockerfile"), "FROM public.ecr.aws/docker/library/alpine:3\nRUN --mount=type=cache,id=packages,target=/cache test \"$(cat /cache/package)\" = warm && cp /cache/package /result\n").unwrap();
    let second = cli(&ctx, &temp.path().join("b"))
        .arg("--cache-from")
        .arg(server.spec("real"))
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let no_cache = cli(&ctx, &temp.path().join("c"))
        .arg("--no-cache")
        .arg("--cache-from")
        .arg(server.spec("real"))
        .output()
        .unwrap();
    assert!(
        !no_cache.status.success(),
        "--no-cache must clear restored mounts"
    );
}
