//! End-to-end tests for `kiri-forge`'s built-in pure-Rust OCI Distribution Spec
//! & Docker Registry v2 client (`src/registry.rs`): Bearer auth + credential
//! helpers, multi-arch index resolution (`linux/amd64` + `linux/arm64`),
//! parallel gzip + multi-frame zstd layer pulls, tamper/corruption rejection,
//! `ADD http://...` + remote URL build contexts, and `--push` /
//! `-o type=registry` / `-o type=image,...,push=true` with `HEAD` blob dedup.

mod support;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

use kiri_forge::build::{self, Event, Outcome, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::cache_export::{
    CACHE_CONFIG_MEDIA_TYPE, INLINE_CACHE_ANNOTATION, LazyCacheStore, OCI_INDEX, OCI_MANIFEST,
    RegistryCacheBackend, import_cache_metadata_from_registry,
};
use kiri_forge::ports::{
    Digest, Error, LayerStore as _, Platform, StepOutcome, StepRequest, StepRunner, Stream,
};
use kiri_forge::registry::{RegistryClient, RegistryConfig, RegistrySource};
use kiri_forge::rpc::b64;
use kiri_forge::standalone::{LocalStore, StandaloneImageSource};
use kiri_forge::store_gc::ensure_state_paths;
use support::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kiri-forge")
}

fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn make_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut added_dirs = std::collections::BTreeSet::new();
    for (path, body) in files {
        let trimmed = path.trim_start_matches('/');
        let parts: Vec<&str> = trimmed.split('/').collect();
        let mut prefix = String::new();
        for dir in &parts[..parts.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(dir);
            if added_dirs.insert(prefix.clone()) {
                let mut dh = tar::Header::new_ustar();
                dh.set_entry_type(tar::EntryType::Directory);
                dh.set_mode(0o755);
                dh.set_size(0);
                dh.set_mtime(1_700_000_000);
                dh.set_cksum();
                builder
                    .append_data(&mut dh, format!("{prefix}/"), &[][..])
                    .unwrap();
            }
        }
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o644);
        h.set_size(body.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        builder.append_data(&mut h, trimmed, *body).unwrap();
    }
    builder.into_inner().unwrap()
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn multi_frame_zstd_bytes(data: &[u8]) -> Vec<u8> {
    let mid = data.len() / 2;
    let f1 = ruzstd::encoding::compress_to_vec(
        &data[..mid],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let f2 = ruzstd::encoding::compress_to_vec(
        &data[mid..],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    [f1, f2].concat()
}

fn unpack_tar_files(tar_bytes: &[u8]) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    for entry in tar::Archive::new(tar_bytes).entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry
            .path()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned();
        if entry.header().entry_type().is_file() {
            let mut b = Vec::new();
            entry.read_to_end(&mut b).unwrap();
            out.insert(path, b);
        }
    }
    out
}

// ---- In-process Mock OCI Distribution v2 Registry + Token + HTTP Server ----

#[derive(Default)]
struct RegistryState {
    /// `(repo, digest)` -> raw blob bytes
    blobs: HashMap<(String, String), Vec<u8>>,
    /// `(repo, tag_or_digest)` -> `(media_type, manifest_bytes)`
    manifests: HashMap<(String, String), (String, Vec<u8>)>,
    /// Active upload sessions `uuid -> repo`
    uploads: HashMap<String, String>,
    /// Static HTTP files `path -> (content_type, bytes)`
    http_files: HashMap<String, (&'static str, Vec<u8>)>,
    /// HTTP redirects `path -> target`
    redirects: HashMap<String, String>,
    /// Optional expected `username:password` for Bearer token endpoint
    required_login: Option<(String, String)>,
    /// Counters for assertions
    token_requests: Vec<String>,
    head_blob_hits: usize,
    blob_gets: Vec<(String, String)>,
    /// Blob digest -> GETs left to cut off after half the body.
    truncated_blob_gets: HashMap<String, usize>,
    uploaded_blob_digests: Vec<String>,
    pushed_manifests: Vec<(String, String, String)>,
}

struct MockRegistry {
    addr: String,
    state: Arc<Mutex<RegistryState>>,
}

impl MockRegistry {
    fn start(required_login: Option<(&str, &str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let state = Arc::new(Mutex::new(RegistryState {
            required_login: required_login.map(|(u, p)| (u.to_owned(), p.to_owned())),
            ..RegistryState::default()
        }));
        let upload_seq = Arc::new(AtomicUsize::new(1));

        let srv_addr = addr.clone();
        let srv_state = Arc::clone(&state);
        let srv_seq = Arc::clone(&upload_seq);
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(stream) = conn else { break };
                let st = Arc::clone(&srv_state);
                let ad = srv_addr.clone();
                let sq = Arc::clone(&srv_seq);
                std::thread::spawn(move || {
                    let _ = handle_registry_conn(stream, &ad, &st, &sq);
                });
            }
        });

        MockRegistry { addr, state }
    }

    fn put_raw_blob(&self, repo: &str, digest: &str, bytes: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .blobs
            .insert((repo.to_owned(), digest.to_owned()), bytes);
    }

    fn put_manifest(&self, repo: &str, reference: &str, media_type: &str, bytes: Vec<u8>) {
        let digest = Digest::of(&bytes).to_string();
        let mut st = self.state.lock().unwrap();
        st.manifests.insert(
            (repo.to_owned(), reference.to_owned()),
            (media_type.to_owned(), bytes.clone()),
        );
        st.manifests
            .insert((repo.to_owned(), digest), (media_type.to_owned(), bytes));
    }

    /// Publishes a multi-arch (`linux/amd64` + `linux/arm64`) base image with
    /// both gzip and multi-frame zstd layers under `repo:tag`.
    fn seed_multiarch_base(&self, repo: &str, tag: &str) -> Digest {
        let mut manifests_list = Vec::new();
        for (arch, variant) in [("amd64", ""), ("arm64", "v8")] {
            let layer0_tar = make_tar(&[
                ("etc/os-Arch", arch.as_bytes()),
                ("etc/base.conf", b"standalone=true\n"),
            ]);
            let layer1_tar = make_tar(&[
                (
                    "usr/share/info.txt",
                    format!("zstd-layer-{arch}\n").as_bytes(),
                ),
                (
                    "usr/share/multi.txt",
                    &"frame-data-".repeat(500).into_bytes(),
                ),
            ]);

            let l0_diff = Digest::of(&layer0_tar);
            let l1_diff = Digest::of(&layer1_tar);

            let l0_gz = gzip_bytes(&layer0_tar);
            let l1_zst = multi_frame_zstd_bytes(&layer1_tar);
            let l0_dig = Digest::of(&l0_gz);
            let l1_dig = Digest::of(&l1_zst);

            self.put_raw_blob(repo, l0_dig.as_str(), l0_gz.clone());
            self.put_raw_blob(repo, l1_dig.as_str(), l1_zst.clone());

            let mut cfg = json!({
                "architecture": arch,
                "os": "linux",
                "config": {
                    "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "BASE_READY=1"],
                    "WorkingDir": "/"
                },
                "rootfs": {
                    "type": "layers",
                    "diff_ids": [l0_diff.as_str(), l1_diff.as_str()]
                }
            });
            if !variant.is_empty() {
                cfg["variant"] = json!(variant);
            }
            let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
            let cfg_dig = Digest::of(&cfg_bytes);
            self.put_raw_blob(repo, cfg_dig.as_str(), cfg_bytes.clone());

            let manifest = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": cfg_dig.as_str(),
                    "size": cfg_bytes.len(),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": l0_dig.as_str(),
                        "size": l0_gz.len(),
                    },
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                        "digest": l1_dig.as_str(),
                        "size": l1_zst.len(),
                    }
                ]
            });
            let m_bytes = serde_json::to_vec(&manifest).unwrap();
            let m_dig = Digest::of(&m_bytes);
            self.put_manifest(
                repo,
                m_dig.as_str(),
                "application/vnd.oci.image.manifest.v1+json",
                m_bytes.clone(),
            );

            let mut plat = json!({ "os": "linux", "architecture": arch });
            if !variant.is_empty() {
                plat["variant"] = json!(variant);
            }
            manifests_list.push(json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": m_dig.as_str(),
                "size": m_bytes.len(),
                "platform": plat,
            }));
        }

        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": manifests_list,
        });
        let idx_bytes = serde_json::to_vec(&index).unwrap();
        let idx_dig = Digest::of(&idx_bytes);
        self.put_manifest(
            repo,
            tag,
            "application/vnd.oci.image.index.v1+json",
            idx_bytes,
        );
        idx_dig
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(kv), String::new()),
        })
        .collect()
}

fn write_http_reply(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    )?;
    for (k, v) in headers {
        write!(stream, "{k}: {v}\r\n")?;
    }
    write!(stream, "\r\n")?;
    if !head_only && !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn handle_registry_conn(
    mut stream: TcpStream,
    srv_addr: &str,
    state: &Arc<Mutex<RegistryState>>,
    upload_seq: &AtomicUsize,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first_line = String::new();
    if reader.read_line(&mut first_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, query_str) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let query = parse_query(query_str);

    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    // 1. Static files & redirects for `ADD <url>` and URL build contexts
    {
        let st = state.lock().unwrap();
        if let Some(loc) = st.redirects.get(path).cloned() {
            drop(st);
            return write_http_reply(
                &mut stream,
                302,
                "Found",
                &[("Location", &loc)],
                b"",
                method == "HEAD",
            );
        }
        if let Some((ct, file_bytes)) = st.http_files.get(path).cloned() {
            drop(st);
            return write_http_reply(
                &mut stream,
                200,
                "OK",
                &[
                    ("Content-Type", ct),
                    ("Last-Modified", "Wed, 15 Nov 2023 12:00:00 GMT"),
                ],
                &file_bytes,
                method == "HEAD",
            );
        }
    }

    // 2. Bearer Token Endpoint `/token`
    if path == "/token" {
        let mut st = state.lock().unwrap();
        if let Some((want_u, want_p)) = st.required_login.clone() {
            let want_hdr = format!(
                "Basic {}",
                b64::encode(format!("{want_u}:{want_p}").as_bytes())
            );
            if headers.get("authorization") != Some(&want_hdr) {
                return write_http_reply(
                    &mut stream,
                    401,
                    "Unauthorized",
                    &[("Content-Type", "application/json")],
                    br#"{"details":"bad credentials"}"#,
                    false,
                );
            }
        }
        let scope = query.get("scope").cloned().unwrap_or_default();
        st.token_requests.push(scope.clone());
        let tok_payload = serde_json::to_vec(&json!({
            "token": format!("mock-jwt::{scope}"),
            "expires_in": 600,
        }))
        .unwrap();
        drop(st);
        return write_http_reply(
            &mut stream,
            200,
            "OK",
            &[("Content-Type", "application/json")],
            &tok_payload,
            false,
        );
    }

    // 3. `/v2/` root ping
    if path == "/v2/" || path == "/v2" {
        let need_auth = state.lock().unwrap().required_login.is_some();
        if need_auth && !headers.contains_key("authorization") {
            let chal = format!(r#"bearer Realm="http://{srv_addr}/token",Service="mock-registry""#);
            return write_http_reply(
                &mut stream,
                401,
                "Unauthorized",
                &[("WWW-Authenticate", &chal)],
                br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#,
                method == "HEAD",
            );
        }
        return write_http_reply(&mut stream, 200, "OK", &[], b"{}", method == "HEAD");
    }

    // 4. Parse `/v2/<repo>/(manifests|blobs)/...`
    let Some(v2_rest) = path.strip_prefix("/v2/") else {
        return write_http_reply(
            &mut stream,
            404,
            "Not Found",
            &[],
            b"not found",
            method == "HEAD",
        );
    };

    let (repo, op_kind, op_tail) = if let Some((r, tail)) = v2_rest.rsplit_once("/manifests/") {
        (r, "manifests", tail)
    } else if let Some((r, tail)) = v2_rest.rsplit_once("/blobs/uploads/") {
        (r, "uploads", tail)
    } else if let Some((r, tail)) = v2_rest.rsplit_once("/blobs/") {
        (r, "blobs", tail)
    } else {
        return write_http_reply(
            &mut stream,
            404,
            "Not Found",
            &[],
            b"bad v2 path",
            method == "HEAD",
        );
    };

    let requires_push = matches!((method, op_kind), ("POST" | "PUT", _));
    let required_action = if requires_push { "push" } else { "pull" };
    let challenge_actions = if requires_push { "pull,push" } else { "pull" };

    // Verify Bearer token!
    let token_valid = headers
        .get("authorization")
        .and_then(|h| h.strip_prefix("Bearer mock-jwt::"))
        .is_some_and(|scope_str| {
            scope_str.starts_with(&format!("repository:{repo}:"))
                && scope_str.contains(required_action)
        });
    if !token_valid {
        let chal = format!(
            r#"bearer Realm="http://{srv_addr}/token",Service="mock-registry",scope="repository:{repo}:{challenge_actions}""#
        );
        return write_http_reply(
            &mut stream,
            401,
            "Unauthorized",
            &[("WWW-Authenticate", &chal)],
            br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#,
            method == "HEAD",
        );
    }

    match (method, op_kind) {
        ("GET" | "HEAD", "manifests") => {
            let st = state.lock().unwrap();
            let Some((mt, m_bytes)) = st
                .manifests
                .get(&(repo.to_owned(), op_tail.to_owned()))
                .cloned()
            else {
                return write_http_reply(
                    &mut stream,
                    404,
                    "Not Found",
                    &[],
                    br#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#,
                    method == "HEAD",
                );
            };
            drop(st);
            let dig = Digest::of(&m_bytes).to_string();
            write_http_reply(
                &mut stream,
                200,
                "OK",
                &[("Content-Type", &mt), ("Docker-Content-Digest", &dig)],
                &m_bytes,
                method == "HEAD",
            )
        }
        ("HEAD", "blobs") => {
            let mut st = state.lock().unwrap();
            if let Some(b) = st
                .blobs
                .get(&(repo.to_owned(), op_tail.to_owned()))
                .cloned()
            {
                st.head_blob_hits += 1;
                drop(st);
                write_http_reply(
                    &mut stream,
                    200,
                    "OK",
                    &[
                        ("Content-Type", "application/octet-stream"),
                        ("Docker-Content-Digest", op_tail),
                    ],
                    &b,
                    true,
                )
            } else {
                write_http_reply(&mut stream, 404, "Not Found", &[], b"", true)
            }
        }
        ("GET", "blobs") => {
            let mut st = state.lock().unwrap();
            let Some(b) = st
                .blobs
                .get(&(repo.to_owned(), op_tail.to_owned()))
                .cloned()
            else {
                return write_http_reply(
                    &mut stream,
                    404,
                    "Not Found",
                    &[],
                    b"missing blob",
                    false,
                );
            };
            st.blob_gets.push((repo.to_owned(), op_tail.to_owned()));
            let cut = st
                .truncated_blob_gets
                .get_mut(op_tail)
                .is_some_and(|left| {
                    if *left == 0 {
                        false
                    } else {
                        *left -= 1;
                        true
                    }
                });
            drop(st);
            if cut {
                // Half the body, then a malformed chunk: the client keeps the
                // prefix it decoded and then sees a transport error, as a
                // connection dropping mid-layer gives it.
                let half = &b[..b.len() / 2];
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                    half.len()
                )?;
                stream.write_all(half)?;
                stream.write_all(b"\r\nnot-a-chunk\r\n")?;
                stream.flush()?;
                return Ok(());
            }
            write_http_reply(
                &mut stream,
                200,
                "OK",
                &[("Content-Type", "application/octet-stream")],
                &b,
                false,
            )
        }
        ("POST", "uploads") if op_tail.is_empty() => {
            let id = format!("up-{}", upload_seq.fetch_add(1, Ordering::Relaxed));
            state
                .lock()
                .unwrap()
                .uploads
                .insert(id.clone(), repo.to_owned());
            // Relative Location WITH `?_state=` query parameter, matching CNCF distribution:2!
            let loc = format!("/v2/{repo}/blobs/uploads/{id}?_state= uploadtoken");
            let loc = loc.replace(' ', "");
            write_http_reply(
                &mut stream,
                202,
                "Accepted",
                &[("Location", &loc)],
                b"",
                false,
            )
        }
        ("PUT", "uploads") => {
            let mut st = state.lock().unwrap();
            let Some(up_repo) = st.uploads.remove(op_tail) else {
                return write_http_reply(
                    &mut stream,
                    404,
                    "Not Found",
                    &[],
                    b"unknown upload",
                    false,
                );
            };
            if up_repo != repo {
                return write_http_reply(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    b"repo mismatch",
                    false,
                );
            }
            let want_digest = query.get("digest").cloned().unwrap_or_default();
            let got_digest = Digest::of(&body).to_string();
            if want_digest != got_digest {
                return write_http_reply(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    b"DIGEST_INVALID",
                    false,
                );
            }
            st.blobs.insert((repo.to_owned(), got_digest.clone()), body);
            st.uploaded_blob_digests.push(got_digest.clone());
            drop(st);
            write_http_reply(
                &mut stream,
                201,
                "Created",
                &[("Docker-Content-Digest", &got_digest)],
                b"",
                false,
            )
        }
        ("PUT", "manifests") => {
            let ct = headers
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| "application/vnd.oci.image.manifest.v1+json".into());
            let m_val: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    return write_http_reply(
                        &mut stream,
                        400,
                        "Bad Request",
                        &[],
                        b"bad json",
                        false,
                    );
                }
            };
            let mut st = state.lock().unwrap();
            let is_index = ct.contains("index")
                || ct.contains("manifest.list")
                || m_val.get("manifests").is_some_and(Value::is_array);
            if is_index {
                for desc in m_val["manifests"].as_array().into_iter().flatten() {
                    let child_dig = desc["digest"].as_str().unwrap_or_default();
                    if !st
                        .manifests
                        .contains_key(&(repo.to_owned(), child_dig.to_owned()))
                    {
                        return write_http_reply(
                            &mut stream,
                            400,
                            "Bad Request",
                            &[],
                            b"MANIFEST_UNKNOWN",
                            false,
                        );
                    }
                }
            } else {
                let cfg_dig = m_val["config"]["digest"].as_str().unwrap_or_default();
                if !st
                    .blobs
                    .contains_key(&(repo.to_owned(), cfg_dig.to_owned()))
                {
                    return write_http_reply(
                        &mut stream,
                        400,
                        "Bad Request",
                        &[],
                        b"CONFIG_BLOB_UNKNOWN",
                        false,
                    );
                }
                for l in m_val["layers"].as_array().into_iter().flatten() {
                    let l_dig = l["digest"].as_str().unwrap_or_default();
                    if !st.blobs.contains_key(&(repo.to_owned(), l_dig.to_owned())) {
                        return write_http_reply(
                            &mut stream,
                            400,
                            "Bad Request",
                            &[],
                            b"LAYER_BLOB_UNKNOWN",
                            false,
                        );
                    }
                }
            }
            let m_dig = Digest::of(&body).to_string();
            st.manifests.insert(
                (repo.to_owned(), op_tail.to_owned()),
                (ct.clone(), body.clone()),
            );
            st.manifests
                .insert((repo.to_owned(), m_dig.clone()), (ct, body));
            st.pushed_manifests
                .push((repo.to_owned(), op_tail.to_owned(), m_dig.clone()));
            drop(st);
            write_http_reply(
                &mut stream,
                201,
                "Created",
                &[("Docker-Content-Digest", &m_dig)],
                b"",
                false,
            )
        }
        _ => write_http_reply(&mut stream, 405, "Method Not Allowed", &[], b"", false),
    }
}

// ---- Tests ----

#[test]
fn e2e_standalone_pull_multiarch_add_url_build_and_push_with_dedup() {
    let dir = TempDir::new("reg-standalone-e2e");
    let registry = MockRegistry::start(Some(("ci-bot", "s3cr3t-token")));
    registry.seed_multiarch_base("base/runtime", "3.21");

    // Seed a redirected `.tar.gz` archive for `ADD http://.../redirect-bundle /opt/bundle/`
    let add_archive = gzip_bytes(&make_tar(&[(
        "plugin/manifest.txt",
        b"loaded-via-http-add\n",
    )]));
    {
        let mut st = registry.state.lock().unwrap();
        st.redirects.insert(
            "/redirect-bundle".into(),
            format!("http://{}/static/bundle.tar.gz", registry.addr),
        );
        st.http_files.insert(
            "/static/bundle.tar.gz".into(),
            ("application/gzip", add_archive),
        );
    }

    // Set up `$DOCKER_CONFIG/config.json` + a custom `docker-credential-mockhelper` binary on PATH!
    let docker_cfg = dir.path().join("docker-cfg");
    let bin_dir = dir.path().join("helper-bin");
    fs::create_dir_all(&docker_cfg).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let helper_script = bin_dir.join("docker-credential-mockhelper");
    fs::write(
        &helper_script,
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"Username\":\"ci-bot\",\"Secret\":\"s3cr3t-token\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&helper_script, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        docker_cfg.join("config.json"),
        serde_json::to_vec_pretty(&json!({
            "credHelpers": {
                registry.addr.as_str(): "mockhelper"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // Prepare build context
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(ctx.join("app")).unwrap();
    fs::write(ctx.join("app/server.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        format!(
            "\
FROM {reg}/base/runtime:3.21
ENV SERVICE_NAME=payments
WORKDIR /srv/payments
ADD --unpack=true http://{reg}/redirect-bundle /opt/bundle/
COPY app/server.sh ./server.sh
",
            reg = registry.addr
        ),
    )
    .unwrap();

    let forge_state = dir.path().join("forge-state");
    let target_v1 = format!("{}/team/app:v1", registry.addr);
    let iid_file = dir.path().join("v1.iid");

    // 1. Run end-to-end `kiri-forge build --standalone -t 127.0.0.1:<port>/team/app:v1 --push .`
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", &forge_state)
        .env("DOCKER_CONFIG", &docker_cfg)
        .env("PATH", &path_env)
        .args([
            "build",
            "--standalone",
            "-t",
            &target_v1,
            "--iidfile",
            iid_file.to_str().unwrap(),
            "--push",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "standalone build+push failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr_v1 = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_v1.contains(&format!("pushed {target_v1} (sha256:")),
        "expected pushed manifest digest in stderr, got:\n{stderr_v1}"
    );

    // Verify pushed manifest, config, and every layer blob in the mock registry!
    let (pushed_manifest_bytes, pushed_cfg_bytes, merged_files, uploaded_after_v1) = {
        let st = registry.state.lock().unwrap();
        let (mt, m_bytes) = st
            .manifests
            .get(&("team/app".into(), "v1".into()))
            .expect("v1 manifest must be pushed")
            .clone();
        assert_eq!(mt, "application/vnd.oci.image.manifest.v1+json");

        let m_val: Value = serde_json::from_slice(&m_bytes).unwrap();
        let cfg_dig = m_val["config"]["digest"].as_str().unwrap();
        assert_eq!(cfg_dig, fs::read_to_string(&iid_file).unwrap().trim());
        let cfg_bytes = st
            .blobs
            .get(&("team/app".into(), cfg_dig.to_owned()))
            .expect("config blob uploaded")
            .clone();
        assert_eq!(Digest::of(&cfg_bytes).as_str(), cfg_dig);

        let cfg_val: Value = serde_json::from_slice(&cfg_bytes).unwrap();
        let diff_ids: Vec<&str> = cfg_val["rootfs"]["diff_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let layers = m_val["layers"].as_array().unwrap();
        assert_eq!(layers.len(), diff_ids.len());
        assert_eq!(
            layers.len(),
            5,
            "2 base layers (gzip + zstd) + 1 WORKDIR layer + 1 ADD layer + 1 COPY layer"
        );

        let mut merged = HashMap::new();
        for (l_desc, want_diff) in layers.iter().zip(diff_ids) {
            assert!(matches!(l_desc["mediaType"].as_str(), Some("application/vnd.oci.image.layer.v1.tar+gzip" | "application/vnd.oci.image.layer.v1.tar+zstd")));
            let c_dig = l_desc["digest"].as_str().unwrap();
            let c_size = l_desc["size"].as_u64().unwrap();
            let c_blob = st
                .blobs
                .get(&("team/app".into(), c_dig.to_owned()))
                .expect("layer blob uploaded");
            assert_eq!(c_blob.len() as u64, c_size);
            assert_eq!(Digest::of(c_blob).as_str(), c_dig);

            let mut tar_bytes = Vec::new();
            if l_desc["mediaType"] == "application/vnd.oci.image.layer.v1.tar+zstd" {
                let mut remaining = c_blob.as_slice();
                while !remaining.is_empty() {
                    ruzstd::decoding::StreamingDecoder::new(&mut remaining).unwrap().read_to_end(&mut tar_bytes).unwrap();
                }
            } else {
                MultiGzDecoder::new(c_blob.as_slice()).read_to_end(&mut tar_bytes).unwrap();
            }
            assert_eq!(Digest::of(&tar_bytes).as_str(), want_diff);
            merged.extend(unpack_tar_files(&tar_bytes));
        }
        (m_bytes, cfg_bytes, merged, st.uploaded_blob_digests.len())
    };

    let pushed_m_digest = Digest::of(&pushed_manifest_bytes);
    assert!(
        stderr_v1.contains(pushed_m_digest.as_str()),
        "stderr should report exact manifest digest {pushed_m_digest}: {stderr_v1}"
    );
    let cfg_val: Value = serde_json::from_slice(&pushed_cfg_bytes).unwrap();
    assert_eq!(cfg_val["config"]["WorkingDir"], "/srv/payments");
    assert!(
        cfg_val["config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "SERVICE_NAME=payments")
    );
    assert_eq!(
        merged_files.get("etc/os-Arch").map(Vec::as_slice),
        Some(host_arch().as_bytes())
    );
    assert_eq!(
        merged_files.get("usr/share/info.txt").map(Vec::as_slice),
        Some(format!("zstd-layer-{}\n", host_arch()).as_bytes())
    );
    assert_eq!(
        merged_files
            .get("opt/bundle/plugin/manifest.txt")
            .map(Vec::as_slice),
        Some(&b"loaded-via-http-add\n"[..])
    );
    assert_eq!(
        merged_files
            .get("srv/payments/server.sh")
            .map(Vec::as_slice),
        Some(&b"#!/bin/sh\necho ok\n"[..])
    );
    assert_eq!(
        uploaded_after_v1, 6,
        "5 compressed layers + 1 config blob uploaded on initial push"
    );

    // 2. Push same image to `:v2` via `-o type=registry,dest=...` AND `:v3` via `-o type=image,name=...,push=true`
    //    and verify `HEAD` blob deduplication skips 100% of blob uploads!
    let target_v2 = format!("{}/team/app:v2", registry.addr);
    let out2 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &forge_state)
        .env("DOCKER_CONFIG", &docker_cfg)
        .env("PATH", &path_env)
        .args([
            "build",
            "--standalone",
            "-o",
            &format!("type=registry,dest={target_v2}"),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "type=registry push failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let target_v3 = format!("{}/team/app:v3", registry.addr);
    let out3 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &forge_state)
        .env("DOCKER_CONFIG", &docker_cfg)
        .env("PATH", &path_env)
        .args([
            "build",
            "--standalone",
            "-o",
            &format!("type=image,name={target_v3},push=true"),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out3.status.success(),
        "type=image,push=true failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );

    {
        let st = registry.state.lock().unwrap();
        assert_eq!(
            st.uploaded_blob_digests.len(),
            uploaded_after_v1,
            "HEAD blob dedup must skip re-uploading all 6 existing blobs on v2 and v3!"
        );
        assert!(
            st.head_blob_hits >= 12,
            "expected HEAD hits for v2 and v3 pushes, got {}",
            st.head_blob_hits
        );
        assert!(st.manifests.contains_key(&("team/app".into(), "v2".into())));
        assert!(st.manifests.contains_key(&("team/app".into(), "v3".into())));
    }

    // 3. Test pulling our newly pushed `team/app:v1` image in a fresh downstream build
    //    using a remote HTTP `.tar.gz` URL build context AND `$DOCKER_CONFIG` inline `auth`!
    let inline_docker_cfg = dir.path().join("inline-docker-cfg");
    fs::create_dir_all(&inline_docker_cfg).unwrap();
    fs::write(
        inline_docker_cfg.join("config.json"),
        serde_json::to_vec(&json!({
            "auths": {
                format!("http://{}/", registry.addr): {
                    "auth": b64::encode(b"ci-bot:s3cr3t-token")
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let remote_ctx_tgz = gzip_bytes(&make_tar(&[
        (
            "Dockerfile",
            format!("FROM {target_v1}\nCOPY extra.txt /srv/payments/extra.txt\n").as_bytes(),
        ),
        ("extra.txt", b"from-remote-url-context\n"),
    ]));
    registry.state.lock().unwrap().http_files.insert(
        "/ctx/downstream.tar.gz".into(),
        ("application/gzip", remote_ctx_tgz),
    );

    let downstream_local = dir.path().join("downstream-rootfs");
    let xdg_data = dir.path().join("xdg-data");
    // SAFETY: `geteuid` has no preconditions.
    let is_root = unsafe { libc::geteuid() } == 0;
    let mut cmd4 = Command::new(bin());
    cmd4.env_remove("KIRI_FORGE_STATE")
        .env("XDG_DATA_HOME", &xdg_data)
        .env("DOCKER_CONFIG", &inline_docker_cfg);
    let expected_state = if is_root {
        let s = dir.path().join("root-state");
        cmd4.env("KIRI_FORGE_STATE", &s);
        s
    } else {
        xdg_data.join("kiri-forge")
    };
    let out4 = cmd4
        .args([
            "build",
            "--standalone",
            "-o",
            &format!("type=local,dest={}", downstream_local.display()),
            &format!("http://{}/ctx/downstream.tar.gz", registry.addr),
        ])
        .output()
        .unwrap();
    assert!(
        out4.status.success(),
        "remote URL context build failed:\n{}",
        String::from_utf8_lossy(&out4.stderr)
    );
    assert_eq!(
        fs::read(downstream_local.join("srv/payments/server.sh")).unwrap(),
        b"#!/bin/sh\necho ok\n"
    );
    assert_eq!(
        fs::read(downstream_local.join("srv/payments/extra.txt")).unwrap(),
        b"from-remote-url-context\n"
    );
    assert!(
        expected_state.join("store/registry-cache/blobs").is_dir(),
        "state_root/store/registry-cache must be populated"
    );
}

#[test]
fn rejects_corrupted_blob_digest_bad_diff_id_and_gzip_trailing_garbage() {
    let dir = TempDir::new("reg-tamper-checks");
    let registry = MockRegistry::start(None);
    let plat = Platform {
        os: "linux".into(),
        architecture: "amd64".into(),
        variant: String::new(),
    };

    let good_tar = make_tar(&[("hello.txt", b"authentic\n")]);
    let other_tar = make_tar(&[("hello.txt", b"tampered!\n")]);
    let good_diff = Digest::of(&good_tar);
    let good_gz = gzip_bytes(&good_tar);
    let good_gz_dig = Digest::of(&good_gz);

    let cfg = json!({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": { "type": "layers", "diff_ids": [good_diff.as_str()] }
    });
    let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
    let cfg_dig = Digest::of(&cfg_bytes);

    // Case 1: Compressed blob bytes do not match `layer.digest`
    {
        registry.put_raw_blob("evil/bad-digest", cfg_dig.as_str(), cfg_bytes.clone());
        let mut flipped = good_gz.clone();
        *flipped.last_mut().unwrap() ^= 0xff;
        registry.put_raw_blob("evil/bad-digest", good_gz_dig.as_str(), flipped);
        let m = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig.as_str(), "size": cfg_bytes.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": good_gz_dig.as_str(), "size": good_gz.len() }]
        }))
        .unwrap();
        registry.put_manifest(
            "evil/bad-digest",
            "latest",
            "application/vnd.oci.image.manifest.v1+json",
            m,
        );

        let store = LocalStore::open(&dir.path().join("s1")).unwrap();
        let client = RegistryClient::new(RegistryConfig::default());
        let err = client
            .pull(
                &store,
                &format!("{}/evil/bad-digest:latest", registry.addr),
                &plat,
            )
            .unwrap_err();
        assert!(
            matches!(err, kiri_forge::ports::Error::Mismatch(_)),
            "expected Mismatch on corrupted gzip stream, got {err:?}"
        );
        assert!(store.find_layer(&good_diff).unwrap().is_none());
    }

    // Case 2: Valid gzip & valid compressed `layer.digest`, but unpacks to wrong `diff_id`!
    {
        let wrong_gz = gzip_bytes(&other_tar);
        let wrong_gz_dig = Digest::of(&wrong_gz);
        registry.put_raw_blob("evil/bad-diffid", cfg_dig.as_str(), cfg_bytes.clone());
        registry.put_raw_blob("evil/bad-diffid", wrong_gz_dig.as_str(), wrong_gz.clone());
        let m = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig.as_str(), "size": cfg_bytes.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": wrong_gz_dig.as_str(), "size": wrong_gz.len() }]
        }))
        .unwrap();
        registry.put_manifest(
            "evil/bad-diffid",
            "latest",
            "application/vnd.oci.image.manifest.v1+json",
            m,
        );

        let store = LocalStore::open(&dir.path().join("s2")).unwrap();
        let client = RegistryClient::new(RegistryConfig::default());
        let err = client
            .pull(
                &store,
                &format!("{}/evil/bad-diffid:latest", registry.addr),
                &plat,
            )
            .unwrap_err();
        assert!(
            matches!(err, kiri_forge::ports::Error::Mismatch(_)),
            "expected Mismatch on diff_id mismatch, got {err:?}"
        );
        assert!(store.find_layer(&good_diff).unwrap().is_none());
        assert!(store.find_layer(&Digest::of(&other_tar)).unwrap().is_none());
    }

    // Case 3: Valid gzip stream + trailing non-gzip polyglot bytes with matching compressed `layer.digest`!
    {
        let mut polyglot = good_gz.clone();
        polyglot.extend_from_slice(b"trailing-smuggled-bytes");
        let poly_dig = Digest::of(&polyglot);
        registry.put_raw_blob("evil/polyglot", cfg_dig.as_str(), cfg_bytes.clone());
        registry.put_raw_blob("evil/polyglot", poly_dig.as_str(), polyglot.clone());
        let m = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig.as_str(), "size": cfg_bytes.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": poly_dig.as_str(), "size": polyglot.len() }]
        }))
        .unwrap();
        registry.put_manifest(
            "evil/polyglot",
            "latest",
            "application/vnd.oci.image.manifest.v1+json",
            m,
        );

        let store = LocalStore::open(&dir.path().join("s3")).unwrap();
        let client = RegistryClient::new(RegistryConfig::default());
        let err = client
            .pull(
                &store,
                &format!("{}/evil/polyglot:latest", registry.addr),
                &plat,
            )
            .unwrap_err();
        assert!(
            matches!(err, kiri_forge::ports::Error::Mismatch(_)),
            "expected Mismatch on trailing garbage after gzip stream, got {err:?}"
        );
        assert!(store.find_layer(&good_diff).unwrap().is_none());
    }
    // Push-only builds defer validation until the destination HEAD misses.
    for case in ["bad-digest", "bad-diffid", "polyglot"] {
        let ctx = dir.path().join(format!("push-{case}"));
        fs::create_dir_all(&ctx).unwrap();
        fs::write(ctx.join("Dockerfile"), format!("FROM {}/evil/{case}:latest\n", registry.addr)).unwrap();
        let state = dir.path().join(format!("push-state-{case}"));
        let target = format!("{}/rejected/{case}:latest", registry.addr);
        let output = Command::new(bin()).env("KIRI_FORGE_STATE", &state)
            .args(["build", "--standalone", "--platform", "linux/amd64", "--push", "-t", &target])
            .arg(&ctx).output().unwrap();
        assert!(!output.status.success(), "corrupt {case} accepted by deferred push");
        assert!(!registry.state.lock().unwrap().manifests.contains_key(&(format!("rejected/{case}"), "latest".into())));
        assert_eq!(fs::read_dir(state.join("store/layers")).unwrap().count(), 0);
    }

}

#[allow(dead_code)]
fn _keep_path_import(_: &Path) {}

#[test]
fn oci_dir_checked_first_then_registry_fallback_and_auto_standalone_push() {
    let dir = TempDir::new("oci-dir-plus-registry");
    let registry = MockRegistry::start(None);
    registry.seed_multiarch_base("remote/tools", "2.0");

    let oci_dir = dir.path().join("local-oci");
    let arch = host_arch();
    support::oci::write_layout(
        &oci_dir,
        &[support::oci::TestImage {
            name: "local-only:1".into(),
            platform: Platform {
                os: "linux".into(),
                architecture: arch.into(),
                variant: if arch == "arm64" {
                    "v8".into()
                } else {
                    String::new()
                },
            },
            layers: vec![make_tar(&[("local/greeting.txt", b"from-oci-dir\n")])],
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
            "\
FROM local-only:1 AS first
FROM {reg}/remote/tools:2.0
COPY --from=first /local/greeting.txt /combined/greeting.txt
",
            reg = registry.addr
        ),
    )
    .unwrap();

    // Notice NO `--standalone` flag here: `--push` + `--oci-dir` works directly!
    let pushed_ref = format!("{}/combined/out:latest", registry.addr);
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--oci-dir",
            oci_dir.to_str().unwrap(),
            "-t",
            &pushed_ref,
            "--push",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "hybrid --oci-dir + registry build failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        registry
            .state
            .lock()
            .unwrap()
            .manifests
            .contains_key(&("combined/out".into(), "latest".into()))
    );
}

#[test]
fn e2e_multiplatform_push_with_inline_cache_and_images_index() {
    let dir = TempDir::new("e2e-multiarch-push");
    let registry = MockRegistry::start(None);
    registry.seed_multiarch_base("base/runtime", "3.21");

    let state = dir.path().join("state");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("payload.txt"), b"multi-arch-app\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        format!(
            "\
FROM {reg}/base/runtime:3.21
ARG TARGETARCH
WORKDIR /srv
COPY payload.txt /srv/payload.txt
ENV BUILT_ARCH=${{TARGETARCH}}
",
            reg = registry.addr
        ),
    )
    .unwrap();

    let target_ref = format!("{}/org/app:multi", registry.addr);
    let iid_file = dir.path().join("multi.iid");
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "--platform",
            "linux/amd64,linux/arm64",
            "-t",
            &target_ref,
            "--cache-to",
            "type=inline",
            "--push",
            "--iidfile",
            iid_file.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "multi-platform push failed:\n{stderr}");

    let idx_iid = fs::read_to_string(&iid_file).unwrap().trim().to_owned();
    assert!(idx_iid.starts_with("sha256:"));
    let pushed_prefix = format!("pushed {target_ref} (");
    let pushed_digest = stderr
        .lines()
        .find_map(|l| l.strip_prefix(&pushed_prefix)?.strip_suffix(')'))
        .expect("stderr should report pushed multi-platform index digest")
        .to_owned();

    // Inspect the pushed OCI Image Index and both platform child manifests in MockRegistry.
    let (idx_mt, idx_bytes, pushed_manifests, amd_cfg, arm_cfg, amd_ann, arm_ann) = {
        let st = registry.state.lock().unwrap();
        let (mt, bytes) = st
            .manifests
            .get(&("org/app".into(), "multi".into()))
            .expect("multi-platform index must be pushed to :multi")
            .clone();
        assert_eq!(Digest::of(&bytes).as_str(), pushed_digest);
        let idx_val: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(idx_val["mediaType"], OCI_INDEX);
        let entries = idx_val["manifests"].as_array().unwrap();
        assert_eq!(entries.len(), 2, "expected 2 platform manifests: {idx_val}");

        let find_plat = |arch: &str| {
            entries
                .iter()
                .find(|m| m["platform"]["architecture"].as_str() == Some(arch))
                .expect("platform entry missing")
        };
        let amd_desc = find_plat("amd64");
        let arm_desc = find_plat("arm64");
        assert_eq!(amd_desc["platform"]["os"], "linux");
        assert_eq!(arm_desc["platform"]["os"], "linux");
        assert_eq!(arm_desc["platform"]["architecture"], "arm64");

        let read_child = |digest: &str| {
            let (cm_mt, cm_bytes) = st
                .manifests
                .get(&("org/app".into(), digest.to_owned()))
                .expect("child platform manifest must be PUT before index")
                .clone();
            assert_eq!(cm_mt, OCI_MANIFEST);
            let cm: Value = serde_json::from_slice(&cm_bytes).unwrap();
            let cfg_d = cm["config"]["digest"].as_str().unwrap().to_owned();
            let cfg_b = st.blobs.get(&("org/app".into(), cfg_d)).unwrap().clone();
            let cfg_v: Value = serde_json::from_slice(&cfg_b).unwrap();
            let inline_ann = cm["annotations"][INLINE_CACHE_ANNOTATION]
                .as_str()
                .map(str::to_owned);
            (cfg_v, inline_ann)
        };

        let (amd_cfg, amd_ann) = read_child(amd_desc["digest"].as_str().unwrap());
        let (arm_cfg, arm_ann) = read_child(arm_desc["digest"].as_str().unwrap());
        (
            mt,
            bytes,
            st.pushed_manifests.clone(),
            amd_cfg,
            arm_cfg,
            amd_ann,
            arm_ann,
        )
    };

    assert_eq!(idx_mt, OCI_INDEX);
    assert!(!idx_bytes.is_empty());
    assert_eq!(amd_cfg["architecture"], "amd64");
    assert_eq!(arm_cfg["architecture"], "arm64");
    assert!(
        amd_cfg["config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "BUILT_ARCH=amd64")
    );
    assert!(
        arm_cfg["config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "BUILT_ARCH=arm64")
    );
    assert!(
        amd_ann.is_some() && arm_ann.is_some(),
        "both child manifests must carry inline cache annotations"
    );
    assert!(
        pushed_manifests.len() >= 3,
        "expected 2 platform manifests + 1 multi-arch index pushed, got {pushed_manifests:?}"
    );

    // `kiri-forge images --json` records the multi-platform OCI index too.
    let imgs_out = Command::new(bin())
        .args(["images", "--json", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(imgs_out.status.success());
    let imgs: Vec<Value> = serde_json::from_slice(&imgs_out.stdout).unwrap();
    assert!(
        imgs.iter().any(|img| {
            img["is_index"] == true
                && img["platform"]
                    .as_str()
                    .is_some_and(|p| p.contains("linux/amd64") && p.contains("linux/arm64"))
        }),
        "expected multi-arch index in `images --json`: {imgs:?}"
    );

    // Verify a completely clean machine imports inline cache straight from `:multi`!
    let clean_state = dir.path().join("clean-inline-state");
    let out_cached = Command::new(bin())
        .env("KIRI_FORGE_STATE", &clean_state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "--platform",
            &format!("linux/{}", host_arch()),
            "--cache-from",
            &format!("type=registry,ref={target_ref}"),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr_cached = String::from_utf8_lossy(&out_cached.stderr);
    assert!(
        out_cached.status.success(),
        "inline cache import from multi-arch index failed:\n{stderr_cached}"
    );
    assert!(
        stderr_cached.contains("CACHED"),
        "expected inline cache from pushed multi-arch index to cache COPY step:\n{stderr_cached}"
    );
}

#[test]
fn e2e_registry_cache_max_wipe_state_and_lazy_cache_from_hit() {
    let dir = TempDir::new("e2e-reg-cache-lazy");
    let registry = MockRegistry::start(None);
    registry.seed_multiarch_base("base/runtime", "3.21");

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("input.txt"), b"stage-artifact-v1\n").unwrap();
    fs::write(ctx.join("unused.txt"), b"intermediate-max-layer\n").unwrap();
    let dockerfile = format!(
        "\
FROM {reg}/base/runtime:3.21 AS builder
WORKDIR /work
COPY input.txt /work/input.txt
COPY unused.txt /work/unused.txt

FROM scratch
COPY --from=builder /work/input.txt /out/input.txt
",
        reg = registry.addr
    );
    fs::write(ctx.join("Dockerfile"), &dockerfile).unwrap();

    let state = dir.path().join("forge-state");
    let cache_ref = format!("{}/org/app:buildcache", registry.addr);
    let image_ref = format!("{}/org/app:v1", registry.addr);
    let iid1 = dir.path().join("1.iid");

    // 1. Cold build exporting remote registry cache (`type=registry,ref=...,mode=max`).
    let out1 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "-t",
            &image_ref,
            "--iidfile",
            iid1.to_str().unwrap(),
            "--cache-to",
            &format!("type=registry,ref={cache_ref},mode=max"),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "cache-to type=registry failed:\n{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let digest1 = fs::read_to_string(&iid1).unwrap().trim().to_owned();

    // Confirm MockRegistry holds the BuildKit cache config manifest & compressed layer blobs.
    {
        let st = registry.state.lock().unwrap();
        let (ct, cm_bytes) = st
            .manifests
            .get(&("org/app".into(), "buildcache".into()))
            .expect("cache manifest must be pushed to :buildcache");
        assert_eq!(ct, OCI_MANIFEST);
        let cm: Value = serde_json::from_slice(cm_bytes).unwrap();
        assert_eq!(cm["config"]["mediaType"], CACHE_CONFIG_MEDIA_TYPE);
        assert!(
            cm["layers"].as_array().is_some_and(|l| l.len() >= 2),
            "expected mode=max cache manifest to upload layer blobs: {cm}"
        );
    }

    // 2. Completely wipe `KIRI_FORGE_STATE` and rebuild via CLI with `--cache-from type=registry`.
    fs::remove_dir_all(&state).unwrap();
    let iid2 = dir.path().join("2.iid");
    let out_tar = dir.path().join("rebuilt.tar");
    let out2 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "-t",
            &image_ref,
            "--iidfile",
            iid2.to_str().unwrap(),
            "--cache-from",
            &format!("type=registry,ref={cache_ref}"),
            "-o",
            &format!("type=tar,dest={}", out_tar.display()),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        out2.status.success(),
        "cache-from type=registry rebuild failed:\n{stderr2}"
    );
    let digest2 = fs::read_to_string(&iid2).unwrap().trim().to_owned();
    assert_eq!(
        digest1, digest2,
        "cached rebuild must produce exact same image ID"
    );
    assert!(
        stderr2.contains("CACHED"),
        "expected 100% cache hit in stderr:\n{stderr2}"
    );
    assert!(
        !stderr2.lines().any(|l| l.contains("DONE ")
            && (l.contains("COPY input.txt")
                || l.contains("COPY unused.txt")
                || l.contains("COPY --from=builder"))),
        "cached build must NOT re-execute COPY steps:\n{stderr2}"
    );

    // Verify exported image tar actually has `/out/input.txt` from lazily pulled cache layer!
    let mut exported_file = None;
    for e in tar::Archive::new(fs::File::open(&out_tar).unwrap())
        .entries()
        .unwrap()
    {
        let mut e = e.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        if name.ends_with(".tar") && !name.ends_with("manifest.json") {
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            let files = unpack_tar_files(&buf);
            if let Some(v) = files.get("out/input.txt") {
                exported_file = Some(v.clone());
            }
        }
    }
    assert_eq!(exported_file.as_deref(), Some(&b"stage-artifact-v1\n"[..]));

    // 3. Prove `import_cache_metadata_from_registry` + `LazyCacheStore` fetches ONLY config upfront
    //    and downloads matched cached layers lazily (plus works with ForbidRunRunner)!
    #[derive(Debug)]
    struct ForbidRunner(Arc<AtomicUsize>);
    impl StepRunner for ForbidRunner {
        fn run(
            &self,
            _step: StepRequest,
            _output: &mut dyn FnMut(Stream, &[u8]),
        ) -> Result<StepOutcome, Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Refused("ForbidRunner must not execute RUN".into()))
        }
    }

    let state3 = dir.path().join("lazy-proof-state");
    let paths3 = ensure_state_paths(Some(&state3)).unwrap();
    let store3 = Arc::new(LocalStore::open(&paths3.store).unwrap());
    let cache3 = StepCache::open(&paths3.steps).unwrap();
    let client = RegistryClient::new(RegistryConfig::default());
    let backend: Arc<dyn RegistryCacheBackend> = Arc::new(client.clone());

    registry.state.lock().unwrap().blob_gets.clear();
    let mut pending = HashMap::new();
    let stats = import_cache_metadata_from_registry(
        &cache_ref,
        backend,
        &store3,
        &cache3,
        &mut pending,
    )
    .unwrap();
    assert!(stats.imported_records >= 3);
    assert!(!pending.is_empty());

    // Metadata import MUST only fetch the cache config blob, zero layer blobs upfront!
    let gets_after_meta = registry.state.lock().unwrap().blob_gets.clone();
    assert_eq!(
        gets_after_meta.len(),
        1,
        "import_cache_metadata_from_registry must fetch ONLY cache config blob upfront, got {gets_after_meta:?}"
    );
    assert_eq!(
        store3.layers_list().len(),
        0,
        "no layer tars should exist in LocalStore before LazyCacheStore::find_layer"
    );

    let lazy_store = LazyCacheStore::new(Arc::clone(&store3), pending);
    let images3 = StandaloneImageSource::with_registry(
        None,
        None,
        RegistrySource::new(client, Some(Arc::clone(&store3))),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let runner3 = ForbidRunner(Arc::clone(&calls));
    let mut opts3 = build::Options::for_engine(Platform {
        os: "linux".into(),
        architecture: host_arch().into(),
        variant: if host_arch() == "arm64" {
            "v8".into()
        } else {
            String::new()
        },
    });
    opts3.work = dir.path().join("lazy-drv-work");
    let outcome3 = build::build(
        dockerfile.as_bytes(),
        &ctx,
        &opts3,
        Ports {
            runner: &runner3,
            store: &lazy_store,
            images: &images3,
            cache: &cache3,
        },
        &mut |_: Event<'_>| {},
    )
    .unwrap();
    let Outcome::Built(built3) = outcome3 else {
        panic!("expected Built");
    };
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(built3.steps.iter().all(|s| s.cached));
    assert!(
        !store3.layers_list().is_empty(),
        "matched cache layers must be lazily pulled into LocalStore on hit"
    );

    // 4. Verify `du --json` and `prune --all --force --json` account for and clean all
    //    standalone directories (`compressed`, `registry_cache`, `unpacked*`, `steps`, `mounts_cache`).
    fs::create_dir_all(state.join("mounts-cache/.locks")).unwrap();
    fs::write(state.join("mounts-cache/.locks/npm.lock"), b"").unwrap();
    fs::create_dir_all(state.join("mounts-cache/npm")).unwrap();
    fs::write(state.join("mounts-cache/npm/pkg.tgz"), vec![b'P'; 16 * 1024]).unwrap();

    let du_out = Command::new(bin())
        .args(["du", "--json", "--state", state.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(du_out.status.success());
    let du_val: Value = serde_json::from_slice(&du_out.stdout).unwrap();
    assert_eq!(
        du_val["mounts_cache"]["entries"], 1,
        "dot-prefixed .locks dir must not count as mount entry: {du_val}"
    );
    assert!(du_val["compressed"]["files"].is_u64());
    assert!(du_val["registry_cache"]["bytes"].as_u64().unwrap() > 0);
    assert!(du_val["steps"]["bytes"].as_u64().unwrap() > 0);

    let prune_out = Command::new(bin())
        .args([
            "prune",
            "--all",
            "--json",
            "--state",
            state.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(prune_out.status.success());
    let prune_val: Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert!(prune_val["removed_registry_cache"].as_u64().unwrap() > 0);
    assert!(prune_val["removed_mounts"].as_u64().unwrap() > 0);
    assert!(prune_val["removed_steps"].as_u64().unwrap() > 0);
}

#[test]
fn e2e_upload_redirects_307_308_201_monolithic_and_multi_challenge_auth() {
    use std::sync::atomic::AtomicBool;

    let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cdn_addr = cdn_listener.local_addr().unwrap();
    let cdn_blobs: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let leaked_auth = Arc::new(AtomicBool::new(false));
    {
        let blobs = Arc::clone(&cdn_blobs);
        let leaked = Arc::clone(&leaked_auth);
        std::thread::spawn(move || {
            for stream in cdn_listener.incoming().flatten() {
                let blobs = Arc::clone(&blobs);
                let leaked = Arc::clone(&leaked);
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let Ok(cloned) = stream.try_clone() else {
                        return;
                    };
                    let mut reader = BufReader::new(cloned);
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let method = line.split_whitespace().next().unwrap_or("");
                    let mut headers = HashMap::new();
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    if headers.contains_key("authorization") {
                        leaked.store(true, Ordering::SeqCst);
                        let _ = write_http_reply(
                            &mut stream,
                            403,
                            "Forbidden",
                            &[],
                            b"authorization leaked to cross-origin CDN",
                            false,
                        );
                        return;
                    }
                    let len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    if len > 0 && reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    if method == "PUT" {
                        blobs.lock().unwrap().push(body);
                        let _ = write_http_reply(&mut stream, 201, "Created", &[], b"", false);
                    } else {
                        let _ =
                            write_http_reply(&mut stream, 405, "Method Not Allowed", &[], b"", false);
                    }
                });
            }
        });
    }

    let reg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let manifests: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let post_count = Arc::new(AtomicUsize::new(0));
    {
        let manifests = Arc::clone(&manifests);
        let posts = Arc::clone(&post_count);
        let reg_addr_str = reg_addr.to_string();
        let cdn_addr_str = cdn_addr.to_string();
        std::thread::spawn(move || {
            for stream in reg_listener.incoming().flatten() {
                let manifests = Arc::clone(&manifests);
                let posts = Arc::clone(&posts);
                let reg_s = reg_addr_str.clone();
                let cdn_s = cdn_addr_str.clone();
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let Ok(cloned) = stream.try_clone() else {
                        return;
                    };
                    let mut reader = BufReader::new(cloned);
                    let mut first = String::new();
                    if reader.read_line(&mut first).unwrap_or(0) == 0 {
                        return;
                    }
                    let parts: Vec<&str> = first.split_whitespace().collect();
                    if parts.len() < 2 {
                        return;
                    }
                    let method = parts[0];
                    let path = parts[1].split('?').next().unwrap_or("");
                    let mut headers = HashMap::new();
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    if len > 0 && reader.read_exact(&mut body).is_err() {
                        return;
                    }

                    if path == "/token" {
                        let payload = br#"{"token":"scoped-push-jwt","expires_in":300}"#;
                        let _ = write_http_reply(
                            &mut stream,
                            200,
                            "OK",
                            &[("Content-Type", "application/json")],
                            payload,
                            false,
                        );
                        return;
                    }
                    if path == "/v2/" {
                        let _ = write_http_reply(&mut stream, 200, "OK", &[], b"{}", method == "HEAD");
                        return;
                    }
                    // Multi-challenge WWW-Authenticate on missing Bearer token (H4 + C4).
                    if headers.get("authorization").map(String::as_str) != Some("Bearer scoped-push-jwt")
                    {
                        let chal = format!(
                            r#"Basic realm="Ignored, Realm", Bearer realm="http://{reg_s}/token",service="s",scope="repository:org/app:push,pull""#
                        );
                        let _ = write_http_reply(
                            &mut stream,
                            401,
                            "Unauthorized",
                            &[("WWW-Authenticate", &chal)],
                            b"",
                            method == "HEAD",
                        );
                        return;
                    }

                    match (method, path) {
                        ("POST", "/v2/org/app/blobs/uploads/") => {
                            let n = posts.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                // First POST: 307 redirect preserving POST (C4+H5).
                                let _ = write_http_reply(
                                    &mut stream,
                                    307,
                                    "Temporary Redirect",
                                    &[("Location", "/v2/org/app/blobs/uploads/alt-start")],
                                    b"",
                                    false,
                                );
                            } else {
                                // Second POST: 201 Created completing upload immediately (L2).
                                let _ = write_http_reply(&mut stream, 201, "Created", &[], b"", false);
                            }
                        }
                        ("POST", "/v2/org/app/blobs/uploads/alt-start") => {
                            let _ = write_http_reply(
                                &mut stream,
                                202,
                                "Accepted",
                                &[("Location", "/v2/org/app/blobs/uploads/session1")],
                                b"",
                                false,
                            );
                        }
                        ("PUT", "/v2/org/app/blobs/uploads/session1") => {
                            // Cross-origin 308 Permanent Redirect: strips Authorization and preserves PUT body (C4+H5).
                            let target = format!("http://{cdn_s}/cdn-put");
                            let _ = write_http_reply(
                                &mut stream,
                                308,
                                "Permanent Redirect",
                                &[("Location", &target)],
                                b"",
                                false,
                            );
                        }
                        ("PUT", "/v2/org/app/manifests/v1") => {
                            let _ = write_http_reply(
                                &mut stream,
                                307,
                                "Temporary Redirect",
                                &[("Location", "/v2/org/app/manifests/final-v1")],
                                b"",
                                false,
                            );
                        }
                        ("PUT", "/v2/org/app/manifests/final-v1") => {
                            manifests.lock().unwrap().push(body);
                            let _ = write_http_reply(&mut stream, 201, "Created", &[], b"", false);
                        }
                        _ => {
                            let _ = write_http_reply(&mut stream, 404, "Not Found", &[], b"", false);
                        }
                    }
                });
            }
        });
    }

    let client = RegistryClient::new(RegistryConfig::default());
    let ref1 = format!("{reg_addr}/org/app:v1");
    let blob1 = b"first-blob-over-307-post-and-308-cdn-put".to_vec();
    let dig1 = Digest::of(&blob1);
    let mut r1 = std::io::Cursor::new(&blob1);
    client
        .push_blob(
            &ref1,
            &dig1,
            blob1.len() as u64,
            "application/octet-stream",
            &mut r1,
        )
        .unwrap();

    // Second push hits 201 Created directly on monolithic POST /blobs/uploads/ (L2).
    let blob2 = b"second-blob-201-created".to_vec();
    let dig2 = Digest::of(&blob2);
    let mut r2 = std::io::Cursor::new(&blob2);
    client
        .push_blob(
            &ref1,
            &dig2,
            blob2.len() as u64,
            "application/octet-stream",
            &mut r2,
        )
        .unwrap();

    // Manifest PUT follows 307 preserving method & payload (C4+H5).
    let manifest_bytes = br#"{"schemaVersion":2}"#;
    client
        .push_manifest(&ref1, OCI_MANIFEST, manifest_bytes)
        .unwrap();

    assert!(
        !leaked_auth.load(Ordering::SeqCst),
        "Authorization header MUST be stripped on cross-origin 308 redirect"
    );
    assert_eq!(cdn_blobs.lock().unwrap().as_slice(), &[blob1]);
    assert_eq!(manifests.lock().unwrap().as_slice(), &[manifest_bytes.to_vec()]);
}

#[test]
fn e2e_put_manifest_rejects_mismatched_docker_content_digest() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut r = BufReader::new(cloned);
            let mut first = String::new();
            if r.read_line(&mut first).unwrap_or(0) == 0 {
                continue;
            }
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            if len > 0 {
                let _ = r.read_exact(&mut body);
            }
            let wrong_digest = format!("sha256:{}", "0".repeat(64));
            let _ = write_http_reply(
                &mut stream,
                201,
                "Created",
                &[("Docker-Content-Digest", &wrong_digest)],
                b"",
                false,
            );
        }
    });

    let client = RegistryClient::new(RegistryConfig::default());
    let target = format!("{addr}/org/app:v1");
    let err = client
        .push_manifest(&target, OCI_MANIFEST, br#"{"schemaVersion":2}"#)
        .unwrap_err();
    assert!(
        matches!(err, Error::Mismatch(_)),
        "expected Mismatch on wrong Docker-Content-Digest header, got {err:?}"
    );
}

#[test]
fn registry_tag_cache_hits_offline_invalidates_on_missing_layer_and_pull_flag_refreshes() {
    let dir = TempDir::new("reg-tag-cache");
    let registry = MockRegistry::start(None);
    registry.seed_multiarch_base("base/app", "v1");

    let state = dir.path().join("state");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        format!("FROM {}/base/app:v1\nENV HELLO=1\n", registry.addr),
    )
    .unwrap();

    // 1. First standalone build pulls `base/app:v1` layers + populates `<store>/registry-cache/tags/`.
    let out1 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args(["build", "--standalone", "--no-cache", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "initial build failed:\n{}",
        String::from_utf8_lossy(&out1.stderr)
    );

    // 2. Replace manifest in MockRegistry with a broken missing digest or new tag to prove
    //    default build (`--pull` absent) hits verified local tag cache with ZERO network calls!
    registry
        .state
        .lock()
        .unwrap()
        .manifests
        .remove(&("base/app".into(), "v1".into()));

    let out2 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args(["build", "--standalone", "--no-cache", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "second build should resolve base/app:v1 from verified local tag cache:\n{}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // 3. `--pull` forces remote resolution even when tag cache is populated.
    let out3 = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "--pull",
            "--no-cache",
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out3.status.success(),
        "--pull must hit remote registry and detect removed tag"
    );

    // 4. Deleting a cached layer invalidates the offline tag cache (it must fall back to remote).
    let paths = ensure_state_paths(Some(&state)).unwrap();
    let store = Arc::new(LocalStore::open(&paths.store).unwrap());
    let plat = Platform {
        os: "linux".into(),
        architecture: host_arch().into(),
        variant: if host_arch() == "arm64" {
            "v8".into()
        } else {
            String::new()
        },
    };
    let mut removed_layer_tar = false;
    for entry in fs::read_dir(&paths.layers).unwrap().flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "tar") {
            fs::remove_file(&p).unwrap();
            removed_layer_tar = true;
            break;
        }
    }
    assert!(removed_layer_tar, "expected at least one layer tar in store");
    let reg_src = RegistrySource::new(
        RegistryClient::new(RegistryConfig::default()),
        Some(Arc::clone(&store)),
    );
    use kiri_forge::ports::ImageSource as _;
    assert!(
        reg_src
            .resolve(&format!("{}/base/app:v1", registry.addr), &plat)
            .is_err(),
        "tag cache must invalidate when a referenced base layer is missing from store"
    );

    // 5. Re-seed tag, repopulate tag cache, then verify `prune --all` invalidates tag cache too.
    registry.seed_multiarch_base("base/app", "v1");
    let reg_src2 = RegistrySource::new(
        RegistryClient::new(RegistryConfig::default()),
        Some(Arc::clone(&store)),
    );
    let resolved = reg_src2
        .resolve(&format!("{}/base/app:v1", registry.addr), &plat)
        .unwrap();
    assert_eq!(resolved.layers.len(), 2);
    for l in &resolved.layers {
        reg_src2.fetch_layer(&resolved, l, &mut std::io::sink()).unwrap();
    }
    drop(reg_src2);
    drop(reg_src);
    drop(store);

    use kiri_forge::store_gc::{PruneOptions, prune_store};
    prune_store(
        &paths,
        &PruneOptions {
            all: true,
            ..Default::default()
        },
    )
    .unwrap();
    registry
        .state
        .lock()
        .unwrap()
        .manifests
        .remove(&("base/app".into(), "v1".into()));
    let store_after = Arc::new(LocalStore::open(&paths.store).unwrap());
    let reg_src3 = RegistrySource::new(
        RegistryClient::new(RegistryConfig::default()),
        Some(store_after),
    );
    assert!(
        reg_src3
            .resolve(&format!("{}/base/app:v1", registry.addr), &plat)
            .is_err(),
        "prune --all must clear registry tag cache"
    );
}

#[test]
fn cli_metadata_file_reports_pushed_manifest_and_config_digests() {
    let dir = TempDir::new("reg-meta");
    let registry = MockRegistry::start(None);
    let state = dir.path().join("state");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("hello.txt"), b"hello metadata\n").unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        "FROM scratch\nCOPY hello.txt /hello.txt\n",
    )
    .unwrap();

    // 1. Local standalone build (no --push) writes config digest and image name.
    let local_meta_path = dir.path().join("local.meta.json");
    let local_iid_path = dir.path().join("local.iid");
    let local_out = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "-t",
            "local/test:1",
            "--iidfile",
            local_iid_path.to_str().unwrap(),
            "--metadata-file",
            local_meta_path.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        local_out.status.success(),
        "local standalone build failed:\n{}",
        String::from_utf8_lossy(&local_out.stderr)
    );
    let local_iid = fs::read_to_string(&local_iid_path).unwrap().trim().to_owned();
    let local_meta: Value = serde_json::from_slice(&fs::read(&local_meta_path).unwrap()).unwrap();
    assert_eq!(local_meta["containerimage.config.digest"], local_iid);
    assert!(local_meta.get("containerimage.digest").is_none());
    assert_eq!(local_meta["image.name"], "local/test:1");

    // 2. Single-platform --push writes both manifest digest and config digest to --metadata-file,
    //    while --iidfile continues to write the image config digest.
    let image_ref = format!("{}/org/demo:v1", registry.addr);
    let iid_path = dir.path().join("single.iid");
    let meta_path = dir.path().join("single.meta.json");
    let out = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "-t",
            &image_ref,
            "--push",
            "--iidfile",
            iid_path.to_str().unwrap(),
            "--metadata-file",
            meta_path.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "single-platform push failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let config_digest = fs::read_to_string(&iid_path).unwrap().trim().to_owned();
    let expected_manifest_digest = {
        let st = registry.state.lock().unwrap();
        let (_, bytes) = st
            .manifests
            .get(&("org/demo".into(), "v1".into()))
            .expect("pushed manifest must exist in MockRegistry");
        Digest::of(bytes).to_string()
    };
    assert_ne!(
        config_digest, expected_manifest_digest,
        "manifest digest must differ from config digest"
    );

    let meta: Value = serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    assert_eq!(meta["containerimage.digest"], expected_manifest_digest);
    assert_eq!(meta["containerimage.config.digest"], config_digest);
    assert_eq!(meta["image.name"], image_ref);

    // 3. Multi-platform --push writes the pushed OCI index digest to --metadata-file.
    let multi_ref = format!("{}/org/demo:multi", registry.addr);
    let multi_meta_path = dir.path().join("multi.meta.json");
    let multi_out = Command::new(bin())
        .env("KIRI_FORGE_STATE", &state)
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args([
            "build",
            "--standalone",
            "--platform",
            "linux/amd64,linux/arm64",
            "-t",
            &multi_ref,
            "--push",
            "--metadata-file",
            multi_meta_path.to_str().unwrap(),
            ctx.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        multi_out.status.success(),
        "multi-platform push failed:\n{}",
        String::from_utf8_lossy(&multi_out.stderr)
    );
    let expected_index_digest = {
        let st = registry.state.lock().unwrap();
        let (ct, bytes) = st
            .manifests
            .get(&("org/demo".into(), "multi".into()))
            .expect("pushed multi-platform index must exist in MockRegistry");
        assert_eq!(ct, OCI_INDEX);
        Digest::of(bytes).to_string()
    };
    let multi_meta: Value = serde_json::from_slice(&fs::read(&multi_meta_path).unwrap()).unwrap();
    assert_eq!(multi_meta["containerimage.digest"], expected_index_digest);
    assert_eq!(multi_meta["image.name"], multi_ref);
}

#[test]
fn push_preserves_original_base_descriptors() {
    let dir = TempDir::new("original-base-push");
    let registry = MockRegistry::start(None);
    registry.seed_multiarch_base("base/runtime", "v1");
    let client = RegistryClient::new(RegistryConfig::default());
    let platform = Platform { os: "linux".into(), architecture: host_arch().into(), variant: String::new() };
    let (base, _) = client.resolve_image(&format!("{}/base/runtime:v1", registry.addr), &platform, None).unwrap();
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), format!("FROM {}/base/runtime:v1\nENV TEST original\n", registry.addr)).unwrap();
    let target = format!("{}/out/image:v1", registry.addr);
    let output = Command::new(bin()).env("KIRI_FORGE_STATE", dir.path().join("state"))
        .args(["build", "--standalone", "--push", "-t", &target, ctx.to_str().unwrap()]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let mut st = registry.state.lock().unwrap();
    let manifest: Value = serde_json::from_slice(&st.manifests[&("out/image".into(), "v1".into())].1).unwrap();
    for (actual, expected) in manifest["layers"].as_array().unwrap().iter().zip(&base.layers) {
        assert_eq!(actual["digest"], expected.digest.as_str());
        assert_eq!(actual["size"], expected.size);
        assert_eq!(actual["mediaType"], expected.media_type);
        assert_eq!(st.blobs[&("out/image".into(), expected.digest.to_string())], st.blobs[&("base/runtime".into(), expected.digest.to_string())]);
    }
    let image_id = Digest::parse(manifest["config"]["digest"].as_str().unwrap()).unwrap();
    st.blob_gets.clear();
    drop(st);
    // Original representations survive closing and reopening the local store.
    let loaded = Command::new(bin()).env("KIRI_FORGE_STATE", dir.path().join("state"))
        .args(["build", "--standalone", "-o"]).arg(format!("type=local,dest={}", dir.path().join("out").display()))
        .arg(&ctx).output().unwrap();
    assert!(loaded.status.success(), "{}", String::from_utf8_lossy(&loaded.stderr));
    let kept = fs::read_dir(dir.path().join("state/store/compressed")).unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".original"))
        .count();
    assert_eq!(kept, base.layers.len(), "a local build keeps the base blobs as served");
    registry.state.lock().unwrap().blob_gets.clear();
    let store = LocalStore::open(&dir.path().join("state/store")).unwrap();
    client.push_image(&store, &image_id, &format!("{}/reopened/image:v1", registry.addr)).unwrap();
    let st = registry.state.lock().unwrap();
    let reopened: Value = serde_json::from_slice(&st.manifests[&("reopened/image".into(), "v1".into())].1).unwrap();
    assert_eq!(manifest["layers"], reopened["layers"]);
    assert!(st.blob_gets.is_empty(), "original blobs should be reused from disk");
    drop(st);
    // Removing the layers removes the kept blobs and their records with them.
    let diff_ids: Vec<Digest> = base.layers.iter().map(|l| l.diff_id.clone()).collect();
    store.remove_layers(&diff_ids).unwrap();
    let left: Vec<String> = fs::read_dir(dir.path().join("state/store/compressed")).unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| diff_ids.iter().any(|d| n.starts_with(d.hex())))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// A base served as Docker schema 2 (old tags such as alpine:3.12) has
/// `application/vnd.docker.image.rootfs.diff.tar.gzip` layers. Pushed as they
/// are, they landed in an OCI manifest under their Docker type, which strict
/// registries refuse. The bytes and digest must stay, the type become OCI's.
#[test]
fn a_docker_schema2_base_is_pushed_with_oci_layer_types() {
    let dir = TempDir::new("docker-type-base-push");
    let registry = MockRegistry::start(None);
    let tar = make_tar(&[("etc/old-base", b"schema2\n")]);
    let gz = gzip_bytes(&tar);
    let (diff, dig) = (Digest::of(&tar), Digest::of(&gz));
    registry.put_raw_blob("old/base", dig.as_str(), gz.clone());
    let cfg = serde_json::to_vec(&json!({
        "architecture": host_arch(), "os": "linux",
        "config": { "Env": ["PATH=/usr/bin:/bin"] },
        "rootfs": { "type": "layers", "diff_ids": [diff.as_str()] }
    })).unwrap();
    let cfg_dig = Digest::of(&cfg);
    registry.put_raw_blob("old/base", cfg_dig.as_str(), cfg.clone());
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": { "mediaType": "application/vnd.docker.container.image.v1+json", "digest": cfg_dig.as_str(), "size": cfg.len() },
        "layers": [{ "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": dig.as_str(), "size": gz.len() }]
    })).unwrap();
    registry.put_manifest("old/base", "v1", "application/vnd.docker.distribution.manifest.v2+json", manifest);

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("Dockerfile"), format!("FROM {}/old/base:v1\nENV TEST docker-types\n", registry.addr)).unwrap();
    let target = format!("{}/out/old:v1", registry.addr);
    let output = Command::new(bin()).env("KIRI_FORGE_STATE", dir.path().join("state"))
        .args(["build", "--standalone", "--push", "-t", &target, ctx.to_str().unwrap()]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let st = registry.state.lock().unwrap();
    let pushed: Value = serde_json::from_slice(&st.manifests[&("out/old".into(), "v1".into())].1).unwrap();
    assert_eq!(pushed["mediaType"], "application/vnd.oci.image.manifest.v1+json");
    let layer = &pushed["layers"][0];
    assert_eq!(layer["mediaType"], "application/vnd.oci.image.layer.v1.tar+gzip", "{pushed}");
    assert_eq!(layer["digest"], dig.as_str(), "the base blob must go out byte for byte");
    assert_eq!(layer["size"], gz.len());
    assert_eq!(st.blobs[&("out/old".into(), dig.to_string())], gz);
}

#[test]
fn fresh_cached_push_never_fetches_or_unpacks_layers() {
    let dir = TempDir::new("metadata-only-push");
    let registry = MockRegistry::start(None);
    registry.seed_multiarch_base("app/image", "base");
    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(ctx.join("input"), "cached contents").unwrap();
    fs::write(ctx.join("Dockerfile"), format!("FROM {}/app/image:base\nCOPY input /input\n", registry.addr)).unwrap();
    let target = format!("{}/app/image:built", registry.addr);
    let cache = format!("type=registry,ref={}/app/image:cache", registry.addr);
    for pass in 0..7 {
        registry.state.lock().unwrap().blob_gets.clear();
        let state = dir.path().join(format!("state-{pass}"));
        let mut expected_gets = Vec::new();
        if pass == 2 || pass == 3 {
            let mut st = registry.state.lock().unwrap();
            let manifest: Value = serde_json::from_slice(&st.manifests[&("app/image".into(), "built".into())].1).unwrap();
            for (i, layer) in manifest["layers"].as_array().unwrap().iter().enumerate() {
                let digest = layer["digest"].as_str().unwrap().to_owned();
                if pass == 2 || i == 1 {
                    st.blobs.remove(&("cold/image".into(), digest.clone()));
                    expected_gets.push(digest);
                }
            }
        }
        let cold_target = format!("{}/cold/image:built", registry.addr);
        let target = if pass == 2 || pass == 3 { &cold_target } else { &target };
        let mut cmd = Command::new(bin());
        cmd.env("KIRI_FORGE_STATE", &state).args(["build", "--standalone", "--push", "-t", target]);
        if pass == 0 { cmd.args(["--cache-to", &cache]); } else { cmd.args(["--cache-from", &cache]); }
        if pass == 1 { cmd.args(["--cache-to", &cache]); }
        let local = dir.path().join("local-output");
        if pass == 5 { fs::write(ctx.join("input"), "changed contents").unwrap(); }
        // A push that has a step to run fetches what that step reads.
        if pass == 6 { fs::write(ctx.join("input"), "changed again").unwrap(); }
        if pass == 4 || pass == 5 { cmd.args(["-o", &format!("type=local,dest={}", local.display())]); }
        let output = cmd.arg(&ctx).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        if pass == 1 {
            assert!(String::from_utf8_lossy(&output.stderr).contains("CACHED"));
            let st = registry.state.lock().unwrap();
            let manifest: Value = serde_json::from_slice(&st.manifests[&("app/image".into(), "built".into())].1).unwrap();
            for layer in manifest["layers"].as_array().unwrap() {
                assert!(!st.blob_gets.iter().any(|(_, d)| d == layer["digest"].as_str().unwrap()), "layer downloaded on fully cached push: {:?}", st.blob_gets);
            }
            assert_eq!(fs::read_dir(state.join("store/layers")).unwrap().count(), 0);
            assert_eq!(fs::read_dir(state.join("store/unpacked")).unwrap().count(), 0);
        }
        if pass == 2 || pass == 3 {
            let st = registry.state.lock().unwrap();
            let manifest: Value = serde_json::from_slice(&st.manifests[&("cold/image".into(), "built".into())].1).unwrap();
            let mut got = st.blob_gets.iter().filter(|(_, d)| manifest["layers"].as_array().unwrap().iter().any(|l| l["digest"] == *d)).map(|(_, d)| d.clone()).collect::<Vec<_>>();
            got.sort();
            expected_gets.sort();
            assert_eq!(got, expected_gets, "fetch only destination misses");
            assert_eq!(fs::read_dir(state.join("store/layers")).unwrap().count(), 0, "uploads need compressed bytes only");
            assert_eq!(fs::read_dir(state.join("store/unpacked")).unwrap().count(), 0);
        }
        if pass == 6 {
            assert!(fs::read_dir(state.join("store/layers")).unwrap().count() >= 3, "the COPY that ran read the layers under it");
        }
        if pass == 4 || pass == 5 {
            let expected = if pass == 4 { "cached contents" } else { "changed contents" };
            assert_eq!(fs::read(local.join("input")).unwrap(), expected.as_bytes());
            assert_eq!(fs::read(local.join("etc/base.conf")).unwrap(), b"standalone=true\n");
            assert!(fs::read_dir(state.join("store/layers")).unwrap().count() >= 3);
        }
    }
}

#[test]
fn an_interrupted_layer_download_is_retried_and_the_build_succeeds() {
    let dir = TempDir::new("layer-retry");
    let registry = MockRegistry::start(None);
    // A layer big enough that half its gzip stream decompresses to plenty:
    // the first attempt must have written bytes before it breaks.
    let payload: Vec<u8> = (0..(256 * 1024u32))
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let tar = make_tar(&[("big.bin", &payload)]);
    let gz = gzip_bytes(&tar);
    let diff = Digest::of(&tar);
    let dig = Digest::of(&gz);
    registry.put_raw_blob("retry/app", dig.as_str(), gz.clone());
    let cfg = serde_json::to_vec(&json!({
        "architecture": host_arch(),
        "os": "linux",
        "config": { "Env": ["PATH=/usr/bin:/bin"] },
        "rootfs": { "type": "layers", "diff_ids": [diff.as_str()] }
    }))
    .unwrap();
    let cfg_dig = Digest::of(&cfg);
    registry.put_raw_blob("retry/app", cfg_dig.as_str(), cfg.clone());
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig.as_str(), "size": cfg.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": dig.as_str(), "size": gz.len() }]
    }))
    .unwrap();
    registry.put_manifest("retry/app", "v1", "application/vnd.oci.image.manifest.v1+json", manifest);
    registry
        .state
        .lock()
        .unwrap()
        .truncated_blob_gets
        .insert(dig.to_string(), 1);

    let ctx = dir.path().join("ctx");
    fs::create_dir_all(&ctx).unwrap();
    fs::write(
        ctx.join("Dockerfile"),
        format!("FROM {}/retry/app:v1\n", registry.addr),
    )
    .unwrap();
    let output = Command::new(bin())
        .env("KIRI_FORGE_STATE", dir.path().join("state"))
        .env_remove("DOCKER_HOST")
        .env_remove("KIRI_SOCKET")
        .args(["build", "--standalone", ctx.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "a layer download cut short must be retried:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let gets = registry
        .state
        .lock()
        .unwrap()
        .blob_gets
        .iter()
        .filter(|(_, d)| d == dig.as_str())
        .count();
    assert_eq!(gets, 2, "one broken GET, then a whole one");
}
