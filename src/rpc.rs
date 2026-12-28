//! Framed JSON + `SCM_RIGHTS` RPC wire protocol over Unix stream sockets.
//!
//! Each frame on the wire is:
//! - `len: u32 LE` (at most [`MAX_FRAME`] = 64 MiB),
//! - `len` bytes of UTF-8 JSON,
//! - optionally accompanied by `SCM_RIGHTS` file descriptors on the `sendmsg`
//!   that begins the frame (all received descriptors have `FD_CLOEXEC` set).
//!
//! Because every message is plain JSON plus standard Unix ancillary descriptors,
//! Kiri's daemon can speak this protocol directly without depending on
//! `kiri-forge` as a Rust crate.

use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use serde_json::{Value, json};

use crate::ports::{Error, Stream};

/// Wire protocol version reported by `kiri-forge version --json` and `ping`.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest JSON frame accepted on the RPC socket (64 MiB).
pub const MAX_FRAME: usize = 64 << 20;

/// Maximum `SCM_RIGHTS` file descriptors carried by a single frame.
pub const MAX_FDS: usize = 16;

/// Minimal RFC 4648 standard Base64 encoder and decoder.
pub mod b64 {
    use std::borrow::Cow;

    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(data: &[u8]) -> String {
        let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize]);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
            } else {
                out.push(b'=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize]);
            } else {
                out.push(b'=');
            }
        }
        String::from_utf8(out).unwrap_or_default()
    }

    pub fn decode(s: &str) -> Option<Vec<u8>> {
        let val = |c: u8| -> Option<u8> {
            match c {
                b'A'..=b'Z' => Some(c - b'A'),
                b'a'..=b'z' => Some(c - b'a' + 26),
                b'0'..=b'9' => Some(c - b'0' + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let clean: Cow<'_, [u8]> = if s
            .bytes()
            .any(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            Cow::Owned(
                s.bytes()
                    .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
                    .collect(),
            )
        } else {
            Cow::Borrowed(s.as_bytes())
        };
        if !clean.len().is_multiple_of(4) {
            return None;
        }
        let mut out = Vec::with_capacity(clean.len() / 4 * 3);
        for chunk in clean.as_chunks::<4>().0 {
            let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
            if pad > 2 || chunk[..4 - pad].contains(&b'=') {
                return None;
            }
            let a = val(chunk[0])?;
            let b = val(chunk[1])?;
            let c = if pad >= 2 { 0 } else { val(chunk[2])? };
            let d = if pad >= 1 { 0 } else { val(chunk[3])? };
            out.push((a << 2) | (b >> 4));
            if pad < 2 {
                out.push((b << 4) | (c >> 2));
            }
            if pad < 1 {
                out.push((c << 6) | d);
            }
        }
        Some(out)
    }
}

/// Encodes [`Error`] as `{"kind": ..., "message": ...}`.
pub fn error_to_json(e: &Error) -> Value {
    let (kind, message) = match e {
        Error::NotFound(m) => ("not_found", m.clone()),
        Error::Refused(m) => ("refused", m.clone()),
        Error::Mismatch(m) => ("mismatch", m.clone()),
        Error::Unsupported(m) => ("unsupported", m.clone()),
        Error::Io(err) => ("io", err.to_string()),
    };
    json!({ "kind": kind, "message": message })
}

/// Decodes an [`Error`] from `{"kind": ..., "message": ...}`.
pub fn error_from_json(v: &Value) -> Error {
    let msg = v["message"].as_str().unwrap_or("rpc error").to_owned();
    match v["kind"].as_str() {
        Some("not_found") => Error::NotFound(msg),
        Some("refused") => Error::Refused(msg),
        Some("mismatch") => Error::Mismatch(msg),
        Some("unsupported") => Error::Unsupported(msg),
        _ => Error::Io(io::Error::other(msg)),
    }
}

/// Sends one JSON frame on `sock`, optionally carrying `fds` via `SCM_RIGHTS`.
pub fn send_frame(sock: &UnixStream, value: &Value, fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("too many SCM_RIGHTS descriptors: {} > {MAX_FDS}", fds.len()),
        ));
    }
    let mut wire = Vec::with_capacity(4 + 128);
    wire.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut wire, value).map_err(io::Error::other)?;
    let body_len = wire.len() - 4;
    if body_len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame too large: {body_len} > {MAX_FRAME}"),
        ));
    }
    wire[..4].copy_from_slice(&(body_len as u32).to_le_bytes());

    if fds.is_empty() {
        let mut s = sock;
        s.write_all(&wire)?;
        return s.flush();
    }

    let payload_bytes = std::mem::size_of_val(fds);
    // SAFETY: CMSG_SPACE is a pure size calculation.
    let space = unsafe { libc::CMSG_SPACE(payload_bytes as u32) } as usize;
    let mut control = vec![0u8; space];
    let sent = loop {
        let mut iov = libc::iovec {
            iov_base: wire.as_ptr() as *mut libc::c_void,
            iov_len: wire.len(),
        };
        // SAFETY: `iov` and `control` outlive `sendmsg`, and `control` was
        // sized with `CMSG_SPACE` for `fds.len()` descriptors.
        let n = unsafe {
            control.fill(0);
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(payload_bytes as u32) as _;
            let dst = libc::CMSG_DATA(c).cast::<RawFd>();
            for (i, &fd) in fds.iter().enumerate() {
                std::ptr::write_unaligned(dst.add(i), fd);
            }
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_NOSIGNAL;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;
            libc::sendmsg(sock.as_raw_fd(), &msg, flags)
        };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };
    if sent < wire.len() {
        let mut s = sock;
        s.write_all(&wire[sent..])?;
        s.flush()?;
    }
    Ok(())
}

/// Receives one JSON frame and any `SCM_RIGHTS` descriptors attached to it.
/// Returns `Ok(None)` at clean end-of-stream before a frame begins.
pub fn recv_frame(sock: &UnixStream) -> io::Result<Option<(Value, Vec<OwnedFd>)>> {
    let mut head = [0u8; 4];
    let mut got = 0usize;
    let mut fds: Vec<OwnedFd> = Vec::new();
    // SAFETY: CMSG_SPACE is a pure size calculation.
    let space =
        unsafe { libc::CMSG_SPACE((MAX_FDS * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];

    while got < 4 {
        let mut iov = libc::iovec {
            iov_base: head[got..].as_mut_ptr().cast(),
            iov_len: 4 - got,
        };
        control.fill(0);
        // SAFETY: `iov` and `control` are valid mutable buffers we own; every
        // received descriptor is immediately wrapped in `OwnedFd` with `FD_CLOEXEC`.
        let (n, ctrunc) = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;
            let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, flags);
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let base_len = libc::CMSG_LEN(0) as usize;
                    let data_len = ((*c).cmsg_len as usize).saturating_sub(base_len);
                    let count = data_len / std::mem::size_of::<RawFd>();
                    let src = libc::CMSG_DATA(c).cast::<RawFd>();
                    for i in 0..count {
                        let raw = std::ptr::read_unaligned(src.add(i));
                        #[cfg(not(target_os = "linux"))]
                        libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            (n as usize, (msg.msg_flags & libc::MSG_CTRUNC) != 0)
        };
        if ctrunc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SCM_RIGHTS control message truncated",
            ));
        }
        if n == 0 {
            if got == 0 && fds.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF inside frame header",
            ));
        }
        got += n;
    }

    let len = u32::from_le_bytes(head) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds {MAX_FRAME}"),
        ));
    }
    let mut body = vec![0u8; len];
    let mut s = sock;
    s.read_exact(&mut body)?;
    let value: Value = serde_json::from_slice(&body).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid JSON frame: {e}"),
        )
    })?;
    Ok(Some((value, fds)))
}

#[derive(Debug)]
enum DemuxMsg {
    StepOutput { stream: Stream, data: Vec<u8> },
    Reply { value: Value, fds: Vec<OwnedFd> },
    Closed(String),
}

#[derive(Debug)]
struct RpcInner {
    writer: Mutex<UnixStream>,
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, mpsc::Sender<DemuxMsg>>>,
    closed: AtomicBool,
}

/// Concurrent `"id": u64` request/response RPC client over a single build
/// connection, allowing parallel build stages to issue port RPCs and stream
/// `run_step` output simultaneously.
#[derive(Debug)]
pub struct RpcChannel {
    inner: Arc<RpcInner>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl RpcChannel {
    /// Starts the reader demuxer on a clone of `sock`.
    pub fn start(sock: UnixStream) -> io::Result<RpcChannel> {
        let reader_sock = sock.try_clone()?;
        let inner = Arc::new(RpcInner {
            writer: Mutex::new(sock),
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });
        let inner_r = Arc::clone(&inner);
        let reader_thread = std::thread::Builder::new()
            .name("kiri-forge-rpc-rx".into())
            .spawn(move || demux_loop(&reader_sock, &inner_r))?;
        Ok(RpcChannel {
            inner,
            reader_thread: Some(reader_thread),
        })
    }

    /// Sends a one-way event frame (`{"event": ...}`) to Kiri.
    pub fn send_event(&self, frame: &Value) -> io::Result<()> {
        let sock = self.inner.writer.lock().unwrap_or_else(|e| e.into_inner());
        send_frame(&sock, frame, &[])
    }

    /// Calls a port RPC method (`{method: params, "id": id}`) and waits for
    /// Kiri's `{"id": id, "ok": ...}` or `{"id": id, "err": ...}` reply.
    pub fn call(
        &self,
        method: &str,
        params: Value,
        fds: &[RawFd],
    ) -> Result<(Value, Vec<OwnedFd>), Error> {
        self.call_streaming(method, params, fds, &mut |_, _| {})
    }

    /// Like [`RpcChannel::call`], invoking `on_output` for any intermediate
    /// `{"step_output": id, "stream": ..., "data_b64": ...}` frames.
    pub fn call_streaming(
        &self,
        method: &str,
        params: Value,
        fds: &[RawFd],
        on_output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<(Value, Vec<OwnedFd>), Error> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "worker RPC connection closed",
            )));
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.inner
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);

        let mut req = serde_json::Map::with_capacity(2);
        req.insert("id".into(), json!(id));
        req.insert(method.into(), params);
        let send_res = {
            let sock = self.inner.writer.lock().unwrap_or_else(|e| e.into_inner());
            send_frame(&sock, &Value::Object(req), fds)
        };
        if let Err(e) = send_res {
            self.inner
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            return Err(Error::Io(e));
        }

        loop {
            match rx.recv() {
                Ok(DemuxMsg::StepOutput { stream, data }) => on_output(stream, &data),
                Ok(DemuxMsg::Reply { value, fds }) => {
                    if let Some(err) = value.get("err").filter(|v| !v.is_null()) {
                        return Err(error_from_json(err));
                    }
                    return Ok((value["ok"].clone(), fds));
                }
                Ok(DemuxMsg::Closed(why)) => {
                    return Err(Error::Io(io::Error::new(io::ErrorKind::BrokenPipe, why)));
                }
                Err(_) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "worker RPC reader ended",
                    )));
                }
            }
        }
    }

    /// Sends the final build completion frame (`{"done": ...}`), shuts down
    /// the connection so the reader thread exits cleanly, and joins it.
    pub fn finish(mut self, done_frame: &Value) -> io::Result<()> {
        let res = {
            let sock = self.inner.writer.lock().unwrap_or_else(|e| e.into_inner());
            let r = send_frame(&sock, done_frame, &[]);
            let _ = sock.shutdown(std::net::Shutdown::Both);
            r
        };
        if let Some(t) = self.reader_thread.take() {
            let _ = t.join();
        }
        res
    }
}

impl Drop for RpcChannel {
    fn drop(&mut self) {
        if let Ok(sock) = self.inner.writer.lock() {
            let _ = sock.shutdown(std::net::Shutdown::Both);
        }
        if let Some(t) = self.reader_thread.take() {
            let _ = t.join();
        }
    }
}

fn demux_loop(sock: &UnixStream, inner: &RpcInner) {
    let why = loop {
        match recv_frame(sock) {
            Ok(Some((v, fds))) => {
                if let Some(step_id) = v["step_output"].as_u64() {
                    let stream = match v["stream"].as_str() {
                        Some("stdout") => Stream::Stdout,
                        _ => Stream::Stderr,
                    };
                    let data = v["data_b64"]
                        .as_str()
                        .and_then(b64::decode)
                        .unwrap_or_default();
                    let tx = inner
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&step_id)
                        .cloned();
                    if let Some(tx) = tx {
                        let _ = tx.send(DemuxMsg::StepOutput { stream, data });
                    }
                } else if let Some(id) = v["id"].as_u64() {
                    let tx = inner
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    if let Some(tx) = tx {
                        let _ = tx.send(DemuxMsg::Reply { value: v, fds });
                    }
                }
            }
            Ok(None) => break "RPC peer closed connection".to_owned(),
            Err(e) => break format!("RPC read failed: {e}"),
        }
    };
    inner.closed.store(true, Ordering::Release);
    let waiters: Vec<_> = inner
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
        .map(|(_, tx)| tx)
        .collect();
    for tx in waiters {
        let _ = tx.send(DemuxMsg::Closed(why.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn b64_round_trips_all_padding_lengths() {
        for len in 0..=32 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = b64::encode(&data);
            assert_eq!(b64::decode(&enc), Some(data));
        }
        assert_eq!(b64::decode("not valid base64!"), None);
    }

    #[test]
    fn errors_round_trip_in_json() {
        for (e, kind) in [
            (Error::NotFound("x".into()), "not_found"),
            (Error::Refused("y".into()), "refused"),
            (Error::Mismatch("z".into()), "mismatch"),
            (Error::Unsupported("u".into()), "unsupported"),
            (Error::Io(io::Error::other("io!")), "io"),
        ] {
            let j = error_to_json(&e);
            assert_eq!(j["kind"], kind);
            let back = error_from_json(&j);
            assert_eq!(error_to_json(&back), j);
        }
    }

    #[test]
    fn frames_pass_two_scm_rights_fds_with_cloexec() {
        let (a, b) = UnixStream::pair().unwrap();
        // Use anonymous pipes rather than UnixStream pairs: on macOS 15, XNU's
        // unp_gc can drain a Unix socket pair when both ends close while the
        // read end is in flight inside another Unix socket's SCM_RIGHTS buffer.
        let (p1_r, mut p1_w) = io::pipe().unwrap();
        let (p2_r, mut p2_w) = io::pipe().unwrap();
        p1_w.write_all(b"alpha").unwrap();
        drop(p1_w);
        p2_w.write_all(b"bravo").unwrap();
        drop(p2_w);

        send_frame(
            &a,
            &json!({"hello": "world"}),
            &[p1_r.as_raw_fd(), p2_r.as_raw_fd()],
        )
        .unwrap();
        drop((p1_r, p2_r, a));

        let (val, mut fds) = recv_frame(&b).unwrap().unwrap();
        assert_eq!(val["hello"], "world");
        assert_eq!(fds.len(), 2);
        for fd in &fds {
            // SAFETY: F_GETFD is a read-only descriptor flag query.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");
        }
        let mut s1 = String::new();
        let mut s2 = String::new();
        File::from(fds.remove(0)).read_to_string(&mut s1).unwrap();
        File::from(fds.remove(0)).read_to_string(&mut s2).unwrap();
        assert_eq!((s1.as_str(), s2.as_str()), ("alpha", "bravo"));
        assert!(recv_frame(&b).unwrap().is_none());
    }

    #[test]
    fn rpc_channel_demuxes_out_of_order_replies_and_step_output() {
        let (worker_sock, kiri_sock) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let (r1, _) = recv_frame(&kiri_sock).unwrap().unwrap();
            let (r2, _) = recv_frame(&kiri_sock).unwrap().unwrap();
            let id1 = r1["id"].as_u64().unwrap();
            let id2 = r2["id"].as_u64().unwrap();
            // Reply to request 2 BEFORE request 1, and stream output for request 1!
            send_frame(&kiri_sock, &json!({"id": id2, "ok": {"layer": "L2"}}), &[]).unwrap();
            send_frame(
                &kiri_sock,
                &json!({"step_output": id1, "stream": "stdout", "data_b64": b64::encode(b"line 1\n")}),
                &[],
            )
            .unwrap();
            send_frame(
                &kiri_sock,
                &json!({"id": id1, "ok": {"exit_code": 0, "changes": "kiri-step/1"}}),
                &[],
            )
            .unwrap();
            let (done, _) = recv_frame(&kiri_sock).unwrap().unwrap();
            assert_eq!(done["done"], "built");
        });

        let chan = RpcChannel::start(worker_sock).unwrap();
        std::thread::scope(|s| {
            let c1 = &chan;
            let c2 = &chan;
            let t1 = s.spawn(move || {
                let mut logs = Vec::new();
                let (ok, _) = c1
                    .call_streaming("run_step", json!({"step": {}}), &[], &mut |st, d| {
                        logs.push((st, d.to_vec()));
                    })
                    .unwrap();
                assert_eq!(ok["exit_code"], 0);
                assert_eq!(logs, vec![(Stream::Stdout, b"line 1\n".to_vec())]);
            });
            // Wait briefly so r1 goes out first, then r2
            std::thread::sleep(std::time::Duration::from_millis(20));
            let t2 = s.spawn(move || {
                let (ok, _) = c2
                    .call("find_layer", json!({"diff_id": "sha256:abc"}), &[])
                    .unwrap();
                assert_eq!(ok["layer"], "L2");
            });
            t1.join().unwrap();
            t2.join().unwrap();
        });
        chan.finish(&json!({"done": "built", "id": "sha256:00"}))
            .unwrap();
        server.join().unwrap();
    }

    #[test]
    fn b64_decode_accepts_whitespace_and_rejects_invalid_input() {
        let raw = b"hello kiri forge\x00\xff";
        let encoded = b64::encode(raw);
        assert_eq!(b64::decode(&encoded).as_deref(), Some(&raw[..]));
        let spaced = format!(" {}\r\n\t {} ", &encoded[..4], &encoded[4..]);
        assert_eq!(b64::decode(&spaced).as_deref(), Some(&raw[..]));
        assert_eq!(b64::decode(""), Some(Vec::new()));
        assert_eq!(b64::decode("YWJj"), Some(b"abc".to_vec()));
        assert_eq!(b64::decode("YWJ"), None);
        assert_eq!(b64::decode("YWJ!"), None);
        assert_eq!(b64::decode("Y=Jj"), None);
    }

    #[test]
    fn send_frame_writes_exact_length_prefix_and_rejects_oversized_frames() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let value = json!({"small": 1, "blob": "z".repeat(130_000)});
        // Drain from a separate thread: on macOS the socket buffer is smaller
        // than the frame, so a blocking reader after send_frame would deadlock.
        let reader = std::thread::spawn(move || {
            let mut head = [0u8; 4];
            b.read_exact(&mut head).unwrap();
            let len = u32::from_le_bytes(head) as usize;
            let mut body = vec![0u8; len];
            b.read_exact(&mut body).unwrap();
            body
        });
        send_frame(&a, &value, &[]).unwrap();
        let body = reader.join().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), value);

        let big = json!({"blob": "x".repeat(MAX_FRAME)});
        let err = send_frame(&a, &big, &[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("frame too large"));
    }

    // Manual A/B benchmark, run with:
    //   cargo test --profile fast --lib rpc -- --ignored --nocapture bench_
    // The reader thread only drains frames (no JSON parse) so the timing shows
    // the send path, not the peer's deserialization. Median of 3 runs.
    #[test]
    #[ignore = "manual A/B benchmark"]
    fn bench_send_frame_and_b64_decode() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        // CPU time of the calling thread: wall time on a socket pair is
        // dominated by blocking on the reader, CPU shows the actual work.
        let thread_cpu = || -> Option<Duration> {
            #[cfg(target_os = "linux")]
            {
                let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
                // SAFETY: getrusage fills a rusage we own; RUSAGE_THREAD is the caller.
                if unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut ru) } == 0 {
                    let secs = ru.ru_utime.tv_sec as u64 + ru.ru_stime.tv_sec as u64;
                    let usecs = ru.ru_utime.tv_usec as u64 + ru.ru_stime.tv_usec as u64;
                    return Some(Duration::from_secs(secs) + Duration::from_micros(usecs));
                }
                None
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        };

        const FRAMES: usize = 100;
        let value = json!({"blob": "x".repeat(16 << 20)});

        let run_send = || -> (Duration, Option<Duration>) {
            let (a, b) = UnixStream::pair().unwrap();
            let reader = std::thread::spawn(move || {
                let mut sock = b;
                let mut head = [0u8; 4];
                let mut body = Vec::new();
                let mut frames = 0usize;
                while sock.read_exact(&mut head).is_ok() {
                    let len = u32::from_le_bytes(head) as usize;
                    assert!(len <= MAX_FRAME);
                    body.resize(len, 0);
                    sock.read_exact(&mut body).unwrap();
                    frames += 1;
                }
                frames
            });
            let start = Instant::now();
            let cpu_start = thread_cpu();
            for _ in 0..FRAMES {
                send_frame(&a, &value, &[]).unwrap();
            }
            let elapsed = start.elapsed();
            let cpu = thread_cpu().zip(cpu_start).map(|(end, start)| end.saturating_sub(start));
            drop(a);
            assert_eq!(reader.join().unwrap(), FRAMES);
            (elapsed, cpu)
        };

        let runs: Vec<_> = (0..3).map(|_| run_send()).collect();
        let mut send_ms: Vec<f64> = runs.iter().map(|(w, _)| w.as_secs_f64() * 1e3).collect();
        let mut send_cpu_ms: Vec<f64> = runs
            .iter()
            .filter_map(|(_, c)| c.map(|c| c.as_secs_f64() * 1e3))
            .collect();
        send_ms.sort_by(f64::total_cmp);
        send_cpu_ms.sort_by(f64::total_cmp);

        let raw: Vec<u8> = (0..(1 << 20)).map(|i| (i * 31 + 7) as u8).collect();
        let enc = b64::encode(&raw);
        let mut decode_ms: Vec<f64> = (0..3)
            .map(|_| {
                let start = Instant::now();
                for _ in 0..10 {
                    black_box(b64::decode(black_box(&enc)).unwrap());
                }
                start.elapsed().as_secs_f64() * 1e3 / 10.0
            })
            .collect();
        decode_ms.sort_by(f64::total_cmp);

        println!(
            "BENCH send_frame {FRAMES}x16MiB: wall runs {send_ms:?} ms, median {:.1} ms",
            send_ms[1]
        );
        if !send_cpu_ms.is_empty() {
            println!(
                "BENCH send_frame {FRAMES}x16MiB: cpu runs {send_cpu_ms:?} ms, median {:.1} ms",
                send_cpu_ms[send_cpu_ms.len() / 2]
            );
        }
        println!(
            "BENCH b64::decode 1MiB: runs {decode_ms:?} ms, median {:.2} ms",
            decode_ms[1]
        );
    }
}
