//! Reading and planning a Dockerfile first in a child process.
//!
//! A Dockerfile is text from a client, and reading it into a plan is the
//! part of a build with the most input-shaped work in it: nested
//! expansions, stage graphs, ONBUILD triggers, image configs. Each bound
//! found missing in it so far was a way to abort or exhaust the engine.
//! The conversion has its budgets ([`crate::dockerfile::limits`]), but a
//! stack overflow or an allocation the allocator cannot give aborts a
//! process whatever the code does. So the engine plans each Dockerfile
//! first in a child of its own (the same binary, `serve`), under limits
//! the kernel enforces, and then plans it again in the engine with exactly
//! the image answers the child got: the same code on the same input, which
//! the child has just shown ends within those limits. A child that
//! crashes, aborts, overflows its stack, passes its memory or its time
//! fails that one build with an error saying so; the engine goes on.
//!
//! The child gets the Dockerfile and the conversion's options on its
//! stdin and asks the engine, on its stdout, for each image it looks up
//! (a resolve, then a config). It opens nothing, starts nothing and
//! reaches no network: on Linux it drops to an unprivileged user when the
//! engine is root, takes no new privileges, and a seccomp filter refuses
//! sockets, opening files, exec and new processes or threads; on macOS
//! a sandbox profile that denies everything (it keeps the pipes it has). Limits: address space
//! (Linux), CPU time, open files, file size 0, processes. The engine
//! watches its resident memory and its time on every platform and kills
//! it past either. A child serves one build and is killed when that
//! build's plan ends, by success, error or cancel; it never outlives the
//! engine either (Linux: the kernel kills it when its parent ends; every
//! platform: it ends itself when its parent changes), even when something
//! else holds its pipes open. One serves
//! one build at a time, and any failure ends it.
//!
//! Not covered by the child: downloading a SOURCE_DATE_EPOCH source (the
//! child plans without one; the engine's own plan fetches it within the
//! build's download bounds and cancel) and anything after the plan (the
//! stage driver, copies, steps: bounded by their own budgets).
//!
//! Panics: the engine's release build aborts on a panic (`panic =
//! "abort"`), so a panic is never caught there; the stage pool's and the
//! build thread's `catch_unwind` turn one into an error only in builds
//! that unwind (tests, development). In the release engine a panic in
//! planning ends the child, and the build fails; a panic after planning,
//! or any stack overflow there, still ends the engine.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::convert::{self, platform::Platform, plan};
use crate::ports::{self, Digest, Error, ImageSource, LayerBlob, ResolvedImage};

/// The hidden argument the engine's binary is started with to serve.
pub const SERVE_ARG: &str = "__plan";

/// The most resident memory a child may use before it is killed: the
/// conversion's budget, the binary and the parsed Dockerfile, with room.
pub const MAX_CHILD_MEMORY: u64 = 1 << 30;

/// The address space a child may map (Linux): its memory bound and the
/// binary's mappings.
const MAX_CHILD_ADDRESS_SPACE: u64 = 4 << 30;

/// The largest frame either side takes: the largest Dockerfile, or a
/// config, with room.
const MAX_FRAME: usize = crate::build::MAX_DOCKERFILE + (1 << 20);

/// The variable that tells a child its engine's process id.
const PARENT_ENV: &str = "KIRI_PLAN_PARENT";

// ---- frames: a kind byte, a length (u32, little-endian), the bytes ----

fn write_frame(w: &mut dyn Write, kind: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&len.to_le_bytes());
    w.write_all(&head)?;
    w.write_all(body)?;
    w.flush()
}

fn read_frame(r: &mut dyn Read) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head)?;
    let [kind, a, b, c, d] = head;
    let len = usize::try_from(u32::from_le_bytes([a, b, c, d])).unwrap_or(usize::MAX);
    if len > MAX_FRAME {
        return Err(io::Error::other("frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok((kind, body))
}

fn json_frame(w: &mut dyn Write, kind: u8, v: &Value) -> io::Result<()> {
    write_frame(w, kind, v.to_string().as_bytes())
}

fn parse(body: &[u8]) -> io::Result<Value> {
    serde_json::from_slice(body).map_err(|e| io::Error::other(format!("bad frame: {e}")))
}

// ---- the conversion's options, as JSON ----

fn platform_json(p: &Platform) -> Value {
    json!({"os": p.os, "architecture": p.architecture, "variant": p.variant, "os_version": p.os_version, "os_features": p.os_features})
}

fn platform_of(v: &Value) -> Platform {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    Platform {
        os: s("os"),
        architecture: s("architecture"),
        variant: s("variant"),
        os_version: s("os_version"),
        os_features: v["os_features"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(str::to_owned)).collect(),
    }
}

fn map_json(m: &std::collections::BTreeMap<String, String>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect())
}

fn map_of(v: &Value) -> std::collections::BTreeMap<String, String> {
    v.as_object().into_iter().flatten().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned()))).collect()
}

/// Every field of the options but the work folder (the child writes
/// nothing) and the cancel (the engine ends a cancelled child).
fn options_json(o: &convert::Options) -> Value {
    let convert::Options { build_args, target, labels, platform, build_platform, multi_platform, dockerignore, named_contexts, network, shm_size, ulimits, context_epoch, work: _, fetch_limits, cancel: _ } = o;
    json!({
        "build_args": map_json(build_args),
        "target": target,
        "labels": map_json(labels),
        "platform": platform.as_ref().map(platform_json),
        "build_platform": platform_json(build_platform),
        "multi_platform": multi_platform,
        "dockerignore": dockerignore,
        "named_contexts": map_json(named_contexts),
        "network": match network { plan::Network::Default => "default", plan::Network::None => "none", plan::Network::Host => "host" },
        "shm_size": shm_size,
        "ulimits": ulimits.iter().map(|u| json!({"name": u.name, "soft": u.soft, "hard": u.hard})).collect::<Vec<_>>(),
        "context_epoch": context_epoch,
        "fetch_limits": {
            "response": fetch_limits.response, "entries": fetch_limits.entries, "bytes": fetch_limits.bytes,
            "total_time": fetch_limits.total_time.as_millis() as u64, "read_time": fetch_limits.read_time.as_millis() as u64,
            "download": fetch_limits.download, "download_time": fetch_limits.download_time.as_millis() as u64,
        },
    })
}

fn options_of(v: &Value) -> convert::Options {
    let l = &v["fetch_limits"];
    let d = crate::fetch::Limits::default();
    convert::Options {
        build_args: map_of(&v["build_args"]),
        target: v["target"].as_str().unwrap_or_default().to_owned(),
        labels: map_of(&v["labels"]),
        platform: v.get("platform").filter(|p| !p.is_null()).map(platform_of),
        build_platform: platform_of(&v["build_platform"]),
        multi_platform: v["multi_platform"].as_bool().unwrap_or(false),
        dockerignore: v["dockerignore"].as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_owned)).collect(),
        named_contexts: map_of(&v["named_contexts"]),
        network: match v["network"].as_str() {
            Some("none") => plan::Network::None,
            Some("host") => plan::Network::Host,
            _ => plan::Network::Default,
        },
        shm_size: v["shm_size"].as_i64().unwrap_or(0),
        ulimits: v["ulimits"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|u| ports::Ulimit { name: u["name"].as_str().unwrap_or_default().to_owned(), soft: u["soft"].as_i64().unwrap_or(0), hard: u["hard"].as_i64().unwrap_or(0) })
            .collect(),
        context_epoch: v["context_epoch"].as_i64(),
        work: PathBuf::new(),
        fetch_limits: crate::fetch::Limits {
            response: l["response"].as_u64().unwrap_or(d.response),
            entries: l["entries"].as_u64().unwrap_or(d.entries),
            bytes: l["bytes"].as_u64().unwrap_or(d.bytes),
            total_time: l["total_time"].as_u64().map_or(d.total_time, Duration::from_millis),
            read_time: l["read_time"].as_u64().map_or(d.read_time, Duration::from_millis),
            download: l["download"].as_u64().unwrap_or(d.download),
            download_time: l["download_time"].as_u64().map_or(d.download_time, Duration::from_millis),
        },
        cancel: ports::Cancel::default(),
    }
}

// ---- errors of the image source, kept so they can be given again ----

#[derive(Debug, Clone)]
enum Kind {
    NotFound,
    Refused,
    Mismatch,
    Unsupported,
    Io,
}

#[derive(Debug, Clone)]
struct Failure(Kind, String);

impl Failure {
    fn of(e: &Error) -> Failure {
        let k = match e {
            Error::NotFound(_) => Kind::NotFound,
            Error::Refused(_) => Kind::Refused,
            Error::Mismatch(_) => Kind::Mismatch,
            Error::Unsupported(_) => Kind::Unsupported,
            Error::Io(_) => Kind::Io,
        };
        let m = match e {
            Error::NotFound(m) | Error::Refused(m) | Error::Mismatch(m) | Error::Unsupported(m) => m.clone(),
            Error::Io(e) => e.to_string(),
        };
        Failure(k, m)
    }

    fn error(&self) -> Error {
        let m = self.1.clone();
        match self.0 {
            Kind::NotFound => Error::NotFound(m),
            Kind::Refused => Error::Refused(m),
            Kind::Mismatch => Error::Mismatch(m),
            Kind::Unsupported => Error::Unsupported(m),
            Kind::Io => Error::Io(io::Error::other(m)),
        }
    }

    fn json(&self) -> Value {
        let k = match self.0 {
            Kind::NotFound => "not_found",
            Kind::Refused => "refused",
            Kind::Mismatch => "mismatch",
            Kind::Unsupported => "unsupported",
            Kind::Io => "io",
        };
        json!({"kind": k, "message": self.1})
    }

    fn from_json(v: &Value) -> Failure {
        let k = match v["kind"].as_str() {
            Some("not_found") => Kind::NotFound,
            Some("refused") => Kind::Refused,
            Some("mismatch") => Kind::Mismatch,
            Some("unsupported") => Kind::Unsupported,
            _ => Kind::Io,
        };
        Failure(k, v["message"].as_str().unwrap_or_default().to_owned())
    }
}

fn key(reference: &str, p: &ports::Platform) -> String {
    format!("{reference}\n{}/{}/{}", p.os, p.architecture, p.variant)
}

/// What the image source answered while the child planned: given again,
/// exactly, to the engine's own plan.
#[derive(Debug, Default)]
pub struct Answers {
    resolved: HashMap<String, Result<ResolvedImage, Failure>>,
    configs: HashMap<String, Result<Vec<u8>, Failure>>,
}

/// The engine's own image source for the second plan: the child's
/// answers, and the real source only for what the child never asked
/// (the one place the two plans may differ: a SOURCE_DATE_EPOCH download).
pub struct Replay<'a> {
    pub answers: &'a Answers,
    pub inner: &'a dyn ImageSource,
}

impl std::fmt::Debug for Replay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replay").field("answers", self.answers).finish_non_exhaustive()
    }
}

impl ImageSource for Replay<'_> {
    fn resolve(&self, reference: &str, platform: &ports::Platform) -> Result<ResolvedImage, Error> {
        match self.answers.resolved.get(&key(reference, platform)) {
            Some(Ok(r)) => Ok(r.clone()),
            Some(Err(f)) => Err(f.error()),
            None => self.inner.resolve(reference, platform),
        }
    }
    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        match self.answers.configs.get(image.config_digest.as_str()) {
            Some(Ok(c)) => Ok(c.clone()),
            Some(Err(f)) => Err(f.error()),
            None => self.inner.fetch_config(image),
        }
    }
    fn fetch_layer(&self, image: &ResolvedImage, layer: &LayerBlob, out: &mut dyn Write) -> Result<(), Error> {
        self.inner.fetch_layer(image, layer, out)
    }
    fn fetch_url(&self, url: &str, out: &mut dyn Write) -> Result<ports::HttpReply, Error> {
        self.inner.fetch_url(url, out)
    }
}

// ---- the child ----

/// The child's image source: every question goes to the engine.
struct Asking {
    io: Mutex<(io::Stdin, io::Stdout)>,
}

impl Asking {
    fn ask(&self, kind: u8, q: &Value) -> Result<(u8, Vec<u8>), Error> {
        let mut g = self.io.lock().unwrap_or_else(|e| e.into_inner());
        let (r, w) = &mut *g;
        json_frame(w, kind, q)?;
        Ok(read_frame(r)?)
    }
}

fn digest_of(v: &Value, k: &str) -> Result<Digest, Error> {
    Digest::parse(v[k].as_str().unwrap_or_default()).map_err(|e| Error::Io(io::Error::other(format!("bad digest from the engine: {e}"))))
}

impl ImageSource for Asking {
    fn resolve(&self, reference: &str, p: &ports::Platform) -> Result<ResolvedImage, Error> {
        let (kind, body) = self.ask(b'R', &json!({"reference": reference, "os": p.os, "architecture": p.architecture, "variant": p.variant}))?;
        let v = parse(&body)?;
        if kind != b'r' {
            return Err(Failure::from_json(&v).error());
        }
        Ok(ResolvedImage {
            reference: v["reference"].as_str().unwrap_or_default().to_owned(),
            root_digest: digest_of(&v, "root_digest")?,
            manifest_digest: digest_of(&v, "manifest_digest")?,
            config_digest: digest_of(&v, "config_digest")?,
            layers: Vec::new(),
        })
    }
    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        let (kind, body) = self.ask(b'C', &json!({"config_digest": image.config_digest.as_str()}))?;
        if kind != b'c' {
            return Err(Failure::from_json(&parse(&body)?).error());
        }
        Ok(body)
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn Write) -> Result<(), Error> {
        Err(Error::Unsupported("no layers while planning".into()))
    }
}

/// The child's side: limits on itself first, then one plan per request
/// until its stdin closes. Never returns.
pub fn serve() -> ! {
    die_with_parent();
    // Planning runs on a thread with the engine's build stack (a main
    // thread's is the system's, 8 MiB on macOS), so what the engine plans
    // in process plans here too; the limits cover the whole process.
    let planner = std::thread::Builder::new().name("kiri-plan".into()).stack_size(PLAN_STACK).spawn(|| {
        if let Err(e) = confine() {
            let _ = writeln!(io::stderr(), "planner: {e}");
            std::process::exit(2);
        }
        plan_loop()
    });
    match planner {
        Ok(t) => {
            let _ = t.join();
            std::process::exit(4)
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "planner: {e}");
            std::process::exit(2)
        }
    }
}

/// The child ends when the engine that started it does, whatever holds
/// its pipes: on Linux the kernel kills it (PR_SET_PDEATHSIG; the engine
/// thread that started it waits for it, so that thread's end is the
/// build's); on every platform a thread started before the limits ends it
/// once its parent is no longer the engine (reparented).
fn die_with_parent() {
    let parent: Option<libc::pid_t> = std::env::var(PARENT_ENV).ok().and_then(|v| v.parse().ok());
    #[cfg(target_os = "linux")]
    // SAFETY: plain prctl with a signal number.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0);
    }
    let Some(parent) = parent else { return };
    // SAFETY: getppid has no failure.
    if unsafe { libc::getppid() } != parent {
        // the engine ended before the signal was asked for
        unsafe { libc::_exit(0) };
    }
    let _ = std::thread::Builder::new().name("kiri-plan-parent".into()).stack_size(64 << 10).spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(100));
            // SAFETY: getppid has no failure; _exit ends at once.
            if unsafe { libc::getppid() } != parent {
                unsafe { libc::_exit(0) };
            }
        }
    });
}

/// The stack planning runs on: the engine's build thread's.
pub const PLAN_STACK: usize = 64 << 20;

fn plan_loop() -> ! {
    let asking = Asking { io: Mutex::new((io::stdin(), io::stdout())) };
    loop {
        let req = {
            let mut g = asking.io.lock().unwrap_or_else(|e| e.into_inner());
            let r = &mut g.0;
            match (read_frame(r), read_frame(r)) {
                (Ok((b'Q', q)), Ok((b'F', df))) => parse(&q).map(|q| (q, df)),
                (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => std::process::exit(0),
                _ => std::process::exit(3),
            }
        };
        let Ok((q, df)) = req else { std::process::exit(3) };
        let opts = options_of(&q);
        let out = convert::convert(&df, &opts, &asking);
        let done = json!({"ok": out.result.is_ok()});
        let mut g = asking.io.lock().unwrap_or_else(|e| e.into_inner());
        if json_frame(&mut g.1, b'D', &done).is_err() {
            std::process::exit(0);
        }
    }
}

/// The child's limits on itself, as [`serve`] takes them first; public
/// for the tests that check what they refuse.
#[doc(hidden)]
// The RLIMIT_ constants are c_int on some C libraries and u32 on others.
#[allow(clippy::unnecessary_cast)]
pub fn confine() -> io::Result<()> {
    fn limit(what: i32, n: u64) -> io::Result<()> {
        let l = libc::rlimit { rlim_cur: n as libc::rlim_t, rlim_max: n as libc::rlim_t };
        // SAFETY: a plain struct for the call.
        if unsafe { libc::setrlimit(what as _, &l) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    limit(libc::RLIMIT_CORE as i32, 0)?;
    limit(libc::RLIMIT_FSIZE as i32, 0)?;
    limit(libc::RLIMIT_CPU as i32, crate::dockerfile::limits::MAX_PLAN_TIME.as_secs() * 4)?;
    #[cfg(target_os = "linux")]
    {
        limit(libc::RLIMIT_AS as i32, MAX_CHILD_ADDRESS_SPACE)?;
        drop_privileges()?;
        limit(libc::RLIMIT_NPROC as i32, 0)?;
        limit(libc::RLIMIT_NOFILE as i32, 8)?;
        seccomp::install().map_err(seccomp_install_error)?;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = MAX_CHILD_ADDRESS_SPACE;
        limit(libc::RLIMIT_NOFILE as i32, 8)?;
        sandbox()?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_privileges() -> io::Result<()> {
    // SAFETY: plain calls on this process.
    unsafe {
        if libc::geteuid() == 0 {
            let nobody: libc::uid_t = 65534;
            if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(nobody) != 0 || libc::setuid(nobody) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn sandbox() -> io::Result<()> {
    unsafe extern "C" {
        fn sandbox_init(profile: *const libc::c_char, flags: u64, errorbuf: *mut *mut libc::c_char) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }
    // Nothing allowed but what a running process needs to compute: no
    // file opened, no network, no process started, no service looked up.
    // What is already open (its pipes) is read and written as before.
    let profile = std::ffi::CString::new(PROFILE).map_err(io::Error::other)?;
    let mut err: *mut libc::c_char = std::ptr::null_mut();
    // SAFETY: a profile as a C string; the error buffer is read, then freed.
    if unsafe { sandbox_init(profile.as_ptr(), 0, &mut err) } != 0 {
        let m = if err.is_null() { String::new() } else { unsafe { std::ffi::CStr::from_ptr(err) }.to_string_lossy().into_owned() };
        if !err.is_null() {
            unsafe { sandbox_free_error(err) };
        }
        return Err(io::Error::other(format!("the sandbox could not be entered: {m}")));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
const PROFILE: &str = "(version 1)(deny default)";

/// `EINVAL` from a valid filter, or `ENOSYS` for the call itself, means the
/// interface is missing or too old: most often a binary of another
/// architecture translated by a user-mode emulator (Rosetta answers `EINVAL`,
/// QEMU's user mode `ENOSYS`). Keep the planner sealed rather than silently
/// dropping seccomp; say what environment cannot run it.
#[cfg(target_os = "linux")]
fn seccomp_install_error(e: io::Error) -> io::Error {
    if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
        return io::Error::other(format!(
            "the planner's seccomp filter is not available in this Linux environment ({e}); when the binary runs under a user-mode emulator such as Rosetta or QEMU, use a native-architecture kiri-forge binary instead"
        ));
    }
    e
}

/// A seccomp filter that refuses, with EPERM, what planning never needs:
/// sockets, opening files, exec, and new processes or threads.
#[cfg(target_os = "linux")]
mod seccomp {
    use std::io;

    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xC000_00B7;

    fn denied() -> Vec<libc::c_long> {
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut v = vec![
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_openat,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_ptrace,
            libc::SYS_mount,
            libc::SYS_unshare,
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([libc::SYS_open, libc::SYS_fork, libc::SYS_vfork, libc::SYS_creat]);
        v
    }

    pub fn install() -> io::Result<()> {
        // struct seccomp_data: nr at 0, arch at 4
        const LD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
        const RET: u16 = 0x06; // BPF_RET | BPF_K
        const ALLOW: u32 = 0x7fff_0000;
        const KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
        let errno = 0x0005_0000 | libc::EPERM as u32;
        let f = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
        let mut prog = vec![f(LD, 0, 0, 4), f(JEQ, 1, 0, ARCH), f(RET, 0, 0, KILL), f(LD, 0, 0, 0)];
        for nr in denied() {
            prog.push(f(JEQ, 0, 1, nr as u32));
            prog.push(f(RET, 0, 0, errno));
        }
        prog.push(f(RET, 0, 0, ALLOW));
        let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
        // Every thread of the process, not only this one (TSYNC), so a
        // thread started before the filter has it too.
        const SET_MODE_FILTER: libc::c_long = 1;
        const FLAG_TSYNC: libc::c_long = 1;
        // SAFETY: a filter program that lives for the call; no-new-privs is set.
        if unsafe { libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, FLAG_TSYNC, &fprog as *const libc::sock_fprog) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

// ---- the engine's side ----

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    stderr: Option<std::thread::JoinHandle<Vec<u8>>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(t) = self.stderr.take() {
            let _ = t.join();
        }
    }
}

impl Worker {
    /// The child's own diagnostic, drained beside it so a full stderr pipe
    /// never stalls it; capped because it is only a diagnostic.
    fn stderr_detail(&mut self) -> String {
        let bytes = self.stderr.take().and_then(|t| t.join().ok()).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let mut out = String::new();
        for c in text.trim().chars().take(MAX_CHILD_STDERR) {
            out.push(if c.is_control() && c != '\n' && c != '\t' { '?' } else { c });
        }
        out
    }
}

/// At most this many bytes of the planner's stderr are repeated in a build
/// error (the reader drains and discards anything past it).
const MAX_CHILD_STDERR: usize = 4 << 10;

fn read_stderr(mut pipe: std::process::ChildStderr) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = MAX_CHILD_STDERR.saturating_sub(out.len());
                out.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
}

/// Plans Dockerfiles in child processes of `program` started with
/// [`SERVE_ARG`], one child per build.
pub struct Planner {
    program: PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
    /// Resident memory and time a child may take for one plan.
    pub max_memory: u64,
    pub max_time: Duration,
    last: std::sync::atomic::AtomicU32,
}

impl std::fmt::Debug for Planner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Planner").field("program", &self.program).finish_non_exhaustive()
    }
}

impl Planner {
    /// Children are `program args...`, with only `env` set.
    pub fn new(program: PathBuf, args: Vec<String>, env: Vec<(String, String)>) -> Arc<Planner> {
        Planner::with_limits(program, args, env, MAX_CHILD_MEMORY, crate::dockerfile::limits::MAX_PLAN_TIME)
    }

    /// As [`Planner::new`], with other limits for the child.
    pub fn with_limits(program: PathBuf, args: Vec<String>, env: Vec<(String, String)>, max_memory: u64, max_time: Duration) -> Arc<Planner> {
        Arc::new(Planner { program, args, env, max_memory, max_time, last: std::sync::atomic::AtomicU32::new(0) })
    }

    /// Children of the running binary, started with [`SERVE_ARG`].
    pub fn this_binary() -> io::Result<Arc<Planner>> {
        Ok(Planner::new(std::env::current_exe()?, vec![SERVE_ARG.into()], Vec::new()))
    }

    /// The process id of the child that planned last (0: none yet).
    #[doc(hidden)]
    pub fn last_child(&self) -> u32 {
        self.last.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn start(&self) -> io::Result<Worker> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args).env_clear().envs(self.env.iter().map(|(k, v)| (k, v))).env(PARENT_ENV, std::process::id().to_string()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| io::Error::other("no stderr"))?;
        let stderr = match std::thread::Builder::new().name("kiri-plan-stderr".into()).spawn(move || read_stderr(stderr)) {
            Ok(t) => t,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        Ok(Worker { child, stdin, stdout, stderr: Some(stderr) })
    }

    /// Plans `dockerfile` in a child, answering its image lookups from
    /// `images`; the answers it got, for the engine's own plan. An error
    /// is the build's: the child crashed, was killed past a limit, or the
    /// build was cancelled.
    pub fn check(&self, dockerfile: &[u8], opts: &convert::Options, images: &dyn ImageSource) -> Result<Answers, String> {
        // Killed and reaped when it goes out of scope (Worker's drop):
        // whatever ends this plan ends its child.
        let mut w = self.start().map_err(|e| format!("could not start the Dockerfile planner: {e}"))?;
        let pid = w.child.id();
        self.last.store(pid, std::sync::atomic::Ordering::SeqCst);
        let done: Arc<(Mutex<bool>, std::sync::Condvar)> = Arc::default();
        let why: Arc<Mutex<Option<String>>> = Arc::default();
        let watch = {
            let (done, why, cancel, memory, time) = (Arc::clone(&done), Arc::clone(&why), opts.cancel.clone(), self.max_memory, self.max_time);
            std::thread::Builder::new().name("kiri-plan-watch".into()).spawn(move || watch(pid, &done, &why, &cancel, memory, time))
        };
        let watch = watch.map_err(|e| format!("could not watch the Dockerfile planner: {e}"))?;
        let r = talk(&mut w, dockerfile, opts, images);
        *done.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        done.1.notify_all();
        let _ = watch.join();
        let killed = why.lock().unwrap_or_else(|e| e.into_inner()).take();
        match (r, killed) {
            (Ok(a), None) => Ok(a),
            (_, Some(why)) => Err(why),
            (Err(_), None) => {
                let _ = w.child.kill();
                let status = w.child.wait().ok();
                let mut message = match status.and_then(|s| exit_signal(&s)) {
                    Some(sig) => format!("reading the Dockerfile failed: the planner stopped on signal {sig} (a crash or a limit passed)"),
                    None => "reading the Dockerfile failed: the planner stopped".into(),
                };
                let detail = w.stderr_detail();
                if !detail.is_empty() {
                    message.push_str(": ");
                    message.push_str(&detail);
                }
                Err(message)
            }
        }
    }
}

fn exit_signal(s: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    s.signal()
}

fn talk(w: &mut Worker, dockerfile: &[u8], opts: &convert::Options, images: &dyn ImageSource) -> io::Result<Answers> {
    json_frame(&mut w.stdin, b'Q', &options_json(opts))?;
    write_frame(&mut w.stdin, b'F', dockerfile)?;
    let mut answers = Answers::default();
    // full answers by config digest, for the config lookups that follow
    let mut by_config: HashMap<String, ResolvedImage> = HashMap::new();
    loop {
        let (kind, body) = read_frame(&mut w.stdout)?;
        match kind {
            b'R' => {
                let q = parse(&body)?;
                let s = |k: &str| q[k].as_str().unwrap_or_default().to_owned();
                let (reference, p) = (s("reference"), ports::Platform { os: s("os"), architecture: s("architecture"), variant: s("variant") });
                let r = images.resolve(&reference, &p).map_err(|e| Failure::of(&e));
                match &r {
                    Ok(img) => {
                        by_config.insert(img.config_digest.as_str().to_owned(), img.clone());
                        let v = json!({"reference": img.reference, "root_digest": img.root_digest.as_str(), "manifest_digest": img.manifest_digest.as_str(), "config_digest": img.config_digest.as_str()});
                        json_frame(&mut w.stdin, b'r', &v)?;
                    }
                    Err(f) => json_frame(&mut w.stdin, b'e', &f.json())?,
                }
                answers.resolved.insert(key(&reference, &p), r);
            }
            b'C' => {
                let q = parse(&body)?;
                let digest = q["config_digest"].as_str().unwrap_or_default().to_owned();
                let r = match by_config.get(&digest) {
                    Some(img) => images.fetch_config(img).map_err(|e| Failure::of(&e)),
                    None => Err(Failure(Kind::NotFound, format!("config {digest} was never resolved"))),
                };
                match &r {
                    Ok(c) => write_frame(&mut w.stdin, b'c', c)?,
                    Err(f) => json_frame(&mut w.stdin, b'e', &f.json())?,
                }
                answers.configs.insert(digest, r);
            }
            b'D' => return Ok(answers),
            _ => return Err(io::Error::other("unexpected frame from the planner")),
        }
    }
}

/// Kills the child past its memory or its time, or when the build is
/// cancelled, saying why in `why`.
fn watch(pid: u32, done: &(Mutex<bool>, std::sync::Condvar), why: &Mutex<Option<String>>, cancel: &ports::Cancel, memory: u64, limit: Duration) {
    let began = Instant::now();
    let mut finished = done.0.lock().unwrap_or_else(|e| e.into_inner());
    while !*finished {
        let reason = if cancel.is_cancelled() {
            Some(crate::dockerfile::limits::CANCELED.to_owned())
        } else if began.elapsed() > limit {
            Some(format!("reading and planning the Dockerfile took too long: more than {} seconds", limit.as_secs_f64()))
        } else if resident(pid).is_some_and(|m| m > memory) {
            Some(format!("reading the Dockerfile takes too much memory: more than {} MiB", memory >> 20))
        } else {
            None
        };
        if let Some(r) = reason {
            *why.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
            // SAFETY: a signal to our own child, which has not been reaped
            // (the caller waits on it only after this thread ends).
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            return;
        }
        finished = done.1.wait_timeout(finished, Duration::from_millis(5)).unwrap_or_else(|e| e.into_inner()).0;
    }
}

/// The resident memory of process `pid`, in bytes.
fn resident(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
        let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
        // SAFETY: a plain query.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Some(pages.saturating_mul(u64::try_from(page).ok()?))
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_taskinfo>() as i32;
        // SAFETY: the struct is the size given.
        let n = unsafe { libc::proc_pidinfo(pid as i32, libc::PROC_PIDTASKINFO, 0, (&raw mut info).cast(), size) };
        (n == size).then_some(info.pti_resident_size)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_go_through_json_whole() {
        let o = convert::Options {
            build_args: [("A".to_string(), "1".to_string())].into(),
            target: "t".into(),
            labels: [("l".to_string(), "v".to_string())].into(),
            platform: Some(Platform::new("linux", "arm64", "v8")),
            build_platform: Platform::new("linux", "amd64", ""),
            multi_platform: true,
            dockerignore: vec!["*.log".into()],
            named_contexts: [("n".to_string(), "docker-image://x".to_string())].into(),
            network: plan::Network::None,
            shm_size: 7,
            ulimits: vec![ports::Ulimit { name: "nofile".into(), soft: 1, hard: 2 }],
            context_epoch: Some(9),
            ..convert::Options::default()
        };
        let back = options_of(&options_json(&o));
        assert_eq!(format!("{:?}", options_json(&back)), format!("{:?}", options_json(&o)));
    }

    #[test]
    fn frames_refuse_a_length_past_the_bound() {
        let mut b = vec![b'F'];
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_frame(&mut &b[..]).is_err());
        let mut out = Vec::new();
        write_frame(&mut out, b'x', b"abc").unwrap();
        assert_eq!(read_frame(&mut &out[..]).unwrap(), (b'x', b"abc".to_vec()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_einval_names_the_emulation_problem() {
        let e = seccomp_install_error(io::Error::from_raw_os_error(libc::EINVAL));
        let text = e.to_string();
        assert!(text.contains("seccomp"), "{text}");
        assert!(text.contains("native-architecture"), "{text}");
        let other = seccomp_install_error(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(other.raw_os_error(), Some(libc::EPERM));
    }

    /// QEMU's user mode has no seccomp(2) and answers ENOSYS, not EINVAL:
    /// the same remedy must be named.
    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_enosys_under_qemu_names_the_emulation_problem() {
        let text = seccomp_install_error(io::Error::from_raw_os_error(libc::ENOSYS)).to_string();
        assert!(text.contains("native-architecture"), "{text}");
        assert!(text.contains("QEMU"), "{text}");
    }
}
