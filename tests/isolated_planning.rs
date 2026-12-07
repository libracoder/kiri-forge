//! Planning in a child process (`kiri_forge::isolate`): the plan made with
//! the child's answers is the plan made in process; a child that crashes,
//! overflows its stack, takes too much memory or too long fails that one
//! build with an error saying so, and the parent goes on; every Dockerfile
//! the reviews found taking an engine down fails or builds through it.
//!
//! No test harness: this binary is also the child (`__plan`), and its
//! misbehaving stand-ins (`__crash`, `__deep`, `__hog`, `__spin`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use kiri_forge::convert::{self, Options, platform::Platform};
use kiri_forge::isolate::{Planner, SERVE_ARG};
use kiri_forge::ports::{self, Digest, Error, ImageSource, LayerBlob, ResolvedImage};

struct Images {
    config: Vec<u8>,
    calls: AtomicUsize,
}

impl Images {
    fn new(config: &[u8]) -> Images {
        Images { config: config.to_vec(), calls: AtomicUsize::new(0) }
    }
}

impl ImageSource for Images {
    fn resolve(&self, r: &str, _: &ports::Platform) -> Result<ResolvedImage, Error> {
        self.calls.fetch_add(1, Relaxed);
        if r.contains("missing") {
            return Err(Error::NotFound(format!("{r}: not found")));
        }
        let d = Digest::parse(&format!("sha256:{}", "b".repeat(64))).unwrap();
        Ok(ResolvedImage { reference: r.to_owned(), root_digest: d.clone(), manifest_digest: d.clone(), config_digest: d, layers: Vec::new() })
    }
    fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
        self.calls.fetch_add(1, Relaxed);
        Ok(self.config.clone())
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
        Err(Error::NotFound("layer".into()))
    }
}

const LINUX: &[u8] = br#"{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/usr/bin","HOME=/root"],"WorkingDir":"/app"},"rootfs":{"type":"layers","diff_ids":[]}}"#;

fn opts() -> Options {
    Options { build_platform: Platform::new("linux", "amd64", ""), ..Options::default() }
}

fn exe() -> std::path::PathBuf {
    std::env::current_exe().unwrap()
}

fn planner() -> Arc<Planner> {
    Planner::new(exe(), vec![SERVE_ARG.into()], Vec::new())
}

/// Plans `df` in a child, then in process with its answers: the plan or
/// the error, as text.
fn through_child(p: &Planner, df: &str, images: &dyn ImageSource) -> Result<String, String> {
    let o = opts();
    let answers = p.check(df.as_bytes(), &o, images)?;
    let replay = kiri_forge::isolate::Replay { answers: &answers, inner: images };
    let r = convert::convert(df.as_bytes(), &o, &replay).result;
    r.map(|p| format!("{p:?}")).map_err(|e| e.message)
}

fn in_process(df: &str, images: &dyn ImageSource) -> Result<String, String> {
    convert::convert(df.as_bytes(), &opts(), images).result.map(|p| format!("{p:?}")).map_err(|e| e.message)
}

fn the_plan_is_the_same_as_in_process() {
    let p = planner();
    for df in [
        "FROM scratch\nCOPY a /b\n",
        "FROM base:1 AS b\nARG X=1\nRUN echo $X\nFROM b\nCOPY --from=other:2 /x /y\nENV A=$X\n",
        "FROM missing:1\nRUN true\n",
        "FROM scratch\nRUN ${\n",
        "ARG V=1\nFROM base:$V\nONBUILD RUN true\nFROM scratch\nEXPOSE 80 81/udp\nLABEL a=b\n",
    ] {
        let images = Images::new(LINUX);
        let expected = in_process(df, &images);
        let images = Images::new(LINUX);
        let got = through_child(&p, df, &images);
        assert_eq!(got, expected, "{df:?}");
        // each lookup was made once, by the child; the second plan got
        // the same answers without asking again
        let direct = Images::new(LINUX);
        let _ = in_process(df, &direct);
        assert_eq!(images.calls.load(Relaxed), direct.calls.load(Relaxed), "{df:?}");
    }
}

/// What the engine plans on its build thread plans in the child too: the
/// deepest nesting the builder takes and a long chain of stages.
fn deep_inputs_plan_in_the_child_as_in_process() {
    let p = planner();
    let mut chain = String::from("FROM scratch AS s0\n");
    for i in 1..5000 {
        chain.push_str(&format!("FROM s{} AS s{i}\n", i - 1));
    }
    let nested = format!("FROM scratch\nENV X={}v{}\n", "${A:-".repeat(64), "}".repeat(64));
    let json = format!("FROM scratch\nCMD {}\"a\"{}\n", "[".repeat(10_000), "]".repeat(10_000));
    for df in [chain, nested, json] {
        let d = df.clone();
        let expected = std::thread::Builder::new().stack_size(kiri_forge::isolate::PLAN_STACK).spawn(move || in_process(&d, &Images::new(LINUX))).unwrap().join().unwrap();
        let got = through_child(&p, &df, &Images::new(LINUX));
        assert_eq!(got.as_ref().err(), expected.as_ref().err(), "{} bytes", df.len());
        assert_eq!(got.is_ok(), expected.is_ok());
    }
}

/// Whether process `pid` is gone (or a zombie no one has reaped yet).
fn gone(pid: u32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
        return true;
    }
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, r)| r.trim_start().starts_with('Z')))
}

fn wait_gone(pid: u32, within: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < within {
        if gone(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    gone(pid)
}

/// A child lives for its build only: none is left once a plan ends, by
/// success, error or cancel. The start of one, measured per build.
fn a_child_lives_only_for_its_build() {
    let p = planner();
    let images = Images::new(LINUX);
    let mut total = Duration::ZERO;
    for df in ["FROM scratch\n", "FROM base:1\nRUN true\nCOPY a b\n", "FROM missing:1\n", "FROM scratch\nRUN ${\n"] {
        for _ in 0..5 {
            let t = Instant::now();
            let _ = through_child(&p, df, &images);
            total += t.elapsed();
            let pid = p.last_child();
            assert!(pid != 0 && gone(pid), "{df:?}: planner {pid} still running after its build");
        }
    }
    eprintln!("planning in a child: {:?} a build, the child's start included", total / 20);
}

/// The stand-in engine: plans in a child, and dies (abort, no clean-up)
/// while the child waits for an image answer, after printing its pid.
fn engine_that_dies() -> ! {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    struct Dies(Arc<AtomicBool>);
    impl ImageSource for Dies {
        fn resolve(&self, _: &str, _: &ports::Platform) -> Result<ResolvedImage, Error> {
            while !self.0.load(SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            std::process::abort()
        }
        fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
            std::process::abort()
        }
        fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
            std::process::abort()
        }
    }
    let p = planner();
    let ready = Arc::new(AtomicBool::new(false));
    {
        let p = Arc::clone(&p);
        let ready = Arc::clone(&ready);
        std::thread::spawn(move || loop {
            let pid = p.last_child();
            if pid != 0 {
                // Something else of the engine's (here a sleep) holds the
                // child's pipes open, so the child sees no end of input
                // when the engine dies: only the parent's death tells it.
                for fd in 3..256 {
                    // SAFETY: clearing close-on-exec on this process's descriptors.
                    unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
                }
                let holder = std::process::Command::new("sleep").arg("30").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).spawn().map_or(0, |c| c.id());
                println!("{pid} {holder}");
                let _ = std::io::stdout().flush();
                ready.store(true, SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        });
    }
    let _ = p.check(b"FROM base:1\n", &opts(), &Dies(ready));
    std::process::exit(9)
}

/// A child never outlives the engine that started it, however the engine
/// ends.
fn a_child_dies_with_its_engine() {
    let out = std::process::Command::new(exe()).arg("__engine_dies").stderr(std::process::Stdio::null()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut ids = text.split_whitespace().map(|v| v.parse::<u32>().unwrap_or(0));
    let (pid, holder) = (ids.next().unwrap_or(0), ids.next().unwrap_or(0));
    assert!(pid != 0 && holder != 0, "no planner or holder pid: {out:?}");
    assert!(!out.status.success(), "the stand-in engine was to die: {:?}", out.status);
    let died = wait_gone(pid, Duration::from_secs(5));
    // SAFETY: ending the holder this test started.
    unsafe { libc::kill(holder as libc::pid_t, libc::SIGKILL) };
    if !died {
        // SAFETY: ending the planner this test started.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }
    assert!(died, "planner {pid} outlived its engine");
}

/// The stand-ins: each reads a request and then misbehaves.
fn misbehave(how: &str) -> ! {
    let mut b = [0u8; 5];
    let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut b);
    match how {
        "__crash" => std::process::abort(),
        "__stderr" => {
            eprintln!("planner: seccomp unavailable under Rosetta");
            std::process::exit(2);
        }
        "__deep" => {
            #[allow(unconditional_recursion)]
            fn down(n: u64) -> u64 {
                let a = [n; 512];
                std::hint::black_box(&a);
                down(n + 1) + a[3]
            }
            std::process::exit(down(0) as i32)
        }
        "__hog" => {
            let mut v: Vec<Vec<u8>> = Vec::new();
            loop {
                v.push(vec![1u8; 16 << 20]);
            }
        }
        _ => loop {
            std::hint::spin_loop();
        },
    }
}

/// Under the child's limits: what still works (bit set) of opening a file,
/// creating one, connecting out, starting a process, starting a thread.
fn confined() -> ! {
    kiri_forge::isolate::confine().unwrap();
    let mut got = 0;
    if std::fs::File::open("/etc/hosts").is_ok() {
        got |= 1;
    }
    if std::fs::File::create(std::env::temp_dir().join(format!("kiri-confined-{}", std::process::id()))).is_ok() {
        got |= 2;
    }
    if std::net::TcpStream::connect_timeout(&"127.0.0.1:9".parse().unwrap(), Duration::from_millis(200)).is_ok() || std::net::UdpSocket::bind("127.0.0.1:0").is_ok() {
        got |= 4;
    }
    if std::process::Command::new("/bin/sh").arg("-c").arg("true").status().is_ok() {
        got |= 8;
    }
    if std::thread::Builder::new().spawn(|| ()).is_ok_and(|t| t.join().is_ok()) {
        got |= 16;
    }
    std::process::exit(got)
}

fn the_child_opens_connects_and_starts_nothing() {
    let s = std::process::Command::new(exe()).arg("__confined").stderr(std::process::Stdio::null()).status().unwrap();
    // macOS has no limit on a process's threads; its sandbox refuses the rest
    let allowed = if cfg!(target_os = "macos") { 16 } else { 0 };
    assert_eq!(s.code().map(|c| c & !allowed), Some(0), "what still worked (1 open, 2 create, 4 network, 8 process, 16 thread): {s:?}");
}

fn a_child_that_fails_fails_its_build_and_nothing_else() {
    let images = Images::new(LINUX);
    for (how, says) in [("__crash", "signal"), ("__deep", "signal"), ("__hog", "memory"), ("__spin", "too long")] {
        let p = Planner::with_limits(exe(), vec![how.into()], Vec::new(), 256 << 20, Duration::from_secs(2));
        let t = Instant::now();
        let e = p.check(b"FROM scratch\n", &opts(), &images).unwrap_err();
        assert!(e.contains(says), "{how}: {e}");
        assert!(t.elapsed() < Duration::from_secs(20), "{how}: {:?}", t.elapsed());
        // the parent goes on: the real planner still plans
        through_child(&planner(), "FROM scratch\n", &images).unwrap();
    }
}

fn a_childs_own_diagnostic_is_in_the_build_error() {
    let p = Planner::with_limits(exe(), vec!["__stderr".into()], Vec::new(), 256 << 20, Duration::from_secs(2));
    let e = p.check(b"FROM scratch\n", &opts(), &Images::new(LINUX)).unwrap_err();
    assert!(e.contains("the planner stopped"), "{e}");
    assert!(e.contains("seccomp unavailable under Rosetta"), "{e}");
}

fn a_cancelled_build_ends_its_child() {
    let p = Planner::with_limits(exe(), vec!["__spin".into()], Vec::new(), 256 << 20, Duration::from_secs(600));
    let o = opts();
    let c = o.cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        c.cancel();
    });
    let e = p.check(b"FROM scratch\n", &o, &Images::new(LINUX)).unwrap_err();
    t.join().unwrap();
    assert_eq!(e, "context canceled");
}

/// Every Dockerfile the reviews found taking an engine down: through the
/// child each one builds or fails with an error, quickly, and the parent
/// stays.
fn the_reviews_dockerfiles_fail_alone() {
    let p = planner();
    let evil = br#"{"architecture":"amd64","os":"linux","config":{"OnBuild":["COPY --from=evil /x /x"]},"rootfs":{"type":"layers","diff_ids":[]}}"#;
    let windows = br#"{"architecture":"amd64","os":"windows","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let mut cases: Vec<(String, &[u8])> = vec![
        (format!("FROM scratch\nENV X={}v{}\n", "${A:-".repeat(10_000), "}".repeat(10_000)), LINUX),
        ("FROM scratch AS a\nONBUILD COPY --from=b /x /y\nFROM a AS b\n".into(), LINUX),
        ("FROM evil\n".into(), evil),
        ("FROM --platform=windows/amd64 img\nWORKDIR \u{20ac}x\n".into(), windows),
        (format!("FROM scratch\nENV V={}\nENV R='{}'\nENV W=${{V//*/$R}}\n", "a".repeat(16 << 10), vec!["$0".repeat(8192); 4].join("\\\n")), LINUX),
        (format!("FROM scratch\nEXPOSE{}\n", " 0-65535".repeat(40)), LINUX),
        (format!("FROM scratch\nENV A={}\n{}", "a".repeat(60_000), "ENV A=$A$A\n".repeat(12)), LINUX),
        (format!("FROM scratch\nENV W=${{X/{}/}}\n", vec!["*".repeat(32768); 256].join("\\\n")), LINUX),
        (format!("FROM scratch\n{}RUN true\n", "ONBUILD \\\n".repeat(200_000)), LINUX),
    ];
    let mut chain = String::from("FROM scratch AS s0\nARG A0=1\n");
    for i in 1..=2000 {
        chain.push_str(&format!("FROM s{} AS s{i}\nARG A{i}=1\nRUN x\n", i - 1));
    }
    cases.push((chain, LINUX));
    let mut fan = String::from("FROM scratch AS a0\nFROM scratch AS b0\n");
    for i in 1..=400 {
        fan.push_str(&format!("FROM a{} AS a{i}\nCOPY --from=b{} / /\nFROM scratch AS b{i}\n", i - 1, i - 1));
    }
    cases.push((fan, LINUX));
    for (df, cfg) in cases {
        let images = Images::new(cfg);
        let t = Instant::now();
        let r = through_child(&p, &df, &images);
        assert!(t.elapsed() < Duration::from_secs(60), "{:?}", t.elapsed());
        eprintln!("{} bytes: {:?} in {:?}", df.len(), r.as_ref().map(|_| "planned").map_err(|e| e.chars().take(100).collect::<String>()), t.elapsed());
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some(SERVE_ARG) => kiri_forge::isolate::serve(),
        Some(how @ ("__crash" | "__deep" | "__hog" | "__spin" | "__stderr")) => misbehave(how),
        Some("__confined") => confined(),
        Some("__engine_dies") => engine_that_dies(),
        _ => {}
    }
    let filter = args.iter().find(|a| !a.starts_with('-')).cloned().unwrap_or_default();
    let tests: [(&str, fn()); 9] = [
        ("deep_inputs_plan_in_the_child_as_in_process", deep_inputs_plan_in_the_child_as_in_process),
        ("the_child_opens_connects_and_starts_nothing", the_child_opens_connects_and_starts_nothing),
        ("the_plan_is_the_same_as_in_process", the_plan_is_the_same_as_in_process),
        ("a_child_lives_only_for_its_build", a_child_lives_only_for_its_build),
        ("a_child_dies_with_its_engine", a_child_dies_with_its_engine),
        ("a_child_that_fails_fails_its_build_and_nothing_else", a_child_that_fails_fails_its_build_and_nothing_else),
        ("a_childs_own_diagnostic_is_in_the_build_error", a_childs_own_diagnostic_is_in_the_build_error),
        ("a_cancelled_build_ends_its_child", a_cancelled_build_ends_its_child),
        ("the_reviews_dockerfiles_fail_alone", the_reviews_dockerfiles_fail_alone),
    ];
    let mut failed = 0;
    for (name, f) in tests {
        if !name.contains(&filter) {
            continue;
        }
        let r = std::panic::catch_unwind(f);
        println!("test {name} ... {}", if r.is_ok() { "ok" } else { "FAILED" });
        failed += usize::from(r.is_err());
    }
    if failed > 0 {
        std::process::exit(101);
    }
}
