//! Timings for the converter's hot spots; not checks. Run by hand:
//! `cargo test --profile fast -p kiri-forge --test convert_bench -- --ignored --nocapture`.
//!
//! Each benchmark converts a large input a few times and prints every run
//! and the median, so the same binary can be run before and after a change.

use std::io::Write;
use std::time::{Duration, Instant};

use kiri_forge::convert::{self, platform};
use kiri_forge::ports::{self, Digest, ImageSource, LayerBlob, ResolvedImage};

const DEFAULT_CONFIG: &str = r#"{
  "architecture": "amd64",
  "os": "linux",
  "config": {
    "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
    "Cmd": ["/bin/sh"]
  },
  "rootfs": {"type": "layers", "diff_ids": ["sha256:1111111111111111111111111111111111111111111111111111111111111111"]},
  "history": [{"created_by": "/bin/sh -c #(nop) base layer"}]
}"#;

/// The generator's fake resolver: every name is a one-layer linux/amd64
/// image, the digest the sha256 of the name.
struct Images;

impl ImageSource for Images {
    fn resolve(&self, reference: &str, _platform: &ports::Platform) -> Result<ResolvedImage, ports::Error> {
        let d = Digest::of(reference.as_bytes());
        Ok(ResolvedImage { reference: reference.into(), root_digest: d.clone(), manifest_digest: d.clone(), config_digest: d, layers: Vec::<LayerBlob>::new() })
    }

    fn fetch_config(&self, _image: &ResolvedImage) -> Result<Vec<u8>, ports::Error> {
        Ok(DEFAULT_CONFIG.as_bytes().to_vec())
    }

    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn Write) -> Result<(), ports::Error> {
        Err(ports::Error::Unsupported("no layers here".into()))
    }
}

fn opts() -> convert::Options {
    convert::Options { build_platform: platform::Platform::build_default(), platform: Some(platform::Platform::build_default()), ..convert::Options::default() }
}

/// Runs `f` once to warm up, then `runs` times; prints every time and the
/// median.
fn timed(name: &str, runs: usize, mut f: impl FnMut()) {
    f();
    let mut times: Vec<Duration> = Vec::new();
    for _ in 0..runs {
        let t = Instant::now();
        f();
        times.push(t.elapsed());
    }
    let all: Vec<String> = times.iter().map(|t| format!("{:.2}ms", t.as_secs_f64() * 1e3)).collect();
    times.sort();
    println!("{name}: median {:.2}ms  [{}]", times[runs / 2].as_secs_f64() * 1e3, all.join(", "));
}

/// `n` stages, each built on the one before with an ARG and a RUN: the
/// image and the build args of a stage grow down the chain.
fn chain(n: usize) -> String {
    let mut df = String::from("FROM alpine AS s0\nARG a0=0\nRUN echo 0\n");
    for i in 1..n {
        df.push_str(&format!("FROM s{} AS s{i}\nARG a{i}={i}\nRUN echo {i}\n", i - 1));
    }
    df
}

/// (a) init_state: a 200-stage chain, resolved and dispatched.
#[test]
#[ignore]
fn init_state_chain() {
    let df = chain(200);
    let o = opts();
    timed("(a) 200-stage chain", 5, || {
        let out = convert::convert(df.as_bytes(), &o, &Images);
        assert!(out.result.is_ok(), "{:?}", out.result.err());
    });
}

/// (b) format_target_platform: a multi-platform build where every RUN's
/// step name reads the target platform out of a 20-entry environment.
#[test]
#[ignore]
fn target_platform_env() {
    let mut df = String::from("FROM alpine\n");
    for i in 0..20 {
        df.push_str(&format!("ENV K{i}=value{i}\n"));
    }
    for _ in 0..10_000 {
        df.push_str("RUN echo x\n");
    }
    let o = convert::Options { multi_platform: true, ..opts() };
    timed("(b) 20 ENV + 10k RUN, multi-platform", 3, || {
        let out = convert::convert(df.as_bytes(), &o, &Images);
        assert!(out.result.is_ok(), "{:?}", out.result.err());
    });
}
