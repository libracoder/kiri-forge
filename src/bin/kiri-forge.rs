//! `kiri-forge`: standalone Dockerfile build engine and persistent RPC worker.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Map, Value, json};

use kiri_forge::build::{self, Event, NamedContext, Outcome, Plain};
use kiri_forge::cache::StepCache;
use kiri_forge::isolate::{Planner, SERVE_ARG};
use kiri_forge::ports::{Network, Platform, Ulimit};
use kiri_forge::rpc::{PROTOCOL_VERSION, b64};
use kiri_forge::sandbox::SANDBOX_ARG;
use kiri_forge::standalone::{
    LocalStore, StandaloneImageSource, StandaloneStepRunner, UnixHttpClient,
    discover_engine_socket, export_docker_tar, export_local_dir, export_oci_dir, export_oci_tar,
    resolve_ssh_specs,
};
use kiri_forge::worker::{self, BUILD_STACK};

const HELP_MAIN: &str = "\
Usage:  kiri-forge <command> [options]

Kiri Forge — standalone Dockerfile build engine and persistent worker daemon.

Commands:
  build      Build an image from a Dockerfile (standalone tar/OCI or via Kiri/Docker)
  worker     Run the persistent Unix-socket RPC worker daemon for Kiri
  version    Print the kiri-forge version and protocol metadata
  help       Show help for kiri-forge or a subcommand

Options:
  -h, --help       Print help
  -V, --version    Print version
";

const HELP_BUILD: &str = "\
Usage:  kiri-forge build [OPTIONS] CONTEXT

Build an image from a Dockerfile using Kiri Forge.

Options:
  -f, --file string              Name of the Dockerfile (default: CONTEXT/Dockerfile; - for stdin)
  -t, --tag list                 Name and optional tag (name:tag)
      --build-arg list           Set build-time variables (KEY=VAL or KEY)
      --label list               Set image metadata labels
      --target string            Set target build stage to build
      --platform string          Set target platform (e.g. linux/amd64, linux/arm64)
      --progress string          Progress output type (auto, plain, tty, quiet)
      --iidfile string           Write the built image ID to the file
      --secret list              Secret to expose to the build (id=x,src=path or id=x,env=VAR)
      --ssh list                 SSH agent socket to expose (default|<id>[=<socket>])
      --build-context list       Additional build contexts (name=docker-image://ref, name=URL, name=path)
  -o, --output string            Output destination:
                                   type=oci,dest=<file.tar>
                                   type=tar,dest=<file.tar>
                                   type=docker[,dest=<file.tar>][,rewrite-timestamp=true][,source-date-epoch=N]
                                   type=local,dest=<dir>
      --oci-dir string           Local OCI image layout directory for base images and/or output
      --standalone               Build in-process without delegating to /kiri/build
      --network string           Networking mode for RUN instructions (default, none, host)
      --shm-size bytes           Size of /dev/shm for RUN containers
      --ulimit list              Ulimit options (name=soft[:hard])
      --no-cache                 Do not use cache when building the image
      --no-cache-filter list     Do not cache specified stages
      --allow list               Extra privileged entitlement (network.host, security.insecure)
      --load                     Load the built image into the engine store
  -q, --quiet                    Suppress build output and print image ID on success
  -h, --help                     Print help
";

const HELP_WORKER: &str = "\
Usage:  kiri-forge worker --socket <path> --state <dir>

Start the persistent Unix-socket worker daemon used by Kiri's engine.

Options:
      --socket <path>    Unix domain socket path (atomically bound via <path>.new)
      --state <dir>      Worker state directory (0700; holds steps, copy-index, tmp)
  -h, --help             Print help
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(SANDBOX_ARG) {
        kiri_forge::sandbox::serve();
    }
    if matches!(
        args.first().map(String::as_str),
        Some(SERVE_ARG | "__kiri_plan_dockerfile")
    ) {
        kiri_forge::isolate::serve();
    }

    if let Err(code) = dispatch(&args) {
        std::process::exit(code);
    }
}

fn dispatch(args: &[String]) -> Result<(), i32> {
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            match args.get(1).map(String::as_str) {
                Some("build") => print!("{HELP_BUILD}"),
                Some("worker") => print!("{HELP_WORKER}"),
                _ => print!("{HELP_MAIN}"),
            }
            Ok(())
        }
        Some("--version" | "-V") => {
            print_version(false);
            Ok(())
        }
        Some("version") => {
            let json_out = args[1..].iter().any(|a| a == "--json");
            if args[1..].iter().any(|a| a == "--help" || a == "-h") {
                println!("Usage:  kiri-forge version [--json]");
                return Ok(());
            }
            print_version(json_out);
            Ok(())
        }
        Some("worker") => run_worker_cmd(&args[1..]),
        Some("build") => run_build_on_large_stack(&args[1..]),
        Some(other) => {
            eprintln!("kiri-forge: unknown command {other:?}\nRun 'kiri-forge --help' for usage.");
            Err(1)
        }
    }
}

fn os_arch() -> (&'static str, &'static str) {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        std::env::consts::OS
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        a => a,
    };
    (os, arch)
}

fn print_version(as_json: bool) {
    let (os, arch) = os_arch();
    let ver = env!("CARGO_PKG_VERSION");
    if as_json {
        println!(
            "{}",
            json!({
                "name": "kiri-forge",
                "version": ver,
                "os": os,
                "arch": arch,
                "protocol": PROTOCOL_VERSION,
            })
        );
    } else {
        println!("kiri-forge {ver} ({os}/{arch})");
    }
}

fn run_worker_cmd(args: &[String]) -> Result<(), i32> {
    let mut socket: Option<PathBuf> = None;
    let mut state: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if a == "-h" || a == "--help" {
            print!("{HELP_WORKER}");
            return Ok(());
        } else if let Some(v) = a.strip_prefix("--socket=") {
            socket = Some(PathBuf::from(v));
        } else if a == "--socket" {
            let Some(v) = args.get(i) else {
                eprintln!("kiri-forge worker: --socket requires a path");
                return Err(2);
            };
            socket = Some(PathBuf::from(v));
            i += 1;
        } else if let Some(v) = a.strip_prefix("--state=") {
            state = Some(PathBuf::from(v));
        } else if a == "--state" {
            let Some(v) = args.get(i) else {
                eprintln!("kiri-forge worker: --state requires a directory");
                return Err(2);
            };
            state = Some(PathBuf::from(v));
            i += 1;
        } else {
            eprintln!("kiri-forge worker: unexpected argument {a:?}");
            return Err(2);
        }
    }
    let (Some(socket), Some(state)) = (socket, state) else {
        eprintln!("kiri-forge worker: both --socket <path> and --state <dir> are required");
        return Err(2);
    };
    if let Err(e) = worker::serve(&socket, &state) {
        eprintln!("kiri-forge worker: {e}");
        return Err(1);
    }
    Ok(())
}

fn run_build_on_large_stack(args: &[String]) -> Result<(), i32> {
    let args_owned = args.to_vec();
    let handle = std::thread::Builder::new()
        .name("kiri-forge-build".into())
        .stack_size(BUILD_STACK)
        .spawn(move || run_build_cmd(&args_owned))
        .map_err(|e| {
            eprintln!("kiri-forge build: {e}");
            1
        })?;
    handle.join().unwrap_or_else(|_| {
        eprintln!("kiri-forge build: internal error");
        Err(1)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputSpec {
    Engine,
    OciTar(PathBuf),
    DockerTar(PathBuf),
    LocalDir(PathBuf),
}

#[derive(Debug)]
struct BuildCli {
    context_arg: String,
    dockerfile: Option<String>,
    stdin_dockerfile: bool,
    tags: Vec<String>,
    build_args: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
    target: String,
    platform: Option<String>,
    quiet: bool,
    iidfile: Option<PathBuf>,
    secrets: BTreeMap<String, Vec<u8>>,
    ssh: Vec<(String, Vec<PathBuf>)>,
    named_contexts: BTreeMap<String, NamedContext>,
    contexts_json: Map<String, Value>,
    output: OutputSpec,
    rewrite_timestamp: bool,
    exporter_epoch: Option<String>,
    network: Network,
    shm_size: i64,
    ulimits: Vec<Ulimit>,
    no_cache: bool,
    no_cache_filter: Vec<String>,
    allow: Vec<String>,
    standalone: bool,
    oci_dir: Option<PathBuf>,
    load: bool,
}

fn takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-t" | "--tag"
            | "-f"
            | "--file"
            | "--build-arg"
            | "--target"
            | "--label"
            | "--platform"
            | "--progress"
            | "--iidfile"
            | "--secret"
            | "--ssh"
            | "--build-context"
            | "-o"
            | "--output"
            | "--network"
            | "--shm-size"
            | "--ulimit"
            | "--no-cache-filter"
            | "--allow"
            | "--oci-dir"
    )
}

fn parse_build_cli(args: &[String]) -> Result<Option<BuildCli>, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{HELP_BUILD}");
        return Ok(None);
    }
    let mut cli = BuildCli {
        context_arg: String::new(),
        dockerfile: None,
        stdin_dockerfile: false,
        tags: Vec::new(),
        build_args: BTreeMap::new(),
        labels: BTreeMap::new(),
        target: String::new(),
        platform: None,
        quiet: false,
        iidfile: None,
        secrets: BTreeMap::new(),
        ssh: Vec::new(),
        named_contexts: BTreeMap::new(),
        contexts_json: Map::new(),
        output: OutputSpec::Engine,
        rewrite_timestamp: false,
        exporter_epoch: None,
        network: Network::Default,
        shm_size: 0,
        ulimits: Vec::new(),
        no_cache: false,
        no_cache_filter: Vec::new(),
        allow: Vec::new(),
        standalone: false,
        oci_dir: None,
        load: false,
    };
    let mut context: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if !a.starts_with('-') || a == "-" {
            if context.is_some() {
                return Err(format!("unexpected extra context argument {a:?}"));
            }
            context = Some(a.clone());
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") || n == "-o" || n == "-f" || n == "-t" => {
                (n.to_owned(), Some(v.to_owned()))
            }
            _ => (a.clone(), None),
        };
        let value = if takes_value(&name) {
            match inline.or_else(|| {
                let v = args.get(i).cloned();
                if v.is_some() {
                    i += 1;
                }
                v
            }) {
                Some(v) => v,
                None => return Err(format!("flag {name} requires a value")),
            }
        } else {
            String::new()
        };

        match name.as_str() {
            "-t" | "--tag" => cli.tags.push(value),
            "-f" | "--file" if value == "-" => cli.stdin_dockerfile = true,
            "-f" | "--file" => cli.dockerfile = Some(value),
            "--build-arg" => match value.split_once('=') {
                Some((k, v)) => {
                    cli.build_args.insert(k.to_owned(), v.to_owned());
                }
                None => {
                    if let Ok(v) = std::env::var(&value) {
                        cli.build_args.insert(value, v);
                    }
                }
            },
            "--target" => cli.target = value,
            "--label" => {
                let (k, v) = value.split_once('=').unwrap_or((&value, ""));
                cli.labels.insert(k.to_owned(), v.to_owned());
            }
            "--platform" => cli.platform = Some(value),
            "--progress" => match value.as_str() {
                "auto" | "plain" | "tty" => {}
                "quiet" => cli.quiet = true,
                other => return Err(format!("unsupported --progress value {other:?}")),
            },
            "--iidfile" => cli.iidfile = Some(PathBuf::from(value)),
            "--secret" => {
                let (id, bytes) = parse_secret_spec(&value)?;
                cli.secrets.insert(id, bytes);
            }
            "--ssh" => {
                cli.ssh.push(parse_ssh_spec(&value)?);
            }
            "--build-context" => {
                let (cname, nc, jv) = parse_named_context(&value)?;
                cli.named_contexts.insert(cname.clone(), nc);
                cli.contexts_json.insert(cname, jv);
            }
            "-o" | "--output" => {
                parse_output_spec(
                    &value,
                    &mut cli.output,
                    &mut cli.rewrite_timestamp,
                    &mut cli.exporter_epoch,
                )?;
            }
            "--network" => match value.as_str() {
                "" | "default" => cli.network = Network::Default,
                "none" => cli.network = Network::None,
                "host" => cli.network = Network::Host,
                other => return Err(format!("invalid --network mode {other:?}")),
            },
            "--shm-size" => match kiri_forge::dockerfile::instructions::ram_in_bytes(&value) {
                Some(n) if n >= 0 => cli.shm_size = n,
                _ => return Err(format!("invalid --shm-size {value:?}")),
            },
            "--ulimit" => cli.ulimits.push(Ulimit::parse(&value)?),
            "--no-cache" => cli.no_cache = true,
            "--no-cache-filter" => cli.no_cache_filter.push(value),
            "--allow" => {
                for e in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                    if !matches!(e, "network.host" | "security.insecure") {
                        return Err(format!("invalid entitlement: {e}"));
                    }
                    cli.allow.push(e.to_owned());
                }
            }
            "-q" | "--quiet" => cli.quiet = true,
            "--load" => cli.load = true,
            "--standalone" => cli.standalone = true,
            "--oci-dir" => cli.oci_dir = Some(PathBuf::from(value)),
            other => return Err(format!("unknown flag {other}")),
        }
    }

    let Some(ctx) = context else {
        return Err("build requires 1 context argument".into());
    };
    if ctx == "-" {
        return Err("stdin archive build context is not supported yet".into());
    }
    for t in &cli.tags {
        if let Err(e) = kiri_forge::convert::reference::parse(t) {
            return Err(format!("invalid tag {t:?}: {e}"));
        }
    }
    cli.context_arg = ctx;
    Ok(Some(cli))
}

fn parse_secret_spec(spec: &str) -> Result<(String, Vec<u8>), String> {
    let (mut id, mut src, mut env, mut typ) = (None, None, None, None);
    for part in spec.split(',') {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid secret {spec}"))?;
        match k.trim().to_ascii_lowercase().as_str() {
            "id" => id = Some(v.to_owned()),
            "src" | "source" => src = Some(v.to_owned()),
            "env" => env = Some(v.to_owned()),
            "type" => typ = Some(v.to_owned()),
            _ => return Err(format!("unexpected key {k} in {spec}")),
        }
    }
    let id = id
        .or_else(|| src.clone())
        .or_else(|| env.clone())
        .ok_or_else(|| format!("no id in {spec}"))?;
    let from_env = |n: &str| std::env::var_os(n).map(|v| v.as_encoded_bytes().to_vec());
    let data = match (typ.as_deref(), &src, &env) {
        (Some("env"), _, _) => from_env(env.as_deref().or(src.as_deref()).unwrap_or(&id)),
        (_, Some(path), _) => fs::read(path).ok(),
        (_, None, Some(name)) => from_env(name),
        (_, None, None) => from_env(&id),
    }
    .ok_or_else(|| format!("secret {spec} not found"))?;
    if data.len() > 256 << 10 {
        return Err(format!("secret {id}: larger than 256 KiB"));
    }
    Ok((id, data))
}

fn parse_ssh_spec(spec: &str) -> Result<(String, Vec<PathBuf>), String> {
    let (id, rest) = spec.split_once('=').unwrap_or((spec, ""));
    if id.is_empty() || id.contains(['\n', '\r', '\0']) || id.len() > 256 {
        return Err(format!("invalid ssh spec {spec:?}"));
    }
    Ok((
        id.to_owned(),
        rest.split(',')
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .collect(),
    ))
}

fn parse_named_context(spec: &str) -> Result<(String, NamedContext, Value), String> {
    let (name, v) = spec
        .split_once('=')
        .filter(|(n, v)| !n.is_empty() && !v.is_empty())
        .ok_or_else(|| format!("invalid --build-context {spec:?}"))?;
    if let Some(r) = v.strip_prefix("docker-image://") {
        return Ok((
            name.to_owned(),
            NamedContext::Image(r.to_owned()),
            json!({"image": r}),
        ));
    }
    if kiri_forge::convert::git::is_http_source(v)
        && matches!(kiri_forge::convert::git::parse_git_ref(v), Ok(None))
    {
        return Ok((
            name.to_owned(),
            NamedContext::Url(v.to_owned()),
            json!({"url": v}),
        ));
    }
    if v.contains("://")
        || v.starts_with("git@")
        || v.starts_with("target:")
        || v.ends_with(".git")
        || !matches!(kiri_forge::convert::git::parse_git_ref(v), Ok(None))
    {
        return Err(format!("unsupported --build-context {spec:?}"));
    }
    let abs = std::path::absolute(Path::new(v)).map_err(|e| e.to_string())?;
    Ok((
        name.to_owned(),
        NamedContext::Local(abs.clone()),
        json!({"local": abs.display().to_string()}),
    ))
}

fn parse_output_spec(
    spec: &str,
    out: &mut OutputSpec,
    rewrite_ts: &mut bool,
    epoch: &mut Option<String>,
) -> Result<(), String> {
    if !spec.contains('=') {
        *out = OutputSpec::LocalDir(PathBuf::from(spec));
        return Ok(());
    }
    let mut kind: Option<String> = None;
    let mut dest: Option<PathBuf> = None;
    for part in spec.split(',') {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid --output option {part:?}"))?;
        match k.trim() {
            "type" => kind = Some(v.trim().to_owned()),
            "dest" => dest = Some(PathBuf::from(v.trim())),
            "rewrite-timestamp" => {
                *rewrite_ts = v
                    .trim()
                    .parse::<bool>()
                    .map_err(|_| format!("invalid rewrite-timestamp={v}"))?;
            }
            "source-date-epoch" => *epoch = Some(v.trim().to_owned()),
            other => return Err(format!("unsupported --output key {other:?}")),
        }
    }
    match kind.as_deref().unwrap_or("local") {
        "oci" => {
            let d = dest.ok_or("output type=oci requires dest=<file.tar>")?;
            *out = OutputSpec::OciTar(d);
        }
        "tar" => {
            let d = dest.ok_or("output type=tar requires dest=<file.tar>")?;
            *out = OutputSpec::DockerTar(d);
        }
        "docker" => {
            if let Some(d) = dest {
                *out = OutputSpec::DockerTar(d);
            } else {
                *out = OutputSpec::Engine;
            }
        }
        "local" => {
            let d = dest.ok_or("output type=local requires dest=<dir>")?;
            *out = OutputSpec::LocalDir(d);
        }
        other => return Err(format!("unsupported --output type {other:?}")),
    }
    Ok(())
}

fn read_special_dockerfile(path: &str) -> Option<Vec<u8>> {
    let m = fs::metadata(path).ok()?;
    if m.is_file() || m.is_dir() {
        return None;
    }
    let mut t = Vec::new();
    File::open(path)
        .ok()?
        .take(build::MAX_DOCKERFILE as u64 + 1)
        .read_to_end(&mut t)
        .ok()?;
    Some(t)
}

fn run_build_cmd(args: &[String]) -> Result<(), i32> {
    let cli = match parse_build_cli(args) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(m) => {
            eprintln!("ERROR: failed to build: {m}");
            return Err(1);
        }
    };

    let mut dockerfile_text: Option<String> = None;
    if cli.stdin_dockerfile {
        let mut t = Vec::new();
        if let Err(e) = io::stdin().read_to_end(&mut t) {
            eprintln!("ERROR: failed to read stdin Dockerfile: {e}");
            return Err(1);
        }
        dockerfile_text = Some(String::from_utf8_lossy(&t).into_owned());
    } else if let Some(df) = &cli.dockerfile
        && let Some(t) = read_special_dockerfile(df)
    {
        dockerfile_text = Some(String::from_utf8_lossy(&t).into_owned());
    }

    let wants_standalone =
        cli.standalone || cli.oci_dir.is_some() || !matches!(cli.output, OutputSpec::Engine);

    if !wants_standalone {
        let Some(sock) = discover_engine_socket() else {
            eprintln!(
                "ERROR: failed to build: no Kiri or Docker socket found (pass -o type=tar,dest=out.tar or -o type=oci,dest=out.tar for standalone export)"
            );
            return Err(1);
        };
        return run_engine_build(&cli, dockerfile_text, &sock);
    }

    run_standalone_build(&cli, dockerfile_text, None)
}

fn build_kiri_request_body(cli: &BuildCli, dockerfile_text: Option<&str>) -> Result<Value, String> {
    let mut body = Map::new();
    let git = !matches!(
        kiri_forge::convert::git::parse_git_ref(&cli.context_arg),
        Ok(None)
    );
    let http = cli.context_arg.starts_with("http://") || cli.context_arg.starts_with("https://");
    if http && !git {
        body.insert("context_url".into(), cli.context_arg.clone().into());
        body.insert("context".into(), "/".into());
        if let Some(df) = &cli.dockerfile {
            body.insert("dockerfile".into(), df.clone().into());
        }
    } else {
        if cli.context_arg.contains("://") || git {
            return Err(format!(
                "remote git context {:?} is not supported",
                cli.context_arg
            ));
        }
        let abs = std::path::absolute(Path::new(&cli.context_arg))
            .map_err(|_| format!("unable to prepare context {:?}", cli.context_arg))?;
        if !abs.exists() {
            return Err(format!(
                "unable to prepare context: path {:?} not found",
                cli.context_arg
            ));
        }
        body.insert("context".into(), abs.display().to_string().into());
        if let Some(df) = &cli.dockerfile {
            let p = std::path::absolute(Path::new(df)).unwrap_or_else(|_| PathBuf::from(df));
            body.insert("dockerfile".into(), p.display().to_string().into());
        }
    }
    if let Some(text) = dockerfile_text {
        body.insert("dockerfile_text".into(), text.into());
    }
    body.insert("builder".into(), "forge".into());
    body.insert(
        "tags".into(),
        cli.tags
            .iter()
            .cloned()
            .map(Value::String)
            .collect::<Vec<_>>()
            .into(),
    );
    body.insert(
        "build_args".into(),
        cli.build_args
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect::<Map<_, _>>()
            .into(),
    );
    body.insert(
        "labels".into(),
        cli.labels
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect::<Map<_, _>>()
            .into(),
    );
    if !cli.target.is_empty() {
        body.insert("target".into(), cli.target.clone().into());
    }
    if let Some(p) = &cli.platform {
        body.insert("platform".into(), p.clone().into());
    }
    body.insert(
        "secrets".into(),
        cli.secrets
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(b64::encode(v))))
            .collect::<Map<_, _>>()
            .into(),
    );
    body.insert(
        "build_contexts".into(),
        Value::Object(cli.contexts_json.clone()),
    );
    body.insert("rewrite_timestamp".into(), cli.rewrite_timestamp.into());
    if let Some(ep) = &cli.exporter_epoch {
        body.insert("exporter_epoch".into(), ep.clone().into());
    }
    match cli.network {
        Network::Default => {}
        Network::None => {
            body.insert("network".into(), "none".into());
        }
        Network::Host => {
            body.insert("network".into(), "host".into());
        }
    }
    if cli.shm_size > 0 {
        body.insert("shm_size".into(), cli.shm_size.into());
    }
    body.insert(
        "ulimits".into(),
        cli.ulimits
            .iter()
            .map(|u| json!({"name": u.name, "soft": u.soft, "hard": u.hard}))
            .collect::<Vec<_>>()
            .into(),
    );
    if cli.no_cache {
        body.insert("no_cache".into(), true.into());
    }
    if !cli.no_cache_filter.is_empty() {
        body.insert(
            "no_cache_filter".into(),
            cli.no_cache_filter
                .iter()
                .cloned()
                .map(Value::String)
                .collect::<Vec<_>>()
                .into(),
        );
    }
    body.insert(
        "allow".into(),
        cli.allow
            .iter()
            .cloned()
            .map(Value::String)
            .collect::<Vec<_>>()
            .into(),
    );
    if std::env::var_os("KIRI_BUILD_TIMING").is_some_and(|v| !v.is_empty() && v != "0") {
        body.insert("timing".into(), true.into());
    }
    Ok(Value::Object(body))
}

fn run_engine_build(
    cli: &BuildCli,
    dockerfile_text: Option<String>,
    sock: &Path,
) -> Result<(), i32> {
    let mut body = match build_kiri_request_body(cli, dockerfile_text.as_deref()) {
        Ok(b) => b,
        Err(m) => {
            eprintln!("ERROR: failed to build: {m}");
            return Err(1);
        }
    };
    let temp_root = std::env::temp_dir()
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir());
    let client = UnixHttpClient::new(sock.to_path_buf(), temp_root);
    if !cli.ssh.is_empty() {
        match client.open_ssh_session(&cli.ssh) {
            Ok(token) => body["ssh"] = json!({"session": token}),
            Err(m) => {
                eprintln!("ERROR: failed to build: {m}");
                return Err(1);
            }
        }
    }

    let mut answer: Option<Value> = None;
    let mut warnings = Vec::new();
    let mut err = io::stderr();
    let mut said = false;
    let status = match client.post_json_lines("/kiri/build", &body, |v| {
        if let Some(text) = v["stream"].as_str() {
            if !said {
                said = true;
                if !cli.quiet && io::stderr().is_terminal() {
                    eprintln!("building with Forge");
                }
            }
            if !cli.quiet {
                let _ = err.write_all(text.as_bytes());
            }
        } else if let Some(w) = v["warnings"].as_array() {
            warnings.extend(w.iter().filter_map(|x| x.as_str().map(str::to_owned)));
        } else {
            answer = Some(v);
        }
    }) {
        Ok(st) => st,
        Err(e) => {
            eprintln!("ERROR: cannot connect to {}: {e}", sock.display());
            return Err(1);
        }
    };

    // Plain upstream `dockerd` returns 404 for `/kiri/build` -> build in-process
    // with `kiri-forge` against `dockerd`'s HTTP API and load the image!
    if status == 404 {
        return run_standalone_build(cli, dockerfile_text, Some(sock.to_path_buf()));
    }

    let answer = answer.unwrap_or(Value::Null);
    if !cli.quiet {
        eprint!("{}", build::warnings_summary(&warnings));
    }
    if let Some(id) = answer["aux"]["ID"].as_str() {
        if let Some(f) = &cli.iidfile
            && let Err(e) = fs::write(f, id)
        {
            eprintln!("ERROR: failed to write iidfile {}: {e}", f.display());
            return Err(1);
        }
        if cli.quiet {
            println!("{id}");
        }
        return Ok(());
    }
    if let Some(reason) = answer["fallback"].as_str() {
        eprintln!("ERROR: Forge does not cover this build yet ({reason})");
        return Err(1);
    }
    let m = answer["error"]
        .as_str()
        .or_else(|| answer["message"].as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("the engine answered HTTP {status}"));
    eprint!("{}", answer["source"].as_str().unwrap_or_default());
    eprintln!("ERROR: failed to build: failed to solve: {m}");
    Err(1)
}

fn default_standalone_state_dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("KIRI_FORGE_STATE")
        && !d.is_empty()
    {
        return Some(PathBuf::from(d));
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".cache/kiri-forge"))
}

fn host_platform_for_standalone(using_daemon: bool) -> Platform {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    let os = if using_daemon || cfg!(target_os = "linux") {
        "linux"
    } else {
        // Standalone builds target OCI container images (`linux/<arch>` by default).
        "linux"
    };
    Platform {
        os: os.into(),
        architecture: arch.into(),
        variant: if arch == "arm64" {
            "v8".into()
        } else {
            String::new()
        },
    }
}

fn run_standalone_build(
    cli: &BuildCli,
    dockerfile_text: Option<String>,
    load_into_socket: Option<PathBuf>,
) -> Result<(), i32> {
    let began = Instant::now();
    let base_tmp = std::env::temp_dir()
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir());
    let work = match fs::create_dir_all(&base_tmp).and_then(|()| {
        let p = base_tmp.join(format!(
            "kiri-forge-standalone-{}-{}",
            std::process::id(),
            began.elapsed().as_nanos()
        ));
        fs::create_dir(&p)?;
        Ok(p)
    }) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("ERROR: failed to create build work directory: {e}");
            return Err(1);
        }
    };
    struct WorkGuard(PathBuf);
    impl Drop for WorkGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _work_guard = WorkGuard(work.clone());

    let abs_context = match std::path::absolute(Path::new(&cli.context_arg)) {
        Ok(p) if p.exists() => p.canonicalize().unwrap_or(p),
        _ => {
            eprintln!(
                "ERROR: failed to build: unable to prepare context: path {:?} not found",
                cli.context_arg
            );
            return Err(1);
        }
    };

    let (dockerfile_bytes, dockerfile_name) = match dockerfile_text {
        Some(t) => (t.into_bytes(), "Dockerfile".to_owned()),
        None => {
            let rel_or_abs = cli.dockerfile.as_deref().unwrap_or("Dockerfile");
            let p = if rel_or_abs.starts_with('/') {
                PathBuf::from(rel_or_abs)
            } else if cli.dockerfile.is_some() {
                std::path::absolute(Path::new(rel_or_abs))
                    .unwrap_or_else(|_| PathBuf::from(rel_or_abs))
            } else {
                abs_context.join("Dockerfile")
            };
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Dockerfile")
                .to_owned();
            match fs::read(&p) {
                Ok(b) => (b, name),
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && p.file_name().is_some_and(|n| n == "Dockerfile") =>
                {
                    match fs::read(p.with_file_name("dockerfile")) {
                        Ok(b) => (b, "dockerfile".to_owned()),
                        Err(_) => {
                            eprintln!(
                                "ERROR: failed to build: failed to read dockerfile: open {rel_or_abs}: no such file or directory"
                            );
                            return Err(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!(
                        "ERROR: failed to build: failed to read dockerfile: open {rel_or_abs}: {e}"
                    );
                    return Err(1);
                }
            }
        }
    };

    let mut normalized_tags = Vec::new();
    for t in &cli.tags {
        let r = match kiri_forge::convert::reference::parse_normalized_named(t) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("ERROR: failed to build: invalid tag {t:?}: {e}");
                return Err(1);
            }
        };
        if !r.digest.is_empty() {
            eprintln!("ERROR: failed to build: build tag cannot contain a digest");
            return Err(1);
        }
        normalized_tags.push(r.tag_name_only().to_string());
    }

    let state_root = default_standalone_state_dir()
        .and_then(|d| fs::create_dir_all(&d).ok().map(|()| d))
        .unwrap_or_else(|| work.join("state"));
    let store = match LocalStore::open(&state_root.join("store")) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("ERROR: failed to open local layer store: {e}");
            return Err(1);
        }
    };
    let cache = match StepCache::open(&state_root.join("steps")) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: failed to open step cache: {e}");
            return Err(1);
        }
    };

    let daemon_client = if let Some(sock) = &load_into_socket {
        Some(UnixHttpClient::new(sock.clone(), work.clone()))
    } else if !cli.standalone {
        discover_engine_socket()
            .map(|s| UnixHttpClient::new(s, work.clone()))
            .filter(UnixHttpClient::ping)
    } else {
        None
    };

    let ssh_sockets = if cli.ssh.is_empty() {
        BTreeMap::new()
    } else {
        match resolve_ssh_specs(&cli.ssh) {
            Ok(s) => s,
            Err(m) => {
                eprintln!("ERROR: failed to build: {m}");
                return Err(1);
            }
        }
    };
    let ssh_ids = (!ssh_sockets.is_empty()).then(|| ssh_sockets.keys().cloned().collect());

    let host = host_platform_for_standalone(daemon_client.is_some());
    let images = StandaloneImageSource::new(cli.oci_dir.clone(), daemon_client.clone());
    let runner = StandaloneStepRunner::new(
        work.join("steps"),
        Arc::clone(&store),
        daemon_client.clone(),
        host.clone(),
    )
    .with_shm_size(cli.shm_size)
    .with_ssh_sockets(ssh_sockets);
    let planner = Planner::this_binary().ok();

    let mut entitlements = BTreeSet::new();
    for e in &cli.allow {
        entitlements.insert(e.clone());
    }
    let opts = build::Options {
        target: cli.target.clone(),
        build_args: cli.build_args.clone(),
        labels: cli.labels.clone(),
        tags: normalized_tags,
        no_cache: cli.no_cache,
        no_cache_filter: cli.no_cache_filter.clone(),
        platform: cli.platform.clone(),
        dockerfile_name: dockerfile_name.clone(),
        work: work.join("driver"),
        entitlements,
        secrets: cli.secrets.clone(),
        ssh_ids,
        named_contexts: cli.named_contexts.clone(),
        rewrite_timestamp: cli.rewrite_timestamp,
        exporter_epoch: cli.exporter_epoch.clone(),
        network: cli.network,
        shm_size: cli.shm_size,
        ulimits: cli.ulimits.clone(),
        planner,
        ..build::Options::for_engine(host)
    };

    if !cli.quiet && io::stderr().is_terminal() {
        eprintln!("building with Forge");
    }

    let _sig_cancel = StandaloneSignalCancel::arm(opts.cancel.clone());

    let mut plain = Plain::new();
    let mut warnings = Vec::new();
    let mut stderr = io::stderr();
    let outcome = build::build(
        &dockerfile_bytes,
        &abs_context,
        &opts,
        build::Ports {
            runner: &runner,
            store: &*store,
            images: &images,
            cache: &cache,
        },
        &mut |e: Event<'_>| {
            if let Event::Warning { text } = e {
                warnings.push(text.to_owned());
                return;
            }
            let text = plain.render(&e);
            if !cli.quiet && !text.is_empty() {
                let _ = stderr.write_all(text.as_bytes());
            }
        },
    );
    let rest = plain.finish();
    if !cli.quiet && !rest.is_empty() {
        let _ = stderr.write_all(rest.as_bytes());
    }
    if !cli.quiet {
        eprint!("{}", build::warnings_summary(&warnings));
    }

    let built = match outcome {
        Ok(Outcome::Built(b)) => b,
        Ok(Outcome::Unsupported(reason)) => {
            eprintln!("ERROR: failed to build: unsupported feature in standalone mode: {reason}");
            return Err(1);
        }
        Err(e) => {
            let source: String =
                e.1.iter()
                    .map(|r| build::source_snippet(&dockerfile_bytes, &dockerfile_name, r))
                    .collect();
            eprint!("{source}");
            eprintln!("ERROR: failed to build: failed to solve: {}", e.0);
            return Err(1);
        }
    };

    // Export to the requested destination(s).
    match &cli.output {
        OutputSpec::OciTar(dest) => {
            if let Err(e) = export_oci_tar(&store, &built.id, dest) {
                eprintln!(
                    "ERROR: failed to export OCI archive {}: {e}",
                    dest.display()
                );
                return Err(1);
            }
        }
        OutputSpec::DockerTar(dest) => {
            if let Err(e) = export_docker_tar(&store, &built.id, dest) {
                eprintln!("ERROR: failed to export Docker tar {}: {e}", dest.display());
                return Err(1);
            }
        }
        OutputSpec::LocalDir(dest) => {
            if let Err(e) = export_local_dir(&store, &built.id, dest) {
                eprintln!("ERROR: failed to export directory {}: {e}", dest.display());
                return Err(1);
            }
        }
        OutputSpec::Engine => {
            if let Some(oci_dir) = &cli.oci_dir
                && let Err(e) = export_oci_dir(&store, &built.id, oci_dir)
            {
                eprintln!(
                    "ERROR: failed to write OCI layout {}: {e}",
                    oci_dir.display()
                );
                return Err(1);
            }
        }
    }

    // Load into `dockerd` when falling back from `/kiri/build` 404 or when `--load` was passed.
    let target_load_sock = load_into_socket.or_else(|| {
        if cli.load {
            discover_engine_socket()
        } else {
            None
        }
    });
    if let Some(sock) = target_load_sock {
        let tar_file = work.join("image-load.tar");
        if let Err(e) = export_docker_tar(&store, &built.id, &tar_file) {
            eprintln!("ERROR: failed to prepare image archive for load: {e}");
            return Err(1);
        }
        let client = UnixHttpClient::new(sock, work.clone());
        if let Err(e) = client.load_image_tar_file(&tar_file) {
            eprintln!("ERROR: failed to load built image into daemon: {e}");
            return Err(1);
        }
    }

    if let Some(f) = &cli.iidfile
        && let Err(e) = fs::write(f, built.id.as_str())
    {
        eprintln!("ERROR: failed to write iidfile {}: {e}", f.display());
        return Err(1);
    }
    if cli.quiet {
        println!("{}", built.id);
    }
    Ok(())
}

static SIGNAL_CANCELLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn on_build_signal(_sig: libc::c_int) {
    SIGNAL_CANCELLED.store(true, std::sync::atomic::Ordering::SeqCst);
}

struct StandaloneSignalCancel {
    done: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StandaloneSignalCancel {
    fn arm(cancel: kiri_forge::ports::Cancel) -> Self {
        SIGNAL_CANCELLED.store(false, std::sync::atomic::Ordering::SeqCst);
        // SAFETY: `on_build_signal` only performs a lock-free atomic store.
        unsafe {
            libc::signal(libc::SIGINT, on_build_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, on_build_signal as *const () as libc::sighandler_t);
        }
        let done = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let done_bg = Arc::clone(&done);
        let thread = std::thread::Builder::new()
            .name("kiri-forge-sig".into())
            .spawn(move || {
                let mut g = done_bg.0.lock().unwrap_or_else(|e| e.into_inner());
                while !*g {
                    if SIGNAL_CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
                        cancel.cancel();
                        return;
                    }
                    g = done_bg
                        .1
                        .wait_timeout(g, std::time::Duration::from_millis(25))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            })
            .ok();
        StandaloneSignalCancel { done, thread }
    }
}

impl Drop for StandaloneSignalCancel {
    fn drop(&mut self) {
        {
            let mut g = self.done.0.lock().unwrap_or_else(|e| e.into_inner());
            *g = true;
            self.done.1.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
