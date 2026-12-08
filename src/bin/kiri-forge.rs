//! `kiri-forge`: standalone Dockerfile build engine and persistent RPC worker.
//!
//! The same program is also built as `kfg`, the name people type (see
//! `src/bin/kfg.rs`). Help and messages show whichever name it was run under;
//! everything else is identical.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use serde_json::{Map, Value, json};

use kiri_forge::build::{self, Event, Ledger, Live, NamedContext, Outcome, Plain};
use kiri_forge::cache::StepCache;
use kiri_forge::cache_export::{
    CacheBuildData, CacheExportSpec, CacheImportSpec, INLINE_CACHE_ANNOTATION, LazyCacheStore,
    RegistryCacheBackend, RegistryImageBackend, build_inline_cache_annotation,
    export_cache_to_local, export_cache_to_registry, import_cache_from_local_for_platforms,
    import_cache_metadata_from_registry, parse_cache_from, parse_cache_to,
};
use kiri_forge::convert::platform as conv_platform;
use kiri_forge::isolate::{Planner, SERVE_ARG};
use kiri_forge::ports::{Digest, ImageSource as _, LayerStore, Network, Platform, Ulimit};
use kiri_forge::registry::{RegistryClient, RegistryConfig, RegistryRef, RegistrySource};
use kiri_forge::rpc::{PROTOCOL_VERSION, b64};
use kiri_forge::sandbox::SANDBOX_ARG;
use kiri_forge::standalone::{
    LocalStore, StandaloneImageSource, StandaloneStepRunner, UnixHttpClient, build_multi_oci_index,
    discover_engine_socket_or_wake, engine_search_places, export_docker_tar, export_local_dir, export_multi_oci_dir,
    export_multi_oci_tar, export_oci_dir_with_annotations, export_oci_tar_with_annotations,
    resolve_ssh_specs,
};
use kiri_forge::store_gc::{
    PruneOptions, compute_du, du_to_json, ensure_state_paths, format_du_text, format_images_text,
    format_prune_text, images_to_json, list_images, parse_byte_size, prune_store, prune_to_json,
    remove_images,
};
use kiri_forge::update::{self, UpdateError};
use kiri_forge::worker::{self, BUILD_STACK};

const HELP_MAIN: &str = "\
Usage:  kiri-forge <command> [options]

Kiri Forge — standalone Dockerfile build engine and persistent worker daemon.

Commands:
  build      Build an image from a Dockerfile (standalone or via Kiri/Docker)
  images     List images built in the standalone store
  rmi        Remove one or more images from the standalone store
  du         Show standalone build cache and image disk usage
  prune      Reclaim unused standalone build cache and dangling storage
  update     Check for or install a newer kiri-forge release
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
      --platform string          Set target platform(s) (e.g. linux/amd64,linux/arm64)
      --progress string          Progress output: auto (live view in a terminal, plain log otherwise), plain, tty, quiet
      --iidfile string           Write the built image ID to the file
      --secret list              Secret to expose to the build (id=x,src=path or id=x,env=VAR)
      --ssh list                 SSH agent socket to expose (default|<id>[=<socket>])
      --build-context list       Additional build contexts (name=docker-image://ref, name=URL, name=path)
      --cache-from list          External cache sources (type=local,src=dir or type=registry,ref=ref)
      --cache-to list            Cache export destinations (type=local,dest=dir[,mode=min|max], type=inline, type=registry,ref=ref)
  -o, --output string            Output destination:
                                   type=oci,dest=<file.tar>
                                   type=tar,dest=<file.tar>
                                   type=docker[,dest=<file.tar>][,rewrite-timestamp=true][,source-date-epoch=N]
                                   type=local,dest=<dir>
                                   type=registry[,dest=<ref>][,name=<ref>][,push=true|false][,registry.insecure=true]
                                   type=image[,name=<ref>][,push=true][,registry.insecure=true]
      --push                     Push built image(s) directly to OCI/Docker registry (shorthand for -o type=registry)
      --insecure-registry list   Allow plain HTTP / self-signed TLS for specified registry host
      --oci-dir string           Local OCI image layout directory for base images and/or output
      --standalone               Build in-process without delegating to /kiri/build
      --network string           Networking mode for RUN instructions (default, none, host)
      --shm-size bytes           Size of /dev/shm for RUN containers
      --ulimit list              Ulimit options (name=soft[:hard])
      --no-cache                 Do not use cache when building the image
      --no-cache-filter list     Do not cache specified stages
      --pull                     Always attempt to pull a newer version of the image(s)
      --allow list               Extra privileged entitlement (network.host, security.insecure)
      --load                     Load the built image into the engine store
  -q, --quiet                    Suppress build output and print image ID on success
  -h, --help                     Print help
";

const HELP_DU: &str = "\
Usage:  kiri-forge du [OPTIONS]

Show disk usage of the persistent standalone store and build cache.

Options:
  -v, --verbose       Show per-layer and per-cache-mount details
      --json          Output usage summary as JSON
      --state <dir>   Override standalone state directory
  -h, --help          Print help
";

const HELP_PRUNE: &str = "\
Usage:  kiri-forge prune [OPTIONS]

Remove unused standalone build cache, retired layers, and dangling images.

Options:
  -a, --all                    Remove all build cache entries, copy-index, mounts-cache, and dangling images
  -f, --force                  Do not prompt for confirmation (compatibility no-op; prune is non-interactive)
      --keep-storage <bytes>   Keep at most this amount of storage (e.g. 500MB, 2GiB)
      --include-images         Also prune tagged images when using --all or --keep-storage
  -v, --verbose                Print every removed record
      --json                   Output prune summary as JSON
      --state <dir>            Override standalone state directory
  -h, --help                   Print help
";

const HELP_IMAGES: &str = "\
Usage:  kiri-forge images [OPTIONS]

List images stored in the persistent standalone local store.

Options:
  -q, --quiet         Only print image IDs
      --json          Output image list as JSON
      --state <dir>   Override standalone state directory
  -h, --help          Print help
";

const HELP_RMI: &str = "\
Usage:  kiri-forge rmi [OPTIONS] IMAGE [IMAGE...]

Remove one or more tagged images or image IDs from the standalone local store.

Options:
      --state <dir>   Override standalone state directory
  -h, --help          Print help
";

const HELP_WORKER: &str = "\
Usage:  kiri-forge worker --socket <path> --state <dir>

Start the persistent Unix-socket worker daemon used by Kiri's engine.

Options:
      --socket <path>    Unix domain socket path (atomically bound via <path>.new)
      --state <dir>      Worker state directory (0700; holds steps, copy-index, tmp)
  -h, --help             Print help
";

const HELP_UPDATE: &str = "\
Usage:  kiri-forge update [OPTIONS]

Check for or install the latest kiri-forge release.

Options:
      --check   Check whether a newer release is available without installing
      --json    Output update status or result as JSON
  -h, --help    Print help
";

/// The name to show in help and messages. `kiri-forge` when the program was
/// run under that name, which is how Kiri's engine and older scripts run it;
/// `kfg`, the name people type, in every other case.
fn prog() -> &'static str {
    static PROG: OnceLock<&'static str> = OnceLock::new();
    PROG.get_or_init(|| {
        let long_name = std::env::args_os()
            .next()
            .is_some_and(|a| Path::new(&a).file_name().is_some_and(|n| n == "kiri-forge"));
        if long_name { "kiri-forge" } else { "kfg" }
    })
}

/// A help text with the name it was run under filled in.
fn help(text: &str) -> String {
    text.replace("kiri-forge", prog())
}

pub(crate) fn main() {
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
                Some("build") => print!("{}", help(HELP_BUILD)),
                Some("du") => print!("{}", help(HELP_DU)),
                Some("prune") => print!("{}", help(HELP_PRUNE)),
                Some("images") => print!("{}", help(HELP_IMAGES)),
                Some("rmi") => print!("{}", help(HELP_RMI)),
                Some("update") => print!("{}", help(HELP_UPDATE)),
                Some("worker") => print!("{}", help(HELP_WORKER)),
                _ => print!("{}", help(HELP_MAIN)),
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
                println!("Usage:  {prog} version [--json]", prog = prog());
                return Ok(());
            }
            print_version(json_out);
            Ok(())
        }
        Some("du") => run_du_cmd(&args[1..]),
        Some("prune") => run_prune_cmd(&args[1..]),
        Some("images") => run_images_cmd(&args[1..]),
        Some("rmi") => run_rmi_cmd(&args[1..]),
        Some("update") => run_update_cmd(&args[1..]),
        Some("worker") => run_worker_cmd(&args[1..]),
        Some("build") => run_build_on_large_stack(&args[1..]),
        Some(other) => {
            eprintln!("{prog}: unknown command {other:?}\nRun '{prog} --help' for usage.", prog = prog());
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
        println!("{prog} {ver} ({os}/{arch})", prog = prog());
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
            print!("{}", help(HELP_WORKER));
            return Ok(());
        } else if let Some(v) = a.strip_prefix("--socket=") {
            socket = Some(PathBuf::from(v));
        } else if a == "--socket" {
            let Some(v) = args.get(i) else {
                eprintln!("{prog} worker: --socket requires a path", prog = prog());
                return Err(2);
            };
            socket = Some(PathBuf::from(v));
            i += 1;
        } else if let Some(v) = a.strip_prefix("--state=") {
            state = Some(PathBuf::from(v));
        } else if a == "--state" {
            let Some(v) = args.get(i) else {
                eprintln!("{prog} worker: --state requires a directory", prog = prog());
                return Err(2);
            };
            state = Some(PathBuf::from(v));
            i += 1;
        } else {
            eprintln!("{prog} worker: unexpected argument {a:?}", prog = prog());
            return Err(2);
        }
    }
    let (Some(socket), Some(state)) = (socket, state) else {
        eprintln!("{prog} worker: both --socket <path> and --state <dir> are required", prog = prog());
        return Err(2);
    };
    if let Err(e) = worker::serve(&socket, &state) {
        eprintln!("{prog} worker: {e}", prog = prog());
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
            eprintln!("{prog} build: {e}", prog = prog());
            1
        })?;
    handle.join().unwrap_or_else(|_| {
        eprintln!("{prog} build: internal error", prog = prog());
        Err(1)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputSpec {
    Engine,
    OciTar(PathBuf),
    DockerTar(PathBuf),
    LocalDir(PathBuf),
    Registry,
    Image,
}

/// How a build is shown: `--progress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// The live view in a terminal, the plain log anywhere else.
    Auto,
    Plain,
    Tty,
}

impl Progress {
    /// Whether to draw the live view. In CI, and where the output is piped,
    /// `auto` is the plain log: scripts read it.
    fn live(self, quiet: bool) -> bool {
        if quiet {
            return false;
        }
        let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let ci = std::env::var_os("CI").is_some_and(|v| !v.is_empty());
        match self {
            Progress::Plain => false,
            Progress::Tty => true,
            Progress::Auto => io::stderr().is_terminal() && !dumb && !ci,
        }
    }
}

#[derive(Debug)]
struct BuildCli {
    context_arg: String,
    dockerfile: Option<String>,
    stdin_dockerfile: bool,
    tags: Vec<String>,
    push_targets: Vec<String>,
    push: bool,
    insecure_registries: Vec<String>,
    output_insecure: bool,
    build_args: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
    target: String,
    platform: Option<String>,
    platforms: Vec<conv_platform::Platform>,
    quiet: bool,
    progress: Progress,
    iidfile: Option<PathBuf>,
    secrets: BTreeMap<String, Vec<u8>>,
    ssh: Vec<(String, Vec<PathBuf>)>,
    named_contexts: BTreeMap<String, NamedContext>,
    contexts_json: Map<String, Value>,
    cache_from: Vec<CacheImportSpec>,
    cache_to: Vec<CacheExportSpec>,
    output: OutputSpec,
    rewrite_timestamp: bool,
    exporter_epoch: Option<String>,
    network: Network,
    shm_size: i64,
    ulimits: Vec<Ulimit>,
    no_cache: bool,
    no_cache_filter: Vec<String>,
    pull: bool,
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
            | "--cache-from"
            | "--cache-to"
            | "-o"
            | "--output"
            | "--network"
            | "--shm-size"
            | "--ulimit"
            | "--no-cache-filter"
            | "--allow"
            | "--oci-dir"
            | "--insecure-registry"
    )
}

fn parse_build_cli(args: &[String]) -> Result<Option<BuildCli>, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help(HELP_BUILD));
        return Ok(None);
    }
    let mut cli = BuildCli {
        context_arg: String::new(),
        dockerfile: None,
        stdin_dockerfile: false,
        tags: Vec::new(),
        push_targets: Vec::new(),
        push: false,
        insecure_registries: Vec::new(),
        output_insecure: false,
        build_args: BTreeMap::new(),
        labels: BTreeMap::new(),
        target: String::new(),
        platform: None,
        platforms: Vec::new(),
        quiet: false,
        progress: Progress::Auto,
        iidfile: None,
        secrets: BTreeMap::new(),
        ssh: Vec::new(),
        named_contexts: BTreeMap::new(),
        contexts_json: Map::new(),
        cache_from: Vec::new(),
        cache_to: Vec::new(),
        output: OutputSpec::Engine,
        rewrite_timestamp: false,
        exporter_epoch: None,
        network: Network::Default,
        shm_size: 0,
        ulimits: Vec::new(),
        no_cache: false,
        no_cache_filter: Vec::new(),
        pull: false,
        allow: Vec::new(),
        standalone: false,
        oci_dir: None,
        load: false,
    };
    let mut raw_platforms: Vec<String> = Vec::new();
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
            "--platform" => {
                raw_platforms.push(value.clone());
                cli.platform = Some(value);
            }
            "--progress" => match value.as_str() {
                "auto" => cli.progress = Progress::Auto,
                "plain" => cli.progress = Progress::Plain,
                "tty" => cli.progress = Progress::Tty,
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
            "--cache-from" => {
                cli.cache_from.push(parse_cache_from(&value)?);
            }
            "--cache-to" => {
                cli.cache_to.push(parse_cache_to(&value)?);
            }
            "-o" | "--output" => {
                parse_output_spec(&value, &mut cli)?;
            }
            "--push" => cli.push = true,
            "--insecure-registry" => {
                for h in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    cli.insecure_registries.push(h.to_owned());
                }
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
            "--pull" => cli.pull = true,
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
    for r in &cli.push_targets {
        RegistryRef::parse(r).map_err(|e| format!("invalid registry target {r:?}: {e}"))?;
    }
    for raw in &raw_platforms {
        for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let parsed = conv_platform::normalize(&conv_platform::parse(part)?);
            if !cli.platforms.contains(&parsed) {
                cli.platforms.push(parsed);
            }
        }
    }
    if cli.platforms.len() > 1 {
        cli.platform = Some(
            cli.platforms
                .iter()
                .map(conv_platform::format_all)
                .collect::<Vec<_>>()
                .join(","),
        );
        if matches!(cli.output, OutputSpec::DockerTar(_)) || cli.load {
            return Err(
                "multi-platform builds cannot be exported to Docker tar or loaded into dockerd (use -o type=oci,dest=..., --oci-dir, or --push)"
                    .into(),
            );
        }
    } else if cli.platforms.len() == 1 {
        cli.platform = Some(conv_platform::format_all(&cli.platforms[0]));
    }
    if cli.push && cli.tags.is_empty() && cli.push_targets.is_empty() {
        return Err(
            "--push / type=registry requires at least one -t/--tag or -o name=<ref>".into(),
        );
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

fn split_output_kv_pairs(spec: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in spec.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                if !cur.trim().is_empty() {
                    parts.push(cur.trim().to_owned());
                }
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_owned());
    }
    parts
}

fn parse_output_spec(spec: &str, cli: &mut BuildCli) -> Result<(), String> {
    if !spec.contains('=') {
        cli.output = OutputSpec::LocalDir(PathBuf::from(spec));
        return Ok(());
    }
    let mut kind: Option<String> = None;
    let mut dest: Option<String> = None;
    let mut names: Vec<String> = Vec::new();
    let mut push_opt: Option<bool> = None;

    for part in split_output_kv_pairs(spec) {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid --output option {part:?}"))?;
        let v = v.trim().trim_matches('"');
        match k.trim() {
            "type" => kind = Some(v.to_owned()),
            "dest" => dest = Some(v.to_owned()),
            "name" => {
                for n in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    names.push(n.to_owned());
                }
            }
            "push" => {
                push_opt = Some(v.parse::<bool>().map_err(|_| format!("invalid push={v}"))?);
            }
            "registry.insecure" | "insecure" => {
                let b = v.parse::<bool>().map_err(|_| format!("invalid {k}={v}"))?;
                if b {
                    cli.output_insecure = true;
                }
            }
            "oci-mediatypes" | "unpack" => {
                let _ = v.parse::<bool>().map_err(|_| format!("invalid {k}={v}"))?;
            }
            "rewrite-timestamp" => {
                cli.rewrite_timestamp = v
                    .parse::<bool>()
                    .map_err(|_| format!("invalid rewrite-timestamp={v}"))?;
            }
            "source-date-epoch" => cli.exporter_epoch = Some(v.to_owned()),
            other => return Err(format!("unsupported --output key {other:?}")),
        }
    }
    match kind.as_deref().unwrap_or("local") {
        "oci" => {
            let d = dest.ok_or("output type=oci requires dest=<file.tar>")?;
            cli.output = OutputSpec::OciTar(PathBuf::from(d));
        }
        "tar" => {
            let d = dest.ok_or("output type=tar requires dest=<file.tar>")?;
            cli.output = OutputSpec::DockerTar(PathBuf::from(d));
        }
        "docker" => {
            if let Some(d) = dest {
                cli.output = OutputSpec::DockerTar(PathBuf::from(d));
            } else {
                cli.output = OutputSpec::Engine;
            }
        }
        "local" => {
            let d = dest.ok_or("output type=local requires dest=<dir>")?;
            cli.output = OutputSpec::LocalDir(PathBuf::from(d));
        }
        "registry" => {
            cli.output = OutputSpec::Registry;
            cli.push = push_opt.unwrap_or(true);
            if let Some(d) = dest.filter(|s| !s.is_empty()) {
                names.push(d);
            }
            for n in names {
                if !cli.push_targets.contains(&n) {
                    cli.push_targets.push(n.clone());
                }
                if let Ok(parsed) = kiri_forge::convert::reference::parse(&n)
                    && parsed.digest.is_empty()
                    && !cli.tags.contains(&n)
                {
                    cli.tags.push(n);
                }
            }
        }
        "image" => {
            cli.output = OutputSpec::Image;
            if let Some(p) = push_opt {
                cli.push = p;
            }
            if let Some(d) = dest.filter(|s| !s.is_empty()) {
                names.push(d);
            }
            for n in names {
                if !cli.push_targets.contains(&n) {
                    cli.push_targets.push(n.clone());
                }
                if let Ok(parsed) = kiri_forge::convert::reference::parse(&n)
                    && parsed.digest.is_empty()
                    && !cli.tags.contains(&n)
                {
                    cli.tags.push(n);
                }
            }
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

/// Why a build that forwards an SSH agent is refused when its RUN steps go
/// to a container engine, and what to do instead, on the system `os` names
/// (`std::env::consts::OS`).
fn ssh_in_engine_refusal(os: &str) -> String {
    match os {
        "macos" => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS; with Kiri running, build without --standalone and Kiri forwards the agent".into(),
        "linux" => "SSH agent forwarding (--ssh) is not available when RUN steps run as containers in a Docker engine; build with --standalone and Forge's own sandbox forwards the agent".into(),
        _ => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine".into(),
    }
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

    let multi_platform = cli.platforms.len() > 1;
    let wants_standalone = cli.standalone
        || cli.push
        || cli.oci_dir.is_some()
        || !matches!(cli.output, OutputSpec::Engine)
        || !cli.cache_from.is_empty()
        || !cli.cache_to.is_empty()
        || multi_platform;

    if !wants_standalone {
        let explicit_socket = std::env::var_os("DOCKER_HOST").is_some_and(|v| !v.is_empty())
            || std::env::var_os("KIRI_SOCKET").is_some_and(|v| !v.is_empty());
        if let Some(sock) = discover_engine_socket_or_wake()
            && (explicit_socket || std::os::unix::net::UnixStream::connect(&sock).is_ok())
        {
            return run_engine_build(&cli, dockerfile_text, &sock);
        }
        // No Kiri or Docker socket is running on this host: automatically
        // run standalone using LocalStore + RegistrySource!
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
            let explicit_sock = std::env::var_os("DOCKER_HOST").is_some_and(|v| !v.is_empty())
                || std::env::var_os("KIRI_SOCKET").is_some_and(|v| !v.is_empty());
            if !explicit_sock
                && matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                )
            {
                return run_standalone_build(cli, dockerfile_text, None);
            }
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

fn registry_cache_backend(client: &RegistryClient) -> Option<Arc<dyn RegistryCacheBackend>> {
    Some(Arc::new(client.clone()))
}

fn registry_image_backend(client: &RegistryClient) -> Option<Box<dyn RegistryImageBackend>> {
    Some(Box::new(client.clone()))
}

fn pre_resolve_from_images(
    dockerfile_bytes: &[u8],
    target: &str,
    named_contexts: &BTreeMap<String, NamedContext>,
    platforms: &[Platform],
    images: &StandaloneImageSource,
) {
    if !target.is_empty() {
        return;
    }
    let Ok(parsed) = kiri_forge::dockerfile::parser::parse(dockerfile_bytes) else {
        return;
    };
    let mut lint = kiri_forge::dockerfile::linter::Linter::new(Default::default());
    let Ok(df) = kiri_forge::dockerfile::instructions::parse(&parsed.ast, &mut lint) else {
        return;
    };
    let mut seen_stages = BTreeSet::new();
    let mut jobs: Vec<(String, Platform)> = Vec::new();
    let mut seen_jobs = BTreeSet::new();
    for stage in &df.stages {
        let base = stage.base_name.trim();
        let lower = base.to_ascii_lowercase();
        let is_local_alias = lower == "scratch"
            || seen_stages.contains(&lower)
            || named_contexts.contains_key(base)
            || named_contexts.contains_key(&lower);
        if stage.platform.is_empty()
            && !base.is_empty()
            && !base.contains('$')
            && !is_local_alias
        {
            for p in platforms {
                let k = format!("{base}\n{}/{}/{}", p.os, p.architecture, p.variant);
                if seen_jobs.insert(k) {
                    jobs.push((base.to_owned(), p.clone()));
                }
            }
        }
        if !stage.name.is_empty() {
            seen_stages.insert(stage.name.to_ascii_lowercase());
        }
    }
    if jobs.len() <= 1 {
        return;
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = jobs.len().min(4);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((r, p)) = jobs.get(i) else {
                        return;
                    };
                    let _ = images.resolve(r, p);
                }
            });
        }
    });
}

fn scope_output_insecure_hosts(
    reg_cfg: &mut RegistryConfig,
    push_targets: &[String],
    tags: &[String],
) {
    for raw in push_targets.iter().chain(tags.iter()) {
        if let Ok(rref) = RegistryRef::parse(raw) {
            reg_cfg.add_insecure_host(rref.api_host());
        }
    }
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

    let state_paths = ensure_state_paths(None)
        .or_else(|_| ensure_state_paths(Some(&work.join("state"))))
        .map_err(|e| {
            eprintln!("ERROR: failed to prepare standalone state directory: {e}");
            1
        })?;
    let store = match LocalStore::open(&state_paths.store) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("ERROR: failed to open local layer store: {e}");
            return Err(1);
        }
    };
    let cache = match StepCache::open(&state_paths.steps) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: failed to open step cache: {e}");
            return Err(1);
        }
    };

    let mut reg_cfg = RegistryConfig::from_env();
    for h in &cli.insecure_registries {
        reg_cfg.add_insecure_host(h);
    }
    if cli.output_insecure {
        scope_output_insecure_hosts(&mut reg_cfg, &cli.push_targets, &cli.tags);
    }
    let reg_client = RegistryClient::new(reg_cfg);
    let reg_source = RegistrySource::new(reg_client.clone(), Some(Arc::clone(&store)))
        .with_always_pull(cli.pull);

    let import_platforms: Vec<Platform> = if cli.platforms.is_empty() {
        vec![host_platform_for_standalone(false)]
    } else {
        cli.platforms
            .iter()
            .map(|p| Platform {
                os: p.os.clone(),
                architecture: p.architecture.clone(),
                variant: p.variant.clone(),
            })
            .collect()
    };

    // Import external caches (`--cache-from`) before solving any build steps.
    let mut pending_remote_layers = HashMap::new();
    for spec in &cli.cache_from {
        match spec {
            CacheImportSpec::Local {
                src, ignore_error, ..
            } => match import_cache_from_local_for_platforms(src, &store, &cache, &import_platforms) {
                Ok(stats) if stats.missing_source => {
                    if !cli.quiet && !ignore_error {
                        eprintln!(
                            "WARNING: cache-from local directory {} not found; skipping",
                            src.display()
                        );
                    }
                }
                Ok(_) => {}
                Err(e) if *ignore_error => {
                    if !cli.quiet {
                        eprintln!(
                            "WARNING: failed to import cache from {}: {e}",
                            src.display()
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "ERROR: failed to import cache from {}: {e}",
                        src.display()
                    );
                    return Err(1);
                }
            },
            CacheImportSpec::Registry {
                reference,
                ignore_error,
                ..
            } => {
                let Some(backend) = registry_cache_backend(&reg_client) else {
                    if *ignore_error {
                        if !cli.quiet {
                            eprintln!(
                                "WARNING: registry cache import ({reference}) skipped: no registry backend configured"
                            );
                        }
                        continue;
                    }
                    eprintln!(
                        "ERROR: failed to import registry cache {reference}: registry backend is not configured"
                    );
                    return Err(1);
                };
                match import_cache_metadata_from_registry(
                    reference,
                    backend,
                    &store,
                    &cache,
                    &mut pending_remote_layers,
                ) {
                    Ok(_) => {}
                    Err(e) if *ignore_error => {
                        if !cli.quiet {
                            eprintln!(
                                "WARNING: failed to import registry cache {reference}: {e}"
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("ERROR: failed to import registry cache {reference}: {e}");
                        return Err(1);
                    }
                }
            }
        }
    }
    let active_store: Arc<dyn LayerStore> = if pending_remote_layers.is_empty() {
        Arc::clone(&store) as Arc<dyn LayerStore>
    } else {
        Arc::new(LazyCacheStore::new(Arc::clone(&store), pending_remote_layers))
    };

    let discovered_engine_socket = if load_into_socket.is_none() && (!cli.standalone || cli.load) {
        discover_engine_socket_or_wake().filter(|s| {
            UnixHttpClient::new(s.clone(), work.clone()).ping()
        })
    } else {
        None
    };
    let run_daemon_client = if let Some(sock) = &load_into_socket {
        Some(UnixHttpClient::new(sock.clone(), work.clone()))
    } else if !cli.standalone {
        discovered_engine_socket
            .as_ref()
            .map(|s| UnixHttpClient::new(s.clone(), work.clone()))
    } else {
        None
    };
    // `--load` already names the engine whose store the result enters, so
    // that store can answer base-image lookups too. RUN steps stay in the
    // standalone sandbox unless engine mode or the non-Linux fallback runs them.
    let image_daemon_client = run_daemon_client.clone().or_else(|| {
        if cli.load {
            discovered_engine_socket
                .as_ref()
                .map(|s| UnixHttpClient::new(s.clone(), work.clone()))
        } else {
            None
        }
    });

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
    // RUN steps go to a container engine when one is in use, and always
    // without Linux namespaces. The engine is given no agent, so a step
    // asking for one is refused before anything runs.
    let ssh_in_engine = !ssh_sockets.is_empty() && (run_daemon_client.is_some() || cfg!(not(target_os = "linux")));

    let host = host_platform_for_standalone(run_daemon_client.is_some());
    let images = StandaloneImageSource::with_registry(
        cli.oci_dir.clone(),
        image_daemon_client.clone(),
        reg_source,
    )
    .with_store(Arc::clone(&store))
    .with_always_pull(cli.pull);

    let is_url_context = (cli.context_arg.starts_with("http://")
        || cli.context_arg.starts_with("https://"))
        && matches!(
            kiri_forge::convert::git::parse_git_ref(&cli.context_arg),
            Ok(None)
        );

    let mut context_tree: Option<kiri_forge::copy::Tree> = None;
    let mut context_epoch: Option<i64> = None;
    let mut context_is_engines = false;

    let (abs_context, dockerfile_bytes, dockerfile_name) = if is_url_context {
        match prepare_remote_url_context(
            &cli.context_arg,
            cli.dockerfile.as_deref(),
            dockerfile_text,
            &work,
            &images,
        ) {
            Ok((ctx_path, df_bytes, df_name, tree_opt, epoch_opt)) => {
                context_tree = tree_opt;
                context_epoch = epoch_opt;
                context_is_engines = true;
                (ctx_path, df_bytes, df_name)
            }
            Err(m) => {
                eprintln!("ERROR: failed to build: {m}");
                return Err(1);
            }
        }
    } else {
        let abs_ctx = match std::path::absolute(Path::new(&cli.context_arg)) {
            Ok(p) if p.exists() => p.canonicalize().unwrap_or(p),
            _ => {
                eprintln!(
                    "ERROR: failed to build: unable to prepare context: path {:?} not found",
                    cli.context_arg
                );
                return Err(1);
            }
        };
        let (df_bytes, df_name) = match dockerfile_text {
            Some(t) => (t.into_bytes(), "Dockerfile".to_owned()),
            None => {
                let rel_or_abs = cli.dockerfile.as_deref().unwrap_or("Dockerfile");
                let p = if rel_or_abs.starts_with('/') {
                    PathBuf::from(rel_or_abs)
                } else if cli.dockerfile.is_some() {
                    std::path::absolute(Path::new(rel_or_abs))
                        .unwrap_or_else(|_| PathBuf::from(rel_or_abs))
                } else {
                    abs_ctx.join("Dockerfile")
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
        (abs_ctx, df_bytes, df_name)
    };

    let runner = StandaloneStepRunner::new(
        work.join("steps"),
        Arc::clone(&store),
        run_daemon_client.clone(),
        host.clone(),
    )
    .with_macos_engine_fallback(true)
    .with_shm_size(cli.shm_size)
    .with_ssh_sockets(ssh_sockets)
    .with_mounts_cache(state_paths.mounts_cache.clone());
    let planner = Planner::this_binary().ok();

    let mut entitlements = BTreeSet::new();
    for e in &cli.allow {
        entitlements.insert(e.clone());
    }

    let target_platforms: Vec<Option<conv_platform::Platform>> = if cli.platforms.is_empty() {
        vec![None]
    } else {
        cli.platforms.iter().cloned().map(Some).collect()
    };
    let multi_platform = target_platforms.len() > 1;
    let has_inline_cache = cli
        .cache_to
        .iter()
        .any(|c| matches!(c, CacheExportSpec::Inline { .. }));
    let has_cache_to = !cli.cache_to.is_empty();

    let live_view = cli.progress.live(cli.quiet);
    if !cli.quiet && !live_view && io::stderr().is_terminal() {
        eprintln!("building with Forge");
    }
    let colour = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());

    let build_cancel = kiri_forge::ports::Cancel::default();
    let _sig_cancel = StandaloneSignalCancel::arm(build_cancel.clone());

    let mut plain = Plain::new();
    let mut warnings = Vec::new();
    let mut stderr = io::stderr();

    let mut built_ids = Vec::with_capacity(target_platforms.len());
    let mut per_platform_annotations = Vec::with_capacity(target_platforms.len());
    let mut combined_cache = CacheBuildData::default();

    pre_resolve_from_images(
        &dockerfile_bytes,
        &cli.target,
        &cli.named_contexts,
        &import_platforms,
        &images,
    );

    for (idx, plat) in target_platforms.iter().enumerate() {
        let driver_work = work.join(format!("driver-{idx}"));
        if let Err(e) = fs::create_dir_all(&driver_work) {
            eprintln!("ERROR: failed to create build driver work directory: {e}");
            return Err(1);
        }
        let engine = build::Options::for_engine(host.clone());
        let opts = build::Options {
            target: cli.target.clone(),
            build_args: cli.build_args.clone(),
            labels: cli.labels.clone(),
            tags: if multi_platform {
                Vec::new()
            } else {
                normalized_tags.clone()
            },
            no_cache: cli.no_cache,
            no_cache_filter: cli.no_cache_filter.clone(),
            platform: plat.as_ref().map(conv_platform::format_all),
            dockerfile_name: dockerfile_name.clone(),
            work: driver_work,
            entitlements: entitlements.clone(),
            secrets: cli.secrets.clone(),
            ssh_ids: ssh_ids.clone(),
            named_contexts: cli.named_contexts.clone(),
            context_tree: context_tree.clone(),
            context_epoch,
            context_is_engines,
            rewrite_timestamp: cli.rewrite_timestamp,
            exporter_epoch: cli.exporter_epoch.clone(),
            network: cli.network,
            shm_size: cli.shm_size,
            ulimits: cli.ulimits.clone(),
            cancel: build_cancel.clone(),
            planner: planner.clone(),
            multi_platform,
            allow_foreign_no_run: true,
            export_cache: has_cache_to,
            mount_kinds: {
                let mut kinds = engine.mount_kinds.clone();
                if ssh_in_engine {
                    kinds.remove("ssh");
                }
                kinds
            },
            ..engine
        };

        let live = live_view.then(|| {
            let title = cli.tags.first().cloned().unwrap_or_else(|| "image".to_owned());
            let platform = opts.platform.clone().unwrap_or_else(|| {
                let v = if host.variant.is_empty() { String::new() } else { format!("/{}", host.variant) };
                format!("{}/{}{v}", host.os, host.architecture)
            });
            Live::start(Ledger::new(&title, &platform, colour))
        });
        let outcome = build::build(
            &dockerfile_bytes,
            &abs_context,
            &opts,
            build::Ports {
                runner: &runner,
                store: &*active_store,
                images: &images,
                cache: &cache,
            },
            &mut |e: Event<'_>| {
                if let Event::Warning { text } = e {
                    let s = text.to_owned();
                    if !warnings.contains(&s) {
                        warnings.push(s);
                    }
                    return;
                }
                if let Some(live) = &live {
                    live.event(&e);
                    return;
                }
                let text = plain.render(&e);
                if !cli.quiet && !text.is_empty() {
                    let _ = stderr.write_all(text.as_bytes());
                }
            },
        );
        if let Some(live) = live {
            // The image's size is its layers', as the store holds them.
            let built = match &outcome {
                Ok(Outcome::Built(b)) => Some((b.layer_diff_ids.iter().filter_map(|d| store.layer_size(d)).sum::<u64>(), b.layer_diff_ids.len())),
                _ => None,
            };
            live.finish(built.is_some(), built);
        }
        let built = match outcome {
            Ok(Outcome::Built(b)) => b,
            Ok(Outcome::Unsupported(reason)) => {
                let rest = plain.finish();
                if !cli.quiet && !rest.is_empty() {
                    let _ = stderr.write_all(rest.as_bytes());
                }
                if ssh_in_engine && reason == "RUN --mount=type=ssh" {
                    eprintln!("ERROR: failed to build: {}", ssh_in_engine_refusal(std::env::consts::OS));
                } else {
                    eprintln!("ERROR: failed to build: unsupported feature in standalone mode: {reason}");
                }
                return Err(1);
            }
            Err(e) => {
                let rest = plain.finish();
                if !cli.quiet && !rest.is_empty() {
                    let _ = stderr.write_all(rest.as_bytes());
                }
                let source: String =
                    e.1.iter()
                        .map(|r| build::source_snippet(&dockerfile_bytes, &dockerfile_name, r))
                        .collect();
                eprint!("{source}");
                eprintln!("ERROR: failed to build: failed to solve: {}", e.0);
                return Err(1);
            }
        };

        let mut ann = BTreeMap::new();
        if has_inline_cache {
            match build_inline_cache_annotation(&built.cache_traces) {
                Ok(payload) => {
                    ann.insert(INLINE_CACHE_ANNOTATION.to_owned(), payload);
                }
                Err(e) => {
                    eprintln!("ERROR: failed to prepare inline cache metadata: {e}");
                    return Err(1);
                }
            }
        }
        per_platform_annotations.push(ann);
        combined_cache.traces.extend(built.cache_traces);
        for d in built.layer_diff_ids {
            if !combined_cache.target_layers.contains(&d) {
                combined_cache.target_layers.push(d);
            }
        }
        for d in built.all_layer_diff_ids {
            if !combined_cache.all_layers.contains(&d) {
                combined_cache.all_layers.push(d);
            }
        }
        built_ids.push(built.id);
    }

    let rest = plain.finish();
    if !cli.quiet && !rest.is_empty() {
        let _ = stderr.write_all(rest.as_bytes());
    }
    if !cli.quiet {
        eprint!("{}", build::warnings_summary(&warnings));
    }

    // Export built image(s) and determine the final image/index digest.
    let final_id: Digest = if !multi_platform {
        let id = built_ids[0].clone();
        let ann = &per_platform_annotations[0];
        match &cli.output {
            OutputSpec::OciTar(dest) => {
                if let Err(e) = export_oci_tar_with_annotations(&store, &id, dest, ann) {
                    eprintln!(
                        "ERROR: failed to export OCI archive {}: {e}",
                        dest.display()
                    );
                    return Err(1);
                }
            }
            OutputSpec::DockerTar(dest) => {
                if let Err(e) = export_docker_tar(&store, &id, dest) {
                    eprintln!("ERROR: failed to export Docker tar {}: {e}", dest.display());
                    return Err(1);
                }
            }
            OutputSpec::LocalDir(dest) => {
                if let Err(e) = export_local_dir(&store, &id, dest) {
                    eprintln!("ERROR: failed to export directory {}: {e}", dest.display());
                    return Err(1);
                }
            }
            OutputSpec::Engine | OutputSpec::Registry | OutputSpec::Image => {
                if let Some(oci_dir) = &cli.oci_dir
                    && let Err(e) = export_oci_dir_with_annotations(&store, &id, oci_dir, ann)
                {
                    eprintln!(
                        "ERROR: failed to write OCI layout {}: {e}",
                        oci_dir.display()
                    );
                    return Err(1);
                }
            }
        }
        id
    } else {
        let multi =
            match build_multi_oci_index(&store, &built_ids, &per_platform_annotations) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: failed to assemble multi-platform OCI index: {e}");
                    return Err(1);
                }
            };
        let index_bytes = multi.index_bytes;
        let index_digest = multi.index_digest;
        if let Err(e) = store.record_multi_index(
            &index_digest,
            &index_bytes,
            &built_ids,
            &normalized_tags,
        ) {
            eprintln!("ERROR: failed to record multi-platform index: {e}");
            return Err(1);
        }
        match &cli.output {
            OutputSpec::OciTar(dest) => {
                if let Err(e) = export_multi_oci_tar(
                    &store,
                    &built_ids,
                    &normalized_tags,
                    dest,
                    &per_platform_annotations,
                ) {
                    eprintln!(
                        "ERROR: failed to export multi-platform OCI archive {}: {e}",
                        dest.display()
                    );
                    return Err(1);
                }
            }
            OutputSpec::DockerTar(_) => {
                eprintln!(
                    "ERROR: failed to build: multi-platform builds cannot be exported to Docker tar"
                );
                return Err(1);
            }
            OutputSpec::LocalDir(dest) => {
                for (plat, id) in target_platforms.iter().zip(&built_ids) {
                    let sub = match plat {
                        Some(p) if p.variant.is_empty() => format!("{}_{}", p.os, p.architecture),
                        Some(p) => format!("{}_{}_{}", p.os, p.architecture, p.variant),
                        None => "default".into(),
                    };
                    if let Err(e) = export_local_dir(&store, id, &dest.join(sub)) {
                        eprintln!("ERROR: failed to export directory {}: {e}", dest.display());
                        return Err(1);
                    }
                }
            }
            OutputSpec::Engine | OutputSpec::Registry | OutputSpec::Image => {
                if let Some(oci_dir) = &cli.oci_dir
                    && let Err(e) = export_multi_oci_dir(
                        &store,
                        &built_ids,
                        &normalized_tags,
                        oci_dir,
                        &per_platform_annotations,
                    )
                {
                    eprintln!(
                        "ERROR: failed to write multi-platform OCI layout {}: {e}",
                        oci_dir.display()
                    );
                    return Err(1);
                }
            }
        }
        index_digest
    };

    // Push to registry if `--push`, `-o type=registry`, or `-o type=image,push=true` was requested.
    if cli.push {
        let mut push_refs: Vec<String> = Vec::new();
        for r in cli.push_targets.iter().chain(cli.tags.iter()) {
            if !push_refs.contains(r) {
                push_refs.push(r.clone());
            }
        }
        if let Some(backend) = registry_image_backend(&reg_client) {
            match backend.push_images(
                &store,
                &built_ids,
                &push_refs,
                &per_platform_annotations,
            ) {
                Ok(pushed_digest) => {
                    if !cli.quiet {
                        for r in &push_refs {
                            eprintln!("pushed {r} ({pushed_digest})");
                        }
                    }
                }
                Err(e) => {
                    eprintln!("ERROR: failed to push image: {e}");
                    return Err(1);
                }
            }
        } else if multi_platform {
            eprintln!(
                "ERROR: failed to push {}: multi-platform registry backend is not configured",
                push_refs.join(", ")
            );
            return Err(1);
        } else {
            for target_ref in &push_refs {
                match reg_client.push_image(&store, &built_ids[0], target_ref) {
                    Ok(pushed) => {
                        if !cli.quiet {
                            eprintln!("pushed {} ({})", pushed.reference, pushed.manifest_digest);
                        }
                    }
                    Err(e) => {
                        eprintln!("ERROR: failed to push {target_ref}: {e}");
                        return Err(1);
                    }
                }
            }
        }
    }

    // Export build cache (`--cache-to`).
    for spec in &cli.cache_to {
        match spec {
            CacheExportSpec::Local {
                dest,
                mode,
                ignore_error,
                ..
            } => match export_cache_to_local(dest, *mode, &combined_cache, &store) {
                Ok(_) => {}
                Err(e) if *ignore_error => {
                    if !cli.quiet {
                        eprintln!("WARNING: failed to export cache to {}: {e}", dest.display());
                    }
                }
                Err(e) => {
                    eprintln!("ERROR: failed to export cache to {}: {e}", dest.display());
                    return Err(1);
                }
            },
            CacheExportSpec::Inline { .. } => {}
            CacheExportSpec::Registry {
                reference,
                mode,
                ignore_error,
                ..
            } => {
                let Some(backend) = registry_cache_backend(&reg_client) else {
                    if *ignore_error {
                        if !cli.quiet {
                            eprintln!(
                                "WARNING: registry cache export ({reference}) skipped: no registry backend configured"
                            );
                        }
                        continue;
                    }
                    eprintln!(
                        "ERROR: failed to export registry cache {reference}: registry backend is not configured"
                    );
                    return Err(1);
                };
                match export_cache_to_registry(
                    reference,
                    *mode,
                    &combined_cache,
                    &store,
                    &*backend,
                ) {
                    Ok(_) => {}
                    Err(e) if *ignore_error => {
                        if !cli.quiet {
                            eprintln!(
                                "WARNING: failed to export registry cache {reference}: {e}"
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("ERROR: failed to export registry cache {reference}: {e}");
                        return Err(1);
                    }
                }
            }
        }
    }

    // Load into `dockerd` when falling back from `/kiri/build` 404 or when `--load` was passed.
    let target_load_sock = load_into_socket.or_else(|| {
        if cli.load {
            discovered_engine_socket
                .clone()
                .or_else(discover_engine_socket_or_wake)
        } else {
            None
        }
    });
    let built_name = cli.tags.first().map_or(final_id.as_str(), String::as_str);
    if cli.load && target_load_sock.is_none() {
        eprintln!(
            "ERROR: {built_name} was built but not loaded: --load found no Docker-compatible engine answering at {}",
            engine_search_places()
        );
        return Err(1);
    }
    if let Some(sock) = target_load_sock {
        if multi_platform {
            eprintln!("ERROR: failed to load built image: --load does not support multi-platform builds");
            return Err(1);
        }
        let tar_file = work.join("image-load.tar");
        if let Err(e) = export_docker_tar(&store, &built_ids[0], &tar_file) {
            eprintln!("ERROR: failed to prepare image archive for load: {e}");
            return Err(1);
        }
        let client = UnixHttpClient::new(sock.clone(), work.clone());
        if let Err(e) = client.load_image_tar_file(&tar_file) {
            eprintln!("ERROR: {built_name} was built but not loaded into the engine at {}: {e}", sock.display());
            return Err(1);
        }
    }

    if let Some(f) = &cli.iidfile
        && let Err(e) = fs::write(f, final_id.as_str())
    {
        eprintln!("ERROR: failed to write iidfile {}: {e}", f.display());
        return Err(1);
    }
    if cli.quiet {
        println!("{final_id}");
    }
    Ok(())
}

// ---- Storage inspection (`du`, `prune`, `images`, `rmi`) ----

fn take_opt_value(args: &[String], i: &mut usize, inline: Option<String>, flag: &str) -> Result<String, i32> {
    if let Some(v) = inline {
        return Ok(v);
    }
    let Some(v) = args.get(*i).cloned() else {
        eprintln!("{prog}: {flag} requires a value", prog = prog());
        return Err(2);
    };
    *i += 1;
    Ok(v)
}

fn split_flag(a: &str) -> (String, Option<String>) {
    match a.split_once('=') {
        Some((n, v)) if n.starts_with("--") => (n.to_owned(), Some(v.to_owned())),
        _ => (a.to_owned(), None),
    }
}

fn run_du_cmd(args: &[String]) -> Result<(), i32> {
    let mut verbose = false;
    let mut json_out = false;
    let mut state: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let (flag, inline) = split_flag(&args[i]);
        i += 1;
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{}", help(HELP_DU));
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "--json" => json_out = true,
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other => {
                eprintln!("{prog} du: unexpected argument {other:?}", prog = prog());
                return Err(2);
            }
        }
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("{prog} du: {e}", prog = prog());
        1
    })?;
    let du = compute_du(&paths).map_err(|e| {
        eprintln!("{prog} du: {e}", prog = prog());
        1
    })?;
    if json_out {
        println!("{}", du_to_json(&du));
    } else {
        print!("{}", format_du_text(&du, verbose));
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct PruneCli {
    opts: PruneOptions,
    verbose: bool,
    json_out: bool,
    state: Option<PathBuf>,
}

fn parse_prune_cli(args: &[String]) -> Result<Option<PruneCli>, i32> {
    let mut cli = PruneCli::default();
    let mut i = 0;
    while i < args.len() {
        let (flag, inline) = split_flag(&args[i]);
        i += 1;
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{}", help(HELP_PRUNE));
                return Ok(None);
            }
            "-a" | "--all" => cli.opts.all = true,
            // Prune is already non-interactive; accept Docker's `-f/--force` silently.
            "-f" | "--force" => {}
            "--include-images" => cli.opts.include_images = true,
            "-v" | "--verbose" => cli.verbose = true,
            "--json" => cli.json_out = true,
            "--keep-storage" => {
                let raw = take_opt_value(args, &mut i, inline, "--keep-storage")?;
                match parse_byte_size(&raw) {
                    Ok(n) => cli.opts.keep_storage = Some(n),
                    Err(e) => {
                        eprintln!("{prog} prune: {e}", prog = prog());
                        return Err(2);
                    }
                }
            }
            "--state" => {
                cli.state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other => {
                eprintln!("{prog} prune: unexpected argument {other:?}", prog = prog());
                return Err(2);
            }
        }
    }
    Ok(Some(cli))
}

fn run_prune_cmd(args: &[String]) -> Result<(), i32> {
    let Some(cli) = parse_prune_cli(args)? else {
        return Ok(());
    };
    let paths = ensure_state_paths(cli.state.as_deref()).map_err(|e| {
        eprintln!("{prog} prune: {e}", prog = prog());
        1
    })?;
    let report = prune_store(&paths, &cli.opts).map_err(|e| {
        eprintln!("{prog} prune: {e}", prog = prog());
        1
    })?;
    if cli.json_out {
        println!("{}", prune_to_json(&report));
    } else {
        print!("{}", format_prune_text(&report, cli.verbose));
    }
    Ok(())
}

fn run_images_cmd(args: &[String]) -> Result<(), i32> {
    let mut quiet = false;
    let mut json_out = false;
    let mut state: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let (flag, inline) = split_flag(&args[i]);
        i += 1;
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{}", help(HELP_IMAGES));
                return Ok(());
            }
            "-q" | "--quiet" => quiet = true,
            "--json" => json_out = true,
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other => {
                eprintln!("{prog} images: unexpected argument {other:?}", prog = prog());
                return Err(2);
            }
        }
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("{prog} images: {e}", prog = prog());
        1
    })?;
    let imgs = list_images(&paths).map_err(|e| {
        eprintln!("{prog} images: {e}", prog = prog());
        1
    })?;
    if json_out {
        println!("{}", images_to_json(&imgs));
    } else if quiet {
        for img in &imgs {
            println!("{}", img.id);
        }
    } else {
        print!("{}", format_images_text(&imgs));
    }
    Ok(())
}

fn run_rmi_cmd(args: &[String]) -> Result<(), i32> {
    let mut state: Option<PathBuf> = None;
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let (flag, inline) = split_flag(&args[i]);
        i += 1;
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{}", help(HELP_RMI));
                return Ok(());
            }
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other if other.starts_with('-') => {
                eprintln!("{prog} rmi: unexpected argument {other:?}", prog = prog());
                return Err(2);
            }
            _ => targets.push(flag),
        }
    }
    if targets.is_empty() {
        eprintln!("{prog} rmi: at least one image name or ID is required", prog = prog());
        return Err(2);
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("{prog} rmi: {e}", prog = prog());
        1
    })?;
    let removed = remove_images(&paths, &targets).map_err(|e| {
        eprintln!("{prog} rmi: {e}", prog = prog());
        1
    })?;
    for line in removed {
        println!("{line}");
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct UpdateCli {
    check: bool,
    json_out: bool,
}

fn parse_update_cli(args: &[String]) -> Result<Option<UpdateCli>, i32> {
    let mut cli = UpdateCli::default();
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", help(HELP_UPDATE));
                return Ok(None);
            }
            "--check" => cli.check = true,
            "--json" => cli.json_out = true,
            "-y" | "--yes" => {}
            other => {
                eprintln!("{prog} update: unexpected argument {other:?}", prog = prog());
                return Err(2);
            }
        }
    }
    Ok(Some(cli))
}

fn run_update_cmd(args: &[String]) -> Result<(), i32> {
    let Some(cli) = parse_update_cli(args)? else {
        return Ok(());
    };
    let p = prog();
    match update::run_update(cli.check, p == "kfg") {
        Ok(report) => {
            if cli.json_out {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.format_human(p));
            }
            Ok(())
        }
        Err(UpdateError::ExternallyManaged(report)) => {
            if cli.json_out {
                println!("{}", report.to_json());
            } else {
                eprint!("{}", report.format_human(p));
            }
            Err(1)
        }
        Err(UpdateError::WritePermissionDenied { dir }) => {
            eprintln!("Cannot write to {}; run: sudo {p} update", dir.display());
            Err(1)
        }
        Err(UpdateError::Other(e)) => {
            eprintln!("{p} update: {e}");
            Err(1)
        }
    }
}

type PreparedUrlContext = (
    PathBuf,
    Vec<u8>,
    String,
    Option<kiri_forge::copy::Tree>,
    Option<i64>,
);

fn prepare_remote_url_context(
    url: &str,
    dockerfile_opt: Option<&str>,
    dockerfile_text: Option<String>,
    work: &Path,
    images: &StandaloneImageSource,
) -> Result<PreparedUrlContext, String> {
    let dl_path = work.join("remote-context-download");
    let limits = kiri_forge::fetch::Limits::default();
    let mut f = File::create(&dl_path).map_err(|e| e.to_string())?;
    let reply = images
        .fetch_url(url, &mut f)
        .map_err(|e| format!("failed to fetch remote context {url}: {e}"))?;
    drop(f);
    if !(200..300).contains(&reply.status) {
        return Err(format!(
            "remote context {url} returned HTTP {}",
            reply.status
        ));
    }
    let last_modified = reply.last_modified.as_deref().and_then(build::http_time);

    let mut head = Vec::with_capacity(1024);
    File::open(&dl_path)
        .and_then(|f| f.take(1024).read_to_end(&mut head))
        .map_err(|e| e.to_string())?;

    if !kiri_forge::copy::is_archive(&head) {
        let mut raw = Vec::new();
        File::open(&dl_path)
            .and_then(|f| {
                f.take(build::MAX_DOCKERFILE as u64 + 1)
                    .read_to_end(&mut raw)
            })
            .map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&dl_path);
        let df_bytes = match dockerfile_text {
            Some(t) => t.into_bytes(),
            None => {
                if std::str::from_utf8(&raw).is_err() {
                    return Err("the context URL's Dockerfile is not UTF-8".into());
                }
                raw
            }
        };
        let empty_ctx = work.join("empty-url-ctx");
        fs::create_dir_all(&empty_ctx).map_err(|e| e.to_string())?;
        return Ok((
            empty_ctx,
            df_bytes,
            "Dockerfile".to_owned(),
            None,
            last_modified,
        ));
    }

    let tree_dir = work.join("remote-url-tree");
    fs::create_dir_all(&tree_dir).map_err(|e| e.to_string())?;
    let tree = kiri_forge::copy::Tree::new(&tree_dir);
    let unpack_limits = kiri_forge::copy::ContextLimits {
        bytes: limits.bytes,
        entries: limits.entries,
        time: limits.total_time,
        cancel: Default::default(),
    };
    let newest = kiri_forge::copy::unpack_context(&dl_path, &tree, &unpack_limits)
        .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&dl_path);

    let (df_bytes, df_name) = match dockerfile_text {
        Some(t) => (t.into_bytes(), "Dockerfile".to_owned()),
        None => {
            let want = dockerfile_opt.unwrap_or("Dockerfile");
            let max = build::MAX_DOCKERFILE as u64 + 1;
            match tree.read_file_max(want, max) {
                Ok(b) => {
                    let n = Path::new(want)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Dockerfile")
                        .to_owned();
                    (b, n)
                }
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && Path::new(want)
                            .file_name()
                            .is_some_and(|n| n == "Dockerfile") =>
                {
                    let lower = want
                        .strip_suffix("Dockerfile")
                        .map(|d| format!("{d}dockerfile"))
                        .unwrap_or_else(|| "dockerfile".into());
                    let b = tree.read_file_max(&lower, max).map_err(|_| {
                        format!("failed to read dockerfile: open {want}: no such file or directory")
                    })?;
                    (b, "dockerfile".to_owned())
                }
                Err(e) => {
                    return Err(format!("failed to read dockerfile: open {want}: {e}"));
                }
            }
        }
    };
    let root_path = tree.path().to_path_buf();
    Ok((
        root_path,
        df_bytes,
        df_name,
        Some(tree),
        last_modified.or(newest),
    ))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_in_engine_refusal_gives_each_system_its_own_advice() {
        assert!(ssh_in_engine_refusal("macos").ends_with("on macOS; with Kiri running, build without --standalone and Kiri forwards the agent"));
        assert_eq!(
            ssh_in_engine_refusal("linux"),
            "SSH agent forwarding (--ssh) is not available when RUN steps run as containers in a Docker engine; build with --standalone and Forge's own sandbox forwards the agent"
        );
        assert_eq!(ssh_in_engine_refusal("freebsd"), "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine");
    }

    #[test]
    fn scope_output_insecure_hosts_only_marks_push_targets() {
        let mut cfg = RegistryConfig::default();
        scope_output_insecure_hosts(
            &mut cfg,
            &["staging-reg.example:5000/org/app:v1".into()],
            &["127.0.0.1:5001/org/app:v2".into()],
        );
        assert!(!cfg.allow_insecure);
        assert!(cfg.is_insecure("staging-reg.example:5000"));
        assert!(cfg.is_insecure("127.0.0.1:5001"));
        assert!(!cfg.is_insecure("registry-1.docker.io"));
        assert!(!cfg.is_insecure("ghcr.io"));
        assert!(!cfg.is_insecure("unrelated.example:5000"));
    }

    #[test]
    fn parse_prune_cli_accepts_force_compat_flags() {
        let cli = parse_prune_cli(&[
            "-a".into(),
            "-f".into(),
            "--force".into(),
            "--include-images".into(),
            "--keep-storage=512MB".into(),
            "--json".into(),
            "--state".into(),
            "/tmp/kf-state".into(),
        ])
        .unwrap()
        .expect("should parse flags instead of help");
        assert!(cli.opts.all);
        assert!(cli.opts.include_images);
        assert_eq!(cli.opts.keep_storage, Some(512 * 1024 * 1024));
        assert!(cli.json_out);
        assert_eq!(cli.state, Some(PathBuf::from("/tmp/kf-state")));
    }
}
