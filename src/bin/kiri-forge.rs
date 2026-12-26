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
    engine_temp_name, resolve_ssh_specs, ENGINE_REMOVE_TIMEOUT,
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
      --metadata-file string     Write build result metadata as JSON to the file
      --secret list              Secret to expose to the build (id=x,src=path or id=x,env=VAR)
      --ssh list                 SSH agent socket to expose (default|<id>[=<socket>])
      --build-context list       Additional build contexts (name=docker-image://ref, name=URL, name=path)
      --cache-from list          External cache sources (type=local,src=dir, type=registry,ref=ref, type=gha[,scope=name])
      --cache-to list            Cache export destinations (type=local, type=inline, type=registry, type=gha[,scope=name,mode=min|max])
  -o, --output string            Output destination:
                                   type=oci,dest=<file.tar>
                                   type=tar,dest=<file.tar>
                                   type=docker[,dest=<file.tar>][,rewrite-timestamp=true][,source-date-epoch=N]
                                   type=local,dest=<dir>
                                   type=registry[,dest=<ref>][,name=<ref>][,push=true|false][,registry.insecure=true]
                                   type=image[,name=<ref>][,push=true][,registry.insecure=true]
      --push                     Push built image(s) directly to OCI/Docker registry (shorthand for -o type=registry)
      --insecure-registry list   Allow plain HTTP / self-signed TLS for specified registry host
      --registry-ca host=path    Trust PEM CA certificate(s) for specified registry host
      --strict-tls               Require verified HTTPS for private and internal registries unless explicitly listed in --insecure-registry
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
                "verified_inodes": true,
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
    registry_cas: Vec<(String, PathBuf)>,
    strict_tls: bool,
    output_insecure: bool,
    build_args: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
    target: String,
    platform: Option<String>,
    platforms: Vec<conv_platform::Platform>,
    quiet: bool,
    progress: Progress,
    iidfile: Option<PathBuf>,
    metadata_file: Option<PathBuf>,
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
            | "--metadata-file"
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
            | "--registry-ca"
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
        registry_cas: Vec::new(),
        strict_tls: false,
        output_insecure: false,
        build_args: BTreeMap::new(),
        labels: BTreeMap::new(),
        target: String::new(),
        platform: None,
        platforms: Vec::new(),
        quiet: false,
        progress: Progress::Auto,
        iidfile: None,
        metadata_file: None,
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
            "--metadata-file" => cli.metadata_file = Some(PathBuf::from(value)),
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
            "--registry-ca" => {
                let Some((host, path)) = value
                    .split_once('=')
                    .filter(|(h, p)| !h.trim().is_empty() && !p.trim().is_empty())
                else {
                    return Err(format!(
                        "invalid --registry-ca {value:?} (expected <host>=<pem-path>)"
                    ));
                };
                cli.registry_cas
                    .push((host.trim().to_owned(), PathBuf::from(path.trim())));
            }
            "--strict-tls" => cli.strict_tls = true,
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

/// Why the RUN steps of a build that forwards an SSH agent went to a
/// container engine, which cannot be given the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotInKiri {
    /// `--standalone` was given.
    Standalone,
    /// No engine is running, so Kiri could not build it.
    NoEngine,
    /// The engine answered 404 at `/kiri/build/ssh`: it is not Kiri 0.3.0 or
    /// newer, the first to offer SSH agent sessions there.
    OldEngine,
    /// The build pushes, writes a file or names several platforms, and
    /// Forge could not tell from the Dockerfile before the build that a RUN
    /// step mounts the agent, so it did not send the build to Kiri.
    Undecided(Unseen),
}

/// Why Forge could not tell before a build that a RUN step mounts the
/// agent ([`NotInKiri::Undecided`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unseen {
    /// The build has a remote context (a git or HTTP URL), whose Dockerfile
    /// Forge does not read before the build, and which Kiri's build does
    /// not take from git.
    RemoteContext,
    /// No RUN step the Dockerfile itself reaches mounts the agent: the one
    /// that does comes from a base image (ONBUILD).
    BaseImage,
    /// The Dockerfile could not be read or planned before the build.
    NotPlanned,
}

impl Unseen {
    /// For a build of `dockerfile`, the Dockerfile the build read.
    fn of(cli: &BuildCli, dockerfile: &[u8]) -> Unseen {
        if remote_context(cli) {
            return Unseen::RemoteContext;
        }
        match plan_ssh_build(cli, dockerfile) {
            Some(plan) if !plan.mounts_agent => Unseen::BaseImage,
            _ => Unseen::NotPlanned,
        }
    }
}

impl NotInKiri {
    /// For a build without `--standalone`: `kiri` is whether it was sent
    /// to Kiri first ([`Route::KiriThenExport`]), `engine` whether an engine
    /// answers, `forge_only` as in [`build_route`], `unseen` why Forge could
    /// not tell before the build that a step mounts the agent.
    fn of(standalone: bool, kiri: bool, engine: bool, forge_only: bool, unseen: Unseen) -> NotInKiri {
        match (standalone, kiri, engine) {
            (true, _, _) => NotInKiri::Standalone,
            (false, true, true) => NotInKiri::OldEngine,
            (false, false, _) if forge_only => NotInKiri::Undecided(unseen),
            _ => NotInKiri::NoEngine,
        }
    }
}

/// Why a build that forwards an SSH agent is refused when its RUN steps go
/// to a container engine, and what to do instead, on the system `os` names
/// (`std::env::consts::OS`).
fn ssh_in_engine_refusal(os: &str, why: NotInKiri) -> String {
    match (os, why) {
        ("macos", NotInKiri::Standalone) => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS; with Kiri running, build without --standalone and Kiri forwards the agent".into(),
        ("macos", NotInKiri::OldEngine) => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and the engine in use is not Kiri 0.3.0 or newer; with Kiri 0.3.0 or newer as the engine, Kiri forwards the agent".into(),
        ("macos", NotInKiri::NoEngine) => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and no engine is running; start Kiri and build again, and Kiri forwards the agent".into(),
        ("macos", NotInKiri::Undecided(Unseen::RemoteContext)) => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and Forge could not tell before the build that a RUN step mounts the agent, so the build was not sent to Kiri; clone or download the remote context and build from the local folder, where Forge reads the Dockerfile before the build".into(),
        ("macos", NotInKiri::Undecided(Unseen::BaseImage)) => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and the step that mounts the agent comes from a base image (ONBUILD), not from the Dockerfile, so Forge could not tell before the build and did not send the build to Kiri; build with --load alone, so that Kiri builds the image with the agent, then push it with docker push or save it with docker save".into(),
        ("macos", NotInKiri::Undecided(Unseen::NotPlanned)) => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and Forge could not tell from the Dockerfile before the build that a RUN step mounts the agent, so the build was not sent to Kiri; build with --load alone, so that Kiri builds the image with the agent, then push it with docker push or save it with docker save".into(),
        ("linux", _) => "SSH agent forwarding (--ssh) is not available when RUN steps run as containers in a Docker engine; build with --standalone and Forge's own sandbox forwards the agent".into(),
        _ => "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine".into(),
    }
}

/// The warning a build sent to Kiri ([`Route::KiriThenExport`]) prints for
/// the flags it was given that Kiri's build does not take, so they are not
/// applied there; None when it was given none of them.
fn kiri_ssh_flags_warning(cli: &BuildCli) -> Option<String> {
    let mut flags: Vec<&str> = Vec::new();
    if !cli.cache_from.is_empty() {
        flags.push("--cache-from");
    }
    if !cli.cache_to.is_empty() {
        flags.push("--cache-to");
    }
    if cli.pull {
        flags.push("--pull");
    }
    if !cli.insecure_registries.is_empty() {
        flags.push(if cli.push { "--insecure-registry (for base images; the push still uses it)" } else { "--insecure-registry" });
    }
    if cli.progress == Progress::Tty {
        flags.push("--progress tty");
    }
    (!flags.is_empty()).then(|| {
        format!(
            "WARNING: a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which is not given these flags, so it is built without them: {}",
            flags.join(", ")
        )
    })
}

/// Where a build goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// To the engine's `/kiri/build` (Kiri), or in-process with its RUN
    /// steps in plain Docker when the engine answers 404 there.
    Engine,
    /// In-process, in Forge's own store.
    Standalone,
    /// Built in Kiri, which gives RUN steps the SSH agent, then taken out of
    /// the engine into Forge's store for what only Forge does: push, write a
    /// file or an OCI layout, build an index of several platforms. Forge's
    /// own RUN steps go to a container engine here, which cannot be given
    /// the agent. Taken only when the engine is Kiri; otherwise the build is
    /// standalone, as it was.
    KiriThenExport,
}

/// The route for a build: `standalone` is `--standalone`, `forge_only`
/// whether it asks for something only Forge's store does ([`forge_only`]),
/// `ssh` whether a RUN step the build reaches mounts the SSH agent it
/// forwards, `linux` whether Forge runs on Linux, where its own sandbox
/// forwards the agent.
fn build_route(standalone: bool, forge_only: bool, ssh: bool, linux: bool) -> Route {
    if standalone {
        Route::Standalone
    } else if !forge_only {
        Route::Engine
    } else if ssh && !linux {
        Route::KiriThenExport
    } else {
        Route::Standalone
    }
}

/// Whether a build asks for something only Forge's store does: `--push`,
/// `--output` other than the engine, `--oci-dir`, `--registry-ca`,
/// `--strict-tls`, cache flags, several platforms.
///
/// `KIRI_FORGE_STRICT_TLS` is not one of them: it is a standing setting for
/// the registries Forge itself talks to, so set once in a profile it must not
/// move every plain `build -t` out of the engine (where `docker run` finds
/// the image) into Forge's own store.
fn forge_only(cli: &BuildCli) -> bool {
    cli.push
        || cli.oci_dir.is_some()
        || !cli.registry_cas.is_empty()
        || cli.strict_tls
        || !matches!(cli.output, OutputSpec::Engine)
        || !cli.cache_from.is_empty()
        || !cli.cache_to.is_empty()
        || cli.platforms.len() > 1
}

/// The route for `cli` on a system that is Linux when `linux` is set, and,
/// for a build sent to Kiri, what its Dockerfile asks. A build that
/// forwards an agent goes to Kiri only when a RUN step it reaches mounts
/// the agent; when no step does, or that cannot be told before the build
/// (the Dockerfile comes with a remote context, or cannot be planned
/// without its base images), it is built by Forge as before.
fn choose_route(cli: &BuildCli, dockerfile_text: Option<&str>, linux: bool) -> (Route, Option<SshPlan>) {
    let route = build_route(cli.standalone, forge_only(cli), !cli.ssh.is_empty(), linux);
    if route != Route::KiriThenExport {
        return (route, None);
    }
    match dockerfile_before_build(cli, dockerfile_text).and_then(|df| plan_ssh_build(cli, &df)) {
        Some(plan) if plan.mounts_agent => (route, Some(plan)),
        _ => (Route::Standalone, None),
    }
}

/// What the Dockerfile of a build that forwards an SSH agent asks, read
/// before the build with Forge's own planner.
#[derive(Debug, Default)]
struct SshPlan {
    /// A RUN step in a stage the build reaches (for its `--target`, on any
    /// of its platforms) mounts the agent (`--mount=type=ssh`).
    mounts_agent: bool,
    /// Every image the reached stages name (base images, `COPY --from` and
    /// mount sources), as the build looks each up, with the platform it is
    /// looked up for.
    images: Vec<(String, Platform)>,
}

/// An image source for planning a build before it starts: every name gets
/// an empty image of the platform asked for, and is remembered. Nothing is
/// fetched. A base image's own ONBUILD steps are not seen.
#[derive(Default)]
struct NamesOnly {
    asked: std::sync::Mutex<Vec<(String, Platform)>>,
    configs: std::sync::Mutex<HashMap<String, Vec<u8>>>,
}

impl kiri_forge::ports::ImageSource for NamesOnly {
    fn resolve(&self, reference: &str, platform: &Platform) -> Result<kiri_forge::ports::ResolvedImage, kiri_forge::ports::Error> {
        let config = json!({
            "architecture": platform.architecture,
            "os": platform.os,
            "variant": platform.variant,
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": []},
        })
        .to_string()
        .into_bytes();
        let digest = Digest::of(&config);
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).push((reference.to_owned(), platform.clone()));
        self.configs.lock().unwrap_or_else(|e| e.into_inner()).insert(digest.as_str().to_owned(), config);
        Ok(kiri_forge::ports::ResolvedImage {
            reference: reference.to_owned(),
            root_digest: digest.clone(),
            manifest_digest: digest.clone(),
            config_digest: digest,
            layers: Vec::new(),
        })
    }

    fn fetch_config(&self, image: &kiri_forge::ports::ResolvedImage) -> Result<Vec<u8>, kiri_forge::ports::Error> {
        self.configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(image.config_digest.as_str())
            .cloned()
            .ok_or_else(|| kiri_forge::ports::Error::NotFound(image.reference.clone()))
    }

    fn fetch_layer(
        &self,
        _image: &kiri_forge::ports::ResolvedImage,
        _layer: &kiri_forge::ports::LayerBlob,
        _out: &mut dyn io::Write,
    ) -> Result<(), kiri_forge::ports::Error> {
        Err(kiri_forge::ports::Error::Unsupported("reading a layer while planning".into()))
    }
}

/// Plans `dockerfile` for each platform `cli` builds, as the build would
/// but without its base images ([`NamesOnly`]). None when it cannot be
/// planned so.
fn plan_ssh_build(cli: &BuildCli, dockerfile: &[u8]) -> Option<SshPlan> {
    use kiri_forge::convert::plan::{MountKind, Op};
    let host = host_platform_for_standalone(true);
    let build_platform = conv_platform::normalize(&conv_platform::Platform::new(&host.os, &host.architecture, &host.variant));
    let targets: Vec<Option<conv_platform::Platform>> = if cli.platforms.is_empty() {
        vec![None]
    } else {
        cli.platforms.iter().cloned().map(Some).collect()
    };
    let images = NamesOnly::default();
    let mut mounts_agent = false;
    for platform in targets {
        let opts = kiri_forge::convert::Options {
            build_args: cli.build_args.clone(),
            target: cli.target.clone(),
            platform,
            build_platform: build_platform.clone(),
            multi_platform: cli.platforms.len() > 1,
            named_contexts: cli
                .named_contexts
                .iter()
                .map(|(k, v)| {
                    (k.clone(), match v {
                        NamedContext::Image(r) => format!("docker-image://{r}"),
                        NamedContext::Local(_) => format!("local:{k}"),
                        NamedContext::Url(u) => u.clone(),
                    })
                })
                .collect(),
            ..Default::default()
        };
        let plan = kiri_forge::convert::convert(dockerfile, &opts, &images).result.ok()?;
        mounts_agent |= plan.stages.iter().flat_map(|s| &s.steps).any(|st| {
            matches!(&st.op, Some(Op::Run(r)) if r.mounts.iter().any(|m| matches!(m.kind, MountKind::Ssh { .. })))
        });
    }
    let images = images.asked.into_inner().unwrap_or_else(|e| e.into_inner());
    Some(SshPlan { mounts_agent, images })
}

/// The Dockerfile a build reads, read as the build reads it, when that can
/// be done before the build: the text given (`-f -`, or a special file),
/// else the file in a local context. None for a remote context, whose
/// Dockerfile comes with it, and for a file that cannot be read.
fn dockerfile_before_build(cli: &BuildCli, dockerfile_text: Option<&str>) -> Option<Vec<u8>> {
    if let Some(t) = dockerfile_text {
        return Some(t.as_bytes().to_vec());
    }
    if remote_context(cli) {
        return None;
    }
    let p = match &cli.dockerfile {
        Some(df) => std::path::absolute(Path::new(df)).ok()?,
        None => std::path::absolute(Path::new(&cli.context_arg)).ok()?.join("Dockerfile"),
    };
    match fs::read(&p) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound && p.file_name().is_some_and(|n| n == "Dockerfile") => {
            fs::read(p.with_file_name("dockerfile")).ok()
        }
        Err(_) => None,
    }
}

/// Whether the build's context is remote: a URL or a git reference, unless
/// it is a folder on disk, as `github.com/org/repo` can be, which is local,
/// as the standalone build reads it.
fn remote_context(cli: &BuildCli) -> bool {
    !Path::new(&cli.context_arg).is_dir()
        && (cli.context_arg.contains("://") || !matches!(kiri_forge::convert::git::parse_git_ref(&cli.context_arg), Ok(None)))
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

    let (route, ssh_plan) = choose_route(&cli, dockerfile_text.as_deref(), cfg!(target_os = "linux"));

    if route == Route::Engine {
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
    if route == Route::KiriThenExport {
        // Only an engine that answers can be Kiri; with none, the build is
        // standalone and a step that asks for the agent is refused.
        let kiri = KiriExport {
            sock: discover_engine_socket_or_wake().filter(|s| std::os::unix::net::UnixStream::connect(s).is_ok()),
            images: ssh_plan.map(|p| p.images).unwrap_or_default(),
        };
        return run_standalone_build(&cli, dockerfile_text, None, Some(kiri), false);
    }

    run_standalone_build(&cli, dockerfile_text, None, None, false)
}

/// The body of a build sent to Kiri's `/kiri/build`. With `folder_first`, a
/// context that is a folder on disk is local even when it reads as a git
/// reference (`github.com/org/repo`), as [`remote_context`] decides.
fn build_kiri_request_body(cli: &BuildCli, dockerfile_text: Option<&str>, folder_first: bool) -> Result<Value, String> {
    let mut body = Map::new();
    let git = !(folder_first && Path::new(&cli.context_arg).is_dir())
        && !matches!(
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
    let mut body = match build_kiri_request_body(cli, dockerfile_text.as_deref(), false) {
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

    let (status, answer, warnings) = match post_kiri_build(cli, &client, &body, |_| {}) {
        Ok(r) => r,
        Err(e) => {
            let explicit_sock = std::env::var_os("DOCKER_HOST").is_some_and(|v| !v.is_empty())
                || std::env::var_os("KIRI_SOCKET").is_some_and(|v| !v.is_empty());
            if !explicit_sock
                && matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                )
            {
                return run_standalone_build(cli, dockerfile_text, None, None, false);
            }
            eprintln!("ERROR: cannot connect to {}: {e}", sock.display());
            return Err(1);
        }
    };

    // Plain upstream `dockerd` returns 404 for `/kiri/build`, and Kiri returns
    // `{"fallback": ...}` when the engine hands the build back (for example
    // a different mount namespace, #1614). Run in-process in the caller's
    // namespace and load the resulting image via `/images/load`. On Linux,
    // run fallback RUN steps locally in Forge's own sandbox so private `/tmp`
    // bind/secret mounts are never passed to the engine as host bind paths.
    if status == 404 {
        return run_standalone_build(cli, dockerfile_text, Some(sock.to_path_buf()), None, false);
    }
    if let Some(reason) = answer["fallback"].as_str() {
        if !cli.quiet {
            eprintln!("falling back to standalone Forge build ({reason})");
        }
        return run_standalone_build(
            cli,
            dockerfile_text,
            Some(sock.to_path_buf()),
            None,
            cfg!(target_os = "linux"),
        );
    }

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
        if let Some(f) = &cli.metadata_file {
            let mut meta = Map::new();
            meta.insert("containerimage.config.digest".into(), Value::String(id.to_owned()));
            if !cli.tags.is_empty() {
                meta.insert("image.name".into(), Value::String(cli.tags.join(",")));
            }
            let payload = serde_json::to_vec_pretty(&Value::Object(meta)).unwrap_or_default();
            if let Err(e) = fs::write(f, payload) {
                eprintln!("ERROR: failed to write metadata-file {}: {e}", f.display());
                return Err(1);
            }
        }
        if cli.quiet {
            println!("{id}");
        }
        return Ok(());
    }
    Err(kiri_build_failure(status, &answer))
}

/// Sends one build to Kiri's `/kiri/build`, showing its log as it comes
/// unless `--quiet`: the HTTP status, Kiri's last answer (`Null` when it
/// gave none) and the warnings it sent. `on_connect` is given the
/// connection before the request goes out on it.
fn post_kiri_build(
    cli: &BuildCli,
    client: &UnixHttpClient,
    body: &Value,
    on_connect: impl FnOnce(&std::os::unix::net::UnixStream),
) -> io::Result<(u16, Value, Vec<String>)> {
    let mut answer: Option<Value> = None;
    let mut warnings = Vec::new();
    let mut err = io::stderr();
    let mut said = false;
    let status = client.post_json_lines_watched("/kiri/build", body, on_connect, |v| {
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
    })?;
    Ok((status, answer.unwrap_or(Value::Null), warnings))
}

/// Reports a Kiri build that answered without an image ID; returns the
/// code to exit with.
fn kiri_build_failure(status: u16, answer: &Value) -> i32 {
    if let Some(reason) = answer["fallback"].as_str() {
        eprintln!("ERROR: Forge does not cover this build yet ({reason})");
        return 1;
    }
    let m = answer["error"]
        .as_str()
        .or_else(|| answer["message"].as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("the engine answered HTTP {status}"));
    eprint!("{}", answer["source"].as_str().unwrap_or_default());
    eprintln!("ERROR: failed to build: failed to solve: {m}");
    1
}

/// A build sent to Kiri first ([`Route::KiriThenExport`]).
struct KiriExport {
    /// The engine that answers, if any: only it can be Kiri.
    sock: Option<PathBuf>,
    /// The images the Dockerfile names ([`SshPlan::images`]).
    images: Vec<(String, Platform)>,
}

/// The names a build gives its images in the engine while it takes them
/// out ([`engine_temp_name`]). Each is removed as soon as its image is in
/// Forge's store; any still here are removed when this is dropped, and on
/// SIGINT, SIGTERM or SIGHUP while it lives.
struct EngineTempNames {
    client: UnixHttpClient,
    names: Arc<std::sync::Mutex<Vec<String>>>,
    /// The build on its way to the engine, for a signal to stop.
    building: Arc<std::sync::Mutex<Building>>,
    /// Dropped after the names are removed, so a signal on the way out
    /// still removes them.
    _signals: StandaloneSignalCancel,
}

/// A build on its way to the engine ([`EngineTempNames::post`]).
#[derive(Default)]
struct Building {
    /// The temporary name it gives its image.
    name: Option<String>,
    /// A copy of its connection, once its request is going out.
    conn: Option<std::os::unix::net::UnixStream>,
}

/// How long a signal waits before it asks the engine a second time to
/// remove the name of a build it stopped, when the engine had not given
/// the name yet the first time.
const IN_FLIGHT_RETRY_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long each removal a signal makes waits for the engine's answer, so
/// that a stopped build exits soon (twice this and [`IN_FLIGHT_RETRY_WAIT`]
/// at most) even when the engine does not answer; a removal it cannot
/// confirm is named in a warning.
const SIGNAL_REMOVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl EngineTempNames {
    /// Names for images in the engine `client` talks to. On SIGINT, SIGTERM
    /// or SIGHUP (each unless the process ignores it), the connection of a
    /// build on its way to the engine is closed first, so that an engine
    /// that stops a build when its client goes away stops it, then the names
    /// still held are removed, then the build's work folder `work`, and the
    /// build exits as a process the signal ended would (128 + the signal).
    fn new(client: UnixHttpClient, work: &Path) -> Self {
        let names: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let building: Arc<std::sync::Mutex<Building>> = Arc::default();
        let (on_signal_client, on_signal_names, on_signal_building, work) =
            (client.clone(), Arc::clone(&names), Arc::clone(&building), work.to_path_buf());
        let signals = StandaloneSignalCancel::arm_with(
            move |sig| {
                // Locked before the connection is closed, so that the build,
                // which then fails, cannot remove the names first.
                let mut held = on_signal_names.lock().unwrap_or_else(|e| e.into_inner());
                let in_flight = {
                    let mut b = on_signal_building.lock().unwrap_or_else(|e| e.into_inner());
                    b.conn.take().and_then(|conn| {
                        let _ = conn.shutdown(std::net::Shutdown::Both);
                        b.name.clone()
                    })
                };
                let warnings = remove_held_temp_names(
                    &on_signal_client,
                    &mut held,
                    None,
                    in_flight.as_deref(),
                    IN_FLIGHT_RETRY_WAIT,
                    SIGNAL_REMOVE_TIMEOUT,
                );
                let _ = fs::remove_dir_all(&work);
                // Written as it can be: after SIGHUP the terminal may be gone.
                for w in warnings {
                    let _ = writeln!(io::stderr(), "{w}");
                }
                std::process::exit(128 + sig);
            },
            &[libc::SIGINT, libc::SIGTERM, libc::SIGHUP],
            true,
        );
        EngineTempNames { client, names, building, _signals: signals }
    }

    /// Sends `body`, the build of the image named `name`, to the engine as
    /// [`post_kiri_build`] does, with its connection held for a signal to
    /// close while the build runs.
    fn post(&self, cli: &BuildCli, name: &str, body: &Value) -> io::Result<(u16, Value, Vec<String>)> {
        self.building.lock().unwrap_or_else(|e| e.into_inner()).name = Some(name.to_owned());
        let got = post_kiri_build(cli, &self.client, body, |conn| {
            let mut b = self.building.lock().unwrap_or_else(|e| e.into_inner());
            if SIGNAL_CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
                // A signal came first: the request never goes out.
                let _ = conn.shutdown(std::net::Shutdown::Both);
            } else {
                b.conn = conn.try_clone().ok();
            }
        });
        *self.building.lock().unwrap_or_else(|e| e.into_inner()) = Building::default();
        got
    }

    /// A new name for an image of `architecture`, removed with the others.
    fn add(&self, architecture: &str) -> String {
        let name = engine_temp_name(architecture);
        self.names.lock().unwrap_or_else(|e| e.into_inner()).push(name.clone());
        name
    }

    /// Removes `name` from the engine now, printing a warning if it stays.
    fn remove(&self, name: &str) {
        for w in remove_engine_temp_names(&self.client, &self.names, Some(name)) {
            eprintln!("{w}");
        }
    }
}

impl Drop for EngineTempNames {
    fn drop(&mut self) {
        for w in remove_engine_temp_names(&self.client, &self.names, None) {
            eprintln!("{w}");
        }
    }
}

/// Removes from the engine each name in `names` that `only` selects (all of
/// them when None), taking it off the list, so that each is removed once,
/// whichever of the build and a signal comes to it first: the list stays
/// locked until the engine has answered. Returns a warning for each name
/// the engine kept, naming it so that it can be removed by hand.
fn remove_engine_temp_names(client: &UnixHttpClient, names: &std::sync::Mutex<Vec<String>>, only: Option<&str>) -> Vec<String> {
    let mut held = names.lock().unwrap_or_else(|e| e.into_inner());
    remove_held_temp_names(client, &mut held, only, None, IN_FLIGHT_RETRY_WAIT, ENGINE_REMOVE_TIMEOUT)
}

/// As [`remove_engine_temp_names`], on the list `held`, already locked,
/// each removal given up after `timeout`. `in_flight` is the name of a
/// build that was on its way to the engine when a signal stopped it: the
/// engine may not have given that name yet, so when it does not have it,
/// it is asked once more after `wait`, and when it still does not, the
/// warning says that it may yet give it.
fn remove_held_temp_names(
    client: &UnixHttpClient,
    held: &mut Vec<String>,
    only: Option<&str>,
    in_flight: Option<&str>,
    wait: std::time::Duration,
    timeout: std::time::Duration,
) -> Vec<String> {
    let taken: Vec<String> = match only {
        Some(n) => held.iter().position(|x| x == n).map(|i| held.remove(i)).into_iter().collect(),
        None => std::mem::take(held),
    };
    let mut warnings = Vec::new();
    for n in taken {
        let mut answer = client.remove_image_name_within(&n, timeout);
        if answer == Ok(false) && in_flight == Some(n.as_str()) {
            std::thread::sleep(wait);
            answer = client.remove_image_name_within(&n, timeout);
            if answer == Ok(false) {
                warnings.push(format!(
                    "WARNING: the engine had not named the temporary image {n} when the build was stopped; if it still finishes that build, remove the image with: docker rmi {n}"
                ));
            }
        }
        if let Err(e) = answer {
            warnings.push(engine_temp_name_warning(&n, &e));
        }
    }
    warnings
}

/// The warning for a temporary name the engine kept: `why` says why.
fn engine_temp_name_warning(name: &str, why: &str) -> String {
    format!("WARNING: the temporary image {name} could not be removed from the engine ({why}); remove it with: docker rmi {name}")
}

/// What a registry holds under a name for a platform: the image ID (the
/// digest of its config), None when it holds no image of that name for the
/// platform, or, as an error, why it could not be asked.
type RegistryLookup<'a> = dyn Fn(&str, &Platform) -> Result<Option<Digest>, String> + 'a;

/// How long Forge waits for a registry's answer when it checks an image in
/// its own store against the registry ([`local_image_refusal`]).
const REGISTRY_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The image ID the registry holds under `name` for `platform`
/// ([`RegistryClient::image_config_digest`]), asked on a thread of its own
/// and given up after `timeout`.
fn registry_image_id(
    client: &RegistryClient,
    name: &str,
    platform: &Platform,
    timeout: std::time::Duration,
) -> Result<Option<Digest>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (client, name, platform) = (client.clone(), name.to_owned(), platform.clone());
    std::thread::Builder::new()
        .name("kiri-forge-check".into())
        .spawn(move || {
            let _ = tx.send(client.image_config_digest(&name, &platform).map_err(|e| e.to_string()));
        })
        .map_err(|e| format!("the lookup could not be started: {e}"))?;
    match rx.recv_timeout(timeout) {
        Ok(answer) => answer,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!("no answer within {} seconds", timeout.as_secs())),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err("the lookup ended without an answer".to_owned()),
    }
}

/// What the engine holds under a name: the image's id (the digest of its
/// config, `sha256:...`) and the platform it is held for, None when it holds
/// no image of that name, or, as an error, why it could not be asked.
type EngineLookup<'a> = dyn Fn(&str) -> Result<Option<kiri_forge::standalone::EngineImage>, String> + 'a;

/// How long Forge waits for the engine's answer when it asks which image
/// the engine holds under a name ([`local_image_refusal`]).
const ENGINE_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why a build must not be sent to Kiri, which looks each image its
/// Dockerfile names (`images`) up itself: one is in the `--oci-dir`
/// layout, which Kiri cannot read, or, unless `--pull`, in Forge's own
/// store (where a build by Forge finds it first) and not the same image as
/// the one Kiri would find. Kiri builds from the engine's image of a name
/// only when it is held for the platform being built; otherwise it pulls
/// the name from its registry. So, for a name in Forge's store, `engine`
/// says what the engine holds under it. Held for the platform: the same
/// image goes to Kiri, a different one is refused. Held for another
/// platform, or not held: the registry is asked (`registry`), for the
/// platform, and the build goes to Kiri only when it holds the same image.
/// No answer from the engine is refused.
/// An engine holds one platform under a name, and a pull replaces it. So
/// when the build wants a name for more than one platform, the engine's
/// copy may be gone by the time its platform is built: the same image in
/// the engine is then not enough, and the registry must hold it too. None
/// when the build may go to Kiri.
fn local_image_refusal(
    cli: &BuildCli,
    store: &LocalStore,
    images: &[(String, Platform)],
    engine: &EngineLookup<'_>,
    registry: &RegistryLookup<'_>,
) -> Option<String> {
    for (name, platform) in images {
        let shown = kiri_forge::convert::reference::parse_normalized_named(name).map_or_else(|_| name.clone(), |r| r.familiar());
        if let Some(dir) = &cli.oci_dir
            && StandaloneImageSource::oci_layout_holds(dir, name, platform)
        {
            let place = format!("the --oci-dir layout {}", dir.display());
            return Some(format!(
                "the Dockerfile builds from {shown}, which is in {place}, and a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read it there and would look {shown} up itself, so it could build from a different image; build without --ssh, or push {shown} to a registry and build from it there"
            ));
        }
        if cli.pull {
            continue;
        }
        let Some((local, _, _)) = store.resolve_local_image(name, platform) else {
            continue;
        };
        let on = if platform.variant.is_empty() {
            format!("{}/{}", platform.os, platform.architecture)
        } else {
            format!("{}/{}/{}", platform.os, platform.architecture, platform.variant)
        };
        let kiri = format!(
            "a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read Forge's store and would look {shown} up itself"
        );
        match engine(name) {
            Ok(Some(held)) if !held.is_for(&platform.os, &platform.architecture) => {}
            Ok(Some(held)) if held.id == local.config_digest.as_str() => {
                let platforms: std::collections::HashSet<_> =
                    images.iter().filter(|(n, _)| n == name).map(|(_, p)| (p.os.as_str(), p.architecture.as_str())).collect();
                if platforms.len() < 2 {
                    continue;
                }
            }
            Ok(Some(held)) => {
                let id = held.id;
                let short = id.strip_prefix("sha256:").unwrap_or(&id);
                return Some(format!(
                    "the Dockerfile builds from {shown}, and the engine holds an image under that name (ID {}) that differs from the one Forge's own image store holds for {on} (ID {}); {kiri}, finding the engine's first, so it would build from an image other than Forge's; remove the engine's copy (docker rmi {shown}) so that Kiri pulls {shown} from its registry, or put Forge's image in the engine (build {shown} again with --standalone --load)",
                    short.get(..12).unwrap_or(short),
                    &local.config_digest.hex()[..12],
                ));
            }
            Ok(None) => {}
            Err(e) => {
                return Some(format!(
                    "the Dockerfile builds from {shown}, which is in Forge's own image store, and Forge could not ask the engine whether it holds an image under that name ({e}); {kiri}, finding the engine's first if it holds one, so it could build from an image other than Forge's; build again once the engine answers"
                ));
            }
        }
        let refusal = match registry(name, platform) {
            Ok(Some(remote)) if remote == local.config_digest => continue,
            Ok(Some(remote)) => format!(
                "the Dockerfile builds from {shown}, and the image Forge's own image store holds under that name (ID {}) differs from the one its registry holds for {on} (ID {}); {kiri}, so it could build from an image other than Forge's; push Forge's image first (build {shown} again with --push), or pass --pull to build from the one Kiri looks up (the registry's, unless the engine holds an image of that name)",
                &local.config_digest.hex()[..12],
                &remote.hex()[..12],
            ),
            Ok(None) => format!(
                "the Dockerfile builds from {shown}, which is in Forge's own image store but not in its registry for {on}; {kiri}, so it could build from a different image or find none; push {shown} first (build it again with --push)"
            ),
            Err(e) => format!(
                "the Dockerfile builds from {shown}, which is in Forge's own image store, and Forge could not ask its registry whether it holds the same image ({e}); {kiri}, so it could build from a different image; push {shown} first (build it again with --push)"
            ),
        };
        return Some(refusal);
    }
    None
}

/// Builds each platform the build asks for in Kiri, with the SSH agent
/// forwarded as in [`run_engine_build`], under a name of Forge's own, then
/// takes each image out of the engine into `store` and removes the name,
/// so the rest of a standalone build (push, `--output`, the index of several
/// platforms, `--load`, `--iidfile`) runs on it as on its own images. No
/// later step needs the name: `--load` sends Forge's own copy. Any name
/// still held is removed on every way out, SIGINT, SIGTERM and SIGHUP
/// included. Refused, before anything is built, when an image the
/// Dockerfile names (`images`) is one Forge would find where Kiri would not
/// find the same image ([`local_image_refusal`], asking the engine, then
/// `registry`).
///
/// `None` when the engine is not Kiri 0.3.0 or newer (it answers 404 at
/// `/kiri/build/ssh` or `/kiri/build`) or cannot be reached: nothing was
/// built, and the build goes on standalone, as it did before.
#[allow(clippy::too_many_arguments)]
fn build_in_kiri(
    cli: &BuildCli,
    dockerfile_text: Option<&str>,
    sock: &Path,
    store: &LocalStore,
    work: &Path,
    tags: &[String],
    images: &[(String, Platform)],
    registry: &RegistryClient,
) -> Result<Option<BuiltImages>, i32> {
    let base = build_kiri_request_body(cli, dockerfile_text, true).map_err(|m| {
        eprintln!("ERROR: failed to build: {m}");
        1
    })?;
    let client = UnixHttpClient::new(sock.to_path_buf(), work.to_path_buf());
    let platforms: Vec<Option<conv_platform::Platform>> = if cli.platforms.is_empty() {
        vec![None]
    } else {
        cli.platforms.iter().cloned().map(Some).collect()
    };
    let multi_platform = platforms.len() > 1;
    let host = host_platform_for_standalone(true);
    let temp = EngineTempNames::new(client.clone(), work);
    let mut ids = Vec::with_capacity(platforms.len());
    let mut warnings: Vec<String> = Vec::new();
    for (idx, plat) in platforms.iter().enumerate() {
        let session = match client.try_open_ssh_session(&cli.ssh) {
            Ok(Some(token)) => token,
            Ok(None) if idx == 0 => return Ok(None),
            Ok(None) => {
                eprintln!("ERROR: failed to build: the engine stopped offering SSH agent sessions (POST /kiri/build/ssh answered HTTP 404) after the first platform was built");
                return Err(1);
            }
            Err(m) => {
                eprintln!("ERROR: failed to build: {m}");
                return Err(1);
            }
        };
        if idx == 0 {
            let in_engine = |name: &str| client.image_id(name, ENGINE_CHECK_TIMEOUT);
            let lookup = |name: &str, platform: &Platform| registry_image_id(registry, name, platform, REGISTRY_CHECK_TIMEOUT);
            if let Some(m) = local_image_refusal(cli, store, images, &in_engine, &lookup) {
                eprintln!("ERROR: failed to build: {m}");
                return Err(1);
            }
            if !cli.quiet
                && let Some(w) = kiri_ssh_flags_warning(cli)
            {
                eprintln!("{w}");
            }
        }
        let arch = plat.as_ref().map_or(host.architecture.as_str(), |p| p.architecture.as_str());
        // Held before the build starts, so the name is removed whatever
        // happens from here on.
        let name = temp.add(arch);
        let mut body = base.clone();
        body["tags"] = json!([name]);
        if let Some(p) = plat {
            body["platform"] = conv_platform::format_all(p).into();
        }
        body["ssh"] = json!({"session": session});
        let (status, answer, sent) = match temp.post(cli, &name, &body) {
            Ok(r) => r,
            // A signal closed the connection: it removes the names and ends
            // the build, and there is nothing more to say.
            Err(_) if SIGNAL_CANCELLED.load(std::sync::atomic::Ordering::SeqCst) => return Err(130),
            Err(e)
                if idx == 0
                    && matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(e) => {
                eprintln!("ERROR: cannot connect to {}: {e}", sock.display());
                return Err(1);
            }
        };
        if status == 404 && idx == 0 {
            return Ok(None);
        }
        for w in sent {
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        if answer["aux"]["ID"].as_str().is_none() {
            return Err(kiri_build_failure(status, &answer));
        }
        let names = if multi_platform { Vec::new() } else { tags.to_vec() };
        match client.import_engine_image(&name, store, &names) {
            Ok(id) => ids.push(id),
            Err(e) => {
                eprintln!("ERROR: failed to build: the image Kiri built could not be taken out of the engine: {e}");
                return Err(1);
            }
        }
        // In Forge's store now: the engine's copy is not needed.
        temp.remove(&name);
    }
    if !cli.quiet {
        eprint!("{}", build::warnings_summary(&warnings));
    }
    Ok(Some(BuiltImages {
        annotations: vec![BTreeMap::new(); ids.len()],
        ids,
        platforms,
        tags: tags.to_vec(),
        cache: None,
        mounts: None,
    }))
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

/// `kiri_export` is set when the build is sent to Kiri first
/// ([`Route::KiriThenExport`], [`build_in_kiri`]); when the engine is not
/// Kiri, or none answers, the build runs here.
fn run_standalone_build(
    cli: &BuildCli,
    dockerfile_text: Option<String>,
    load_into_socket: Option<PathBuf>,
    kiri_export: Option<KiriExport>,
    local_steps_only: bool,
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
    // A push alone needs no layer's bytes; a local output reads them all, so
    // those are pulled up front, together.
    let local_output = cli.load
        || cli.oci_dir.is_some()
        || matches!(cli.output, OutputSpec::OciTar(_) | OutputSpec::DockerTar(_) | OutputSpec::LocalDir(_));
    store.set_lazy_layers(cli.push && !local_output);
    // Only an upload needs a base blob again, byte for byte.
    store.set_keep_originals(
        cli.push || cli.cache_to.iter().any(|c| matches!(c, CacheExportSpec::Registry { .. } | CacheExportSpec::Gha { .. })),
    );
    let cache = match StepCache::open(&state_paths.steps) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: failed to open step cache: {e}");
            return Err(1);
        }
    };

    let mut reg_cfg = RegistryConfig::from_env();
    if cli.strict_tls {
        reg_cfg.strict_tls = true;
    }
    for h in &cli.insecure_registries {
        reg_cfg.add_insecure_host(h);
    }
    for (host, ca_path) in &cli.registry_cas {
        if let Err(e) = reg_cfg.add_host_ca_pem_file(host, ca_path) {
            eprintln!("ERROR: failed to load --registry-ca for {host}: {e}");
            return Err(1);
        }
    }
    if cli.output_insecure {
        scope_output_insecure_hosts(&mut reg_cfg, &cli.push_targets, &cli.tags);
    }
    let reg_client = RegistryClient::new(reg_cfg);
    if let Some(KiriExport { sock: Some(sock), images }) = &kiri_export {
        // As in a build by Forge, SIGINT and SIGTERM stop neither the push
        // nor the load, so the work folder is removed when they end. While
        // the images are built in Kiri, the guard of their temporary names
        // acts on them instead; dropped, it puts this one back.
        let _signals = StandaloneSignalCancel::arm_with(|_| {}, &[libc::SIGINT, libc::SIGTERM], true);
        match build_in_kiri(cli, dockerfile_text.as_deref(), sock, &store, &work, &normalized_tags, images, &reg_client) {
            Ok(Some(built)) => {
                return finish_standalone_build(cli, store, reg_client, work, built, cli.load.then(|| sock.clone()));
            }
            Ok(None) => {}
            Err(code) => return Err(code),
        }
    }
    for spec in &cli.cache_to {
        if let CacheExportSpec::Gha { options, ignore_error, .. } = spec
            && let Err(e) = options.resolve()
        {
            if *ignore_error {
                if !cli.quiet { eprintln!("WARNING: GitHub cache export unavailable: {e}"); }
            } else {
                eprintln!("ERROR: GitHub cache export unavailable: {e}");
                return Err(1);
            }
        }
    }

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

    let daemon_client = if let Some(sock) = &load_into_socket {
        Some(UnixHttpClient::new(sock.clone(), work.clone()))
    } else if !cli.standalone {
        discover_engine_socket_or_wake()
            .map(|s| UnixHttpClient::new(s, work.clone()))
            .filter(UnixHttpClient::ping)
    } else {
        None
    };
    let mount_cache_engine = cfg!(not(target_os = "linux")) || daemon_client.is_some() && !local_steps_only;

    // Import external caches (`--cache-from`) before solving any build steps.
    let mut pending_remote_layers = HashMap::new();
    for spec in &cli.cache_from {
        match spec {
            CacheImportSpec::Gha { options, ignore_error } => {
                let result = options.resolve().and_then(|backend| Arc::new(backend).import(
                    &store, &cache, &mut pending_remote_layers, &state_paths.mounts_cache, &work, mount_cache_engine,
                ));
                if let Err(e) = result {
                    if *ignore_error {
                        if !cli.quiet { eprintln!("WARNING: failed to import GitHub cache: {e}"); }
                    } else {
                        eprintln!("ERROR: failed to import GitHub cache: {e}");
                        return Err(1);
                    }
                }
            }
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
    // RUN steps go to a container engine when one is in use (and not forced
    // local by `local_steps_only`), and always without Linux namespaces. The
    // engine is given no agent, so a step asking for one is refused before
    // anything runs.
    let ssh_in_engine = !ssh_sockets.is_empty()
        && ((daemon_client.is_some() && !local_steps_only) || cfg!(not(target_os = "linux")));

    let host = host_platform_for_standalone(daemon_client.is_some());
    let images = StandaloneImageSource::with_registry(
        cli.oci_dir.clone(),
        daemon_client.clone(),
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
                let read_bounded = |target: &Path| -> io::Result<Vec<u8>> {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    // Standalone runs as the user, so `/dev/stdin` or `/dev/fd/N`
                    // redirected from a regular file must still work; open non-blocking
                    // with a regular-file check and cap reads at `MAX_DOCKERFILE + 1`.
                    let f = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                        .open(target)?;
                    if !f.metadata()?.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "not a regular file",
                        ));
                    }
                    let mut b = Vec::new();
                    io::Read::read_to_end(
                        &mut io::Read::take(f, (kiri_forge::build::MAX_DOCKERFILE as u64) + 1),
                        &mut b,
                    )?;
                    if b.len() > kiri_forge::build::MAX_DOCKERFILE {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "dockerfile exceeds maximum allowed size of {} bytes",
                                kiri_forge::build::MAX_DOCKERFILE
                            ),
                        ));
                    }
                    Ok(b)
                };
                match read_bounded(&p) {
                    Ok(b) => (b, name),
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound
                            && p.file_name().is_some_and(|n| n == "Dockerfile") =>
                    {
                        match read_bounded(&p.with_file_name("dockerfile")) {
                            Ok(b) => (b, "dockerfile".to_owned()),
                            Err(e2) if e2.kind() == io::ErrorKind::NotFound => {
                                eprintln!(
                                    "ERROR: failed to build: failed to read dockerfile: open {rel_or_abs}: no such file or directory"
                                );
                                return Err(1);
                            }
                            Err(e2) => {
                                eprintln!(
                                    "ERROR: failed to build: failed to read dockerfile: open {rel_or_abs}: {e2}"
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

    let step_daemon = if local_steps_only { None } else { daemon_client.clone() };
    let runner = StandaloneStepRunner::new(
        work.join("steps"),
        Arc::clone(&store),
        step_daemon,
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
    let mut cache_mount_ids = BTreeSet::new();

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
            collect_traces: has_cache_to,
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
                    let why = NotInKiri::of(
                        cli.standalone,
                        kiri_export.is_some(),
                        daemon_client.is_some(),
                        forge_only(cli),
                        Unseen::of(cli, &dockerfile_bytes),
                    );
                    eprintln!("ERROR: failed to build: {}", ssh_in_engine_refusal(std::env::consts::OS, why));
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
        cache_mount_ids.extend(built.cache_mount_ids);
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

    let built = BuiltImages {
        ids: built_ids,
        annotations: per_platform_annotations,
        platforms: target_platforms,
        tags: normalized_tags,
        cache: Some(combined_cache),
        mounts: Some((state_paths.mounts_cache, mount_cache_engine, cache_mount_ids.into_iter().collect())),
    };
    finish_standalone_build(cli, store, reg_client, work, built, load_into_socket)
}

/// What a build's steps made, per platform, for what comes after them:
/// writing the output, pushing, exporting the cache and loading.
struct BuiltImages {
    ids: Vec<Digest>,
    annotations: Vec<BTreeMap<String, String>>,
    platforms: Vec<Option<conv_platform::Platform>>,
    /// The tags in full (`docker.io/library/app:latest`).
    tags: Vec<String>,
    /// What `--cache-to` exports; `None` skips `--cache-to`.
    cache: Option<CacheBuildData>,
    mounts: Option<(PathBuf, bool, Vec<String>)>,
}

fn finish_standalone_build(
    cli: &BuildCli,
    store: Arc<LocalStore>,
    reg_client: RegistryClient,
    work: PathBuf,
    built: BuiltImages,
    load_into_socket: Option<PathBuf>,
) -> Result<(), i32> {
    let BuiltImages {
        ids: built_ids,
        annotations: per_platform_annotations,
        platforms: target_platforms,
        tags: normalized_tags,
        cache,
        mounts,
    } = built;
    let multi_platform = built_ids.len() > 1;
    let cache_to = if cache.is_some() { &cli.cache_to[..] } else { &[] };
    let combined_cache = cache.unwrap_or_default();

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
    let mut pushed_digest: Option<Digest> = None;
    let mut pushed_refs: Vec<String> = Vec::new();
    if cli.push {
        for r in cli.push_targets.iter().chain(cli.tags.iter()) {
            if !pushed_refs.contains(r) {
                pushed_refs.push(r.clone());
            }
        }
        if let Some(backend) = registry_image_backend(&reg_client) {
            match backend.push_images(
                &store,
                &built_ids,
                &pushed_refs,
                &per_platform_annotations,
            ) {
                Ok(d) => {
                    if !cli.quiet {
                        for r in &pushed_refs {
                            eprintln!("pushed {r} ({d})");
                        }
                    }
                    pushed_digest = Some(d);
                }
                Err(e) => {
                    eprintln!("ERROR: failed to push image: {e}");
                    return Err(1);
                }
            }
        } else if multi_platform {
            eprintln!(
                "ERROR: failed to push {}: multi-platform registry backend is not configured",
                pushed_refs.join(", ")
            );
            return Err(1);
        } else {
            for target_ref in &pushed_refs {
                match reg_client.push_image(&store, &built_ids[0], target_ref) {
                    Ok(pushed) => {
                        if !cli.quiet {
                            eprintln!("pushed {} ({})", pushed.reference, pushed.manifest_digest);
                        }
                        pushed_digest = Some(pushed.manifest_digest);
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
    for spec in cache_to {
        match spec {
            CacheExportSpec::Gha { options, mode, ignore_error } => {
                let result = options.resolve().and_then(|backend| {
                    let (root, engine, ids) = mounts.as_ref().ok_or_else(|| kiri_forge::ports::Error::Refused("mount cache state is unavailable".into()))?;
                    backend.export(*mode, &combined_cache, &store, (root, &work), ids, *engine)
                });
                if let Err(e) = result {
                    if *ignore_error {
                        if !cli.quiet { eprintln!("WARNING: failed to export GitHub cache: {e}"); }
                    } else {
                        eprintln!("ERROR: failed to export GitHub cache: {e}");
                        return Err(1);
                    }
                }
            }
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
            discover_engine_socket_or_wake()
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
    if let Some(f) = &cli.metadata_file {
        let mut meta = Map::new();
        if !multi_platform {
            meta.insert(
                "containerimage.config.digest".into(),
                Value::String(final_id.as_str().to_owned()),
            );
        }
        if let Some(ref d) = pushed_digest {
            meta.insert(
                "containerimage.digest".into(),
                Value::String(d.as_str().to_owned()),
            );
        } else if multi_platform {
            meta.insert(
                "containerimage.digest".into(),
                Value::String(final_id.as_str().to_owned()),
            );
        }
        let image_names: &[String] = if !pushed_refs.is_empty() {
            &pushed_refs
        } else {
            &cli.tags
        };
        if !image_names.is_empty() {
            meta.insert("image.name".into(), Value::String(image_names.join(",")));
        }
        let payload = serde_json::to_vec_pretty(&Value::Object(meta)).unwrap_or_default();
        if let Err(e) = fs::write(f, payload) {
            eprintln!("ERROR: failed to write metadata-file {}: {e}", f.display());
            return Err(1);
        }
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
/// The last signal [`on_build_signal`] caught.
static SIGNAL_NUMBER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn on_build_signal(sig: libc::c_int) {
    SIGNAL_NUMBER.store(sig, std::sync::atomic::Ordering::SeqCst);
    SIGNAL_CANCELLED.store(true, std::sync::atomic::Ordering::SeqCst);
}

struct StandaloneSignalCancel {
    done: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Each signal this caught with its disposition from before, put back
    /// when this is dropped; empty when nothing is put back.
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl StandaloneSignalCancel {
    fn arm(cancel: kiri_forge::ports::Cancel) -> Self {
        Self::arm_with(move |_| cancel.cancel(), &[libc::SIGINT, libc::SIGTERM], false)
    }

    /// Catches `signals` until dropped, and runs `on_signal` with the
    /// signal, once, on a thread of its own, when one comes. Without
    /// `put_back`, as a build by Forge has always done: a signal that came
    /// before is forgotten, and each signal stays caught, with nothing done
    /// about it, after this is dropped. With `put_back`, a signal the
    /// process ignores stays ignored, one that came while another of these
    /// was armed is acted on at once, and each signal's disposition from
    /// before is put back when this is dropped.
    fn arm_with(on_signal: impl FnOnce(libc::c_int) + Send + 'static, signals: &[libc::c_int], put_back: bool) -> Self {
        if !put_back {
            SIGNAL_CANCELLED.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        let mut previous = Vec::new();
        for &sig in signals {
            if put_back {
                // SAFETY: an all-zero `sigaction` is a valid value, and a
                // null new action only reads the disposition of `sig`.
                let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
                if unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) } != 0 || old.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                previous.push((sig, old));
            }
            // SAFETY: `on_build_signal` only performs lock-free atomic stores.
            unsafe {
                libc::signal(sig, on_build_signal as *const () as libc::sighandler_t);
            }
        }
        let done = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let done_bg = Arc::clone(&done);
        let thread = std::thread::Builder::new()
            .name("kiri-forge-sig".into())
            .spawn(move || {
                let mut g = done_bg.0.lock().unwrap_or_else(|e| e.into_inner());
                while !*g {
                    if SIGNAL_CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
                        drop(g);
                        on_signal(SIGNAL_NUMBER.load(std::sync::atomic::Ordering::SeqCst));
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
        StandaloneSignalCancel { done, thread, previous }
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
        for (sig, old) in &self.previous {
            // SAFETY: puts back the disposition `sig` had when this was armed.
            unsafe {
                libc::sigaction(*sig, old, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_in_engine_refusal_gives_each_system_its_own_advice() {
        use NotInKiri::*;
        // An explicit --standalone on macOS: building without it is the way.
        assert_eq!(
            ssh_in_engine_refusal("macos", Standalone),
            "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS; with Kiri running, build without --standalone and Kiri forwards the agent"
        );
        // Without --standalone, the sentence must not tell the user to drop
        // a flag they did not give. A 404 at /kiri/build/ssh means older
        // than Kiri 0.3.0, not "not Kiri".
        let old = ssh_in_engine_refusal("macos", OldEngine);
        assert_eq!(
            old,
            "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and the engine in use is not Kiri 0.3.0 or newer; with Kiri 0.3.0 or newer as the engine, Kiri forwards the agent"
        );
        let no_engine = ssh_in_engine_refusal("macos", NoEngine);
        assert_eq!(
            no_engine,
            "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and no engine is running; start Kiri and build again, and Kiri forwards the agent"
        );
        // Each reason Forge could not tell before the build has its own way
        // out: a remote context, whose Dockerfile Forge does not read first
        // and which Kiri does not take from git, is cloned; a step that
        // comes from a base image is built with --load alone, then pushed or
        // saved from the engine.
        let remote = ssh_in_engine_refusal("macos", Undecided(Unseen::RemoteContext));
        assert_eq!(
            remote,
            "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and Forge could not tell before the build that a RUN step mounts the agent, so the build was not sent to Kiri; clone or download the remote context and build from the local folder, where Forge reads the Dockerfile before the build"
        );
        let onbuild = ssh_in_engine_refusal("macos", Undecided(Unseen::BaseImage));
        assert_eq!(
            onbuild,
            "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and the step that mounts the agent comes from a base image (ONBUILD), not from the Dockerfile, so Forge could not tell before the build and did not send the build to Kiri; build with --load alone, so that Kiri builds the image with the agent, then push it with docker push or save it with docker save"
        );
        let unplanned = ssh_in_engine_refusal("macos", Undecided(Unseen::NotPlanned));
        assert_eq!(
            unplanned,
            "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine on macOS, and Forge could not tell from the Dockerfile before the build that a RUN step mounts the agent, so the build was not sent to Kiri; build with --load alone, so that Kiri builds the image with the agent, then push it with docker push or save it with docker save"
        );
        for m in [&old, &no_engine, &remote, &onbuild, &unplanned] {
            assert!(!m.contains("--standalone") && !m.contains("not Kiri;"), "{m}");
        }
        // Linux and other systems are as they were, whatever the reason.
        let undecided = Undecided(Unseen::NotPlanned);
        for why in [Standalone, NoEngine, OldEngine, undecided] {
            assert_eq!(
                ssh_in_engine_refusal("linux", why),
                "SSH agent forwarding (--ssh) is not available when RUN steps run as containers in a Docker engine; build with --standalone and Forge's own sandbox forwards the agent"
            );
            assert_eq!(
                ssh_in_engine_refusal("freebsd", why),
                "SSH agent forwarding (--ssh) is not available when RUN steps go to a container engine"
            );
        }
        // (standalone, sent to Kiri, engine answers, forge_only) -> reason
        let table = [
            ((true, false, true, true), Standalone),
            ((true, true, true, true), Standalone),
            ((false, true, true, true), OldEngine),
            ((false, true, false, true), NoEngine),
            ((false, false, true, true), undecided),
            ((false, false, false, true), undecided),
            // --load alone with no engine: built here because none answered.
            ((false, false, false, false), NoEngine),
        ];
        for ((standalone, kiri, engine, forge_only), want) in table {
            let got = NotInKiri::of(standalone, kiri, engine, forge_only, Unseen::NotPlanned);
            assert_eq!(got, want, "{standalone} {kiri} {engine} {forge_only}");
        }
    }

    #[test]
    fn unseen_tells_a_remote_context_and_a_base_image_step_apart() {
        let s = Scratch::new("unseen");
        let ctx = s.0.join("ctx").display().to_string();
        let local = cli_of(&["--push", "-t", "r.example/a:1", &ctx]);
        // The Dockerfile's own steps mount no agent: one came from a base
        // image's ONBUILD.
        assert_eq!(Unseen::of(&local, b"FROM alpine:3\nRUN true\n"), Unseen::BaseImage);
        assert_eq!(Unseen::of(&local, b"FROM alpine:3 AS k\nRUN --mount=type=ssh true\nFROM alpine:3\n"), Unseen::BaseImage, "not reached");
        // A Dockerfile that cannot be planned before the build.
        assert_eq!(Unseen::of(&local, b"FROM\n"), Unseen::NotPlanned);
        // A remote context, whatever its Dockerfile.
        for remote in ["https://example.com/ctx.tar", "git@example.com:x/y.git", "https://example.com/x/y.git#main"] {
            let cli = cli_of(&["--push", "-t", "r.example/a:1", remote]);
            assert_eq!(Unseen::of(&cli, b"FROM alpine:3\nRUN true\n"), Unseen::RemoteContext, "{remote}");
        }
    }

    /// A build's options as parsed from `args` (the context last).
    fn cli_of(args: &[&str]) -> BuildCli {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        parse_build_cli(&args).unwrap().unwrap()
    }

    #[test]
    fn choose_route_sends_a_build_to_kiri_only_when_a_reached_run_mounts_the_agent() {
        let s = Scratch::new("route");
        let agent = s.0.join("agent.sock");
        let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
        let ctx = s.0.join("ctx");
        let ssh = format!("default={}", agent.display());
        let route = |dockerfile: &str, extra: &[&str], linux: bool| {
            fs::write(ctx.join("Dockerfile"), dockerfile).unwrap();
            let mut args = vec!["--ssh", ssh.as_str(), "--push", "-t", "reg.example/app:1"];
            args.extend_from_slice(extra);
            let ctx = ctx.display().to_string();
            args.push(&ctx);
            let (r, plan) = choose_route(&cli_of(&args), None, linux);
            (r, plan.map(|p| p.images))
        };
        use Route::*;

        // --ssh given, but no RUN mounts the agent: built by Forge, as before.
        assert_eq!(route("FROM alpine:3\nRUN true\n", &[], false).0, Standalone);
        assert_eq!(route("FROM alpine:3\nRUN --mount=type=secret,id=x true\n", &[], false).0, Standalone);
        // A reached RUN mounts it: Kiri, with the images the build names.
        let (r, images) = route("FROM alpine:3\nRUN --mount=type=ssh true\n", &[], false);
        assert_eq!(r, KiriThenExport);
        let names: Vec<String> = images.unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["docker.io/library/alpine:3"]);
        // Only stages the build reaches count, for its --target.
        let staged = "FROM alpine:3 AS keys\nRUN --mount=type=ssh true\nFROM busybox AS app\nRUN true\n";
        assert_eq!(route(staged, &[], false).0, Standalone, "the ssh stage is not reached");
        assert_eq!(route(staged, &["--target", "keys"], false).0, KiriThenExport);
        let copied = "FROM alpine:3 AS keys\nRUN --mount=type=ssh true > /k\nFROM busybox\nCOPY --from=keys /k /k\n";
        let (r, images) = route(copied, &[], false);
        assert_eq!(r, KiriThenExport, "reached through COPY --from");
        let names: Vec<String> = images.unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["docker.io/library/busybox:latest", "docker.io/library/alpine:3"]);
        // Through build args, on each platform asked for.
        let arg = "ARG STAGE=plain\nFROM alpine:3 AS plain\nRUN true\nFROM alpine:3 AS keys\nRUN --mount=type=ssh true\nFROM ${STAGE}\n";
        assert_eq!(route(arg, &[], false).0, Standalone);
        assert_eq!(route(arg, &["--build-arg", "STAGE=keys"], false).0, KiriThenExport);
        let by_arch = "FROM alpine:3 AS amd64\nRUN true\nFROM alpine:3 AS arm64\nRUN --mount=type=ssh true\nFROM ${TARGETARCH}\n";
        assert_eq!(route(by_arch, &["--platform", "linux/amd64"], false).0, Standalone);
        let (r, images) = route(by_arch, &["--platform", "linux/amd64,linux/arm64"], false);
        assert_eq!(r, KiriThenExport);
        let archs: Vec<String> = images.unwrap().into_iter().map(|(_, p)| p.architecture).collect();
        assert_eq!(archs, ["amd64", "arm64"], "each image is looked up for its own platform");
        // Cannot be told before the build: built by Forge, as before.
        assert_eq!(route("FROM alpine:3\nRUN --mount=type=ssh true\nFROM\n", &[], false).0, Standalone, "a Dockerfile that does not plan");
        fs::remove_file(ctx.join("Dockerfile")).unwrap();
        let (r, _) = choose_route(&cli_of(&["--ssh", &ssh, "--push", "-t", "reg.example/app:1", ctx.to_str().unwrap()]), None, false);
        assert_eq!(r, Standalone, "no Dockerfile to read");
        let (r, _) = choose_route(&cli_of(&["--ssh", &ssh, "--push", "-t", "reg.example/app:1", "https://example.com/ctx.tar"]), None, false);
        assert_eq!(r, Standalone, "a remote context");
        // The text given with -f - is what is read.
        let cli = cli_of(&["--ssh", &ssh, "--push", "-t", "reg.example/app:1", ctx.to_str().unwrap()]);
        assert_eq!(choose_route(&cli, Some("FROM alpine:3\nRUN --mount=type=ssh true\n"), false).0, KiriThenExport);

        // Linux, --standalone, no --ssh, and --ssh with --load alone keep
        // their routes, whatever the Dockerfile.
        let mounts = "FROM alpine:3\nRUN --mount=type=ssh true\n";
        assert_eq!(route(mounts, &[], true).0, Standalone);
        assert_eq!(route(mounts, &["--standalone"], false).0, Standalone);
        fs::write(ctx.join("Dockerfile"), mounts).unwrap();
        let (r, plan) = choose_route(&cli_of(&["--push", "-t", "reg.example/app:1", ctx.to_str().unwrap()]), None, false);
        assert_eq!((r, plan.is_none()), (Standalone, true));
        let (r, plan) = choose_route(&cli_of(&["--ssh", &ssh, "--load", ctx.to_str().unwrap()]), None, false);
        assert_eq!((r, plan.is_none()), (Engine, true));
    }

    #[test]
    fn kiri_ssh_flags_warning_names_each_flag_kiri_is_not_given() {
        let s = Scratch::new("flags");
        let ctx = s.0.join("ctx").display().to_string();
        assert_eq!(kiri_ssh_flags_warning(&cli_of(&["--push", "-t", "r.example/a:1", "--progress", "plain", &ctx])), None);
        let cache = format!("type=local,src={}", s.0.join("cache").display());
        let w = kiri_ssh_flags_warning(&cli_of(&[
            "--push", "-t", "r.example/a:1", "--cache-from", &cache, "--pull", "--insecure-registry", "r.example", "--progress", "tty", &ctx,
        ]));
        assert_eq!(
            w.as_deref(),
            Some("WARNING: a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which is not given these flags, so it is built without them: --cache-from, --pull, --insecure-registry (for base images; the push still uses it), --progress tty")
        );
        let w = kiri_ssh_flags_warning(&cli_of(&["-o", "type=oci,dest=/dev/null", "--insecure-registry", "r.example", &ctx]));
        assert!(w.unwrap().ends_with("so it is built without them: --insecure-registry"));
    }

    #[test]
    fn build_route_sends_ssh_builds_forge_must_finish_through_kiri_off_linux() {
        use Route::*;
        // (standalone, forge_only, ssh, linux) -> route
        let table = [
            ((false, false, false, false), Engine),
            ((false, false, true, false), Engine),
            ((false, false, false, true), Engine),
            ((false, false, true, true), Engine),
            ((false, true, false, false), Standalone),
            ((false, true, true, false), KiriThenExport),
            ((false, true, false, true), Standalone),
            // Linux: Forge's own sandbox forwards the agent; unchanged.
            ((false, true, true, true), Standalone),
            // An explicit --standalone always stays standalone.
            ((true, false, false, false), Standalone),
            ((true, false, true, false), Standalone),
            ((true, true, true, false), Standalone),
            ((true, true, true, true), Standalone),
            ((true, false, true, true), Standalone),
        ];
        for ((standalone, forge_only, ssh, linux), want) in table {
            assert_eq!(
                build_route(standalone, forge_only, ssh, linux),
                want,
                "standalone={standalone} forge_only={forge_only} ssh={ssh} linux={linux}"
            );
        }
    }

    /// One request the mock engine was sent.
    #[derive(Debug, Clone)]
    struct Seen {
        method: String,
        path: String,
        body: Vec<u8>,
    }

    /// A stand-in for an engine on a Unix socket: records each request,
    /// then answers it with `answer(method, path, body)`.
    fn mock_engine(
        sock: &Path,
        answer: impl Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + 'static,
    ) -> Arc<std::sync::Mutex<Vec<Seen>>> {
        use std::io::{BufRead as _, BufReader};
        let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen);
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

    /// A one-layer image for `arch` as the engine saves it
    /// (`GET /images/{name}/get`): the archive and the image's config.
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
        file(&mut layer, "built.txt", format!("built for {arch}").as_bytes());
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

    /// The engine name in a request path (`/images/<name>/get`, with `:`
    /// sent as `%3A`).
    fn image_name_in(path: &str) -> String {
        let rest = path.strip_prefix("/images/").unwrap_or_default();
        let name = rest.split(['/', '?']).next().unwrap_or_default();
        name.replace("%3A", ":")
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            // Short: a Unix socket path has a small limit on macOS.
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = PathBuf::from(format!("/tmp/kfg-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(p.join("ctx")).unwrap();
            fs::write(p.join("ctx/Dockerfile"), "FROM scratch\nRUN --mount=type=ssh true\n").unwrap();
            fs::create_dir_all(p.join("work")).unwrap();
            Scratch(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A Kiri stand-in: offers SSH sessions, builds what `/kiri/build` asks
    /// for under the name it is given, and saves it on `GET .../get`, except
    /// for `fail_arch`, whose save fails.
    fn mock_kiri(sock: &Path, fail_arch: Option<&'static str>) -> Arc<std::sync::Mutex<Vec<Seen>>> {
        let built = Arc::new(std::sync::Mutex::new(BTreeMap::<String, String>::new()));
        mock_engine(sock, move |method, path, body| match (method, path) {
            ("POST", "/kiri/build/ssh") => (200, br#"{"session":"ssh-session-1"}"#.to_vec()),
            ("POST", "/kiri/build") => {
                let v: Value = serde_json::from_slice(body).unwrap();
                let name = v["tags"][0].as_str().unwrap().to_owned();
                let arch = v["platform"].as_str().unwrap_or("linux/arm64").split('/').nth(1).unwrap().to_owned();
                let (_, config) = engine_archive(&arch);
                built.lock().unwrap().insert(name, arch);
                let lines = format!(
                    "{}\n{}\n",
                    json!({"stream": "#1 [1/1] RUN --mount=type=ssh true\n"}),
                    json!({"aux": {"ID": Digest::of(&config).as_str()}})
                );
                (200, lines.into_bytes())
            }
            ("GET", p) if p.starts_with("/images/") => {
                let Some(arch) = built.lock().unwrap().get(&image_name_in(p)).cloned() else {
                    return (404, br#"{"message":"No such image"}"#.to_vec());
                };
                if p.ends_with("/json") {
                    (200, b"{}".to_vec())
                } else if Some(arch.as_str()) == fail_arch {
                    (500, br#"{"message":"save failed"}"#.to_vec())
                } else {
                    (200, engine_archive(&arch).0)
                }
            }
            ("DELETE", p) if p.starts_with("/images/") => (200, b"[]".to_vec()),
            _ => (404, br#"{"message":"page not found"}"#.to_vec()),
        })
    }

    fn kiri_build_cli(s: &Scratch, agent: &Path, extra: &[&str]) -> BuildCli {
        let mut args: Vec<String> = vec!["--ssh".into(), format!("default={}", agent.display()), "-q".into()];
        args.extend(extra.iter().map(|a| (*a).to_owned()));
        args.push(s.0.join("ctx").display().to_string());
        parse_build_cli(&args).unwrap().unwrap()
    }

    #[test]
    fn build_in_kiri_builds_each_platform_in_kiri_and_removes_each_temporary_name_once_it_is_in_the_store() {
        let s = Scratch::new("kx-ok");
        let agent = s.0.join("agent.sock");
        let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
        let sock = s.0.join("kiri.sock");
        let seen = mock_kiri(&sock, None);
        let cli = kiri_build_cli(&s, &agent, &["--platform", "linux/amd64,linux/arm64", "-o", "type=oci,dest=/dev/null", "-t", "app:1"]);
        let store = LocalStore::open(&s.0.join("store")).unwrap();
        let tags = vec!["docker.io/library/app:1".to_owned()];

        let built = build_in_kiri(&cli, None, &sock, &store, &s.0.join("work"), &tags, &[], &no_registry()).unwrap().expect("the engine is Kiri");

        // One SSH session and one build per platform, each build under its
        // own temporary name, with its platform and its session.
        let requests = seen.lock().unwrap().clone();
        let builds: Vec<Value> = requests
            .iter()
            .filter(|r| r.method == "POST" && r.path == "/kiri/build")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(builds.len(), 2);
        let names: Vec<String> = builds.iter().map(|b| b["tags"][0].as_str().unwrap().to_owned()).collect();
        for (b, want_platform) in builds.iter().zip(["linux/amd64", "linux/arm64"]) {
            assert_eq!(b["platform"], want_platform);
            assert_eq!(b["ssh"]["session"], "ssh-session-1");
            assert_eq!(b["tags"].as_array().unwrap().len(), 1);
            assert_eq!(b["builder"], "forge");
        }
        assert!(names[0].starts_with("kiri-forge-export-amd64-") && names[0].ends_with(":tmp"), "{names:?}");
        assert!(names[1].starts_with("kiri-forge-export-arm64-") && names[1].ends_with(":tmp"), "{names:?}");
        assert!(!builds.iter().any(|b| b["tags"].to_string().contains("app")), "the user's tag must not be given to Kiri here");

        // Each name is removed as soon as its image is out of the engine,
        // before the next platform is built; nothing else is removed.
        let lines: Vec<String> = requests.iter().map(|r| format!("{} {}", r.method, r.path)).collect();
        let mut want = Vec::new();
        for n in &names {
            let e = n.replace(':', "%3A");
            want.extend([
                "POST /kiri/build/ssh".to_owned(),
                "POST /kiri/build".to_owned(),
                format!("GET /images/{e}/get"),
                format!("DELETE /images/{e}?noprune=1"),
            ]);
        }
        assert_eq!(lines, want);

        // Each image is in Forge's store, as the engine had it; untagged,
        // since several platforms are tagged on their index.
        let want_ids: Vec<Digest> = ["amd64", "arm64"].iter().map(|a| Digest::of(&engine_archive(a).1)).collect();
        assert_eq!(built.ids, want_ids);
        assert_eq!(built.tags, tags);
        assert!(built.cache.is_none(), "--cache-to has nothing to export");
        assert_eq!(built.annotations.len(), 2);
        for id in &built.ids {
            let rec = store.recorded_image(id).expect("recorded in the store");
            assert!(rec.names.is_empty());
            assert!(store.layer_file(&rec.layers[0]).is_some());
        }
    }

    #[test]
    fn build_in_kiri_removes_its_temporary_names_when_it_fails() {
        let s = Scratch::new("kx-fail");
        let agent = s.0.join("agent.sock");
        let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
        let sock = s.0.join("kiri.sock");
        // The second platform's image cannot be taken out of the engine.
        let seen = mock_kiri(&sock, Some("arm64"));
        let cli = kiri_build_cli(&s, &agent, &["--platform", "linux/amd64,linux/arm64", "--push", "-t", "reg.example/app:1"]);
        let store = LocalStore::open(&s.0.join("store")).unwrap();

        let got = build_in_kiri(&cli, None, &sock, &store, &s.0.join("work"), &[], &[], &no_registry());
        assert!(matches!(got, Err(1)), "{:?}", got.as_ref().map(|o| o.is_some()));

        let requests = seen.lock().unwrap().clone();
        let built: Vec<String> = requests
            .iter()
            .filter(|r| r.path == "/kiri/build")
            .map(|r| serde_json::from_slice::<Value>(&r.body).unwrap()["tags"][0].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(built.len(), 2);
        let deleted: Vec<String> = requests.iter().filter(|r| r.method == "DELETE").map(|r| image_name_in(&r.path)).collect();
        assert_eq!(deleted, built, "every temporary name, and only those, must be removed, once");
    }

    #[test]
    fn build_in_kiri_leaves_an_engine_that_is_not_kiri_alone() {
        let s = Scratch::new("kx-docker");
        let agent = s.0.join("agent.sock");
        let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
        let sock = s.0.join("docker.sock");
        // Plain Docker: 404 on every /kiri/ path.
        let seen = mock_engine(&sock, |_, _, _| (404, br#"{"message":"page not found"}"#.to_vec()));
        let cli = kiri_build_cli(&s, &agent, &["--push", "-t", "reg.example/app:1"]);
        let store = LocalStore::open(&s.0.join("store")).unwrap();

        let got = build_in_kiri(&cli, None, &sock, &store, &s.0.join("work"), &[], &[], &no_registry());
        assert!(matches!(got, Ok(None)), "the build must go on standalone");
        let requests: Vec<String> = seen.lock().unwrap().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
        assert_eq!(requests, ["POST /kiri/build/ssh"], "nothing built, named or removed");
    }

    #[test]
    fn a_temporary_name_the_engine_keeps_is_named_in_one_warning_and_removed_once() {
        let s = Scratch::new("kx-keep");
        let sock = s.0.join("kiri.sock");
        let seen = mock_engine(&sock, |method, path, _| match method {
            "DELETE" if path.contains("amd64") => (409, br#"{"message":"image is in use by a container"}"#.to_vec()),
            "DELETE" if path.contains("gone") => (404, br#"{"message":"No such image"}"#.to_vec()),
            _ => (200, b"[]".to_vec()),
        });
        let client = UnixHttpClient::new(sock.clone(), s.0.join("work"));
        let names = std::sync::Mutex::new(vec![
            "kiri-forge-export-amd64-1:tmp".to_owned(),
            "kiri-forge-export-arm64-2:tmp".to_owned(),
            "kiri-forge-export-gone-3:tmp".to_owned(),
        ]);

        // One name now: only that one.
        assert!(remove_engine_temp_names(&client, &names, Some("kiri-forge-export-arm64-2:tmp")).is_empty());
        assert!(remove_engine_temp_names(&client, &names, Some("kiri-forge-export-arm64-2:tmp")).is_empty(), "already removed");
        // The rest: one warning for the name the engine kept, none for a
        // name it does not have.
        assert_eq!(
            remove_engine_temp_names(&client, &names, None),
            ["WARNING: the temporary image kiri-forge-export-amd64-1:tmp could not be removed from the engine (the engine answered HTTP 409: image is in use by a container); remove it with: docker rmi kiri-forge-export-amd64-1:tmp"]
        );
        assert!(remove_engine_temp_names(&client, &names, None).is_empty(), "each name is tried once");
        let deleted: Vec<String> = seen.lock().unwrap().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
        assert_eq!(
            deleted,
            [
                "DELETE /images/kiri-forge-export-arm64-2%3Atmp?noprune=1",
                "DELETE /images/kiri-forge-export-amd64-1%3Atmp?noprune=1",
                "DELETE /images/kiri-forge-export-gone-3%3Atmp?noprune=1",
            ],
            "never forced"
        );
    }

    #[test]
    fn build_in_kiri_refuses_a_build_from_an_image_only_forge_would_find() {
        let s = Scratch::new("kx-local");
        let agent = s.0.join("agent.sock");
        let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
        let sock = s.0.join("kiri.sock");
        let seen = mock_kiri(&sock, None);
        let platform = Platform { os: "linux".into(), architecture: "arm64".into(), variant: String::new() };
        let images = vec![("docker.io/library/localbase:1".to_owned(), platform.clone())];
        let local = |store: &LocalStore| {
            let config = json!({"architecture": "arm64", "os": "linux", "config": {}, "rootfs": {"type": "layers", "diff_ids": []}}).to_string().into_bytes();
            store
                .record_image(kiri_forge::ports::ImageRecord { config, layers: Vec::new(), names: vec!["docker.io/library/localbase:1".into()] })
                .unwrap()
        };
        let empty = LocalStore::open(&s.0.join("empty")).unwrap();
        // A registry stand-in that records what it is asked.
        let asked = std::sync::Mutex::new(Vec::<String>::new());
        let registry = |answer: Result<Option<Digest>, String>| {
            let asked = &asked;
            move |name: &str, p: &Platform| {
                asked.lock().unwrap().push(format!("{name} {}/{}", p.os, p.architecture));
                answer.clone()
            }
        };
        let kiri = "a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read Forge's store and would look localbase:1 up itself";
        // An engine stand-in that records what it is asked.
        let engine_asked = std::sync::Mutex::new(Vec::<String>::new());
        let engine_for = |answer: Result<Option<String>, String>, architecture: &'static str| {
            let engine_asked = &engine_asked;
            move |name: &str| {
                engine_asked.lock().unwrap().push(name.to_owned());
                answer.clone().map(|held| {
                    held.map(|id| kiri_forge::standalone::EngineImage { id, os: "linux".into(), architecture: architecture.into() })
                })
            }
        };
        let engine = |answer: Result<Option<String>, String>| engine_for(answer, "arm64");
        let no_engine_image = engine(Ok(None));

        // In Forge's own store, and the engine holds the same image under
        // that name: it goes to Kiri, and the registry is not asked.
        let held = LocalStore::open(&s.0.join("held")).unwrap();
        let id = local(&held);
        let other_id = Digest::of(b"another image's config");
        let cli = kiri_build_cli(&s, &agent, &["--push", "-t", "reg.example/app:1"]);
        assert_eq!(local_image_refusal(&cli, &held, &images, &engine(Ok(Some(id.as_str().to_owned()))), &registry(Ok(None))), None);
        assert_eq!(engine_asked.lock().unwrap().as_slice(), ["docker.io/library/localbase:1"]);
        assert!(asked.lock().unwrap().is_empty());
        // The engine holds a different image under that name, whatever the
        // registry holds: refused, naming both ways out, without asking it.
        let refused_for_engine = format!(
            "the Dockerfile builds from localbase:1, and the engine holds an image under that name (ID {}) that differs from the one Forge's own image store holds for linux/arm64 (ID {}); {kiri}, finding the engine's first, so it would build from an image other than Forge's; remove the engine's copy (docker rmi localbase:1) so that Kiri pulls localbase:1 from its registry, or put Forge's image in the engine (build localbase:1 again with --standalone --load)",
            &other_id.hex()[..12],
            &id.hex()[..12],
        );
        assert_eq!(
            local_image_refusal(&cli, &held, &images, &engine(Ok(Some(other_id.as_str().to_owned()))), &registry(Ok(Some(id.clone())))),
            Some(refused_for_engine)
        );
        // The engine could not be asked: refused, without asking the registry.
        assert_eq!(
            local_image_refusal(&cli, &held, &images, &engine(Err("the engine did not answer within 10 seconds".into())), &registry(Ok(Some(id.clone())))),
            Some(format!("the Dockerfile builds from localbase:1, which is in Forge's own image store, and Forge could not ask the engine whether it holds an image under that name (the engine did not answer within 10 seconds); {kiri}, finding the engine's first if it holds one, so it could build from an image other than Forge's; build again once the engine answers"))
        );
        assert!(asked.lock().unwrap().is_empty());

        // The engine holds an image of that name for another platform. Kiri
        // passes it over and pulls the name, so the registry decides: the
        // same image there goes to Kiri, a different one is refused, and the
        // engine's id plays no part.
        for held_id in [id.as_str().to_owned(), other_id.as_str().to_owned()] {
            let other_platform = engine_for(Ok(Some(held_id)), "amd64");
            assert_eq!(local_image_refusal(&cli, &held, &images, &other_platform, &registry(Ok(Some(id.clone())))), None);
            let refused = local_image_refusal(&cli, &held, &images, &other_platform, &registry(Ok(Some(other_id.clone())))).unwrap();
            assert!(refused.contains("differs from the one its registry holds for linux/arm64"), "{refused}");
        }
        // The name is wanted for two platforms, so Kiri pulls it for one and
        // the pull replaces the engine's copy before the other is built. The
        // same image in the engine is then not enough: the registry is asked
        // as well, and a different image there is refused.
        let two = vec![
            ("docker.io/library/localbase:1".to_owned(), Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() }),
            ("docker.io/library/localbase:1".to_owned(), platform.clone()),
        ];
        asked.lock().unwrap().clear();
        let same_in_engine = engine(Ok(Some(id.as_str().to_owned())));
        assert_eq!(local_image_refusal(&cli, &held, &two, &same_in_engine, &registry(Ok(Some(id.clone())))), None);
        assert_eq!(asked.lock().unwrap().as_slice(), ["docker.io/library/localbase:1 linux/arm64"]);
        let refused = local_image_refusal(&cli, &held, &two, &same_in_engine, &registry(Ok(Some(other_id.clone())))).unwrap();
        assert!(refused.contains("differs from the one its registry holds for linux/arm64"), "{refused}");
        // The same name wanted twice for one platform is still one platform:
        // the same image in the engine is enough and the registry is not asked.
        let twice = vec![images[0].clone(), images[0].clone()];
        asked.lock().unwrap().clear();
        assert_eq!(local_image_refusal(&cli, &held, &twice, &same_in_engine, &registry(Ok(None))), None);
        assert!(asked.lock().unwrap().is_empty());
        // An engine that does not say which platform it holds the image for
        // still has its id compared.
        let unsaid = |id: String| move |_: &str| Ok(Some(kiri_forge::standalone::EngineImage { id: id.clone(), os: String::new(), architecture: String::new() }));
        assert_eq!(local_image_refusal(&cli, &held, &images, &unsaid(id.as_str().to_owned()), &registry(Ok(None))), None);
        assert!(local_image_refusal(&cli, &held, &images, &unsaid(other_id.as_str().to_owned()), &registry(Ok(Some(id.clone())))).unwrap().contains("the engine holds an image under that name"));
        asked.lock().unwrap().clear();

        // The engine holds no image of that name: the registry is asked for
        // the image of that name for the platform, and the same image goes
        // to Kiri.
        assert_eq!(local_image_refusal(&cli, &held, &images, &no_engine_image, &registry(Ok(Some(id.clone())))), None);
        assert_eq!(asked.lock().unwrap().as_slice(), ["docker.io/library/localbase:1 linux/arm64"]);
        // A different image: both ways out are named.
        assert_eq!(
            local_image_refusal(&cli, &held, &images, &no_engine_image, &registry(Ok(Some(other_id.clone())))),
            Some(format!(
                "the Dockerfile builds from localbase:1, and the image Forge's own image store holds under that name (ID {}) differs from the one its registry holds for linux/arm64 (ID {}); {kiri}, so it could build from an image other than Forge's; push Forge's image first (build localbase:1 again with --push), or pass --pull to build from the one Kiri looks up (the registry's, unless the engine holds an image of that name)",
                &id.hex()[..12],
                &other_id.hex()[..12],
            ))
        );
        // None in the registry, or no answer: pushed first.
        assert_eq!(
            local_image_refusal(&cli, &held, &images, &no_engine_image, &registry(Ok(None))),
            Some(format!("the Dockerfile builds from localbase:1, which is in Forge's own image store but not in its registry for linux/arm64; {kiri}, so it could build from a different image or find none; push localbase:1 first (build it again with --push)"))
        );
        assert_eq!(
            local_image_refusal(&cli, &held, &images, &no_engine_image, &registry(Err("no answer within 20 seconds".into()))),
            Some(format!("the Dockerfile builds from localbase:1, which is in Forge's own image store, and Forge could not ask its registry whether it holds the same image (no answer within 20 seconds); {kiri}, so it could build from a different image; push localbase:1 first (build it again with --push)"))
        );
        // Not in the store, or --pull: neither the engine nor the registry
        // is asked at all.
        asked.lock().unwrap().clear();
        engine_asked.lock().unwrap().clear();
        assert_eq!(local_image_refusal(&cli, &empty, &images, &no_engine_image, &registry(Ok(None))), None);
        let pull = kiri_build_cli(&s, &agent, &["--push", "--pull", "-t", "reg.example/app:1"]);
        assert_eq!(local_image_refusal(&pull, &held, &images, &no_engine_image, &registry(Ok(None))), None);
        assert!(asked.lock().unwrap().is_empty());
        assert!(engine_asked.lock().unwrap().is_empty());

        // In the --oci-dir layout: refused, --pull or not, without asking.
        let layout = s.0.join("layout");
        export_oci_dir_with_annotations(&held, &id, &layout, &BTreeMap::new()).unwrap();
        let oci = kiri_build_cli(&s, &agent, &["--push", "--pull", "--oci-dir", layout.to_str().unwrap(), "-t", "reg.example/app:1"]);
        assert_eq!(
            local_image_refusal(&oci, &empty, &images, &no_engine_image, &registry(Ok(None))),
            Some(format!("the Dockerfile builds from localbase:1, which is in the --oci-dir layout {}, and a build that forwards the SSH agent (--ssh) on macOS is built in Kiri, which cannot read it there and would look localbase:1 up itself, so it could build from a different image; build without --ssh, or push localbase:1 to a registry and build from it there", layout.display()))
        );
        let other = vec![("docker.io/library/alpine:3".to_owned(), platform)];
        assert_eq!(local_image_refusal(&oci, &held, &other, &no_engine_image, &registry(Ok(None))), None, "a name found nowhere local goes to Kiri");
        assert!(asked.lock().unwrap().is_empty());
        assert!(engine_asked.lock().unwrap().is_empty());

        // Refused before anything is built or named in the engine.
        let got = build_in_kiri(&oci, None, &sock, &empty, &s.0.join("work"), &[], &images, &no_registry());
        assert!(matches!(got, Err(1)));
        let requests: Vec<String> = seen.lock().unwrap().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
        assert_eq!(requests, ["POST /kiri/build/ssh"]);
    }

    /// A registry client that is never reached: given to builds that name
    /// no image in Forge's store.
    fn no_registry() -> RegistryClient {
        RegistryClient::new(RegistryConfig::default())
    }

    #[test]
    fn a_signal_retries_once_the_name_of_a_build_it_stopped_before_the_engine_gave_it() {
        let s = Scratch::new("kx-flight");
        let sock = s.0.join("kiri.sock");
        // The engine gives the name of the build in flight only after the
        // first try; it never gives "late".
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tries_srv = Arc::clone(&tries);
        let seen = mock_engine(&sock, move |method, path, _| match method {
            "DELETE" if path.contains("flight") && tries_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 => (200, b"[]".to_vec()),
            "DELETE" if path.contains("flight") || path.contains("late") || path.contains("other") => (404, br#"{"message":"No such image"}"#.to_vec()),
            _ => (200, b"[]".to_vec()),
        });
        let client = UnixHttpClient::new(sock.clone(), s.0.join("work"));
        let wait = std::time::Duration::from_millis(10);

        // In flight: a 404 is tried once more, and the second try removes it.
        let mut held = vec!["kiri-forge-export-flight-1:tmp".to_owned(), "kiri-forge-export-other-2:tmp".to_owned()];
        let warnings = remove_held_temp_names(&client, &mut held, None, Some("kiri-forge-export-flight-1:tmp"), wait, ENGINE_REMOVE_TIMEOUT);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(held.is_empty());
        let deleted: Vec<String> = seen.lock().unwrap().iter().map(|r| image_name_in(&r.path)).collect();
        assert_eq!(
            deleted,
            ["kiri-forge-export-flight-1:tmp", "kiri-forge-export-flight-1:tmp", "kiri-forge-export-other-2:tmp"],
            "only the name in flight is tried twice"
        );

        // Still not there: the warning says the engine may yet give it.
        seen.lock().unwrap().clear();
        let mut held = vec!["kiri-forge-export-late-3:tmp".to_owned()];
        assert_eq!(
            remove_held_temp_names(&client, &mut held, None, Some("kiri-forge-export-late-3:tmp"), wait, ENGINE_REMOVE_TIMEOUT),
            ["WARNING: the engine had not named the temporary image kiri-forge-export-late-3:tmp when the build was stopped; if it still finishes that build, remove the image with: docker rmi kiri-forge-export-late-3:tmp"]
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_removal_the_engine_does_not_answer_is_given_up_after_its_timeout_and_named_in_a_warning() {
        let s = Scratch::new("kx-mute");
        let sock = s.0.join("kiri.sock");
        // An engine that takes the connection but never answers.
        let _mute = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let client = UnixHttpClient::new(sock.clone(), s.0.join("work"));
        let name = "kiri-forge-export-mute-1:tmp";
        let mut held = vec![name.to_owned()];
        let started = Instant::now();
        let warnings = remove_held_temp_names(
            &client,
            &mut held,
            None,
            Some(name),
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(2),
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "{:?}", started.elapsed());
        assert_eq!(warnings, [engine_temp_name_warning(name, "the engine did not answer within 2 seconds")]);
        assert!(held.is_empty(), "tried once");
        // A signal's removals end well within what a stopped build waits.
        assert!(SIGNAL_REMOVE_TIMEOUT * 2 + IN_FLIGHT_RETRY_WAIT <= std::time::Duration::from_secs(12));
    }

    #[test]
    fn a_signal_guard_that_puts_back_leaves_an_ignored_signal_ignored_and_restores_the_rest() {
        // SIGUSR2: no other test touches it.
        let sig = libc::SIGUSR2;
        let disposition = || {
            // SAFETY: an all-zero `sigaction` is valid; a null new action
            // only reads the disposition.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) }, 0);
            old.sa_sigaction
        };
        let handler = on_build_signal as *const () as libc::sighandler_t;
        for before in [libc::SIG_IGN, libc::SIG_DFL] {
            // SAFETY: sets the disposition of a signal no test sends.
            unsafe { libc::signal(sig, before) };
            let guard = StandaloneSignalCancel::arm_with(|_| {}, &[sig], true);
            assert_eq!(disposition(), if before == libc::SIG_IGN { libc::SIG_IGN } else { handler });
            drop(guard);
            assert_eq!(disposition(), before, "put back as it was");
        }
        // SAFETY: as above.
        unsafe { libc::signal(sig, libc::SIG_DFL) };
    }

    #[test]
    fn try_open_ssh_session_says_what_failed() {
        let s = Scratch::new("kx-probe");
        let agent = s.0.join("agent.sock");
        let _agent = std::os::unix::net::UnixListener::bind(&agent).unwrap();
        let specs = vec![("default".to_owned(), vec![agent.clone()])];
        let sock = s.0.join("e.sock");
        let _seen = mock_engine(&sock, |_, path, _| match path {
            "/kiri/build/ssh" => (500, br#"{"message":"agent forwarding is off"}"#.to_vec()),
            _ => (404, Vec::new()),
        });
        let client = UnixHttpClient::new(sock.clone(), s.0.join("work"));
        assert_eq!(
            client.try_open_ssh_session(&specs),
            Err(format!("the engine at {} did not open an SSH agent session (POST /kiri/build/ssh answered HTTP 500: agent forwarding is off)", sock.display()))
        );
        let missing = s.0.join("none.sock");
        let e = UnixHttpClient::new(missing.clone(), s.0.join("work")).try_open_ssh_session(&specs).unwrap_err();
        assert!(e.starts_with(&format!("could not connect to the engine at {} to open an SSH agent session: ", missing.display())), "{e}");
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

    #[test]
    fn registry_ca_and_strict_tls_select_standalone_mode() {
        let plain = parse_build_cli(&[".".into()]).unwrap().unwrap();
        assert!(!forge_only(&plain));

        let with_ca = parse_build_cli(&[
            "--registry-ca".into(),
            "reg.internal:5000=/etc/ssl/ca.pem".into(),
            ".".into(),
        ])
        .unwrap()
        .unwrap();
        assert!(forge_only(&with_ca));

        let with_strict = parse_build_cli(&["--strict-tls".into(), ".".into()])
            .unwrap()
            .unwrap();
        assert!(forge_only(&with_strict));
    }

    /// `KIRI_FORGE_STRICT_TLS=1` set in a profile moved every plain
    /// `build -t` from the engine into Forge's own store, where `docker run`
    /// could not find the image.
    #[test]
    fn strict_tls_in_the_environment_keeps_a_plain_build_in_the_engine() {
        let plain = parse_build_cli(&["-t".into(), "app:1".into(), ".".into()]).unwrap().unwrap();
        // SAFETY: no other test in this binary reads KIRI_FORGE_STRICT_TLS.
        unsafe { std::env::set_var("KIRI_FORGE_STRICT_TLS", "1") };
        let routed = forge_only(&plain);
        unsafe { std::env::remove_var("KIRI_FORGE_STRICT_TLS") };
        assert!(!routed, "KIRI_FORGE_STRICT_TLS moved a plain build out of the engine");
        assert!(matches!(build_route(false, routed, false, true), Route::Engine));
    }
}
