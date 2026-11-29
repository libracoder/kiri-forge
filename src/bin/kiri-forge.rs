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
use kiri_forge::cache_export::{
    CacheBuildData, CacheExportSpec, CacheImportSpec, INLINE_CACHE_ANNOTATION,
    RegistryCacheBackend, RegistryImageBackend, build_inline_cache_annotation,
    export_cache_to_local, export_cache_to_registry, import_cache_from_local,
    import_cache_from_registry, parse_cache_from, parse_cache_to,
};
use kiri_forge::convert::platform as conv_platform;
use kiri_forge::isolate::{Planner, SERVE_ARG};
use kiri_forge::ports::{Digest, Network, Platform, Ulimit};
use kiri_forge::rpc::{PROTOCOL_VERSION, b64};
use kiri_forge::standalone::{
    LocalStore, StandaloneImageSource, StandaloneStepRunner, UnixHttpClient, build_multi_oci_index,
    discover_engine_socket, export_docker_tar, export_local_dir, export_multi_oci_dir,
    export_multi_oci_tar, export_oci_dir_with_annotations, export_oci_tar_with_annotations,
};
use kiri_forge::store_gc::{
    PruneOptions, compute_du, ensure_state_paths, format_du_text, format_images_text,
    format_prune_text, images_to_json, list_images, parse_byte_size, prune_store, prune_to_json,
    remove_images, du_to_json,
};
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
      --progress string          Progress output type (auto, plain, tty, quiet)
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
                                   type=registry[,name=<ref>][,push=true|false]
      --push                     Push the built image(s) to a registry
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
                Some("du") => print!("{HELP_DU}"),
                Some("prune") => print!("{HELP_PRUNE}"),
                Some("images") => print!("{HELP_IMAGES}"),
                Some("rmi") => print!("{HELP_RMI}"),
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
        Some("du") => run_du_cmd(&args[1..]),
        Some("prune") => run_prune_cmd(&args[1..]),
        Some("images") => run_images_cmd(&args[1..]),
        Some("rmi") => run_rmi_cmd(&args[1..]),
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
    Registry { name: Option<String>, push: bool },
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
    platforms: Vec<conv_platform::Platform>,
    quiet: bool,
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
    allow: Vec<String>,
    standalone: bool,
    oci_dir: Option<PathBuf>,
    load: bool,
    push: bool,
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
        platforms: Vec::new(),
        quiet: false,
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
        allow: Vec::new(),
        standalone: false,
        oci_dir: None,
        load: false,
        push: false,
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
            "--cache-from" => {
                cli.cache_from.push(parse_cache_from(&value)?);
            }
            "--cache-to" => {
                cli.cache_to.push(parse_cache_to(&value)?);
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
            "--push" => cli.push = true,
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
    if let OutputSpec::Registry { name: Some(r), .. } = &cli.output
        && !cli.tags.contains(r)
    {
        cli.tags.push(r.clone());
    }
    for t in &cli.tags {
        if let Err(e) = kiri_forge::convert::reference::parse(t) {
            return Err(format!("invalid tag {t:?}: {e}"));
        }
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
    if (cli.push || matches!(cli.output, OutputSpec::Registry { push: true, .. }))
        && cli.tags.is_empty()
    {
        return Err("--push requires at least one -t/--tag".into());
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
    let mut reg_name: Option<String> = None;
    let mut reg_push: Option<bool> = None;
    for part in spec.split(',') {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid --output option {part:?}"))?;
        match k.trim() {
            "type" => kind = Some(v.trim().to_owned()),
            "dest" => dest = Some(PathBuf::from(v.trim())),
            "name" => reg_name = Some(v.trim().to_owned()),
            "push" => {
                let p = v
                    .trim()
                    .parse::<bool>()
                    .map_err(|_| format!("invalid push={v}"))?;
                reg_push = Some(p);
            }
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
        "registry" => {
            *out = OutputSpec::Registry {
                name: reg_name,
                push: reg_push.unwrap_or(true),
            };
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

    let multi_platform = cli.platforms.len() > 1;
    let wants_standalone = cli.standalone
        || cli.oci_dir.is_some()
        || !matches!(cli.output, OutputSpec::Engine)
        || cli.push
        || !cli.cache_from.is_empty()
        || !cli.cache_to.is_empty()
        || multi_platform;

    if !wants_standalone
        && let Some(sock) = discover_engine_socket()
    {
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

fn registry_cache_backend() -> Option<Box<dyn RegistryCacheBackend>> {
    None
}

fn registry_image_backend() -> Option<Box<dyn RegistryImageBackend>> {
    None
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

    // Import external caches (`--cache-from`) before solving any build steps.
    for spec in &cli.cache_from {
        match spec {
            CacheImportSpec::Local {
                src, ignore_error, ..
            } => match import_cache_from_local(src, &store, &cache) {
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
                let Some(backend) = registry_cache_backend() else {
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
                match import_cache_from_registry(reference, &*backend, &store, &cache) {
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

    let daemon_client = if let Some(sock) = &load_into_socket {
        Some(UnixHttpClient::new(sock.clone(), work.clone()))
    } else if !cli.standalone {
        discover_engine_socket()
            .map(|s| UnixHttpClient::new(s, work.clone()))
            .filter(UnixHttpClient::ping)
    } else {
        None
    };

    let host = host_platform_for_standalone(daemon_client.is_some());
    let images = StandaloneImageSource::new(cli.oci_dir.clone(), daemon_client.clone());
    let runner = StandaloneStepRunner::new(
        work.join("steps"),
        Arc::clone(&store),
        daemon_client.clone(),
        host.clone(),
    )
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

    if !cli.quiet && io::stderr().is_terminal() {
        eprintln!("building with Forge");
    }

    let mut plain = Plain::new();
    let mut warnings = Vec::new();
    let mut stderr = io::stderr();

    let mut built_ids = Vec::with_capacity(target_platforms.len());
    let mut per_platform_annotations = Vec::with_capacity(target_platforms.len());
    let mut combined_cache = CacheBuildData::default();

    for (idx, plat) in target_platforms.iter().enumerate() {
        let driver_work = work.join(format!("driver-{idx}"));
        if let Err(e) = fs::create_dir_all(&driver_work) {
            eprintln!("ERROR: failed to create build driver work directory: {e}");
            return Err(1);
        }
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
            named_contexts: cli.named_contexts.clone(),
            rewrite_timestamp: cli.rewrite_timestamp,
            exporter_epoch: cli.exporter_epoch.clone(),
            network: cli.network,
            shm_size: cli.shm_size,
            ulimits: cli.ulimits.clone(),
            planner: planner.clone(),
            multi_platform,
            allow_foreign_no_run: true,
            export_cache: has_cache_to,
            ..build::Options::for_engine(host.clone())
        };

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
                    let s = text.to_owned();
                    if !warnings.contains(&s) {
                        warnings.push(s);
                    }
                    return;
                }
                let text = plain.render(&e);
                if !cli.quiet && !text.is_empty() {
                    let _ = stderr.write_all(text.as_bytes());
                }
            },
        );
        let built = match outcome {
            Ok(Outcome::Built(b)) => b,
            Ok(Outcome::Unsupported(reason)) => {
                let rest = plain.finish();
                if !cli.quiet && !rest.is_empty() {
                    let _ = stderr.write_all(rest.as_bytes());
                }
                eprintln!("ERROR: failed to build: unsupported feature in standalone mode: {reason}");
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
            OutputSpec::Engine => {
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
            OutputSpec::Registry { .. } => {}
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
            OutputSpec::Engine => {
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
            OutputSpec::Registry { .. } => {}
        }
        index_digest
    };

    // Push to registry if `--push` or `-o type=registry[,push=true]` was requested.
    let should_push =
        cli.push || matches!(cli.output, OutputSpec::Registry { push: true, .. });
    if should_push {
        let Some(backend) = registry_image_backend() else {
            eprintln!(
                "ERROR: failed to push {}: registry backend is not configured",
                normalized_tags.join(", ")
            );
            return Err(1);
        };
        if let Err(e) = backend.push_images(
            &store,
            &built_ids,
            &normalized_tags,
            &per_platform_annotations,
        ) {
            eprintln!("ERROR: failed to push image: {e}");
            return Err(1);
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
                let Some(backend) = registry_cache_backend() else {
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
            discover_engine_socket()
        } else {
            None
        }
    });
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
        let client = UnixHttpClient::new(sock, work.clone());
        if let Err(e) = client.load_image_tar_file(&tar_file) {
            eprintln!("ERROR: failed to load built image into daemon: {e}");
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
        eprintln!("kiri-forge: {flag} requires a value");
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
                print!("{HELP_DU}");
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "--json" => json_out = true,
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other => {
                eprintln!("kiri-forge du: unexpected argument {other:?}");
                return Err(2);
            }
        }
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("kiri-forge du: {e}");
        1
    })?;
    let du = compute_du(&paths).map_err(|e| {
        eprintln!("kiri-forge du: {e}");
        1
    })?;
    if json_out {
        println!("{}", du_to_json(&du));
    } else {
        print!("{}", format_du_text(&du, verbose));
    }
    Ok(())
}

fn run_prune_cmd(args: &[String]) -> Result<(), i32> {
    let mut opts = PruneOptions::default();
    let mut verbose = false;
    let mut json_out = false;
    let mut state: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let (flag, inline) = split_flag(&args[i]);
        i += 1;
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{HELP_PRUNE}");
                return Ok(());
            }
            "-a" | "--all" => opts.all = true,
            "--include-images" => opts.include_images = true,
            "-v" | "--verbose" => verbose = true,
            "--json" => json_out = true,
            "--keep-storage" => {
                let raw = take_opt_value(args, &mut i, inline, "--keep-storage")?;
                match parse_byte_size(&raw) {
                    Ok(n) => opts.keep_storage = Some(n),
                    Err(e) => {
                        eprintln!("kiri-forge prune: {e}");
                        return Err(2);
                    }
                }
            }
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other => {
                eprintln!("kiri-forge prune: unexpected argument {other:?}");
                return Err(2);
            }
        }
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("kiri-forge prune: {e}");
        1
    })?;
    let report = prune_store(&paths, &opts).map_err(|e| {
        eprintln!("kiri-forge prune: {e}");
        1
    })?;
    if json_out {
        println!("{}", prune_to_json(&report));
    } else {
        print!("{}", format_prune_text(&report, verbose));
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
                print!("{HELP_IMAGES}");
                return Ok(());
            }
            "-q" | "--quiet" => quiet = true,
            "--json" => json_out = true,
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other => {
                eprintln!("kiri-forge images: unexpected argument {other:?}");
                return Err(2);
            }
        }
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("kiri-forge images: {e}");
        1
    })?;
    let imgs = list_images(&paths).map_err(|e| {
        eprintln!("kiri-forge images: {e}");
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
                print!("{HELP_RMI}");
                return Ok(());
            }
            "--state" => {
                state = Some(PathBuf::from(take_opt_value(args, &mut i, inline, "--state")?));
            }
            other if other.starts_with('-') => {
                eprintln!("kiri-forge rmi: unexpected argument {other:?}");
                return Err(2);
            }
            _ => targets.push(flag),
        }
    }
    if targets.is_empty() {
        eprintln!("kiri-forge rmi: at least one image name or ID is required");
        return Err(2);
    }
    let paths = ensure_state_paths(state.as_deref()).map_err(|e| {
        eprintln!("kiri-forge rmi: {e}");
        1
    })?;
    let removed = remove_images(&paths, &targets).map_err(|e| {
        eprintln!("kiri-forge rmi: {e}");
        1
    })?;
    for line in removed {
        println!("{line}");
    }
    Ok(())
}
