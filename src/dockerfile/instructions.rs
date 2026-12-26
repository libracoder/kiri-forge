//! Instructions: the typed form of each parsed line, grouped into stages.
//!
//! Ported from BuildKit v0.33.1 `frontend/dockerfile/instructions/parse.go`,
//! `commands.go`, `bflag.go`, `support.go`, `commands_runmount.go`,
//! `commands_runnetwork.go`, `commands_runsecurity.go`,
//! `commands_rundevice.go` and `errors_unix.go`, with `util/suggest` and the
//! size parsing of `docker/go-units` (Apache-2.0, Copyright The BuildKit
//! Authors and Docker, Inc.).
//!
//! Values are as written: no variable is expanded here. The converter
//! expands what each instruction allows, with the stage's environment.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0; docker/go-units is Copyright 2015 Docker, Inc., licensed
//! under the Apache License 2.0; `csv_fields` follows
//! tonistiigi/go-csvvalue, Copyright 2024 Tõnis Tiigi, licensed under the
//! MIT licence. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use std::time::Duration;

use super::linter::{self, LintConfig, Linter};
use super::parser::{self, Error, Node, Range};
use super::quote::go_quote;
use super::suggest;

/// `KEY=value` of ENV and LABEL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyValuePair {
    pub key: String,
    pub value: String,
    /// The legacy `ENV KEY value` form (no `=`), which the converter warns about.
    pub no_delim: bool,
}

/// One name of an ARG line, with its default if one was given.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyValuePairOptional {
    pub key: String,
    /// None: no `=` at all, so the build arg (if any) or nothing is used.
    pub value: Option<String>,
    /// A `# NAME text` comment right above, shown by `--call=outline`.
    pub doc_comment: String,
}

/// A COPY/ADD source given inline as a heredoc.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourceContent {
    /// The heredoc name, used as the file name.
    pub path: String,
    /// The body, tabs already chomped for `<<-`.
    pub data: String,
    /// Whether the converter expands variables in the body (unquoted delimiter).
    pub expand: bool,
}

/// What COPY and ADD share.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourcesAndDest {
    pub dest_path: String,
    pub source_paths: Vec<String>,
    pub source_contents: Vec<SourceContent>,
}

/// A heredoc of RUN, CMD or ENTRYPOINT; the converter decides how it reaches
/// the shell.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShellInlineFile {
    pub name: String,
    /// The body as read, not chomped: RUN passes `<<-` to the shell as is.
    pub data: String,
    pub chomp: bool,
}

/// The command line of RUN, CMD and ENTRYPOINT.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShellDependantCmdLine {
    /// Exec form: the array. Shell form: one string, the arguments joined.
    pub cmd_line: Vec<String>,
    pub files: Vec<ShellInlineFile>,
    /// True for the shell form: the converter puts the SHELL in front.
    pub prepend_shell: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvCommand {
    pub env: Vec<KeyValuePair>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaintainerCommand {
    pub maintainer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LabelCommand {
    pub labels: Vec<KeyValuePair>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddCommand {
    pub sources: SourcesAndDest,
    pub chown: String,
    pub chmod: String,
    pub link: bool,
    pub exclude_patterns: Vec<String>,
    /// None: `--keep-git-dir` not given (the converter picks the default).
    pub keep_git_dir: Option<bool>,
    pub checksum: String,
    /// None: `--unpack` not given, so archives unpack only when local.
    pub unpack: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CopyCommand {
    pub sources: SourcesAndDest,
    /// `--from`: a stage name, index or image, never expanded.
    pub from: String,
    pub chown: String,
    pub chmod: String,
    pub link: bool,
    pub exclude_patterns: Vec<String>,
    pub parents: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnbuildCommand {
    /// The trigger line (ONBUILD removed), heredoc bodies appended, as the
    /// image config stores it.
    pub expression: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkdirCommand {
    pub path: String,
}

/// RUN with its flags parsed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunCommand {
    pub cmd: ShellDependantCmdLine,
    /// Names of the flags given, sorted (upstream: map order).
    pub flags_used: Vec<String>,
    /// The `--mount` values as written. The converter parses them again
    /// with an expander (`parse_mount`), since mount options may use variables.
    pub mount_specs: Vec<String>,
    /// The mounts as parsed without expansion: defaults applied, only `from`
    /// read (and refused when it holds a variable), as upstream's parse step does.
    pub mounts: Vec<Mount>,
    /// `--network`: `default`, `none` or `host`.
    pub network: String,
    /// `--security`: `sandbox` or `insecure`.
    pub security: String,
    pub devices: Vec<Device>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmdCommand {
    pub cmd: ShellDependantCmdLine,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EntrypointCommand {
    /// An empty `cmd_line` is upstream's nil: it clears the entrypoint.
    pub cmd: ShellDependantCmdLine,
}

/// The image config's Healthcheck.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HealthConfig {
    /// `["NONE"]`, `["CMD", ...]` or `["CMD-SHELL", line]`.
    pub test: Vec<String>,
    pub interval: Duration,
    pub timeout: Duration,
    pub start_period: Duration,
    pub start_interval: Duration,
    pub retries: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HealthCheckCommand {
    pub health: HealthConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExposeCommand {
    /// Sorted as strings, as upstream sorts them before expansion.
    pub ports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserCommand {
    pub user: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VolumeCommand {
    pub volumes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StopSignalCommand {
    pub signal: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArgCommand {
    pub args: Vec<KeyValuePairOptional>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShellCommand {
    pub shell: Vec<String>,
}

/// One instruction inside a stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instruction {
    Env(EnvCommand),
    Maintainer(MaintainerCommand),
    Label(LabelCommand),
    Add(AddCommand),
    Copy(CopyCommand),
    Onbuild(OnbuildCommand),
    Workdir(WorkdirCommand),
    Run(RunCommand),
    Cmd(CmdCommand),
    Entrypoint(EntrypointCommand),
    HealthCheck(HealthCheckCommand),
    Expose(ExposeCommand),
    User(UserCommand),
    Volume(VolumeCommand),
    StopSignal(StopSignalCommand),
    Arg(ArgCommand),
    Shell(ShellCommand),
}

impl Instruction {
    /// Upstream's Go type name, e.g. `RunCommand` (the golden vectors key on it).
    pub fn type_name(&self) -> &'static str {
        match self {
            Instruction::Env(_) => "EnvCommand",
            Instruction::Maintainer(_) => "MaintainerCommand",
            Instruction::Label(_) => "LabelCommand",
            Instruction::Add(_) => "AddCommand",
            Instruction::Copy(_) => "CopyCommand",
            Instruction::Onbuild(_) => "OnbuildCommand",
            Instruction::Workdir(_) => "WorkdirCommand",
            Instruction::Run(_) => "RunCommand",
            Instruction::Cmd(_) => "CmdCommand",
            Instruction::Entrypoint(_) => "EntrypointCommand",
            Instruction::HealthCheck(_) => "HealthCheckCommand",
            Instruction::Expose(_) => "ExposeCommand",
            Instruction::User(_) => "UserCommand",
            Instruction::Volume(_) => "VolumeCommand",
            Instruction::StopSignal(_) => "StopSignalCommand",
            Instruction::Arg(_) => "ArgCommand",
            Instruction::Shell(_) => "ShellCommand",
        }
    }
}

/// What every command carries besides its own fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandInfo {
    /// The instruction word as written (`RUN`, `run`): upstream's `Name()`.
    pub name: String,
    /// The trimmed original line: step names and history use it.
    pub code: String,
    pub location: Vec<Range>,
    pub comments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub info: CommandInfo,
    pub instruction: Instruction,
}

/// An ARG before the first FROM: it may be used in FROM lines only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaArg {
    pub info: CommandInfo,
    pub arg: ArgCommand,
}

/// A FROM and the commands after it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stage {
    /// The `AS` name, lowercased; empty when not named.
    pub name: String,
    pub base_name: String,
    /// `--platform`, unexpanded.
    pub platform: String,
    /// The FROM word as written, for casing checks.
    pub orig_cmd: String,
    pub source_code: String,
    pub doc_comment: String,
    pub location: Vec<Range>,
    pub comments: Vec<String>,
    pub commands: Vec<Command>,
}

/// The stages and the ARGs before them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dockerfile {
    pub stages: Vec<Stage>,
    pub meta_args: Vec<MetaArg>,
}

/// One parsed line: FROM starts a stage, anything else is a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Stage(Stage),
    Command(Command),
}

/// The type of a RUN mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountType {
    #[default]
    Bind,
    Cache,
    Tmpfs,
    Secret,
    Ssh,
}

impl MountType {
    pub fn as_str(self) -> &'static str {
        match self {
            MountType::Bind => "bind",
            MountType::Cache => "cache",
            MountType::Tmpfs => "tmpfs",
            MountType::Secret => "secret",
            MountType::Ssh => "ssh",
        }
    }
}

/// `sharing=` of a cache mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareMode {
    Shared,
    Private,
    Locked,
}

impl ShareMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareMode::Shared => "shared",
            ShareMode::Private => "private",
            ShareMode::Locked => "locked",
        }
    }
}

/// One `--mount` of RUN.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mount {
    pub mount_type: MountType,
    pub from: String,
    pub source: String,
    pub target: String,
    pub read_only: bool,
    /// tmpfs `size=`, in bytes; 0 when not given.
    pub size_limit: i64,
    pub cache_id: String,
    /// None when `sharing=` was not given (the converter defaults to shared).
    pub cache_sharing: Option<ShareMode>,
    pub required: bool,
    /// Secret `env=`: also expose the secret as this variable.
    pub env: Option<String>,
    pub mode: Option<u64>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
}

/// One `--device` of RUN (CDI name).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Device {
    pub name: String,
    pub required: bool,
}

/// Expands one option value; the converter passes the stage's expander.
pub type Expander<'a> = &'a mut dyn FnMut(&str) -> Result<String, String>;

/// Turns the parse tree into stages, collecting lint warnings on the way.
/// Errors read `dockerfile parse error on line N: ...` as upstream's do.
pub fn parse(ast: &Node, lint: &mut Linter) -> Result<Dockerfile, Error> {
    let mut df = Dockerfile::default();
    for n in &ast.children {
        let parsed = parse_instruction(n, lint).map_err(|e| Error {
            message: format!("dockerfile parse error on line {}: {}", n.start_line, e.message),
            locations: e.locations,
        })?;
        match parsed {
            Parsed::Command(Command { info, instruction: Instruction::Arg(arg) }) if df.stages.is_empty() => {
                df.meta_args.push(MetaArg { info, arg });
            }
            Parsed::Stage(s) => df.stages.push(s),
            Parsed::Command(c) => match df.stages.last_mut() {
                Some(stage) => stage.commands.push(c),
                None => return Err(Error::new("no build stage in current context").with_location(n.location())),
            },
        }
    }
    Ok(df)
}

/// One instruction node. The error carries the node's lines but not the
/// `dockerfile parse error on line N` prefix, which `parse` adds.
pub fn parse_instruction(node: &Node, lint: &mut Linter) -> Result<Parsed, Error> {
    let config = lint.config.for_comments(&node.prev_comment);
    let mut req = Request {
        command: node.value.clone(),
        args: node_args(node),
        node,
        flags: BFlags::new(node.flags.clone()),
    };
    instruction(&mut req, lint, &config).map_err(|e| Error::new(e).with_location(node.location()))
}

/// Instruction names for "did you mean", in a fixed order (upstream
/// iterates a map, so its pick between equally close names varies).
const ALL_INSTRUCTIONS: &[&str] = &[
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL", "MAINTAINER", "ONBUILD", "RUN",
    "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR",
];

struct Request<'a> {
    command: String,
    args: Vec<String>,
    node: &'a Node,
    flags: BFlags,
}

impl Request<'_> {
    fn info(&self) -> CommandInfo {
        CommandInfo {
            name: self.command.clone(),
            code: self.node.original.trim().to_string(),
            location: self.node.location(),
            comments: self.node.prev_comment.clone(),
        }
    }

    fn command(&self, instruction: Instruction) -> Result<Parsed, String> {
        Ok(Parsed::Command(Command { info: self.info(), instruction }))
    }

    fn json(&self) -> bool {
        self.node.json
    }
}

/// The arguments: each `next` value, an ONBUILD trigger's word and its own
/// arguments flattened in.
fn node_args(node: &Node) -> Vec<String> {
    let mut out = Vec::new();
    for arg in &node.next {
        match arg.children.as_slice() {
            [] => out.push(arg.value.clone()),
            [child] => {
                out.push(child.value.clone());
                out.extend(node_args(child));
            }
            _ => {}
        }
    }
    out
}

fn at_least_one(cmd: &str) -> String {
    format!("{cmd} requires at least one argument")
}

fn exactly_one(cmd: &str) -> String {
    format!("{cmd} requires exactly one argument")
}

fn no_destination(cmd: &str) -> String {
    format!("{cmd} requires at least two arguments, but only one was provided. Destination could not be determined")
}

fn instruction(req: &mut Request<'_>, lint: &mut Linter, config: &LintConfig) -> Result<Parsed, String> {
    let location = req.node.location();
    match req.command.to_lowercase().as_str() {
        "env" => {
            req.flags.parse()?;
            let env = parse_kvps(&req.args, "ENV")?;
            req.command(Instruction::Env(EnvCommand { env }))
        }
        "maintainer" => {
            lint.run_with(config, &linter::MAINTAINER_DEPRECATED, location, Some(linter::msg::maintainer_deprecated()));
            if req.args.len() != 1 {
                return Err(exactly_one("MAINTAINER"));
            }
            req.flags.parse()?;
            req.command(Instruction::Maintainer(MaintainerCommand { maintainer: req.args[0].clone() }))
        }
        "label" => {
            req.flags.parse()?;
            let labels = parse_kvps(&req.args, "LABEL")?;
            req.command(Instruction::Label(LabelCommand { labels }))
        }
        "add" => parse_add(req),
        "copy" => parse_copy(req),
        "from" => {
            let args = &req.args;
            if args.len() == 3 && args[2] != args[2].to_lowercase() {
                lint.run_with(config, &linter::STAGE_NAME_CASING, location.clone(), Some(linter::msg::stage_name_casing(&args[2])));
            }
            if !from_case_matches_as_case(&req.command, args) {
                lint.run_with(config, &linter::FROM_AS_CASING, location.clone(), Some(linter::msg::from_as_casing(&req.command, &args[1])));
            }
            let stage = parse_from(req)?;
            if !stage.name.is_empty() {
                validate_definition_description("FROM", std::slice::from_ref(&stage.name), &req.node.prev_comment, location, lint, config);
            }
            Ok(Parsed::Stage(stage))
        }
        "onbuild" => parse_onbuild(req),
        "workdir" => {
            if req.args.len() != 1 {
                return Err(exactly_one("WORKDIR"));
            }
            req.flags.parse()?;
            req.command(Instruction::Workdir(WorkdirCommand { path: req.args[0].clone() }))
        }
        "run" => parse_run(req),
        "cmd" => {
            req.flags.parse()?;
            let cmd = shell_dependant(req);
            req.command(Instruction::Cmd(CmdCommand { cmd }))
        }
        "healthcheck" => parse_healthcheck(req),
        "entrypoint" => {
            req.flags.parse()?;
            let cmd = shell_dependant(req);
            req.command(Instruction::Entrypoint(EntrypointCommand { cmd }))
        }
        "expose" => {
            if req.args.is_empty() {
                return Err(at_least_one("EXPOSE"));
            }
            req.flags.parse()?;
            let mut ports = req.args.clone();
            ports.sort();
            req.command(Instruction::Expose(ExposeCommand { ports }))
        }
        "user" => {
            if req.args.len() != 1 {
                return Err(exactly_one("USER"));
            }
            req.flags.parse()?;
            req.command(Instruction::User(UserCommand { user: req.args[0].clone() }))
        }
        "volume" => {
            if req.args.is_empty() {
                return Err(at_least_one("VOLUME"));
            }
            req.flags.parse()?;
            let mut volumes = Vec::new();
            for v in &req.args {
                let v = v.trim();
                if v.is_empty() {
                    return Err("VOLUME specified can not be an empty string".into());
                }
                volumes.push(v.to_string());
            }
            req.command(Instruction::Volume(VolumeCommand { volumes }))
        }
        // STOPSIGNAL and ARG never look at their flags upstream.
        "stopsignal" => {
            if req.args.len() != 1 {
                return Err(exactly_one("STOPSIGNAL"));
            }
            req.command(Instruction::StopSignal(StopSignalCommand { signal: req.args[0].clone() }))
        }
        "arg" => {
            let arg = parse_arg(req)?;
            let keys: Vec<String> = arg.args.iter().map(|a| a.key.clone()).collect();
            validate_definition_description("ARG", &keys, &req.node.prev_comment, location, lint, config);
            req.command(Instruction::Arg(arg))
        }
        "shell" => {
            req.flags.parse()?;
            let shell = handle_json_args(&req.args, req.json());
            if shell.is_empty() {
                return Err(at_least_one("SHELL"));
            }
            if !req.json() {
                return Err("SHELL requires the arguments to be in JSON form".into());
            }
            req.command(Instruction::Shell(ShellCommand { shell }))
        }
        _ => Err(suggest::wrap(format!("unknown instruction: {}", req.node.value), &req.node.value, ALL_INSTRUCTIONS, false)),
    }
}

fn parse_kvps(args: &[String], cmd: &str) -> Result<Vec<KeyValuePair>, String> {
    if args.is_empty() {
        return Err(at_least_one(cmd));
    }
    if !args.len().is_multiple_of(3) {
        return Err(format!("Bad input to {cmd}, too many arguments"));
    }
    let mut out = Vec::new();
    for c in args.chunks(3) {
        if c[0].is_empty() {
            return Err(format!("{cmd} names can not be blank"));
        }
        out.push(KeyValuePair { key: c[0].clone(), value: c[1].clone(), no_delim: c[2].is_empty() });
    }
    Ok(out)
}

fn sources_and_dest(req: &Request<'_>, cmd: &str) -> Result<SourcesAndDest, String> {
    let (dest, srcs) = req.args.split_last().ok_or_else(|| no_destination(cmd))?;
    if matches!(parser::parse_heredoc(dest), Ok(Some(_))) {
        return Err(format!("{cmd} cannot accept a heredoc as a destination"));
    }
    let mut out = SourcesAndDest { dest_path: dest.clone(), ..SourcesAndDest::default() };
    for src in srcs {
        match parser::parse_heredoc(src) {
            Ok(Some(h)) => {
                // A repeated name finds the last body, as upstream's map does.
                let mut data = req.node.heredocs.iter().rev().find(|d| d.name == h.name).map(|d| d.content.clone()).unwrap_or_default();
                if h.chomp {
                    data = parser::chomp_heredoc_content(&data);
                }
                out.source_contents.push(SourceContent { path: h.name, data, expand: h.expand });
            }
            _ => out.source_paths.push(src.clone()),
        }
    }
    Ok(out)
}

fn parse_add(req: &mut Request<'_>) -> Result<Parsed, String> {
    if req.args.len() < 2 {
        return Err(no_destination("ADD"));
    }
    let f = &mut req.flags;
    let chown = f.add_string("chown", "");
    let chmod = f.add_string("chmod", "");
    let link = f.add_bool("link", false);
    let keep_git = f.add_bool("keep-git-dir", false);
    let checksum = f.add_string("checksum", "");
    let unpack = f.add_bool("unpack", false);
    let exclude = f.add_strings("exclude");
    f.parse()?;
    let sources = sources_and_dest(req, "ADD")?;
    let f = &req.flags;
    let opt = |i: usize| f.is_used(i).then(|| f.value(i) == "true");
    let c = AddCommand {
        sources,
        chown: f.value(chown).to_string(),
        chmod: f.value(chmod).to_string(),
        link: f.value(link) == "true",
        exclude_patterns: f.values(exclude).to_vec(),
        keep_git_dir: opt(keep_git),
        checksum: f.value(checksum).to_string(),
        unpack: opt(unpack),
    };
    req.command(Instruction::Add(c))
}

fn parse_copy(req: &mut Request<'_>) -> Result<Parsed, String> {
    if req.args.len() < 2 {
        return Err(no_destination("COPY"));
    }
    let f = &mut req.flags;
    let chown = f.add_string("chown", "");
    let from = f.add_string("from", "");
    let chmod = f.add_string("chmod", "");
    let link = f.add_bool("link", false);
    let exclude = f.add_strings("exclude");
    let parents = f.add_bool("parents", false);
    f.parse()?;
    let sources = sources_and_dest(req, "COPY")?;
    let f = &req.flags;
    let c = CopyCommand {
        sources,
        from: f.value(from).to_string(),
        chown: f.value(chown).to_string(),
        chmod: f.value(chmod).to_string(),
        link: f.value(link) == "true",
        exclude_patterns: f.values(exclude).to_vec(),
        parents: f.value(parents) == "true",
    };
    req.command(Instruction::Copy(c))
}

fn is_valid_stage_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.'))
}

fn parse_from(req: &mut Request<'_>) -> Result<Stage, String> {
    let args = &req.args;
    let name = if args.len() == 3 && args[1].eq_ignore_ascii_case("as") {
        let name = args[2].to_lowercase();
        if !is_valid_stage_name(&name) {
            return Err(format!(
                "invalid name for build stage: {}, name can't start with a number or contain symbols",
                go_quote(&args[2])
            ));
        }
        name
    } else if args.len() != 1 {
        return Err("FROM requires either one or three arguments".into());
    } else {
        String::new()
    };
    let platform = req.flags.add_string("platform", "");
    req.flags.parse()?;
    let comments = req.node.prev_comment.clone();
    Ok(Stage {
        doc_comment: doc_comment(&comments, &name),
        name,
        base_name: req.args[0].clone(),
        platform: req.flags.value(platform).to_string(),
        orig_cmd: req.command.clone(),
        source_code: req.node.original.trim().to_string(),
        location: req.node.location(),
        comments,
        commands: Vec::new(),
    })
}

fn from_case_matches_as_case(command: &str, args: &[String]) -> bool {
    if args.len() < 3 {
        return true;
    }
    let c = crate::convert::util::casing(command);
    if c.is_lower() {
        args[1] == args[1].to_lowercase()
    } else if c.is_upper() {
        args[1] == args[1].to_uppercase()
    } else {
        // Mixed casing is ConsistentInstructionCasing's business.
        true
    }
}

fn doc_comment(comments: &[String], name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let prefix = format!("{name} ");
    comments.iter().find_map(|l| l.strip_prefix(&prefix)).unwrap_or("").to_string()
}

fn validate_definition_description(
    instruction: &str,
    keys: &[String],
    comments: &[String],
    location: Vec<Range>,
    lint: &mut Linter,
    config: &LintConfig,
) {
    let (Some(last), Some(first)) = (comments.last(), keys.first()) else { return };
    let word = last.split(' ').next().unwrap_or("");
    if keys.iter().any(|k| k == word) {
        return;
    }
    let example = if keys.len() > 1 { "<arg_key>" } else { first.as_str() };
    let msg = linter::msg::invalid_definition_description(instruction, example);
    lint.run_with(config, &linter::INVALID_DEFINITION_DESCRIPTION, location, Some(msg));
}

fn parse_onbuild(req: &mut Request<'_>) -> Result<Parsed, String> {
    if req.args.is_empty() {
        return Err(at_least_one("ONBUILD"));
    }
    req.flags.parse()?;
    let trigger = req.args[0].trim().to_uppercase();
    match trigger.as_str() {
        "ONBUILD" => return Err("Chaining ONBUILD via `ONBUILD ONBUILD` isn't allowed".into()),
        "MAINTAINER" | "FROM" => return Err(format!("{trigger} isn't allowed as an ONBUILD trigger")),
        _ => {}
    }
    let mut expression = strip_onbuild(&req.node.original).to_string();
    for h in &req.node.heredocs {
        expression.push('\n');
        expression.push_str(&h.content);
        expression.push_str(&h.name);
    }
    req.command(Instruction::Onbuild(OnbuildCommand { expression }))
}

/// `(?i)^\s*ONBUILD\s*` removed from the start of the line.
fn strip_onbuild(s: &str) -> &str {
    let is_s = |c: char| matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ');
    let t = s.trim_start_matches(is_s);
    match t.get(..7) {
        Some(w) if w.eq_ignore_ascii_case("onbuild") => t[7..].trim_start_matches(is_s),
        _ => s,
    }
}

fn handle_json_args(args: &[String], json: bool) -> Vec<String> {
    if args.is_empty() {
        return Vec::new();
    }
    if json {
        return args.to_vec();
    }
    vec![args.join(" ")]
}

fn shell_dependant(req: &Request<'_>) -> ShellDependantCmdLine {
    ShellDependantCmdLine {
        cmd_line: handle_json_args(&req.args, req.json()),
        files: req.node.heredocs.iter().map(|h| ShellInlineFile { name: h.name.clone(), data: h.content.clone(), chomp: h.chomp }).collect(),
        prepend_shell: !req.json(),
    }
}

fn parse_run(req: &mut Request<'_>) -> Result<Parsed, String> {
    // Registered in upstream's hook order: device, mount, network, security.
    let device = req.flags.add_strings("device");
    let mount = req.flags.add_strings("mount");
    let network = req.flags.add_string("network", "default");
    let security = req.flags.add_string("security", "sandbox");
    req.flags.parse()?;
    let f = &req.flags;
    let mut run = RunCommand {
        cmd: shell_dependant(req),
        flags_used: f.used(),
        mount_specs: f.values(mount).to_vec(),
        ..RunCommand::default()
    };
    for d in f.values(device) {
        run.devices.push(parse_device(d)?);
    }
    for m in &run.mount_specs {
        run.mounts.push(parse_mount(m, None)?);
    }
    run.network = f.value(network).to_string();
    if !matches!(run.network.as_str(), "default" | "none" | "host") {
        return Err(format!("invalid network mode {}", go_quote(&run.network)));
    }
    run.security = f.value(security).to_string();
    if !matches!(run.security.as_str(), "sandbox" | "insecure") {
        return Err(format!("security {} is not valid", go_quote(&run.security)));
    }
    req.command(Instruction::Run(run))
}

fn parse_healthcheck(req: &mut Request<'_>) -> Result<Parsed, String> {
    if req.args.is_empty() {
        return Err(at_least_one("HEALTHCHECK"));
    }
    let typ = req.args[0].to_uppercase();
    let args = &req.args[1..];
    if typ == "NONE" {
        if !args.is_empty() {
            return Err("HEALTHCHECK NONE takes no arguments".into());
        }
        let health = HealthConfig { test: vec![typ], ..HealthConfig::default() };
        return req.command(Instruction::HealthCheck(HealthCheckCommand { health }));
    }
    let f = &mut req.flags;
    let interval = f.add_string("interval", "");
    let timeout = f.add_string("timeout", "");
    let start_period = f.add_string("start-period", "");
    let start_interval = f.add_string("start-interval", "");
    let retries = f.add_string("retries", "");
    f.parse()?;
    if typ != "CMD" {
        return Err(format!("Unknown type {} in HEALTHCHECK (try CMD)", go_quote(&typ)));
    }
    let cmd = handle_json_args(args, req.json());
    if cmd.is_empty() {
        return Err("Missing command after HEALTHCHECK CMD".into());
    }
    let mut test = vec![if req.json() { typ } else { "CMD-SHELL".to_string() }];
    test.extend(cmd);
    let f = &req.flags;
    let mut health = HealthConfig {
        test,
        interval: opt_interval(f, interval)?,
        timeout: opt_interval(f, timeout)?,
        start_period: opt_interval(f, start_period)?,
        start_interval: opt_interval(f, start_interval)?,
        retries: 0,
    };
    let r = f.value(retries);
    if !r.is_empty() {
        let n = parse_go_int(r, 32)?;
        if n < 0 {
            return Err(format!("--retries cannot be negative ({n})"));
        }
        health.retries = n as i32;
    }
    req.command(Instruction::HealthCheck(HealthCheckCommand { health }))
}

/// A duration flag: empty or 0 is unset; anything under a millisecond fails.
fn opt_interval(f: &BFlags, i: usize) -> Result<Duration, String> {
    let s = f.value(i);
    if s.is_empty() {
        return Ok(Duration::ZERO);
    }
    let d = parse_go_duration(s)?;
    if d == 0 {
        return Ok(Duration::ZERO);
    }
    if d < 1_000_000 {
        return Err(format!("Interval {} cannot be less than 1ms", go_quote(f.name(i))));
    }
    Ok(Duration::from_nanos(d as u64))
}

/// `strconv.ParseInt(s, 10, bits)` with its error texts.
fn parse_go_int(s: &str, bits: u32) -> Result<i64, String> {
    let err = |what: &str| format!("strconv.ParseInt: parsing {}: {what}", go_quote(s));
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(err("invalid syntax"));
    }
    let max = 1i128 << (bits - 1);
    let mut v: i128 = 0;
    for c in digits.bytes() {
        v = (v * 10 + i128::from(c - b'0')).min(max + 1);
    }
    let v = if neg { -v } else { v };
    if v >= max || v < -max {
        return Err(err("value out of range"));
    }
    Ok(v as i64)
}

/// `time.ParseDuration`, in nanoseconds, with its error texts.
fn parse_go_duration(orig: &str) -> Result<i64, String> {
    let invalid = || format!("time: invalid duration {}", time_quote(orig));
    let mut s = orig;
    let mut neg = false;
    if let Some(c @ (b'-' | b'+')) = s.as_bytes().first().copied() {
        neg = c == b'-';
        s = &s[1..];
    }
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    const LIMIT: u64 = 1 << 63;
    let mut d: u64 = 0;
    while !s.is_empty() {
        let b = s.as_bytes();
        if !(b[0] == b'.' || b[0].is_ascii_digit()) {
            return Err(invalid());
        }
        // The integer part.
        let n = b.iter().take_while(|c| c.is_ascii_digit()).count();
        let mut v: u64 = 0;
        for &c in &b[..n] {
            if v > LIMIT / 10 {
                return Err(invalid());
            }
            v = v * 10 + u64::from(c - b'0');
            if v > LIMIT {
                return Err(invalid());
            }
        }
        let pre = n > 0;
        s = &s[n..];
        // The fraction.
        let (mut f, mut scale, mut post) = (0u64, 1f64, false);
        if s.as_bytes().first() == Some(&b'.') {
            s = &s[1..];
            let b = s.as_bytes();
            let n = b.iter().take_while(|c| c.is_ascii_digit()).count();
            let mut overflow = false;
            for &c in &b[..n] {
                if overflow {
                    continue;
                }
                if f > (LIMIT - 1) / 10 {
                    overflow = true;
                    continue;
                }
                let y = f * 10 + u64::from(c - b'0');
                if y > LIMIT {
                    overflow = true;
                    continue;
                }
                f = y;
                scale *= 10.0;
            }
            post = n > 0;
            s = &s[n..];
        }
        if !pre && !post {
            return Err(invalid());
        }
        let ulen = s.bytes().take_while(|&c| !(c == b'.' || c.is_ascii_digit())).count();
        if ulen == 0 {
            return Err(format!("time: missing unit in duration {}", time_quote(orig)));
        }
        let u = &s[..ulen];
        s = &s[ulen..];
        let unit: u64 = match u {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(format!("time: unknown unit {} in duration {}", time_quote(u), time_quote(orig))),
        };
        if v > LIMIT / unit {
            return Err(invalid());
        }
        v *= unit;
        if f > 0 {
            v += (f as f64 * (unit as f64 / scale)) as u64;
            if v > LIMIT {
                return Err(invalid());
            }
        }
        d += v;
        if d > LIMIT {
            return Err(invalid());
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    if d > LIMIT - 1 {
        return Err(invalid());
    }
    Ok(d as i64)
}

/// The `time` package's own quoting: non-ASCII and control bytes as `\xNN`.
fn time_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if !c.is_ascii() || c < ' ' {
            let mut b = [0; 4];
            for byte in c.encode_utf8(&mut b).bytes() {
                out.push_str(&format!("\\x{byte:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn parse_arg(req: &Request<'_>) -> Result<ArgCommand, String> {
    if req.args.is_empty() {
        return Err(at_least_one("ARG"));
    }
    let mut args = Vec::new();
    for a in &req.args {
        let (key, value) = match a.split_once('=') {
            Some(("", _)) => return Err("ARG names can not be blank".into()),
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (a.clone(), None),
        };
        let doc_comment = doc_comment(&req.node.prev_comment, &key);
        args.push(KeyValuePairOptional { key, value, doc_comment });
    }
    Ok(ArgCommand { args })
}

/// Builder flags (`--name=value`) as upstream's BFlags reads them.
struct BFlags {
    args: Vec<String>,
    flags: Vec<Flag>,
    /// Indexes into `flags`, in the order first used.
    used: Vec<usize>,
}

#[derive(PartialEq)]
enum FlagType {
    Bool,
    String,
    Strings,
}

struct Flag {
    name: &'static str,
    kind: FlagType,
    value: String,
    values: Vec<String>,
}

impl BFlags {
    fn new(args: Vec<String>) -> BFlags {
        BFlags { args, flags: Vec::new(), used: Vec::new() }
    }

    fn add(&mut self, name: &'static str, kind: FlagType, value: &str) -> usize {
        self.flags.push(Flag { name, kind, value: value.to_string(), values: Vec::new() });
        self.flags.len() - 1
    }

    fn add_bool(&mut self, name: &'static str, def: bool) -> usize {
        self.add(name, FlagType::Bool, if def { "true" } else { "false" })
    }

    fn add_string(&mut self, name: &'static str, def: &str) -> usize {
        self.add(name, FlagType::String, def)
    }

    fn add_strings(&mut self, name: &'static str) -> usize {
        self.add(name, FlagType::Strings, "")
    }

    fn value(&self, i: usize) -> &str {
        &self.flags[i].value
    }

    fn values(&self, i: usize) -> &[String] {
        &self.flags[i].values
    }

    fn name(&self, i: usize) -> &str {
        self.flags[i].name
    }

    fn is_used(&self, i: usize) -> bool {
        self.used.contains(&i)
    }

    /// Names of the flags given, sorted.
    fn used(&self) -> Vec<String> {
        let mut v: Vec<String> = self.used.iter().map(|&i| self.flags[i].name.to_string()).collect();
        v.sort();
        v
    }

    fn parse(&mut self) -> Result<(), String> {
        for a in std::mem::take(&mut self.args) {
            if a == "--" {
                // POSIX: `--` ends the options.
                return Ok(());
            }
            let Some(body) = a.strip_prefix("--") else {
                return Err(format!("arg should start with -- : {a}"));
            };
            let (arg, value) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (body, None),
            };
            let flag_name = || format!("--{arg}");
            let Some(i) = self.flags.iter().position(|f| f.name == arg) else {
                let names: Vec<&str> = self.flags.iter().map(|f| f.name).collect();
                return Err(suggest::wrap(format!("unknown flag: {}", flag_name()), arg, &names, true));
            };
            if self.used.contains(&i) && self.flags[i].kind != FlagType::Strings {
                return Err(format!("duplicate flag specified: {}", flag_name()));
            }
            if !self.used.contains(&i) {
                self.used.push(i);
            }
            let flag = &mut self.flags[i];
            match flag.kind {
                FlagType::Bool => {
                    if value == Some("") {
                        return Err(format!("missing a value on flag: {}", flag_name()));
                    }
                    let v = value.unwrap_or("");
                    match v.to_lowercase().as_str() {
                        "true" | "" => flag.value = "true".into(),
                        "false" => flag.value = "false".into(),
                        _ => return Err(format!("expecting boolean value for flag {}, not: {v}", flag_name())),
                    }
                }
                FlagType::String => match value {
                    Some(v) => flag.value = v.to_string(),
                    None => return Err(format!("missing a value on flag: {}", flag_name())),
                },
                FlagType::Strings => match value {
                    Some(v) => flag.values.push(v.to_string()),
                    None => return Err(format!("missing a value on flag: {}", flag_name())),
                },
            }
        }
        Ok(())
    }
}

/// One CSV record as `go-csvvalue` reads it (comma separated, `"` quoting).
fn csv_fields(line: &str) -> Result<Vec<String>, String> {
    let mut line = line.strip_suffix('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).unwrap_or(line);
    if line.is_empty() {
        return Err("EOF".into());
    }
    let parse_err = |pos: usize, what: &str| format!("parse error on line 1, column {}: {what}", pos + 1);
    let mut out: Vec<String> = Vec::new();
    let mut pos = 0;
    'field: loop {
        if !line.starts_with('"') {
            let i = line.find(',');
            let field = &line[..i.unwrap_or(line.len())];
            if let Some(j) = field.find('"') {
                return Err(parse_err(pos + j, "bare \" in non-quoted-field"));
            }
            out.push(field.to_string());
            match i {
                Some(i) => {
                    line = &line[i + 1..];
                    pos += i + 1;
                    continue;
                }
                None => break,
            }
        }
        line = &line[1..];
        pos += 1;
        let mut half_open = false;
        loop {
            let Some(i) = line.find('"') else {
                return Err(parse_err(pos, "extraneous or missing \" in quoted-field"));
            };
            if half_open {
                if let Some(last) = out.last_mut() {
                    last.push_str(&line[..i]);
                }
            } else {
                out.push(line[..i].to_string());
            }
            line = &line[i + 1..];
            pos += i + 1;
            match line.chars().next() {
                Some('"') => {
                    if let Some(last) = out.last_mut() {
                        last.push('"');
                    }
                    line = &line[1..];
                    pos += 1;
                    half_open = true;
                }
                Some(',') => {
                    line = &line[1..];
                    pos += 1;
                    continue 'field;
                }
                None => break 'field,
                Some(_) => return Err(parse_err(pos - 1, "extraneous or missing \" in quoted-field")),
            }
        }
    }
    Ok(out)
}

/// `units.RAMInBytes`: a number with an optional binary suffix (k, m, g, t,
/// p; with b or ib after it).
pub fn ram_in_bytes(s: &str) -> Option<i64> {
    let sep = s.rfind(|c: char| c.is_ascii_digit() || c == '.' || c == ' ')?;
    let (num, sfx) = if s.as_bytes()[sep] != b' ' { (&s[..=sep], &s[sep + 1..]) } else { (&s[..sep], &s[sep + 1..]) };
    let size: f64 = num.parse().ok()?;
    if size < 0.0 {
        return None;
    }
    if sfx.is_empty() {
        return Some(size as i64);
    }
    if sfx.len() > 3 {
        return None;
    }
    let sfx = sfx.to_lowercase();
    let b = sfx.as_bytes();
    if b[0] == b'b' {
        return (b.len() == 1).then_some(size as i64);
    }
    let mul: i64 = match b[0] {
        b'k' => 1 << 10,
        b'm' => 1 << 20,
        b'g' => 1 << 30,
        b't' => 1 << 40,
        b'p' => 1 << 50,
        _ => return None,
    };
    if (b.len() == 2 && b[1] != b'b') || (b.len() == 3 && &sfx[1..] != "ib") {
        return None;
    }
    Some((size * mul as f64) as i64)
}

/// `strconv.ParseUint(s, base, 32)`, the error left to the caller.
fn parse_u32(s: &str, base: u32) -> Option<u64> {
    if s.is_empty() || !s.chars().all(|c| c.is_digit(base)) {
        return None;
    }
    u32::from_str_radix(s, base).ok().map(u64::from)
}

const MOUNT_KEYS: &[&str] = &[
    "type", "from", "source", "target", "readonly", "id", "sharing", "required", "size", "mode", "uid", "gid", "src", "dst",
    "destination", "ro", "rw", "readwrite", "env",
];

/// Parses a `--mount` value. Without an expander only defaults and `from`
/// are set, as the instruction parse does; the converter passes one.
pub fn parse_mount(spec: &str, mut expander: Option<Expander<'_>>) -> Result<Mount, String> {
    let fields = csv_fields(spec).map_err(|e| format!("failed to parse csv mounts: {e}"))?;
    let mut m = Mount::default();
    let mut ro_auto = true;
    for field in &fields {
        let (key, value) = match field.split_once('=') {
            Some((k, v)) => (k.to_lowercase(), Some(v)),
            None => (field.to_lowercase(), None),
        };
        let Some(value) = value else {
            if expander.is_none() {
                continue;
            }
            match key.as_str() {
                "readonly" | "ro" => {
                    m.read_only = true;
                    ro_auto = false;
                }
                "readwrite" | "rw" => {
                    m.read_only = false;
                    ro_auto = false;
                }
                "required" if matches!(m.mount_type, MountType::Secret | MountType::Ssh) => m.required = true,
                "required" => return Err(format!("unexpected key '{key}' for mount type '{}'", m.mount_type.as_str())),
                _ => return Err(format!("invalid field '{field}' must be a key=value pair")),
            }
            continue;
        };
        let value = match expander.as_mut() {
            Some(x) => x(value)?,
            None if key == "from" => {
                if value.find('$').is_some_and(|i| i != value.len() - 1) {
                    return Err(format!("'{key}' doesn't support variable expansion, define alias stage instead"));
                }
                value.to_string()
            }
            // Read for real once the converter can expand it.
            None => continue,
        };
        let bad = || format!("invalid value for {key}: {value}");
        let wrong_type = || format!("unexpected key '{key}' for mount type '{}'", m.mount_type.as_str());
        match key.as_str() {
            "type" => {
                m.mount_type = match value.to_lowercase().as_str() {
                    "bind" => MountType::Bind,
                    "cache" => MountType::Cache,
                    "tmpfs" => MountType::Tmpfs,
                    "secret" => MountType::Secret,
                    "ssh" => MountType::Ssh,
                    _ => {
                        let msg = format!("unsupported mount type {}", go_quote(&value));
                        return Err(suggest::wrap(msg, &value, &["bind", "cache", "tmpfs", "secret", "ssh"], true));
                    }
                }
            }
            "from" => m.from = value,
            "source" | "src" => m.source = value,
            "target" | "dst" | "destination" => m.target = value,
            "readonly" | "ro" => {
                m.read_only = linter::parse_go_bool(&value).ok_or_else(bad)?;
                ro_auto = false;
            }
            "readwrite" | "rw" => {
                m.read_only = !linter::parse_go_bool(&value).ok_or_else(bad)?;
                ro_auto = false;
            }
            "required" => {
                if !matches!(m.mount_type, MountType::Secret | MountType::Ssh) {
                    return Err(wrong_type());
                }
                m.required = linter::parse_go_bool(&value).ok_or_else(bad)?;
            }
            "size" => {
                if m.mount_type != MountType::Tmpfs {
                    return Err(wrong_type());
                }
                m.size_limit = ram_in_bytes(&value).ok_or_else(bad)?;
            }
            "id" => m.cache_id = value,
            "sharing" => {
                m.cache_sharing = Some(match value.to_lowercase().as_str() {
                    "shared" => ShareMode::Shared,
                    "private" => ShareMode::Private,
                    "locked" => ShareMode::Locked,
                    _ => {
                        let msg = format!("unsupported sharing value {}", go_quote(&value));
                        return Err(suggest::wrap(msg, &value, &["shared", "private", "locked"], true));
                    }
                })
            }
            "mode" => m.mode = Some(parse_u32(&value, 8).ok_or_else(|| format!("invalid value {value} for mode"))?),
            "uid" => m.uid = Some(parse_u32(&value, 10).ok_or_else(|| format!("invalid value {value} for uid"))?),
            "gid" => m.gid = Some(parse_u32(&value, 10).ok_or_else(|| format!("invalid value {value} for gid"))?),
            "env" => m.env = Some(value),
            _ => return Err(suggest::wrap(format!("unexpected key '{key}' in '{field}'"), &key, MOUNT_KEYS, true)),
        }
    }
    let t = m.mount_type;
    if !matches!(t, MountType::Secret | MountType::Ssh | MountType::Cache) {
        for (set, what) in [(m.mode.is_some(), "mode"), (m.uid.is_some(), "uid"), (m.gid.is_some(), "gid")] {
            if set {
                return Err(format!("{what} not allowed for {} type mounts", go_quote(t.as_str())));
            }
        }
    }
    if ro_auto {
        m.read_only = !matches!(t, MountType::Cache | MountType::Tmpfs);
    }
    if t == MountType::Secret {
        if !m.from.is_empty() {
            return Err("secret mount should not have a from".into());
        }
        if m.cache_sharing.is_some() {
            return Err("secret mount should not define sharing".into());
        }
        if m.source.is_empty() && m.target.is_empty() && m.cache_id.is_empty() {
            return Err("invalid secret mount. one of source, target required".into());
        }
        if !m.source.is_empty() && !m.cache_id.is_empty() {
            return Err("both source and id can't be set".into());
        }
    }
    if m.cache_sharing.is_some() && t != MountType::Cache {
        return Err(format!("invalid cache sharing set for {} mount", t.as_str()));
    }
    Ok(m)
}

/// Parses a `--device` value.
pub fn parse_device(spec: &str) -> Result<Device, String> {
    let fields = csv_fields(spec).map_err(|e| format!("failed to parse csv devices: {e}"))?;
    let mut d = Device::default();
    for field in &fields {
        let Some((k, value)) = field.split_once('=') else {
            if field.eq_ignore_ascii_case("required") {
                d.required = true;
            } else if d.name.is_empty() {
                d.name = field.clone();
            } else {
                return Err(format!("invalid field '{field}' must be a key=value pair"));
            }
            continue;
        };
        let key = k.to_lowercase();
        match key.as_str() {
            "name" => {
                if !d.name.is_empty() {
                    return Err(format!("device name already set to {}", d.name));
                }
                d.name = value.to_string();
            }
            "required" => d.required = linter::parse_go_bool(value).ok_or_else(|| format!("invalid value for {key}: {value}"))?,
            _ if d.name.is_empty() => d.name = field.clone(),
            _ => return Err(suggest::wrap(format!("unexpected key '{key}' in '{field}'"), &key, &["name", "required"], true)),
        }
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (d) flag_name: 10k `--mount` flags parsed, where the `--name` text is
    /// only ever needed on an error.
    #[test]
    #[ignore]
    fn flag_name_bench() {
        let mut times = Vec::new();
        for _ in 0..15 {
            let args: Vec<String> = (0..10_000).map(|i| format!("--mount=type=cache,target=/x{i}")).collect();
            let mut f = BFlags::new(args);
            f.add_strings("mount");
            let t = std::time::Instant::now();
            f.parse().unwrap();
            times.push(t.elapsed());
        }
        times.sort();
        println!("(d) 10k flags: median {:?} all {:?}", times[7], times);
    }
}
