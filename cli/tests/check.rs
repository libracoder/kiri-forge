use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

// The expected texts below were taken from `docker buildx build --check`
// (buildx v0.38.1 with BuildKit v0.33.1) run on the same Dockerfiles.

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kiri-forge"))
}

/// A temporary folder, removed when dropped.
struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!("kiri-forge-cli-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn with(name: &str, content: impl AsRef<[u8]>) -> Tmp {
        let t = Tmp::new(name);
        std::fs::write(t.0.join("Dockerfile"), content).unwrap();
        t
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn s(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_in(cwd: Option<&Path>, args: &[&str], stdin: Option<&str>) -> Output {
    let mut c = bin();
    c.args(args).stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn run(args: &[&str], stdin: Option<&str>) -> Output {
    run_in(None, args, stdin)
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

const RULE: &str = "--------------------\n";
const CASING: &str = "WARNING: FromAsCasing - https://docs.docker.com/go/dockerfile/rule/from-as-casing/\n'as' and 'FROM' keywords' casing do not match\n";
const EMPTY_CONT: &str = "WARNING: NoEmptyContinuation - https://docs.docker.com/go/dockerfile/rule/no-empty-continuation/\nEmpty continuation line\n";

#[test]
fn clean_dockerfile_exits_zero() {
    let d = Tmp::with("clean", "FROM alpine AS base\nRUN echo hi\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(out(&o), "Check complete, no warnings found.\n");
    assert!(o.stderr.is_empty());
}

#[test]
fn casing_warning_matches_buildx() {
    let d = Tmp::with("casing", "FROM scratch as base\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(out(&o), format!("Check complete, 1 warning has been found!\n\n{CASING}Dockerfile:1\n{RULE}   1 | >>> FROM scratch as base\n   2 |     \n{RULE}"));
    assert!(o.stderr.is_empty());
}

#[test]
fn no_final_newline_has_no_empty_context_line() {
    let d = Tmp::with("noeol", "FROM scratch as base");
    let o = run(&["check", d.s()], None);
    assert_eq!(out(&o), format!("Check complete, 1 warning has been found!\n\n{CASING}Dockerfile:1\n{RULE}   1 | >>> FROM scratch as base\n{RULE}"));
}

#[test]
fn syntax_error_goes_to_stderr_like_buildx() {
    let d = Tmp::with("syntax", "FROM scratch AS a\nRUN true\nFROM scratch AS b\nBOGUS x\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "{}", out(&o));
    assert_eq!(err(&o), format!("ERROR: dockerfile parse error on line 4: unknown instruction: BOGUS\nDockerfile:4\n{RULE}   2 |     RUN true\n   3 |     FROM scratch AS b\n   4 | >>> BOGUS x\n   5 |     \n{RULE}\n"));
}

#[test]
fn empty_dockerfile_is_an_error() {
    let d = Tmp::with("empty", "");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert!(err(&o).starts_with("ERROR: the Dockerfile cannot be empty\n"), "{}", err(&o));
}

#[test]
fn comments_only_has_no_stages() {
    let d = Tmp::with("comments", "# nothing here\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(err(&o), format!("ERROR: file with no instructions\nDockerfile:1\n{RULE}   1 | >>> # nothing here\n   2 |     \n{RULE}\n"));
}

#[test]
fn no_stages_keeps_earlier_warnings() {
    // An ARG with an empty continuation warns, and there is still no stage.
    let d = Tmp::with("nostage-warn", "ARG A=1 \\\n\n  B=2\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).starts_with("Check complete, 1 warning has been found!\n\nWARNING: NoEmptyContinuation"), "{}", out(&o));
    assert!(err(&o).starts_with("ERROR: dockerfile contains no stages to build\n"), "{}", err(&o));
    let o = run(&["check", "--format", "json", d.s()], None);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(v[0]["rule"], "NoEmptyContinuation");
    assert_eq!(v[1]["level"], "error");
}

#[test]
fn invalid_check_directive() {
    let d = Tmp::with("directive", "# check=skip\nFROM scratch\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).starts_with("ERROR: failed to parse check options"), "{}", err(&o));
}

#[test]
fn empty_continuation_warning_and_skip() {
    let d = Tmp::with("cont", "FROM scratch\nRUN echo a \\\n  # c\n\n  b\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(out(&o), format!("Check complete, 1 warning has been found!\n\n{EMPTY_CONT}Dockerfile:5\n{RULE}   3 |       # c\n   4 |     \n   5 | >>>   b\n   6 |     \n{RULE}"));
    let o = run(&["check", "-f", "-"], Some("# check=skip=NoEmptyContinuation\nFROM scratch\nRUN echo a \\\n\n  b\n"));
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(out(&o), "Check complete, no warnings found.\n");
}

#[test]
fn warnings_are_sorted_by_line_and_counted() {
    let d = Tmp::with("two", "FROM scratch\nRUN echo a \\\n\n  b\nFROM scratch as x\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(out(&o), format!("Check complete, 2 warnings have been found!\n\n{EMPTY_CONT}Dockerfile:4\n{RULE}   2 |     RUN echo a \\\n   3 |     \n   4 | >>>   b\n   5 |     FROM scratch as x\n   6 |     \n{RULE}\n{CASING}Dockerfile:5\n{RULE}   3 |     \n   4 |       b\n   5 | >>> FROM scratch as x\n   6 |     \n{RULE}"));
}

#[test]
fn warning_and_multi_line_error_together() {
    let d = Tmp::with("both", "FROM scratch as a\nRUN true \\\n  \n  && true\nCOPY --from=a \\\n  --from=a x y\nRUN z\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    let expect_out = format!("Check complete, 2 warnings have been found!\n\n{CASING}Dockerfile:1\n{RULE}   1 | >>> FROM scratch as a\n   2 |     RUN true \\\n   3 |       \n{RULE}\n{EMPTY_CONT}Dockerfile:4\n{RULE}   2 |     RUN true \\\n   3 |       \n   4 | >>>   && true\n   5 |     COPY --from=a \\\n   6 |       --from=a x y\n{RULE}\n");
    assert_eq!(out(&o), expect_out);
    assert_eq!(err(&o), format!("ERROR: dockerfile parse error on line 5: duplicate flag specified: --from\nDockerfile:5\n{RULE}   4 |       && true\n   5 | >>> COPY --from=a \\\n   6 | >>>   --from=a x y\n   7 |     RUN z\n{RULE}\n"));
}

#[test]
fn multi_line_instruction_marks_every_line() {
    let d = Tmp::with("multi", "FROM scratch AS a\nCOPY --from=a --from=a \\\n  x \\\n  y\nRUN true\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(err(&o), format!("ERROR: dockerfile parse error on line 2: duplicate flag specified: --from\nDockerfile:2\n{RULE}   1 |     FROM scratch AS a\n   2 | >>> COPY --from=a --from=a \\\n   3 | >>>   x \\\n   4 | >>>   y\n   5 |     RUN true\n{RULE}\n"));
}

#[test]
fn json_format() {
    let d = Tmp::with("json", "FROM alpine as base\n");
    let o = run(&["check", "--format", "json", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v[0]["rule"], "FromAsCasing");
    assert_eq!(v[0]["level"], "warning");
    assert_eq!(v[0]["file"], "Dockerfile");
    assert_eq!(v[0]["locations"][0]["start_line"], 1);
    assert!(o.stderr.is_empty());
}

#[test]
fn json_clean_is_empty_list() {
    let d = Tmp::with("json-clean", "FROM alpine\n");
    let o = run(&["check", "--format", "json", d.s()], None);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(out(&o), "[]\n");
}

#[test]
fn json_error_has_level_error_and_null_rule() {
    let d = Tmp::with("json-err", "FROM alpine\nBOGUS thing\n");
    let o = run(&["check", "--format", "json", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v[0]["level"], "error");
    assert!(v[0]["rule"].is_null());
    assert!(v[0]["url"].is_null());
    assert_eq!(v[0]["locations"][0]["start_line"], 2);
    assert_eq!(v[0]["locations"][0]["end_line"], 2);
}

#[test]
fn json_multi_line_error_keeps_ranges_with_end_not_before_start() {
    let d = Tmp::with("json-multi", "FROM scratch AS a\nCOPY --from=a --from=a \\\n  x \\\n  y\n");
    let o = run(&["check", "--format", "json", d.s()], None);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    for l in v[0]["locations"].as_array().unwrap() {
        assert!(l["end_line"].as_u64() >= l["start_line"].as_u64(), "{l}");
    }
    let last = v[0]["locations"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["end_line"], 4);
}

#[test]
fn stdin_input() {
    let o = run(&["check", "-f", "-"], Some("FROM alpine as base\n"));
    assert_eq!(o.status.code(), Some(1));
    // buildx names a Dockerfile read from stdin "stdin".
    assert!(out(&o).contains("\nstdin:1\n"), "{}", out(&o));
    let o = run(&["check", "-f", "-"], Some("FROM alpine\n"));
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn check_directive_skips_rule() {
    let o = run(&["check", "-f", "-"], Some("# check=skip=FromAsCasing\nFROM alpine as base\n"));
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
}

#[test]
fn file_flag_shows_the_path_as_given() {
    let d = Tmp::new("fflag");
    std::fs::create_dir_all(d.path().join("sub")).unwrap();
    std::fs::write(d.path().join("sub/Containerfile"), "FROM scratch as base\n").unwrap();
    let o = run_in(Some(d.path()), &["check", "-f", "sub/Containerfile"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).contains("\nsub/Containerfile:1\n"), "{}", out(&o));
    let o = run_in(Some(d.path()), &["check", "--format", "json", "-f", "sub/Containerfile"], None);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v[0]["file"], "sub/Containerfile");
}

#[test]
fn default_context_is_current_directory() {
    let d = Tmp::with("cwd", "FROM scratch as base\n");
    let o = run_in(Some(d.path()), &["check"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(out(&o).contains("\nDockerfile:1\n"), "{}", out(&o));
}

#[test]
fn invalid_utf8_does_not_panic() {
    let d = Tmp::with("utf8", b"FROM scratch as base\n# \xff\xfe bytes\nRUN true\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(out(&o).contains("FromAsCasing"));
    assert!(out(&o).contains("# \u{fffd}\u{fffd} bytes"), "{}", out(&o));
}

#[test]
fn crlf_lines_are_kept_as_buildx_prints_them() {
    let d = Tmp::with("crlf", "FROM scratch as a\r\nRUN true\r\n");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(out(&o), format!("Check complete, 1 warning has been found!\n\n{CASING}Dockerfile:1\n{RULE}   1 | >>> FROM scratch as a\r\n   2 |     RUN true\r\n   3 |     \n{RULE}"));
}

#[test]
fn oversize_file_exits_two() {
    let d = Tmp::new("big");
    let f = std::fs::File::create(d.path().join("Dockerfile")).unwrap();
    f.set_len(16 * 1024 * 1024 + 1).unwrap();
    drop(f);
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    assert_eq!(err(&o), "kiri-forge: failed to read dockerfile: Dockerfile exceeds maximum allowed size of 16777216 bytes\n");
}

#[test]
fn directory_as_file_exits_two() {
    let d = Tmp::new("dirfile");
    let o = run(&["check", "-f", d.s()], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("is a directory"), "{}", err(&o));
}

#[test]
fn invalid_format_exits_two() {
    let d = Tmp::with("fmt", "FROM scratch\n");
    assert_eq!(run(&["check", "--format", "yaml", d.s()], None).status.code(), Some(2));
}

#[test]
fn missing_file_exits_two() {
    let o = run(&["check", "-f", "/nonexistent/Dockerfile"], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("/nonexistent/Dockerfile"));
}

#[test]
fn usage_error_exits_two() {
    assert_eq!(run(&["frobnicate"], None).status.code(), Some(2));
}

#[test]
fn version_command_and_flag() {
    let o = run(&["version"], None);
    assert_eq!(o.status.code(), Some(0));
    assert!(out(&o).starts_with("kiri-forge "));
    let o = run(&["--version"], None);
    assert_eq!(o.status.code(), Some(0));
    assert!(out(&o).starts_with("kiri-forge "));
}

#[test]
fn version_with_closed_stdout_does_not_panic() {
    let mut child = bin().arg("version").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop(child.stdout.take());
    let o = child.wait_with_output().unwrap();
    assert!(matches!(o.status.code(), Some(0 | 2)), "{:?} {}", o.status, err(&o));
}

#[test]
fn plan_arg_is_routed_to_serve() {
    // `__plan` is not a subcommand: it goes to the planner child before
    // argument parsing. With no request on stdin it fails its own way, but
    // never with clap's usage error.
    let o = run(&["__plan"], None);
    let e = err(&o);
    assert!(!e.contains("unrecognized subcommand") && !e.contains("Usage:"), "{e}");
}

// Errors with no location, as buildx v0.38.1 prints them (checked on m2max,
// 22 Nov 2026): "ERROR: <message>", then a blank line, on stderr.
#[test]
fn empty_dockerfile_error_matches_buildx() {
    let d = Tmp::with("empty-exact", "");
    let o = run(&["check", d.s()], None);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(err(&o), "ERROR: the Dockerfile cannot be empty\n\n");
}

#[test]
fn bad_check_option_error_matches_buildx() {
    let o = run(&["check", "-f", "-"], Some("# check=bogus=1\nFROM scratch\n"));
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(err(&o), "ERROR: failed to parse check options: invalid check option \"bogus\"\n\n");
}
