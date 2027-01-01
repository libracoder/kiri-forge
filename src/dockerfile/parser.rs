//! The Dockerfile parser: lines, comments, continuations, heredocs and the
//! per-instruction argument shapes, into the node tree BuildKit builds.
//!
//! Ported from BuildKit v0.33.1 `frontend/dockerfile/parser/parser.go`,
//! `line_parsers.go`, `split_command.go` and `errors.go` (Apache-2.0,
//! Copyright The BuildKit Authors). The tree keeps BuildKit's odd shape on
//! purpose: the instruction parser and the error locations are defined on it.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use std::fmt;

use super::quote::{go_quote, go_quote_bytes};
use super::shell::{Lex, NoEnv};

/// A point in the Dockerfile. Lines count from 1 as BuildKit reports them;
/// the character is always 0 in this BuildKit, kept so ranges compare whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    pub line: usize,
    pub character: usize,
}

/// A stretch of the Dockerfile. BuildKit gives one range per line, so a
/// three-line RUN has three ranges; clients draw the snippet from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Range {
    pub start: Position,
    pub end: Position,
}

impl Range {
    /// The one-line range BuildKit uses everywhere.
    pub fn line(line: usize) -> Range {
        Range { start: Position { line, character: 0 }, end: Position { line, character: 0 } }
    }
}

/// One range per line from `start` to `end`, as `toRanges` makes them: an
/// end before the start means a single line.
pub fn to_ranges(start: usize, end: usize) -> Vec<Range> {
    let end = end.max(start);
    (start..=end).map(Range::line).collect()
}

/// A parse failure with the text BuildKit prints and the places it points
/// at. Each `WithLocation` call upstream adds one list, innermost first; the
/// client shows the Dockerfile snippet for them, so they are kept apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    pub locations: Vec<Vec<Range>>,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Error {
        Error { message: message.into(), locations: Vec::new() }
    }

    pub(crate) fn at(message: impl Into<String>, start: usize, end: usize) -> Error {
        Error { message: message.into(), locations: vec![to_ranges(start, end)] }
    }

    /// Adds a location the way `parser.WithLocation` does (appending), so
    /// an inner error keeps its own place first.
    pub fn with_location(mut self, location: Vec<Range>) -> Error {
        self.locations.push(location);
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// A node of BuildKit's parse tree. The root's children are the
/// instructions; an instruction's `next` holds its arguments in order (for
/// ENV and LABEL in key, value, separator triples). ONBUILD keeps its
/// trigger as the only child of a single `next` node with an empty value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Node {
    /// The instruction word as written (case kept), or an argument.
    pub value: String,
    /// The argument's bytes when they are not UTF-8 (`value` then has a
    /// U+FFFD per bad byte); the dump prints them as Go does, `\xff`.
    pub raw_value: Option<Vec<u8>>,
    pub next: Vec<Node>,
    pub children: Vec<Node>,
    /// Heredoc bodies collected after the instruction line, in order.
    pub heredocs: Vec<Heredoc>,
    /// Set when the arguments were a JSON array (exec form); upstream's
    /// `attributes["json"]`, the only attribute there is.
    pub json: bool,
    /// The joined logical line, continuations removed.
    pub original: String,
    /// Leading `--flag` words, only on instruction nodes.
    pub flags: Vec<String>,
    pub start_line: usize,
    pub end_line: usize,
    /// Comment lines right above the instruction, for doc comments and
    /// per-instruction `# check=` settings.
    pub prev_comment: Vec<String>,
}

/// A heredoc found on an instruction line, with its body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heredoc {
    pub name: String,
    pub file_descriptor: u64,
    /// False when any part of the delimiter word was quoted: then COPY/ADD
    /// keep the body literal.
    pub expand: bool,
    /// `<<-`: leading tabs are stripped later, not here.
    pub chomp: bool,
    /// The body exactly as read, line endings included.
    pub content: String,
}

/// A warning the parser itself raises (empty continuation lines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub short: String,
    pub detail: Vec<String>,
    pub url: String,
    pub location: Range,
}

/// What `parser.Parse` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseResult {
    pub ast: Node,
    /// `\` or `` ` ``, from the `# escape=` directive.
    pub escape_token: char,
    pub warnings: Vec<Warning>,
}

/// Parses a Dockerfile.
pub fn parse(input: &[u8]) -> Result<ParseResult, Error> {
    match parse_keep_partial(input) {
        (Some(res), None) => Ok(res),
        (_, Some(err)) => Err(err),
        (None, None) => Err(Error::new("file with no instructions")),
    }
}

const URL_NO_EMPTY_CONTINUATION: &str = "https://docs.docker.com/go/dockerfile/rule/no-empty-continuation/";

/// Parses a Dockerfile and keeps what was read when a line is too long:
/// upstream returns both the tree up to that line and the error.
pub fn parse_keep_partial(input: &[u8]) -> (Option<ParseResult>, Option<Error>) {
    let (lines, too_long) = scan_lines(input);
    let mut d = Directives::new();
    let mut current_line = 0;
    let mut root = Node::default();
    let mut started = false;
    let mut warnings = Vec::new();
    let mut comments: Vec<String> = Vec::new();
    let mut it = 0;
    while it < lines.len() {
        let mut bytes_read = lines[it];
        it += 1;
        if current_line == 0 {
            bytes_read = bytes_read.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes_read);
        }
        if is_comment(bytes_read) {
            // Upstream drops the first byte, not the `#`: an indented
            // comment keeps its `#` in the text.
            let c = go_string(&bytes_read[1..]);
            let c = c.trim();
            if c.is_empty() {
                comments.clear();
            } else {
                comments.push(c.to_string());
            }
        }
        let (line, directive_ok) = match d.process_line(bytes_read, true) {
            Ok(r) => r,
            Err(e) => return (None, Some(Error::at(e, current_line, 0))),
        };
        // A directive is not a comment of the next instruction.
        if directive_ok {
            comments.pop();
        }
        current_line += 1;
        let start_line = current_line;
        let (line, mut end_of_line) = trim_continuation(line, d.escape);
        if end_of_line && line.is_empty() {
            continue;
        }
        let mut buf = line.to_vec();
        let mut has_empty_continuation = false;
        while !end_of_line && it < lines.len() {
            let raw = lines[it];
            it += 1;
            let (line, _) = match d.process_line(raw, false) {
                Ok(r) => r,
                Err(e) => return (None, Some(Error::at(e, current_line, 0))),
            };
            current_line += 1;
            if is_comment(raw) {
                continue;
            }
            if trim_left_space(trim_newline(line)).is_empty() {
                has_empty_continuation = true;
                continue;
            }
            let (line, eol) = trim_continuation(line, d.escape);
            end_of_line = eol;
            buf.extend_from_slice(line);
        }
        if has_empty_continuation {
            warnings.push(Warning {
                short: format!("Empty continuation line found in: {}", go_string(&buf)),
                detail: vec!["Empty continuation lines will become errors in a future release".to_string()],
                url: URL_NO_EMPTY_CONTINUATION.to_string(),
                location: Range::line(current_line),
            });
        }
        let mut child = match new_node_from_line(&buf, &d, std::mem::take(&mut comments)) {
            Ok(n) => n,
            Err(e) => return (None, Some(Error::at(e, start_line, current_line))),
        };
        if child.can_contain_heredoc() && buf.windows(2).any(|w| w == b"<<") {
            let heredocs = match heredocs_from_line(&go_string(&buf)) {
                Ok(h) => h,
                Err(e) => return (None, Some(Error::at(e, start_line, current_line))),
            };
            for mut heredoc in heredocs {
                let mut terminated = false;
                let mut content = Vec::new();
                while it < lines.len() {
                    let raw = lines[it];
                    it += 1;
                    current_line += 1;
                    let mut candidate = trim_newline(raw);
                    if heredoc.chomp {
                        candidate = trim_leading_tabs(candidate);
                    }
                    if candidate == heredoc.name.as_bytes() {
                        terminated = true;
                        break;
                    }
                    content.extend_from_slice(raw);
                }
                if !terminated {
                    return (None, Some(Error::at("unterminated heredoc", start_line, current_line)));
                }
                heredoc.content = go_string(&content);
                child.heredocs.push(heredoc);
            }
        }
        child.start_line = start_line;
        child.end_line = current_line;
        if !started {
            root.start_line = start_line;
            started = true;
        }
        root.end_line = current_line;
        root.children.push(child);
    }
    if !started {
        return (None, Some(Error::at("file with no instructions", current_line, 0)));
    }
    let res = ParseResult { ast: root, escape_token: d.escape as char, warnings };
    let err = too_long.then(|| Error::at(format!("dockerfile line greater than max allowed size of {}", MAX_TOKEN - 1), current_line, 0));
    (Some(res), err)
}

/// bufio.MaxScanTokenSize: upstream reads lines with a scanner that gives
/// up on a longer one.
const MAX_TOKEN: usize = 64 * 1024;

/// The lines of `data` with their `\n`, as upstream's scanner yields them,
/// and whether reading stopped at a line too long for its buffer (a line
/// with its newline may fill the 64 KiB buffer; without one, one byte less).
pub(crate) fn scan_lines(data: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let (tok, fits) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..=i], i < MAX_TOKEN),
            None => (rest, rest.len() < MAX_TOKEN),
        };
        if !fits {
            return (out, true);
        }
        out.push(tok);
        rest = &rest[tok.len()..];
    }
    (out, false)
}

/// Bytes to text the way Go hands invalid UTF-8 on: each bad byte becomes
/// one U+FFFD (Go's decoder and JSON encoder do so; Rust's lossy
/// conversion would merge some).
pub(crate) fn go_string(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let mut out = String::with_capacity(b.len() + 8);
            let mut rest = b;
            while !rest.is_empty() {
                match std::str::from_utf8(rest) {
                    Ok(s) => {
                        out.push_str(s);
                        break;
                    }
                    Err(e) => {
                        let ok = e.valid_up_to();
                        out.push_str(std::str::from_utf8(&rest[..ok]).unwrap_or_default());
                        out.push('\u{FFFD}');
                        rest = &rest[ok + 1..];
                    }
                }
            }
            out
        }
    }
}

/// The first character of `b` and its length, if it is valid UTF-8.
fn first_char(b: &[u8]) -> Option<(char, usize)> {
    let n = match *b.first()? {
        0..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    };
    let s = std::str::from_utf8(b.get(..n)?).ok()?;
    s.chars().next().map(|c| (c, n))
}

/// `bytes.TrimLeftFunc(b, unicode.IsSpace)`.
pub(crate) fn trim_left_space(mut b: &[u8]) -> &[u8] {
    while let Some((c, n)) = first_char(b) {
        if !c.is_whitespace() {
            break;
        }
        b = &b[n..];
    }
    b
}

/// `bytes.TrimSpace`.
fn trim_space(b: &[u8]) -> &[u8] {
    let mut b = trim_left_space(b);
    loop {
        // The last character: back up over continuation bytes.
        let mut i = b.len();
        while i > 0 && i + 4 > b.len() && b[i - 1] & 0xc0 == 0x80 {
            i -= 1;
        }
        if i == 0 {
            return b;
        }
        match first_char(&b[i - 1..]) {
            Some((c, n)) if i - 1 + n == b.len() && c.is_whitespace() => b = &b[..i - 1],
            _ => return b,
        }
    }
}

fn trim_newline(b: &[u8]) -> &[u8] {
    let n = b.iter().rev().take_while(|&&c| c == b'\r' || c == b'\n').count();
    &b[..b.len() - n]
}

fn trim_leading_tabs(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|&&c| c == b'\t').count();
    &b[n..]
}

fn is_comment(line: &[u8]) -> bool {
    trim_left_space(line).first() == Some(&b'#')
}

/// Removes a line-continuation escape token at the end, as upstream's
/// regex `([^\X])\X[ \t]*$|^\X[ \t]*$` does: the token must be the last
/// non-blank and not itself escaped. Returns the line and whether the
/// instruction ends here.
fn trim_continuation(line: &[u8], escape: u8) -> (&[u8], bool) {
    let n = line.iter().rev().take_while(|&&c| c == b' ' || c == b'\t').count();
    let body = &line[..line.len() - n];
    match body.split_last() {
        Some((&last, before)) if last == escape && before.last() != Some(&escape) => (before, false),
        _ => (line, true),
    }
}

/// The parse state that directives change.
struct Directives {
    parser: super::directives::DirectiveParser,
    escape: u8,
}

impl Directives {
    fn new() -> Directives {
        Directives { parser: super::directives::DirectiveParser::new(), escape: b'\\' }
    }

    /// Strips the line ending (and leading blanks of an instruction line),
    /// reads a directive if this is still the directive block, and empties a
    /// comment line.
    fn process_line<'a>(&mut self, token: &'a [u8], strip_left: bool) -> Result<(&'a [u8], bool), String> {
        let mut token = trim_newline(token);
        if strip_left {
            token = trim_left_space(token);
        }
        let ok = match self.parser.parse_line(token)? {
            Some(d) if d.name == "escape" => {
                if d.value != "`" && d.value != "\\" {
                    return Err(format!("invalid escape token '{}' does not match ` or \\", d.value));
                }
                self.escape = d.value.as_bytes()[0];
                true
            }
            Some(_) => true,
            None => false,
        };
        Ok((if is_comment(token) { &[] } else { token }, ok))
    }
}

fn new_node_from_line(line: &[u8], d: &Directives, comments: Vec<String>) -> Result<Node, String> {
    new_node_at(line, d, comments, 0)
}

/// How many `ONBUILD` words of one line are read as nested instructions.
/// Any second one is refused when the instructions are read (`ONBUILD
/// ONBUILD` may not be chained), so the rest of a longer chain is kept as
/// one plain argument: the tree, and every walk over it, stays this deep
/// however long the line.
const MAX_ONBUILD_NESTING: usize = 16;

fn new_node_at(line: &[u8], d: &Directives, comments: Vec<String>, depth: usize) -> Result<Node, String> {
    let (cmd, flags, args) = split_command(line, d.escape);
    let (next, json) = if depth >= MAX_ONBUILD_NESTING {
        (if args.is_empty() { Vec::new() } else { vec![bytes_node(args)] }, false)
    } else {
        dispatch(&cmd.to_lowercase(), args, d, depth)?
    };
    Ok(Node { value: cmd, original: go_string(line), flags, next, json, prev_comment: comments, ..Node::default() })
}

/// The argument shape of each instruction; unknown words get one empty
/// argument node, as upstream's `parseIgnore` gives.
fn dispatch(cmd: &str, rest: &[u8], d: &Directives, depth: usize) -> Result<(Vec<Node>, bool), String> {
    let esc = d.escape as char;
    let plain = |v: Vec<Node>| Ok((v, false));
    match cmd {
        "add" | "copy" | "volume" => parse_maybe_json_to_list(rest),
        "arg" => plain(parse_words(&go_string(rest), esc).into_iter().map(arg_node).collect()),
        "cmd" | "entrypoint" | "run" | "shell" => parse_maybe_json(rest),
        "env" => plain(parse_name_val(rest, "ENV", esc)?),
        "label" => plain(parse_name_val(rest, "LABEL", esc)?),
        "expose" | "from" => plain(whitespace_nodes(rest)),
        "healthcheck" => parse_health_config(rest),
        "maintainer" | "stopsignal" | "user" | "workdir" => plain(if rest.is_empty() { Vec::new() } else { vec![bytes_node(rest)] }),
        "onbuild" => {
            if rest.is_empty() {
                return plain(Vec::new());
            }
            let child = new_node_at(rest, d, Vec::new(), depth + 1)?;
            plain(vec![Node { children: vec![child], ..Node::default() }])
        }
        _ => plain(vec![Node::default()]),
    }
}

fn arg_node(value: String) -> Node {
    Node { value, ..Node::default() }
}

/// A node holding text taken straight from the line, keeping the bytes
/// when they are not UTF-8.
fn bytes_node(b: &[u8]) -> Node {
    let raw_value = std::str::from_utf8(b).is_err().then(|| b.to_vec());
    Node { value: go_string(b), raw_value, ..Node::default() }
}

fn is_ws_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\x0b' | b'\x0c' | b'\r' | b' ')
}

/// `reWhitespace.Split(s, n)` with Go's exact edge cases (a trailing blank
/// run leaves an empty last element); `limit` is n when positive.
fn ws_split(b: &[u8], limit: Option<usize>) -> Vec<&[u8]> {
    if b.is_empty() {
        return vec![b];
    }
    let mut out = Vec::new();
    let (mut beg, mut end) = (0, 0);
    let mut i = 0;
    while i < b.len() {
        if !is_ws_byte(b[i]) {
            i += 1;
            continue;
        }
        let a = i;
        while i < b.len() && is_ws_byte(b[i]) {
            i += 1;
        }
        if limit.is_some_and(|n| out.len() == n - 1) {
            break;
        }
        end = a;
        if i != 0 {
            out.push(&b[beg..end]);
        }
        beg = i;
    }
    if end != b.len() {
        out.push(&b[beg..]);
    }
    out
}

fn whitespace_nodes(rest: &[u8]) -> Vec<Node> {
    if rest.is_empty() {
        return Vec::new();
    }
    ws_split(rest, None).into_iter().map(bytes_node).collect()
}

enum JsonErr {
    NotJson,
    NotStrings,
}

const NOT_STRING_ARRAY: &str = "when using JSON array syntax, arrays must be comprised of strings only";

fn parse_json(rest: &str) -> Result<(Vec<Node>, bool), JsonErr> {
    let rest = rest.trim_start();
    if !rest.starts_with('[') {
        return Err(JsonErr::NotJson);
    }
    match super::json::parse(rest) {
        Some(super::json::Value::Array(items)) => items
            .into_iter()
            .map(|v| match v {
                super::json::Value::String(s) => Ok(arg_node(s)),
                _ => Err(JsonErr::NotStrings),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|v| (v, true)),
        _ => Err(JsonErr::NotJson),
    }
}

fn parse_maybe_json(rest: &[u8]) -> Result<(Vec<Node>, bool), String> {
    if rest.is_empty() {
        return Ok((Vec::new(), false));
    }
    if !starts_json_array(rest) {
        return Ok((vec![bytes_node(rest)], false));
    }
    match parse_json(&go_string(rest)) {
        Ok(r) => Ok(r),
        Err(JsonErr::NotStrings) => Err(NOT_STRING_ARRAY.into()),
        Err(JsonErr::NotJson) => Ok((vec![bytes_node(rest)], false)),
    }
}

fn parse_maybe_json_to_list(rest: &[u8]) -> Result<(Vec<Node>, bool), String> {
    if !starts_json_array(rest) {
        return Ok((whitespace_nodes(rest), false));
    }
    match parse_json(&go_string(rest)) {
        Ok(r) => Ok(r),
        Err(JsonErr::NotStrings) => Err(NOT_STRING_ARRAY.into()),
        Err(JsonErr::NotJson) => Ok((whitespace_nodes(rest), false)),
    }
}

/// Whether `parse_json` would even look at `rest` as an array: what the
/// conversion of the bytes to a string and its trim would leave starting
/// with `[`.
fn starts_json_array(rest: &[u8]) -> bool {
    trim_left_space(rest).first() == Some(&b'[')
}

/// Go's `unicode.IsSpace` for a byte: the Latin-1 part of the property.
/// `is_ws_byte` above is a different set, without NEL and NBSP.
fn go_space_byte(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r' | b' ' | 0x85 | 0xa0)
}

/// The same predicate for a character: the byte set within Latin-1, the
/// Unicode property beyond it.
fn go_space(c: char) -> bool {
    match u8::try_from(c) {
        Ok(b) => go_space_byte(b),
        Err(_) => c.is_whitespace(),
    }
}

/// The states of the word scanners below.
#[derive(PartialEq)]
enum Phase {
    Spaces,
    Word,
    Quote,
}

/// HEALTHCHECK: a type word, then a command like CMD's. Upstream looks at
/// single bytes for the blank, so it is done on bytes here too.
fn parse_health_config(b: &[u8]) -> Result<(Vec<Node>, bool), String> {
    let sep = b.iter().position(|&c| go_space_byte(c)).unwrap_or(b.len());
    let next = sep + b[sep..].iter().take_while(|&&c| go_space_byte(c)).count();
    if sep == 0 {
        return Ok((Vec::new(), false));
    }
    let (cmd, json) = parse_maybe_json(&b[next..])?;
    let mut nodes = vec![bytes_node(&b[..sep])];
    nodes.extend(cmd);
    Ok((nodes, json))
}

/// Words split on blanks outside quotes, quotes and escapes kept for the
/// expansion that comes later.
fn parse_words(rest: &str, escape: char) -> Vec<String> {
    let chars: Vec<char> = rest.chars().collect();
    let mut words = Vec::new();
    let mut phase = Phase::Spaces;
    let mut quote = '\0';
    let mut blank_ok = false;
    let mut sb = String::new();
    let mut pos = 0;
    let mut ch = '\0';
    while pos <= chars.len() {
        if pos != chars.len() {
            ch = chars[pos];
        }
        if phase == Phase::Spaces {
            if pos == chars.len() {
                break;
            }
            if go_space(ch) {
                pos += 1;
                continue;
            }
            phase = Phase::Word;
        }
        if pos == chars.len() {
            if blank_ok || !sb.is_empty() {
                words.push(sb);
            }
            break;
        }
        if phase == Phase::Word {
            if go_space(ch) {
                phase = Phase::Spaces;
                if blank_ok || !sb.is_empty() {
                    words.push(std::mem::take(&mut sb));
                }
                sb.clear();
                blank_ok = false;
                pos += 1;
                continue;
            }
            if ch == '\'' || ch == '"' {
                quote = ch;
                blank_ok = true;
                phase = Phase::Quote;
            }
            if ch == escape {
                if pos + 1 == chars.len() {
                    pos += 1;
                    continue;
                }
                // Outside quotes the escape and what it escapes stay together.
                sb.push(ch);
                pos += 1;
                ch = chars[pos];
            }
            sb.push(ch);
            pos += 1;
            continue;
        }
        if ch == quote {
            phase = Phase::Word;
        }
        if ch == escape && quote != '\'' {
            if pos + 1 == chars.len() {
                phase = Phase::Word;
                pos += 1;
                continue;
            }
            pos += 1;
            sb.push(ch);
            ch = chars[pos];
        }
        sb.push(ch);
        pos += 1;
    }
    words
}

/// ENV and LABEL: `KEY=value ...`, or the legacy `KEY value` when the
/// first word has no `=`. Each pair becomes key, value and separator nodes.
fn parse_name_val(rest: &[u8], key: &str, escape: char) -> Result<Vec<Node>, String> {
    let words = parse_words(&go_string(rest), escape);
    if words.is_empty() {
        return Ok(Vec::new());
    }
    if !words[0].contains('=') {
        let parts = ws_split(rest, Some(2));
        if parts.len() < 2 {
            return Err(format!("{key} must have two arguments"));
        }
        return Ok(vec![bytes_node(parts[0]), bytes_node(parts[1]), arg_node(String::new())]);
    }
    let mut nodes = Vec::new();
    for word in words {
        let Some((k, v)) = word.split_once('=') else {
            return Err(format!("Syntax error - can't find = in {}. Must be of the form: name=value", go_quote(&word)));
        };
        nodes.extend([arg_node(k.to_string()), arg_node(v.to_string()), arg_node("=".to_string())]);
    }
    Ok(nodes)
}

/// The instruction word, the leading `--flags` and the rest.
fn split_command(line: &[u8], escape: u8) -> (String, Vec<String>, &[u8]) {
    let line = trim_space(line);
    let Some(a) = line.iter().position(|&b| is_ws_byte(b)) else {
        return (go_string(line), Vec::new(), &[]);
    };
    let b = a + line[a..].iter().take_while(|&&c| is_ws_byte(c)).count();
    let (args, flags) = extract_builder_flags(&line[b..], escape);
    (go_string(&line[..a]), flags, trim_space(args))
}

/// Leading words that start with `--`, until another word or a bare `--`.
/// Upstream walks single bytes here and writes each as a character, so a
/// non-ASCII byte comes out as its Latin-1 character; that is kept.
fn extract_builder_flags(line: &[u8], escape: u8) -> (&[u8], Vec<String>) {
    let n = line.len();
    let mut words = Vec::new();
    let mut phase = Phase::Spaces;
    let mut sb = String::new();
    let mut quote = 0u8;
    let mut blank_ok = false;
    let mut ch = 0u8;
    let mut pos = 0;
    while pos <= n {
        if pos != n {
            ch = line[pos];
        }
        if phase == Phase::Spaces {
            if pos == n {
                break;
            }
            if go_space_byte(ch) {
                pos += 1;
                continue;
            }
            if ch != b'-' || pos + 1 == n || line[pos + 1] != b'-' {
                return (&line[pos..], words);
            }
            phase = Phase::Word;
        }
        if pos == n {
            if sb != "--" && (blank_ok || !sb.is_empty()) {
                words.push(sb);
            }
            break;
        }
        if phase == Phase::Word {
            if go_space_byte(ch) {
                phase = Phase::Spaces;
                if sb == "--" {
                    return (&line[pos..], words);
                }
                if blank_ok || !sb.is_empty() {
                    words.push(std::mem::take(&mut sb));
                }
                sb.clear();
                blank_ok = false;
                pos += 1;
                continue;
            }
            if ch == b'\'' || ch == b'"' {
                quote = ch;
                blank_ok = true;
                phase = Phase::Quote;
                pos += 1;
                continue;
            }
            if ch == escape {
                if pos + 1 == n {
                    pos += 1;
                    continue;
                }
                pos += 1;
                ch = line[pos];
            }
            sb.push(ch as char);
            pos += 1;
            continue;
        }
        if ch == quote {
            phase = Phase::Word;
            pos += 1;
            continue;
        }
        if ch == escape {
            if pos + 1 == n {
                phase = Phase::Word;
                pos += 1;
                continue;
            }
            pos += 1;
            ch = line[pos];
        }
        sb.push(ch as char);
        pos += 1;
    }
    (&[], words)
}

fn heredoc_lex(raw_quotes: bool) -> Lex {
    let mut l = Lex::new('\\');
    l.skip_unset_env = true;
    l.raw_quotes = raw_quotes;
    l
}

/// The heredocs named on an instruction line, left to right.
fn heredocs_from_line(line: &str) -> Result<Vec<Heredoc>, String> {
    let mut lex = heredoc_lex(true);
    lex.raw_escapes = true;
    let words = lex.process_words(line, &NoEnv).unwrap_or_default();
    let mut docs = Vec::new();
    for w in words {
        if let Some(h) = heredoc_word(&w)? {
            docs.push(h);
        }
    }
    Ok(docs)
}

/// `^(\d*)<<(-?)\s*([^<]*)$`, then the delimiter word lexed with and
/// without quote processing: a different number of quotes means some part
/// was quoted, so the body is not expanded.
fn heredoc_word(src: &str) -> Result<Option<Heredoc>, String> {
    let b = src.as_bytes();
    let digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
    let Some(after) = b[digits..].strip_prefix(b"<<") else { return Ok(None) };
    let (chomp, after) = match after.strip_prefix(b"-") {
        Some(a) => (true, a),
        None => (false, after),
    };
    let lead = after.iter().take_while(|&&c| matches!(c, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')).count();
    let rest = &after[lead..];
    if rest.contains(&b'<') || rest.is_empty() {
        return Ok(None);
    }
    let rest = &src[src.len() - rest.len()..];
    let fd = if digits == 0 { 0 } else { src[..digits].parse::<u64>().unwrap_or(u64::MAX) };
    let words = heredoc_lex(false).process_words(rest, &NoEnv)?;
    if words.len() != 1 {
        return Ok(None);
    }
    let raw = heredoc_lex(true).process_words(rest, &NoEnv)?;
    if raw.len() != words.len() {
        return Err(format!("internal lexing of heredoc produced inconsistent results: {rest}"));
    }
    let quotes = |s: &str| s.chars().filter(|&c| c == '\'' || c == '"').count();
    let expand = quotes(&words[0]) == quotes(&raw[0]);
    Ok(Some(Heredoc { name: words[0].clone(), file_descriptor: fd, expand, chomp, content: String::new() }))
}

/// Reads a heredoc word such as `<<EOF`, `<<-"EOF"` or `3<<IN`; None when
/// the word is not one.
pub fn parse_heredoc(src: &str) -> Result<Option<Heredoc>, Error> {
    heredoc_word(src).map_err(Error::new)
}

/// Strips the leading tabs of every line, what `<<-` asks for.
pub fn chomp_heredoc_content(src: &str) -> String {
    src.split_inclusive('\n').map(|l| l.trim_start_matches('\t')).collect()
}

impl Node {
    /// The instruction's lines.
    pub fn location(&self) -> Vec<Range> {
        to_ranges(self.start_line, self.end_line)
    }

    fn can_contain_heredoc(&self) -> bool {
        let mut node = self;
        if let Some(child) = node.next.first().and_then(|n| n.children.first()).filter(|_| node.value.eq_ignore_ascii_case("onbuild")) {
            node = child;
        }
        let v = node.value.to_lowercase();
        matches!(v.as_str(), "add" | "copy" | "run") && !node.json
    }

    /// Upstream's s-expression form (`Node.Dump`), as in its parser test files.
    pub fn dump(&self) -> String {
        let mut s = self.value.to_lowercase();
        if !self.flags.is_empty() {
            s.push_str(" [");
            s.push_str(&self.flags.iter().map(|f| go_quote(f)).collect::<Vec<_>>().join(" "));
            s.push(']');
        }
        for c in &self.children {
            s.push('(');
            s.push_str(&c.dump());
            s.push_str(")\n");
        }
        for n in &self.next {
            s.push(' ');
            if n.children.is_empty() {
                match &n.raw_value {
                    Some(raw) => s.push_str(&go_quote_bytes(raw)),
                    None => s.push_str(&go_quote(&n.value)),
                }
            } else {
                s.push_str(&n.dump());
            }
        }
        s.trim().to_string()
    }
}
