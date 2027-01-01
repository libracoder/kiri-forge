//! Shell-word expansion: `$VAR`, `${VAR:-x}` and friends, quotes and the
//! escape token, as the Dockerfile frontend applies them to instruction
//! arguments.
//!
//! Ported from BuildKit v0.33.1 `frontend/dockerfile/shell/lex.go` and
//! `equal_env_unix.go` (Apache-2.0, Copyright The BuildKit Authors).
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use std::collections::{BTreeSet, HashMap};

use super::limits;
use super::quote::go_quote;

/// How deep substitutions may nest (`${a:-${b:-...}}`) before the word is
/// refused. Each level is a few frames of the expander's recursion: the
/// bound keeps a word of any depth within a small thread's stack. Real
/// Dockerfiles nest two or three deep.
pub const MAX_NESTING: usize = 128;

/// Where expansion looks variables up.
pub trait EnvGetter {
    fn get(&self, key: &str) -> Option<&str>;
    /// Keys in the order given; the converter suggests near names from them.
    fn keys(&self) -> Vec<&str>;
}

/// A variable list as `shell.EnvsFromSlice` reads it: `K=V` entries, a later
/// key wins, an entry without `=` sets the key to the empty value.
#[derive(Debug, Clone, Default)]
pub struct Env {
    keys: Vec<String>,
    values: HashMap<String, String>,
}

impl Env {
    pub fn from_slice<S: AsRef<str>>(entries: &[S]) -> Env {
        let mut env = Env::default();
        for e in entries {
            let e = e.as_ref();
            let (k, v) = e.split_once('=').unwrap_or((e, ""));
            env.keys.push(k.to_string());
            env.values.insert(k.to_string(), v.to_string());
        }
        env
    }
}

impl EnvGetter for Env {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn keys(&self) -> Vec<&str> {
        self.keys.iter().map(String::as_str).collect()
    }
}

/// No variables at all: the parser's heredoc scan uses it.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEnv;

impl EnvGetter for NoEnv {
    fn get(&self, _key: &str) -> Option<&str> {
        None
    }

    fn keys(&self) -> Vec<&str> {
        Vec::new()
    }
}

/// The expander and its switches. Each caller upstream sets a different
/// mix (see the golden data's README, shell.json), so they stay plain fields.
#[derive(Debug, Clone)]
pub struct Lex {
    pub escape_token: char,
    /// Keep quote characters in the result instead of removing them.
    pub raw_quotes: bool,
    /// Keep the escape token in the result.
    pub raw_escapes: bool,
    /// Treat quotes as plain characters (COPY/ADD heredoc bodies).
    pub skip_process_quotes: bool,
    /// Leave `$X` as written when X is unset instead of making it empty.
    pub skip_unset_env: bool,
}

/// What `ProcessWordWithMatches` returns.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessWordResult {
    pub result: String,
    pub words: Vec<String>,
    /// Variables looked up and found; the converter tracks used build args.
    pub matched: BTreeSet<String>,
    /// Variables looked up and not set, for the UndefinedVar check.
    pub unmatched: BTreeSet<String>,
}

impl Lex {
    pub fn new(escape_token: char) -> Lex {
        Lex { escape_token, raw_quotes: false, raw_escapes: false, skip_process_quotes: false, skip_unset_env: false }
    }

    /// One word, quotes removed, spaces kept; also the unset names. The
    /// error is the exact upstream text (`failed to process "<word>": ...`).
    pub fn process_word(&self, word: &str, env: &dyn EnvGetter) -> Result<(String, BTreeSet<String>), String> {
        let r = self.process_word_with_matches(word, env)?;
        Ok((r.result, r.unmatched))
    }

    /// The word split into words after expansion, as EXPOSE and the heredoc
    /// scan need.
    pub fn process_words(&self, word: &str, env: &dyn EnvGetter) -> Result<Vec<String>, String> {
        self.process(word, env, false).map(|r| r.words)
    }

    pub fn process_word_with_matches(&self, word: &str, env: &dyn EnvGetter) -> Result<ProcessWordResult, String> {
        self.process(word, env, true)
    }

    fn process(&self, word: &str, env: &dyn EnvGetter, capture: bool) -> Result<ProcessWordResult, String> {
        // The word is read in place, one character at a time: what is charged
        // is the text itself, not a copy of it.
        limits::charge(word.len()).map_err(|e| format!("failed to process {}: {e}", go_quote(word)))?;
        // text/scanner skips a byte-order mark at the very start; the word
        // as written is still what errors quote.
        let input = word.strip_prefix('\u{FEFF}').unwrap_or(word);
        let mut sw = ShellWord {
            lex: self,
            input,
            pos: 0,
            peeked: None,
            env,
            raw_escapes: self.raw_escapes,
            capture,
            matched: BTreeSet::new(),
            unmatched: BTreeSet::new(),
            words_buffer: String::new(),
            depth: 0,
        };
        let raw = sw.raw_escapes;
        let r = sw.process_stop_on(None, raw).and_then(|(result, words)| {
            limits::charge(result.len() + words.iter().map(String::len).sum::<usize>())?;
            Ok((result, words))
        });
        match r {
            Ok((result, words)) => Ok(ProcessWordResult { result, words, matched: sw.matched, unmatched: sw.unmatched }),
            Err(e) => Err(format!("failed to process {}: {e}", go_quote(word))),
        }
    }
}

/// The state of one expansion. `words_buffer` is shared by every nesting
/// level as upstream shares it: a `${x:-y}` inside a word resets the
/// outer word's pending text, and the vectors record that.
struct ShellWord<'a> {
    lex: &'a Lex,
    /// The word being expanded.
    input: &'a str,
    /// Byte offset into `input`, always on a character boundary.
    pos: usize,
    /// The character at `pos`, decoded once and kept until `pos` moves.
    peeked: Option<char>,
    env: &'a dyn EnvGetter,
    raw_escapes: bool,
    capture: bool,
    matched: BTreeSet<String>,
    unmatched: BTreeSet<String>,
    words_buffer: String,
    /// Nesting levels of `process_stop_on` now open (at most
    /// [`MAX_NESTING`] + 1: the word itself is one).
    depth: usize,
}

/// Words being split out of one nesting level; the pending text lives in
/// `ShellWord::words_buffer`.
#[derive(Default)]
struct Words {
    words: Vec<String>,
    in_word: bool,
}

impl Words {
    fn add_char(&mut self, buf: &mut String, ch: char) {
        if ch.is_whitespace() {
            if self.in_word && !buf.is_empty() {
                self.words.push(std::mem::take(buf));
                self.in_word = false;
            }
        } else {
            self.add_raw_char(buf, ch);
        }
    }

    fn add_raw_char(&mut self, buf: &mut String, ch: char) {
        buf.push(ch);
        self.in_word = true;
    }

    fn add_string(&mut self, buf: &mut String, s: &str) {
        for ch in s.chars() {
            self.add_char(buf, ch);
        }
    }

    fn add_raw_string(&mut self, buf: &mut String, s: &str) {
        buf.push_str(s);
        self.in_word = true;
    }

    fn take(mut self, buf: &mut String) -> Vec<String> {
        if !buf.is_empty() {
            self.words.push(std::mem::take(buf));
        }
        self.words
    }
}

/// `string(rune)` of a scanner result: EOF prints as U+FFFD.
fn rune_str(c: Option<char>) -> char {
    c.unwrap_or('\u{FFFD}')
}

impl ShellWord<'_> {
    fn peek(&mut self) -> Option<char> {
        if self.peeked.is_none() {
            self.peeked = self.input.get(self.pos..)?.chars().next();
        }
        self.peeked
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.peeked = None;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn get_env(&mut self, name: &str) -> Option<String> {
        match self.env.get(name) {
            Some(v) => {
                if self.capture {
                    self.matched.insert(name.to_string());
                }
                Some(v.to_string())
            }
            None => {
                if self.capture {
                    self.unmatched.insert(name.to_string());
                }
                None
            }
        }
    }

    fn process_stop_on(&mut self, stop: Option<char>, raw_escapes: bool) -> Result<(String, Vec<String>), String> {
        if self.depth > MAX_NESTING {
            return Err(format!("substitutions nested more than {MAX_NESTING} deep"));
        }
        let saved = self.raw_escapes;
        self.raw_escapes = raw_escapes;
        self.depth += 1;
        let r = self.stop_on(stop);
        self.depth -= 1;
        self.raw_escapes = saved;
        r
    }

    fn stop_on(&mut self, stop: Option<char>) -> Result<(String, Vec<String>), String> {
        let mut result = String::new();
        self.words_buffer.clear();
        let mut words = Words::default();
        let quotes = !self.lex.skip_process_quotes;
        let esc = self.lex.escape_token;
        while let Some(ch) = self.peek() {
            if stop == Some(ch) {
                self.next();
                return Ok((result, words.take(&mut self.words_buffer)));
            }
            let special = match ch {
                '$' => Some(self.process_dollar()?),
                '<' => Some(self.process_possible_heredoc()),
                '\'' if quotes => Some(self.process_single_quote()?),
                '"' if quotes => Some(self.process_double_quote()?),
                _ => None,
            };
            if let Some(tmp) = special {
                limits::check_word(result.len() + tmp.len())?;
                result.push_str(&tmp);
                if ch == '$' {
                    words.add_string(&mut self.words_buffer, &tmp);
                } else {
                    words.add_raw_string(&mut self.words_buffer, &tmp);
                }
                continue;
            }
            self.next();
            if ch == esc {
                if self.raw_escapes {
                    words.add_raw_char(&mut self.words_buffer, ch);
                    result.push(ch);
                }
                // The escape token makes the next character plain, except at the end.
                let Some(c) = self.next() else { break };
                words.add_raw_char(&mut self.words_buffer, c);
                result.push(c);
            } else {
                words.add_char(&mut self.words_buffer, ch);
                result.push(ch);
            }
        }
        if let Some(s) = stop {
            return Err(format!("unexpected end of statement while looking for matching {s}"));
        }
        Ok((result, words.take(&mut self.words_buffer)))
    }

    fn process_single_quote(&mut self) -> Result<String, String> {
        let mut result = String::new();
        let q = self.next();
        if self.lex.raw_quotes {
            result.push(rune_str(q));
        }
        loop {
            match self.next() {
                None => return Err("unexpected end of statement while looking for matching single-quote".into()),
                Some('\'') => {
                    if self.lex.raw_quotes {
                        result.push('\'');
                    }
                    return Ok(result);
                }
                Some(c) => result.push(c),
            }
        }
    }

    fn process_double_quote(&mut self) -> Result<String, String> {
        let mut result = String::new();
        let q = self.next();
        if self.lex.raw_quotes {
            result.push(rune_str(q));
        }
        let esc = self.lex.escape_token;
        loop {
            match self.peek() {
                None => return Err("unexpected end of statement while looking for matching double-quote".into()),
                Some('"') => {
                    self.next();
                    if self.lex.raw_quotes {
                        result.push('"');
                    }
                    return Ok(result);
                }
                Some('$') => {
                    let v = self.process_dollar()?;
                    limits::check_word(result.len() + v.len())?;
                    result.push_str(&v);
                }
                Some(_) => {
                    let mut ch = rune_str(self.next());
                    if ch == esc {
                        if self.raw_escapes {
                            result.push(ch);
                        }
                        match self.peek() {
                            // A lone escape token at the end is dropped.
                            None => continue,
                            Some(c) if c == '"' || c == '$' || c == esc => ch = rune_str(self.next()),
                            Some(_) => {}
                        }
                    }
                    result.push(ch);
                }
            }
        }
    }

    fn process_dollar(&mut self) -> Result<String, String> {
        self.next();
        if self.peek() != Some('{') {
            let name = self.process_name();
            if name.is_empty() {
                return Ok("$".into());
            }
            return Ok(match self.get_env(&name) {
                Some(v) => v,
                None if self.lex.skip_unset_env => format!("${name}"),
                None => String::new(),
            });
        }
        self.next();
        match self.peek() {
            None => return Err("syntax error: missing '}'".into()),
            Some('{' | '}' | ':') => return Err("syntax error: bad substitution".into()),
            _ => {}
        }
        let name = self.process_name();
        let first = self.next();
        let mut chs = rune_str(first).to_string();
        match first {
            Some('}') => Ok(match self.get_env(&name) {
                Some(v) => v,
                None if self.lex.skip_unset_env => format!("${{{name}}}"),
                None => String::new(),
            }),
            Some(':' | '+' | '-' | '?' | '#' | '%') => {
                let mut ch = first;
                let null_is_unset = ch == Some(':');
                if null_is_unset {
                    ch = self.next();
                    chs.push(rune_str(ch));
                }
                let raw = matches!(ch, Some('#' | '%'));
                if null_is_unset && raw {
                    return Err(format!("unsupported modifier ({chs}) in substitution"));
                }
                let word = match self.process_stop_on(Some('}'), raw) {
                    Ok((w, _)) => w,
                    Err(_) if self.peek().is_none() => return Err("syntax error: missing '}'".into()),
                    Err(e) => return Err(e),
                };
                let value = self.get_env(&name);
                let set = value.is_some();
                if self.lex.skip_unset_env && !set {
                    return Ok(format!("${{{name}{chs}{word}}}"));
                }
                let value = value.unwrap_or_default();
                let empty = !set || (null_is_unset && value.is_empty());
                match ch {
                    Some('-') => Ok(if empty { word } else { value }),
                    Some('+') => Ok(if empty { String::new() } else { word }),
                    Some('?') => {
                        if !set {
                            let m = if word.is_empty() { "is not allowed to be unset".to_string() } else { word };
                            return Err(format!("{name}: {m}"));
                        }
                        if null_is_unset && value.is_empty() {
                            let m = if word.is_empty() { "is not allowed to be empty".to_string() } else { word };
                            return Err(format!("{name}: {m}"));
                        }
                        Ok(value)
                    }
                    Some(c @ ('%' | '#')) => {
                        // One `%`/`#` is the shortest match, two the longest.
                        let (greedy, pat) = match word.strip_prefix(c) {
                            Some(rest) => (true, rest.to_string()),
                            None => (false, word),
                        };
                        if c == '%' {
                            trim_suffix(&pat, &value, greedy)
                        } else {
                            trim_prefix(&pat, &value, greedy)
                        }
                    }
                    _ => Err(format!("unsupported modifier ({chs}) in substitution")),
                }
            }
            Some('/') => {
                let replace_all = self.peek() == Some('/');
                if replace_all {
                    self.next();
                }
                let pattern = match self.process_stop_on(Some('/'), true) {
                    Ok((w, _)) => w,
                    Err(_) if self.peek().is_none() => return Err("syntax error: missing '/' in ${}".into()),
                    Err(e) => return Err(e),
                };
                let replacement = match self.process_stop_on(Some('}'), true) {
                    Ok((w, _)) => w,
                    Err(_) if self.peek().is_none() => return Err("syntax error: missing '}'".into()),
                    Err(e) => return Err(e),
                };
                let Some(value) = self.get_env(&name) else {
                    if self.lex.skip_unset_env {
                        return Ok(format!("${{{name}/{pattern}/{replacement}}}"));
                    }
                    return substitute(&pattern, "", &replacement, replace_all);
                };
                substitute(&pattern, &value, &replacement, replace_all)
            }
            _ => Err(format!("unsupported modifier ({chs}) in substitution")),
        }
    }

    fn process_name(&mut self) -> String {
        let mut name = String::new();
        while let Some(ch) = self.peek() {
            if name.is_empty() && is_digit(ch) {
                while let Some(c) = self.peek().filter(|&c| is_digit(c)) {
                    self.next();
                    name.push(c);
                }
                return name;
            }
            if name.is_empty() && is_special_param(ch) {
                self.next();
                return ch.to_string();
            }
            if !is_letter(ch) && !is_digit(ch) && ch != '_' {
                break;
            }
            self.next();
            name.push(ch);
        }
        name
    }

    fn process_possible_heredoc(&mut self) -> String {
        self.next();
        if self.peek() != Some('<') {
            return "<".into();
        }
        self.next();
        // A heredoc may have blanks between `<<` and its word.
        let mut out = String::from("<<");
        while let Some(c) = self.peek().filter(|c| matches!(c, '\t' | '\r' | ' ')) {
            out.push(c);
            self.next();
        }
        out
    }
}

fn is_special_param(c: char) -> bool {
    matches!(c, '@' | '*' | '#' | '?' | '-' | '$' | '!' | '0')
}

/// Go's `unicode.IsDigit` (decimal digits). Outside ASCII this takes any
/// numeric character, std having no category table.
pub(crate) fn is_digit(c: char) -> bool {
    c.is_ascii_digit() || (!c.is_ascii() && c.is_numeric())
}

/// Go's `unicode.IsLetter`, with the same caveat outside ASCII.
pub(crate) fn is_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || (!c.is_ascii() && c.is_alphabetic())
}

/// A shell pattern of `${x#pat}`, `${x%pat}` and `${x/pat/rep}`: upstream
/// turns it into a regular expression; it only ever holds these.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Tok {
    /// `*`: `.*` or `.*?`. Like Go's `.`, it never crosses a newline.
    Star,
    /// `?`: `.`
    Any,
    Lit(char),
}

fn compile_pattern(pattern: &str) -> Result<Vec<Tok>, String> {
    // A token per character, and when matched a frame of the search per
    // token: charged before either is made.
    limits::charge(pattern.len().saturating_mul(std::mem::size_of::<Tok>() + std::mem::size_of::<Try>()))?;
    let mut chars = pattern.chars().peekable();
    if chars.peek() == Some(&'\u{FEFF}') {
        chars.next();
    }
    let mut out = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '*' => out.push(Tok::Star),
            '?' => out.push(Tok::Any),
            '\\' => {
                // `\}` and `\/` only escape the delimiter of `${}`.
                if matches!(chars.peek(), Some('}' | '/')) {
                    continue;
                }
                match chars.next() {
                    Some(t @ ('*' | '?' | '\\')) => out.push(Tok::Lit(t)),
                    t => return Err(format!("invalid escape '\\{}'", rune_str(t))),
                }
            }
            c => out.push(Tok::Lit(c)),
        }
    }
    Ok(out)
}

/// A pattern matched against one value. A (token, position) pair from
/// which the rest of the pattern cannot match is noted once and never
/// tried again, by this search or by any later one over the same value
/// (whether the rest matches from there does not depend on where the match
/// began, nor on greedy or lazy order): all the searches of one
/// substitution together do work in proportion to pattern times value,
/// which [`MAX_MATCH_CELLS`] bounds, as Go's regexp engine does.
struct Matcher<'a> {
    toks: &'a [Tok],
    s: &'a [char],
    greedy: bool,
    /// One bit per (token, position): known to fail.
    failed: Vec<u64>,
}

/// A token being tried at `pos`: the positions after it still to try.
struct Try {
    ti: usize,
    pos: usize,
    next: std::ops::RangeInclusive<usize>,
    longest_first: bool,
}

enum Enter {
    Fail,
    Found(usize),
    Try(Try),
}

impl<'a> Matcher<'a> {
    fn new(pattern: &str, toks: &'a [Tok], s: &'a [char], greedy: bool) -> Result<Matcher<'a>, String> {
        let cells = match (toks.len() + 1).checked_mul(s.len() + 1) {
            Some(n) if n <= MAX_MATCH_CELLS => n,
            _ => return Err(format!("pattern ({} characters) in substitution is too long for a value of {} characters", pattern.chars().count(), s.len())),
        };
        limits::charge(cells.div_ceil(8))?;
        Ok(Matcher { toks, s, greedy, failed: vec![0; cells.div_ceil(64)] })
    }

    fn key(&self, ti: usize, pos: usize) -> usize {
        ti * (self.s.len() + 1) + pos
    }

    fn is_failed(&self, ti: usize, pos: usize) -> bool {
        let k = self.key(ti, pos);
        self.failed[k / 64] & (1 << (k % 64)) != 0
    }

    fn set_failed(&mut self, ti: usize, pos: usize) {
        let k = self.key(ti, pos);
        self.failed[k / 64] |= 1 << (k % 64);
    }

    fn enter(&mut self, ti: usize, pos: usize) -> Enter {
        if self.is_failed(ti, pos) {
            return Enter::Fail;
        }
        let s = self.s;
        let ok = match self.toks.get(ti) {
            None => return Enter::Found(pos),
            Some(Tok::Lit(c)) => s.get(pos) == Some(c),
            Some(Tok::Any) => s.get(pos).is_some_and(|&c| c != '\n'),
            Some(Tok::Star) => {
                // A star one position earlier tried every end this one
                // would (they stop at the same newline): if all of those
                // failed, so do these.
                if pos > 0 && s[pos - 1] != '\n' && self.is_failed(ti, pos - 1) {
                    self.set_failed(ti, pos);
                    return Enter::Fail;
                }
                // One position later, the same: if that star failed,
                // only the end right here is left to try.
                if pos < s.len() && s[pos] != '\n' && self.is_failed(ti, pos + 1) {
                    return Enter::Try(Try { ti, pos, next: pos..=pos, longest_first: self.greedy });
                }
                let max = s[pos..].iter().take_while(|&&c| c != '\n').count();
                return Enter::Try(Try { ti, pos, next: pos..=pos + max, longest_first: self.greedy });
            }
        };
        if ok {
            Enter::Try(Try { ti, pos, next: pos + 1..=pos + 1, longest_first: false })
        } else {
            self.set_failed(ti, pos);
            Enter::Fail
        }
    }

    /// The end of the match starting at `start`, the one a backtracking
    /// (leftmost-first) engine finds: greedy stars try longest first, lazy
    /// ones shortest first. The tokens being tried are a stack, not a
    /// recursion, so the pattern may be as long as the Dockerfile makes it.
    fn match_at(&mut self, start: usize) -> Option<usize> {
        let mut stack = match self.enter(0, start) {
            Enter::Fail => return None,
            Enter::Found(end) => return Some(end),
            Enter::Try(t) => vec![t],
        };
        while let Some(top) = stack.last_mut() {
            let next = if top.longest_first { top.next.next_back() } else { top.next.next() };
            let Some(pos) = next else {
                let (ti, pos) = (top.ti, top.pos);
                self.set_failed(ti, pos);
                stack.pop();
                continue;
            };
            let ti = top.ti + 1;
            match self.enter(ti, pos) {
                Enter::Fail => {}
                Enter::Found(end) => return Some(end),
                Enter::Try(t) => stack.push(t),
            }
        }
        None
    }

    /// The leftmost match starting at `from` or later. Stops with the
    /// build's cancel.
    fn find(&mut self, from: usize) -> Result<Option<(usize, usize)>, String> {
        for start in from..=self.s.len() {
            if start % 4096 == 0 {
                limits::check()?;
            }
            if let Some(end) = self.match_at(start) {
                return Ok(Some((start, end)));
            }
        }
        Ok(None)
    }
}

/// The most (token, position) pairs a substitution keeps track of: a
/// pattern and a value whose product is larger are refused, not allowed to
/// take the engine's memory or time.
const MAX_MATCH_CELLS: usize = 1 << 28;

/// The value as characters, charged first.
fn chars_of(value: &str) -> Result<Vec<char>, String> {
    limits::charge(value.len().saturating_mul(std::mem::size_of::<char>()))?;
    Ok(value.chars().collect())
}

fn trim_prefix(pattern: &str, value: &str, greedy: bool) -> Result<String, String> {
    let toks = compile_pattern(pattern).map_err(|e| format!("invalid pattern ({pattern}) in substitution: {e}"))?;
    let s = chars_of(value)?;
    let mut m = Matcher::new(pattern, &toks, &s, greedy)?;
    Ok(match m.match_at(0) {
        Some(end) => s[end..].iter().collect(),
        None => value.to_string(),
    })
}

/// Reverses a pattern keeping escapes in front of what they escape
/// (`a\*c` gives `c\*a`), so a suffix search becomes a prefix one.
fn reverse_pattern(pattern: &str) -> String {
    let p: Vec<char> = pattern.chars().collect();
    let last = p.len().saturating_sub(1);
    let mut out = vec!['\0'; p.len()];
    let mut i = 0;
    while i < p.len() {
        let o = last - i;
        if p[i] == '\\' && i != last {
            out[o - 1] = '\\';
            out[o] = p[i + 1];
            i += 2;
        } else {
            out[o] = p[i];
            i += 1;
        }
    }
    out.into_iter().collect()
}

fn trim_suffix(pattern: &str, value: &str, greedy: bool) -> Result<String, String> {
    limits::charge(value.len().saturating_add(pattern.len()).saturating_mul(2))?;
    let rev: String = value.chars().rev().collect();
    let r = trim_prefix(&reverse_pattern(pattern), &rev, greedy)?;
    Ok(r.chars().rev().collect())
}

fn substitute(pattern: &str, value: &str, replacement: &str, all: bool) -> Result<String, String> {
    let toks = compile_pattern(pattern).map_err(|e| format!("invalid pattern ({pattern}) in substitution: {e}"))?;
    let s = chars_of(value)?;
    let mut m = Matcher::new(pattern, &toks, &s, true)?;
    let text = |a: usize, b: usize| s.get(a..b).unwrap_or_default().iter().collect::<String>();
    // Every piece is checked against the bound before it is added: the
    // result never holds more than the bound allows, whatever the
    // replacement and the number of matches.
    let mut out = String::new();
    let add = |out: &mut String, piece: &str| -> Result<(), String> {
        limits::check_word(out.len().saturating_add(piece.len()))?;
        out.push_str(piece);
        Ok(())
    };
    if !all {
        match m.find(0)? {
            Some((a, b)) => {
                add(&mut out, &text(0, a))?;
                add(&mut out, replacement)?;
                add(&mut out, &text(b, s.len()))?;
            }
            None => add(&mut out, value)?,
        }
        return Ok(out);
    }
    // Go's ReplaceAllString, step for step: an empty match right after a
    // match is not replaced, and the search always moves on.
    let (mut search, mut last_end) = (0, 0);
    while search <= s.len() {
        let Some((a, b)) = m.find(search)? else { break };
        add(&mut out, &text(last_end, a))?;
        if b > last_end || a == 0 {
            expand_template(replacement, &text(a, b), &mut out)?;
        }
        last_end = b;
        let width = usize::from(search < s.len());
        if search + width > b {
            search += width;
        } else if search + 1 > b {
            search += 1;
        } else {
            search = b;
        }
    }
    add(&mut out, &text(last_end, s.len()))?;
    Ok(out)
}

/// Go's `Regexp.Expand` for a pattern without groups: `$0`/`${0}` is the
/// match, `$$` a dollar, any other name empty, a malformed `$` kept.
/// Appends to `out`, checking the bound on a word before each piece.
fn expand_template(template: &str, matched: &str, out: &mut String) -> Result<(), String> {
    let add = |out: &mut String, piece: &str| -> Result<(), String> {
        limits::check_word(out.len().saturating_add(piece.len()))?;
        out.push_str(piece);
        Ok(())
    };
    let mut rest = template;
    while let Some((head, tail)) = rest.split_once('$') {
        add(out, head)?;
        rest = tail;
        if let Some(r) = rest.strip_prefix('$') {
            add(out, "$")?;
            rest = r;
            continue;
        }
        let (brace, body) = match rest.strip_prefix('{') {
            Some(b) => (true, b),
            None => (false, rest),
        };
        let n = body.char_indices().find(|&(_, c)| !(is_letter(c) || is_digit(c) || c == '_')).map_or(body.len(), |(i, _)| i);
        let (name, after) = body.split_at(n);
        let after = if brace { after.strip_prefix('}') } else { Some(after) };
        let Some(after) = after.filter(|_| n > 0) else {
            add(out, "$")?;
            continue;
        };
        rest = after;
        if name == "0" {
            add(out, matched)?;
        }
    }
    add(out, rest)
}
