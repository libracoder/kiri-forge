//! The Dockerfile parser and directive reader against BuildKit's results
//! (golden/vectors/parser.json).

mod dockerfile_common;

use dockerfile_common::{error, input_bytes, range, ranges, vectors, Score};
use kiri_forge::dockerfile::directives::{self, Detected, DirectiveParser};
use kiri_forge::dockerfile::parser::{self, Node};
use serde_json::{json, Map, Value};

/// The generator's node form: instruction nodes always carry original and
/// lines, argument nodes only what is set.
fn node(n: &Node, top: bool, root: bool) -> Value {
    let mut m = Map::new();
    m.insert("value".into(), json!(n.value));
    if top || !n.original.is_empty() {
        m.insert("original".into(), json!(n.original));
    }
    if !n.flags.is_empty() {
        m.insert("flags".into(), json!(n.flags));
    }
    if n.json {
        m.insert("attributes".into(), json!({"json": true}));
    }
    if top || n.start_line != 0 || n.end_line != 0 {
        m.insert("start_line".into(), json!(n.start_line));
        m.insert("end_line".into(), json!(n.end_line));
    }
    if !n.prev_comment.is_empty() {
        m.insert("prev_comment".into(), json!(n.prev_comment));
    }
    if !n.heredocs.is_empty() {
        let h: Vec<Value> = n
            .heredocs
            .iter()
            .map(|h| json!({"name": h.name, "file_descriptor": h.file_descriptor, "expand": h.expand, "chomp": h.chomp, "content": h.content}))
            .collect();
        m.insert("heredocs".into(), Value::Array(h));
    }
    if !n.next.is_empty() {
        m.insert("next".into(), Value::Array(n.next.iter().map(|x| node(x, false, false)).collect()));
    }
    if !n.children.is_empty() {
        m.insert("children".into(), Value::Array(n.children.iter().map(|c| node(c, root, false)).collect()));
    }
    Value::Object(m)
}

fn detect(d: Option<Detected>) -> Value {
    match d {
        Some(d) => json!({"found": true, "value": d.value, "cmdline": d.cmdline, "location": ranges(&d.location)}),
        None => json!({"found": false, "value": "", "cmdline": "", "location": []}),
    }
}

/// A benchmark, not a test: 10k RUN lines parsed, three runs, the median
/// printed. Run with
/// `cargo test --profile fast --test dockerfile_parser -- --ignored parse_bench --nocapture`.
#[test]
#[ignore]
fn parse_bench_10k() {
    use std::time::{Duration, Instant};
    let mut df = String::new();
    for i in 0..10_000 {
        df.push_str("RUN echo ");
        df.push_str(&i.to_string());
        df.push_str(" && ls -la /usr/local/bin\n");
    }
    let bytes = df.into_bytes();
    let mut times: Vec<Duration> = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        let r = parser::parse(&bytes).expect("parses");
        times.push(t.elapsed());
        std::hint::black_box(r);
    }
    times.sort();
    println!("parse_bench_10k median: {:?} (runs: {times:?})", times[1]);
}

#[test]
fn parser_vectors() {
    let mut score = Score::new("parser.json");
    let Some(all) = vectors("parser.json") else { return };
    for v in all {
        let input = input_bytes(&v);
        let mut got = Map::new();
        let (res, err) = parser::parse_keep_partial(&input);
        if let Some(e) = err {
            got.insert("error".into(), error(&e));
        }
        if let Some(res) = res {
            got.insert("ast".into(), node(&res.ast, true, true));
            got.insert("dump".into(), json!(res.ast.dump()));
            got.insert("escape_token".into(), json!(res.escape_token.to_string()));
            if !res.warnings.is_empty() {
                let w: Vec<Value> = res
                    .warnings
                    .iter()
                    .map(|w| json!({"short": w.short, "detail": w.detail, "url": w.url, "location": range(&w.location)}))
                    .collect();
                got.insert("warnings".into(), Value::Array(w));
            }
        }
        let (ds, derr) = DirectiveParser::new().parse_all(&input);
        let ds: Vec<Value> = ds.iter().map(|d| json!({"name": d.name, "value": d.value, "location": ranges(&d.location)})).collect();
        got.insert("directives".into(), Value::Array(ds));
        if let Some(e) = derr {
            got.insert("directives_error".into(), json!(e));
        }
        got.insert("detect_syntax".into(), detect(directives::detect_syntax(&input)));
        got.insert("directive_check".into(), detect(directives::parse_directive("check", &input)));
        got.insert("directive_escape".into(), detect(directives::parse_directive("escape", &input)));

        let name = v["name"].as_str().unwrap_or("?").to_string();
        score.check(
            &name,
            &v,
            &Value::Object(got),
            &[
                "error",
                "ast",
                "dump",
                "escape_token",
                "warnings",
                "directives",
                "directives_error",
                "detect_syntax",
                "directive_check",
                "directive_escape",
            ],
        );
    }
    score.finish();
}
