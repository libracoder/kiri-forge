//! Which ADD sources are Git repositories, and what they ask for.
//!
//! Ported from BuildKit v0.33.1 (Apache-2.0):
//! `frontend/dockerfile/dfgitutil/git_ref.go` (`ParseGitRef`, `loadQuery`),
//! `util/gitutil/git_url.go` (`ParseURL`, `FromURL`, `parseOpts`),
//! `util/sshutil/scpurl.go` (the scp-style pattern) and the id that
//! `client/llb/source.go` `Git` gives the source. URLs are split by hand
//! for the shapes Git remotes take; Go's `net/url` accepts a few more odd
//! ones (and rejects some), which only matters for an ADD that fails anyway.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use std::sync::OnceLock;

use regex_lite::Regex;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitRef {
    pub remote: String,
    pub reference: String,
    pub checksum: String,
    pub subdir: String,
    pub indistinguishable_from_local: bool,
    pub keep_git_dir: Option<bool>,
    pub submodules: Option<bool>,
    pub mtime: String,
    pub fetch_by_commit: bool,
    /// What the LLB source is called: host and path, plus `#ref[:subdir]`.
    pub scheme: String,
    host: String,
    path: String,
}

struct Url {
    scheme: String,
    host: String,
    path: String,
    query: Vec<(String, String)>,
    fragment: String,
    remote: String,
}

fn scp_regex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)] // a constant pattern, compiled by the tests
    R.get_or_init(|| Regex::new(r"^([a-zA-Z0-9-_]+)@([a-zA-Z0-9-.]+):(.*?)(?:\?(.*?))?(?:#(.*))?$").expect("scp pattern"))
}

/// Ok(None) is `ErrUnknownProtocol`.
fn parse_url(remote: &str) -> Result<Option<Url>, String> {
    let proto_end = remote.find("://").filter(|&i| i > 0 && remote[..i].bytes().all(|b| b.is_ascii_alphanumeric()));
    if let Some(i) = proto_end {
        let proto = remote[..i].to_lowercase();
        if !matches!(proto.as_str(), "http" | "https" | "ssh" | "git") {
            return Err(format!("{proto}: invalid protocol"));
        }
        return Ok(Some(from_url(&proto, &remote[i + 3..])));
    }
    if let Some(m) = scp_regex().captures(remote) {
        let g = |i| m.get(i).map_or("", |x| x.as_str()).to_string();
        let (user, host, path, query, fragment) = (g(1), g(2), g(3), g(4), g(5));
        return Ok(Some(Url { scheme: "ssh".into(), remote: format!("{user}@{host}:{path}"), host, path, query: parse_query(&query), fragment }));
    }
    Ok(None)
}

fn from_url(scheme: &str, rest: &str) -> Url {
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    Url { scheme: scheme.into(), host: host.into(), path: path.into(), query: parse_query(query), fragment: fragment.into(), remote: format!("{scheme}://{rest}") }
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').map_or((p.to_string(), String::new()), |(k, v)| (k.into(), v.into()))).collect()
}

/// `ParseGitRef`: Ok(None) when the source is not Git at all; the bool of
/// upstream's `isGit` is true for every Ok(Some) and for the errors here.
pub fn parse_git_ref(src: &str) -> Result<Option<GitRef>, String> {
    if src.starts_with("./") || src.starts_with("../") {
        return Ok(None);
    }
    let mut res = GitRef::default();
    let url = if let Some(rest) = src.strip_prefix("github.com/") {
        res.indistinguishable_from_local = true;
        from_url("https", &format!("github.com/{rest}"))
    } else {
        let Some(u) = parse_url(src).ok().flatten() else { return Ok(None) };
        if matches!(u.scheme.as_str(), "http" | "https") && !u.path.ends_with(".git") {
            return Ok(None);
        }
        u
    };
    res.remote = url.remote.clone();
    if res.indistinguishable_from_local {
        res.remote = res.remote.split_once("://").map_or(res.remote.clone(), |(_, r)| r.to_string());
    }
    if !url.fragment.is_empty() {
        let (r, sub) = url.fragment.split_once(':').unwrap_or((&url.fragment, ""));
        res.reference = r.into();
        res.subdir = super::util::join(&["/", sub]).trim_start_matches('/').to_string();
    }
    res.scheme = url.scheme.clone();
    res.host = url.host.clone();
    res.path = url.path.clone();
    load_query(&mut res, &url.query)?;
    Ok(Some(res))
}

fn load_query(gf: &mut GitRef, query: &[(String, String)]) -> Result<(), String> {
    use super::gofmt::quote;
    let (mut tag, mut branch) = (String::new(), String::new());
    for (i, (k, v)) in query.iter().enumerate() {
        if query[..i].iter().any(|(k2, _)| k2 == k) {
            return Err(format!("query {} has multiple values", quote(k)));
        }
        let flag = |name: &str| -> Result<bool, String> {
            if v.is_empty() {
                return Ok(true);
            }
            crate::dockerfile::linter::parse_go_bool(v).ok_or_else(|| format!("invalid {name} value: {}", quote(v)))
        };
        if v.is_empty() && !matches!(k.as_str(), "submodules" | "keep-git-dir" | "fetch-by-commit") {
            return Err(format!("query {} has no value", quote(k)));
        }
        match k.as_str() {
            "ref" => {
                if !gf.reference.is_empty() && gf.reference != *v {
                    return Err(format!("ref conflicts: {} vs {}", quote(&gf.reference), quote(v)));
                }
                gf.reference = v.clone();
            }
            "tag" => tag = v.clone(),
            "branch" => branch = v.clone(),
            "subdir" => {
                if !gf.subdir.is_empty() && gf.subdir != *v {
                    return Err(format!("subdir conflicts: {} vs {}", quote(&gf.subdir), quote(v)));
                }
                gf.subdir = v.clone();
            }
            "checksum" | "commit" => gf.checksum = v.clone(),
            "keep-git-dir" => gf.keep_git_dir = Some(flag("keep-git-dir")?),
            "submodules" => gf.submodules = Some(flag("submodules")?),
            "mtime" => match v.as_str() {
                "checkout" | "commit" => gf.mtime = v.clone(),
                _ => return Err(format!("invalid mtime value: {} (must be \"checkout\" or \"commit\")", quote(v))),
            },
            "fetch-by-commit" => gf.fetch_by_commit = flag("fetch-by-commit")?,
            _ => return Err(format!("unexpected query {}", quote(k))),
        }
    }
    if !tag.is_empty() {
        if !tag.starts_with("refs/tags/") {
            tag = format!("refs/tags/{tag}");
        }
        if !gf.reference.is_empty() && gf.reference != tag {
            return Err(format!("ref conflicts: {} vs {}", quote(&gf.reference), quote(&tag)));
        }
        gf.reference = tag.clone();
    }
    if !branch.is_empty() {
        if !tag.is_empty() {
            return Err("branch conflicts with tag".into());
        }
        if !branch.starts_with("refs/heads/") {
            branch = format!("refs/heads/{branch}");
        }
        if !gf.reference.is_empty() && gf.reference != branch {
            return Err(format!("ref conflicts: {} vs {}", quote(&gf.reference), quote(&branch)));
        }
        gf.reference = branch;
    }
    Ok(())
}

impl GitRef {
    /// The LLB source identifier `llb.Git` makes for this remote and ref.
    pub fn identifier(&self, reference: &str, subdir: &str) -> String {
        let mut id = format!("git://{}{}", self.host, super::util::join(&["/", &self.path]));
        if !reference.is_empty() || !subdir.is_empty() {
            id.push('#');
            id.push_str(reference);
            if !subdir.is_empty() {
                id.push(':');
                id.push_str(subdir);
            }
        }
        id
    }

    /// The URL `llb.Git` records as `git.fullurl`.
    pub fn full_url(&self) -> String {
        if self.indistinguishable_from_local { format!("https://{}", self.remote) } else { self.remote.clone() }
    }
}

/// `isGitSource`.
pub fn is_git_source(src: &str) -> bool {
    matches!(parse_git_ref(src), Ok(Some(_)))
}

/// `isHTTPSource`: an http(s) URL that is not a Git remote.
pub fn is_http_source(src: &str) -> bool {
    (src.starts_with("http://") || src.starts_with("https://")) && !is_git_source(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_sources() {
        let g = parse_git_ref("https://github.com/moby/buildkit.git#v0.10.1").unwrap().unwrap();
        assert_eq!(g.remote, "https://github.com/moby/buildkit.git");
        assert_eq!(g.reference, "v0.10.1");
        assert_eq!(g.identifier(&g.reference, &g.subdir), "git://github.com/moby/buildkit.git#v0.10.1");
        let g = parse_git_ref("git@github.com:moby/buildkit.git").unwrap().unwrap();
        assert_eq!(g.identifier("", ""), "git://github.com/moby/buildkit.git");
        assert_eq!(g.full_url(), "git@github.com:moby/buildkit.git");
        assert!(parse_git_ref("https://example.com/file.txt").unwrap().is_none());
        assert!(parse_git_ref("foo.txt").unwrap().is_none());
        assert!(is_http_source("https://example.com/f2"));
        assert!(!is_http_source("https://github.com/moby/buildkit.git"));
        let g = parse_git_ref("https://x.io/r.git?branch=main&subdir=d").unwrap().unwrap();
        assert_eq!((g.reference.as_str(), g.subdir.as_str()), ("refs/heads/main", "d"));
        assert_eq!(parse_git_ref("https://x.io/r.git?foo=1").unwrap_err(), "unexpected query \"foo\"");
    }
}
