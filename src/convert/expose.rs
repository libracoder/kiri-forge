//! EXPOSE: `[ip:][host:]port[-end][/proto]` down to `port/proto` keys.
//!
//! Ported from BuildKit v0.33.1 (Apache-2.0)
//! `frontend/dockerfile/dockerfile2llb/convert_expose.go`.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

/// What EXPOSE asks the linter about one raw port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExposeLint {
    /// ExposeProtoCasing, with the raw port.
    ProtoCasing(String),
    /// ExposeInvalidFormat, with the raw port.
    InvalidFormat(String),
}

/// `parsePorts`: every raw spec to its `port/proto` list, in order, plus the
/// lint findings in the order they are raised.
pub fn parse_ports(ports: &[String]) -> Result<(Vec<String>, Vec<ExposeLint>), String> {
    let mut out = Vec::new();
    let mut lint = Vec::new();
    for p in ports {
        out.extend(parse_port(p, &mut lint)?);
    }
    Ok((out, lint))
}

fn split_parts(raw: &str) -> (String, String, String) {
    let parts: Vec<&str> = raw.split(':').collect();
    match parts.len() {
        1 => (String::new(), String::new(), parts[0].into()),
        2 => (String::new(), parts[0].into(), parts[1].into()),
        3 => (parts[0].into(), parts[1].into(), parts[2].into()),
        n => (parts[..n - 2].join(":"), parts[n - 2].into(), parts[n - 1].into()),
    }
}

fn split_proto_port(raw: &str) -> Result<(String, String), String> {
    let (port, proto) = raw.split_once('/').unwrap_or((raw, ""));
    if port.is_empty() {
        return Err("no port specified".into());
    }
    match proto.to_lowercase().as_str() {
        "" => Ok(("tcp".into(), port.into())),
        "tcp" | "udp" | "sctp" => Ok((proto.into(), port.into())),
        _ => Err(format!("invalid proto: {proto}")),
    }
}

fn parse_port_number(raw: &str) -> Result<i64, String> {
    use crate::dockerfile::go::{self, IntErr};
    if raw.is_empty() {
        return Err("value is empty".into());
    }
    // strconv.ParseInt(raw, 10, 0)
    let n = go::parse_int(raw, 0).map_err(|e| match e {
        IntErr::Syntax => "invalid syntax",
        IntErr::Range => "value out of range",
    })?;
    if !(0..=65535).contains(&n) {
        return Err("value out of range (0–65535)".into());
    }
    Ok(n)
}

fn parse_port_range(ports: &str) -> Result<(i64, i64), String> {
    if ports.is_empty() {
        return Err("empty string specified for ports".into());
    }
    let (start, end, ranged) = match ports.split_once('-') {
        Some((s, e)) => (s, e, true),
        None => (ports, "", false),
    };
    let s = parse_port_number(start).map_err(|e| format!("invalid start port '{start}': {e}"))?;
    if !ranged || start == end {
        return Ok((s, s));
    }
    let e = parse_port_number(end).map_err(|e| format!("invalid end port '{end}': {e}"))?;
    if e < s {
        return Err(format!("invalid port range: {ports}"));
    }
    Ok((s, e))
}

/// Go's `net.ParseIP`: dotted IPv4 or IPv6 (with an embedded IPv4 tail).
fn is_ip(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok() || (s.contains(':') && s.parse::<std::net::Ipv6Addr>().is_ok())
}

fn parse_port(raw: &str, lint: &mut Vec<ExposeLint>) -> Result<Vec<String>, String> {
    let (mut ip, host_port, container) = split_parts(raw);
    let (proto, container) = split_proto_port(&container).map_err(|e| format!("invalid port: {}: {e}", super::gofmt::quote(raw)))?;
    if proto != proto.to_lowercase() {
        lint.push(ExposeLint::ProtoCasing(raw.into()));
    }
    if !ip.is_empty() || !host_port.is_empty() {
        lint.push(ExposeLint::InvalidFormat(raw.into()));
    }
    if ip.starts_with('[') {
        // net.SplitHostPort(ip + ":") takes the brackets off
        let hp = format!("{ip}:");
        match hp.strip_prefix('[').and_then(|r| r.split_once("]:")) {
            Some((host, "")) if !host.contains(['[', ']']) => ip = host.to_string(),
            _ => return Err(format!("invalid IP address {ip}: address {hp}: {}", split_host_port_error(&hp))),
        }
    }
    if !ip.is_empty() && !is_ip(&ip) {
        return Err(format!("invalid IP address: {ip}"));
    }
    let (start, end) = parse_port_range(&container).map_err(|_| format!("invalid containerPort: {container}"))?;
    if !host_port.is_empty() {
        let (hs, he) = parse_port_range(&host_port).map_err(|_| format!("invalid hostPort: {host_port}"))?;
        if end - start != he - hs && end != start {
            return Err(format!("invalid ranges specified for container and host Ports: {container} and {host_port}"));
        }
    }
    let proto = proto.to_lowercase();
    // A range is up to 65,536 ports from one word; each is kept as a
    // string here, as an image config key, in the step's history and its
    // cache key: charged to the conversion's budget before it is made.
    let count = usize::try_from(end.saturating_sub(start).saturating_add(1)).unwrap_or(usize::MAX);
    crate::dockerfile::limits::charge(count.saturating_mul(PORT_BYTES))?;
    Ok((start..=end).map(|p| format!("{p}/{proto}")).collect())
}

/// What one exposed port costs the conversion, in all its copies.
const PORT_BYTES: usize = 160;

/// The reason Go's `net.SplitHostPort` gives for a bracketed host it cannot split.
fn split_host_port_error(hp: &str) -> &'static str {
    match hp.find(']') {
        None => "missing ']' in address",
        Some(i) if hp[i + 1..].starts_with(':') => {
            if hp[1..i].contains('[') || hp[i + 1..].contains(']') {
                "unexpected ']' in address"
            } else {
                "too many colons in address"
            }
        }
        Some(_) => "missing port in address",
    }
}

/// The history text: Go's `%v` of the parsed list, brackets included.
pub fn history_text(ports: &[String]) -> String {
    format!("EXPOSE {}", super::gofmt::list(ports))
}

// Notice: three of the inputs in these tests are copied from BuildKit
// `frontend/dockerfile/dockerfile2llb/dispatchers_test.go` (Copyright The
// BuildKit Authors, Apache License 2.0). Licence texts and upstream notices
// are in NOTICE, section "Test material from other projects".
#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn ports_like_buildkit() {
        let (p, l) = parse_ports(&s(&["80", "53/UDP", "8000-8002/udp", "127.0.0.1:8080:80", "9000:90/sctp"])).unwrap();
        assert_eq!(p, s(&["80/tcp", "53/udp", "8000/udp", "8001/udp", "8002/udp", "80/tcp", "90/sctp"]));
        assert_eq!(
            l,
            vec![ExposeLint::ProtoCasing("53/UDP".into()), ExposeLint::InvalidFormat("127.0.0.1:8080:80".into()), ExposeLint::InvalidFormat("9000:90/sctp".into())]
        );
        assert_eq!(history_text(&s(&["1234/udp", "2375/tcp"])), "EXPOSE [1234/udp 2375/tcp]");
        let (p, _) = parse_ports(&s(&["[::1]:80:80"])).unwrap();
        assert_eq!(p, s(&["80/tcp"]));
    }

    #[test]
    fn port_errors_like_buildkit() {
        assert_eq!(parse_ports(&s(&["80/xyz"])).unwrap_err(), "invalid port: \"80/xyz\": invalid proto: xyz");
        assert_eq!(parse_ports(&s(&["/tcp"])).unwrap_err(), "invalid port: \"/tcp\": no port specified");
        assert_eq!(parse_ports(&s(&["70000"])).unwrap_err(), "invalid containerPort: 70000");
        assert_eq!(parse_ports(&s(&["abc"])).unwrap_err(), "invalid containerPort: abc");
        assert_eq!(parse_ports(&s(&["1.2.3:80:80"])).unwrap_err(), "invalid IP address: 1.2.3");
        assert_eq!(parse_ports(&s(&["x:80"])).unwrap_err(), "invalid hostPort: x");
        assert_eq!(parse_ports(&s(&["1-3:80-81"])).unwrap_err(), "invalid ranges specified for container and host Ports: 80-81 and 1-3");
    }
}
