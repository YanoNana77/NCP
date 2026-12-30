//! Endpoint parsing and normalization (design §6.1, IPv6 support).
//!
//! Endpoints are stored as `Endpoint { kind, host, port }` on the wire but must
//! be turned into real [`SocketAddr`]s for I/O. We support IPv4 (`1.2.3.4:5000`)
//! and IPv6 (`[2001:db8::1]:5000` — brackets are mandatory for IPv6 to
//! disambiguate the colons).

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use ncp_types::error::{NcpError, NcpResult};
use ncp_types::wire::Endpoint;

/// UDP kind tag.
pub const KIND_UDP: u8 = 0;
/// TCP kind tag.
pub const KIND_TCP: u8 = 1;

/// Parse a `host:port` string into an [`Endpoint`], inferring UDP/TCP from a
/// leading `udp://` / `tcp://` scheme (default UDP). IPv6 hosts may be written
/// with or without brackets.
pub fn parse_endpoint(s: &str) -> NcpResult<Endpoint> {
    let (kind, rest) = if let Some(r) = s.strip_prefix("udp://") {
        (KIND_UDP, r)
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (KIND_TCP, r)
    } else {
        (KIND_UDP, s)
    };
    let (host, port) = split_host_port(rest)?;
    // Validate the host parses as an IP (we only route to IPs, not hostnames,
    // for the DHT; hostnames are allowed for bootstrap only and handled there).
    validate_host(&host)?;
    Ok(Endpoint {
        kind,
        host,
        port,
    })
}

/// Split `host:port` handling bracketed IPv6 (`[::1]:5000`).
fn split_host_port(s: &str) -> NcpResult<(String, u16)> {
    if let Some(inner) = s.strip_prefix('[') {
        // IPv6 bracket form: [addr]:port
        let (addr, port) = inner
            .split_once(']')
            .ok_or_else(|| NcpError::Transport(format!("bad IPv6 literal: {s}")))?;
        let port = port.strip_prefix(':').ok_or_else(|| {
            NcpError::Transport(format!("IPv6 host missing ':port': {s}"))
        })?;
        let port: u16 = port
            .parse()
            .map_err(|_| NcpError::Transport(format!("bad port: {port}")))?;
        Ok((addr.to_string(), port))
    } else {
        // IPv4 or bare host:port.
        let (host, port) = s
            .rsplit_once(':')
            .ok_or_else(|| NcpError::Transport(format!("missing ':port': {s}")))?;
        let port: u16 = port
            .parse()
            .map_err(|_| NcpError::Transport(format!("bad port: {port}")))?;
        Ok((host.to_string(), port))
    }
}

/// Validate and normalize a host string to an [`IpAddr`].
pub fn validate_host(host: &str) -> NcpResult<IpAddr> {
    host.parse::<IpAddr>()
        .map_err(|_| NcpError::Transport(format!("invalid host: {host}")))
}

/// Turn an [`Endpoint`] into a real [`SocketAddr`].
pub fn to_socket_addr(ep: &Endpoint) -> NcpResult<SocketAddr> {
    let ip = validate_host(&ep.host)?;
    Ok(SocketAddr::new(ip, ep.port))
}

/// Build a canonical string form for logging / storage. IPv6 is bracketed.
pub fn format_endpoint(ep: &Endpoint) -> String {
    let scheme = if ep.is_udp() { "udp" } else { "tcp" };
    let host = match validate_host(&ep.host) {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => ep.host.clone(),
    };
    format!("{scheme}://{host}:{}", ep.port)
}

/// Construct a UDP endpoint from an IPv6 address and port.
pub fn udp_v6_endpoint(addr: Ipv6Addr, port: u16) -> Endpoint {
    Endpoint {
        kind: KIND_UDP,
        host: addr.to_string(),
        port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4() {
        let ep = parse_endpoint("1.2.3.4:5000").unwrap();
        assert_eq!(ep.host, "1.2.3.4");
        assert_eq!(ep.port, 5000);
        assert!(ep.is_udp());
    }

    #[test]
    fn parses_ipv6_bracketed() {
        let ep = parse_endpoint("[2001:db8::1]:5000").unwrap();
        assert_eq!(ep.host, "2001:db8::1");
        assert_eq!(ep.port, 5000);
    }

    #[test]
    fn scheme_prefix_sets_tcp() {
        let ep = parse_endpoint("tcp://10.0.0.5:6000").unwrap();
        assert_eq!(ep.kind, KIND_TCP);
        assert!(!ep.is_udp());
    }

    #[test]
    fn socket_addr_roundtrip_v6() {
        let ep = udp_v6_endpoint(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 5000);
        let sa = to_socket_addr(&ep).unwrap();
        assert_eq!(sa.port(), 5000);
        assert!(matches!(sa.ip(), IpAddr::V6(_)));
        // Canonical form brackets the v6 host.
        let s = format_endpoint(&ep);
        assert!(s.contains("[2001:db8::1]"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_endpoint("not-an-endpoint").is_err());
        assert!(parse_endpoint("1.2.3.4:99999").is_err());
        assert!(parse_endpoint("[::1]").is_err()); // missing port
    }
}
