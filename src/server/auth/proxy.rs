use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;
use subtle::ConstantTimeEq;

use crate::server::config::ProxyAuthConfig;

#[derive(Debug, Clone)]
pub struct ProxyIdentity {
    pub sub: String,
    pub admin: bool,
}

pub fn extract_proxy_identity(
    cfg: &ProxyAuthConfig,
    trusted_nets: &[IpNet],
    proxy_secret: Option<&[u8]>,
    peer_ip: Option<IpAddr>,
    is_unix_socket: bool,
    headers: &HeaderMap,
) -> Option<ProxyIdentity> {
    if !trusted_nets.is_empty() || cfg.trusted_unix_socket {
        let ip_ok = peer_ip.is_some_and(|ip| trusted_nets.iter().any(|net| net.contains(&ip)));
        let unix_ok = cfg.trusted_unix_socket && is_unix_socket;
        if !ip_ok && !unix_ok {
            return None;
        }
    }

    if let Some(expected_secret) = proxy_secret {
        let provided = headers
            .get("X-Proxy-Secret")
            .and_then(|v| v.to_str().ok())
            .map(str::as_bytes)?;
        if provided.len() != expected_secret.len() || !bool::from(provided.ct_eq(expected_secret)) {
            return None;
        }
    }

    let raw_user = headers.get(&cfg.header)?.to_str().ok()?;
    let user = raw_user.trim();
    if user.is_empty() || user.len() > 256 || user.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }

    let mut admin = false;
    if let Some(raw_groups) = headers
        .get(&cfg.groups_header)
        .and_then(|v| v.to_str().ok())
        && raw_groups.len() <= 8192
    {
        admin = raw_groups
            .split(',')
            .map(str::trim)
            .any(|g| !g.is_empty() && g == cfg.admin_group);
    }

    Some(ProxyIdentity {
        sub: user.to_owned(),
        admin,
    })
}
