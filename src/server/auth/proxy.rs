use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;
use zeroize::Zeroizing;

pub use oath::proxy::{
    ProxyAuthError, ProxyIdentity, SingleHeaderError, get_single_header, parse_bearer_header,
    resolve_client_ip,
};

use crate::server::config::{LoadedProxyAuth, ProxyAuthConfig};

pub fn extract_proxy_identity(
    cfg: &ProxyAuthConfig,
    trusted_nets: &[IpNet],
    proxy_secret: Option<&[u8]>,
    peer_ip: Option<IpAddr>,
    is_unix_socket: bool,
    headers: &HeaderMap,
) -> Result<Option<ProxyIdentity>, ProxyAuthError> {
    let secret = match proxy_secret {
        Some(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => Some(Zeroizing::new(s.to_owned())),
            Err(_) => {
                for name in [
                    "x-proxy-secret",
                    cfg.header.as_str(),
                    cfg.groups_header.as_str(),
                ] {
                    match get_single_header(headers, name) {
                        Ok(_) => {}
                        Err(SingleHeaderError::Duplicate) => {
                            return Err(ProxyAuthError::DuplicateHeader);
                        }
                        Err(SingleHeaderError::InvalidUtf8) => {
                            return Err(ProxyAuthError::MalformedHeader);
                        }
                    }
                }
                return Ok(None);
            }
        },
        None => None,
    };

    let loaded = LoadedProxyAuth {
        trusted_nets: trusted_nets.to_vec(),
        trusted_unix_socket: cfg.trusted_unix_socket,
        proxy_secret: secret,
        header: cfg.header.clone(),
        groups_header: cfg.groups_header.clone(),
        admin_group: cfg.admin_group.clone(),
    };
    oath::proxy::extract_proxy_identity(&loaded, headers, peer_ip, is_unix_socket)
}
