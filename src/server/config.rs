use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::server::{
    crypto::Kek,
    token::{
        TokenVerifier, load_hmac_key_file, load_mldsa65_pubkey_file, load_mldsa65_secret_file,
    },
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default, alias = "control_listen")]
    pub control_listen: Option<SocketAddr>,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default, alias = "s3_domain")]
    pub s3_domain: Option<String>,
    #[serde(default, alias = "allowed_hosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    pub database: DatabaseConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub auth: AuthConfig,
}

fn default_listen() -> SocketAddr {
    "[::]:9000".parse().expect("valid default socket address")
}

fn default_region() -> String {
    "us-east-1".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsConfig {
    #[serde(alias = "cert_file")]
    pub cert_file: PathBuf,
    #[serde(alias = "key_file")]
    pub key_file: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DatabaseConfig {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum StorageConfig {
    Fs {
        path: PathBuf,
    },
    Ecstore {
        volumes: Vec<String>,
        #[serde(default, alias = "erasure_parity")]
        erasure_parity: Option<usize>,
        #[serde(default, alias = "heal_interval", with = "humantime_serde::option")]
        heal_interval: Option<Duration>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuthConfig {
    #[serde(default)]
    pub token: Option<TokenAuthConfig>,
    #[serde(default)]
    pub proxy: Option<ProxyAuthConfig>,
    #[serde(default)]
    pub s3: Option<S3AuthConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TokenAuthConfig {
    #[serde(default, alias = "hs512_secret_file")]
    pub hs512_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_secret_file")]
    pub mldsa65_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_pubkey_file")]
    pub mldsa65_pubkey_file: Option<PathBuf>,
    #[serde(default, alias = "hs256_secret_file")]
    pub hs256_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default, alias = "require_registered_jti")]
    pub require_registered_jti: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyAuthConfig {
    #[serde(default, alias = "trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    #[serde(default, alias = "trusted_unix_socket")]
    pub trusted_unix_socket: bool,
    #[serde(default, alias = "proxy_secret_file")]
    pub proxy_secret_file: Option<PathBuf>,
    #[serde(default = "default_proxy_header")]
    pub header: String,
    #[serde(default = "default_groups_header", alias = "groups_header")]
    pub groups_header: String,
    #[serde(default = "default_admin_group", alias = "admin_group")]
    pub admin_group: String,
}

fn default_proxy_header() -> String {
    "X-Forwarded-Preferred-Username".to_owned()
}

fn default_groups_header() -> String {
    "X-Forwarded-Groups".to_owned()
}

fn default_admin_group() -> String {
    "servworks_admins".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct S3AuthConfig {
    #[serde(alias = "kek_file")]
    pub kek_file: PathBuf,
    #[serde(default, alias = "allow_sigv2")]
    pub allow_sigv2: bool,
    #[serde(
        default = "default_sts_ttl",
        alias = "sts_default_ttl",
        with = "humantime_serde"
    )]
    pub sts_default_ttl: Duration,
    #[serde(
        default = "default_sts_max_ttl",
        alias = "sts_max_ttl",
        with = "humantime_serde"
    )]
    pub sts_max_ttl: Duration,
    #[serde(
        default = "default_presign_max_ttl",
        alias = "presign_max_ttl",
        with = "humantime_serde"
    )]
    pub presign_max_ttl: Duration,
}

fn default_sts_ttl() -> Duration {
    Duration::from_secs(3600)
}

fn default_sts_max_ttl() -> Duration {
    Duration::from_secs(12 * 3600)
}

fn default_presign_max_ttl() -> Duration {
    Duration::from_secs(7 * 86400)
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("parsing config file {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.region.trim().is_empty(), "region must be non-empty");
        ensure!(
            !self.database.url.trim().is_empty(),
            "database.url must be non-empty"
        );
        match &self.storage {
            StorageConfig::Fs { path } => {
                ensure!(
                    !path.as_os_str().is_empty(),
                    "storage.path must be non-empty"
                );
            }
            StorageConfig::Ecstore { volumes, .. } => {
                ensure!(
                    !volumes.is_empty(),
                    "storage.volumes must contain at least one volume for ecstore"
                );
            }
        }
        if let Some(proxy) = &self.auth.proxy {
            proxy.validate()?;
        }
        if let Some(s3) = &self.auth.s3 {
            ensure!(
                s3.sts_default_ttl <= s3.sts_max_ttl,
                "auth.s3.sts-default-ttl must not exceed sts-max-ttl"
            );
            ensure!(
                s3.presign_max_ttl.as_secs() > 0 && s3.presign_max_ttl.as_secs() <= 7 * 86400,
                "auth.s3.presign-max-ttl must be between 1s and 7d"
            );
        }
        Ok(())
    }

    pub fn load_token_verifier(&self) -> Result<Option<TokenVerifier>> {
        let Some(cfg) = &self.auth.token else {
            return Ok(None);
        };
        let hs512 = cfg
            .hs512_secret_file
            .as_deref()
            .map(|p| load_hmac_key_file(p, 64))
            .transpose()?;
        let hs256 = cfg
            .hs256_secret_file
            .as_deref()
            .map(|p| load_hmac_key_file(p, 32))
            .transpose()?;
        let mldsa65_sk = cfg
            .mldsa65_secret_file
            .as_deref()
            .map(load_mldsa65_secret_file)
            .transpose()?;
        let mldsa65_pk = cfg
            .mldsa65_pubkey_file
            .as_deref()
            .map(load_mldsa65_pubkey_file)
            .transpose()?;
        let verifier = TokenVerifier::from_materials(
            hs512,
            mldsa65_sk,
            mldsa65_pk,
            hs256,
            cfg.issuer.clone(),
            cfg.audience.clone(),
        )?;
        Ok(Some(verifier))
    }

    pub fn load_proxy_secret(&self) -> Result<Option<Vec<u8>>> {
        let Some(proxy) = &self.auth.proxy else {
            return Ok(None);
        };
        let Some(path) = &proxy.proxy_secret_file else {
            return Ok(None);
        };
        let raw = std::fs::read(path)
            .with_context(|| format!("reading proxy secret {}", path.display()))?;
        let trimmed = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(&raw);
        ensure!(!trimmed.is_empty(), "proxy-secret-file must not be empty");
        Ok(Some(trimmed.to_vec()))
    }

    pub fn load_s3_kek(&self) -> Result<Option<Kek>> {
        let Some(s3) = &self.auth.s3 else {
            return Ok(None);
        };
        Ok(Some(Kek::load_file(&s3.kek_file)?))
    }
}

impl ProxyAuthConfig {
    pub fn validate(&self) -> Result<()> {
        let has_anchor = !self.trusted_proxies.is_empty()
            || self.trusted_unix_socket
            || self.proxy_secret_file.is_some();
        ensure!(
            has_anchor,
            "[auth.proxy] requires at least one trust anchor (trusted-proxies, trusted-unix-socket, or proxy-secret-file)"
        );
        for entry in &self.trusted_proxies {
            parse_proxy_net(entry)?;
        }
        ensure!(
            !self.header.trim().is_empty(),
            "auth.proxy.header must be non-empty"
        );
        Ok(())
    }

    pub fn parsed_nets(&self) -> Result<Vec<IpNet>> {
        self.trusted_proxies
            .iter()
            .map(|e| parse_proxy_net(e))
            .collect()
    }
}

pub fn parse_proxy_net(entry: &str) -> Result<IpNet> {
    if let Ok(net) = entry.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    bail!("invalid trusted-proxies entry {entry:?}: expected IP address or CIDR")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_without_trust_anchor_is_rejected() {
        let toml_str = r#"
listen = "127.0.0.1:9000"
[database]
url = "sqlite::memory:"
[storage]
type = "fs"
path = "/tmp/silo-test"
[auth.proxy]
trusted-proxies = []
trusted-unix-socket = false
header = "X-Forwarded-Preferred-Username"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn snake_case_and_kebab_case_aliases_parse() {
        let toml_str = r#"
listen = "127.0.0.1:9000"
[database]
url = "sqlite::memory:"
[storage]
type = "fs"
path = "/tmp/silo-test"
[auth.token]
hs512_secret_file = "/tmp/hs512"
require_registered_jti = true
audience = "silo"
[auth.proxy]
trusted_proxies = ["127.0.0.1", "::1/128"]
groups_header = "X-Forwarded-Groups"
admin_group = "servworks_admins"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.auth.token.unwrap().require_registered_jti);
        assert_eq!(cfg.auth.proxy.unwrap().parsed_nets().unwrap().len(), 2);
    }
}
