use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use zeroize::Zeroizing;

pub use oath::config::{
    LoadedProxyAuth, ProxyAuthConfig, TlsConfig, parse_ip_or_cidr as parse_proxy_net,
};

use crate::server::{
    crypto::Kek,
    token::{
        TokenVerifier, load_hmac_key_file, load_mldsa65_pubkey_file, load_mldsa65_secret_file,
    },
};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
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
    #[serde(
        default,
        alias = "lifecycle_interval",
        with = "humantime_serde::option"
    )]
    pub lifecycle_interval: Option<Duration>,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DatabaseConfig {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub token: Option<TokenAuthConfig>,
    #[serde(default)]
    pub proxy: Option<ProxyAuthConfig>,
    #[serde(default)]
    pub s3: Option<S3AuthConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TokenAuthConfig {
    #[serde(default, alias = "hs512_secret_file")]
    pub hs512_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_secret_file")]
    pub mldsa65_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_pubkey_file")]
    pub mldsa65_pubkey_file: Option<PathBuf>,
    #[serde(default, alias = "hs256_secret_file")]
    pub hs256_secret_file: Option<PathBuf>,
    #[serde(default, alias = "jwks_url")]
    pub jwks_url: Option<String>,
    #[serde(default = "default_jwks_refresh_secs", alias = "jwks_refresh_secs")]
    pub jwks_refresh_secs: u64,
    #[serde(default, alias = "revocations_url")]
    pub revocations_url: Option<String>,
    #[serde(default, alias = "revocations_bearer_token_file")]
    pub revocations_bearer_token_file: Option<PathBuf>,
    #[serde(default, alias = "revocation_webhook_secret_file")]
    pub revocation_webhook_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default, alias = "require_registered_jti")]
    pub require_registered_jti: bool,
}

fn default_jwks_refresh_secs() -> u64 {
    300
}

impl Default for TokenAuthConfig {
    fn default() -> Self {
        Self {
            hs512_secret_file: None,
            mldsa65_secret_file: None,
            mldsa65_pubkey_file: None,
            hs256_secret_file: None,
            jwks_url: None,
            jwks_refresh_secs: default_jwks_refresh_secs(),
            revocations_url: None,
            revocations_bearer_token_file: None,
            revocation_webhook_secret_file: None,
            issuer: None,
            audience: None,
            require_registered_jti: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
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

const SYSTEMD_SILO_CREDS_PREFIX: &str = "/run/credentials/silo.service";

pub fn resolve_credential_path(path: &Path) -> PathBuf {
    let creds_dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let resolved = resolve_credential_path_with_dir(path, creds_dir.as_deref());
    if resolved != path {
        return resolved;
    }
    oath::config::resolve_credential_path(path)
}

pub(crate) fn resolve_credential_path_with_dir(path: &Path, creds_dir: Option<&Path>) -> PathBuf {
    let Some(dir) = creds_dir else {
        return path.to_path_buf();
    };
    if let Some(raw) = path.to_str()
        && let Some(rest) = raw
            .strip_prefix("$CREDENTIALS_DIRECTORY/")
            .or_else(|| raw.strip_prefix("${CREDENTIALS_DIRECTORY}/"))
    {
        let rel = Path::new(rest);
        if !rest.is_empty()
            && rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return dir.join(rel);
        }
    }
    if let Ok(rel) = path.strip_prefix(SYSTEMD_SILO_CREDS_PREFIX)
        && !rel.as_os_str().is_empty()
        && rel
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        && std::fs::File::open(path).is_err()
    {
        let candidate = dir.join(rel);
        if std::fs::File::open(&candidate).is_ok() {
            return candidate;
        }
    }
    path.to_path_buf()
}

pub trait ProxyAuthConfigExt {
    fn parsed_nets(&self) -> Result<Vec<IpNet>>;
}

impl ProxyAuthConfigExt for ProxyAuthConfig {
    fn parsed_nets(&self) -> Result<Vec<IpNet>> {
        self.trusted_proxies
            .iter()
            .map(|e| parse_proxy_net(e))
            .collect()
    }
}

fn validate_silo_proxy(proxy: &ProxyAuthConfig) -> Result<()> {
    ensure!(
        !proxy.trusted_unix_socket,
        "auth.proxy.trusted-unix-socket is unsupported because silo binds TCP listeners only"
    );
    ensure!(
        !proxy.header.trim().is_empty(),
        "auth.proxy.header must be non-empty"
    );
    proxy.validate()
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
        if let Some(token) = &self.auth.token {
            if let Some(url) = &token.jwks_url {
                let parsed = url::Url::parse(url.trim())
                    .with_context(|| format!("invalid auth.token.jwks-url {url:?}"))?;
                ensure!(
                    matches!(parsed.scheme(), "http" | "https"),
                    "auth.token.jwks-url must use http or https"
                );
                ensure!(
                    token.jwks_refresh_secs > 0,
                    "auth.token.jwks-refresh-secs must be > 0"
                );
            }
            if let Some(url) = &token.revocations_url {
                let parsed = url::Url::parse(url.trim())
                    .with_context(|| format!("invalid auth.token.revocations-url {url:?}"))?;
                ensure!(
                    matches!(parsed.scheme(), "http" | "https"),
                    "auth.token.revocations-url must use http or https"
                );
            }
        }
        if let Some(proxy) = &self.auth.proxy {
            validate_silo_proxy(proxy)?;
        }
        if let Some(s3) = &self.auth.s3 {
            ensure!(
                s3.sts_max_ttl.as_secs() >= 60 && s3.sts_max_ttl.as_secs() <= 7 * 86400,
                "auth.s3.sts-max-ttl must be between 60s and 7d"
            );
            ensure!(
                !s3.allow_sigv2,
                "auth.s3.allow-sigv2 = true is unsupported; Silo enforces SigV4 only"
            );
            ensure!(
                s3.sts_default_ttl.as_secs() >= 60,
                "auth.s3.sts-default-ttl must be at least 60s"
            );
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
            .map(|p| load_hmac_key_file(&resolve_credential_path(p), 64))
            .transpose()?;
        let hs256 = cfg
            .hs256_secret_file
            .as_deref()
            .map(|p| load_hmac_key_file(&resolve_credential_path(p), 32))
            .transpose()?;
        let mldsa65_sk = cfg
            .mldsa65_secret_file
            .as_deref()
            .map(|p| load_mldsa65_secret_file(&resolve_credential_path(p)))
            .transpose()?;
        let mldsa65_pk = cfg
            .mldsa65_pubkey_file
            .as_deref()
            .map(|p| load_mldsa65_pubkey_file(&resolve_credential_path(p)))
            .transpose()?;
        let verifier = TokenVerifier::from_materials(
            hs512,
            mldsa65_sk,
            mldsa65_pk,
            hs256,
            cfg.issuer.clone(),
            cfg.audience.clone(),
        )?;
        let has_jwks = cfg
            .jwks_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());
        ensure!(
            verifier.has_any_verifier() || has_jwks,
            "[auth.token] requires at least one verification key or jwks-url"
        );
        Ok(Some(verifier))
    }

    pub fn load_revocation_webhook_secret(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(path) = self
            .auth
            .token
            .as_ref()
            .and_then(|t| t.revocation_webhook_secret_file.as_deref())
        else {
            return Ok(None);
        };
        let resolved = resolve_credential_path(path);
        let secret = oath::config::load_secret_file(&resolved, "revocation-webhook-secret-file")?;
        Ok(Some(Zeroizing::new(secret.as_bytes().to_vec())))
    }

    pub fn load_proxy_auth(&self) -> Result<Option<LoadedProxyAuth>> {
        let Some(proxy) = &self.auth.proxy else {
            return Ok(None);
        };
        validate_silo_proxy(proxy)?;
        let mut resolved = proxy.clone();
        if let Some(ref path) = resolved.proxy_secret_file {
            resolved.proxy_secret_file = Some(resolve_credential_path(path));
        }
        let loaded = resolved.load()?;
        if let Some(ref secret) = loaded.proxy_secret {
            ensure!(
                secret.len() >= 32,
                "proxy-secret-file must be at least 32 bytes"
            );
        }
        Ok(Some(loaded))
    }

    pub fn load_proxy_secret(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .load_proxy_auth()?
            .and_then(|loaded| loaded.proxy_secret)
            .map(|s| Zeroizing::new(s.as_bytes().to_vec())))
    }

    pub fn load_s3_kek(&self) -> Result<Option<Kek>> {
        let Some(s3) = &self.auth.s3 else {
            return Ok(None);
        };
        Ok(Some(Kek::load_file(&resolve_credential_path(
            &s3.kek_file,
        ))?))
    }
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

    #[test]
    fn example_config_parses_and_validates() {
        let example = include_str!("../../config/server.example.toml");
        let cfg: Config = toml::from_str(example).expect("example config must parse");
        cfg.validate().expect("example config must validate");
    }

    #[test]
    fn unknown_fields_and_unix_socket_and_bad_sts_ttl_rejected() {
        let unknown = r#"
listen = "127.0.0.1:9000"
bogus-field = true
[database]
url = "sqlite::memory:"
[storage]
type = "fs"
path = "/tmp/silo-test"
"#;
        assert!(toml::from_str::<Config>(unknown).is_err());

        let unix_sock = r#"
listen = "127.0.0.1:9000"
[database]
url = "sqlite::memory:"
[storage]
type = "fs"
path = "/tmp/silo-test"
[auth.proxy]
trusted-unix-socket = true
"#;
        let cfg: Config = toml::from_str(unix_sock).unwrap();
        assert!(cfg.validate().is_err());

        let bad_sts = r#"
listen = "127.0.0.1:9000"
[database]
url = "sqlite::memory:"
[storage]
type = "fs"
path = "/tmp/silo-test"
[auth.s3]
kek-file = "/tmp/kek"
sts-default-ttl = "30s"
sts-max-ttl = "45s"
"#;
        let cfg: Config = toml::from_str(bad_sts).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn ipv4_mapped_ipv6_proxy_nets_canonicalized() {
        let single = parse_proxy_net("::ffff:127.0.0.1").unwrap();
        assert!(single.contains(&"127.0.0.1".parse::<std::net::IpAddr>().unwrap()));

        let cidr = parse_proxy_net("::ffff:10.0.0.0/104").unwrap();
        assert!(cidr.contains(&"10.1.2.3".parse::<std::net::IpAddr>().unwrap()));
        assert!(!cidr.contains(&"11.1.2.3".parse::<std::net::IpAddr>().unwrap()));
    }

    #[test]
    fn empty_token_config_and_short_proxy_secret_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let short_secret = dir.path().join("short.secret");
        std::fs::write(&short_secret, "too-short-secret\n").unwrap();

        let cfg = Config {
            listen: "127.0.0.1:9000".parse().unwrap(),
            control_listen: None,
            region: "us-east-1".into(),
            s3_domain: None,
            allowed_hosts: vec![],
            lifecycle_interval: None,
            tls: None,
            database: DatabaseConfig {
                url: "sqlite::memory:".into(),
            },
            storage: StorageConfig::Fs {
                path: dir.path().to_path_buf(),
            },
            auth: AuthConfig {
                token: Some(TokenAuthConfig::default()),
                proxy: Some(ProxyAuthConfig {
                    trusted_proxies: vec!["127.0.0.1".into()],
                    trusted_unix_socket: false,
                    proxy_secret_file: Some(short_secret),
                    header: "X-Forwarded-Preferred-Username".into(),
                    groups_header: "X-Forwarded-Groups".into(),
                    admin_group: oath::config::default_admin_group(),
                }),
                s3: None,
            },
        };
        assert!(cfg.load_token_verifier().is_err());
        assert!(cfg.load_proxy_secret().is_err());
    }
}
