use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub default_server: Option<String>,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub url: Url,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

pub fn default_config_path() -> Result<PathBuf> {
    if let Some(env_path) = std::env::var_os("SILO_CONFIG").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_path));
    }
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("set XDG_CONFIG_HOME, HOME, SILO_CONFIG, or --config")?;
    Ok(root.join("silo/config.toml"))
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(toml::from_str(&text).context("parsing client configuration")?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err.into()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
        };
        let target = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                std::fs::canonicalize(path).context("resolving symlinked client configuration")?
            }
            _ => path.to_owned(),
        };
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
        tmp.write_all(toml::to_string_pretty(self)?.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target)?;
        Ok(())
    }

    pub fn selected(&self, name: Option<&str>) -> Result<&ServerProfile> {
        let env_server = std::env::var("SILO_SERVER").ok().filter(|v| !v.is_empty());
        let name = name
            .or(env_server.as_deref())
            .or(self.default_server.as_deref())
            .context("no default server configured; run `silo login`")?;
        self.servers
            .get(name)
            .with_context(|| format!("unknown server {name:?}"))
    }

    pub fn resolve(&self, name: Option<&str>) -> Result<ServerProfile> {
        let env_token = std::env::var("SILO_TOKEN").ok().filter(|v| !v.is_empty());
        if let Some(raw_url) = std::env::var("SILO_URL").ok().filter(|v| !v.is_empty()) {
            let url = Url::parse(&raw_url).context("parsing SILO_URL")?;
            ensure_transport(&url, false)?;
            return ServerProfile::new(url, env_token);
        }
        let server = self.selected(name)?;
        let token = match env_token {
            Some(tok) => Some(tok),
            None => server.resolve_token()?,
        };
        ServerProfile::new(server.url.clone(), token)
    }
}

impl ServerProfile {
    pub fn new(mut url: Url, token: Option<String>) -> Result<Self> {
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "server URL must use http or https"
        );
        ensure!(
            url.host_str().is_some() && url.username().is_empty() && url.password().is_none(),
            "invalid server URL"
        );
        ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "server URL cannot contain query or fragment"
        );
        ensure!(
            token
                .as_ref()
                .is_none_or(|t| { !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()) }),
            "token must be nonempty printable ASCII without whitespace"
        );
        if !url.path().ends_with('/') {
            url.set_path(&format!("{}/", url.path()));
        }
        Ok(Self {
            url,
            token,
            token_file: None,
        })
    }

    pub fn resolve_token(&self) -> Result<Option<String>> {
        if let Some(tok) = &self.token {
            return Ok(Some(tok.clone()));
        }
        let Some(path) = &self.token_file else {
            return Ok(None);
        };
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading token_file {}", path.display()))?;
        let tok = raw.trim_end_matches(['\r', '\n']).to_owned();
        ensure!(
            !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_graphic()),
            "token_file must contain nonempty printable ASCII without whitespace"
        );
        Ok(Some(tok))
    }
}

pub fn ensure_transport(url: &Url, insecure_http: bool) -> Result<()> {
    let loopback = match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    ensure!(
        url.scheme() != "http" || loopback || insecure_http,
        "refusing plain HTTP to {}; use HTTPS or pass --insecure-http",
        url.host_str().unwrap_or_default()
    );
    Ok(())
}

pub fn read_token_line(mut input: impl std::io::BufRead) -> Result<String> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    let tok = line.trim_end_matches(['\r', '\n']).to_owned();
    ensure!(!tok.is_empty(), "no token provided on stdin");
    Ok(tok)
}

pub fn prompt_hidden_token() -> Result<Option<String>> {
    use std::io::{BufRead, IsTerminal, Write};
    use std::os::fd::AsRawFd;

    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Ok(None);
    }
    eprint!("Token (empty for anonymous): ");
    std::io::stderr().flush()?;

    let fd = stdin.as_raw_fd();
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    let has_termios = unsafe { libc::tcgetattr(fd, &mut saved) } == 0;
    if has_termios {
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
    }
    let mut line = String::new();
    let res = stdin.lock().read_line(&mut line);
    if has_termios {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    }
    eprintln!();
    res?;
    let tok = line.trim_end_matches(['\r', '\n']).to_owned();
    Ok((!tok.is_empty()).then_some(tok))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn config_roundtrip_atomic_0600_and_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg_path = dir.path().join("silo/config.toml");
        let mut cfg = ClientConfig {
            default_server: Some("prod".into()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "prod".into(),
            ServerProfile::new("https://s3.example.com".parse()?, Some("tok123".into()))?,
        );
        cfg.save(&cfg_path)?;

        assert_eq!(
            std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777,
            0o600
        );
        let loaded = ClientConfig::load(&cfg_path)?;
        assert_eq!(
            loaded.selected(None)?.url.as_str(),
            "https://s3.example.com/"
        );
        assert_eq!(loaded.selected(None)?.token.as_deref(), Some("tok123"));

        let link = dir.path().join("linked.toml");
        std::os::unix::fs::symlink(&cfg_path, &link)?;
        cfg.save(&link)?;
        assert!(std::fs::symlink_metadata(&link)?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn transport_rejects_remote_http_unless_insecure() -> Result<()> {
        for (raw, ok) in [
            ("http://127.0.0.1:9000/", true),
            ("http://[::1]:9000/", true),
            ("http://localhost:9000/", true),
            ("https://s3.servworks.dev/", true),
            ("http://s3.servworks.dev/", false),
        ] {
            let u = Url::parse(raw)?;
            assert_eq!(ensure_transport(&u, false).is_ok(), ok, "{raw}");
            ensure_transport(&u, true)?;
        }
        Ok(())
    }
}
