use std::{io::IsTerminal, path::PathBuf};

use anyhow::{Result, ensure};
use url::Url;

pub use oath::client::{
    ClientApp, ClientConfig, OathSessionStore, ServerProfile, validate_server_url,
};

pub const APP: ClientApp = ClientApp::new("silo", "SILO");

pub fn default_config_path() -> Result<PathBuf> {
    APP.default_config_path()
}

pub fn ensure_transport(url: &Url, insecure_http: bool) -> Result<()> {
    validate_server_url(url, insecure_http)
}

pub fn new_server_profile(
    mut url: Url,
    token: Option<String>,
    insecure_http: bool,
) -> Result<ServerProfile> {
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
            .is_none_or(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic())),
        "token must be nonempty printable ASCII without whitespace"
    );
    if !url.path().ends_with('/') {
        url.set_path(&format!("{}/", url.path()));
    }
    Ok(ServerProfile {
        url,
        token,
        token_file: None,
        issuer: None,
        credential_helper: None,
        credential_key: None,
        insecure_http,
    })
}

pub fn resolve_token(profile: &ServerProfile) -> Result<Option<String>> {
    let tok = profile.resolved_token()?;
    if let Some(ref t) = tok {
        ensure!(
            !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()),
            "token must be nonempty printable ASCII without whitespace"
        );
    }
    Ok(tok)
}

pub fn resolve_profile(cfg: &ClientConfig, name: Option<&str>) -> Result<ServerProfile> {
    let profile = cfg.selected(APP, name)?;
    let token = resolve_token(&profile)?;
    let mut resolved = new_server_profile(profile.url, token, profile.insecure_http)?;
    resolved.issuer = profile.issuer;
    resolved.credential_helper = profile.credential_helper;
    resolved.credential_key = profile.credential_key;
    Ok(resolved)
}

pub fn prompt_hidden_token() -> Result<Option<String>> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let tok = oath::client::read_hidden_line("Token (empty for anonymous): ")?;
    Ok((!tok.is_empty()).then_some(tok))
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, path::Path};

    use super::*;

    #[test]
    fn config_roundtrip_atomic_0600_symlink_and_zero_inline_secrets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg_path = dir.path().join("silo/config.toml");
        let mut cfg = ClientConfig {
            default_server: Some("prod".into()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "prod".into(),
            new_server_profile(
                "https://s3.example.com".parse()?,
                Some("tok123".into()),
                false,
            )?,
        );
        assert!(
            cfg.save(&cfg_path).is_err(),
            "ClientConfig::save must refuse inline tokens without save_for"
        );
        assert!(
            !toml::to_string(&cfg)?.contains("tok123"),
            "config.toml must never serialize inline tokens"
        );
        cfg.servers.get_mut("prod").unwrap().token = None;
        cfg.save(&cfg_path)?;

        assert_eq!(
            std::fs::metadata(&cfg_path)?.permissions().mode() & 0o777,
            0o600
        );
        let raw = std::fs::read_to_string(&cfg_path)?;
        assert!(
            !raw.contains("tok123"),
            "config.toml must never serialize inline tokens"
        );
        let loaded = ClientConfig::load(&cfg_path)?;
        let prof = resolve_profile(&loaded, None)?;
        assert_eq!(prof.url.as_str(), "https://s3.example.com/");
        assert!(prof.token.is_none());

        let link = dir.path().join("linked.toml");
        std::os::unix::fs::symlink(&cfg_path, &link)?;
        cfg.save(&link)?;
        assert!(std::fs::symlink_metadata(&link)?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn save_follows_dangling_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("nested/real-config.toml");
        let link = dir.path().join("dangling.toml");
        std::os::unix::fs::symlink(Path::new("nested/real-config.toml"), &link)?;
        assert!(!target.exists());

        let mut cfg = ClientConfig {
            default_server: Some("prod".into()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "prod".into(),
            new_server_profile("https://s3.example.com".parse()?, None, false)?,
        );
        cfg.save(&link)?;

        assert!(std::fs::symlink_metadata(&link)?.file_type().is_symlink());
        assert!(target.exists());
        assert_eq!(
            std::fs::metadata(&target)?.permissions().mode() & 0o777,
            0o600
        );
        let loaded = ClientConfig::load(&link)?;
        assert_eq!(
            resolve_profile(&loaded, None)?.url.as_str(),
            "https://s3.example.com/"
        );
        Ok(())
    }

    #[test]
    fn resolve_rejects_stored_remote_http_without_insecure_flag() -> Result<()> {
        let mut cfg = ClientConfig {
            default_server: Some("remote".into()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "remote".into(),
            new_server_profile("http://s3.example.com".parse()?, Some("tok".into()), false)?,
        );
        assert!(resolve_profile(&cfg, Some("remote")).is_err());

        cfg.servers.insert(
            "remote-insecure".into(),
            new_server_profile("http://s3.example.com".parse()?, Some("tok".into()), true)?,
        );
        let resolved = resolve_profile(&cfg, Some("remote-insecure"))?;
        assert!(resolved.insecure_http);
        assert_eq!(resolved.url.as_str(), "http://s3.example.com/");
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
