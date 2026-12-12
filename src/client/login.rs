use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use oath::client::{OathSessionStore, resolve_direct_token, run_ssh_login, run_web_login};
use reqwest::Method;
use url::Url;

use crate::client::{
    config::{APP, ClientConfig, ensure_transport, new_server_profile},
    http::{ApiClient, print_json},
};

pub const EXPECTED_SSH_NAMESPACE: &str = "servworks-login:silo";

pub struct LoginArgs {
    pub name: String,
    pub url: Url,
    pub token: Option<String>,
    pub web: bool,
    pub ssh: bool,
    pub identity: Option<PathBuf>,
    pub insecure_http: bool,
    pub issuer: Option<String>,
    pub set_default: bool,
}

pub async fn run_login(cfg_path: &Path, args: LoginArgs) -> Result<()> {
    ensure_transport(&args.url, args.insecure_http)?;
    let issuer = match args.issuer {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                let parsed = Url::parse(trimmed)
                    .with_context(|| format!("invalid --issuer URL {trimmed:?}"))?;
                ensure!(
                    matches!(parsed.scheme(), "http" | "https"),
                    "--issuer URL must use http or https"
                );
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };
    let base_profile = new_server_profile(args.url.clone(), None, args.insecure_http)?;

    let token = if args.web {
        Some(run_web_login(&base_profile.url).await?)
    } else if args.ssh {
        Some(
            run_ssh_login(
                &base_profile.url,
                EXPECTED_SSH_NAMESPACE,
                args.identity.as_deref(),
            )
            .await?,
        )
    } else {
        resolve_direct_token(APP, args.token.as_deref())?
    };

    let mut cfg = ClientConfig::load(cfg_path)?;
    let mut profile = new_server_profile(args.url, token, args.insecure_http)?;
    profile.issuer = issuer.clone();
    if let (Some(iss), Some(tok)) = (issuer.as_deref(), profile.token.as_deref()) {
        OathSessionStore::save_default_jwt(iss, tok)?;
    }
    let set_default = args.set_default || cfg.default_server.is_none();
    cfg.servers.insert(args.name.clone(), profile);
    if set_default {
        cfg.default_server = Some(args.name.clone());
    }
    cfg.save(cfg_path)?;
    eprintln!(
        "Logged in to server '{}' ({})",
        args.name,
        cfg_path.display()
    );
    Ok(())
}

pub fn run_use(cfg_path: &Path, name: &str) -> Result<()> {
    let mut cfg = ClientConfig::load(cfg_path)?;
    cfg.set_default(name)?;
    cfg.save(cfg_path)?;
    eprintln!("Default server set to '{name}'");
    Ok(())
}

pub async fn run_whoami(api: &ApiClient) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["auth", "whoami"], &[], None)
        .await?;
    print_json(&val)
}
