use std::{
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Method;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::client::{
    config::{ClientConfig, ServerProfile, ensure_transport, prompt_hidden_token, read_token_line},
    http::{ApiClient, print_json},
};

pub struct LoginArgs {
    pub name: String,
    pub url: Url,
    pub token: Option<String>,
    pub web: bool,
    pub ssh: bool,
    pub identity: Option<PathBuf>,
    pub insecure_http: bool,
    pub set_default: bool,
}

pub async fn run_login(cfg_path: &Path, args: LoginArgs) -> Result<()> {
    ensure_transport(&args.url, args.insecure_http)?;
    let base_profile = ServerProfile::new(args.url.clone(), None)?;

    let token = if args.web {
        Some(login_web(&base_profile).await?)
    } else if args.ssh {
        Some(login_ssh(&base_profile, args.identity.as_deref()).await?)
    } else {
        resolve_static_token(args.token)?
    };

    let mut cfg = ClientConfig::load(cfg_path)?;
    let profile = ServerProfile::new(args.url, token)?;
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

fn resolve_static_token(arg: Option<String>) -> Result<Option<String>> {
    if let Some(tok) = arg {
        if tok == "-" {
            return Ok(Some(read_token_line(std::io::stdin().lock())?));
        }
        eprintln!(
            "warning: passing a token as a positional argument exposes it in shell history and process listings; prefer `-` or SILO_TOKEN"
        );
        return Ok(Some(tok));
    }
    if let Ok(env_tok) = std::env::var("SILO_TOKEN")
        && !env_tok.is_empty()
    {
        return Ok(Some(env_tok));
    }
    prompt_hidden_token()
}

async fn login_web(server: &ServerProfile) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let callback = format!("http://127.0.0.1:{port}/callback");
    let mut state_bytes = [0u8; 24];
    rand::fill(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let mut login_url = server.url.join("api/v1/auth/cli-login")?;
    login_url
        .query_pairs_mut()
        .append_pair("callback", &callback)
        .append_pair("state", &state);

    eprintln!("Open this URL in your browser to sign in:\n  {login_url}");
    let _ = Command::new("xdg-open").arg(login_url.as_str()).spawn();

    let (mut stream, _) =
        tokio::time::timeout(std::time::Duration::from_secs(180), listener.accept())
            .await
            .context("timed out waiting for browser callback")??;

    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await?;
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_text.lines().next().unwrap_or_default();
    let req_target = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("malformed callback HTTP request"))?;
    let parsed = Url::parse(&format!("http://127.0.0.1:{port}{req_target}"))?;
    let mut code = None;
    let mut returned_state = None;
    for (k, v) in parsed.query_pairs() {
        if k == "code" {
            code = Some(v.into_owned());
        } else if k == "state" {
            returned_state = Some(v.into_owned());
        }
    }

    let html = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAuthentication received. You may close this tab.\n";
    let _ = stream.write_all(html.as_bytes()).await;

    let code = code.ok_or_else(|| anyhow!("callback missing code parameter"))?;
    let returned_state = returned_state.ok_or_else(|| anyhow!("callback missing state"))?;
    ensure!(
        returned_state == state,
        "state mismatch on browser callback"
    );

    let api = ApiClient::new(server)?;
    let resp = api
        .api_json(
            Method::POST,
            "auth/cli-exchange",
            &[],
            Some(json!({ "code": code, "state": state })),
        )
        .await?;
    resp.get("token")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("cli-exchange response missing token"))
}

async fn login_ssh(server: &ServerProfile, identity: Option<&Path>) -> Result<String> {
    let key_path = match identity {
        Some(p) => p.to_path_buf(),
        None => discover_default_ssh_key()?,
    };
    let pub_path = key_path.with_extension(match key_path.extension() {
        Some(ext) => format!("{}.pub", ext.to_string_lossy()),
        None => "pub".to_owned(),
    });
    let pub_key = if pub_path.exists() {
        std::fs::read_to_string(&pub_path)
            .with_context(|| format!("reading SSH public key {}", pub_path.display()))?
            .trim()
            .to_owned()
    } else {
        let out = Command::new("ssh-keygen")
            .args(["-y", "-f"])
            .arg(&key_path)
            .output()
            .context("running ssh-keygen -y")?;
        ensure!(out.status.success(), "ssh-keygen -y failed");
        String::from_utf8(out.stdout)?.trim().to_owned()
    };

    let api = ApiClient::new(server)?;
    let chal = api
        .api_json(Method::POST, "auth/ssh/challenge", &[], Some(json!({})))
        .await?;
    let challenge_id = chal["challenge_id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenge_id"))?;
    let challenge = chal["challenge"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenge"))?;
    let namespace = chal["namespace"]
        .as_str()
        .ok_or_else(|| anyhow!("missing namespace"))?;

    let tmp_dir = tempfile::tempdir()?;
    let msg_path = tmp_dir.path().join("challenge.txt");
    std::fs::write(&msg_path, challenge.as_bytes())?;
    let status = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", namespace])
        .arg(&msg_path)
        .status()
        .context("running ssh-keygen -Y sign")?;
    ensure!(status.success(), "ssh-keygen -Y sign failed");
    let sig_path = tmp_dir.path().join("challenge.txt.sig");
    let signature = std::fs::read_to_string(&sig_path).context("reading SSH signature")?;

    let verify = api
        .api_json(
            Method::POST,
            "auth/ssh/verify",
            &[],
            Some(json!({
                "challenge_id": challenge_id,
                "public_key": pub_key,
                "signature": signature,
            })),
        )
        .await?;
    verify["token"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("ssh/verify response missing token"))
}

fn discover_default_ssh_key() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME not set; pass --identity")?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    for candidate in ["id_ed25519", "id_ecdsa", "id_rsa"] {
        let p = ssh_dir.join(candidate);
        if p.exists() {
            return Ok(p);
        }
    }
    bail!("no default SSH key found in ~/.ssh; pass --identity <path>")
}

pub fn run_use(cfg_path: &Path, name: &str) -> Result<()> {
    let mut cfg = ClientConfig::load(cfg_path)?;
    ensure!(
        cfg.servers.contains_key(name),
        "unknown server {name:?}; run `silo login` first"
    );
    cfg.default_server = Some(name.to_owned());
    cfg.save(cfg_path)?;
    eprintln!("Default server set to '{name}'");
    Ok(())
}

pub async fn run_whoami(api: &ApiClient) -> Result<()> {
    let val = api.api_json(Method::GET, "auth/whoami", &[], None).await?;
    print_json(&val)
}
