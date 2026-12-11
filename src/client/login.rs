use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use oath::client::{default_ssh_key_path, resolve_direct_token};
use reqwest::Method;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::client::{
    config::{APP, ClientConfig, ServerProfile, ensure_transport, new_server_profile},
    http::{ApiClient, print_json},
};

pub const EXPECTED_SSH_NAMESPACE: &str = "servworks-login:silo";
const CALLBACK_TOTAL_TIMEOUT: Duration = Duration::from_secs(180);
const CALLBACK_CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CALLBACK_MAX_REQ_BYTES: usize = 8 * 1024;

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
    let base_profile = new_server_profile(args.url.clone(), None, args.insecure_http)?;

    let token = if args.web {
        Some(login_web(&base_profile).await?)
    } else if args.ssh {
        Some(login_ssh(&base_profile, args.identity.as_deref()).await?)
    } else {
        resolve_direct_token(APP, args.token.as_deref())?
    };

    let mut cfg = ClientConfig::load(cfg_path)?;
    let profile = new_server_profile(args.url, token, args.insecure_http)?;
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

pub fn validate_ssh_challenge(namespace: &str, challenge: &str) -> Result<()> {
    ensure!(
        namespace == EXPECTED_SSH_NAMESPACE,
        "unexpected SSH challenge namespace {namespace:?}; expected {EXPECTED_SSH_NAMESPACE:?}"
    );
    ensure!(
        challenge.len() == 64
            && challenge
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "malformed SSH login challenge: expected 64 lowercase hex characters"
    );
    Ok(())
}

async fn write_http_response(stream: &mut tokio::net::TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn await_oauth_callback(
    listener: &tokio::net::TcpListener,
    expected_state: &str,
    total_timeout: Duration,
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + total_timeout;

    loop {
        let (mut stream, _) = tokio::time::timeout_at(deadline, listener.accept())
            .await
            .context("timed out waiting for browser callback")??;

        let conn_deadline = std::cmp::min(
            deadline,
            tokio::time::Instant::now() + CALLBACK_CONN_READ_TIMEOUT,
        );
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let read_res = tokio::time::timeout_at(conn_deadline, async {
            loop {
                let remaining = CALLBACK_MAX_REQ_BYTES.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let to_read = remaining.min(chunk.len());
                let n = stream.read(&mut chunk[..to_read]).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok::<(), std::io::Error>(())
        })
        .await;

        if read_res.is_err() || read_res.is_ok_and(|r| r.is_err()) || buf.is_empty() {
            continue;
        }
        if !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() >= CALLBACK_MAX_REQ_BYTES {
            write_http_response(&mut stream, "400 Bad Request", "Request too large.\n").await;
            continue;
        }

        let req_text = String::from_utf8_lossy(&buf);
        let first_line = req_text.split("\r\n").next().unwrap_or_default();
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let req_target = parts.next().unwrap_or_default();

        if method != "GET" || !req_target.starts_with('/') {
            write_http_response(&mut stream, "404 Not Found", "Not Found\n").await;
            continue;
        }
        let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{req_target}")) else {
            write_http_response(&mut stream, "400 Bad Request", "Malformed request.\n").await;
            continue;
        };
        if parsed.path() != "/callback" {
            write_http_response(&mut stream, "404 Not Found", "Not Found\n").await;
            continue;
        }

        let mut code = None;
        let mut returned_state = None;
        for (k, v) in parsed.query_pairs() {
            if k == "code" {
                code = Some(v.into_owned());
            } else if k == "state" {
                returned_state = Some(v.into_owned());
            }
        }

        let valid_code = code.as_deref().is_some_and(|c| !c.is_empty());
        let valid_state = returned_state
            .as_deref()
            .is_some_and(|s| bool::from(s.as_bytes().ct_eq(expected_state.as_bytes())));

        if !valid_code || !valid_state {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "Invalid or mismatched authentication callback.\n",
            )
            .await;
            continue;
        }

        write_http_response(
            &mut stream,
            "200 OK",
            "Authentication received. You may close this tab.\n",
        )
        .await;
        return Ok(code.unwrap_or_default());
    }
}

async fn login_web(server: &ServerProfile) -> Result<String> {
    let api = ApiClient::new(server)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let callback = format!("http://127.0.0.1:{port}/callback");
    let mut state_bytes = [0u8; 24];
    rand::fill(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let login_url = api.api_url(
        &["auth", "cli-login"],
        &[("callback", &callback), ("state", &state)],
    )?;

    eprintln!("Open this URL in your browser to sign in:\n  {login_url}");
    let _ = Command::new("xdg-open")
        .arg(login_url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    let code = await_oauth_callback(&listener, &state, CALLBACK_TOTAL_TIMEOUT).await?;

    let resp = api
        .api_json(
            Method::POST,
            &["auth", "cli-exchange"],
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
        None => default_ssh_key_path()?,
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
        .api_json(
            Method::POST,
            &["auth", "ssh", "challenge"],
            &[],
            Some(json!({})),
        )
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

    validate_ssh_challenge(namespace, challenge)?;

    let tmp_dir = tempfile::tempdir()?;
    let msg_path = tmp_dir.path().join("challenge.txt");
    std::fs::write(&msg_path, challenge.as_bytes())?;
    let status = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", EXPECTED_SSH_NAMESPACE])
        .arg(&msg_path)
        .status()
        .context("running ssh-keygen -Y sign")?;
    ensure!(status.success(), "ssh-keygen -Y sign failed");
    let sig_path = tmp_dir.path().join("challenge.txt.sig");
    let signature = std::fs::read_to_string(&sig_path).context("reading SSH signature")?;

    let verify = api
        .api_json(
            Method::POST,
            &["auth", "ssh", "verify"],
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_challenge_validation_rejects_wrong_namespace_and_malformed_payloads() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(validate_ssh_challenge(EXPECTED_SSH_NAMESPACE, &valid).is_ok());

        assert!(validate_ssh_challenge("git", &valid).is_err());
        assert!(validate_ssh_challenge("servworks-login:bank", &valid).is_err());
        assert!(validate_ssh_challenge("", &valid).is_err());

        assert!(validate_ssh_challenge(EXPECTED_SSH_NAMESPACE, &valid[..63]).is_err());
        assert!(validate_ssh_challenge(EXPECTED_SSH_NAMESPACE, &format!("{valid}0")).is_err());
        assert!(validate_ssh_challenge(EXPECTED_SSH_NAMESPACE, &"A".repeat(64)).is_err());
        assert!(validate_ssh_challenge(EXPECTED_SSH_NAMESPACE, &"g".repeat(64)).is_err());
        assert!(
            validate_ssh_challenge(EXPECTED_SSH_NAMESPACE, &format!("{}\n", &valid[..63])).is_err()
        );
    }

    #[tokio::test]
    async fn oauth_callback_ignores_favicon_and_rejects_bad_state() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let expected_state = "state-token-1234567890";

        let server_task = tokio::spawn(async move {
            await_oauth_callback(&listener, expected_state, Duration::from_secs(5)).await
        });

        async fn send_raw(addr: std::net::SocketAddr, req: &str) -> std::io::Result<String> {
            let mut stream = tokio::net::TcpStream::connect(addr).await?;
            stream.write_all(req.as_bytes()).await?;
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await?;
            Ok(resp)
        }

        let fav_resp =
            send_raw(addr, "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await?;
        assert!(fav_resp.starts_with("HTTP/1.1 404 Not Found"));

        let bad_state_resp = send_raw(
            addr,
            "GET /callback?code=abc&state=wrong HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await?;
        assert!(bad_state_resp.starts_with("HTTP/1.1 400 Bad Request"));

        let ok_resp = send_raw(
            addr,
            &format!(
                "GET /callback?code=valid-code-42&state={expected_state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            ),
        )
        .await?;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));

        let code = server_task.await??;
        assert_eq!(code, "valid-code-42");
        Ok(())
    }
}
