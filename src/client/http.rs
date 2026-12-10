use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, Response};
use serde_json::Value;

use crate::client::config::ServerProfile;

pub struct ApiClient {
    client: reqwest::Client,
    server: ServerProfile,
}

impl ApiClient {
    pub fn new(server: &ServerProfile) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            client,
            server: ServerProfile::new(server.url.clone(), server.resolve_token()?)?,
        })
    }

    pub fn base_url(&self) -> &url::Url {
        &self.server.url
    }

    pub fn token(&self) -> Option<&str> {
        self.server.token.as_deref()
    }

    pub fn inner(&self) -> &reqwest::Client {
        &self.client
    }

    pub async fn api_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let mut url = self.server.url.join(&format!("api/v1/{path}"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        let mut req = self.client.request(method, url);
        if let Some(tok) = &self.server.token {
            req = req.bearer_auth(tok);
        }
        if let Some(json_body) = body {
            req = req.json(&json_body);
        }
        let resp = req
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .context("sending request to silo server")?;
        let status = resp.status();
        if !status.is_success() {
            let err_bytes = read_bounded(resp, 16 * 1024).await?;
            anyhow::bail!(
                "server returned {status}: {}",
                String::from_utf8_lossy(&err_bytes)
            );
        }
        let bytes = read_bounded(resp, 16 * 1024 * 1024).await?;
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(serde_json::from_slice(&bytes).context("parsing JSON response")?)
        }
    }

    pub async fn s3_request(
        &self,
        method: Method,
        rel_path: &str,
        query: &[(&str, &str)],
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> Result<Response> {
        let mut url = self.server.url.join(rel_path)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        let mut req = self.client.request(method, url);
        if let Some(tok) = &self.server.token {
            req = req.bearer_auth(tok);
        }
        if let Some(ct) = content_type {
            req = req.header(reqwest::header::CONTENT_TYPE, ct);
        }
        if let Some(data) = body {
            req = req.body(data);
        }
        let resp = req.send().await.context("sending S3 request")?;
        Ok(resp)
    }
}

pub async fn read_bounded(mut resp: Response, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            chunk.len() <= limit.saturating_sub(out.len()),
            "server response exceeded {limit} bytes"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub fn print_json(value: &Value) -> Result<()> {
    use std::io::Write;
    if !value.is_null() {
        let mut out = std::io::stdout().lock();
        serde_json::to_writer_pretty(&mut out, value)?;
        writeln!(out)?;
        out.flush()?;
    }
    Ok(())
}
