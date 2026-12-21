use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use oath::cli::GlobalArgs;
use reqwest::{Body, Method, Response};
use serde_json::Value;
use url::Url;

use crate::client::config::{
    APP, ServerProfile, ensure_transport, new_server_profile, resolve_token,
};

pub struct ApiClient {
    inner: oath::client::ApiClient,
}

impl ApiClient {
    pub fn new(server: &ServerProfile) -> Result<Self> {
        ensure_transport(&server.url, server.insecure_http)?;
        let profile = new_server_profile(
            server.url.clone(),
            resolve_token(server)?,
            server.insecure_http,
        )?;
        let inner = oath::client::ApiClient::from_profile(&profile)?;
        Ok(Self { inner })
    }

    pub fn from_oath(mut inner: oath::client::ApiClient) -> Result<Self> {
        if !inner.base_url.path().ends_with('/') {
            let p = format!("{}/", inner.base_url.path());
            inner.base_url.set_path(&p);
        }
        Ok(Self { inner })
    }

    pub async fn from_global(global: &GlobalArgs) -> Result<Self> {
        let inner = global.api_client(APP, "silo").await?;
        Self::from_oath(inner)
    }

    pub async fn get_root_json(&self, path: &str) -> Result<Value> {
        self.inner.get_json(path).await
    }

    pub async fn get_root_json_or_status(&self, path: &str) -> Result<Value> {
        let resp = self
            .inner
            .request(Method::GET, path)?
            .send()
            .await
            .context("sending request to silo server")?;
        let status = resp.status();
        let text = oath::client::read_bounded(resp, 1024 * 1024).await?;
        if !status.is_success() {
            return Err(oath::client::HttpApiError::from_response(status, text).into());
        }
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(serde_json::json!({ "status": "ok" }));
        }
        Ok(match serde_json::from_str::<Value>(trimmed) {
            Ok(val) if val.is_object() => val,
            Ok(Value::String(s)) => serde_json::json!({ "status": s }),
            _ => serde_json::json!({ "status": trimmed }),
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.inner.base_url
    }

    pub fn token(&self) -> Option<&str> {
        self.inner.token.as_deref()
    }

    pub fn inner(&self) -> &reqwest::Client {
        &self.inner.http
    }

    fn assert_same_origin(&self, url: &Url) -> Result<()> {
        ensure!(
            url.scheme() == self.inner.base_url.scheme()
                && url.host() == self.inner.base_url.host()
                && url.port_or_known_default() == self.inner.base_url.port_or_known_default(),
            "constructed URL changed origin from configured server"
        );
        Ok(())
    }

    pub fn api_url(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url> {
        let mut url = self.inner.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path_segs = url
                .path_segments_mut()
                .map_err(|_| anyhow!("server base URL cannot be a base"))?;
            path_segs.pop_if_empty().push("api").push("v1");
            for seg in segments {
                validate_control_segment(seg)?;
                path_segs.push(seg);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        self.assert_same_origin(&url)?;
        Ok(url)
    }

    pub fn s3_root_url(&self, query: &[(&str, &str)]) -> Result<Url> {
        let mut url = self.inner.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        self.assert_same_origin(&url)?;
        Ok(url)
    }

    pub fn s3_url(&self, bucket: &str, key: Option<&str>, query: &[(&str, &str)]) -> Result<Url> {
        validate_bucket_name(bucket)?;
        let mut url = self.inner.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path_segs = url
                .path_segments_mut()
                .map_err(|_| anyhow!("server base URL cannot be a base"))?;
            path_segs.pop_if_empty().push(bucket);
            if let Some(k) = key {
                for seg in k.split('/') {
                    ensure!(
                        seg != "." && seg != "..",
                        "object key cannot contain '.' or '..' path segments"
                    );
                    ensure!(
                        !seg.bytes().any(|b| b < 0x20 || b == 0x7f),
                        "object key cannot contain control characters"
                    );
                    path_segs.push(seg);
                }
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        self.assert_same_origin(&url)?;
        let base_segs: Vec<&str> = self
            .inner
            .base_url
            .path_segments()
            .map(|s| s.filter(|seg| !seg.is_empty()).collect())
            .unwrap_or_default();
        let url_segs: Vec<&str> = url
            .path_segments()
            .ok_or_else(|| anyhow!("constructed URL missing path segments"))?
            .collect();
        ensure!(
            url_segs.len() > base_segs.len() && url_segs[..base_segs.len()] == base_segs[..],
            "constructed S3 URL escaped server base path"
        );
        Ok(url)
    }

    pub async fn api_json(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let url = self.api_url(segments, query)?;
        let mut req = self.inner.http.request(method, url);
        if let Some(tok) = &self.inner.token {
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
        oath::client::parse_json_response(resp).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn s3_request(
        &self,
        method: Method,
        bucket: Option<&str>,
        key: Option<&str>,
        query: &[(&str, &str)],
        body: Option<Body>,
        content_type: Option<&str>,
        content_length: Option<u64>,
    ) -> Result<Response> {
        let url = match bucket {
            Some(b) => self.s3_url(b, key, query)?,
            None => self.s3_root_url(query)?,
        };
        self.s3_request_url(method, url, body, content_type, content_length, &[])
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn s3_request_url(
        &self,
        method: Method,
        url: Url,
        body: Option<Body>,
        content_type: Option<&str>,
        content_length: Option<u64>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Response> {
        self.assert_same_origin(&url)?;
        let mut req = self.inner.http.request(method, url);
        if let Some(tok) = &self.inner.token {
            req = req.bearer_auth(tok);
        }
        if let Some(ct) = content_type {
            req = req.header(reqwest::header::CONTENT_TYPE, ct);
        }
        if let Some(len) = content_length {
            req = req.header(reqwest::header::CONTENT_LENGTH, len);
        }
        for (name, value) in extra_headers {
            req = req.header(*name, *value);
        }
        if let Some(data) = body {
            req = req.body(data);
        }
        let resp = req.send().await.context("sending S3 request")?;
        Ok(resp)
    }
}

pub fn validate_control_segment(seg: &str) -> Result<()> {
    ensure!(
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.contains('/')
            && !seg.contains('\\')
            && !seg.bytes().any(|b| b < 0x20 || b == 0x7f),
        "invalid API path segment {seg:?}"
    );
    Ok(())
}

pub fn validate_bucket_name(bucket: &str) -> Result<()> {
    ensure!(
        !bucket.is_empty()
            && bucket != "."
            && bucket != ".."
            && !bucket.contains('/')
            && !bucket.contains('\\')
            && !bucket.contains('?')
            && !bucket.contains('#')
            && !bucket.contains(':')
            && !bucket.bytes().any(|b| b < 0x20 || b == 0x7f),
        "invalid bucket name {bucket:?}"
    );
    Ok(())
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
    if !value.is_null() {
        oath::client::print_json(value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::s3_ops::parse_s3_uri;

    fn test_client(base: &str) -> Result<ApiClient> {
        let profile = new_server_profile(Url::parse(base)?, Some("secret-token".into()), false)?;
        ApiClient::new(&profile)
    }

    #[test]
    fn s3_url_prevents_cross_origin_and_traversal() -> Result<()> {
        let api = test_client("https://silo.example.com/prefix/")?;

        let (evil_bucket, evil_key) = parse_s3_uri("s3://https://evil.example/x")?;
        assert!(api.s3_url(&evil_bucket, evil_key.as_deref(), &[]).is_err());
        assert!(api.s3_url("https://evil.example/x", None, &[]).is_err());

        let embedded = api.s3_url("mybucket", Some("https://evil.example/x"), &[])?;
        assert_eq!(embedded.scheme(), "https");
        assert_eq!(embedded.host_str(), Some("silo.example.com"));
        assert!(embedded.path().starts_with("/prefix/mybucket/"));

        assert!(api.s3_url("..", Some("other-bucket/obj"), &[]).is_err());
        assert!(
            api.s3_url("mybucket", Some("../other-bucket/obj"), &[])
                .is_err()
        );
        assert!(
            api.s3_url("mybucket", Some("dir/../../other-bucket/obj"), &[])
                .is_err()
        );

        let special = api.s3_url("mybucket", Some("key#frag?q=1"), &[("list-type", "2")])?;
        assert_eq!(special.host_str(), Some("silo.example.com"));
        assert_eq!(special.path(), "/prefix/mybucket/key%23frag%3Fq=1");
        assert_eq!(special.query(), Some("list-type=2"));
        assert_eq!(special.fragment(), None);
        Ok(())
    }

    #[test]
    fn api_url_rejects_traversal_and_preserves_base_path() -> Result<()> {
        let api = test_client("https://silo.example.com/silo/")?;
        let url = api.api_url(&["keys", "SILO123"], &[("all", "true")])?;
        assert_eq!(
            url.as_str(),
            "https://silo.example.com/silo/api/v1/keys/SILO123?all=true"
        );
        assert!(api.api_url(&["keys", ".."], &[]).is_err());
        assert!(api.api_url(&["keys", "."], &[]).is_err());
        assert!(api.api_url(&["keys", "a/b"], &[]).is_err());
        assert!(api.api_url(&["keys", ""], &[]).is_err());
        assert!(api.api_url(&["keys", "bad\nid"], &[]).is_err());
        Ok(())
    }

    #[test]
    fn api_client_enforces_transport_policy() -> Result<()> {
        let remote_http = new_server_profile(Url::parse("http://silo.example.com/")?, None, false)?;
        assert!(ApiClient::new(&remote_http).is_err());

        let allowed = new_server_profile(Url::parse("http://silo.example.com/")?, None, true)?;
        assert!(ApiClient::new(&allowed).is_ok());
        Ok(())
    }
}
