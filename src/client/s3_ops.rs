use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::Utc;
use clap::Subcommand;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Method;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::client::http::{ApiClient, print_json, read_bounded};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Subcommand)]
pub enum BucketCommand {
    /// Show bucket metadata
    Info { bucket: String },
    /// Toggle anonymous public read access for a bucket
    SetPublic {
        bucket: String,
        #[arg(action = clap::ArgAction::Set)]
        public: bool,
    },
    /// Set or clear a bucket quota in bytes (pass `none` to clear)
    Quota { bucket: String, bytes: String },
}

pub fn parse_s3_uri(raw: &str) -> Result<(String, Option<String>)> {
    let stripped = raw
        .strip_prefix("s3://")
        .ok_or_else(|| anyhow!("expected s3://<bucket>[/<key>], got {raw:?}"))?;
    let stripped = stripped.trim_start_matches('/');
    ensure!(!stripped.is_empty(), "empty S3 URI");
    if let Some((bucket, key)) = stripped.split_once('/') {
        let key = if key.is_empty() {
            None
        } else {
            Some(key.to_owned())
        };
        Ok((bucket.to_owned(), key))
    } else {
        Ok((stripped.to_owned(), None))
    }
}

pub async fn run_mb(api: &ApiClient, bucket: &str) -> Result<()> {
    let resp = api.s3_request(Method::PUT, bucket, &[], None, None).await?;
    ensure_s3_ok(resp).await?;
    eprintln!("Created bucket s3://{bucket}");
    Ok(())
}

pub async fn run_rb(api: &ApiClient, bucket: &str, force: bool) -> Result<()> {
    if force {
        let keys = list_object_keys(api, bucket, None).await?;
        for key in keys {
            let resp = api
                .s3_request(Method::DELETE, &format!("{bucket}/{key}"), &[], None, None)
                .await?;
            ensure_s3_ok(resp).await?;
        }
    }
    let resp = api
        .s3_request(Method::DELETE, bucket, &[], None, None)
        .await?;
    ensure_s3_ok(resp).await?;
    eprintln!("Deleted bucket s3://{bucket}");
    Ok(())
}

pub async fn run_ls(api: &ApiClient, target: Option<&str>) -> Result<()> {
    match target {
        None => {
            let resp = api.s3_request(Method::GET, "", &[], None, None).await?;
            let body = read_s3_ok(resp).await?;
            let text = String::from_utf8_lossy(&body);
            for name in extract_xml_tags(&text, "Name") {
                println!("s3://{name}");
            }
            Ok(())
        }
        Some(uri) => {
            let (bucket, prefix) = parse_s3_uri(uri)?;
            let keys = list_object_keys(api, &bucket, prefix.as_deref()).await?;
            for key in keys {
                println!("s3://{bucket}/{key}");
            }
            Ok(())
        }
    }
}

async fn list_object_keys(
    api: &ApiClient,
    bucket: &str,
    prefix: Option<&str>,
) -> Result<Vec<String>> {
    let mut query = vec![("list-type", "2")];
    if let Some(p) = prefix {
        query.push(("prefix", p));
    }
    let resp = api
        .s3_request(Method::GET, bucket, &query, None, None)
        .await?;
    let body = read_s3_ok(resp).await?;
    let text = String::from_utf8_lossy(&body);
    Ok(extract_xml_tags(&text, "Key"))
}

pub async fn run_cp(api: &ApiClient, src: &str, dst: &str) -> Result<()> {
    match (src.starts_with("s3://"), dst.starts_with("s3://")) {
        (false, true) => {
            let (bucket, key) = parse_s3_uri(dst)?;
            let key = key.ok_or_else(|| anyhow!("destination must include an object key"))?;
            let data = tokio::fs::read(src)
                .await
                .with_context(|| format!("reading local file {src:?}"))?;
            let resp = api
                .s3_request(
                    Method::PUT,
                    &format!("{bucket}/{key}"),
                    &[],
                    Some(data),
                    Some("application/octet-stream"),
                )
                .await?;
            ensure_s3_ok(resp).await?;
            eprintln!("Uploaded {src} -> s3://{bucket}/{key}");
            Ok(())
        }
        (true, false) => {
            let (bucket, key) = parse_s3_uri(src)?;
            let key = key.ok_or_else(|| anyhow!("source must include an object key"))?;
            let resp = api
                .s3_request(Method::GET, &format!("{bucket}/{key}"), &[], None, None)
                .await?;
            if !resp.status().is_success() {
                ensure_s3_ok(resp).await?;
                unreachable!();
            }
            let bytes = resp.bytes().await?;
            if dst == "-" {
                use std::io::Write;
                std::io::stdout().write_all(&bytes)?;
            } else {
                tokio::fs::write(dst, &bytes)
                    .await
                    .with_context(|| format!("writing local file {dst:?}"))?;
                eprintln!("Downloaded s3://{bucket}/{key} -> {dst}");
            }
            Ok(())
        }
        (true, true) => {
            let (src_b, src_k) = parse_s3_uri(src)?;
            let src_k = src_k.ok_or_else(|| anyhow!("source must include an object key"))?;
            let (dst_b, dst_k) = parse_s3_uri(dst)?;
            let dst_k = dst_k.ok_or_else(|| anyhow!("destination must include an object key"))?;
            let url = api.base_url().join(&format!("{dst_b}/{dst_k}"))?;
            let mut req = api
                .inner()
                .request(Method::PUT, url)
                .header("x-amz-copy-source", format!("/{src_b}/{src_k}"));
            if let Some(tok) = api.token() {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await?;
            ensure_s3_ok(resp).await?;
            eprintln!("Copied s3://{src_b}/{src_k} -> s3://{dst_b}/{dst_k}");
            Ok(())
        }
        (false, false) => bail!("at least one of src or dst must be an s3:// URI"),
    }
}

pub async fn run_rm(api: &ApiClient, uri: &str, recursive: bool) -> Result<()> {
    let (bucket, key) = parse_s3_uri(uri)?;
    if recursive {
        let keys = list_object_keys(api, &bucket, key.as_deref()).await?;
        for k in keys {
            let resp = api
                .s3_request(Method::DELETE, &format!("{bucket}/{k}"), &[], None, None)
                .await?;
            ensure_s3_ok(resp).await?;
        }
        eprintln!("Removed objects under {uri}");
        return Ok(());
    }
    let key = key.ok_or_else(|| anyhow!("object key required (or pass --recursive)"))?;
    let resp = api
        .s3_request(Method::DELETE, &format!("{bucket}/{key}"), &[], None, None)
        .await?;
    ensure_s3_ok(resp).await?;
    eprintln!("Deleted s3://{bucket}/{key}");
    Ok(())
}

pub async fn run_stat(api: &ApiClient, uri: &str) -> Result<()> {
    let (bucket, key) = parse_s3_uri(uri)?;
    let path = match key {
        Some(ref k) => format!("{bucket}/{k}"),
        None => bucket.clone(),
    };
    let resp = api.s3_request(Method::HEAD, &path, &[], None, None).await?;
    let status = resp.status();
    if !status.is_success() {
        bail!("HEAD {uri} returned {status}");
    }
    let headers = resp.headers();
    let info = json!({
        "uri": uri,
        "content_length": headers.get("content-length").and_then(|v| v.to_str().ok()),
        "content_type": headers.get("content-type").and_then(|v| v.to_str().ok()),
        "etag": headers.get("etag").and_then(|v| v.to_str().ok()),
        "last_modified": headers.get("last-modified").and_then(|v| v.to_str().ok()),
    });
    print_json(&info)
}

pub async fn run_presign(api: &ApiClient, uri: &str, method: &str, ttl: Duration) -> Result<()> {
    let (bucket, key) = parse_s3_uri(uri)?;
    let key = key.ok_or_else(|| anyhow!("presign requires an object key"))?;
    let creds = api
        .api_json(
            Method::POST,
            "auth/s3-credentials",
            &[],
            Some(json!({ "ttl_seconds": ttl.as_secs() })),
        )
        .await?;
    let ak = creds["access_key_id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing access_key_id"))?;
    let sk = creds["secret_access_key"]
        .as_str()
        .ok_or_else(|| anyhow!("missing secret_access_key"))?;
    let st = creds["session_token"]
        .as_str()
        .ok_or_else(|| anyhow!("missing session_token"))?;
    let region = creds["region"].as_str().unwrap_or("us-east-1");

    let url = presign_sigv4(
        api.base_url(),
        &method.to_ascii_uppercase(),
        &bucket,
        &key,
        ak,
        sk,
        Some(st),
        region,
        ttl.as_secs(),
    )?;
    println!("{url}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn presign_sigv4(
    base_url: &url::Url,
    method: &str,
    bucket: &str,
    key: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    expires_secs: u64,
) -> Result<String> {
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let credential = format!("{access_key}/{scope}");

    let host = match (base_url.host_str(), base_url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        _ => bail!("base URL missing host"),
    };
    let canonical_uri = format!("/{bucket}/{}", encode_uri_path(key));

    let mut params: Vec<(String, String)> = vec![
        ("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()),
        ("X-Amz-Credential".into(), credential),
        ("X-Amz-Date".into(), amz_date.clone()),
        ("X-Amz-Expires".into(), expires_secs.to_string()),
        ("X-Amz-SignedHeaders".into(), "host".into()),
    ];
    if let Some(tok) = session_token {
        params.push(("X-Amz-Security-Token".into(), tok.to_owned()));
    }
    params.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_query: String = params
        .iter()
        .map(|(k, v)| format!("{}={}", aws_pct_encode(k), aws_pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD"
    );
    let cr_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{cr_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let base = base_url.as_str().trim_end_matches('/');
    Ok(format!(
        "{base}{canonical_uri}?{canonical_query}&X-Amz-Signature={sig}"
    ))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn aws_pct_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_uri_path(path: &str) -> String {
    path.split('/')
        .map(aws_pct_encode)
        .collect::<Vec<_>>()
        .join("/")
}

pub async fn run_bucket(api: &ApiClient, cmd: BucketCommand) -> Result<()> {
    match cmd {
        BucketCommand::Info { bucket } => {
            let val = api
                .api_json(Method::GET, &format!("buckets/{bucket}"), &[], None)
                .await?;
            print_json(&val)
        }
        BucketCommand::SetPublic { bucket, public } => {
            let val = api
                .api_json(
                    Method::PATCH,
                    &format!("buckets/{bucket}"),
                    &[],
                    Some(json!({ "public_read": public })),
                )
                .await?;
            print_json(&val)
        }
        BucketCommand::Quota { bucket, bytes } => {
            let quota: Option<i64> = if bytes.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(bytes.parse::<i64>().context("invalid byte count")?)
            };
            let val = api
                .api_json(
                    Method::PATCH,
                    &format!("buckets/{bucket}"),
                    &[],
                    Some(json!({ "quota_bytes": quota })),
                )
                .await?;
            print_json(&val)
        }
    }
}

async fn ensure_s3_ok(resp: reqwest::Response) -> Result<()> {
    let status = resp.status();
    if !status.is_success() {
        let body = read_bounded(resp, 16 * 1024).await?;
        bail!("S3 returned {status}: {}", String::from_utf8_lossy(&body));
    }
    Ok(())
}

async fn read_s3_ok(resp: reqwest::Response) -> Result<Vec<u8>> {
    let status = resp.status();
    if !status.is_success() {
        let body = read_bounded(resp, 16 * 1024).await?;
        bail!("S3 returned {status}: {}", String::from_utf8_lossy(&body));
    }
    read_bounded(resp, 32 * 1024 * 1024).await
}

fn extract_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            break;
        };
        out.push(after[..end].to_owned());
        rest = &after[end + close.len()..];
    }
    out
}
