use std::{path::Path, time::Duration};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::Utc;
use clap::Subcommand;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Body, Method};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

use crate::client::http::{ApiClient, print_json, read_bounded, validate_bucket_name};

type HmacSha256 = Hmac<Sha256>;

const MAX_LIST_PAGES: usize = 10_000;
const MAX_PRESIGN_TTL_SECS: u64 = 604_800;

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
    let resp = api
        .s3_request(Method::PUT, Some(bucket), None, &[], None, None, None)
        .await?;
    ensure_s3_ok(resp).await?;
    eprintln!("Created bucket s3://{bucket}");
    Ok(())
}

pub async fn run_rb(api: &ApiClient, bucket: &str, force: bool) -> Result<()> {
    if force {
        let keys = list_object_keys(api, bucket, None).await?;
        for key in keys {
            let resp = api
                .s3_request(
                    Method::DELETE,
                    Some(bucket),
                    Some(&key),
                    &[],
                    None,
                    None,
                    None,
                )
                .await?;
            ensure_s3_ok(resp).await?;
        }
    }
    let resp = api
        .s3_request(Method::DELETE, Some(bucket), None, &[], None, None, None)
        .await?;
    ensure_s3_ok(resp).await?;
    eprintln!("Deleted bucket s3://{bucket}");
    Ok(())
}

pub async fn run_ls(api: &ApiClient, target: Option<&str>) -> Result<()> {
    match target {
        None => {
            let resp = api
                .s3_request(Method::GET, None, None, &[], None, None, None)
                .await?;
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
    let mut keys = Vec::new();
    let mut continuation_token: Option<String> = None;

    for page in 0..MAX_LIST_PAGES {
        let mut query: Vec<(&str, &str)> = vec![("list-type", "2")];
        if let Some(p) = prefix {
            query.push(("prefix", p));
        }
        if let Some(tok) = continuation_token.as_deref() {
            query.push(("continuation-token", tok));
        }
        let resp = api
            .s3_request(Method::GET, Some(bucket), None, &query, None, None, None)
            .await?;
        let body = read_s3_ok(resp).await?;
        let text = String::from_utf8_lossy(&body);
        keys.extend(extract_xml_tags(&text, "Key"));

        let truncated = extract_xml_tags(&text, "IsTruncated")
            .into_iter()
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if !truncated {
            return Ok(keys);
        }

        let next_token = extract_xml_tags(&text, "NextContinuationToken")
            .into_iter()
            .next()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                anyhow!("ListObjectsV2 response truncated without NextContinuationToken")
            })?;
        if continuation_token.as_deref() == Some(next_token.as_str()) {
            bail!("ListObjectsV2 pagination stalled on repeated continuation token");
        }
        if page + 1 == MAX_LIST_PAGES {
            bail!("ListObjectsV2 exceeded maximum page limit ({MAX_LIST_PAGES})");
        }
        continuation_token = Some(next_token);
    }

    bail!("ListObjectsV2 exceeded maximum page limit ({MAX_LIST_PAGES})")
}

pub async fn run_cp(api: &ApiClient, src: &str, dst: &str) -> Result<()> {
    match (src.starts_with("s3://"), dst.starts_with("s3://")) {
        (false, true) => {
            let (bucket, key) = parse_s3_uri(dst)?;
            let key = key.ok_or_else(|| anyhow!("destination must include an object key"))?;
            let file = tokio::fs::File::open(src)
                .await
                .with_context(|| format!("opening local file {src:?}"))?;
            let meta = file
                .metadata()
                .await
                .with_context(|| format!("reading metadata for {src:?}"))?;
            ensure!(meta.is_file(), "source {src:?} is not a regular file");
            let content_length = meta.len();
            let body = Body::wrap_stream(ReaderStream::new(file));
            let resp = api
                .s3_request(
                    Method::PUT,
                    Some(&bucket),
                    Some(&key),
                    &[],
                    Some(body),
                    Some("application/octet-stream"),
                    Some(content_length),
                )
                .await?;
            ensure_s3_ok(resp).await?;
            eprintln!("Uploaded {src} -> s3://{bucket}/{key}");
            Ok(())
        }
        (true, false) => {
            let (bucket, key) = parse_s3_uri(src)?;
            let key = key.ok_or_else(|| anyhow!("source must include an object key"))?;
            let mut resp = api
                .s3_request(
                    Method::GET,
                    Some(&bucket),
                    Some(&key),
                    &[],
                    None,
                    None,
                    None,
                )
                .await?;
            if !resp.status().is_success() {
                ensure_s3_ok(resp).await?;
                unreachable!();
            }
            if dst == "-" {
                let mut stdout = tokio::io::stdout();
                while let Some(chunk) = resp.chunk().await? {
                    stdout.write_all(&chunk).await?;
                }
                stdout.flush().await?;
            } else {
                let dst_path = Path::new(dst);
                let parent = dst_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let tmp = tempfile::NamedTempFile::new_in(parent)
                    .with_context(|| format!("creating temp file in {}", parent.display()))?;
                let (std_file, tmp_path) = tmp.into_parts();
                let mut async_file = tokio::fs::File::from_std(std_file);
                while let Some(chunk) = resp.chunk().await? {
                    async_file
                        .write_all(&chunk)
                        .await
                        .with_context(|| format!("writing local file {dst:?}"))?;
                }
                async_file.sync_all().await?;
                drop(async_file);
                tmp_path
                    .persist(dst_path)
                    .map_err(|e| anyhow!("persisting local file {dst:?}: {}", e.error))?;
                eprintln!("Downloaded s3://{bucket}/{key} -> {dst}");
            }
            Ok(())
        }
        (true, true) => {
            let (src_b, src_k) = parse_s3_uri(src)?;
            let src_k = src_k.ok_or_else(|| anyhow!("source must include an object key"))?;
            let (dst_b, dst_k) = parse_s3_uri(dst)?;
            let dst_k = dst_k.ok_or_else(|| anyhow!("destination must include an object key"))?;
            let _ = api.s3_url(&src_b, Some(&src_k), &[])?;
            let url = api.s3_url(&dst_b, Some(&dst_k), &[])?;
            let copy_source = encode_copy_source(&src_b, &src_k);
            let resp = api
                .s3_request_url(
                    Method::PUT,
                    url,
                    None,
                    None,
                    None,
                    &[("x-amz-copy-source", &copy_source)],
                )
                .await?;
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
                .s3_request(
                    Method::DELETE,
                    Some(&bucket),
                    Some(&k),
                    &[],
                    None,
                    None,
                    None,
                )
                .await?;
            ensure_s3_ok(resp).await?;
        }
        eprintln!("Removed objects under {uri}");
        return Ok(());
    }
    let key = key.ok_or_else(|| anyhow!("object key required (or pass --recursive)"))?;
    let resp = api
        .s3_request(
            Method::DELETE,
            Some(&bucket),
            Some(&key),
            &[],
            None,
            None,
            None,
        )
        .await?;
    ensure_s3_ok(resp).await?;
    eprintln!("Deleted s3://{bucket}/{key}");
    Ok(())
}

pub async fn run_stat(api: &ApiClient, uri: &str) -> Result<()> {
    let (bucket, key) = parse_s3_uri(uri)?;
    let resp = api
        .s3_request(
            Method::HEAD,
            Some(&bucket),
            key.as_deref(),
            &[],
            None,
            None,
            None,
        )
        .await?;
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

fn compute_effective_presign_ttl(
    requested_secs: u64,
    expires_at: Option<i64>,
    now_ts: i64,
) -> Result<u64> {
    ensure!(
        (1..=MAX_PRESIGN_TTL_SECS).contains(&requested_secs),
        "presign TTL must be between 1s and 7d (604800s)"
    );
    if let Some(exp) = expires_at {
        let remaining = exp.saturating_sub(now_ts);
        ensure!(remaining > 0, "server returned already-expired credentials");
        return Ok(requested_secs
            .min(remaining as u64)
            .clamp(1, MAX_PRESIGN_TTL_SECS));
    }
    Ok(requested_secs)
}

fn presign_access_policy(bucket: &str, key: &str, method_upper: &str) -> serde_json::Value {
    let escaped_key = glob::Pattern::escape(key);
    let prefix_pat = format!("{bucket}/{escaped_key}");
    let perms = match method_upper {
        "GET" | "HEAD" => json!({ "read": true, "write": false, "delete": false }),
        "PUT" => json!({ "read": false, "write": true, "delete": false }),
        "DELETE" => json!({ "read": false, "write": false, "delete": true }),
        _ => json!({ "read": false, "write": false, "delete": false }),
    };
    json!({
        "prefixes": {
            prefix_pat: perms
        }
    })
}

pub async fn run_presign(api: &ApiClient, uri: &str, method: &str, ttl: Duration) -> Result<()> {
    let (bucket, key) = parse_s3_uri(uri)?;
    let key = key.ok_or_else(|| anyhow!("presign requires an object key"))?;
    let requested_secs = ttl.as_secs();
    ensure!(
        (1..=MAX_PRESIGN_TTL_SECS).contains(&requested_secs),
        "presign TTL must be between 1s and 7d (604800s)"
    );
    let method_upper = method.to_ascii_uppercase();
    ensure!(
        matches!(method_upper.as_str(), "GET" | "PUT" | "HEAD" | "DELETE"),
        "unsupported presign HTTP method {method_upper:?}; expected GET, PUT, HEAD, or DELETE"
    );
    let _ = api.s3_url(&bucket, Some(&key), &[])?;

    let access = presign_access_policy(&bucket, &key, &method_upper);
    let creds = api
        .api_json(
            Method::POST,
            &["auth", "s3-credentials"],
            &[],
            Some(json!({ "ttl_seconds": requested_secs, "access": access })),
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
    let effective_secs = compute_effective_presign_ttl(
        requested_secs,
        creds.get("expires_at").and_then(|v| v.as_i64()),
        Utc::now().timestamp(),
    )?;
    if effective_secs < requested_secs {
        eprintln!(
            "warning: server credential TTL clamped presigned URL expiry from {requested_secs}s to {effective_secs}s"
        );
    }

    let url = presign_sigv4(
        api.base_url(),
        &method_upper,
        &bucket,
        &key,
        ak,
        sk,
        Some(st),
        region,
        effective_secs,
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
    let method = method.to_ascii_uppercase();
    ensure!(
        matches!(method.as_str(), "GET" | "PUT" | "HEAD" | "DELETE"),
        "unsupported presign HTTP method {method:?}; expected GET, PUT, HEAD, or DELETE"
    );
    ensure!(
        (1..=MAX_PRESIGN_TTL_SECS).contains(&expires_secs),
        "presign TTL must be between 1s and 7d (604800s)"
    );
    validate_bucket_name(bucket)?;
    ensure!(
        key.split('/').all(|seg| seg != "." && seg != ".."),
        "object key cannot contain '.' or '..' path segments"
    );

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
    let base_path = base_url.path().trim_end_matches('/');
    let canonical_uri = format!(
        "{base_path}/{}/{}",
        aws_pct_encode(bucket),
        encode_uri_path(key)
    );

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

    let origin = format!("{}://{host}", base_url.scheme());
    Ok(format!(
        "{origin}{canonical_uri}?{canonical_query}&X-Amz-Signature={sig}"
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

fn encode_copy_source(bucket: &str, key: &str) -> String {
    format!("/{}/{}", aws_pct_encode(bucket), encode_uri_path(key))
}

pub async fn run_bucket(api: &ApiClient, cmd: BucketCommand) -> Result<()> {
    match cmd {
        BucketCommand::Info { bucket } => {
            let val = api
                .api_json(Method::GET, &["buckets", &bucket], &[], None)
                .await?;
            print_json(&val)
        }
        BucketCommand::SetPublic { bucket, public } => {
            let val = api
                .api_json(
                    Method::PATCH,
                    &["buckets", &bucket],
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
                    &["buckets", &bucket],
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

fn unescape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after_amp[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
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
        out.push(unescape_xml(&after[..end]));
        rest = &after[end + close.len()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_unescaping_decodes_named_and_numeric_entities_once() {
        let xml = "<ListBucketResult>\
            <Contents><Key>a&amp;b &lt;c&gt; &quot;d&quot; &apos;e&apos;</Key></Contents>\
            <Contents><Key>num&#47;hex&#x2B;double&amp;lt;stay</Key></Contents>\
            </ListBucketResult>";
        let keys = extract_xml_tags(xml, "Key");
        assert_eq!(keys, vec!["a&b <c> \"d\" 'e'", "num/hex+double&lt;stay"]);
    }

    #[test]
    fn presign_sigv4_handles_base_path_and_validates_inputs() -> Result<()> {
        let base = url::Url::parse("https://files.example.com/silo/")?;
        let signed = presign_sigv4(
            &base,
            "GET",
            "my-bucket",
            "dir/hello world.txt",
            "SILTAK123",
            "secret-key",
            Some("tok-1"),
            "us-east-1",
            300,
        )?;
        let parsed = url::Url::parse(&signed)?;
        assert_eq!(parsed.scheme(), "https");
        assert_eq!(parsed.host_str(), Some("files.example.com"));
        assert_eq!(parsed.path(), "/silo/my-bucket/dir/hello%20world.txt");
        assert!(!parsed.path().starts_with("/silo/silo/"));
        assert!(parsed.query().unwrap().contains("X-Amz-Signature="));

        assert!(
            presign_sigv4(
                &base,
                "POST",
                "my-bucket",
                "k",
                "ak",
                "sk",
                None,
                "us-east-1",
                60
            )
            .is_err()
        );
        assert!(
            presign_sigv4(
                &base,
                "GET",
                "my-bucket",
                "k",
                "ak",
                "sk",
                None,
                "us-east-1",
                0
            )
            .is_err()
        );
        assert!(
            presign_sigv4(
                &base,
                "GET",
                "my-bucket",
                "k",
                "ak",
                "sk",
                None,
                "us-east-1",
                604_801
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn effective_presign_ttl_clamps_to_server_expiry() -> Result<()> {
        assert_eq!(
            compute_effective_presign_ttl(3600, Some(1_000 + 600), 1_000)?,
            600
        );
        assert_eq!(
            compute_effective_presign_ttl(300, Some(1_000 + 600), 1_000)?,
            300
        );
        assert!(compute_effective_presign_ttl(300, Some(900), 1_000).is_err());
        Ok(())
    }

    #[test]
    fn copy_source_header_percent_encodes_bucket_and_key() {
        assert_eq!(
            encode_copy_source("my-bucket", "dir/a b+c#d?e&f.txt"),
            "/my-bucket/dir/a%20b%2Bc%23d%3Fe%26f.txt"
        );
    }

    #[tokio::test]
    async fn list_object_keys_paginates_and_unescapes_xml() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server = tokio::spawn(async move {
            let pages = [
                "<ListBucketResult>\
                    <IsTruncated>true</IsTruncated>\
                    <NextContinuationToken>tok&amp;2</NextContinuationToken>\
                    <Contents><Key>first&amp;1.txt</Key></Contents>\
                </ListBucketResult>",
                "<ListBucketResult>\
                    <IsTruncated>false</IsTruncated>\
                    <Contents><Key>second&lt;2&gt;.txt</Key></Contents>\
                </ListBucketResult>",
            ];
            for (idx, body) in pages.into_iter().enumerate() {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if idx == 1 {
                    assert!(req.contains("continuation-token=tok%262"));
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let profile = crate::client::config::new_server_profile(
            url::Url::parse(&format!("http://{addr}/"))?,
            None,
            false,
        )?;
        let api = ApiClient::new(&profile)?;
        let keys = list_object_keys(&api, "demo", None).await?;
        server.await?;
        assert_eq!(keys, vec!["first&1.txt", "second<2>.txt"]);
        Ok(())
    }
}
