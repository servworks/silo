use std::time::Duration;

use anyhow::{Result, anyhow, bail, ensure};
use clap::{Subcommand, ValueEnum};
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    client::http::{ApiClient, print_json},
    server::token::SiloAccess,
};

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Create a long-lived S3 access keypair
    Create {
        name: String,
        /// Bucket permission spec: `<pattern>:<r,w,d,a>` (repeatable)
        #[arg(long = "bucket")]
        buckets: Vec<String>,
        /// Prefix permission spec: `<bucket/prefix*>:r,w,d` (repeatable)
        #[arg(long = "prefix")]
        prefixes: Vec<String>,
        #[arg(long)]
        create_bucket: bool,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
    },
    /// List S3 access keys
    List {
        #[arg(long)]
        all: bool,
    },
    /// Revoke an S3 access key
    Revoke { access_key_id: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CredsFormat {
    Json,
    Env,
    AwsProfile,
}

pub fn parse_access_specs(
    buckets: &[String],
    prefixes: &[String],
    create_bucket: bool,
) -> Result<Option<SiloAccess>> {
    if buckets.is_empty() && prefixes.is_empty() && !create_bucket {
        return Ok(None);
    }
    let mut access = SiloAccess {
        create_bucket,
        ..Default::default()
    };
    for spec in buckets {
        let Some((pattern, flags)) = spec.rsplit_once(':') else {
            bail!("invalid --bucket spec {spec:?}; expected <pattern>:<r,w,d,a>");
        };
        let pattern = pattern.trim();
        ensure!(
            !pattern.is_empty(),
            "invalid --bucket spec {spec:?}: empty bucket pattern"
        );
        let bp = access.buckets.entry(pattern.to_owned()).or_default();
        let mut flag_count = 0usize;
        for flag in flags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            flag_count += 1;
            match flag.to_ascii_lowercase().as_str() {
                "r" | "read" => bp.read = true,
                "w" | "write" => bp.write = true,
                "d" | "delete" => bp.delete = true,
                "a" | "admin" => bp.admin = true,
                other => bail!("unknown bucket permission flag {other:?}"),
            }
        }
        ensure!(
            flag_count > 0,
            "invalid --bucket spec {spec:?}: at least one permission flag is required"
        );
    }
    for spec in prefixes {
        let Some((pattern, flags)) = spec.rsplit_once(':') else {
            bail!("invalid --prefix spec {spec:?}; expected <bucket/prefix*>:<r,w,d>");
        };
        let pattern = pattern.trim();
        ensure!(
            !pattern.is_empty(),
            "invalid --prefix spec {spec:?}: empty prefix pattern"
        );
        let pp = access.prefixes.entry(pattern.to_owned()).or_default();
        let mut flag_count = 0usize;
        for flag in flags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            flag_count += 1;
            match flag.to_ascii_lowercase().as_str() {
                "r" | "read" => pp.read = true,
                "w" | "write" => pp.write = true,
                "d" | "delete" => pp.delete = true,
                other => bail!("unknown prefix permission flag {other:?}"),
            }
        }
        ensure!(
            flag_count > 0,
            "invalid --prefix spec {spec:?}: at least one permission flag is required"
        );
    }
    Ok(Some(access))
}

fn validate_cred_field<'a>(name: &str, value: Option<&'a str>) -> Result<&'a str> {
    let val = value.ok_or_else(|| anyhow!("credentials response missing {name}"))?;
    ensure!(
        !val.is_empty()
            && val
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'\'' && b != b'"'),
        "invalid characters in credentials field {name}"
    );
    Ok(val)
}

fn shell_single_quote_escape(input: &str) -> String {
    input.replace('\'', "'\\''")
}

pub fn format_creds(resp: &Value, endpoint: &str, format: CredsFormat) -> Result<String> {
    let ak = validate_cred_field("access_key_id", resp["access_key_id"].as_str())?;
    let sk = validate_cred_field("secret_access_key", resp["secret_access_key"].as_str())?;
    let st = validate_cred_field("session_token", resp["session_token"].as_str())?;
    let region = validate_cred_field("region", resp["region"].as_str())?;
    let endpoint = endpoint.trim_end_matches('/');
    ensure!(
        !endpoint.is_empty() && endpoint.bytes().all(|b| b.is_ascii_graphic()),
        "invalid endpoint URL in credentials output"
    );

    match format {
        CredsFormat::Json => Ok(serde_json::to_string_pretty(resp)?),
        CredsFormat::Env => Ok(format!(
            "export AWS_ACCESS_KEY_ID='{}'\n\
             export AWS_SECRET_ACCESS_KEY='{}'\n\
             export AWS_SESSION_TOKEN='{}'\n\
             export AWS_REGION='{}'\n\
             export AWS_ENDPOINT_URL='{}'",
            shell_single_quote_escape(ak),
            shell_single_quote_escape(sk),
            shell_single_quote_escape(st),
            shell_single_quote_escape(region),
            shell_single_quote_escape(endpoint),
        )),
        CredsFormat::AwsProfile => Ok(format!(
            "[silo]\n\
             aws_access_key_id = {ak}\n\
             aws_secret_access_key = {sk}\n\
             aws_session_token = {st}\n\
             region = {region}"
        )),
    }
}

pub async fn run_key(api: &ApiClient, cmd: KeyCommand) -> Result<()> {
    match cmd {
        KeyCommand::Create {
            name,
            buckets,
            prefixes,
            create_bucket,
            ttl,
        } => {
            let access = parse_access_specs(&buckets, &prefixes, create_bucket)?;
            let mut body = json!({ "name": name });
            if let Some(a) = access {
                body["access"] = serde_json::to_value(a)?;
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            let resp = api
                .api_json(Method::POST, &["keys"], &[], Some(body))
                .await?;
            print_json(&resp)
        }
        KeyCommand::List { all } => {
            let query = if all { vec![("all", "true")] } else { vec![] };
            let resp = api.api_json(Method::GET, &["keys"], &query, None).await?;
            print_json(&resp)
        }
        KeyCommand::Revoke { access_key_id } => {
            api.api_json(Method::DELETE, &["keys", &access_key_id], &[], None)
                .await?;
            eprintln!("Revoked S3 access key {access_key_id}");
            Ok(())
        }
    }
}

pub async fn run_creds(api: &ApiClient, ttl: Option<Duration>, format: CredsFormat) -> Result<()> {
    let mut body = json!({});
    if let Some(d) = ttl {
        body["ttl_seconds"] = json!(d.as_secs());
    }
    let resp = api
        .api_json(Method::POST, &["auth", "s3-credentials"], &[], Some(body))
        .await?;
    match format {
        CredsFormat::Json => print_json(&resp),
        CredsFormat::Env | CredsFormat::AwsProfile => {
            let rendered = format_creds(&resp, api.base_url().as_str(), format)?;
            println!("{rendered}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_creds_json() -> Value {
        json!({
            "access_key_id": "SILTABCD1234EFGH5678",
            "secret_access_key": "secret_key-Value_1234",
            "session_token": "session_tok-Value_5678",
            "region": "us-east-1"
        })
    }

    #[test]
    fn format_creds_rejects_shell_and_ini_injection() {
        for payload in [
            "' ; rm -rf /",
            "abc\ncredential_process = evil",
            "val\"quote",
            "has space",
            "",
        ] {
            for field in [
                "access_key_id",
                "secret_access_key",
                "session_token",
                "region",
            ] {
                let mut bad = valid_creds_json();
                bad[field] = json!(payload);
                assert!(
                    format_creds(&bad, "https://s3.example.com/", CredsFormat::Env).is_err(),
                    "Env should reject {field}={payload:?}"
                );
                assert!(
                    format_creds(&bad, "https://s3.example.com/", CredsFormat::AwsProfile).is_err(),
                    "AwsProfile should reject {field}={payload:?}"
                );
            }
        }

        let env_out = format_creds(
            &valid_creds_json(),
            "https://s3.example.com/",
            CredsFormat::Env,
        )
        .unwrap();
        assert!(env_out.contains("export AWS_ACCESS_KEY_ID='SILTABCD1234EFGH5678'"));
        assert!(env_out.contains("export AWS_ENDPOINT_URL='https://s3.example.com'"));

        let ini_out = format_creds(
            &valid_creds_json(),
            "https://s3.example.com/",
            CredsFormat::AwsProfile,
        )
        .unwrap();
        assert!(ini_out.starts_with("[silo]\naws_access_key_id = SILTABCD1234EFGH5678\n"));
        assert_eq!(shell_single_quote_escape("a'b"), "a'\\''b");
    }

    #[test]
    fn parse_access_specs_validates_and_merges_duplicates() {
        assert!(parse_access_specs(&[":r".into()], &[], false).is_err());
        assert!(parse_access_specs(&["prod:".into()], &[], false).is_err());
        assert!(parse_access_specs(&["prod:,,,".into()], &[], false).is_err());
        assert!(parse_access_specs(&[], &[":r".into()], false).is_err());
        assert!(parse_access_specs(&[], &["prod/a/*:".into()], false).is_err());

        let access = parse_access_specs(
            &["prod:r".into(), "prod:w,d".into()],
            &["prod/logs/*:r".into(), "prod/logs/*:d".into()],
            false,
        )
        .unwrap()
        .unwrap();
        let bp = access.buckets.get("prod").unwrap();
        assert!(bp.read && bp.write && bp.delete && !bp.admin);
        let pp = access.prefixes.get("prod/logs/*").unwrap();
        assert!(pp.read && !pp.write && pp.delete);
    }
}
