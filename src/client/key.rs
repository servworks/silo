use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Subcommand, ValueEnum};
use reqwest::Method;
use serde_json::json;

use crate::{
    client::http::{ApiClient, print_json},
    server::token::{BucketPermissions, PrefixPermissions, SiloAccess},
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
        let mut bp = BucketPermissions::default();
        for flag in flags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match flag.to_ascii_lowercase().as_str() {
                "r" | "read" => bp.read = true,
                "w" | "write" => bp.write = true,
                "d" | "delete" => bp.delete = true,
                "a" | "admin" => bp.admin = true,
                other => bail!("unknown bucket permission flag {other:?}"),
            }
        }
        access.buckets.insert(pattern.to_owned(), bp);
    }
    for spec in prefixes {
        let Some((pattern, flags)) = spec.rsplit_once(':') else {
            bail!("invalid --prefix spec {spec:?}; expected <bucket/prefix*>:<r,w,d>");
        };
        let mut pp = PrefixPermissions::default();
        for flag in flags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match flag.to_ascii_lowercase().as_str() {
                "r" | "read" => pp.read = true,
                "w" | "write" => pp.write = true,
                "d" | "delete" => pp.delete = true,
                other => bail!("unknown prefix permission flag {other:?}"),
            }
        }
        access.prefixes.insert(pattern.to_owned(), pp);
    }
    Ok(Some(access))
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
            let resp = api.api_json(Method::POST, "keys", &[], Some(body)).await?;
            print_json(&resp)
        }
        KeyCommand::List { all } => {
            let query = if all { vec![("all", "true")] } else { vec![] };
            let resp = api.api_json(Method::GET, "keys", &query, None).await?;
            print_json(&resp)
        }
        KeyCommand::Revoke { access_key_id } => {
            api.api_json(Method::DELETE, &format!("keys/{access_key_id}"), &[], None)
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
        .api_json(Method::POST, "auth/s3-credentials", &[], Some(body))
        .await?;
    match format {
        CredsFormat::Json => print_json(&resp),
        CredsFormat::Env => {
            let ak = resp["access_key_id"].as_str().unwrap_or_default();
            let sk = resp["secret_access_key"].as_str().unwrap_or_default();
            let st = resp["session_token"].as_str().unwrap_or_default();
            let region = resp["region"].as_str().unwrap_or("us-east-1");
            let endpoint = api.base_url().as_str().trim_end_matches('/');
            println!("export AWS_ACCESS_KEY_ID='{ak}'");
            println!("export AWS_SECRET_ACCESS_KEY='{sk}'");
            println!("export AWS_SESSION_TOKEN='{st}'");
            println!("export AWS_REGION='{region}'");
            println!("export AWS_ENDPOINT_URL='{endpoint}'");
            Ok(())
        }
        CredsFormat::AwsProfile => {
            let ak = resp["access_key_id"].as_str().unwrap_or_default();
            let sk = resp["secret_access_key"].as_str().unwrap_or_default();
            let st = resp["session_token"].as_str().unwrap_or_default();
            let region = resp["region"].as_str().unwrap_or("us-east-1");
            println!("[silo]");
            println!("aws_access_key_id = {ak}");
            println!("aws_secret_access_key = {sk}");
            println!("aws_session_token = {st}");
            println!("region = {region}");
            Ok(())
        }
    }
}
