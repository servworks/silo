use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Subcommand, ValueEnum};
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    client::http::ApiClient,
    server::token::{ServworksClaims, SiloAccess},
};

#[derive(Debug, Clone, Default, Args)]
pub struct ScopeArgs {
    /// Bucket permission spec: `<pattern>:<r,w,d,a>` or `<pattern>` with --read/--write/--delete (repeatable)
    #[arg(long = "bucket")]
    pub buckets: Vec<String>,
    /// Prefix permission spec: `<bucket/prefix*>:<r,w,d>` or `<bucket/prefix*>` with --read/--write/--delete (repeatable)
    #[arg(long = "prefix")]
    pub prefixes: Vec<String>,
    /// Grant read permission (applies to bare --bucket/--prefix specs or `*` when none given)
    #[arg(long)]
    pub read: bool,
    /// Grant write permission (applies to bare --bucket/--prefix specs or `*` when none given)
    #[arg(long)]
    pub write: bool,
    /// Grant delete permission (applies to bare --bucket/--prefix specs or `*` when none given)
    #[arg(long)]
    pub delete: bool,
    /// Grant create-bucket permission
    #[arg(long)]
    pub create_bucket: bool,
    /// Request global admin privileges (admin callers only)
    #[arg(long)]
    pub admin: bool,
    /// Raw ServworksClaims or SiloAccess JSON document
    #[arg(long)]
    pub claims_json: Option<String>,
}

impl ScopeArgs {
    pub fn has_any(&self) -> bool {
        !self.buckets.is_empty()
            || !self.prefixes.is_empty()
            || self.read
            || self.write
            || self.delete
            || self.create_bucket
            || self.admin
            || self.claims_json.is_some()
    }

    pub fn build_payload(
        &self,
    ) -> Result<(Option<bool>, Option<SiloAccess>, Option<ServworksClaims>)> {
        if !self.has_any() {
            return Ok((None, None, None));
        }

        let mut access = SiloAccess {
            create_bucket: self.create_bucket,
            ..Default::default()
        };
        let mut has_access = self.create_bucket;
        let has_default_rwd = self.read || self.write || self.delete;

        for spec in &self.buckets {
            if let Some((pattern, flags)) = spec.rsplit_once(':') {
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
                has_access = true;
            } else {
                let pattern = spec.trim();
                ensure!(
                    !pattern.is_empty(),
                    "invalid --bucket spec {spec:?}: empty bucket pattern"
                );
                ensure!(
                    has_default_rwd || self.admin,
                    "bucket {pattern:?} requires :r,w,d,a flags or --read/--write/--delete/--admin"
                );
                let bp = access.buckets.entry(pattern.to_owned()).or_default();
                bp.read |= self.read;
                bp.write |= self.write;
                bp.delete |= self.delete;
                bp.admin |= self.admin;
                has_access = true;
            }
        }

        for spec in &self.prefixes {
            if let Some((pattern, flags)) = spec.rsplit_once(':') {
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
                has_access = true;
            } else {
                let pattern = spec.trim();
                ensure!(
                    !pattern.is_empty(),
                    "invalid --prefix spec {spec:?}: empty prefix pattern"
                );
                ensure!(
                    has_default_rwd,
                    "prefix {pattern:?} requires :r,w,d flags or --read/--write/--delete"
                );
                let pp = access.prefixes.entry(pattern.to_owned()).or_default();
                pp.read |= self.read;
                pp.write |= self.write;
                pp.delete |= self.delete;
                has_access = true;
            }
        }

        if has_default_rwd && self.buckets.is_empty() && self.prefixes.is_empty() {
            let bp = access.buckets.entry("*".to_owned()).or_default();
            bp.read |= self.read;
            bp.write |= self.write;
            bp.delete |= self.delete;
            has_access = true;
        }

        let mut parsed_claims: Option<ServworksClaims> = None;
        if let Some(ref raw) = self.claims_json {
            let val: Value = serde_json::from_str(raw).context("parsing --claims-json")?;
            let is_direct_silo = val.as_object().is_some_and(|obj| {
                !obj.contains_key("silo")
                    && (obj.contains_key("buckets")
                        || obj.contains_key("prefixes")
                        || obj.contains_key("create_bucket"))
            });
            if is_direct_silo {
                let silo: SiloAccess =
                    serde_json::from_value(val).context("parsing SiloAccess in --claims-json")?;
                access.merge_or(&silo);
                has_access = true;
            } else {
                let claims: ServworksClaims = serde_json::from_value(val)
                    .context("parsing ServworksClaims in --claims-json")?;
                parsed_claims = Some(claims);
            }
        }

        let admin_opt = if self.admin { Some(true) } else { None };
        let access_opt = if has_access { Some(access) } else { None };
        Ok((admin_opt, access_opt, parsed_claims))
    }

    pub fn apply_to_json(&self, body: &mut Value) -> Result<()> {
        let (admin, access, claims) = self.build_payload()?;
        if let Some(a) = admin {
            body["admin"] = json!(a);
        }
        if let Some(acc) = access {
            body["access"] = serde_json::to_value(acc)?;
        }
        if let Some(c) = claims {
            body["claims"] = serde_json::to_value(c)?;
        }
        Ok(())
    }
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// List S3 access keys
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        all: bool,
    },
    /// Create a long-lived S3 access keypair
    #[command(aliases = ["add", "new"])]
    Create {
        name: String,
        #[command(flatten)]
        scope: ScopeArgs,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
    },
    /// Revoke an S3 access key
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { access_key_id: String },
}

#[derive(Debug, Clone, Args)]
pub struct CredsArgs {
    #[arg(long, value_parser = humantime::parse_duration)]
    pub ttl: Option<Duration>,
    /// Output credentials as shell export statements
    #[arg(long, conflicts_with = "aws_profile")]
    pub env: bool,
    /// Output credentials as an AWS INI profile section
    #[arg(long, conflicts_with = "env")]
    pub aws_profile: bool,
    #[command(flatten)]
    pub scope: ScopeArgs,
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
    let scope = ScopeArgs {
        buckets: buckets.to_vec(),
        prefixes: prefixes.to_vec(),
        create_bucket,
        ..Default::default()
    };
    let (_, access, _) = scope.build_payload()?;
    Ok(access)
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

pub async fn run_key(api: &ApiClient, global: &GlobalArgs, cmd: KeyCommand) -> Result<()> {
    match cmd {
        KeyCommand::Create { name, scope, ttl } => {
            let mut body = json!({ "name": name });
            scope.apply_to_json(&mut body)?;
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            let resp = api
                .api_json(Method::POST, &["keys"], &[], Some(body))
                .await?;
            emit_output(global, &resp, |fmt| {
                print_kv(
                    &[
                        (
                            "Access Key ID",
                            resp["access_key_id"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Secret Access Key",
                            resp["secret_access_key"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Name", resp["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Subject",
                            resp["subject"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Expires",
                            if resp["expires_at"].is_null() {
                                "never".into()
                            } else {
                                resp["expires_at"].to_string()
                            },
                        ),
                    ],
                    fmt,
                );
            })
        }
        KeyCommand::Ls { all } => {
            let query = if all { vec![("all", "true")] } else { vec![] };
            let resp = api.api_json(Method::GET, &["keys"], &query, None).await?;
            emit_output(global, &resp, |fmt| {
                let mut t = Table::new(&[
                    "ACCESS_KEY_ID",
                    "SUBJECT",
                    "NAME",
                    "EPHEMERAL",
                    "EXPIRES",
                    "REVOKED",
                ]);
                if let Some(arr) = resp.get("keys").and_then(Value::as_array) {
                    for row in arr {
                        let exp = if row["expires_at"].is_null() {
                            "never".to_owned()
                        } else {
                            row["expires_at"].to_string()
                        };
                        t.row([
                            row["access_key_id"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            if row["is_ephemeral"].as_bool().unwrap_or(false) {
                                "yes"
                            } else {
                                "no"
                            },
                            &exp,
                            if row["revoked"].as_bool().unwrap_or(false) {
                                "yes"
                            } else {
                                "no"
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        KeyCommand::Rm { access_key_id } => {
            api.api_json(Method::DELETE, &["keys", &access_key_id], &[], None)
                .await?;
            let out = json!({ "revoked": access_key_id });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked S3 Key", access_key_id)], fmt);
            })
        }
    }
}

pub async fn run_creds(api: &ApiClient, global: &GlobalArgs, args: &CredsArgs) -> Result<()> {
    let mut body = json!({});
    if let Some(d) = args.ttl {
        body["ttl_seconds"] = json!(d.as_secs());
    }
    args.scope.apply_to_json(&mut body)?;
    let resp = api
        .api_json(Method::POST, &["auth", "s3-credentials"], &[], Some(body))
        .await?;
    if global.is_json() {
        return emit_output(global, &resp, |_| {});
    }
    if args.env {
        let rendered = format_creds(&resp, api.base_url().as_str(), CredsFormat::Env)?;
        println!("{rendered}");
        return Ok(());
    }
    if args.aws_profile {
        let rendered = format_creds(&resp, api.base_url().as_str(), CredsFormat::AwsProfile)?;
        println!("{rendered}");
        return Ok(());
    }
    emit_output(global, &resp, |fmt| {
        print_kv(
            &[
                (
                    "Access Key ID",
                    resp["access_key_id"].as_str().unwrap_or("-").to_owned(),
                ),
                (
                    "Secret Access Key",
                    resp["secret_access_key"].as_str().unwrap_or("-").to_owned(),
                ),
                (
                    "Session Token",
                    resp["session_token"].as_str().unwrap_or("-").to_owned(),
                ),
                ("Region", resp["region"].as_str().unwrap_or("-").to_owned()),
                ("Expires", resp["expires_at"].to_string()),
            ],
            fmt,
        );
    })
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

    #[test]
    fn scope_args_supports_flags_and_claims_json() {
        let scope = ScopeArgs {
            buckets: vec!["media".into()],
            prefixes: vec!["logs/app/*".into()],
            read: true,
            write: true,
            ..Default::default()
        };
        let (admin, access, claims) = scope.build_payload().unwrap();
        assert!(admin.is_none());
        assert!(claims.is_none());
        let acc = access.unwrap();
        assert!(acc.buckets["media"].read && acc.buckets["media"].write);
        assert!(acc.prefixes["logs/app/*"].read && acc.prefixes["logs/app/*"].write);

        let raw_scope = ScopeArgs {
            claims_json: Some(r#"{"buckets":{"b1":{"read":true}}}"#.into()),
            ..Default::default()
        };
        let (_, acc2, _) = raw_scope.build_payload().unwrap();
        assert!(acc2.unwrap().buckets["b1"].read);

        let full_claims = ScopeArgs {
            claims_json: Some(r#"{"admin":true,"silo":{"create_bucket":true}}"#.into()),
            ..Default::default()
        };
        let (_, _, c) = full_claims.build_payload().unwrap();
        let c = c.unwrap();
        assert!(c.admin);
        assert!(c.silo.unwrap().create_bucket);
    }
}
