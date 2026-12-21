use std::time::Duration;

use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    client::{http::ApiClient, key::ScopeArgs},
    server::token::TokenAlg,
};

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// List recorded tokens
    #[command(alias = "list")]
    Ls,
    /// Show metadata for one recorded token by jti
    #[command(aliases = ["get", "info", "view"])]
    Show { jti: String },
    /// Create a PQ JWS token via POST /api/v1/tokens (admin)
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Rotate a token and revoke its previous JTI
    Rotate {
        jti: String,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Revoke a token by jti
    #[command(aliases = ["rm", "delete", "remove"])]
    Revoke { jti: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: TokenCommand) -> Result<()> {
    match cmd {
        TokenCommand::Ls => {
            let val = api.api_json(Method::GET, &["tokens"], &[], None).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "ALG", "EXPIRES", "REVOKED"]);
                if let Some(arr) = val.get("tokens").and_then(Value::as_array) {
                    for row in arr {
                        let exp = row["expires_at"].to_string();
                        t.row([
                            row["jti"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            row["alg"].as_str().unwrap_or("-"),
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
        TokenCommand::Show { jti } => {
            let val = api
                .api_json(Method::GET, &["tokens", &jti], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["subject"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                        (
                            "Revoked",
                            if val["revoked"].as_bool().unwrap_or(false) {
                                "yes".into()
                            } else {
                                "no".into()
                            },
                        ),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Create {
            sub,
            name,
            ttl,
            alg,
            scope,
        } => {
            let mut body = json!({ "sub": sub });
            if let Some(n) = name {
                body["name"] = json!(n);
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            scope.apply_to_json(&mut body)?;
            let val = api
                .api_json(Method::POST, &["tokens"], &[], Some(body))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Rotate {
            jti,
            ttl,
            alg,
            scope,
        } => {
            let mut body = json!({});
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            scope.apply_to_json(&mut body)?;
            let val = api
                .api_json(Method::POST, &["tokens", &jti, "rotate"], &[], Some(body))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Rotated From",
                            val["rotated_from"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Revoke { jti } => {
            api.api_json(Method::DELETE, &["tokens", &jti], &[], None)
                .await?;
            let out = json!({ "revoked": jti });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked", jti)], fmt);
            })
        }
    }
}
