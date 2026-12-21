use std::{io::Read, time::Duration};

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::{http::ApiClient, key::ScopeArgs};

#[derive(Debug, Subcommand)]
pub enum SshKeyCommand {
    /// List registered SSH keys
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        all: bool,
    },
    /// Register an OpenSSH public key for `silo auth login --ssh`
    #[command(aliases = ["create", "new"])]
    Add {
        name: String,
        /// Path to public key file, or `-` to read from stdin
        pubkey_path: String,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[command(flatten)]
        scope: ScopeArgs,
    },
    /// Revoke a registered SSH key by ID
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { id: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: SshKeyCommand) -> Result<()> {
    match cmd {
        SshKeyCommand::Add {
            name,
            pubkey_path,
            ttl,
            scope,
        } => {
            let public_key = if pubkey_path == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                std::fs::read_to_string(&pubkey_path)
                    .with_context(|| format!("reading public key {pubkey_path:?}"))?
            };
            let mut body = json!({ "name": name, "public_key": public_key.trim() });
            scope.apply_to_json(&mut body)?;
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            let resp = api
                .api_json(Method::POST, &["auth", "ssh-keys"], &[], Some(body))
                .await?;
            emit_output(global, &resp, |fmt| {
                print_kv(
                    &[
                        ("ID", resp["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", resp["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Subject",
                            resp["subject"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Fingerprint",
                            resp["fingerprint"].as_str().unwrap_or("-").to_owned(),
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
        SshKeyCommand::Ls { all } => {
            let query = if all { vec![("all", "true")] } else { vec![] };
            let resp = api
                .api_json(Method::GET, &["auth", "ssh-keys"], &query, None)
                .await?;
            emit_output(global, &resp, |fmt| {
                let mut t = Table::new(&["ID", "SUBJECT", "NAME", "FINGERPRINT", "EXPIRES"]);
                if let Some(arr) = resp.get("ssh_keys").and_then(Value::as_array) {
                    for row in arr {
                        let exp = if row["expires_at"].is_null() {
                            "never".to_owned()
                        } else {
                            row["expires_at"].to_string()
                        };
                        t.row([
                            row["id"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            row["fingerprint"].as_str().unwrap_or("-"),
                            &exp,
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        SshKeyCommand::Rm { id } => {
            api.api_json(Method::DELETE, &["auth", "ssh-keys", &id], &[], None)
                .await?;
            let out = json!({ "revoked": id });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked SSH Key", id)], fmt);
            })
        }
    }
}
