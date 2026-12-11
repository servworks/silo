use std::io::Read;

use anyhow::{Context, Result};
use clap::Subcommand;
use reqwest::Method;
use serde_json::json;

use crate::client::http::{ApiClient, print_json};

#[derive(Debug, Subcommand)]
pub enum SshKeyCommand {
    /// Register an OpenSSH public key for `silo login --ssh`
    Add {
        name: String,
        /// Path to public key file, or `-` to read from stdin
        pubkey_path: String,
    },
    /// List registered SSH keys
    List {
        #[arg(long)]
        all: bool,
    },
    /// Revoke a registered SSH key by ID
    Revoke { id: String },
}

pub async fn run(api: &ApiClient, cmd: SshKeyCommand) -> Result<()> {
    match cmd {
        SshKeyCommand::Add { name, pubkey_path } => {
            let public_key = if pubkey_path == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                std::fs::read_to_string(&pubkey_path)
                    .with_context(|| format!("reading public key {pubkey_path:?}"))?
            };
            let resp = api
                .api_json(
                    Method::POST,
                    &["auth", "ssh-keys"],
                    &[],
                    Some(json!({ "name": name, "public_key": public_key.trim() })),
                )
                .await?;
            print_json(&resp)
        }
        SshKeyCommand::List { all } => {
            let query = if all { vec![("all", "true")] } else { vec![] };
            let resp = api
                .api_json(Method::GET, &["auth", "ssh-keys"], &query, None)
                .await?;
            print_json(&resp)
        }
        SshKeyCommand::Revoke { id } => {
            api.api_json(Method::DELETE, &["auth", "ssh-keys", &id], &[], None)
                .await?;
            eprintln!("Revoked SSH key {id}");
            Ok(())
        }
    }
}
