use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use clap_complete::Shell;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, GlobalArgs, Table, emit_output, exit_code_for_error,
    print_completions, print_kv, run_standard_login, run_standard_logout,
};
use reqwest::Method;
use serde_json::{Value, json};
use tracing_subscriber::EnvFilter;

use silo::{
    client::{
        config::APP,
        http::ApiClient,
        login::{self, AuthCommand, EXPECTED_SSH_NAMESPACE},
        s3_ops::{self, BucketCommand, ObjectCommand},
    },
    server::{
        admin::{self, AdminCommand},
        serve::{self, ServeArgs},
    },
};

#[derive(Debug, Parser)]
#[command(
    name = "silo",
    version,
    about = "Servworks S3-compatible object storage server and CLI",
    propagate_version = true
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the silo S3 and control-plane server
    Serve(ServeArgs),
    /// Local server administration utilities
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authentication, profiles, tokens, SSH keys, S3 keys, and STS credentials
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Manage S3 buckets, metadata, public read, and quotas
    Bucket {
        #[command(subcommand)]
        command: BucketCommand,
    },
    /// Manage S3 objects (list, stat, copy, delete, presign)
    Object {
        #[command(subcommand)]
        command: ObjectCommand,
    },
    /// System operations, diagnostics, OpenAPI schema, and shell completions
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },
    #[command(hide = true)]
    Login(AuthLoginArgs),
    #[command(hide = true)]
    Logout(AuthLogoutArgs),
    #[command(hide = true)]
    Whoami,
    #[command(name = "gen-completions", hide = true)]
    GenCompletions { shell: Shell },
}

#[derive(Debug, Subcommand)]
enum SystemCommand {
    /// Trigger remote storage scrub and erasure heal (POST /api/v1/admin/heal)
    Heal {
        /// Optional bucket prefix filter
        prefix: Option<String>,
    },
    /// Inspect remote storage drive topology (GET /api/v1/admin/topology)
    Topology,
    /// Check server health (/healthz and /readyz)
    Health,
    /// Fetch OpenAPI 3.1 schema (/api/v1/schema)
    Schema,
    /// Generate shell completions
    Completions { shell: Shell },
}

async fn run(cli: Cli) -> Result<()> {
    if let Command::GenCompletions { shell }
    | Command::System {
        command: SystemCommand::Completions { shell },
    } = cli.command
    {
        print_completions::<Cli>("silo", shell);
        return Ok(());
    }

    init_tracing(matches!(cli.command, Command::Serve(_)));
    let g = &cli.global;

    match cli.command {
        Command::Serve(args) => serve::run(g.config.clone(), args).await,
        Command::Admin { command } => admin::run(g, command).await,
        Command::Auth { command } => login::run_auth(g, command).await,
        Command::Bucket { command } => {
            let api = ApiClient::from_global(g).await?;
            s3_ops::run_bucket(&api, g, command).await
        }
        Command::Object { command } => {
            let api = ApiClient::from_global(g).await?;
            s3_ops::run_object(&api, g, command).await
        }
        Command::System { command } => match command {
            SystemCommand::Heal { prefix } => {
                let api = ApiClient::from_global(g).await?;
                let body = match prefix {
                    Some(p) => json!({ "prefix": p }),
                    None => json!({}),
                };
                let val = api
                    .api_json(Method::POST, &["admin", "heal"], &[], Some(body))
                    .await?;
                emit_output(g, &val, |fmt| {
                    print_kv(
                        &[
                            ("Backend", val["backend"].as_str().unwrap_or("-").to_owned()),
                            ("Objects Scanned", val["objects_scanned"].to_string()),
                            ("Objects Healed", val["objects_healed"].to_string()),
                            ("Shards Repaired", val["shards_repaired"].to_string()),
                            ("Objects Failed", val["objects_failed"].to_string()),
                        ],
                        fmt,
                    );
                })
            }
            SystemCommand::Topology => {
                let api = ApiClient::from_global(g).await?;
                let val = api
                    .api_json(Method::GET, &["admin", "topology"], &[], None)
                    .await?;
                emit_output(g, &val, |fmt| {
                    print_kv(
                        &[
                            ("Backend", val["backend"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Shards",
                                format!(
                                    "{} data / {} parity",
                                    val["data_shards"], val["parity_shards"]
                                ),
                            ),
                            (
                                "Drives",
                                format!("{}/{} online", val["online_drives"], val["total_drives"]),
                            ),
                        ],
                        fmt,
                    );
                    let mut t = Table::new(&["INDEX", "PATH", "ONLINE", "WRITABLE"]);
                    if let Some(arr) = val.get("drives").and_then(Value::as_array) {
                        for d in arr {
                            let idx = d["index"].to_string();
                            t.row([
                                idx.as_str(),
                                d["path"].as_str().unwrap_or("-"),
                                if d["online"].as_bool().unwrap_or(false) {
                                    "true"
                                } else {
                                    "false"
                                },
                                if d["writable"].as_bool().unwrap_or(false) {
                                    "true"
                                } else {
                                    "false"
                                },
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            SystemCommand::Health => {
                let api = ApiClient::from_global(g).await?;
                let health = api.get_root_json_or_status("/healthz").await?;
                let ready = api
                    .get_root_json_or_status("/readyz")
                    .await
                    .unwrap_or_else(|_| json!({ "status": "degraded" }));
                let out = json!({ "healthz": health, "readyz": ready });
                emit_output(g, &out, |fmt| {
                    print_kv(
                        &[
                            (
                                "Health",
                                health["status"].as_str().unwrap_or("ok").to_owned(),
                            ),
                            (
                                "Ready",
                                ready["status"].as_str().unwrap_or("unknown").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            SystemCommand::Schema => {
                let api = ApiClient::from_global(g).await?;
                let val = api.get_root_json("/api/v1/schema").await?;
                if !g.quiet {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                }
                Ok(())
            }
            SystemCommand::Completions { .. } => unreachable!(),
        },
        Command::Login(args) => {
            run_standard_login(APP, g, &args, EXPECTED_SSH_NAMESPACE, false).await
        }
        Command::Logout(args) => run_standard_logout(APP, g, &args).await,
        Command::Whoami => {
            let api = ApiClient::from_global(g).await?;
            login::run_whoami(&api, g).await
        }
        Command::GenCompletions { .. } => unreachable!(),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    oath::tls::install_pq_crypto_provider();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for_error(&err);
            eprintln!("error: {err:#}");
            ExitCode::from(code as u8)
        }
    }
}

fn init_tracing(is_serve: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let json_format = is_serve
        && oath::observability::resolve_log_format("SILO") == oath::observability::LogFormat::Json;
    if json_format {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_within_slot_budget() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();
        let visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name())
            .collect();
        assert!(
            visible.len() <= 6,
            "silo visible top-level slots = {} ({visible:?})",
            visible.len()
        );
        assert_eq!(
            visible,
            vec!["serve", "admin", "auth", "bucket", "object", "system"]
        );
    }
}
