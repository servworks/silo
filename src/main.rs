use std::{env, path::PathBuf, time::Duration};

use anyhow::{Result, anyhow};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use tracing_subscriber::EnvFilter;

use silo::{
    client::{
        self,
        key::{CredsFormat, KeyCommand},
        login::LoginArgs,
        s3_ops::BucketCommand,
        ssh_key::SshKeyCommand,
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
    /// Config file path (server TOML for serve/admin, client config for client commands)
    #[arg(short = 'f', long = "config", global = true)]
    config: Option<PathBuf>,

    /// Server profile name override for client commands
    #[arg(long = "server", global = true)]
    server: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the silo S3 and control-plane server
    Serve(ServeArgs),
    /// Server administration utilities
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authenticate and store a server profile
    Login {
        name: String,
        url: url::Url,
        #[arg(
            conflicts_with_all = ["web", "ssh"],
            help = "Token, or - to read from stdin; SILO_TOKEN used when omitted"
        )]
        token: Option<String>,
        #[arg(
            long,
            conflicts_with = "ssh",
            help = "Sign in via browser redirect flow"
        )]
        web: bool,
        #[arg(
            long,
            conflicts_with = "web",
            help = "Sign in using a registered SSH key"
        )]
        ssh: bool,
        #[arg(long, requires = "ssh", help = "Path to SSH private key identity")]
        identity: Option<PathBuf>,
        #[arg(long, help = "Allow plain HTTP to a non-loopback host")]
        insecure_http: bool,
        #[arg(long, help = "Optional issuer URL for shared oath CLI session cache")]
        issuer: Option<String>,
        #[arg(long, help = "Set this server profile as the default")]
        set_default: bool,
    },
    /// Switch the default server profile
    Use { name: String },
    /// Show the authenticated identity on the selected server
    Whoami,
    /// Manage registered SSH keys for `silo login --ssh`
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommand,
    },
    /// Manage long-lived S3 access keys
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Mint ephemeral STS-style S3 SigV4 credentials from current PQ JWS session
    Creds {
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long, value_enum, default_value = "json")]
        format: CredsFormat,
    },
    /// Create a bucket
    Mb { bucket: String },
    /// Remove a bucket
    Rb {
        bucket: String,
        #[arg(long)]
        force: bool,
    },
    /// List buckets or objects under s3://<bucket>[/<prefix>]
    Ls { target: Option<String> },
    /// Copy between local files and s3:// URIs
    Cp { src: String, dst: String },
    /// Remove an object or prefix (with --recursive)
    Rm {
        uri: String,
        #[arg(long)]
        recursive: bool,
    },
    /// Inspect bucket or object metadata
    Stat { uri: String },
    /// Generate a SigV4 presigned URL for an object
    Presign {
        uri: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "1h", value_parser = humantime::parse_duration)]
        ttl: Duration,
    },
    /// Manage bucket policies and quotas
    Bucket {
        #[command(subcommand)]
        command: BucketCommand,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    oath::tls::install_pq_crypto_provider();

    if let Some("gen-completions") = env::args().nth(1).as_deref() {
        return gen_completions(env::args().nth(2));
    }

    let cli = Cli::parse();
    init_tracing(matches!(cli.command, Command::Serve(_)));
    match cli.command {
        Command::Serve(args) => serve::run(cli.config, args).await,
        Command::Admin { command } => admin::run(cli.config, command).await,
        Command::Login {
            name,
            url,
            token,
            web,
            ssh,
            identity,
            insecure_http,
            issuer,
            set_default,
        } => {
            let cfg_path = client::resolve_config_path(cli.config)?;
            client::login::run_login(
                &cfg_path,
                LoginArgs {
                    name,
                    url,
                    token,
                    web,
                    ssh,
                    identity,
                    insecure_http,
                    issuer,
                    set_default,
                },
            )
            .await
        }
        Command::Use { name } => {
            let cfg_path = client::resolve_config_path(cli.config)?;
            client::login::run_use(&cfg_path, &name)
        }
        Command::Whoami => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::login::run_whoami(&api).await
        }
        Command::SshKey { command } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::ssh_key::run(&api, command).await
        }
        Command::Key { command } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::key::run_key(&api, command).await
        }
        Command::Creds { ttl, format } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::key::run_creds(&api, ttl, format).await
        }
        Command::Mb { bucket } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_mb(&api, &bucket).await
        }
        Command::Rb { bucket, force } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_rb(&api, &bucket, force).await
        }
        Command::Ls { target } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_ls(&api, target.as_deref()).await
        }
        Command::Cp { src, dst } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_cp(&api, &src, &dst).await
        }
        Command::Rm { uri, recursive } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_rm(&api, &uri, recursive).await
        }
        Command::Stat { uri } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_stat(&api, &uri).await
        }
        Command::Presign { uri, method, ttl } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_presign(&api, &uri, &method, ttl).await
        }
        Command::Bucket { command } => {
            let api = client::resolve_client(cli.config, cli.server)?;
            client::s3_ops::run_bucket(&api, command).await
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

fn gen_completions(shell: Option<String>) -> Result<()> {
    let shell: Shell = shell
        .ok_or_else(|| anyhow!("specify a shell: bash, zsh, or fish"))?
        .parse()
        .map_err(|e: String| anyhow!("{e}"))?;
    clap_complete::generate(shell, &mut Cli::command(), "silo", &mut std::io::stdout());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
