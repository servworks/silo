use anyhow::Result;
use clap::Subcommand;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, emit_output, print_whoami_human,
    run_standard_login, run_standard_logout, run_standard_migrate_secrets, run_standard_profile,
    run_standard_status,
};
use reqwest::Method;

use crate::client::{
    config::APP,
    http::ApiClient,
    key::{self, CredsArgs, KeyCommand},
    ssh_key::{self, SshKeyCommand},
    token::{self, TokenCommand},
};

pub const EXPECTED_SSH_NAMESPACE: &str = "servworks-login:silo";

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Authenticate and store a server profile (tokens saved in XDG state, never in ~/.config)
    Login(AuthLoginArgs),
    /// Remove local credentials for a profile (optionally revoking on server or clearing SSO)
    Logout(AuthLogoutArgs),
    /// Show the authenticated identity on the selected server
    Whoami,
    /// Show active profile, credential store, and reachability
    Status,
    /// Manage saved server profiles
    Profile {
        #[command(subcommand)]
        command: AuthProfileCommand,
    },
    /// Manage registered SSH keys for `silo auth login --ssh`
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommand,
    },
    /// Manage PQ JWS tokens via the control-plane API
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Manage long-lived S3 access keys
    #[command(name = "s3-key", alias = "key")]
    S3Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Mint ephemeral STS-style S3 SigV4 credentials from current PQ JWS session
    Creds(CredsArgs),
    /// Migrate legacy plaintext tokens out of ~/.config into XDG state storage
    #[command(name = "migrate-secrets")]
    MigrateSecrets,
}

pub async fn run_auth(global: &GlobalArgs, cmd: AuthCommand) -> Result<()> {
    match cmd {
        AuthCommand::Login(args) => {
            run_standard_login(APP, global, &args, EXPECTED_SSH_NAMESPACE, false).await
        }
        AuthCommand::Logout(args) => run_standard_logout(APP, global, &args).await,
        AuthCommand::Whoami => {
            let api = ApiClient::from_global(global).await?;
            run_whoami(&api, global).await
        }
        AuthCommand::Status => run_standard_status(APP, global, "silo").await,
        AuthCommand::Profile { command } => run_standard_profile(APP, global, &command),
        AuthCommand::SshKey { command } => {
            let api = ApiClient::from_global(global).await?;
            ssh_key::run(&api, global, command).await
        }
        AuthCommand::Token { command } => {
            let api = ApiClient::from_global(global).await?;
            token::run(&api, global, command).await
        }
        AuthCommand::S3Key { command } => {
            let api = ApiClient::from_global(global).await?;
            key::run_key(&api, global, command).await
        }
        AuthCommand::Creds(args) => {
            let api = ApiClient::from_global(global).await?;
            key::run_creds(&api, global, &args).await
        }
        AuthCommand::MigrateSecrets => run_standard_migrate_secrets(APP, global),
    }
}

pub async fn run_whoami(api: &ApiClient, global: &GlobalArgs) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["auth", "whoami"], &[], None)
        .await?;
    emit_output(global, &val, |fmt| print_whoami_human(&val, fmt))
}
