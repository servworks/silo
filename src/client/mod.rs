pub mod config;
pub mod http;
pub mod key;
pub mod login;
pub mod s3_ops;
pub mod ssh_key;
pub mod token;

use std::path::PathBuf;

use anyhow::Result;
use oath::cli::GlobalArgs;

use crate::client::{
    config::{ClientConfig, default_config_path, resolve_profile},
    http::ApiClient,
};

pub fn resolve_client(
    config_override: Option<PathBuf>,
    server_override: Option<String>,
) -> Result<ApiClient> {
    let cfg_path = match config_override {
        Some(p) => p,
        None => default_config_path()?,
    };
    let cfg = ClientConfig::load(&cfg_path)?;
    let profile = resolve_profile(&cfg, server_override.as_deref())?;
    ApiClient::new(&profile)
}

pub async fn resolve_client_async(global: &GlobalArgs) -> Result<ApiClient> {
    ApiClient::from_global(global).await
}

pub fn resolve_config_path(config_override: Option<PathBuf>) -> Result<PathBuf> {
    match config_override {
        Some(p) => Ok(p),
        None => default_config_path(),
    }
}
