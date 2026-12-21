pub mod admin;
pub mod api;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod s3;
pub mod serve;
pub mod storage;
pub mod token;

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use ipnet::IpNet;
use rustfs_gateway::S3Service;
use zeroize::Zeroizing;

use crate::server::{
    auth::flows::AuthFlows,
    config::{Config, LoadedProxyAuth},
    crypto::Kek,
    db::DbPool,
    storage::StorageBackend,
    token::TokenVerifier,
};

#[derive(Default)]
pub struct Metrics {
    s3_requests: AtomicU64,
    s3_authz_denied: AtomicU64,
    tokens_issued: AtomicU64,
}

impl Metrics {
    pub fn inc_s3_requests(&self) {
        self.s3_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_s3_authz_denied(&self) {
        self.s3_authz_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tokens_issued(&self) {
        self.tokens_issued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn s3_requests_total(&self) -> u64 {
        self.s3_requests.load(Ordering::Relaxed)
    }

    pub fn s3_authz_denied_total(&self) -> u64 {
        self.s3_authz_denied.load(Ordering::Relaxed)
    }

    pub fn tokens_issued_total(&self) -> u64 {
        self.tokens_issued.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: DbPool,
    pub token_verifier: Option<TokenVerifier>,
    pub revocation_webhook_secret: Option<Arc<Zeroizing<Vec<u8>>>>,
    pub trusted_proxy_nets: Arc<Vec<IpNet>>,
    pub proxy_auth: Option<LoadedProxyAuth>,
    pub s3_kek: Option<Kek>,
    pub auth_flows: Arc<AuthFlows>,
    pub storage: StorageBackend,
    pub s3_service: S3Service,
    pub metrics: Arc<Metrics>,
    pub heal_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub async fn initialize(config: Config) -> Result<Self> {
        config.validate()?;
        let token_verifier = config.load_token_verifier()?;
        if let Some(ref verifier) = token_verifier
            && let Some(jwks_url) = config
                .auth
                .token
                .as_ref()
                .and_then(|t| t.jwks_url.as_deref())
                .map(str::trim)
                .filter(|u| !u.is_empty())
            && let Ok(client) = oath::client::build_http_client(Duration::from_secs(10))
        {
            match verifier.refresh_jwks(&client, jwks_url).await {
                Ok(count) => tracing::info!(jwks_url, keys = count, "loaded initial PQ JWKS keys"),
                Err(err) => {
                    tracing::warn!(jwks_url, error = %err, "initial PQ JWKS refresh failed; will retry in background")
                }
            }
        }
        let revocation_webhook_secret = config.load_revocation_webhook_secret()?.map(Arc::new);
        let proxy_auth = config.load_proxy_auth()?;
        let trusted_proxy_nets = proxy_auth
            .as_ref()
            .map(|p| p.trusted_nets.clone())
            .unwrap_or_default();
        let s3_kek = config.load_s3_kek()?;
        let db = DbPool::connect(&config.database.url).await?;
        let storage = StorageBackend::open(&config.storage, &config.region)?;
        let metrics = Arc::new(Metrics::default());
        let s3_service = s3::build_s3_service(
            &config,
            db.clone(),
            s3_kek.clone(),
            Arc::clone(&metrics),
            &storage,
        )?;
        Ok(Self {
            config: Arc::new(config),
            db,
            token_verifier,
            revocation_webhook_secret,
            trusted_proxy_nets: Arc::new(trusted_proxy_nets),
            proxy_auth,
            s3_kek,
            auth_flows: Arc::default(),
            storage,
            s3_service,
            metrics,
            heal_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }
}
