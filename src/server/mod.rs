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

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use anyhow::Result;
use ipnet::IpNet;
use rustfs_gateway::S3Service;

use crate::server::{
    auth::flows::AuthFlows, config::Config, crypto::Kek, db::DbPool, storage::StorageBackend,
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
    pub trusted_proxy_nets: Arc<Vec<IpNet>>,
    pub proxy_secret: Option<Arc<Vec<u8>>>,
    pub s3_kek: Option<Kek>,
    pub auth_flows: Arc<AuthFlows>,
    pub storage: StorageBackend,
    pub s3_service: S3Service,
    pub metrics: Arc<Metrics>,
}

impl AppState {
    pub async fn initialize(config: Config) -> Result<Self> {
        config.validate()?;
        let token_verifier = config.load_token_verifier()?;
        let trusted_proxy_nets = config
            .auth
            .proxy
            .as_ref()
            .map(|p| p.parsed_nets())
            .transpose()?
            .unwrap_or_default();
        let proxy_secret = config.load_proxy_secret()?.map(Arc::new);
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
            trusted_proxy_nets: Arc::new(trusted_proxy_nets),
            proxy_secret,
            s3_kek,
            auth_flows: Arc::default(),
            storage,
            s3_service,
            metrics,
        })
    }
}
