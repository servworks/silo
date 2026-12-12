use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use oath::observability::{ReadyzResponse, is_direct_loopback};
use serde_json::json;

use crate::server::{
    AppState,
    api::ApiError,
    auth::{ClientIp, Identity},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "silo",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = match state.db.ping().await {
        Ok(()) => true,
        Err(err) => {
            tracing::error!(error = %err, "readyz database ping failed");
            false
        }
    };
    let storage_ok = state.storage.is_healthy().await;
    if !storage_ok {
        tracing::error!("readyz storage health check failed");
    }
    let mut checks = BTreeMap::new();
    checks.insert("database".into(), if db_ok { "ok" } else { "error" }.into());
    checks.insert(
        "storage".into(),
        if storage_ok { "ok" } else { "error" }.into(),
    );
    let (ready, payload) = ReadyzResponse::new("silo", env!("CARGO_PKG_VERSION"), checks);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(payload))
}

async fn metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientIp(peer_ip): ClientIp,
    identity: Identity,
) -> Result<impl IntoResponse, ApiError> {
    if !is_direct_loopback(Some(peer_ip), &headers) {
        identity.require_admin()?;
    }
    let s3_requests = state.metrics.s3_requests_total();
    let s3_denied = state.metrics.s3_authz_denied_total();
    let auth_tokens_issued = state.metrics.tokens_issued_total();
    let body = format!(
        "# HELP silo_s3_requests_total Total S3 requests processed.\n\
         # TYPE silo_s3_requests_total counter\n\
         silo_s3_requests_total {s3_requests}\n\
         # HELP silo_s3_authz_denied_total Total S3 authorization denials.\n\
         # TYPE silo_s3_authz_denied_total counter\n\
         silo_s3_authz_denied_total {s3_denied}\n\
         # HELP silo_tokens_issued_total Total PQ JWS tokens issued.\n\
         # TYPE silo_tokens_issued_total counter\n\
         silo_tokens_issued_total {auth_tokens_issued}\n"
    );
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}
