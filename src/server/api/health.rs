use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;

use crate::server::{
    AppState,
    api::ApiError,
    auth::{ClientIp, Identity},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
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

async fn readyz(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    if let Err(err) = state.db.ping().await {
        tracing::error!(error = %err, "readyz database ping failed");
        return Err(ApiError::ServiceUnavailable("database unavailable".into()));
    }
    if !state.storage.is_healthy().await {
        tracing::error!("readyz storage health check failed");
        return Err(ApiError::ServiceUnavailable("storage unavailable".into()));
    }
    Ok((
        StatusCode::OK,
        Json(json!({ "status": "ready", "service": "silo" })),
    ))
}

async fn metrics(
    State(state): State<AppState>,
    ClientIp(peer_ip): ClientIp,
    identity: Identity,
) -> Result<impl IntoResponse, ApiError> {
    if !peer_ip.to_canonical().is_loopback() {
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
