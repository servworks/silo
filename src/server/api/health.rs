use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;

use crate::server::{AppState, api::ApiError};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({ "status": "ok", "service": "silo" })),
    )
}

async fn readyz(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    state.db.ping().await.map_err(ApiError::Internal)?;
    Ok((
        StatusCode::OK,
        Json(json!({ "status": "ready", "service": "silo" })),
    ))
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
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
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}
