use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    extract::{Query, State},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::Value;

use crate::server::{
    AppState,
    api::{ApiError, CONTROL_PLANE_BODY_LIMIT},
    auth::Identity,
};

const HEAL_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/v1/admin/topology", get(get_topology))
}

pub fn heal_routes() -> Router<AppState> {
    Router::new().route("/api/v1/admin/heal", post(run_heal))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HealRequest {
    #[serde(default)]
    prefix: Option<String>,
}

#[derive(Deserialize, Default)]
struct HealQuery {
    #[serde(default)]
    prefix: Option<String>,
}

async fn run_heal(
    State(state): State<AppState>,
    identity: Identity,
    Query(query): Query<HealQuery>,
    body: Body,
) -> Result<Json<Value>, ApiError> {
    identity.require_admin()?;
    let bytes = tokio::time::timeout(
        HEAL_BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, CONTROL_PLANE_BODY_LIMIT),
    )
    .await
    .map_err(|_| ApiError::RequestTimeout("request body read timed out".into()))?
    .map_err(|err| {
        let inner = err.into_inner();
        if is_length_limit_error(inner.as_ref()) {
            ApiError::PayloadTooLarge("request body too large".into())
        } else {
            ApiError::BadRequest(format!("failed to read request body: {inner}"))
        }
    })?;
    let req: HealRequest = if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        HealRequest::default()
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))?
    };
    let _guard = state
        .heal_lock
        .try_lock()
        .map_err(|_| ApiError::Conflict("storage heal already in progress".into()))?;
    let prefix = req
        .prefix
        .or(query.prefix)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let report = state
        .storage
        .heal(prefix.as_deref())
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(
        serde_json::to_value(report).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}

fn is_length_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(e) = current {
        if e.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        current = e.source();
    }
    false
}

async fn get_topology(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    identity.require_admin()?;
    let topo = state.storage.topology().await;
    Ok(Json(
        serde_json::to_value(topo).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}
