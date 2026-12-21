use axum::{
    Json, Router,
    extract::{Query, State},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::Value;

use crate::server::{AppState, api::ApiError, auth::Identity};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/admin/heal", post(run_heal))
        .route("/api/v1/admin/topology", get(get_topology))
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
    body: Option<Json<HealRequest>>,
) -> Result<Json<Value>, ApiError> {
    identity.require_admin()?;
    let prefix = body
        .and_then(|Json(b)| b.prefix)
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
