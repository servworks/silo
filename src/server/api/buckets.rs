use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::{AppState, api::ApiError, auth::Identity, db::buckets, token::S3Permission};

pub const RESERVED_BUCKET_NAMES: &[&str] = &["api", "healthz", "readyz", "metrics", "_silo"];

pub fn is_reserved_bucket_name(name: &str) -> bool {
    RESERVED_BUCKET_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/buckets", get(list_buckets))
        .route(
            "/api/v1/buckets/{name}",
            get(get_bucket).patch(update_bucket),
        )
}

async fn list_buckets(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let all = buckets::list(&state.db).await.map_err(ApiError::Internal)?;
    let visible: Vec<_> = all
        .into_iter()
        .filter(|b| {
            identity
                .access
                .has_any_bucket_access(identity.admin, &b.name)
        })
        .collect();
    Ok(Json(json!({ "buckets": visible })))
}

async fn get_bucket(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    if !identity.access.has_any_bucket_access(identity.admin, &name) {
        return Err(ApiError::Forbidden("access denied for bucket".into()));
    }
    let row = buckets::get(&state.db, &name)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("bucket not found".into()))?;
    let used_bytes = state.storage.bucket_usage_bytes(&name).await;
    Ok(Json(json!({
        "name": row.name,
        "owner_sub": row.owner_sub,
        "public_read": row.public_read,
        "quota_bytes": row.quota_bytes,
        "used_bytes": used_bytes,
        "created_at": row.created_at,
    })))
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBucketRequest {
    #[serde(default)]
    public_read: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    quota_bytes: Option<Option<i64>>,
}

async fn update_bucket(
    State(state): State<AppState>,
    identity: Identity,
    Path(name): Path<String>,
    Json(input): Json<UpdateBucketRequest>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    if !identity.allows(&name, None, S3Permission::BucketAdmin) {
        return Err(ApiError::Forbidden(
            "bucket admin permission required".into(),
        ));
    }
    if buckets::get(&state.db, &name)
        .await
        .map_err(ApiError::Internal)?
        .is_none()
    {
        return Err(ApiError::NotFound("bucket not found".into()));
    }
    if let Some(public_read) = input.public_read {
        buckets::set_public_read(&state.db, &name, public_read)
            .await
            .map_err(ApiError::Internal)?;
    }
    if let Some(quota) = input.quota_bytes {
        if let Some(q) = quota
            && q < 0
        {
            return Err(ApiError::BadRequest(
                "quota_bytes must be non-negative".into(),
            ));
        }
        buckets::set_quota(&state.db, &name, quota)
            .await
            .map_err(ApiError::Internal)?;
    }
    let updated = buckets::get(&state.db, &name)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("bucket not found".into()))?;
    Ok(Json(
        serde_json::to_value(updated).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}
