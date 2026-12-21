use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::{
    AppState,
    api::{ApiError, keys::MAX_KEY_TTL_SECS},
    auth::{Identity, resolve_requested_scope},
    db::{ssh_keys::StoredScope, tokens},
    token::{ServworksClaims, SiloAccess, SiloAccessExt, TokenAlg, unix_now},
};

const DEFAULT_TOKEN_TTL_SECS: u64 = 30 * 86400;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{jti}", get(get_token).delete(revoke_token))
        .route("/api/v1/tokens/{jti}/rotate", post(rotate_token))
}

async fn list_tokens(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let filter = if identity.admin {
        None
    } else {
        Some(identity.sub.as_str())
    };
    let rows = tokens::list_for_subject(&state.db, filter)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "tokens": rows })))
}

async fn get_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(jti): Path<String>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let rec = tokens::get(&state.db, &jti)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("token not found".into()))?;
    if !identity.admin && rec.subject != identity.sub {
        return Err(ApiError::Forbidden(
            "insufficient permissions to view token".into(),
        ));
    }
    Ok(Json(
        serde_json::to_value(rec).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTokenRequest {
    sub: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    admin: Option<bool>,
    #[serde(default)]
    access: Option<SiloAccess>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
}

async fn create_token(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<CreateTokenRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    identity.require_admin()?;
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("token signing is not configured".into()))?;

    let alg = match req.alg.as_deref() {
        Some(raw) => {
            let parsed = raw
                .parse::<TokenAlg>()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            if parsed == TokenAlg::Hs256 {
                return Err(ApiError::BadRequest(
                    "HS256 is verify-only; use hs512 or mldsa65".into(),
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    let ttl_secs = match req.ttl_seconds {
        Some(0) => {
            return Err(ApiError::BadRequest(
                "ttl_seconds must be greater than zero".into(),
            ));
        }
        Some(t) if t > MAX_KEY_TTL_SECS => {
            return Err(ApiError::BadRequest(format!(
                "ttl_seconds must not exceed {MAX_KEY_TTL_SECS}"
            )));
        }
        Some(t) => t,
        None => DEFAULT_TOKEN_TTL_SECS,
    };

    let wants_admin = req.admin.unwrap_or(false) || req.claims.as_ref().is_some_and(|c| c.admin);
    let mut access = SiloAccess::default();
    if let Some(claims) = req.claims
        && let Some(silo) = claims.silo
    {
        access.merge_or(&silo);
    }
    if let Some(req_access) = req.access {
        access.merge_or(&req_access);
    }
    access
        .validate()
        .map_err(|e| ApiError::BadRequest(format!("invalid access policy: {e}")))?;

    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("api-token")
        .to_owned();
    if name.len() > 128 {
        return Err(ApiError::BadRequest(
            "name must be at most 128 characters".into(),
        ));
    }

    let now = unix_now();
    let stored_scope = StoredScope {
        admin: wants_admin,
        access: access.clone(),
    };
    let (encoded, claims, used_alg) = verifier
        .issue_at(
            req.sub.clone(),
            now,
            Duration::from_secs(ttl_secs),
            wants_admin,
            access.clone(),
            alg,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let exp = i64::try_from(claims.exp)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("expiry overflow: {e}")))?;
    tokens::insert_with_parent_and_scope(
        &state.db,
        &claims.jti,
        &name,
        &req.sub,
        used_alg.as_str(),
        exp,
        identity.jti(),
        Some(&stored_scope),
    )
    .await
    .map_err(ApiError::Internal)?;
    state.metrics.inc_tokens_issued();

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": encoded,
            "jti": claims.jti,
            "name": name,
            "sub": claims.sub,
            "alg": used_alg.as_str(),
            "admin": wants_admin,
            "access": access,
            "expires_at": claims.exp,
        })),
    ))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RotateTokenRequest {
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    admin: Option<bool>,
    #[serde(default)]
    access: Option<SiloAccess>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
}

async fn rotate_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(jti): Path<String>,
    body: Option<Json<RotateTokenRequest>>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("token signing is not configured".into()))?;

    let existing = tokens::get(&state.db, &jti)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("token not found".into()))?;
    if existing.revoked
        || tokens::is_revoked_chain(&state.db, &jti)
            .await
            .map_err(ApiError::Internal)?
    {
        return Err(ApiError::Conflict("token is already revoked".into()));
    }

    let is_self_active = identity.jti() == Some(jti.as_str());
    if !identity.admin {
        if existing.subject != identity.sub {
            return Err(ApiError::Forbidden(
                "insufficient permissions to rotate token".into(),
            ));
        }
        if !is_self_active {
            let Some(ref sc) = existing.scope else {
                return Err(ApiError::Forbidden(
                    "cannot rotate legacy token without stored permissions".into(),
                ));
            };
            if sc.admin || !identity.access.subsumes(false, &sc.access) {
                return Err(ApiError::Forbidden(
                    "cannot rotate token with higher privileges".into(),
                ));
            }
        }
    }

    let base_scope = if let Some(ref sc) = existing.scope {
        sc.clone()
    } else if is_self_active {
        StoredScope {
            admin: identity.admin,
            access: identity.access.clone(),
        }
    } else {
        StoredScope {
            admin: false,
            access: SiloAccess::default(),
        }
    };

    let new_scope = if req.admin.is_some() || req.access.is_some() || req.claims.is_some() {
        let cap_admin = if identity.admin {
            true
        } else {
            base_scope.admin && identity.admin
        };
        let cap_access = if identity.admin {
            &identity.access
        } else {
            &base_scope.access
        };
        resolve_requested_scope(cap_admin, cap_access, req.admin, req.access, req.claims)?
    } else {
        base_scope
    };

    let alg = match req.alg.as_deref() {
        Some(raw) => {
            let parsed = raw
                .parse::<TokenAlg>()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            if parsed == TokenAlg::Hs256 {
                return Err(ApiError::BadRequest(
                    "HS256 is verify-only; use hs512 or mldsa65".into(),
                ));
            }
            Some(parsed)
        }
        None => existing
            .alg
            .parse::<TokenAlg>()
            .ok()
            .filter(|a| *a != TokenAlg::Hs256),
    };

    let now = unix_now();
    let remaining = u64::try_from(existing.expires_at)
        .ok()
        .map(|exp| exp.saturating_sub(now))
        .unwrap_or(0);
    let mut ttl_secs = match req.ttl_seconds {
        Some(0) => {
            return Err(ApiError::BadRequest(
                "ttl_seconds must be greater than zero".into(),
            ));
        }
        Some(t) if t > MAX_KEY_TTL_SECS => {
            return Err(ApiError::BadRequest(format!(
                "ttl_seconds must not exceed {MAX_KEY_TTL_SECS}"
            )));
        }
        Some(t) => t,
        None => {
            if remaining > 0 {
                remaining
            } else if identity.admin {
                DEFAULT_TOKEN_TTL_SECS
            } else {
                return Err(ApiError::Conflict("token is expired".into()));
            }
        }
    };

    if !identity.admin {
        if remaining == 0 {
            return Err(ApiError::Conflict("token is expired".into()));
        }
        ttl_secs = ttl_secs.min(remaining);
        if let Some(claims) = &identity.claims {
            let caller_rem = claims.exp.saturating_sub(now);
            if caller_rem == 0 {
                return Err(ApiError::Unauthorized);
            }
            ttl_secs = ttl_secs.min(caller_rem);
        }
    }

    let (encoded, claims, used_alg) = verifier
        .issue_at(
            existing.subject.clone(),
            now,
            Duration::from_secs(ttl_secs),
            new_scope.admin,
            new_scope.access.clone(),
            alg,
        )
        .map_err(ApiError::Internal)?;

    let exp = i64::try_from(claims.exp)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("expiry overflow: {e}")))?;
    let rotated = tokens::rotate_atomic(
        &state.db,
        &jti,
        &claims.jti,
        &existing.name,
        &existing.subject,
        used_alg.as_str(),
        exp,
        existing.parent_jti.as_deref(),
        Some(&new_scope),
    )
    .await
    .map_err(ApiError::Internal)?;
    if !rotated {
        return Err(ApiError::Conflict("token is already revoked".into()));
    }
    state.metrics.inc_tokens_issued();

    Ok(Json(json!({
        "token": encoded,
        "jti": claims.jti,
        "rotated_from": jti,
        "name": existing.name,
        "sub": claims.sub,
        "alg": used_alg.as_str(),
        "admin": new_scope.admin,
        "expires_at": claims.exp,
    })))
}

async fn revoke_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(jti): Path<String>,
) -> Result<StatusCode, ApiError> {
    identity.require_signed_in()?;
    if !identity.admin {
        let is_self_active = identity.jti() == Some(jti.as_str());
        if !is_self_active {
            let existing = tokens::get(&state.db, &jti)
                .await
                .map_err(ApiError::Internal)?;
            match existing {
                Some(ref rec) if rec.subject == identity.sub => {
                    let Some(ref sc) = rec.scope else {
                        return Err(ApiError::Forbidden(
                            "cannot revoke legacy token without stored permissions".into(),
                        ));
                    };
                    if sc.admin || !identity.access.subsumes(false, &sc.access) {
                        return Err(ApiError::Forbidden(
                            "cannot revoke token with higher privileges".into(),
                        ));
                    }
                }
                _ => {
                    return Err(ApiError::Forbidden(
                        "insufficient permissions to revoke token".into(),
                    ));
                }
            }
        }
    }
    tokens::revoke(&state.db, &jti)
        .await
        .map_err(ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}
