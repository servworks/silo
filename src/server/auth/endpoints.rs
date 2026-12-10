use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_key::{HashAlg, PublicKey as SshPublicKey, SshSig};
use url::{Host, Url};
use uuid::Uuid;

use crate::server::{
    AppState,
    api::{ApiError, keys::mint_ephemeral_s3_credentials},
    auth::{Identity, flows::SSH_LOGIN_NAMESPACE},
    db::{
        ssh_keys::{self, StoredScope},
        tokens,
    },
    token::{SiloAccess, unix_now},
};

const LOGIN_TOKEN_TTL: Duration = Duration::from_secs(30 * 86400);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/whoami", get(whoami))
        .route("/api/v1/auth/cli-login", get(cli_login))
        .route("/api/v1/auth/cli-exchange", post(cli_exchange))
        .route(
            "/api/v1/auth/ssh-keys",
            get(list_ssh_keys).post(add_ssh_key),
        )
        .route("/api/v1/auth/ssh-keys/{id}", delete(delete_ssh_key))
        .route("/api/v1/auth/ssh/challenge", post(ssh_challenge))
        .route("/api/v1/auth/ssh/verify", post(ssh_verify))
        .route("/api/v1/auth/s3-credentials", post(s3_credentials))
}

async fn whoami(identity: Identity) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    Ok(Json(json!({
        "sub": identity.sub,
        "admin": identity.admin,
        "auth_method": identity.auth_method.as_str(),
        "service": "silo",
    })))
}

#[derive(Deserialize)]
struct CliLoginQuery {
    callback: String,
    state: String,
}

fn validate_loopback_callback(raw: &str) -> Result<Url, ApiError> {
    let url = Url::parse(raw).map_err(|_| ApiError::BadRequest("invalid callback URL".into()))?;
    let is_loopback = matches!(url.host(), Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST)
        || matches!(url.host(), Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST);
    if url.scheme() != "http"
        || !is_loopback
        || url.port().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError::BadRequest(
            "callback must be http://127.0.0.1:<port>/... or http://[::1]:<port>/...".into(),
        ));
    }
    Ok(url)
}

fn validate_state_param(state: &str) -> Result<(), ApiError> {
    if !(16..=256).contains(&state.len())
        || !state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(ApiError::BadRequest(
            "state must be 16..=256 URL-safe ASCII characters".into(),
        ));
    }
    Ok(())
}

fn random_b64url(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn cli_login(
    State(state): State<AppState>,
    identity: Identity,
    Query(query): Query<CliLoginQuery>,
) -> Result<Response, ApiError> {
    identity.require_signed_in()?;
    let mut callback = validate_loopback_callback(&query.callback)?;
    validate_state_param(&query.state)?;

    let code = random_b64url(32);
    state.auth_flows.insert_cli_code(
        code.clone(),
        identity.sub,
        identity.admin,
        identity.access,
        query.state.clone(),
    )?;
    callback
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &query.state);
    Ok((StatusCode::FOUND, [(header::LOCATION, callback.as_str())]).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CliExchangeRequest {
    code: String,
    state: String,
}

async fn mint_login_token(
    state: &AppState,
    sub: String,
    admin: bool,
    access: SiloAccess,
    label: &str,
) -> Result<Json<Value>, ApiError> {
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("no token signing key configured")))?;
    let (encoded, claims, alg) = verifier
        .issue(sub.clone(), LOGIN_TOKEN_TTL, admin, access, None)
        .map_err(ApiError::Internal)?;
    let exp = i64::try_from(claims.exp)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("expiry overflow: {e}")))?;
    tokens::insert(&state.db, &claims.jti, label, &sub, alg.as_str(), exp)
        .await
        .map_err(ApiError::Internal)?;
    state.metrics.inc_tokens_issued();
    Ok(Json(json!({
        "token": encoded,
        "jti": claims.jti,
        "sub": sub,
        "alg": alg.as_str(),
        "expires_at": claims.exp,
    })))
}

async fn cli_exchange(
    State(state): State<AppState>,
    Json(input): Json<CliExchangeRequest>,
) -> Result<Json<Value>, ApiError> {
    let entry = state
        .auth_flows
        .consume_cli_code(&input.code, &input.state)?;
    mint_login_token(&state, entry.sub, entry.admin, entry.access, "cli-login").await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddSshKeyRequest {
    name: String,
    public_key: String,
    #[serde(default)]
    access: Option<SiloAccess>,
}

async fn add_ssh_key(
    State(state): State<AppState>,
    identity: Identity,
    Json(input): Json<AddSshKeyRequest>,
) -> Result<Response, ApiError> {
    identity.require_signed_in()?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::BadRequest(
            "name must be 1..=128 characters".into(),
        ));
    }
    let pk = SshPublicKey::from_openssh(input.public_key.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid OpenSSH public key: {e}")))?;
    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    let canonical = pk
        .to_openssh()
        .map_err(|e| ApiError::BadRequest(format!("encoding OpenSSH public key: {e}")))?;

    let scope = match input.access {
        Some(req_access) => {
            if !identity.access.subsumes(identity.admin, &req_access) {
                return Err(ApiError::Forbidden(
                    "requested SSH key permissions exceed caller permissions".into(),
                ));
            }
            StoredScope {
                admin: false,
                access: req_access,
            }
        }
        None => StoredScope {
            admin: identity.admin,
            access: identity.access.clone(),
        },
    };

    if ssh_keys::find_by_fingerprint(&state.db, &fingerprint)
        .await
        .map_err(ApiError::Internal)?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "SSH public key is already registered".into(),
        ));
    }

    let id = Uuid::now_v7().to_string();
    ssh_keys::insert(
        &state.db,
        &id,
        &identity.sub,
        name,
        &fingerprint,
        &canonical,
        &scope,
    )
    .await
    .map_err(ApiError::Internal)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "fingerprint": fingerprint,
            "subject": identity.sub,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ListSshKeysQuery {
    #[serde(default)]
    all: bool,
}

async fn list_ssh_keys(
    State(state): State<AppState>,
    identity: Identity,
    Query(query): Query<ListSshKeysQuery>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let subject_filter = if query.all && identity.admin {
        None
    } else {
        Some(identity.sub.as_str())
    };
    let rows = ssh_keys::list_for_subject(&state.db, subject_filter)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "ssh_keys": rows })))
}

async fn delete_ssh_key(
    State(state): State<AppState>,
    identity: Identity,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    identity.require_signed_in()?;
    let row = ssh_keys::find_by_id(&state.db, &id)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("SSH key not found".into()))?;
    if !identity.admin && row.subject != identity.sub {
        return Err(ApiError::Forbidden(
            "cannot delete another user's SSH key".into(),
        ));
    }
    ssh_keys::delete_by_id(&state.db, &id)
        .await
        .map_err(ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SshChallengeRequest {
    #[serde(default)]
    username: Option<String>,
}

async fn ssh_challenge(
    State(state): State<AppState>,
    body: Option<Json<SshChallengeRequest>>,
) -> Result<Json<Value>, ApiError> {
    let username = body
        .and_then(|Json(req)| req.username)
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty());
    let mut raw = [0u8; 32];
    rand::fill(&mut raw);
    let challenge = hex::encode(raw);
    let challenge_id = Uuid::now_v7().to_string();
    state
        .auth_flows
        .insert_ssh_challenge(challenge_id.clone(), challenge.clone(), username)?;
    Ok(Json(json!({
        "challenge_id": challenge_id,
        "challenge": challenge,
        "namespace": SSH_LOGIN_NAMESPACE,
        "expires_in": 60,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshVerifyRequest {
    challenge_id: String,
    public_key: String,
    signature: String,
}

async fn ssh_verify(
    State(state): State<AppState>,
    Json(input): Json<SshVerifyRequest>,
) -> Result<Json<Value>, ApiError> {
    let entry = state
        .auth_flows
        .consume_ssh_challenge(&input.challenge_id)?;
    let pk =
        SshPublicKey::from_openssh(input.public_key.trim()).map_err(|_| ApiError::Unauthorized)?;
    let sig = SshSig::from_pem(input.signature.as_bytes()).map_err(|_| ApiError::Unauthorized)?;
    pk.verify(SSH_LOGIN_NAMESPACE, entry.challenge.as_bytes(), &sig)
        .map_err(|_| ApiError::Unauthorized)?;

    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    let stored = ssh_keys::find_by_fingerprint(&state.db, &fingerprint)
        .await
        .map_err(ApiError::Internal)?
        .ok_or(ApiError::Unauthorized)?;
    if let Some(expected_user) = entry.username
        && stored.subject != expected_user
    {
        return Err(ApiError::Unauthorized);
    }

    mint_login_token(
        &state,
        stored.subject,
        stored.scope.admin,
        stored.scope.access,
        "ssh-login",
    )
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct S3CredentialsRequest {
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    access: Option<SiloAccess>,
}

async fn s3_credentials(
    State(state): State<AppState>,
    identity: Identity,
    body: Option<Json<S3CredentialsRequest>>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let s3_cfg = state.config.auth.s3.as_ref().ok_or_else(|| {
        ApiError::BadRequest("S3 credentials are not configured on server".into())
    })?;
    let ttl_secs = req
        .ttl_seconds
        .unwrap_or(s3_cfg.sts_default_ttl.as_secs())
        .clamp(60, s3_cfg.sts_max_ttl.as_secs());

    let scope = match req.access {
        Some(requested) => {
            if !identity.access.subsumes(identity.admin, &requested) {
                return Err(ApiError::Forbidden(
                    "requested S3 credential permissions exceed caller permissions".into(),
                ));
            }
            StoredScope {
                admin: false,
                access: requested,
            }
        }
        None => StoredScope {
            admin: identity.admin,
            access: identity.access.clone(),
        },
    };

    let expires_at = unix_now() + ttl_secs;
    let minted = mint_ephemeral_s3_credentials(
        &state,
        &identity.sub,
        scope,
        identity.jti(),
        expires_at as i64,
    )
    .await?;

    Ok(Json(json!({
        "access_key_id": minted.access_key_id,
        "secret_access_key": minted.secret_access_key,
        "session_token": minted.session_token,
        "expires_at": minted.expires_at,
        "region": state.config.region,
    })))
}
