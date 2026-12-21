use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use oath::{
    flows::{
        MAX_SSH_KEY_RAW_LEN, MAX_SSH_SIG_RAW_LEN, parse_and_validate_ssh_pubkey,
        validate_login_state, verify_ssh_signature,
    },
    token::{REVOCATION_SIGNATURE_HEADER, RevocationWebhookPayload, verify_revocation_webhook},
};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::server::{
    AppState,
    api::{
        ApiError,
        keys::{MAX_KEY_TTL_SECS, mint_ephemeral_s3_credentials},
    },
    auth::{
        AuthMethod, ClientIp, Identity, authenticate_bearer,
        flows::{NewCliCode, SSH_LOGIN_NAMESPACE},
        parse_bearer_header,
        proxy::get_single_header,
        resolve_requested_scope,
    },
    db::{
        ssh_keys::{self, StoredScope},
        tokens,
    },
    token::{ServworksClaims, SiloAccess, SiloAccessExt, unix_now},
};

const LOGIN_TOKEN_TTL: Duration = Duration::from_secs(30 * 86400);
const MAX_CALLBACK_URL_LEN: usize = 2048;
const MAX_SSH_KEYS_PER_SUBJECT: i64 = 64;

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
        .route("/api/v1/internal/revocations", post(receive_revocation))
}

async fn whoami(identity: Identity) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let jti = identity.claims.as_ref().map(|c| c.jti.clone());
    let exp = identity.claims.as_ref().map(|c| c.exp);
    Ok(Json(json!({
        "sub": identity.sub,
        "admin": identity.admin,
        "jti": jti,
        "exp": exp,
        "groups": identity.groups,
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
    if raw.len() > MAX_CALLBACK_URL_LEN {
        return Err(ApiError::BadRequest(
            "callback URL exceeds max length".into(),
        ));
    }
    let url = oath::flows::validate_loopback_callback(raw)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if !matches!(url.port(), Some(p) if p > 0) || url.query().is_some() || url.fragment().is_some()
    {
        return Err(ApiError::BadRequest(
            "callback must be http://127.0.0.1:<port>/... or http://[::1]:<port>/...".into(),
        ));
    }
    Ok(url)
}

async fn cli_login(
    State(state): State<AppState>,
    identity: Identity,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    Query(query): Query<CliLoginQuery>,
) -> Result<Response, ApiError> {
    if headers.get_all("sec-fetch-site").iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("cross-site"))
    }) {
        return Err(ApiError::Forbidden(
            "cross-site cli-login request rejected".into(),
        ));
    }
    identity.require_signed_in()?;
    let mut callback = validate_loopback_callback(&query.callback)?;
    validate_login_state(&query.state).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let max_exp = identity.claims.as_ref().map(|c| c.exp);
    let parent_jti = identity.jti().map(str::to_owned);
    let code = state.auth_flows.mint_cli_code(NewCliCode {
        sub: identity.sub,
        admin: identity.admin,
        access: identity.access,
        state: query.state.clone(),
        max_exp,
        parent_jti,
        client_ip,
    })?;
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
    max_exp: Option<u64>,
    parent_jti: Option<&str>,
) -> Result<Json<Value>, ApiError> {
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("no token signing key configured")))?;
    let now = unix_now();
    let ttl = match max_exp {
        Some(cap_exp) => {
            if cap_exp <= now {
                return Err(ApiError::Unauthorized);
            }
            LOGIN_TOKEN_TTL.min(Duration::from_secs(cap_exp - now))
        }
        None => LOGIN_TOKEN_TTL,
    };
    let stored_scope = StoredScope {
        admin,
        access: access.clone(),
    };
    let (encoded, claims, alg) = verifier
        .issue_at(sub.clone(), now, ttl, admin, access, None)
        .map_err(ApiError::Internal)?;
    let exp = i64::try_from(claims.exp)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("expiry overflow: {e}")))?;
    tokens::insert_with_parent_and_scope(
        &state.db,
        &claims.jti,
        label,
        &sub,
        alg.as_str(),
        exp,
        parent_jti,
        Some(&stored_scope),
    )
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
    if let Some(ref pj) = entry.scope.parent_jti
        && tokens::is_revoked_chain(&state.db, pj)
            .await
            .map_err(ApiError::Internal)?
    {
        return Err(ApiError::Unauthorized);
    }
    mint_login_token(
        &state,
        entry.sub,
        entry.scope.admin,
        entry.scope.access,
        "cli-login",
        entry.scope.max_exp,
        entry.scope.parent_jti.as_deref(),
    )
    .await
}

fn canonical_ssh_pubkey_no_comment(openssh: &str) -> Result<String, ApiError> {
    let mut parts = openssh.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| ApiError::BadRequest("invalid OpenSSH public key".into()))?;
    let key_blob = parts
        .next()
        .ok_or_else(|| ApiError::BadRequest("invalid OpenSSH public key".into()))?;
    match key_type {
        "ssh-ed25519"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ssh-rsa"
        | "sk-ssh-ed25519@openssh.com"
        | "sk-ecdsa-sha2-nistp256@openssh.com" => {}
        other => {
            return Err(ApiError::BadRequest(format!(
                "unsupported SSH key algorithm: {other}"
            )));
        }
    }
    Ok(format!("{key_type} {key_blob}"))
}

fn is_unique_violation(err: &anyhow::Error) -> bool {
    err.downcast_ref::<sqlx::Error>()
        .and_then(|e| e.as_database_error())
        .is_some_and(|d| d.is_unique_violation())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddSshKeyRequest {
    name: String,
    public_key: String,
    #[serde(default)]
    admin: Option<bool>,
    #[serde(default)]
    access: Option<SiloAccess>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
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
    if input.public_key.len() > MAX_SSH_KEY_RAW_LEN {
        return Err(ApiError::BadRequest(
            "SSH public key exceeds 8192 byte limit".into(),
        ));
    }
    let validated = parse_and_validate_ssh_pubkey(&input.public_key)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let canonical = canonical_ssh_pubkey_no_comment(&validated.public_key)?;
    let fingerprint = validated.fingerprint;

    let scope = resolve_requested_scope(
        identity.admin,
        &identity.access,
        input.admin,
        input.access,
        input.claims,
    )?;

    let existing_count = ssh_keys::count_for_subject(&state.db, &identity.sub)
        .await
        .map_err(ApiError::Internal)?;
    if existing_count >= MAX_SSH_KEYS_PER_SUBJECT {
        return Err(ApiError::Conflict(format!(
            "maximum of {MAX_SSH_KEYS_PER_SUBJECT} SSH keys per subject reached"
        )));
    }

    if ssh_keys::find_by_fingerprint(&state.db, &fingerprint)
        .await
        .map_err(ApiError::Internal)?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "SSH public key is already registered".into(),
        ));
    }

    let now_u64 = unix_now();
    let mut requested_exp: Option<u64> = match input.ttl_seconds {
        Some(0) => {
            return Err(ApiError::BadRequest(
                "ttl_seconds must be greater than zero".into(),
            ));
        }
        Some(ttl) if ttl > MAX_KEY_TTL_SECS => {
            return Err(ApiError::BadRequest(format!(
                "ttl_seconds must not exceed {MAX_KEY_TTL_SECS}"
            )));
        }
        Some(ttl) => Some(
            now_u64
                .checked_add(ttl)
                .ok_or_else(|| ApiError::BadRequest("ttl_seconds overflow".into()))?,
        ),
        None => None,
    };

    let parent_jti = if identity.auth_method == AuthMethod::Jwt {
        if let Some(claims) = &identity.claims {
            if claims.exp <= now_u64 {
                return Err(ApiError::Unauthorized);
            }
            requested_exp = Some(match requested_exp {
                Some(e) => e.min(claims.exp),
                None => claims.exp,
            });
        }
        identity.jti()
    } else {
        None
    };

    let expires_at = requested_exp
        .map(|exp| {
            i64::try_from(exp).map_err(|_| ApiError::BadRequest("ttl_seconds overflow".into()))
        })
        .transpose()?;

    let id = Uuid::now_v7().to_string();
    if let Err(err) = ssh_keys::insert(
        &state.db,
        &id,
        &identity.sub,
        name,
        &fingerprint,
        &canonical,
        &scope,
        parent_jti,
        expires_at,
    )
    .await
    {
        if is_unique_violation(&err) {
            return Err(ApiError::Conflict(
                "SSH public key is already registered".into(),
            ));
        }
        return Err(ApiError::Internal(err));
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "fingerprint": fingerprint,
            "subject": identity.sub,
            "expires_at": expires_at,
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
    if !identity.admin {
        if row.subject != identity.sub {
            return Err(ApiError::NotFound("SSH key not found".into()));
        }
        if row.scope.admin || !identity.access.subsumes(false, &row.scope.access) {
            return Err(ApiError::Forbidden(
                "cannot delete SSH key with higher privileges".into(),
            ));
        }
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
    ClientIp(client_ip): ClientIp,
    body: Option<Json<SshChallengeRequest>>,
) -> Result<Json<Value>, ApiError> {
    let raw_username = body.and_then(|Json(req)| req.username);
    let username = match raw_username {
        Some(u) => {
            if u.len() > 256 || u.bytes().any(|b| b.is_ascii_control()) {
                return Err(ApiError::BadRequest(
                    "username must be at most 256 bytes without control characters".into(),
                ));
            }
            let trimmed = u.trim().to_owned();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };
    let (challenge_id, challenge) = state.auth_flows.mint_ssh_challenge(username, client_ip)?;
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
    if input.public_key.len() > MAX_SSH_KEY_RAW_LEN {
        return Err(ApiError::BadRequest(
            "SSH public key exceeds 8192 byte limit".into(),
        ));
    }
    if input.signature.len() > MAX_SSH_SIG_RAW_LEN {
        return Err(ApiError::BadRequest(
            "SSH signature exceeds 16384 byte limit".into(),
        ));
    }
    let entry = state
        .auth_flows
        .consume_ssh_challenge(&input.challenge_id)?;
    let validated =
        parse_and_validate_ssh_pubkey(&input.public_key).map_err(|_| ApiError::Unauthorized)?;
    let provided_canonical = canonical_ssh_pubkey_no_comment(&validated.public_key)
        .map_err(|_| ApiError::Unauthorized)?;
    let stored = ssh_keys::find_by_fingerprint(&state.db, &validated.fingerprint)
        .await
        .map_err(ApiError::Internal)?
        .ok_or(ApiError::Unauthorized)?;
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    if stored.expires_at.is_some_and(|e| e <= now) {
        return Err(ApiError::Unauthorized);
    }
    if let Some(ref pj) = stored.parent_jti
        && tokens::is_revoked_chain(&state.db, pj)
            .await
            .map_err(ApiError::Internal)?
    {
        return Err(ApiError::Unauthorized);
    }
    if let Some(expected_user) = entry.username
        && stored.subject != expected_user
    {
        return Err(ApiError::Unauthorized);
    }

    let stored_canonical =
        canonical_ssh_pubkey_no_comment(&stored.public_key).map_err(|_| ApiError::Unauthorized)?;
    if stored_canonical != provided_canonical {
        return Err(ApiError::Unauthorized);
    }
    let verified_fp = verify_ssh_signature(
        &stored.public_key,
        &entry.namespace,
        &entry.challenge,
        &input.signature,
    )
    .map_err(|_| ApiError::Unauthorized)?;
    if verified_fp != stored.fingerprint {
        return Err(ApiError::Unauthorized);
    }

    let max_exp = stored.expires_at.and_then(|e| u64::try_from(e).ok());
    mint_login_token(
        &state,
        stored.subject,
        stored.scope.admin,
        stored.scope.access,
        "ssh-login",
        max_exp,
        stored.parent_jti.as_deref(),
    )
    .await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct S3CredentialsRequest {
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    admin: Option<bool>,
    #[serde(default)]
    access: Option<SiloAccess>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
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
    if let Some(requested_ttl) = req.ttl_seconds
        && (requested_ttl == 0 || requested_ttl > MAX_KEY_TTL_SECS)
    {
        return Err(ApiError::BadRequest(format!(
            "ttl_seconds must be between 1 and {MAX_KEY_TTL_SECS}"
        )));
    }
    let ttl_secs = req
        .ttl_seconds
        .unwrap_or(s3_cfg.sts_default_ttl.as_secs())
        .clamp(60, s3_cfg.sts_max_ttl.as_secs());

    let scope = resolve_requested_scope(
        identity.admin,
        &identity.access,
        req.admin,
        req.access,
        req.claims,
    )?;

    let now = unix_now();
    let mut expires_at_u64 = now
        .checked_add(ttl_secs)
        .ok_or_else(|| ApiError::BadRequest("ttl_seconds overflow".into()))?;
    if let Some(claims) = &identity.claims {
        if claims.exp <= now {
            return Err(ApiError::Unauthorized);
        }
        expires_at_u64 = expires_at_u64.min(claims.exp);
    }
    let expires_at = i64::try_from(expires_at_u64)
        .map_err(|_| ApiError::BadRequest("ttl_seconds overflow".into()))?;

    let minted =
        mint_ephemeral_s3_credentials(&state, &identity.sub, scope, identity.jti(), expires_at)
            .await?;

    Ok(Json(json!({
        "access_key_id": minted.access_key_id,
        "secret_access_key": minted.secret_access_key,
        "session_token": minted.session_token,
        "expires_at": minted.expires_at,
        "region": state.config.region,
    })))
}

async fn receive_revocation(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let sig_header = get_single_header(
        &headers,
        HeaderName::from_static(REVOCATION_SIGNATURE_HEADER),
    )
    .map_err(|_| ApiError::Unauthorized)?;
    if let Some(sig) = sig_header {
        let secret = state
            .revocation_webhook_secret
            .as_deref()
            .ok_or(ApiError::Unauthorized)?;
        if !verify_revocation_webhook(secret.as_slice(), &body, sig) {
            return Err(ApiError::Unauthorized);
        }
    } else {
        let raw_tok = parse_bearer_header(&headers)
            .ok_or(ApiError::Unauthorized)?
            .map_err(|()| ApiError::Unauthorized)?;
        let identity = authenticate_bearer(&state, raw_tok).await?;
        identity.require_admin()?;
    }

    let payload: RevocationWebhookPayload = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid revocation payload: {e}")))?;
    let jti = payload.jti.trim();
    if jti.is_empty() || jti.len() > 256 || jti.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest(
            "revocation jti must be 1..=256 non-control bytes".into(),
        ));
    }
    if !payload.revoked {
        return Ok(Json(json!({ "status": "ignored", "jti": jti })));
    }
    tokens::revoke_with_metadata(
        &state.db,
        jti,
        payload.subject.as_deref(),
        payload.expires_at,
    )
    .await
    .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "status": "revoked", "jti": jti })))
}
