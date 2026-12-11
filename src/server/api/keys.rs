use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_KEY_TTL_SECS: u64 = 10 * 365 * 86400;
const MAX_S3_KEYS_PER_SUBJECT: i64 = 64;
const MAX_EPHEMERAL_S3_KEYS_PER_SUBJECT: i64 = 256;

use crate::server::{
    AppState,
    api::ApiError,
    auth::Identity,
    crypto::{Kek, s3_key_aad},
    db::{
        s3_keys::{self, NewS3Key},
        ssh_keys::StoredScope,
    },
    token::{SiloAccess, SiloAccessExt, unix_now},
};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SealedKeyPayload {
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
}

pub fn seal_key_payload(
    kek: &Kek,
    access_key_id: &str,
    subject: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let payload = SealedKeyPayload {
        secret_access_key: secret_access_key.to_owned(),
        session_token: session_token.map(str::to_owned),
    };
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&payload)?);
    let aad = s3_key_aad(access_key_id, subject);
    kek.seal(&aad, bytes.as_slice())
}

pub fn open_key_payload(
    kek: &Kek,
    access_key_id: &str,
    subject: &str,
    ciphertext: &[u8],
    nonce: &[u8],
) -> anyhow::Result<SealedKeyPayload> {
    let aad = s3_key_aad(access_key_id, subject);
    let plain = kek.open(&aad, ciphertext, nonce)?;
    Ok(serde_json::from_slice(plain.as_slice())?)
}

const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/keys", get(list_keys).post(create_key))
        .route("/api/v1/keys/{access_key_id}", delete(revoke_key))
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MintedS3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expires_at: i64,
}

fn generate_access_key_id(prefix: &str) -> String {
    let mut raw = [0u8; 20];
    rand::fill(&mut raw);
    let mut out = String::with_capacity(prefix.len() + 20);
    out.push_str(prefix);
    for b in raw {
        out.push(BASE32_ALPHABET[(b as usize) % BASE32_ALPHABET.len()] as char);
    }
    out
}

fn generate_secret_key() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 30]);
    rand::fill(&mut *raw);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw))
}

fn generate_session_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 48]);
    rand::fill(&mut *raw);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw))
}

pub async fn mint_ephemeral_s3_credentials(
    state: &AppState,
    subject: &str,
    scope: StoredScope,
    parent_jti: Option<&str>,
    expires_at: i64,
) -> Result<MintedS3Credentials, ApiError> {
    let kek = state
        .s3_kek
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("S3 KEK is not configured on server".into()))?;
    let _ = s3_keys::prune_expired_ephemeral(&state.db).await;
    let active_ephemeral = s3_keys::count_active_ephemeral_for_subject(&state.db, subject)
        .await
        .map_err(ApiError::Internal)?;
    if active_ephemeral >= MAX_EPHEMERAL_S3_KEYS_PER_SUBJECT {
        return Err(ApiError::TooManyRequests);
    }

    let access_key_id = generate_access_key_id("SILT");
    let secret_access_key = generate_secret_key();
    let session_token = generate_session_token();
    let token_hash = Sha256::digest(session_token.as_bytes()).to_vec();

    let (ct, nonce) = seal_key_payload(
        kek,
        &access_key_id,
        subject,
        &secret_access_key,
        Some(&session_token),
    )
    .map_err(ApiError::Internal)?;

    s3_keys::insert(
        &state.db,
        NewS3Key {
            access_key_id: &access_key_id,
            subject,
            name: "sts-session",
            secret_ciphertext: &ct,
            secret_nonce: &nonce,
            kek_version: kek.version(),
            scope: &scope,
            is_ephemeral: true,
            parent_jti,
            session_token_hash: Some(&token_hash),
            expires_at: Some(expires_at),
        },
    )
    .await
    .map_err(ApiError::Internal)?;

    Ok(MintedS3Credentials {
        access_key_id,
        secret_access_key: (*secret_access_key).clone(),
        session_token: (*session_token).clone(),
        expires_at,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKeyRequest {
    name: String,
    #[serde(default)]
    access: Option<SiloAccess>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

async fn create_key(
    State(state): State<AppState>,
    identity: Identity,
    Json(input): Json<CreateKeyRequest>,
) -> Result<Response, ApiError> {
    identity.require_signed_in()?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::BadRequest(
            "key name must be 1..=128 characters".into(),
        ));
    }
    let kek = state
        .s3_kek
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("S3 KEK is not configured on server".into()))?;

    let scope = match input.access {
        Some(requested) => {
            requested
                .validate()
                .map_err(|e| ApiError::BadRequest(format!("invalid access policy: {e}")))?;
            if !identity.access.subsumes(identity.admin, &requested) {
                return Err(ApiError::Forbidden(
                    "requested S3 key permissions exceed caller permissions".into(),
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

    let active_count = s3_keys::count_active_for_subject(&state.db, &identity.sub)
        .await
        .map_err(ApiError::Internal)?;
    if active_count >= MAX_S3_KEYS_PER_SUBJECT {
        return Err(ApiError::Conflict(format!(
            "maximum of {MAX_S3_KEYS_PER_SUBJECT} active S3 keys per subject reached"
        )));
    }

    let now = unix_now();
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
            now.checked_add(ttl)
                .ok_or_else(|| ApiError::BadRequest("ttl_seconds overflow".into()))?,
        ),
        None => None,
    };

    if let Some(claims) = &identity.claims {
        if claims.exp <= now {
            return Err(ApiError::Unauthorized);
        }
        requested_exp = Some(match requested_exp {
            Some(exp) => exp.min(claims.exp),
            None => claims.exp,
        });
    }

    let expires_at = requested_exp
        .map(|exp| {
            i64::try_from(exp).map_err(|_| ApiError::BadRequest("ttl_seconds overflow".into()))
        })
        .transpose()?;

    let access_key_id = generate_access_key_id("SILO");
    let secret_access_key = generate_secret_key();
    let (ct, nonce) =
        seal_key_payload(kek, &access_key_id, &identity.sub, &secret_access_key, None)
            .map_err(ApiError::Internal)?;

    s3_keys::insert(
        &state.db,
        NewS3Key {
            access_key_id: &access_key_id,
            subject: &identity.sub,
            name,
            secret_ciphertext: &ct,
            secret_nonce: &nonce,
            kek_version: kek.version(),
            scope: &scope,
            is_ephemeral: false,
            parent_jti: identity.jti(),
            session_token_hash: None,
            expires_at,
        },
    )
    .await
    .map_err(ApiError::Internal)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "access_key_id": access_key_id,
            "secret_access_key": secret_access_key.as_str(),
            "name": name,
            "subject": identity.sub,
            "expires_at": expires_at,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ListKeysQuery {
    #[serde(default)]
    all: bool,
}

async fn list_keys(
    State(state): State<AppState>,
    identity: Identity,
    Query(query): Query<ListKeysQuery>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let subject_filter = if query.all && identity.admin {
        None
    } else {
        Some(identity.sub.as_str())
    };
    let rows = s3_keys::list_for_subject(&state.db, subject_filter)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "keys": rows })))
}

async fn revoke_key(
    State(state): State<AppState>,
    identity: Identity,
    Path(access_key_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    identity.require_signed_in()?;
    let row = s3_keys::find_by_access_key_id(&state.db, &access_key_id)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("S3 key not found".into()))?;
    if !identity.admin {
        if row.subject != identity.sub {
            return Err(ApiError::NotFound("S3 key not found".into()));
        }
        if row.scope.admin || !identity.access.subsumes(false, &row.scope.access) {
            return Err(ApiError::Forbidden(
                "cannot revoke S3 key with higher privileges".into(),
            ));
        }
    }
    s3_keys::revoke(&state.db, &access_key_id)
        .await
        .map_err(ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}
