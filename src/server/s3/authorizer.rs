use std::{collections::HashSet, sync::Arc};

use rustfs_gateway::{
    Authorizer, AuthzAuditEvent, AuthzAuditSink, AuthzRequest, BoxFuture, CredentialLookup,
    CredentialProvider, Credentials, Decision, ErrorCode, HandlerError, HeaderTokenClaim,
    HeaderTokenRefused, HeaderTokenVerifier, Identity, InputAuthzRequest, InputDecisions,
    PolicyError, PolicySnapshot, PolicySource, ProviderError, RequestContext, RequestNow,
    SessionBinding,
};

use crate::server::{
    Metrics,
    api::{buckets::is_reserved_bucket_name, keys::open_key_payload},
    crypto::Kek,
    db::{
        DbPool, buckets, s3_keys,
        ssh_keys::StoredScope,
        tokens::{self, JtiStatus},
    },
    token::{S3Permission, SiloAccessExt, unix_now},
};

pub const SILO_JWT_INTERNAL_HEADER: &str = "x-silo-jwt";
pub const JWT_PRINCIPAL_PREFIX: &str = "jwt:";

pub fn silo_header_token_claim() -> HeaderTokenClaim {
    HeaderTokenClaim::new(SILO_JWT_INTERNAL_HEADER).expect("valid static header token name")
}

/// Verified PQ JWS identity injected by Silo's outer Axum bridge into request extensions.
#[derive(Clone)]
pub struct SiloJwtEstablished {
    identity: Identity,
    pub sub: String,
    pub scope: StoredScope,
    expires_at_unix_seconds: i64,
}

impl SiloJwtEstablished {
    pub fn establish(
        extensions: &mut http::Extensions,
        sub: String,
        admin: bool,
        access: crate::server::token::SiloAccess,
        expires_at_unix_seconds: i64,
    ) -> anyhow::Result<()> {
        extensions.remove::<Self>();
        if sub.is_empty() {
            anyhow::bail!("empty JWT subject");
        }
        let identity = Identity::new(&format!("{JWT_PRINCIPAL_PREFIX}{sub}"))
            .map_err(|_| anyhow::anyhow!("invalid JWT identity"))?;
        extensions.insert(Self {
            identity,
            sub,
            scope: StoredScope { admin, access },
            expires_at_unix_seconds,
        });
        Ok(())
    }
}

pub struct SiloHeaderTokenVerifier;

impl HeaderTokenVerifier for SiloHeaderTokenVerifier {
    type Established = SiloJwtEstablished;

    fn identity(
        &self,
        established: &SiloJwtEstablished,
        now: RequestNow,
    ) -> Result<Identity, HeaderTokenRefused> {
        if now.unix_seconds() >= established.expires_at_unix_seconds {
            return Err(HeaderTokenRefused);
        }
        Ok(established.identity.clone())
    }
}

pub async fn is_key_active(db: &DbPool, record: &s3_keys::S3KeyRecord) -> anyhow::Result<bool> {
    if record.revoked {
        return Ok(false);
    }
    if let Some(exp) = record.expires_at
        && i64::try_from(unix_now()).unwrap_or(i64::MAX) >= exp
    {
        return Ok(false);
    }
    if let Some(parent_jti) = &record.parent_jti
        && tokens::check_jti(db, parent_jti).await? == JtiStatus::Revoked
    {
        return Ok(false);
    }
    Ok(true)
}

pub struct SiloCredentialProvider {
    db: DbPool,
    kek: Option<Kek>,
}

impl SiloCredentialProvider {
    pub fn new(db: DbPool, kek: Option<Kek>) -> Self {
        Self { db, kek }
    }
}

impl CredentialProvider for SiloCredentialProvider {
    fn lookup<'a>(
        &'a self,
        access_key_id: &'a str,
    ) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        Box::pin(async move {
            let record = match s3_keys::find_by_access_key_id(&self.db, access_key_id).await {
                Ok(Some(rec)) => rec,
                Ok(None) => return Ok(CredentialLookup::NotFound),
                Err(err) => {
                    tracing::error!(error = %err, "S3 credential lookup failed");
                    return Err(ProviderError::Unavailable);
                }
            };

            let Some(kek) = &self.kek else {
                return Err(ProviderError::Unavailable);
            };
            if record.kek_version != kek.version() {
                tracing::error!(
                    access_key_id,
                    record_kek_version = record.kek_version,
                    configured_kek_version = kek.version(),
                    "S3 key KEK version mismatch"
                );
                return Err(ProviderError::Unavailable);
            }
            let payload = match open_key_payload(
                kek,
                &record.access_key_id,
                &record.subject,
                &record.secret_ciphertext,
                &record.secret_nonce,
            ) {
                Ok(p) => p,
                Err(err) => {
                    tracing::error!(error = %err, access_key_id, "failed to decrypt S3 secret");
                    return Err(ProviderError::Unavailable);
                }
            };

            let active = match is_key_active(&self.db, &record).await {
                Ok(v) => v,
                Err(err) => {
                    tracing::error!(error = %err, "failed to evaluate S3 key status");
                    return Err(ProviderError::Unavailable);
                }
            };

            let mut creds =
                Credentials::new(&record.access_key_id, payload.secret_access_key.as_bytes())
                    .map_err(|_| ProviderError::Unavailable)?;

            if record.is_ephemeral {
                let exp = record.expires_at.ok_or(ProviderError::Unavailable)?;
                let session_token = payload
                    .session_token
                    .as_deref()
                    .ok_or(ProviderError::Unavailable)?;
                let binding =
                    SessionBinding::new("silo", exp).map_err(|_| ProviderError::Unavailable)?;
                creds = creds
                    .with_session(session_token, binding)
                    .map_err(|_| ProviderError::Unavailable)?;
            }

            if !active {
                creds = creds.disable();
            }

            Ok(CredentialLookup::Found(creds))
        })
    }
}

#[derive(Debug, Clone)]
pub struct SiloPolicy {
    pub principal_sub: Option<String>,
    pub scope: Option<StoredScope>,
    pub public_read_buckets: HashSet<String>,
}

pub struct SiloPolicySource {
    db: DbPool,
}

impl SiloPolicySource {
    pub fn new(db: DbPool) -> Self {
        Self { db }
    }
}

impl PolicySource for SiloPolicySource {
    fn snapshot<'a>(
        &'a self,
        identity: Option<&'a Identity>,
    ) -> BoxFuture<'a, Result<PolicySnapshot, PolicyError>> {
        let access_key = identity.map(|id| id.access_key_id().to_owned());
        Box::pin(async move {
            let public_read_buckets: HashSet<String> = buckets::list_public_read(&self.db)
                .await
                .map_err(|_| PolicyError::unavailable())?
                .into_iter()
                .collect();

            let (principal_sub, scope) = match access_key {
                None => (None, None),
                Some(ref ak) if ak.starts_with(JWT_PRINCIPAL_PREFIX) => {
                    (Some(ak[JWT_PRINCIPAL_PREFIX.len()..].to_owned()), None)
                }
                Some(ak) => {
                    let rec = s3_keys::find_by_access_key_id(&self.db, &ak)
                        .await
                        .map_err(|_| PolicyError::unavailable())?;
                    match rec {
                        Some(r) => {
                            let active = is_key_active(&self.db, &r)
                                .await
                                .map_err(|_| PolicyError::unavailable())?;
                            if active {
                                (Some(r.subject), Some(r.scope))
                            } else {
                                (None, None)
                            }
                        }
                        None => (None, None),
                    }
                }
            };

            Ok(PolicySnapshot::of(Arc::new(SiloPolicy {
                principal_sub,
                scope,
                public_read_buckets,
            })))
        })
    }
}

fn validate_presign_expires(raw_query: Option<&str>, max_ttl_secs: u64) -> bool {
    let Some(raw_q) = raw_query else {
        return false;
    };
    let mut found_expires = false;
    for (k, v) in url::form_urlencoded::parse(raw_q.as_bytes()) {
        if k.eq_ignore_ascii_case("X-Amz-Expires") {
            if found_expires {
                return false;
            }
            let Ok(secs) = v.parse::<u64>() else {
                return false;
            };
            if secs == 0 || secs > max_ttl_secs {
                return false;
            }
            found_expires = true;
        }
    }
    found_expires
}

fn is_public_read_action(action: &str) -> bool {
    matches!(
        action,
        "s3:GetObject" | "s3:GetObjectVersion" | "s3:ListBucket" | "s3:GetBucketLocation"
    )
}

pub struct SiloAuthorizer {
    allow_reserved_bucket_names: bool,
    presign_max_ttl_secs: u64,
}

impl SiloAuthorizer {
    pub fn new(allow_reserved_bucket_names: bool, presign_max_ttl_secs: u64) -> Self {
        Self {
            allow_reserved_bucket_names,
            presign_max_ttl_secs,
        }
    }

    fn resolve_scope<'a>(
        context: &'a RequestContext<'a>,
        request: &'a AuthzRequest<'a>,
        policy: &'a SiloPolicy,
    ) -> Option<&'a StoredScope> {
        if let Some(principal) = request.identity
            && principal.access_key_id().starts_with(JWT_PRINCIPAL_PREFIX)
        {
            return context
                .server_extensions()
                .get::<SiloJwtEstablished>()
                .map(|jwt| &jwt.scope);
        }
        policy.scope.as_ref()
    }

    fn decide_single(&self, context: &RequestContext<'_>, request: &AuthzRequest<'_>) -> Decision {
        let Some(policy) = context.policy().get::<SiloPolicy>() else {
            return Decision::Indeterminate;
        };

        if context.auth_scheme().is_presigned()
            && !validate_presign_expires(context.raw_query(), self.presign_max_ttl_secs)
        {
            return Decision::Deny;
        }

        if request.is_anonymous() {
            let Some(bucket) = request.bucket.map(|b| b.as_str()) else {
                return Decision::Deny;
            };
            if policy.public_read_buckets.contains(bucket) && is_public_read_action(request.action)
            {
                return Decision::Allow;
            }
            return Decision::Deny;
        }

        let Some(scope) = Self::resolve_scope(context, request, policy) else {
            return Decision::Deny;
        };

        if request.action == "s3:ListAllMyBuckets" || request.operation == "ListBuckets" {
            return Decision::Allow;
        }

        let Some(bucket) = request.bucket.map(|b| b.as_str()) else {
            return if scope.admin {
                Decision::Allow
            } else {
                Decision::Deny
            };
        };
        let key = request.key.map(|k| k.as_str());

        let required = match map_s3_action(request.action, request.operation) {
            Some(p) => p,
            None => return Decision::Deny,
        };

        let allowed = if required == S3Permission::Delete
            && key.is_none()
            && request.operation == "DeleteObjects"
        {
            scope.access.allows_s3(scope.admin, bucket, None, required)
                || scope
                    .access
                    .has_prefix_grant_in_bucket(bucket, |p| p.delete)
        } else {
            scope.access.allows_s3(scope.admin, bucket, key, required)
        };

        if allowed
            || (policy.public_read_buckets.contains(bucket)
                && is_public_read_action(request.action))
        {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
}

fn map_s3_action(action: &str, operation: &str) -> Option<S3Permission> {
    match action {
        "s3:GetObject"
        | "s3:GetObjectVersion"
        | "s3:GetObjectTagging"
        | "s3:GetObjectVersionTagging"
        | "s3:GetObjectAttributes"
        | "s3:GetObjectVersionAttributes"
        | "s3:GetObjectAcl"
        | "s3:ListBucket"
        | "s3:ListBucketVersions"
        | "s3:ListBucketMultipartUploads"
        | "s3:ListMultipartUploadParts"
        | "s3:GetBucketLocation" => Some(S3Permission::Read),

        "s3:PutObject"
        | "s3:PutObjectTagging"
        | "s3:PutObjectVersionTagging"
        | "s3:AbortMultipartUpload" => Some(S3Permission::Write),

        "s3:DeleteObject"
        | "s3:DeleteObjectVersion"
        | "s3:DeleteObjectTagging"
        | "s3:DeleteObjectVersionTagging" => Some(S3Permission::Delete),

        "s3:CreateBucket" => Some(S3Permission::CreateBucket),

        "s3:DeleteBucket"
        | "s3:PutBucketVersioning"
        | "s3:GetBucketVersioning"
        | "s3:PutLifecycleConfiguration"
        | "s3:GetLifecycleConfiguration"
        | "s3:PutBucketTagging"
        | "s3:GetBucketTagging"
        | "s3:PutBucketCORS"
        | "s3:GetBucketCORS"
        | "s3:PutBucketPolicy"
        | "s3:GetBucketPolicy"
        | "s3:DeleteBucketPolicy"
        | "s3:GetBucketPolicyStatus"
        | "s3:PutEncryptionConfiguration"
        | "s3:GetEncryptionConfiguration"
        | "s3:PutBucketAcl"
        | "s3:GetBucketAcl"
        | "s3:PutBucketPublicAccessBlock"
        | "s3:GetBucketPublicAccessBlock"
        | "s3:PutObjectAcl" => Some(S3Permission::BucketAdmin),

        _ => match operation {
            "HeadBucket"
            | "HeadObject"
            | "GetObject"
            | "ListObjects"
            | "ListObjectsV2"
            | "ListObjectVersions"
            | "ListParts"
            | "ListMultipartUploads" => Some(S3Permission::Read),
            "PutObject"
            | "CopyObject"
            | "CreateMultipartUpload"
            | "UploadPart"
            | "UploadPartCopy"
            | "CompleteMultipartUpload"
            | "AbortMultipartUpload"
            | "PostObject" => Some(S3Permission::Write),
            "DeleteObject" | "DeleteObjects" => Some(S3Permission::Delete),
            "CreateBucket" => Some(S3Permission::CreateBucket),
            "DeleteBucket" => Some(S3Permission::BucketAdmin),
            _ => None,
        },
    }
}

impl Authorizer for SiloAuthorizer {
    fn authorize_route<'a>(
        &'a self,
        context: &'a RequestContext<'a>,
        request: &'a AuthzRequest<'a>,
    ) -> BoxFuture<'a, Decision> {
        let decision = self.decide_single(context, request);
        Box::pin(async move { decision })
    }

    fn authorize_route_result<'a>(
        &'a self,
        context: &'a RequestContext<'a>,
        request: &'a AuthzRequest<'a>,
    ) -> BoxFuture<'a, Result<Decision, HandlerError>> {
        if !self.allow_reserved_bucket_names
            && request.operation == "CreateBucket"
            && let Some(bucket) = request.bucket
            && is_reserved_bucket_name(bucket.as_str())
        {
            return Box::pin(async move {
                Err(HandlerError::new(
                    ErrorCode::INVALID_BUCKET_NAME,
                    "bucket name is reserved for silo control plane",
                ))
            });
        }
        let decision = self.decide_single(context, request);
        Box::pin(async move { Ok(decision) })
    }

    fn authorize_input<'a>(
        &'a self,
        context: &'a RequestContext<'a>,
        request: &'a InputAuthzRequest<'a>,
    ) -> BoxFuture<'a, InputDecisions> {
        let stage = self.decide_single(context, request.route());
        let decisions = request.decide_all(stage, |resource| self.decide_single(context, resource));
        Box::pin(async move { decisions })
    }
}

pub struct SiloAuthzAudit {
    metrics: Arc<Metrics>,
}

impl SiloAuthzAudit {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self { metrics }
    }
}

impl AuthzAuditSink for SiloAuthzAudit {
    fn on_decision(&self, event: &AuthzAuditEvent<'_>) {
        self.metrics.inc_s3_requests();
        if event.decision != Decision::Allow {
            self.metrics.inc_s3_authz_denied();
            tracing::warn!(
                request_id = %event.request_id,
                principal = event.identity.map_or("anonymous", Identity::access_key_id),
                operation = event.operation,
                decision = event.decision.as_str(),
                "S3 authorization denied"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presign_expires_decodes_percent_encoding_and_fails_closed() {
        assert!(!validate_presign_expires(None, 300));
        assert!(!validate_presign_expires(Some(""), 300));
        assert!(!validate_presign_expires(Some("X-Amz-Expires=0"), 300));
        assert!(!validate_presign_expires(Some("X-Amz-Expires=301"), 300));
        assert!(!validate_presign_expires(Some("%58-Amz-Expires=301"), 300));
        assert!(!validate_presign_expires(
            Some("X-Amz-Expires=60&%58-Amz-Expires=60"),
            300
        ));
        assert!(validate_presign_expires(Some("X-Amz-Expires=300"), 300));
        assert!(validate_presign_expires(Some("%58-Amz-Expires=60"), 300));
    }
}
