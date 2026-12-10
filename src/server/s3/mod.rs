pub mod authorizer;

use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{
    body::Body as AxumBody,
    extract::{Request as AxumRequest, State},
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use rustfs_gateway::{
    BoxFuture, ErrorCode, HandlerError, HandlerResult, Next, OpLayer, RegionSet, Req, S3Service,
    ServiceBuilder, SigV4Authenticator, VirtualHostStyle,
    dto::{
        CompleteMultipartUpload, CopyObject, CreateBucket, DeleteBucket, ListBuckets, PutObject,
    },
    sig::SecurityFloor,
};
use tower::ServiceExt;

use crate::server::{
    AppState,
    auth::{authenticate_bearer, parse_bearer_header},
    db::{buckets, s3_keys, ssh_keys::StoredScope},
    s3::authorizer::{
        SILO_JWT_INTERNAL_HEADER, SiloAuthorizer, SiloAuthzAudit, SiloCredentialProvider,
        SiloHeaderTokenVerifier, SiloJwtEstablished, SiloPolicySource, silo_header_token_claim,
    },
    storage::StorageBackend,
};

pub fn build_s3_service(
    config: &crate::server::config::Config,
    db: crate::server::db::DbPool,
    kek: Option<crate::server::crypto::Kek>,
    metrics: Arc<crate::server::Metrics>,
    storage: &StorageBackend,
) -> Result<S3Service> {
    let regions = RegionSet::new([config.region.as_str()])
        .map_err(|e| anyhow::anyhow!("invalid S3 region {:?}: {e}", config.region))?;
    let cred_provider = Arc::new(SiloCredentialProvider::new(db.clone(), kek));
    let authenticator = SigV4Authenticator::new(cred_provider, regions);

    let presign_max_ttl_secs = config
        .auth
        .s3
        .as_ref()
        .map_or(7 * 86400, |s| s.presign_max_ttl.as_secs());
    let allow_reserved = config.control_listen.is_some();

    let floor =
        SecurityFloor::new().delegate_anonymous_to_authorizer_after_listing_in_the_posture_report();

    let mut builder = ServiceBuilder::new()
        .security_floor(floor)
        .authenticator(authenticator)
        .host_verified_header_token(silo_header_token_claim(), SiloHeaderTokenVerifier)
        .policy_source(SiloPolicySource::new(db.clone()))
        .authorizer(SiloAuthorizer::new(allow_reserved, presign_max_ttl_secs))
        .authz_audit(SiloAuthzAudit::new(metrics));

    if let Some(domain) = &config.s3_domain {
        let vhost = VirtualHostStyle::new([domain.as_str()])
            .map_err(|e| anyhow::anyhow!("invalid s3-domain {domain:?}: {e:?}"))?;
        builder = builder.host_resolver(vhost);
    }

    builder = storage.register_handlers(builder);
    builder = builder
        .op_layer::<ListBuckets, _>(ListBucketsFilterLayer { db: db.clone() })
        .op_layer::<CreateBucket, _>(CreateBucketSyncLayer { db: db.clone() })
        .op_layer::<DeleteBucket, _>(DeleteBucketSyncLayer { db: db.clone() })
        .op_layer::<PutObject, _>(QuotaLayer {
            db: db.clone(),
            storage: storage.clone(),
        })
        .op_layer::<CopyObject, _>(QuotaLayer {
            db: db.clone(),
            storage: storage.clone(),
        })
        .op_layer::<CompleteMultipartUpload, _>(QuotaLayer {
            db,
            storage: storage.clone(),
        });

    builder
        .build()
        .map_err(|e| anyhow::anyhow!("assembling rustfs-gateway S3Service: {e}"))
        .context("building S3Service")
}

struct ListBucketsFilterLayer {
    db: crate::server::db::DbPool,
}

impl OpLayer<ListBuckets> for ListBucketsFilterLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<ListBuckets>,
        next: Next<'a, ListBuckets>,
    ) -> BoxFuture<'a, HandlerResult<ListBuckets>> {
        let jwt_scope = request
            .context()
            .transport_extensions()
            .get::<SiloJwtEstablished>()
            .map(|e| e.scope.clone());
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let scope: Option<StoredScope> = if let Some(s) = jwt_scope {
                Some(s)
            } else if let Some(ak) = access_key {
                s3_keys::find_by_access_key_id(&self.db, &ak)
                    .await
                    .ok()
                    .flatten()
                    .filter(|r| !r.revoked)
                    .map(|r| r.scope)
            } else {
                None
            };

            let mut resp = next.run(request).await?;
            if let Some(output) = resp.output_mut() {
                if let Some(s) = scope {
                    if !s.admin {
                        output
                            .buckets
                            .retain(|b| s.access.has_any_bucket_access(false, b.name.as_str()));
                    }
                } else {
                    output.buckets.clear();
                }
            }
            Ok(resp)
        })
    }
}

struct CreateBucketSyncLayer {
    db: crate::server::db::DbPool,
}

impl OpLayer<CreateBucket> for CreateBucketSyncLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<CreateBucket>,
        next: Next<'a, CreateBucket>,
    ) -> BoxFuture<'a, HandlerResult<CreateBucket>> {
        let bucket_name = request.input().bucket.as_str().to_owned();
        let jwt_sub = request
            .context()
            .transport_extensions()
            .get::<SiloJwtEstablished>()
            .map(|e| e.sub.clone());
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let resp = next.run(request).await?;
            let owner = if let Some(sub) = jwt_sub {
                sub
            } else if let Some(ak) = access_key {
                s3_keys::find_by_access_key_id(&self.db, &ak)
                    .await
                    .ok()
                    .flatten()
                    .map_or(ak, |r| r.subject)
            } else {
                "unknown".to_owned()
            };
            let _ = buckets::upsert(&self.db, &bucket_name, &owner).await;
            Ok(resp)
        })
    }
}

struct DeleteBucketSyncLayer {
    db: crate::server::db::DbPool,
}

impl OpLayer<DeleteBucket> for DeleteBucketSyncLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<DeleteBucket>,
        next: Next<'a, DeleteBucket>,
    ) -> BoxFuture<'a, HandlerResult<DeleteBucket>> {
        let bucket_name = request.input().bucket.as_str().to_owned();
        Box::pin(async move {
            let resp = next.run(request).await?;
            let _ = buckets::delete(&self.db, &bucket_name).await;
            Ok(resp)
        })
    }
}

struct QuotaLayer {
    db: crate::server::db::DbPool,
    storage: StorageBackend,
}

impl QuotaLayer {
    async fn enforce(&self, bucket: &str, key: &str, incoming: u64) -> Result<(), HandlerError> {
        let rec = match buckets::get(&self.db, bucket).await {
            Ok(Some(r)) => r,
            _ => return Ok(()),
        };
        let Some(quota) = rec.quota_bytes.and_then(|q| u64::try_from(q).ok()) else {
            return Ok(());
        };
        let used = self.storage.bucket_usage_bytes(bucket).await;
        let existing = self
            .storage
            .object_size_bytes(bucket, key)
            .await
            .unwrap_or(0);
        let projected = used.saturating_sub(existing).saturating_add(incoming);
        if projected > quota {
            return Err(HandlerError::new(
                ErrorCode::ENTITY_TOO_LARGE,
                format!("bucket {bucket} quota exceeded ({projected} > {quota} bytes)"),
            ));
        }
        Ok(())
    }
}

impl OpLayer<PutObject> for QuotaLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<PutObject>,
        next: Next<'a, PutObject>,
    ) -> BoxFuture<'a, HandlerResult<PutObject>> {
        let bucket = request.input().bucket.as_str().to_owned();
        let key = request.input().key.as_str().to_owned();
        let incoming = u64::try_from(request.input().content_length)
            .ok()
            .filter(|&n| n > 0)
            .or_else(|| {
                request
                    .input()
                    .body
                    .as_ref()
                    .and_then(|b| b.remaining_length().get())
            })
            .unwrap_or(0);
        Box::pin(async move {
            self.enforce(&bucket, &key, incoming).await?;
            next.run(request).await
        })
    }
}

impl OpLayer<CopyObject> for QuotaLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<CopyObject>,
        next: Next<'a, CopyObject>,
    ) -> BoxFuture<'a, HandlerResult<CopyObject>> {
        let bucket = request.input().bucket.as_str().to_owned();
        let key = request.input().key.as_str().to_owned();
        let source = request
            .resources()
            .source()
            .resolve(request.read_proof())
            .and_then(|s| Some((s.bucket()?.as_str().to_owned(), s.key().as_str().to_owned())));
        Box::pin(async move {
            let incoming = match source {
                Some((sb, sk)) => self.storage.object_size_bytes(&sb, &sk).await.unwrap_or(0),
                None => 0,
            };
            self.enforce(&bucket, &key, incoming).await?;
            next.run(request).await
        })
    }
}

impl OpLayer<CompleteMultipartUpload> for QuotaLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<CompleteMultipartUpload>,
        next: Next<'a, CompleteMultipartUpload>,
    ) -> BoxFuture<'a, HandlerResult<CompleteMultipartUpload>> {
        let bucket_name = request.input().bucket.clone();
        let key_name = request.input().key.clone();
        let upload_claim = request.input().upload_id.clone();
        let part_numbers: Vec<i32> = request
            .input()
            .multipart_upload
            .parts
            .iter()
            .map(|p| p.part_number)
            .collect();
        Box::pin(async move {
            let incoming = self
                .storage
                .multipart_parts_size_bytes(&bucket_name, &key_name, &upload_claim, &part_numbers)
                .await;
            self.enforce(bucket_name.as_str(), key_name.as_str(), incoming)
                .await?;
            next.run(request).await
        })
    }
}

/// Bridges an incoming Axum request to `rustfs_gateway::S3Service`, enforcing strict Bearer PQ JWS
/// verification before forwarding into the gateway pipeline.
pub async fn handle_s3_request(State(state): State<AppState>, mut req: AxumRequest) -> Response {
    let internal_hdr = HeaderName::from_static(SILO_JWT_INTERNAL_HEADER);
    // Strip any client-supplied internal JWT marker before inspecting Authorization.
    req.headers_mut().remove(&internal_hdr);
    req.extensions_mut().remove::<SiloJwtEstablished>();

    if let Some(auth_val) = req.headers().get(http::header::AUTHORIZATION) {
        let is_bearer = auth_val
            .to_str()
            .ok()
            .and_then(|s| s.split_whitespace().next())
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"));
        if is_bearer {
            let token = match parse_bearer_header(req.headers()) {
                Some(Ok(t)) => t.to_owned(),
                _ => return StatusCode::UNAUTHORIZED.into_response(),
            };
            let identity = match authenticate_bearer(&state, &token).await {
                Ok(id) => id,
                Err(err) => return err.into_response(),
            };
            let exp = identity.claims.as_ref().map_or(i64::MAX, |c| c.exp as i64);
            if SiloJwtEstablished::establish(
                req.extensions_mut(),
                identity.sub,
                identity.admin,
                identity.access,
                exp,
            )
            .is_err()
            {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            req.headers_mut().remove(http::header::AUTHORIZATION);
            req.headers_mut()
                .insert(internal_hdr, HeaderValue::from_static("1"));
        }
    }

    let service = state.s3_service.clone();
    match service.oneshot(req).await {
        Ok(resp) => {
            let (parts, body) = resp.into_parts();
            let axum_body = AxumBody::new(body.map_err(|e| std::io::Error::other(e.to_string())));
            Response::from_parts(parts, axum_body)
        }
        Err(never) => match never {},
    }
}
