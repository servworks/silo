pub mod authorizer;

use std::{
    collections::HashMap,
    fmt,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
};

use anyhow::{Context, Result};
use axum::{
    body::Body as AxumBody,
    extract::{Request as AxumRequest, State},
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use rustfs_gateway::{
    BoxFuture, BucketName, ByteStream, ErrorCode, HandlerError, HandlerResult, Next, ObjectKey,
    OpLayer, RegionSet, Req, Resp, S3Service, ServiceBuilder, SigV4Authenticator, UploadIdClaim,
    VirtualHostStyle,
    dto::{
        CommonPrefix, CompleteMultipartUpload, CopyObject, CreateBucket, DeleteBucket,
        DeleteBucketInput, DeleteMarkerEntry, GetObject, ListBuckets, ListMultipartUploads,
        ListMultipartUploadsOutput, ListObjectVersions, ListObjectVersionsOutput, ListObjects,
        ListObjectsOutput, ListObjectsV2, ListObjectsV2Output, MultipartUpload, Object,
        ObjectVersion, PutObject, UploadPart, UploadPartCopy,
    },
    resolve_copy_range, resolve_upload_async,
    sig::SecurityFloor,
};
use rustfs_gateway_stream::{PayloadCaps, PayloadRead, PayloadStream, StreamError};
use rustfs_gateway_types::RecordedUpload;
use tower::ServiceExt;

use crate::server::{
    AppState,
    auth::{
        authenticate_bearer, parse_bearer_header,
        proxy::{SingleHeaderError, get_single_header},
    },
    db::{DbPool, buckets, s3_keys, ssh_keys::StoredScope},
    s3::authorizer::{
        JWT_PRINCIPAL_PREFIX, SILO_JWT_INTERNAL_HEADER, SiloAuthorizer, SiloAuthzAudit,
        SiloCredentialProvider, SiloHeaderTokenVerifier, SiloJwtEstablished, SiloPolicySource,
        is_key_active, silo_header_token_claim,
    },
    storage::StorageBackend,
    token::{BucketPermissionsExt, S3Permission, SiloAccessExt},
};

const ACTIVE_CONTENT_TYPES: &[&str] = &[
    "text/html",
    "application/xhtml",
    "image/svg",
    "text/xml",
    "application/xml",
    "text/javascript",
    "application/javascript",
];

const BUCKET_LOCK_STRIPES: usize = 64;
const MAX_FILTERED_LIST_PAGES: usize = 500;
const INTERNAL_LIST_BATCH: i32 = 1000;
const FILTERED_V2_CURSOR_PREFIX: &str = "silo-v2:";

#[derive(Clone)]
struct BucketLocks {
    stripes: Arc<[tokio::sync::Mutex<()>; BUCKET_LOCK_STRIPES]>,
}

impl BucketLocks {
    fn new() -> Self {
        Self {
            stripes: Arc::new(std::array::from_fn(|_| tokio::sync::Mutex::new(()))),
        }
    }

    fn lock_for(&self, bucket: &str) -> &tokio::sync::Mutex<()> {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in bucket.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        &self.stripes[(hash as usize) % BUCKET_LOCK_STRIPES]
    }
}

#[derive(Clone)]
struct IsGetObject(Arc<AtomicBool>);

struct GetObjectHardeningLayer;

impl OpLayer<GetObject> for GetObjectHardeningLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<GetObject>,
        next: Next<'a, GetObject>,
    ) -> BoxFuture<'a, HandlerResult<GetObject>> {
        let marker = request
            .context()
            .transport_extensions()
            .get::<IsGetObject>()
            .cloned();
        Box::pin(async move {
            let resp = next.run(request).await?;
            if let Some(m) = marker {
                m.0.store(true, Ordering::Release);
            }
            Ok(resp)
        })
    }
}

pub fn build_s3_service(
    config: &crate::server::config::Config,
    db: DbPool,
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
    let has_versions = builder.registered().any(|op| op == "ListObjectVersions");
    let has_upload_part_copy = builder.registered().any(|op| op == "UploadPartCopy");

    let bucket_locks = BucketLocks::new();
    let quota = QuotaLayer::new(db.clone(), storage.clone(), bucket_locks.clone());
    let list_filter = ListObjectsFilterLayer {
        db: db.clone(),
        storage: storage.clone(),
    };

    builder = builder
        .op_layer::<GetObject, _>(GetObjectHardeningLayer)
        .op_layer::<ListBuckets, _>(ListBucketsFilterLayer { db: db.clone() })
        .op_layer::<ListObjects, _>(list_filter.clone())
        .op_layer::<ListObjectsV2, _>(list_filter.clone())
        .op_layer::<ListMultipartUploads, _>(list_filter.clone())
        .op_layer::<CreateBucket, _>(CreateBucketSyncLayer {
            db: db.clone(),
            storage: storage.clone(),
            bucket_locks: bucket_locks.clone(),
        })
        .op_layer::<DeleteBucket, _>(DeleteBucketSyncLayer {
            db: db.clone(),
            bucket_locks,
        })
        .op_layer::<PutObject, _>(quota.clone())
        .op_layer::<CopyObject, _>(quota.clone())
        .op_layer::<UploadPart, _>(quota.clone())
        .op_layer::<CompleteMultipartUpload, _>(quota.clone());

    if has_versions {
        builder = builder.op_layer::<ListObjectVersions, _>(list_filter);
    }
    if has_upload_part_copy {
        builder = builder.op_layer::<UploadPartCopy, _>(quota);
    }

    builder
        .build()
        .map_err(|e| anyhow::anyhow!("assembling rustfs-gateway S3Service: {e}"))
        .context("building S3Service")
}

fn extract_jwt_established<O: rustfs_gateway::Operation>(
    request: &Req<O>,
) -> Option<SiloJwtEstablished> {
    let is_jwt = request
        .context()
        .header_token_principal()
        .is_some_and(|p| p.access_key_id().starts_with(JWT_PRINCIPAL_PREFIX));
    if !is_jwt {
        return None;
    }
    request
        .context()
        .transport_extensions()
        .get::<SiloJwtEstablished>()
        .cloned()
}

async fn resolve_active_scope(
    db: &DbPool,
    jwt: Option<SiloJwtEstablished>,
    access_key: Option<String>,
) -> Result<Option<StoredScope>, HandlerError> {
    if let Some(j) = jwt {
        return Ok(Some(j.scope));
    }
    let Some(ak) = access_key else {
        return Ok(None);
    };
    if ak.starts_with(JWT_PRINCIPAL_PREFIX) {
        return Ok(None);
    }
    let rec = s3_keys::find_by_access_key_id(db, &ak)
        .await
        .map_err(|_| HandlerError::new(ErrorCode::INTERNAL_ERROR, "credential lookup failed"))?;
    let Some(rec) = rec else {
        return Ok(None);
    };
    let active = is_key_active(db, &rec)
        .await
        .map_err(|_| HandlerError::new(ErrorCode::INTERNAL_ERROR, "credential check failed"))?;
    Ok(active.then_some(rec.scope))
}

struct ListBucketsFilterLayer {
    db: DbPool,
}

impl OpLayer<ListBuckets> for ListBucketsFilterLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<ListBuckets>,
        next: Next<'a, ListBuckets>,
    ) -> BoxFuture<'a, HandlerResult<ListBuckets>> {
        let jwt = extract_jwt_established(&request);
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let scope = resolve_active_scope(&self.db, jwt, access_key).await?;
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

enum ListVisibility {
    All,
    Filtered(StoredScope),
    None,
}

#[derive(Clone)]
struct ListObjectsFilterLayer {
    db: DbPool,
    storage: StorageBackend,
}

impl ListObjectsFilterLayer {
    async fn visibility(
        &self,
        jwt: Option<SiloJwtEstablished>,
        access_key: Option<String>,
        bucket: &str,
        allow_public_read: bool,
    ) -> Result<ListVisibility, HandlerError> {
        let scope = resolve_active_scope(&self.db, jwt, access_key).await?;
        if let Some(ref s) = scope
            && (s.admin || s.access.bucket_permissions(bucket).effective_read())
        {
            return Ok(ListVisibility::All);
        }
        if allow_public_read {
            let is_public = buckets::is_public_read(&self.db, bucket)
                .await
                .map_err(|_| {
                    HandlerError::new(ErrorCode::INTERNAL_ERROR, "bucket lookup failed")
                })?;
            if is_public {
                return Ok(ListVisibility::All);
            }
        }
        Ok(match scope {
            Some(s) => ListVisibility::Filtered(s),
            None => ListVisibility::None,
        })
    }
}

enum FilteredObjectEntry {
    Object(Box<Object>),
    Prefix(CommonPrefix),
}

impl FilteredObjectEntry {
    fn name(&self) -> &str {
        match self {
            Self::Object(o) => o.key.as_str(),
            Self::Prefix(cp) => cp.prefix.as_str(),
        }
    }
}

fn filter_and_merge_objects(
    contents: Vec<Object>,
    common_prefixes: Vec<CommonPrefix>,
    scope: &StoredScope,
    bucket: &str,
) -> Vec<FilteredObjectEntry> {
    let mut entries = Vec::with_capacity(contents.len() + common_prefixes.len());
    for o in contents {
        if scope.access.allows_s3(
            scope.admin,
            bucket,
            Some(o.key.as_str()),
            S3Permission::Read,
        ) {
            entries.push(FilteredObjectEntry::Object(Box::new(o)));
        }
    }
    for cp in common_prefixes {
        if scope
            .access
            .can_read_under_prefix(scope.admin, bucket, cp.prefix.as_str())
        {
            entries.push(FilteredObjectEntry::Prefix(cp));
        }
    }
    entries.sort_by(|a, b| a.name().as_bytes().cmp(b.name().as_bytes()));
    entries
}

fn split_object_entries(entries: Vec<FilteredObjectEntry>) -> (Vec<Object>, Vec<CommonPrefix>) {
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    for entry in entries {
        match entry {
            FilteredObjectEntry::Object(o) => contents.push(*o),
            FilteredObjectEntry::Prefix(cp) => common_prefixes.push(cp),
        }
    }
    (contents, common_prefixes)
}

fn encode_filtered_v2_cursor(key: &str) -> String {
    format!(
        "{FILTERED_V2_CURSOR_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(key.as_bytes())
    )
}

fn decode_filtered_v2_cursor(token: &str) -> Result<Option<String>, HandlerError> {
    let Some(encoded) = token.strip_prefix(FILTERED_V2_CURSOR_PREFIX) else {
        return Ok(None);
    };
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| {
        HandlerError::new(
            ErrorCode::INVALID_ARGUMENT,
            "the continuation token does not name a position in this listing",
        )
    })?;
    let key = String::from_utf8(bytes).map_err(|_| {
        HandlerError::new(
            ErrorCode::INVALID_ARGUMENT,
            "the continuation token does not name a position in this listing",
        )
    })?;
    Ok(Some(key))
}

enum FilteredVersionEntry {
    Version(ObjectVersion),
    DeleteMarker(DeleteMarkerEntry),
    Prefix(CommonPrefix),
}

impl FilteredVersionEntry {
    fn name(&self) -> &str {
        match self {
            Self::Version(v) => v.key.as_str(),
            Self::DeleteMarker(d) => d.key.as_str(),
            Self::Prefix(cp) => cp.prefix.as_str(),
        }
    }

    fn version_id(&self) -> Option<&str> {
        match self {
            Self::Version(v) => Some(v.version_id.as_str()),
            Self::DeleteMarker(d) => Some(d.version_id.as_str()),
            Self::Prefix(_) => None,
        }
    }

    fn sort_rank(&self) -> (bool, i64, u8) {
        match self {
            Self::Version(v) => (!v.is_latest, -v.last_modified.secs(), 0),
            Self::DeleteMarker(d) => (!d.is_latest, -d.last_modified.secs(), 1),
            Self::Prefix(_) => (false, 0, 2),
        }
    }
}

enum FilteredUploadEntry {
    Upload(Box<MultipartUpload>),
    Prefix(CommonPrefix),
}

impl FilteredUploadEntry {
    fn name(&self) -> &str {
        match self {
            Self::Upload(u) => u.key.as_ref().map_or("", ObjectKey::as_str),
            Self::Prefix(cp) => cp.prefix.as_str(),
        }
    }

    fn upload_id(&self) -> Option<&str> {
        match self {
            Self::Upload(u) => u.upload_id.as_deref(),
            Self::Prefix(_) => None,
        }
    }
}

impl OpLayer<ListObjects> for ListObjectsFilterLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<ListObjects>,
        next: Next<'a, ListObjects>,
    ) -> BoxFuture<'a, HandlerResult<ListObjects>> {
        let bucket = request.input().bucket.as_str().to_owned();
        let jwt = extract_jwt_established(&request);
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let vis = self.visibility(jwt, access_key, &bucket, true).await?;
            match vis {
                ListVisibility::All => next.run(request).await,
                ListVisibility::None => {
                    let mut resp = next.run(request).await?;
                    if let Some(output) = resp.output_mut() {
                        output.contents.clear();
                        output.common_prefixes.clear();
                        output.next_marker = None;
                        output.is_truncated = false;
                    }
                    Ok(resp)
                }
                ListVisibility::Filtered(scope) => {
                    let orig_max_keys = request.input().max_keys.unwrap_or(1000);
                    if orig_max_keys < 0 {
                        return next.run(request).await;
                    }
                    let target_limit = orig_max_keys as usize;
                    if target_limit == 0 {
                        let mut resp = next.run(request).await?;
                        if let Some(output) = resp.output_mut() {
                            output.contents.clear();
                            output.common_prefixes.clear();
                            output.next_marker = None;
                            output.is_truncated = false;
                        }
                        return Ok(resp);
                    }

                    let sse = request.sse().clone();
                    let orig_input = request.into_input();
                    let orig_marker = orig_input.marker.clone().unwrap_or_default();
                    let orig_prefix = orig_input.prefix.clone().unwrap_or_default();
                    let orig_delimiter = orig_input.delimiter.clone();
                    let orig_encoding = orig_input.encoding_type.clone();
                    let orig_bucket = orig_input.bucket.clone();

                    let mut query_input = orig_input;
                    query_input.max_keys = Some(INTERNAL_LIST_BATCH);

                    let mut collected: Vec<FilteredObjectEntry> = Vec::new();
                    let mut is_truncated = false;
                    let mut next_marker: Option<String> = None;

                    for _ in 0..MAX_FILTERED_LIST_PAGES {
                        let resp = self
                            .storage
                            .call_list_objects(Req::new(query_input.clone(), sse.clone()))
                            .await?;
                        let Some(out) = resp.into_output() else {
                            break;
                        };
                        let filtered = filter_and_merge_objects(
                            out.contents,
                            out.common_prefixes,
                            &scope,
                            &bucket,
                        );
                        for entry in filtered {
                            collected.push(entry);
                            if collected.len() > target_limit {
                                break;
                            }
                        }
                        if collected.len() > target_limit {
                            collected.truncate(target_limit);
                            is_truncated = true;
                            next_marker = collected.last().map(|e| e.name().to_owned());
                            break;
                        }
                        if !out.is_truncated {
                            break;
                        }
                        let Some(backend_next) = out.next_marker else {
                            break;
                        };
                        if query_input.marker.as_deref() == Some(backend_next.as_str()) {
                            break;
                        }
                        query_input.marker = Some(backend_next);
                    }

                    let (contents, common_prefixes) = split_object_entries(collected);
                    Ok(Resp::new(ListObjectsOutput {
                        is_truncated,
                        marker: orig_marker,
                        next_marker,
                        contents,
                        name: orig_bucket,
                        prefix: orig_prefix,
                        delimiter: orig_delimiter,
                        max_keys: orig_max_keys,
                        common_prefixes,
                        encoding_type: orig_encoding,
                        ..ListObjectsOutput::default()
                    }))
                }
            }
        })
    }
}

impl OpLayer<ListObjectsV2> for ListObjectsFilterLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<ListObjectsV2>,
        next: Next<'a, ListObjectsV2>,
    ) -> BoxFuture<'a, HandlerResult<ListObjectsV2>> {
        let bucket = request.input().bucket.as_str().to_owned();
        let jwt = extract_jwt_established(&request);
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let vis = self.visibility(jwt, access_key, &bucket, true).await?;
            match vis {
                ListVisibility::All => next.run(request).await,
                ListVisibility::None => {
                    let mut resp = next.run(request).await?;
                    if let Some(output) = resp.output_mut() {
                        output.contents.clear();
                        output.common_prefixes.clear();
                        output.key_count = 0;
                        output.next_continuation_token = None;
                        output.is_truncated = false;
                    }
                    Ok(resp)
                }
                ListVisibility::Filtered(scope) => {
                    let orig_max_keys = request.input().max_keys.unwrap_or(1000);
                    if orig_max_keys < 0 {
                        return next.run(request).await;
                    }
                    let target_limit = orig_max_keys as usize;
                    if target_limit == 0 {
                        let mut resp = next.run(request).await?;
                        if let Some(output) = resp.output_mut() {
                            output.contents.clear();
                            output.common_prefixes.clear();
                            output.key_count = 0;
                            output.next_continuation_token = None;
                            output.is_truncated = false;
                        }
                        return Ok(resp);
                    }

                    let sse = request.sse().clone();
                    let orig_input = request.into_input();
                    let orig_continuation = orig_input.continuation_token.clone();
                    let orig_start_after = orig_input.start_after.clone();
                    let orig_prefix = orig_input.prefix.clone().unwrap_or_default();
                    let orig_delimiter = orig_input.delimiter.clone();
                    let orig_encoding = orig_input.encoding_type.clone();
                    let orig_bucket = orig_input.bucket.clone();

                    let mut query_input = orig_input;
                    query_input.max_keys = Some(INTERNAL_LIST_BATCH);
                    if let Some(ref tok) = query_input.continuation_token
                        && let Some(decoded_key) = decode_filtered_v2_cursor(tok.as_str())?
                    {
                        query_input.continuation_token = None;
                        query_input.start_after = Some(decoded_key);
                    }

                    let mut collected: Vec<FilteredObjectEntry> = Vec::new();
                    let mut is_truncated = false;
                    let mut next_continuation_token = None;

                    for _ in 0..MAX_FILTERED_LIST_PAGES {
                        let resp = self
                            .storage
                            .call_list_objects_v2(Req::new(query_input.clone(), sse.clone()))
                            .await?;
                        let Some(out) = resp.into_output() else {
                            break;
                        };
                        let filtered = filter_and_merge_objects(
                            out.contents,
                            out.common_prefixes,
                            &scope,
                            &bucket,
                        );
                        for entry in filtered {
                            collected.push(entry);
                            if collected.len() > target_limit {
                                break;
                            }
                        }
                        if collected.len() > target_limit {
                            collected.truncate(target_limit);
                            is_truncated = true;
                            next_continuation_token = collected
                                .last()
                                .map(|e| encode_filtered_v2_cursor(e.name()).into());
                            break;
                        }
                        if !out.is_truncated {
                            break;
                        }
                        let Some(backend_next) = out.next_continuation_token else {
                            break;
                        };
                        if query_input
                            .continuation_token
                            .as_ref()
                            .is_some_and(|prev| prev.as_str() == backend_next.as_str())
                        {
                            break;
                        }
                        query_input.continuation_token = Some(backend_next);
                        query_input.start_after = None;
                    }

                    let (contents, common_prefixes) = split_object_entries(collected);
                    let key_count =
                        i32::try_from(contents.len() + common_prefixes.len()).unwrap_or(i32::MAX);
                    Ok(Resp::new(ListObjectsV2Output {
                        is_truncated,
                        contents,
                        name: orig_bucket,
                        prefix: orig_prefix,
                        delimiter: orig_delimiter,
                        max_keys: orig_max_keys,
                        common_prefixes,
                        encoding_type: orig_encoding,
                        key_count,
                        continuation_token: orig_continuation,
                        next_continuation_token,
                        start_after: orig_start_after,
                        ..ListObjectsV2Output::default()
                    }))
                }
            }
        })
    }
}

impl OpLayer<ListObjectVersions> for ListObjectsFilterLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<ListObjectVersions>,
        next: Next<'a, ListObjectVersions>,
    ) -> BoxFuture<'a, HandlerResult<ListObjectVersions>> {
        let bucket = request.input().bucket.as_str().to_owned();
        let jwt = extract_jwt_established(&request);
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let vis = self.visibility(jwt, access_key, &bucket, false).await?;
            match vis {
                ListVisibility::All => next.run(request).await,
                ListVisibility::None => {
                    let mut resp = next.run(request).await?;
                    if let Some(output) = resp.output_mut() {
                        output.versions.clear();
                        output.delete_markers.clear();
                        output.common_prefixes.clear();
                        output.next_key_marker = None;
                        output.next_version_id_marker = None;
                        output.is_truncated = false;
                    }
                    Ok(resp)
                }
                ListVisibility::Filtered(scope) => {
                    let orig_max_keys = request.input().max_keys.unwrap_or(1000);
                    let bad_marker = request.input().version_id_marker.is_some()
                        && request
                            .input()
                            .key_marker
                            .as_deref()
                            .is_none_or(str::is_empty);
                    if orig_max_keys < 0 || bad_marker {
                        return next.run(request).await;
                    }
                    let target_limit = orig_max_keys as usize;
                    if target_limit == 0 {
                        let mut resp = next.run(request).await?;
                        if let Some(output) = resp.output_mut() {
                            output.versions.clear();
                            output.delete_markers.clear();
                            output.common_prefixes.clear();
                            output.next_key_marker = None;
                            output.next_version_id_marker = None;
                            output.is_truncated = false;
                        }
                        return Ok(resp);
                    }

                    let sse = request.sse().clone();
                    let orig_input = request.into_input();
                    let orig_key_marker = orig_input.key_marker.clone().unwrap_or_default();
                    let orig_ver_marker = orig_input.version_id_marker.clone().unwrap_or_default();
                    let orig_prefix = orig_input.prefix.clone().unwrap_or_default();
                    let orig_delimiter = orig_input.delimiter.clone();
                    let orig_encoding = orig_input.encoding_type.clone();
                    let orig_bucket = orig_input.bucket.clone();

                    let mut query_input = orig_input;
                    query_input.max_keys = Some(INTERNAL_LIST_BATCH);

                    let mut collected: Vec<FilteredVersionEntry> = Vec::new();
                    let mut is_truncated = false;
                    let mut next_key_marker: Option<String> = None;
                    let mut next_version_id_marker = None;

                    for _ in 0..MAX_FILTERED_LIST_PAGES {
                        let resp = self
                            .storage
                            .call_list_object_versions(Req::new(query_input.clone(), sse.clone()))
                            .await?;
                        let Some(out) = resp.into_output() else {
                            break;
                        };
                        let mut page_entries = Vec::with_capacity(
                            out.versions.len()
                                + out.delete_markers.len()
                                + out.common_prefixes.len(),
                        );
                        for v in out.versions {
                            if scope.access.allows_s3(
                                scope.admin,
                                &bucket,
                                Some(v.key.as_str()),
                                S3Permission::Read,
                            ) {
                                page_entries.push(FilteredVersionEntry::Version(v));
                            }
                        }
                        for d in out.delete_markers {
                            if scope.access.allows_s3(
                                scope.admin,
                                &bucket,
                                Some(d.key.as_str()),
                                S3Permission::Read,
                            ) {
                                page_entries.push(FilteredVersionEntry::DeleteMarker(d));
                            }
                        }
                        for cp in out.common_prefixes {
                            if scope.access.can_read_under_prefix(
                                scope.admin,
                                &bucket,
                                cp.prefix.as_str(),
                            ) {
                                page_entries.push(FilteredVersionEntry::Prefix(cp));
                            }
                        }
                        page_entries.sort_by(|a, b| {
                            a.name()
                                .as_bytes()
                                .cmp(b.name().as_bytes())
                                .then_with(|| a.sort_rank().cmp(&b.sort_rank()))
                        });
                        for entry in page_entries {
                            collected.push(entry);
                            if collected.len() > target_limit {
                                break;
                            }
                        }
                        if collected.len() > target_limit {
                            collected.truncate(target_limit);
                            is_truncated = true;
                            if let Some(last) = collected.last() {
                                next_key_marker = Some(last.name().to_owned());
                                next_version_id_marker =
                                    last.version_id().map(|id| id.to_owned().into());
                            }
                            break;
                        }
                        if !out.is_truncated {
                            break;
                        }
                        let Some(backend_key_marker) = out.next_key_marker else {
                            break;
                        };
                        let same_cursor = query_input.key_marker.as_deref()
                            == Some(backend_key_marker.as_str())
                            && query_input.version_id_marker.as_ref().map(|v| v.as_str())
                                == out.next_version_id_marker.as_ref().map(|v| v.as_str());
                        if same_cursor {
                            break;
                        }
                        query_input.key_marker = Some(backend_key_marker);
                        query_input.version_id_marker = out.next_version_id_marker;
                    }

                    let mut versions = Vec::new();
                    let mut delete_markers = Vec::new();
                    let mut common_prefixes = Vec::new();
                    for entry in collected {
                        match entry {
                            FilteredVersionEntry::Version(v) => versions.push(v),
                            FilteredVersionEntry::DeleteMarker(d) => delete_markers.push(d),
                            FilteredVersionEntry::Prefix(cp) => common_prefixes.push(cp),
                        }
                    }

                    Ok(Resp::new(ListObjectVersionsOutput {
                        name: orig_bucket,
                        prefix: orig_prefix,
                        delimiter: orig_delimiter,
                        encoding_type: orig_encoding,
                        key_marker: orig_key_marker,
                        version_id_marker: orig_ver_marker,
                        next_key_marker,
                        next_version_id_marker,
                        max_keys: orig_max_keys,
                        is_truncated,
                        versions,
                        delete_markers,
                        common_prefixes,
                        ..ListObjectVersionsOutput::default()
                    }))
                }
            }
        })
    }
}

impl OpLayer<ListMultipartUploads> for ListObjectsFilterLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<ListMultipartUploads>,
        next: Next<'a, ListMultipartUploads>,
    ) -> BoxFuture<'a, HandlerResult<ListMultipartUploads>> {
        let bucket = request.input().bucket.as_str().to_owned();
        let jwt = extract_jwt_established(&request);
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let vis = self.visibility(jwt, access_key, &bucket, false).await?;
            match vis {
                ListVisibility::All => next.run(request).await,
                ListVisibility::None => {
                    let mut resp = next.run(request).await?;
                    if let Some(output) = resp.output_mut() {
                        output.uploads.clear();
                        output.common_prefixes.clear();
                        output.next_key_marker = None;
                        output.next_upload_id_marker = None;
                        output.is_truncated = false;
                    }
                    Ok(resp)
                }
                ListVisibility::Filtered(scope) => {
                    let orig_max_uploads = request.input().max_uploads.unwrap_or(1000);
                    let bad_marker = request
                        .input()
                        .upload_id_marker
                        .as_deref()
                        .is_some_and(|s| !s.is_empty())
                        && request
                            .input()
                            .key_marker
                            .as_deref()
                            .is_none_or(str::is_empty);
                    if !(1..=1000).contains(&orig_max_uploads) || bad_marker {
                        return next.run(request).await;
                    }
                    let target_limit = orig_max_uploads as usize;

                    let sse = request.sse().clone();
                    let orig_input = request.into_input();
                    let orig_key_marker = orig_input.key_marker.clone().unwrap_or_default();
                    let orig_upload_marker =
                        orig_input.upload_id_marker.clone().unwrap_or_default();
                    let orig_prefix = orig_input.prefix.clone().unwrap_or_default();
                    let orig_delimiter = orig_input.delimiter.clone();
                    let orig_encoding = orig_input.encoding_type.clone();
                    let orig_bucket = orig_input.bucket.clone();

                    let mut query_input = orig_input;
                    query_input.max_uploads = Some(INTERNAL_LIST_BATCH);

                    let mut collected: Vec<FilteredUploadEntry> = Vec::new();
                    let mut is_truncated = false;
                    let mut next_key_marker: Option<String> = None;
                    let mut next_upload_id_marker: Option<String> = None;

                    for _ in 0..MAX_FILTERED_LIST_PAGES {
                        let resp = self
                            .storage
                            .call_list_multipart_uploads(Req::new(query_input.clone(), sse.clone()))
                            .await?;
                        let Some(out) = resp.into_output() else {
                            break;
                        };
                        let mut page_entries =
                            Vec::with_capacity(out.uploads.len() + out.common_prefixes.len());
                        for u in out.uploads {
                            if u.key.as_ref().is_some_and(|k| {
                                scope.access.allows_s3(
                                    scope.admin,
                                    &bucket,
                                    Some(k.as_str()),
                                    S3Permission::Read,
                                )
                            }) {
                                page_entries.push(FilteredUploadEntry::Upload(Box::new(u)));
                            }
                        }
                        for cp in out.common_prefixes {
                            if scope.access.can_read_under_prefix(
                                scope.admin,
                                &bucket,
                                cp.prefix.as_str(),
                            ) {
                                page_entries.push(FilteredUploadEntry::Prefix(cp));
                            }
                        }
                        page_entries.sort_by(|a, b| {
                            a.name().as_bytes().cmp(b.name().as_bytes()).then_with(|| {
                                a.upload_id()
                                    .unwrap_or_default()
                                    .as_bytes()
                                    .cmp(b.upload_id().unwrap_or_default().as_bytes())
                            })
                        });
                        for entry in page_entries {
                            collected.push(entry);
                            if collected.len() > target_limit {
                                break;
                            }
                        }
                        if collected.len() > target_limit {
                            collected.truncate(target_limit);
                            is_truncated = true;
                            if let Some(last) = collected.last() {
                                next_key_marker = Some(last.name().to_owned());
                                next_upload_id_marker = last.upload_id().map(str::to_owned);
                            }
                            break;
                        }
                        if !out.is_truncated {
                            break;
                        }
                        let Some(backend_key_marker) = out.next_key_marker else {
                            break;
                        };
                        let same_cursor = query_input.key_marker.as_deref()
                            == Some(backend_key_marker.as_str())
                            && query_input.upload_id_marker == out.next_upload_id_marker;
                        if same_cursor {
                            break;
                        }
                        query_input.key_marker = Some(backend_key_marker);
                        query_input.upload_id_marker = out.next_upload_id_marker;
                    }

                    let mut uploads = Vec::new();
                    let mut common_prefixes = Vec::new();
                    for entry in collected {
                        match entry {
                            FilteredUploadEntry::Upload(u) => uploads.push(*u),
                            FilteredUploadEntry::Prefix(cp) => common_prefixes.push(cp),
                        }
                    }

                    Ok(Resp::new(ListMultipartUploadsOutput {
                        bucket: orig_bucket,
                        key_marker: Some(orig_key_marker),
                        upload_id_marker: Some(orig_upload_marker),
                        next_key_marker,
                        prefix: Some(orig_prefix),
                        delimiter: orig_delimiter,
                        next_upload_id_marker,
                        max_uploads: orig_max_uploads,
                        is_truncated,
                        uploads,
                        common_prefixes,
                        encoding_type: orig_encoding,
                        ..ListMultipartUploadsOutput::default()
                    }))
                }
            }
        })
    }
}

struct CreateBucketSyncLayer {
    db: DbPool,
    storage: StorageBackend,
    bucket_locks: BucketLocks,
}

impl OpLayer<CreateBucket> for CreateBucketSyncLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<CreateBucket>,
        next: Next<'a, CreateBucket>,
    ) -> BoxFuture<'a, HandlerResult<CreateBucket>> {
        let bucket_typed = request.input().bucket.clone();
        let bucket_name = bucket_typed.as_str().to_owned();
        let sse = request.sse().clone();
        let jwt_sub = extract_jwt_established(&request).map(|e| e.sub);
        let access_key = request
            .context()
            .principal()
            .map(|p| p.access_key_id().to_owned());

        Box::pin(async move {
            let _bucket_guard = self.bucket_locks.lock_for(&bucket_name).lock().await;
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
            if let Err(err) = buckets::upsert(&self.db, &bucket_name, &owner).await {
                tracing::error!(error = %err, bucket = %bucket_name, "failed to sync bucket metadata; rolling back storage bucket");
                let rollback_req = Req::new(
                    DeleteBucketInput {
                        bucket: bucket_typed,
                        ..DeleteBucketInput::default()
                    },
                    sse,
                );
                if let Err(rb_err) = self.storage.call_delete_bucket(rollback_req).await {
                    tracing::error!(error = %rb_err, bucket = %bucket_name, "bucket rollback failed");
                }
                return Err(HandlerError::new(
                    ErrorCode::INTERNAL_ERROR,
                    "failed to persist bucket metadata",
                ));
            }
            Ok(resp)
        })
    }
}

struct DeleteBucketSyncLayer {
    db: DbPool,
    bucket_locks: BucketLocks,
}

impl OpLayer<DeleteBucket> for DeleteBucketSyncLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<DeleteBucket>,
        next: Next<'a, DeleteBucket>,
    ) -> BoxFuture<'a, HandlerResult<DeleteBucket>> {
        let bucket_name = request.input().bucket.as_str().to_owned();
        Box::pin(async move {
            let _bucket_guard = self.bucket_locks.lock_for(&bucket_name).lock().await;
            let resp = next.run(request).await?;
            if let Err(err) = buckets::delete(&self.db, &bucket_name).await {
                tracing::error!(error = %err, bucket = %bucket_name, "failed to delete bucket metadata");
                return Err(HandlerError::new(
                    ErrorCode::INTERNAL_ERROR,
                    "failed to delete bucket metadata",
                ));
            }
            Ok(resp)
        })
    }
}

struct UploadIdProbe {
    bucket: String,
    key: String,
    id: String,
}

impl RecordedUpload for UploadIdProbe {
    fn bucket(&self) -> &str {
        &self.bucket
    }

    fn key(&self) -> &str {
        &self.key
    }
}

async fn resolve_claim_id(
    claim: &UploadIdClaim,
    bucket: &BucketName,
    key: &ObjectKey,
) -> Option<String> {
    let b = bucket.as_str().to_owned();
    let k = key.as_str().to_owned();
    resolve_upload_async(claim, bucket, key, move |id| {
        let bucket_s = b.clone();
        let key_s = k.clone();
        let id_s = id.to_owned();
        async move {
            Ok::<_, std::convert::Infallible>(Some(UploadIdProbe {
                bucket: bucket_s,
                key: key_s,
                id: id_s,
            }))
        }
    })
    .await
    .ok()
    .and_then(|res| res.ok())
    .map(|(_, probe)| probe.id)
}

#[derive(Debug)]
struct QuotaExceededStreamError;

impl fmt::Display for QuotaExceededStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bucket quota exceeded")
    }
}

impl std::error::Error for QuotaExceededStreamError {}

struct BucketQuotaState {
    committed_bytes: u64,
    inflight_bytes: u64,
    active_uploads: usize,
}

type BucketQuotaMap = Arc<Mutex<HashMap<String, Arc<Mutex<BucketQuotaState>>>>>;

struct QuotaReservation {
    buckets: BucketQuotaMap,
    state: Arc<Mutex<BucketQuotaState>>,
    bucket: String,
    credit_bytes: u64,
    reserved: u64,
    settled: bool,
}

impl QuotaReservation {
    fn commit(&mut self) {
        if self.settled {
            return;
        }
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.inflight_bytes = st.inflight_bytes.saturating_sub(self.reserved);
        st.committed_bytes = st
            .committed_bytes
            .saturating_add(self.reserved)
            .saturating_sub(self.credit_bytes);
        st.active_uploads = st.active_uploads.saturating_sub(1);
        if st.active_uploads == 0
            && map
                .get(&self.bucket)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.state))
        {
            map.remove(&self.bucket);
        }
        self.settled = true;
    }

    fn rollback(&mut self) {
        if self.settled {
            return;
        }
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.inflight_bytes = st.inflight_bytes.saturating_sub(self.reserved);
        st.active_uploads = st.active_uploads.saturating_sub(1);
        if st.active_uploads == 0
            && map
                .get(&self.bucket)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.state))
        {
            map.remove(&self.bucket);
        }
        self.settled = true;
    }
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        self.rollback();
    }
}

struct QuotaBoundedStream {
    inner: ByteStream,
    quota_limit: u64,
    reservation: Arc<Mutex<QuotaReservation>>,
    exceeded: Arc<AtomicBool>,
}

impl PayloadStream for QuotaBoundedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<PayloadRead, StreamError>> {
        match Pin::new(&mut self.inner).poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(PayloadRead::Chunk(bytes))) => {
                let len = bytes.len() as u64;
                let mut res = self.reservation.lock().unwrap_or_else(|e| e.into_inner());
                let mut st = res.state.lock().unwrap_or_else(|e| e.into_inner());
                let effective_base = st.committed_bytes.saturating_sub(res.credit_bytes);
                let projected = effective_base
                    .saturating_add(st.inflight_bytes)
                    .saturating_add(len);
                if projected > self.quota_limit {
                    drop(st);
                    drop(res);
                    self.exceeded.store(true, Ordering::Release);
                    return Poll::Ready(Err(StreamError::upstream(Box::new(
                        QuotaExceededStreamError,
                    ))));
                }
                st.inflight_bytes = st.inflight_bytes.saturating_add(len);
                drop(st);
                res.reserved = res.reserved.saturating_add(len);
                drop(res);
                Poll::Ready(Ok(PayloadRead::Chunk(bytes)))
            }
            Poll::Ready(other) => Poll::Ready(other),
        }
    }

    fn caps(&self) -> PayloadCaps {
        self.inner.caps()
    }

    fn len_hint(&self) -> Option<u64> {
        self.inner.len_hint()
    }
}

#[derive(Clone)]
struct QuotaLayer {
    db: DbPool,
    storage: StorageBackend,
    buckets: BucketQuotaMap,
    bucket_locks: BucketLocks,
}

struct ReservedQuota {
    reservation: QuotaReservation,
    quota: u64,
}

impl QuotaLayer {
    fn new(db: DbPool, storage: StorageBackend, bucket_locks: BucketLocks) -> Self {
        Self {
            db,
            storage,
            buckets: Arc::new(Mutex::new(HashMap::new())),
            bucket_locks,
        }
    }

    async fn reserve(
        &self,
        bucket: &str,
        credit_bytes: u64,
        incoming: u64,
    ) -> Result<Option<ReservedQuota>, HandlerError> {
        let rec = match buckets::get(&self.db, bucket).await {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(None),
            Err(err) => {
                tracing::error!(error = %err, bucket, "quota DB lookup failed");
                return Err(HandlerError::new(
                    ErrorCode::INTERNAL_ERROR,
                    "failed to verify bucket quota",
                ));
            }
        };
        let Some(quota) = rec.quota_bytes.and_then(|q| u64::try_from(q).ok()) else {
            return Ok(None);
        };

        let _lock_guard = self.bucket_locks.lock_for(bucket).lock().await;
        let used = self.storage.bucket_usage_bytes(bucket).await;

        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let state_arc = Arc::clone(map.entry(bucket.to_owned()).or_insert_with(|| {
            Arc::new(Mutex::new(BucketQuotaState {
                committed_bytes: used,
                inflight_bytes: 0,
                active_uploads: 0,
            }))
        }));
        let mut st = state_arc.lock().unwrap_or_else(|e| e.into_inner());
        if st.active_uploads == 0 {
            st.committed_bytes = used;
        }
        let effective_base = st.committed_bytes.saturating_sub(credit_bytes);
        let projected = effective_base
            .saturating_add(st.inflight_bytes)
            .saturating_add(incoming);
        if projected > quota {
            if st.active_uploads == 0 {
                drop(st);
                map.remove(bucket);
            }
            return Err(HandlerError::new(
                ErrorCode::ENTITY_TOO_LARGE,
                format!("bucket {bucket} quota exceeded ({projected} > {quota} bytes)"),
            ));
        }
        st.inflight_bytes = st.inflight_bytes.saturating_add(incoming);
        st.active_uploads = st.active_uploads.saturating_add(1);
        drop(st);
        drop(map);

        Ok(Some(ReservedQuota {
            reservation: QuotaReservation {
                buckets: Arc::clone(&self.buckets),
                state: state_arc,
                bucket: bucket.to_owned(),
                credit_bytes,
                reserved: incoming,
                settled: false,
            },
            quota,
        }))
    }
}

fn commit_guard(guard: &Option<Arc<Mutex<QuotaReservation>>>) {
    if let Some(arc) = guard {
        arc.lock().unwrap_or_else(|e| e.into_inner()).commit();
    }
}

impl OpLayer<PutObject> for QuotaLayer {
    fn wrap<'a>(
        &'a self,
        mut request: Req<PutObject>,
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
            let credit = if self.storage.is_bucket_versioned(&bucket).await {
                0
            } else {
                self.storage
                    .object_size_bytes(&bucket, &key)
                    .await
                    .unwrap_or(0)
            };
            let reserved = self.reserve(&bucket, credit, incoming).await?;
            let exceeded = Arc::new(AtomicBool::new(false));
            let guard_arc = if incoming == 0
                && let Some(res) = reserved
            {
                let res_arc = Arc::new(Mutex::new(res.reservation));
                if let Some(body) = request.input_mut().body.take() {
                    let bounded = QuotaBoundedStream {
                        inner: body,
                        quota_limit: res.quota,
                        reservation: Arc::clone(&res_arc),
                        exceeded: Arc::clone(&exceeded),
                    };
                    let wrapped = ByteStream::new(Box::pin(bounded)).map_err(|_| {
                        HandlerError::new(ErrorCode::INTERNAL_ERROR, "stream wrapper failed")
                    })?;
                    request.input_mut().body = Some(wrapped);
                }
                Some(res_arc)
            } else {
                reserved.map(|r| Arc::new(Mutex::new(r.reservation)))
            };

            let result = next.run(request).await;
            if exceeded.load(Ordering::Acquire) {
                return Err(HandlerError::new(
                    ErrorCode::ENTITY_TOO_LARGE,
                    format!("bucket {bucket} quota exceeded"),
                ));
            }
            if result.is_ok() {
                commit_guard(&guard_arc);
            }
            result
        })
    }
}

impl OpLayer<UploadPart> for QuotaLayer {
    fn wrap<'a>(
        &'a self,
        mut request: Req<UploadPart>,
        next: Next<'a, UploadPart>,
    ) -> BoxFuture<'a, HandlerResult<UploadPart>> {
        let bucket_name = request.input().bucket.clone();
        let key_name = request.input().key.clone();
        let upload_claim = request.input().upload_id.clone();
        let part_number = request.input().part_number;
        let bucket = bucket_name.as_str().to_owned();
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
            let credit = match resolve_claim_id(&upload_claim, &bucket_name, &key_name).await {
                Some(upload_id) => {
                    self.storage
                        .part_size_bytes(&bucket, &upload_id, part_number)
                        .await
                }
                None => 0,
            };
            let reserved = self.reserve(&bucket, credit, incoming).await?;
            let exceeded = Arc::new(AtomicBool::new(false));
            let guard_arc = if incoming == 0
                && let Some(res) = reserved
            {
                let res_arc = Arc::new(Mutex::new(res.reservation));
                if let Some(body) = request.input_mut().body.take() {
                    let bounded = QuotaBoundedStream {
                        inner: body,
                        quota_limit: res.quota,
                        reservation: Arc::clone(&res_arc),
                        exceeded: Arc::clone(&exceeded),
                    };
                    let wrapped = ByteStream::new(Box::pin(bounded)).map_err(|_| {
                        HandlerError::new(ErrorCode::INTERNAL_ERROR, "stream wrapper failed")
                    })?;
                    request.input_mut().body = Some(wrapped);
                }
                Some(res_arc)
            } else {
                reserved.map(|r| Arc::new(Mutex::new(r.reservation)))
            };

            let result = next.run(request).await;
            if exceeded.load(Ordering::Acquire) {
                return Err(HandlerError::new(
                    ErrorCode::ENTITY_TOO_LARGE,
                    format!("bucket {bucket} quota exceeded"),
                ));
            }
            if result.is_ok() {
                commit_guard(&guard_arc);
            }
            result
        })
    }
}

impl OpLayer<UploadPartCopy> for QuotaLayer {
    fn wrap<'a>(
        &'a self,
        request: Req<UploadPartCopy>,
        next: Next<'a, UploadPartCopy>,
    ) -> BoxFuture<'a, HandlerResult<UploadPartCopy>> {
        let bucket_name = request.input().bucket.clone();
        let key_name = request.input().key.clone();
        let upload_claim = request.input().upload_id.clone();
        let part_number = request.input().part_number;
        let bucket = bucket_name.as_str().to_owned();
        let copy_range = request.input().copy_source_range.clone();
        let source = request
            .resources()
            .source()
            .resolve(request.read_proof())
            .and_then(|s| {
                Some((
                    s.bucket()?.as_str().to_owned(),
                    s.key().as_str().to_owned(),
                    s.version_id().map(str::to_owned),
                ))
            });
        Box::pin(async move {
            let incoming = match source {
                Some((sb, sk, sv)) => {
                    let full_len = self
                        .storage
                        .object_size_bytes_versioned(&sb, &sk, sv.as_deref())
                        .await;
                    match resolve_copy_range(copy_range.as_deref(), full_len) {
                        Ok(Some(span)) => span.end_inclusive.saturating_sub(span.start) + 1,
                        _ => full_len,
                    }
                }
                None => 0,
            };
            let credit = match resolve_claim_id(&upload_claim, &bucket_name, &key_name).await {
                Some(upload_id) => {
                    self.storage
                        .part_size_bytes(&bucket, &upload_id, part_number)
                        .await
                }
                None => 0,
            };
            let mut guard = self.reserve(&bucket, credit, incoming).await?;
            let result = next.run(request).await;
            if result.is_ok()
                && let Some(ref mut g) = guard
            {
                g.reservation.commit();
            }
            result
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
            .and_then(|s| {
                Some((
                    s.bucket()?.as_str().to_owned(),
                    s.key().as_str().to_owned(),
                    s.version_id().map(str::to_owned),
                ))
            });
        Box::pin(async move {
            let incoming = match source {
                Some((sb, sk, sv)) => {
                    self.storage
                        .object_size_bytes_versioned(&sb, &sk, sv.as_deref())
                        .await
                }
                None => 0,
            };
            let credit = if self.storage.is_bucket_versioned(&bucket).await {
                0
            } else {
                self.storage
                    .object_size_bytes(&bucket, &key)
                    .await
                    .unwrap_or(0)
            };
            let mut guard = self.reserve(&bucket, credit, incoming).await?;
            let result = next.run(request).await;
            if result.is_ok()
                && let Some(ref mut g) = guard
            {
                g.reservation.commit();
            }
            result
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
            let bucket = bucket_name.as_str();
            let key = key_name.as_str();
            let incoming = self
                .storage
                .multipart_parts_size_bytes(&bucket_name, &key_name, &upload_claim, &part_numbers)
                .await;
            let staged = match resolve_claim_id(&upload_claim, &bucket_name, &key_name).await {
                Some(upload_id) => self.storage.upload_staged_bytes(bucket, &upload_id).await,
                None => 0,
            };
            let existing = if self.storage.is_bucket_versioned(bucket).await {
                0
            } else {
                self.storage
                    .object_size_bytes(bucket, key)
                    .await
                    .unwrap_or(0)
            };
            let credit = staged.saturating_add(existing);
            let mut guard = self.reserve(bucket, credit, incoming).await?;
            let result = next.run(request).await;
            if result.is_ok()
                && let Some(ref mut g) = guard
            {
                g.reservation.commit();
            }
            result
        })
    }
}

fn query_has_sigv4_signature(query: Option<&str>) -> bool {
    let Some(raw) = query else {
        return false;
    };
    url::form_urlencoded::parse(raw.as_bytes())
        .any(|(k, _)| k.eq_ignore_ascii_case("X-Amz-Signature"))
}

fn has_attachment_disposition(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|val| {
            let disp_type = val.split(';').next().unwrap_or("").trim();
            disp_type.eq_ignore_ascii_case("attachment")
        })
}

fn apply_s3_security_headers(headers: &mut http::HeaderMap, is_get_object: bool) {
    headers.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !is_get_object {
        return;
    }
    headers.insert(
        http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    let is_active = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lowered = ct.trim().to_ascii_lowercase();
            ACTIVE_CONTENT_TYPES
                .iter()
                .any(|prefix| lowered.starts_with(prefix))
        });
    if is_active && !has_attachment_disposition(headers) {
        headers.insert(
            http::header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        );
    }
}

/// Bridges an incoming Axum request to `rustfs_gateway::S3Service`, enforcing strict Bearer PQ JWS
/// verification and S3 response hardening headers.
pub async fn handle_s3_request(State(state): State<AppState>, mut req: AxumRequest) -> Response {
    let internal_hdr = HeaderName::from_static(SILO_JWT_INTERNAL_HEADER);
    req.headers_mut().remove(&internal_hdr);
    req.extensions_mut().remove::<SiloJwtEstablished>();
    let is_get_object = Arc::new(AtomicBool::new(false));
    req.extensions_mut()
        .insert(IsGetObject(Arc::clone(&is_get_object)));

    match get_single_header(req.headers(), http::header::AUTHORIZATION) {
        Err(SingleHeaderError::Duplicate | SingleHeaderError::InvalidUtf8) => {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        Ok(Some(auth_str)) => {
            let is_bearer = auth_str
                .split_whitespace()
                .next()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"));
            if is_bearer {
                if query_has_sigv4_signature(req.uri().query()) {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let token = match parse_bearer_header(req.headers()) {
                    Some(Ok(t)) => t.to_owned(),
                    _ => return StatusCode::UNAUTHORIZED.into_response(),
                };
                let identity = match authenticate_bearer(&state, &token).await {
                    Ok(id) => id,
                    Err(err) => return err.into_response(),
                };
                let exp = identity
                    .claims
                    .as_ref()
                    .map_or(i64::MAX, |c| i64::try_from(c.exp).unwrap_or(i64::MAX));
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
        Ok(None) => {}
    }

    let service = state.s3_service.clone();
    match service.oneshot(req).await {
        Ok(resp) => {
            let (mut parts, body) = resp.into_parts();
            apply_s3_security_headers(&mut parts.headers, is_get_object.load(Ordering::Acquire));
            let axum_body = AxumBody::new(body.map_err(|e| std::io::Error::other(e.to_string())));
            Response::from_parts(parts, axum_body)
        }
        Err(never) => match never {},
    }
}
