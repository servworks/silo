use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::BodyExt;
use md5::{Digest as _, Md5};
use rustfs_erasure_codec::galois_8::ReedSolomon;
use rustfs_gateway::{
    BucketName, ByteStream, ETag, ErrorCode, Handler, HandlerError, HandlerErrorContext,
    HandlerResult, MissingObject, ObjectKey, Req, ResourceVisibility, Resp, ServiceBuilder,
    Timestamp, UploadIdClaim,
    dto::{
        AbortMultipartUpload, AbortMultipartUploadOutput, Bucket, BucketLifecycleConfiguration,
        CommonPrefix, CompleteMultipartUpload, CompleteMultipartUploadOutput, CopyObject,
        CopyObjectOutput, CreateBucket, CreateBucketOutput, CreateMultipartUpload,
        CreateMultipartUploadOutput, DeleteBucket, DeleteBucketLifecycle,
        DeleteBucketLifecycleOutput, DeleteBucketOutput, DeleteObject, DeleteObjectOutput,
        DeleteObjectTagging, DeleteObjectTaggingOutput, DeleteObjects, DeleteObjectsOutput,
        DeletedObject, GetBucketLifecycleConfiguration, GetBucketLifecycleConfigurationOutput,
        GetBucketLocation, GetBucketLocationOutput, GetObject, GetObjectOutput, GetObjectTagging,
        GetObjectTaggingOutput, HeadBucket, HeadBucketOutput, HeadObject, HeadObjectOutput,
        ListBuckets, ListBucketsOutput, ListMultipartUploads, ListMultipartUploadsOutput,
        ListObjects, ListObjectsOutput, ListObjectsV2, ListObjectsV2Output, ListParts,
        ListPartsOutput, LocationConstraint, MetadataDirective, MultipartUpload, Object, Owner,
        Part, PutBucketLifecycleConfiguration, PutBucketLifecycleConfigurationOutput, PutObject,
        PutObjectOutput, PutObjectTagging, PutObjectTaggingOutput, Status, Tag,
        TransitionDefaultMinimumObjectSize, UploadPart, UploadPartOutput,
    },
    resolve_upload_async, validate_lifecycle,
};
use rustfs_gateway_stream::{
    PayloadCaps, PayloadRead, PayloadStream, StreamError, TrailingHeaders,
};
use rustfs_gateway_types::{
    OpaqueString, RecordedUpload,
    persistence::{parse_lifecycle, parse_lifecycle_dto, serialize_lifecycle_dto},
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock, mpsc},
};
use uuid::Uuid;

use crate::server::storage::{
    DriveStatus, HealReport, LifecycleReport, TopologyReport, lifecycle_abort_rules,
    lifecycle_rule_expires_object,
};

const OBJECTS_DIR: &str = "objects";
const UPLOADS_DIR: &str = "uploads";
const MANIFEST_FILE: &str = "manifest.json";
const LIFECYCLE_FILE: &str = "lifecycle.json";
const BUCKET_DELETED_FILE: &str = ".deleted";
const LEGACY_GENERATION_SENTINEL: &str = "__legacy__";
const BLOCK_SIZE: usize = 1024 * 1024;
const BUCKET_LOCK_STRIPES: usize = 64;
const LOCK_STRIPES: usize = 256;
const UPLOAD_LOCK_STRIPES: usize = 256;
const PART_LOCK_STRIPES: usize = 256;
const MIN_PART_NUMBER: i32 = 1;
const MAX_PART_NUMBER: i32 = 10_000;
const STREAM_MD5_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlockMeta {
    plain_len: usize,
    shard_size: usize,
    shard_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ObjectManifest {
    key: String,
    size: u64,
    etag: String,
    content_type: String,
    last_modified_secs: i64,
    #[serde(default)]
    last_modified_nanos: u128,
    #[serde(default)]
    generation_id: String,
    #[serde(default)]
    deleted: bool,
    data_shards: usize,
    parity_shards: usize,
    block_size: usize,
    blocks: Vec<BlockMeta>,
    #[serde(default)]
    user_metadata: BTreeMap<String, String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UploadMeta {
    upload_id: String,
    bucket: String,
    key: String,
    content_type: String,
    initiated_secs: i64,
    #[serde(default)]
    user_metadata: BTreeMap<String, String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    #[serde(default)]
    pub aborted_or_completed: bool,
}

impl RecordedUpload for UploadMeta {
    fn bucket(&self) -> &str {
        &self.bucket
    }

    fn key(&self) -> &str {
        &self.key
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EcLifecycleRecord {
    updated_nanos: u128,
    deleted: bool,
    xml: String,
    #[serde(default)]
    minimum_object_size: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartMeta {
    part_number: i32,
    size: u64,
    etag: String,
    last_modified_secs: i64,
    #[serde(default)]
    pub last_modified_nanos: u128,
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }

    async fn remove_now(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = tokio::fs::remove_file(p).await;
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn pin_gen_key(generation_id: &str) -> String {
    if generation_id.is_empty() {
        LEGACY_GENERATION_SENTINEL.to_owned()
    } else {
        generation_id.to_owned()
    }
}

struct GenerationPin {
    inner: Arc<EcStoreInner>,
    bucket: String,
    key: String,
    generation_id: String,
}

impl GenerationPin {
    fn acquire(inner: &Arc<EcStoreInner>, bucket: &str, key: &str, generation_id: &str) -> Self {
        let mut active = inner
            .active_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let map_key = (
            bucket.to_owned(),
            key.to_owned(),
            pin_gen_key(generation_id),
        );
        *active.entry(map_key).or_insert(0) += 1;
        Self {
            inner: Arc::clone(inner),
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            generation_id: generation_id.to_owned(),
        }
    }
}

impl Drop for GenerationPin {
    fn drop(&mut self) {
        let map_key = (
            self.bucket.clone(),
            self.key.clone(),
            pin_gen_key(&self.generation_id),
        );
        let became_unpinned = {
            let mut active = self
                .inner
                .active_generations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(count) = active.get_mut(&map_key) {
                if *count <= 1 {
                    active.remove(&map_key);
                    true
                } else {
                    *count -= 1;
                    false
                }
            } else {
                false
            }
        };
        if became_unpinned && let Ok(handle) = tokio::runtime::Handle::try_current() {
            let inner = Arc::clone(&self.inner);
            let bucket = std::mem::take(&mut self.bucket);
            let key = std::mem::take(&mut self.key);
            let gen_id = std::mem::take(&mut self.generation_id);
            handle.spawn(async move {
                EcStoreBackend { inner }
                    .cleanup_unpinned_generation(&bucket, &key, &gen_id)
                    .await;
            });
        }
    }
}

struct InFlightPin {
    inner: Arc<EcStoreInner>,
    map_key: (String, String, String),
}

impl InFlightPin {
    fn acquire(inner: &Arc<EcStoreInner>, bucket: &str, key: &str, generation_id: &str) -> Self {
        let map_key = (
            bucket.to_owned(),
            key.to_owned(),
            pin_gen_key(generation_id),
        );
        let mut active = inner
            .active_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active.entry(map_key.clone()).or_insert(0) += 1;
        Self {
            inner: Arc::clone(inner),
            map_key,
        }
    }
}

impl Drop for InFlightPin {
    fn drop(&mut self) {
        let mut active = self
            .inner
            .active_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = active.get_mut(&self.map_key) {
            if *count <= 1 {
                active.remove(&self.map_key);
            } else {
                *count -= 1;
            }
        }
    }
}

struct UncommittedGenerationGuard {
    inner: Arc<EcStoreInner>,
    bucket: String,
    key: String,
    generation_id: String,
    pin: Option<InFlightPin>,
    active: bool,
}

impl UncommittedGenerationGuard {
    fn new(inner: &Arc<EcStoreInner>, bucket: &str, key: &str, generation_id: &str) -> Self {
        let pin = InFlightPin::acquire(inner, bucket, key, generation_id);
        Self {
            inner: Arc::clone(inner),
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            generation_id: generation_id.to_owned(),
            pin: Some(pin),
            active: true,
        }
    }

    fn take_for_commit(&mut self) -> Option<InFlightPin> {
        self.active = false;
        self.pin.take()
    }

    async fn abort_now(&mut self) {
        if self.active {
            self.active = false;
            self.pin.take();
            EcStoreBackend {
                inner: Arc::clone(&self.inner),
            }
            .cleanup_generation(&self.bucket, &self.key, &self.generation_id)
            .await;
        }
    }
}

impl Drop for UncommittedGenerationGuard {
    fn drop(&mut self) {
        self.pin.take();
        if self.active {
            let inner = Arc::clone(&self.inner);
            let bucket = std::mem::take(&mut self.bucket);
            let key = std::mem::take(&mut self.key);
            let gen_id = std::mem::take(&mut self.generation_id);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    EcStoreBackend { inner }
                        .cleanup_generation(&bucket, &key, &gen_id)
                        .await;
                });
            }
        }
    }
}

struct ChannelPayloadStream {
    rx: mpsc::Receiver<Result<Bytes, StreamError>>,
    remaining: u64,
    ended: bool,
}

impl PayloadStream for ChannelPayloadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<PayloadRead, StreamError>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(Err(StreamError::polled_after_eof()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                let len = chunk.len() as u64;
                this.remaining = this.remaining.saturating_sub(len);
                Poll::Ready(Ok(PayloadRead::Chunk(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.ended = true;
                Poll::Ready(Err(err))
            }
            Poll::Ready(None) => {
                this.ended = true;
                if this.remaining != 0 {
                    Poll::Ready(Err(StreamError::incomplete_body()))
                } else {
                    Poll::Ready(Ok(PayloadRead::Eof {
                        trailers: TrailingHeaders::empty(),
                    }))
                }
            }
        }
    }

    fn caps(&self) -> PayloadCaps {
        PayloadCaps::KNOWN_LENGTH | PayloadCaps::PUSH
    }

    fn len_hint(&self) -> Option<u64> {
        Some(self.remaining)
    }
}

struct CommitGenerationTask {
    bucket: String,
    key: String,
    manifest: ObjectManifest,
    in_flight_pin: Option<InFlightPin>,
    bucket_guard: OwnedRwLockReadGuard<()>,
    obj_guard: OwnedRwLockWriteGuard<()>,
    upload_cleanup: Option<(String, UploadMeta, OwnedRwLockWriteGuard<()>)>,
}

struct ResolvedPart {
    version_key: (u128, i64),
    path: PathBuf,
    size: u64,
}

struct EcStoreInner {
    volumes: Vec<PathBuf>,
    data_shards: usize,
    parity_shards: usize,
    write_quorum: usize,
    codec: Option<ReedSolomon>,
    region: String,
    bucket_locks: Vec<Arc<RwLock<()>>>,
    object_locks: Vec<Arc<RwLock<()>>>,
    upload_locks: Vec<Arc<RwLock<()>>>,
    part_locks: Vec<Arc<RwLock<()>>>,
    active_generations: Mutex<HashMap<(String, String, String), usize>>,
    last_ts_nanos: Mutex<u128>,
}

#[derive(Clone)]
pub struct EcStoreBackend {
    inner: Arc<EcStoreInner>,
}

fn compute_write_quorum(total_volumes: usize, data_shards: usize) -> usize {
    (total_volumes / 2 + 1).max(data_shards)
}

fn manifest_version_key(m: &ObjectManifest) -> (u128, i64, &str) {
    let effective_nanos = if m.last_modified_nanos > 0 {
        m.last_modified_nanos
    } else {
        (m.last_modified_secs.max(0) as u128).saturating_mul(1_000_000_000)
    };
    (
        effective_nanos,
        m.last_modified_secs,
        m.generation_id.as_str(),
    )
}

fn canonical_payload_hash<T: Serialize>(value: &T) -> [u8; 32] {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn select_quorum_manifest(
    candidates: Vec<ObjectManifest>,
    data_shards: usize,
) -> Option<ObjectManifest> {
    if candidates.len() < data_shards {
        return None;
    }
    type VoteKey = (u128, String, i64, String, bool, [u8; 32]);
    let mut votes: HashMap<VoteKey, (usize, ObjectManifest)> = HashMap::new();
    for m in candidates {
        let payload_hash = canonical_payload_hash(&m);
        let key: VoteKey = (
            m.last_modified_nanos,
            m.generation_id.clone(),
            m.last_modified_secs,
            m.etag.clone(),
            m.deleted,
            payload_hash,
        );
        votes
            .entry(key)
            .and_modify(|(count, _)| *count += 1)
            .or_insert((1, m));
    }
    let mut best: Option<(usize, ObjectManifest)> = None;
    for (count, manifest) in votes.into_values() {
        let replace = match &best {
            None => true,
            Some((best_count, best_m)) => {
                (count, manifest_version_key(&manifest))
                    > (*best_count, manifest_version_key(best_m))
            }
        };
        if replace {
            best = Some((count, manifest));
        }
    }
    best.filter(|(count, _)| *count >= data_shards)
        .map(|(_, m)| m)
}

fn select_quorum_upload_meta(
    candidates: Vec<UploadMeta>,
    data_shards: usize,
) -> Option<UploadMeta> {
    if candidates.len() < data_shards {
        return None;
    }
    type UploadVoteKey = (bool, [u8; 32]);
    let mut votes: HashMap<UploadVoteKey, (usize, UploadMeta)> = HashMap::new();
    for m in candidates {
        let key: UploadVoteKey = (m.aborted_or_completed, canonical_payload_hash(&m));
        votes
            .entry(key)
            .and_modify(|(count, _)| *count += 1)
            .or_insert((1, m));
    }
    let mut best: Option<(usize, UploadMeta)> = None;
    for (count, meta) in votes.into_values() {
        let replace = match &best {
            None => true,
            Some((best_count, best_m)) => {
                (count, meta.aborted_or_completed) > (*best_count, best_m.aborted_or_completed)
            }
        };
        if replace {
            best = Some((count, meta));
        }
    }
    best.filter(|(count, _)| *count >= data_shards)
        .map(|(_, m)| m)
}

fn part_version_key(pm: &PartMeta) -> (u128, i64) {
    let effective_nanos = if pm.last_modified_nanos > 0 {
        pm.last_modified_nanos
    } else {
        (pm.last_modified_secs.max(0) as u128).saturating_mul(1_000_000_000)
    };
    (effective_nanos, pm.last_modified_secs)
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_name = format!(".tmp-{fname}-{}", Uuid::new_v4());
    match path.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let f = std::fs::File::open(&dir)?;
        f.sync_all()
    })
    .await
    .map_err(std::io::Error::other)?
}

async fn stream_file_md5_and_size(path: &Path) -> std::io::Result<(String, u64, i64, u128)> {
    let meta = tokio::fs::metadata(path).await?;
    let dur = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let mtime_secs = dur.as_secs() as i64;
    let mtime_nanos = dur.as_nanos();
    let mut file = tokio::fs::File::open(path).await?;
    let mut md5 = Md5::new();
    let mut buf = vec![0u8; STREAM_MD5_BUF_SIZE];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        md5.update(&buf[..n]);
        size = size.saturating_add(n as u64);
    }
    Ok((hex::encode(md5.finalize()), size, mtime_secs, mtime_nanos))
}

impl EcStoreBackend {
    pub fn open(
        volumes: Vec<PathBuf>,
        erasure_parity: Option<usize>,
        region: &str,
    ) -> Result<Self> {
        ensure!(!volumes.is_empty(), "ecstore requires at least 1 volume");
        let n = volumes.len();
        let parity = match erasure_parity {
            Some(p) => {
                ensure!(
                    p < n,
                    "erasure-parity ({p}) must be strictly less than volume count ({n})"
                );
                p
            }
            None => {
                if n >= 4 {
                    (n / 2).min(2)
                } else if n >= 2 {
                    1
                } else {
                    0
                }
            }
        };
        let data_shards = n - parity;
        let write_quorum = compute_write_quorum(n, data_shards);

        let mut accessible = 0usize;
        for vol in &volumes {
            match std::fs::create_dir_all(vol) {
                Ok(()) if vol.is_dir() => accessible += 1,
                Ok(()) => {
                    tracing::warn!(
                        volume = %vol.display(),
                        "ecstore volume path is not a directory; continuing degraded"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        volume = %vol.display(),
                        error = %err,
                        "ecstore volume inaccessible at open; continuing degraded"
                    );
                }
            }
        }
        ensure!(
            accessible >= data_shards,
            "insufficient accessible ecstore volumes ({accessible}/{data_shards} required)"
        );

        let codec = if parity > 0 {
            Some(ReedSolomon::new(data_shards, parity).map_err(|e| {
                anyhow::anyhow!("initializing Reed-Solomon ({data_shards}+{parity}): {e:?}")
            })?)
        } else {
            None
        };
        let bucket_locks = (0..BUCKET_LOCK_STRIPES)
            .map(|_| Arc::new(RwLock::new(())))
            .collect();
        let object_locks = (0..LOCK_STRIPES)
            .map(|_| Arc::new(RwLock::new(())))
            .collect();
        let upload_locks = (0..UPLOAD_LOCK_STRIPES)
            .map(|_| Arc::new(RwLock::new(())))
            .collect();
        let part_locks = (0..PART_LOCK_STRIPES)
            .map(|_| Arc::new(RwLock::new(())))
            .collect();
        Ok(Self {
            inner: Arc::new(EcStoreInner {
                volumes,
                data_shards,
                parity_shards: parity,
                write_quorum,
                codec,
                region: region.to_owned(),
                bucket_locks,
                object_locks,
                upload_locks,
                part_locks,
                active_generations: Mutex::new(HashMap::new()),
                last_ts_nanos: Mutex::new(0),
            }),
        })
    }

    pub fn data_shards(&self) -> usize {
        self.inner.data_shards
    }

    pub fn parity_shards(&self) -> usize {
        self.inner.parity_shards
    }

    pub fn volumes(&self) -> &[PathBuf] {
        &self.inner.volumes
    }

    pub fn write_quorum(&self) -> usize {
        self.inner.write_quorum
    }

    async fn volume_online(vol: &Path) -> bool {
        tokio::fs::metadata(vol).await.is_ok_and(|m| m.is_dir())
    }

    pub async fn is_healthy(&self) -> bool {
        let mut online = 0usize;
        for vol in &self.inner.volumes {
            if Self::volume_online(vol).await {
                online += 1;
            }
        }
        online >= self.inner.data_shards
    }

    pub fn register_all(self: &Arc<Self>, builder: ServiceBuilder) -> ServiceBuilder {
        builder
            .register::<ListBuckets, _>(Arc::clone(self))
            .register::<CreateBucket, _>(Arc::clone(self))
            .register::<DeleteBucket, _>(Arc::clone(self))
            .register::<HeadBucket, _>(Arc::clone(self))
            .register::<GetBucketLocation, _>(Arc::clone(self))
            .register::<PutObject, _>(Arc::clone(self))
            .register::<GetObject, _>(Arc::clone(self))
            .register::<HeadObject, _>(Arc::clone(self))
            .register::<DeleteObject, _>(Arc::clone(self))
            .register::<DeleteObjects, _>(Arc::clone(self))
            .register::<CopyObject, _>(Arc::clone(self))
            .register::<ListObjects, _>(Arc::clone(self))
            .register::<ListObjectsV2, _>(Arc::clone(self))
            .register::<CreateMultipartUpload, _>(Arc::clone(self))
            .register::<UploadPart, _>(Arc::clone(self))
            .register::<CompleteMultipartUpload, _>(Arc::clone(self))
            .register::<AbortMultipartUpload, _>(Arc::clone(self))
            .register::<ListParts, _>(Arc::clone(self))
            .register::<ListMultipartUploads, _>(Arc::clone(self))
            .register::<GetObjectTagging, _>(Arc::clone(self))
            .register::<PutObjectTagging, _>(Arc::clone(self))
            .register::<DeleteObjectTagging, _>(Arc::clone(self))
            .register::<GetBucketLifecycleConfiguration, _>(Arc::clone(self))
            .register::<PutBucketLifecycleConfiguration, _>(Arc::clone(self))
            .register::<DeleteBucketLifecycle, _>(Arc::clone(self))
    }

    fn next_timestamp(&self) -> (i64, u128) {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = dur.as_secs() as i64;
        let raw_nanos = dur.as_nanos();
        let mut last = self
            .inner
            .last_ts_nanos
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let nanos = if raw_nanos <= *last {
            *last + 1
        } else {
            raw_nanos
        };
        *last = nanos;
        (secs, nanos)
    }

    fn bucket_stripe(bucket: &str) -> usize {
        let digest = Sha256::digest(bucket.as_bytes());
        (digest[0] as usize) % BUCKET_LOCK_STRIPES
    }

    fn bucket_lock(&self, bucket: &str) -> &RwLock<()> {
        &self.inner.bucket_locks[Self::bucket_stripe(bucket)]
    }

    fn bucket_lock_arc(&self, bucket: &str) -> Arc<RwLock<()>> {
        Arc::clone(&self.inner.bucket_locks[Self::bucket_stripe(bucket)])
    }

    fn object_stripe(bucket: &str, key: &str) -> usize {
        let mut h = Sha256::new();
        h.update(bucket.as_bytes());
        h.update(b"\0");
        h.update(key.as_bytes());
        let digest = h.finalize();
        digest[0] as usize
    }

    fn object_lock(&self, bucket: &str, key: &str) -> &RwLock<()> {
        &self.inner.object_locks[Self::object_stripe(bucket, key)]
    }

    fn object_lock_arc(&self, bucket: &str, key: &str) -> Arc<RwLock<()>> {
        Arc::clone(&self.inner.object_locks[Self::object_stripe(bucket, key)])
    }

    fn upload_stripe_by_dir(bucket: &str, dir_name: &str) -> usize {
        let mut h = Sha256::new();
        h.update(bucket.as_bytes());
        h.update(b"\0");
        h.update(dir_name.as_bytes());
        let digest = h.finalize();
        (digest[0] as usize) % UPLOAD_LOCK_STRIPES
    }

    fn upload_lock_by_dir(&self, bucket: &str, dir_name: &str) -> &RwLock<()> {
        &self.inner.upload_locks[Self::upload_stripe_by_dir(bucket, dir_name)]
    }

    fn upload_lock_arc_by_dir(&self, bucket: &str, dir_name: &str) -> Arc<RwLock<()>> {
        Arc::clone(&self.inner.upload_locks[Self::upload_stripe_by_dir(bucket, dir_name)])
    }

    fn upload_lock(&self, bucket: &str, upload_id: &str) -> &RwLock<()> {
        let dir_name = Self::upload_dir_name(upload_id).unwrap_or_else(|| upload_id.to_owned());
        self.upload_lock_by_dir(bucket, &dir_name)
    }

    fn upload_lock_arc(&self, bucket: &str, upload_id: &str) -> Arc<RwLock<()>> {
        let dir_name = Self::upload_dir_name(upload_id).unwrap_or_else(|| upload_id.to_owned());
        self.upload_lock_arc_by_dir(bucket, &dir_name)
    }

    fn part_stripe(bucket: &str, upload_id: &str, part_number: i32) -> usize {
        let mut h = Sha256::new();
        h.update(bucket.as_bytes());
        h.update(b"\0");
        h.update(upload_id.as_bytes());
        h.update(b"\0");
        h.update(part_number.to_le_bytes());
        let digest = h.finalize();
        (digest[0] as usize) % PART_LOCK_STRIPES
    }

    fn part_lock(&self, bucket: &str, upload_id: &str, part_number: i32) -> &RwLock<()> {
        &self.inner.part_locks[Self::part_stripe(bucket, upload_id, part_number)]
    }

    fn is_generation_pinned(&self, bucket: &str, key: &str, generation_id: &str) -> bool {
        let active = self
            .inner
            .active_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let map_key = (
            bucket.to_owned(),
            key.to_owned(),
            pin_gen_key(generation_id),
        );
        active.get(&map_key).copied().unwrap_or(0) > 0
    }

    fn has_any_pinned_generation(&self, bucket: &str, key: &str) -> bool {
        let active = self
            .inner
            .active_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active
            .iter()
            .any(|((b, k, _), &cnt)| cnt > 0 && b == bucket && k == key)
    }

    async fn cleanup_unpinned_generation(&self, bucket: &str, key: &str, generation_id: &str) {
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        let _obj_guard = self.object_lock(bucket, key).write().await;
        if self.is_generation_pinned(bucket, key, generation_id) {
            return;
        }
        let current = self.read_manifest_raw(bucket, key).await;
        if let Some(ref m) = current
            && !m.deleted
            && m.generation_id == generation_id
        {
            return;
        }
        for vol in &self.inner.volumes {
            let odir = Self::object_dir(vol, bucket, key);
            if generation_id.is_empty() {
                if let Ok(mut rd) = tokio::fs::read_dir(&odir).await {
                    while let Ok(Some(entry)) = rd.next_entry().await {
                        let name = entry.file_name();
                        if let Some(s) = name.to_str()
                            && s.starts_with("b-")
                            && s.ends_with(".bin")
                        {
                            let _ = tokio::fs::remove_file(entry.path()).await;
                        }
                    }
                }
            } else {
                let gdir = Self::generation_dir(vol, bucket, key, generation_id);
                let _ = tokio::fs::remove_dir_all(&gdir).await;
            }
            if current.is_none() && !self.has_any_pinned_generation(bucket, key) {
                let _ = tokio::fs::remove_dir(&odir).await;
            }
        }
    }

    fn bucket_dir(vol: &Path, bucket: &str) -> PathBuf {
        vol.join(format!("b-{}", hex::encode(bucket.as_bytes())))
    }

    fn object_dir(vol: &Path, bucket: &str, key: &str) -> PathBuf {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        Self::bucket_dir(vol, bucket).join(OBJECTS_DIR).join(digest)
    }

    fn block_filename(index: usize) -> String {
        format!("b-{index:06}.bin")
    }

    fn generation_dir(vol: &Path, bucket: &str, key: &str, generation_id: &str) -> PathBuf {
        Self::object_dir(vol, bucket, key).join(format!("g-{generation_id}"))
    }

    fn block_path(
        vol: &Path,
        bucket: &str,
        key: &str,
        generation_id: &str,
        index: usize,
    ) -> PathBuf {
        let fname = Self::block_filename(index);
        if generation_id.is_empty() {
            Self::object_dir(vol, bucket, key).join(fname)
        } else {
            Self::generation_dir(vol, bucket, key, generation_id).join(fname)
        }
    }

    fn upload_dir_name(upload_id: &str) -> Option<String> {
        if Uuid::parse_str(upload_id).is_err() {
            return None;
        }
        let digest = hex::encode(Sha256::digest(upload_id.as_bytes()));
        Some(format!("u-{digest}"))
    }

    fn upload_dir(vol: &Path, bucket: &str, upload_id: &str) -> Option<PathBuf> {
        let dir_name = Self::upload_dir_name(upload_id)?;
        Some(
            Self::bucket_dir(vol, bucket)
                .join(UPLOADS_DIR)
                .join(dir_name),
        )
    }

    async fn read_upload_meta_raw_by_dir(
        &self,
        bucket: &str,
        dir_name: &str,
    ) -> Option<UploadMeta> {
        let mut candidates = Vec::with_capacity(self.inner.volumes.len());
        for vol in &self.inner.volumes {
            let mpath = Self::bucket_dir(vol, bucket)
                .join(UPLOADS_DIR)
                .join(dir_name)
                .join("meta.json");
            if let Ok(bytes) = tokio::fs::read(&mpath).await
                && let Ok(meta) = serde_json::from_slice::<UploadMeta>(&bytes)
            {
                candidates.push(meta);
            }
        }
        select_quorum_upload_meta(candidates, self.inner.data_shards)
    }

    async fn resolve_upload_meta(
        &self,
        claim: &UploadIdClaim,
        bucket: &BucketName,
        key: &ObjectKey,
    ) -> Result<(String, UploadMeta), HandlerError> {
        let bucket_str = bucket.as_str().to_owned();
        let volumes = self.inner.volumes.clone();
        let data_shards = self.inner.data_shards;
        let resolved = resolve_upload_async(claim, bucket, key, |id| {
            let id_owned = id.to_owned();
            let bucket_str = bucket_str.clone();
            let volumes = volumes.clone();
            async move {
                let mut candidates = Vec::with_capacity(volumes.len());
                for vol in &volumes {
                    let Some(dir) = Self::upload_dir(vol, &bucket_str, &id_owned) else {
                        return Ok::<_, std::convert::Infallible>(None);
                    };
                    if let Ok(bytes) = tokio::fs::read(dir.join("meta.json")).await
                        && let Ok(meta) = serde_json::from_slice::<UploadMeta>(&bytes)
                        && meta.upload_id == id_owned
                    {
                        candidates.push(meta);
                    }
                }
                let active = select_quorum_upload_meta(candidates, data_shards)
                    .filter(|m| !m.aborted_or_completed);
                Ok(active)
            }
        })
        .await;
        match resolved {
            Ok(Ok((_resolved, meta))) => Ok((meta.upload_id.clone(), meta)),
            _ => Err(HandlerError::new(
                ErrorCode::NO_SUCH_UPLOAD,
                "The specified multipart upload does not exist.",
            )),
        }
    }

    fn encode_block(&self, data: &[u8]) -> Result<(Vec<Vec<u8>>, BlockMeta)> {
        let total = self.inner.data_shards + self.inner.parity_shards;
        let shard_size = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(self.inner.data_shards)
        };
        let mut shards: Vec<Vec<u8>> = (0..total).map(|_| vec![0u8; shard_size]).collect();
        for (i, chunk) in data.chunks(shard_size).enumerate() {
            shards[i][..chunk.len()].copy_from_slice(chunk);
        }
        if let Some(rs) = &self.inner.codec {
            rs.encode(&mut shards)
                .map_err(|e| anyhow::anyhow!("Reed-Solomon encode failed: {e:?}"))?;
        }
        let shard_hashes: Vec<String> = shards
            .iter()
            .map(|s| hex::encode(Sha256::digest(s)))
            .collect();
        Ok((
            shards,
            BlockMeta {
                plain_len: data.len(),
                shard_size,
                shard_hashes,
            },
        ))
    }

    fn reconstruct_block(
        &self,
        manifest: &ObjectManifest,
        block: &BlockMeta,
        mut shard_opts: Vec<Option<Vec<u8>>>,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let total = manifest.data_shards + manifest.parity_shards;
        ensure!(
            manifest.data_shards > 0 && shard_opts.len() == total,
            "manifest shard topology ({}+{}) does not match volume count ({})",
            manifest.data_shards,
            manifest.parity_shards,
            shard_opts.len()
        );
        ensure!(
            block.shard_hashes.len() == total,
            "block shard hash count ({}) does not match topology ({total})",
            block.shard_hashes.len()
        );
        let available = shard_opts.iter().filter(|s| s.is_some()).count();
        ensure!(
            available >= manifest.data_shards,
            "insufficient healthy shards ({available}/{})",
            manifest.data_shards
        );
        if available < shard_opts.len() {
            if manifest.data_shards == self.inner.data_shards
                && manifest.parity_shards == self.inner.parity_shards
            {
                let rs = self
                    .inner
                    .codec
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing shard with parity=0"))?;
                rs.reconstruct(&mut shard_opts)
                    .map_err(|e| anyhow::anyhow!("Reed-Solomon reconstruct failed: {e:?}"))?;
            } else {
                ensure!(manifest.parity_shards > 0, "missing shard with parity=0");
                let rs = ReedSolomon::new(manifest.data_shards, manifest.parity_shards)
                    .map_err(|e| anyhow::anyhow!("initializing Reed-Solomon codec: {e:?}"))?;
                rs.reconstruct(&mut shard_opts)
                    .map_err(|e| anyhow::anyhow!("Reed-Solomon reconstruct failed: {e:?}"))?;
            }
        }
        let shards: Vec<Vec<u8>> = shard_opts
            .into_iter()
            .map(|s| s.ok_or_else(|| anyhow::anyhow!("unreconstructed shard")))
            .collect::<Result<Vec<_>>>()?;

        for (i, shard) in shards.iter().enumerate() {
            let actual_hash = hex::encode(Sha256::digest(shard));
            ensure!(
                shard.len() == block.shard_size && block.shard_hashes[i] == actual_hash,
                "reconstructed shard {i} failed SHA-256 verification"
            );
        }

        let mut payload = Vec::with_capacity(block.plain_len);
        let mut remaining = block.plain_len;
        for shard in shards.iter().take(manifest.data_shards) {
            let take = remaining.min(shard.len());
            payload.extend_from_slice(&shard[..take]);
            remaining -= take;
        }
        ensure!(
            remaining == 0,
            "reconstructed block shorter than manifest plain_len"
        );
        Ok((payload, shards))
    }

    async fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = temp_sibling_path(path);
        let mut guard = TempFileGuard::new(tmp.clone());

        let write_res: std::io::Result<()> = async {
            let mut file = tokio::fs::File::create(&tmp).await?;
            file.write_all(bytes).await?;
            file.sync_all().await?;
            drop(file);
            tokio::fs::rename(&tmp, path).await?;
            Ok(())
        }
        .await;

        if let Err(err) = write_res {
            guard.remove_now().await;
            return Err(err);
        }
        guard.disarm();
        if let Some(parent) = path.parent() {
            sync_dir(parent).await?;
        }
        Ok(())
    }

    async fn bucket_dir_deleted_on_vol(vol: &Path, bucket: &str) -> bool {
        tokio::fs::metadata(Self::bucket_dir(vol, bucket).join(BUCKET_DELETED_FILE))
            .await
            .is_ok_and(|m| m.is_file())
    }

    async fn bucket_dir_active_on_vol(vol: &Path, bucket: &str) -> bool {
        let bdir = Self::bucket_dir(vol, bucket);
        tokio::fs::metadata(&bdir).await.is_ok_and(|m| m.is_dir())
            && !Self::bucket_dir_deleted_on_vol(vol, bucket).await
    }

    async fn bucket_exists(&self, bucket: &str) -> bool {
        let mut active = 0usize;
        let mut deleted = 0usize;
        for vol in &self.inner.volumes {
            let bdir = Self::bucket_dir(vol, bucket);
            if !tokio::fs::metadata(&bdir).await.is_ok_and(|m| m.is_dir()) {
                continue;
            }
            if Self::bucket_dir_deleted_on_vol(vol, bucket).await {
                deleted += 1;
            } else {
                active += 1;
            }
        }
        active >= self.inner.data_shards && active > deleted
    }

    async fn require_bucket(&self, bucket: &str) -> Result<(), HandlerError> {
        if self.bucket_exists(bucket).await {
            Ok(())
        } else {
            Err(no_such_bucket())
        }
    }

    async fn write_block(
        &self,
        bucket: &str,
        key: &str,
        generation_id: &str,
        block_idx: usize,
        data: &[u8],
    ) -> Result<BlockMeta, HandlerError> {
        let (shards, meta) = self
            .encode_block(data)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let mut written = 0usize;
        for (i, vol) in self.inner.volumes.iter().enumerate() {
            if !Self::volume_online(vol).await || !Self::bucket_dir_active_on_vol(vol, bucket).await
            {
                continue;
            }
            let path = Self::block_path(vol, bucket, key, generation_id, block_idx);
            if Self::atomic_write(&path, &shards[i]).await.is_ok() {
                written += 1;
            }
        }
        if written < self.inner.write_quorum {
            return Err(HandlerError::internal_error(
                "failed to achieve write quorum across erasure volumes",
            ));
        }
        Ok(meta)
    }

    async fn cleanup_generation(&self, bucket: &str, key: &str, generation_id: &str) {
        if generation_id.is_empty() {
            return;
        }
        for vol in &self.inner.volumes {
            let gdir = Self::generation_dir(vol, bucket, key, generation_id);
            let _ = tokio::fs::remove_dir_all(&gdir).await;
        }
    }

    async fn cleanup_old_generations(&self, bucket: &str, key: &str, keep_generation: &str) {
        for vol in &self.inner.volumes {
            let dir = Self::object_dir(vol, bucket, key);
            let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if let Some(gen_id) = s.strip_prefix("g-") {
                    if gen_id != keep_generation && !self.is_generation_pinned(bucket, key, gen_id)
                    {
                        let _ = tokio::fs::remove_dir_all(entry.path()).await;
                    }
                } else if !keep_generation.is_empty()
                    && s.starts_with("b-")
                    && s.ends_with(".bin")
                    && !self.is_generation_pinned(bucket, key, "")
                {
                    let _ = tokio::fs::remove_file(entry.path()).await;
                }
            }
        }
    }

    async fn remove_all_object_blocks_on_vol(&self, vol: &Path, bucket: &str, key: &str) {
        let dir = Self::object_dir(vol, bucket, key);
        let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
            return;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if let Some(gen_id) = s.strip_prefix("g-") {
                if !self.is_generation_pinned(bucket, key, gen_id) {
                    let _ = tokio::fs::remove_dir_all(entry.path()).await;
                }
            } else if s.starts_with("b-")
                && s.ends_with(".bin")
                && !self.is_generation_pinned(bucket, key, "")
            {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }

    async fn commit_manifest_inner(
        &self,
        bucket: &str,
        key: &str,
        manifest: &ObjectManifest,
        cleanup_gen_on_fail: Option<&str>,
    ) -> Result<(), HandlerError> {
        let manifest_bytes = serde_json::to_vec(manifest)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let mut prior_manifests: Vec<Option<Vec<u8>>> =
            Vec::with_capacity(self.inner.volumes.len());
        let mut modified_indices: Vec<usize> = Vec::with_capacity(self.inner.volumes.len());
        let mut written = 0usize;

        for (i, vol) in self.inner.volumes.iter().enumerate() {
            if !Self::volume_online(vol).await {
                prior_manifests.push(None);
                continue;
            }
            let bdir = Self::bucket_dir(vol, bucket);
            let bucket_ready = tokio::fs::metadata(&bdir)
                .await
                .is_ok_and(|m| m.is_dir())
                && !tokio::fs::try_exists(bdir.join(BUCKET_DELETED_FILE))
                    .await
                    .unwrap_or(false);
            if !bucket_ready {
                prior_manifests.push(None);
                continue;
            }
            let path = Self::object_dir(vol, bucket, key).join(MANIFEST_FILE);
            let prior = tokio::fs::read(&path).await.ok();
            prior_manifests.push(prior);
            if Self::atomic_write(&path, &manifest_bytes).await.is_ok() {
                written += 1;
                modified_indices.push(i);
            }
        }

        if written >= self.inner.write_quorum {
            return Ok(());
        }

        let mut all_rolled_back = true;
        for idx in modified_indices {
            let vol = &self.inner.volumes[idx];
            let path = Self::object_dir(vol, bucket, key).join(MANIFEST_FILE);
            match &prior_manifests[idx] {
                Some(old_bytes) => {
                    if Self::atomic_write(&path, old_bytes).await.is_err() {
                        all_rolled_back = false;
                    }
                }
                None => match tokio::fs::remove_file(&path).await {
                    Ok(()) => {
                        if let Some(parent) = path.parent() {
                            let _ = sync_dir(parent).await;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        all_rolled_back = false;
                    }
                },
            }
        }
        if all_rolled_back && let Some(gen_id) = cleanup_gen_on_fail {
            self.cleanup_generation(bucket, key, gen_id).await;
        }
        Err(HandlerError::internal_error(
            "failed to achieve manifest write quorum across erasure volumes",
        ))
    }

    async fn commit_manifest(
        &self,
        bucket: &str,
        key: &str,
        manifest: &ObjectManifest,
    ) -> Result<(), HandlerError> {
        let backend = self.clone();
        let bucket = bucket.to_owned();
        let key = key.to_owned();
        let manifest = manifest.clone();
        tokio::spawn(async move {
            backend
                .commit_manifest_inner(&bucket, &key, &manifest, None)
                .await
        })
        .await
        .map_err(|e| HandlerError::internal_error(format!("commit task panicked: {e}")))?
    }

    async fn commit_generation_non_cancellable(
        &self,
        task: CommitGenerationTask,
    ) -> Result<(), HandlerError> {
        let backend = self.clone();
        tokio::spawn(async move {
            let CommitGenerationTask {
                bucket,
                key,
                manifest,
                in_flight_pin,
                bucket_guard,
                obj_guard,
                upload_cleanup,
            } = task;
            let _bucket_guard = bucket_guard;
            let _obj_guard = obj_guard;
            let gen_id = manifest.generation_id.clone();
            let res = backend
                .commit_manifest_inner(&bucket, &key, &manifest, Some(&gen_id))
                .await;
            drop(in_flight_pin);
            res?;
            backend
                .cleanup_old_generations(&bucket, &key, &gen_id)
                .await;
            if let Some((upload_id, upload_meta, _upload_guard)) = upload_cleanup {
                let _ = backend
                    .cleanup_or_tombstone_upload(&bucket, &upload_id, &upload_meta)
                    .await;
            }
            Ok(())
        })
        .await
        .map_err(|e| HandlerError::internal_error(format!("commit task panicked: {e}")))?
    }

    async fn read_manifest_raw(&self, bucket: &str, key: &str) -> Option<ObjectManifest> {
        let mut candidates = Vec::with_capacity(self.inner.volumes.len());
        for vol in &self.inner.volumes {
            let path = Self::object_dir(vol, bucket, key).join(MANIFEST_FILE);
            if let Ok(bytes) = tokio::fs::read(&path).await
                && let Ok(m) = serde_json::from_slice::<ObjectManifest>(&bytes)
            {
                candidates.push(m);
            }
        }
        select_quorum_manifest(candidates, self.inner.data_shards)
    }

    async fn read_manifest(&self, bucket: &str, key: &str) -> Option<ObjectManifest> {
        self.read_manifest_raw(bucket, key)
            .await
            .filter(|m| !m.deleted)
    }

    async fn read_block(
        &self,
        bucket: &str,
        key: &str,
        manifest: &ObjectManifest,
        block_idx: usize,
    ) -> Result<Vec<u8>, HandlerError> {
        let block = manifest
            .blocks
            .get(block_idx)
            .ok_or_else(|| HandlerError::internal_error("block index out of range"))?;
        let mut shard_opts: Vec<Option<Vec<u8>>> = Vec::with_capacity(self.inner.volumes.len());
        for (i, vol) in self.inner.volumes.iter().enumerate() {
            let shard_path = Self::block_path(vol, bucket, key, &manifest.generation_id, block_idx);
            let verified = match tokio::fs::read(&shard_path).await {
                Ok(bytes) => {
                    let actual_hash = hex::encode(Sha256::digest(&bytes));
                    if block.shard_hashes.get(i).is_some_and(|h| *h == actual_hash)
                        && bytes.len() == block.shard_size
                    {
                        Some(bytes)
                    } else {
                        tracing::warn!(
                            bucket,
                            key,
                            block = block_idx,
                            drive = i,
                            "bitrot detected on shard; reconstructing from parity"
                        );
                        None
                    }
                }
                Err(_) => None,
            };
            shard_opts.push(verified);
        }
        let (payload, _) = self
            .reconstruct_block(manifest, block, shard_opts)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        Ok(payload)
    }

    async fn list_all_manifests_raw(&self, bucket: &str) -> Vec<ObjectManifest> {
        let mut by_key: BTreeMap<String, Vec<ObjectManifest>> = BTreeMap::new();
        for vol in &self.inner.volumes {
            let objs_dir = Self::bucket_dir(vol, bucket).join(OBJECTS_DIR);
            let Ok(mut rd) = tokio::fs::read_dir(&objs_dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let mpath = entry.path().join(MANIFEST_FILE);
                if let Ok(bytes) = tokio::fs::read(&mpath).await
                    && let Ok(m) = serde_json::from_slice::<ObjectManifest>(&bytes)
                {
                    by_key.entry(m.key.clone()).or_default().push(m);
                }
            }
        }
        by_key
            .into_values()
            .filter_map(|candidates| select_quorum_manifest(candidates, self.inner.data_shards))
            .collect()
    }

    async fn list_all_manifests(&self, bucket: &str) -> Vec<ObjectManifest> {
        self.list_all_manifests_raw(bucket)
            .await
            .into_iter()
            .filter(|m| !m.deleted)
            .collect()
    }

    async fn delete_object_locked(&self, bucket: &str, key: &str) -> Result<(), HandlerError> {
        let mut online_vols = 0usize;
        for vol in &self.inner.volumes {
            if Self::volume_online(vol).await {
                online_vols += 1;
            }
        }

        if online_vols == self.inner.volumes.len() {
            if !self.has_any_pinned_generation(bucket, key) {
                let mut removed = 0usize;
                for vol in &self.inner.volumes {
                    let odir = Self::object_dir(vol, bucket, key);
                    match tokio::fs::remove_dir_all(&odir).await {
                        Ok(()) => removed += 1,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => removed += 1,
                        Err(_) => {}
                    }
                }
                if removed == self.inner.volumes.len() {
                    return Ok(());
                }
            } else {
                let mut manifests_removed = 0usize;
                for vol in &self.inner.volumes {
                    let odir = Self::object_dir(vol, bucket, key);
                    let mpath = odir.join(MANIFEST_FILE);
                    match tokio::fs::remove_file(&mpath).await {
                        Ok(()) => {
                            let _ = sync_dir(&odir).await;
                            manifests_removed += 1;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            manifests_removed += 1;
                        }
                        Err(_) => {}
                    }
                    self.remove_all_object_blocks_on_vol(vol, bucket, key).await;
                }
                if manifests_removed == self.inner.volumes.len() {
                    return Ok(());
                }
            }
        }

        let (secs, nanos) = self.next_timestamp();
        let tombstone = ObjectManifest {
            key: key.to_owned(),
            size: 0,
            etag: String::new(),
            content_type: String::new(),
            last_modified_secs: secs,
            last_modified_nanos: nanos,
            generation_id: Uuid::now_v7().to_string(),
            deleted: true,
            data_shards: self.inner.data_shards,
            parity_shards: self.inner.parity_shards,
            block_size: BLOCK_SIZE,
            blocks: Vec::new(),
            user_metadata: BTreeMap::new(),
            tags: BTreeMap::new(),
        };
        self.commit_manifest(bucket, key, &tombstone).await?;
        for vol in &self.inner.volumes {
            self.remove_all_object_blocks_on_vol(vol, bucket, key).await;
        }
        Ok(())
    }

    async fn find_part_meta_and_path(
        &self,
        bucket: &str,
        upload_id: &str,
        part_number: i32,
    ) -> Option<(PathBuf, u64)> {
        let bin_name = format!("part-{part_number:05}.bin");
        let meta_name = format!("part-{part_number:05}.meta.json");
        let mut best: Option<ResolvedPart> = None;
        for vol in &self.inner.volumes {
            let dir = Self::upload_dir(vol, bucket, upload_id)?;
            let bin_path = dir.join(&bin_name);
            let Ok(file_meta) = tokio::fs::metadata(&bin_path).await else {
                continue;
            };
            if !file_meta.is_file() {
                continue;
            }
            let (ts_key, logical_size) = match tokio::fs::read(dir.join(&meta_name)).await {
                Ok(bytes) => match serde_json::from_slice::<PartMeta>(&bytes) {
                    Ok(pm) if pm.size == file_meta.len() => (part_version_key(&pm), pm.size),
                    _ => {
                        let dur = file_meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .unwrap_or_default();
                        ((dur.as_nanos(), dur.as_secs() as i64), file_meta.len())
                    }
                },
                Err(_) => {
                    let dur = file_meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .unwrap_or_default();
                    ((dur.as_nanos(), dur.as_secs() as i64), file_meta.len())
                }
            };
            if best.as_ref().is_none_or(|prev| ts_key > prev.version_key) {
                best = Some(ResolvedPart {
                    version_key: ts_key,
                    path: bin_path,
                    size: logical_size,
                });
            }
        }
        best.map(|p| (p.path, p.size))
    }

    async fn find_part_file(
        &self,
        bucket: &str,
        upload_id: &str,
        part_number: i32,
    ) -> Option<PathBuf> {
        self.find_part_meta_and_path(bucket, upload_id, part_number)
            .await
            .map(|(path, _)| path)
    }

    async fn remove_upload_dirs(&self, bucket: &str, upload_id: &str) {
        for vol in &self.inner.volumes {
            if let Some(dir) = Self::upload_dir(vol, bucket, upload_id) {
                let _ = tokio::fs::remove_dir_all(&dir).await;
            }
        }
    }

    async fn remove_upload_parts_in_dir(dir: &Path) {
        let Ok(mut rd) = tokio::fs::read_dir(dir).await else {
            return;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            if s.starts_with("part-") || s.starts_with(".tmp-") {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }

    async fn cleanup_or_tombstone_upload_by_dir(
        &self,
        bucket: &str,
        dir_name: &str,
        meta: &UploadMeta,
    ) -> Result<(), HandlerError> {
        let mut online_vols = 0usize;
        for vol in &self.inner.volumes {
            if Self::volume_online(vol).await {
                online_vols += 1;
            }
        }

        if online_vols == self.inner.volumes.len() {
            let mut removed = 0usize;
            for vol in &self.inner.volumes {
                let dir = Self::bucket_dir(vol, bucket)
                    .join(UPLOADS_DIR)
                    .join(dir_name);
                match tokio::fs::remove_dir_all(&dir).await {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => removed += 1,
                    Err(_) => {}
                }
            }
            if removed == self.inner.volumes.len() {
                return Ok(());
            }
        }

        let mut tombstone = meta.clone();
        tombstone.aborted_or_completed = true;
        let tombstone_bytes = serde_json::to_vec(&tombstone)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let mut written = 0usize;
        for vol in &self.inner.volumes {
            if !Self::volume_online(vol).await {
                continue;
            }
            let dir = Self::bucket_dir(vol, bucket)
                .join(UPLOADS_DIR)
                .join(dir_name);
            Self::remove_upload_parts_in_dir(&dir).await;
            if Self::atomic_write(&dir.join("meta.json"), &tombstone_bytes)
                .await
                .is_ok()
            {
                written += 1;
            }
        }
        if written < self.inner.write_quorum {
            return Err(HandlerError::internal_error(
                "failed to achieve multipart upload tombstone write quorum",
            ));
        }
        Ok(())
    }

    async fn cleanup_or_tombstone_upload(
        &self,
        bucket: &str,
        upload_id: &str,
        meta: &UploadMeta,
    ) -> Result<(), HandlerError> {
        let Some(dir_name) = Self::upload_dir_name(upload_id) else {
            return Ok(());
        };
        self.cleanup_or_tombstone_upload_by_dir(bucket, &dir_name, meta)
            .await
    }

    pub async fn gc_expired_uploads(&self, max_age: Duration) -> u64 {
        let now = SystemTime::now();
        let buckets = self.list_all_bucket_names().await;
        let mut reaped = 0u64;

        for bucket in buckets {
            let mut upload_dirs: BTreeSet<String> = BTreeSet::new();
            for vol in &self.inner.volumes {
                let udir = Self::bucket_dir(vol, &bucket).join(UPLOADS_DIR);
                let Ok(mut rd) = tokio::fs::read_dir(&udir).await else {
                    continue;
                };
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let fname = entry.file_name();
                    let Some(s) = fname.to_str() else { continue };
                    if s.starts_with("u-") {
                        upload_dirs.insert(s.to_owned());
                    }
                }
            }

            for dir_name in upload_dirs {
                let _bucket_guard = self.bucket_lock(&bucket).read().await;
                let _upload_guard = self.upload_lock_by_dir(&bucket, &dir_name).write().await;

                let mut candidates = Vec::with_capacity(self.inner.volumes.len());
                let mut last_activity: Option<SystemTime> = None;
                let update_activity = |latest: &mut Option<SystemTime>, cand: SystemTime| {
                    *latest = Some(match *latest {
                        Some(prev) if prev >= cand => prev,
                        _ => cand,
                    });
                };

                for vol in &self.inner.volumes {
                    let path = Self::bucket_dir(vol, &bucket)
                        .join(UPLOADS_DIR)
                        .join(&dir_name);
                    if let Ok(m) = tokio::fs::metadata(&path).await
                        && let Ok(mtime) = m.modified()
                    {
                        update_activity(&mut last_activity, mtime);
                    }
                    if let Ok(parts_m) = tokio::fs::metadata(path.join("parts")).await
                        && let Ok(mtime) = parts_m.modified()
                    {
                        update_activity(&mut last_activity, mtime);
                    }
                    if let Ok(bytes) = tokio::fs::read(path.join("meta.json")).await
                        && let Ok(meta) = serde_json::from_slice::<UploadMeta>(&bytes)
                    {
                        if meta.initiated_secs >= 0 {
                            update_activity(
                                &mut last_activity,
                                UNIX_EPOCH + Duration::from_secs(meta.initiated_secs as u64),
                            );
                        }
                        candidates.push(meta);
                    }
                    if let Ok(mut rd) = tokio::fs::read_dir(&path).await {
                        while let Ok(Some(entry)) = rd.next_entry().await {
                            let fname = entry.file_name();
                            let Some(s) = fname.to_str() else { continue };
                            if !s.starts_with("part-") {
                                continue;
                            }
                            if let Ok(em) = entry.metadata().await
                                && let Ok(mtime) = em.modified()
                            {
                                update_activity(&mut last_activity, mtime);
                            }
                            if s.ends_with(".meta.json")
                                && let Ok(bytes) = tokio::fs::read(entry.path()).await
                                && let Ok(pm) = serde_json::from_slice::<PartMeta>(&bytes)
                            {
                                if pm.last_modified_nanos > 0 {
                                    let secs = (pm.last_modified_nanos / 1_000_000_000) as u64;
                                    let nanos = (pm.last_modified_nanos % 1_000_000_000) as u32;
                                    update_activity(
                                        &mut last_activity,
                                        UNIX_EPOCH + Duration::new(secs, nanos),
                                    );
                                } else if pm.last_modified_secs >= 0 {
                                    update_activity(
                                        &mut last_activity,
                                        UNIX_EPOCH
                                            + Duration::from_secs(pm.last_modified_secs as u64),
                                    );
                                }
                            }
                        }
                    }
                }

                let quorum_meta = select_quorum_upload_meta(candidates, self.inner.data_shards);
                if let Some(ref meta) = quorum_meta
                    && meta.aborted_or_completed
                {
                    let mut online_vols = 0usize;
                    for vol in &self.inner.volumes {
                        if Self::volume_online(vol).await {
                            online_vols += 1;
                        }
                    }
                    if online_vols == self.inner.volumes.len() {
                        for vol in &self.inner.volumes {
                            let path = Self::bucket_dir(vol, &bucket)
                                .join(UPLOADS_DIR)
                                .join(&dir_name);
                            let _ = tokio::fs::remove_dir_all(&path).await;
                        }
                    }
                    continue;
                }

                let expired = if max_age.is_zero() {
                    last_activity.is_some()
                } else {
                    last_activity
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|age| age >= max_age)
                };
                if expired {
                    if let Some(ref meta) = quorum_meta {
                        if self
                            .cleanup_or_tombstone_upload_by_dir(&bucket, &dir_name, meta)
                            .await
                            .is_ok()
                        {
                            reaped = reaped.saturating_add(1);
                        }
                    } else {
                        let mut removed_any = false;
                        for vol in &self.inner.volumes {
                            let path = Self::bucket_dir(vol, &bucket)
                                .join(UPLOADS_DIR)
                                .join(&dir_name);
                            if tokio::fs::remove_dir_all(&path).await.is_ok() {
                                removed_any = true;
                            }
                        }
                        if removed_any {
                            reaped = reaped.saturating_add(1);
                        }
                    }
                }
            }
        }
        reaped
    }

    async fn upload_staged_bytes_by_dir(&self, bucket: &str, dir_name: &str) -> u64 {
        let mut by_meta: HashMap<i32, ((u128, i64), u64)> = HashMap::new();
        let mut by_bin: HashMap<i32, ((u128, i64), u64)> = HashMap::new();
        let mut part_nums: BTreeSet<i32> = BTreeSet::new();

        for vol in &self.inner.volumes {
            let path = Self::bucket_dir(vol, bucket)
                .join(UPLOADS_DIR)
                .join(dir_name);
            let Ok(mut rd) = tokio::fs::read_dir(&path).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let fname = entry.file_name();
                let Some(s) = fname.to_str() else { continue };
                if let Some(num_s) = s
                    .strip_prefix("part-")
                    .and_then(|r| r.strip_suffix(".meta.json"))
                    && let Ok(num) = num_s.parse::<i32>()
                    && let Ok(bytes) = tokio::fs::read(entry.path()).await
                    && let Ok(pm) = serde_json::from_slice::<PartMeta>(&bytes)
                {
                    part_nums.insert(num);
                    let key = part_version_key(&pm);
                    if by_meta.get(&num).is_none_or(|(old_k, _)| key > *old_k) {
                        by_meta.insert(num, (key, pm.size));
                    }
                } else if let Some(num_s) =
                    s.strip_prefix("part-").and_then(|r| r.strip_suffix(".bin"))
                    && let Ok(num) = num_s.parse::<i32>()
                    && let Ok(meta) = entry.metadata().await
                    && meta.is_file()
                {
                    part_nums.insert(num);
                    let dur = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .unwrap_or_default();
                    let key = (dur.as_nanos(), dur.as_secs() as i64);
                    if by_bin.get(&num).is_none_or(|(old_k, _)| key > *old_k) {
                        by_bin.insert(num, (key, meta.len()));
                    }
                }
            }
        }

        let mut total = 0u64;
        for num in part_nums {
            let sz = by_meta
                .get(&num)
                .map(|(_, s)| *s)
                .or_else(|| by_bin.get(&num).map(|(_, s)| *s))
                .unwrap_or(0);
            total = total.saturating_add(sz);
        }
        total
    }

    pub async fn bucket_usage_bytes(&self, bucket: &str) -> u64 {
        let mut total = self
            .list_all_manifests(bucket)
            .await
            .into_iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.size));

        let mut upload_dirs: BTreeSet<String> = BTreeSet::new();
        for vol in &self.inner.volumes {
            let udir = Self::bucket_dir(vol, bucket).join(UPLOADS_DIR);
            let Ok(mut rd) = tokio::fs::read_dir(&udir).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let fname = entry.file_name();
                let Some(s) = fname.to_str() else { continue };
                if s.starts_with("u-") {
                    upload_dirs.insert(s.to_owned());
                }
            }
        }

        for dir_name in upload_dirs {
            if let Some(meta) = self.read_upload_meta_raw_by_dir(bucket, &dir_name).await
                && meta.aborted_or_completed
            {
                continue;
            }
            total = total.saturating_add(self.upload_staged_bytes_by_dir(bucket, &dir_name).await);
        }
        total
    }

    pub async fn object_size_bytes(&self, bucket: &str, key: &str) -> Option<u64> {
        self.read_manifest(bucket, key).await.map(|m| m.size)
    }

    pub async fn object_size_bytes_versioned(
        &self,
        bucket: &str,
        key: &str,
        _version_id: Option<&str>,
    ) -> u64 {
        self.object_size_bytes(bucket, key).await.unwrap_or(0)
    }

    pub async fn part_size_bytes(&self, bucket: &str, upload_id: &str, part_number: i32) -> u64 {
        self.find_part_meta_and_path(bucket, upload_id, part_number)
            .await
            .map_or(0, |(_, size)| size)
    }

    pub async fn upload_staged_bytes(&self, bucket: &str, upload_id: &str) -> u64 {
        let Some(dir_name) = Self::upload_dir_name(upload_id) else {
            return 0;
        };
        if let Some(meta) = self.read_upload_meta_raw_by_dir(bucket, &dir_name).await
            && meta.aborted_or_completed
        {
            return 0;
        }
        self.upload_staged_bytes_by_dir(bucket, &dir_name).await
    }

    pub async fn is_bucket_versioned(&self, _bucket: &str) -> bool {
        false
    }

    pub async fn multipart_parts_size_bytes(
        &self,
        bucket: &BucketName,
        key: &ObjectKey,
        claim: &UploadIdClaim,
        part_numbers: &[i32],
    ) -> u64 {
        let Ok((upload_id, _)) = self.resolve_upload_meta(claim, bucket, key).await else {
            return 0;
        };
        let mut total = 0u64;
        for num in part_numbers {
            total = total.saturating_add(
                self.part_size_bytes(bucket.as_str(), &upload_id, *num)
                    .await,
            );
        }
        total
    }

    async fn scan_bucket_votes(&self) -> BTreeMap<String, (usize, usize)> {
        let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for vol in &self.inner.volumes {
            let Ok(mut rd) = tokio::fs::read_dir(vol).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let fname = entry.file_name();
                let Some(s) = fname.to_str() else { continue };
                if let Some(hex_part) = s.strip_prefix("b-")
                    && let Ok(raw) = hex::decode(hex_part)
                    && let Ok(name) = String::from_utf8(raw)
                    && entry.metadata().await.is_ok_and(|m| m.is_dir())
                {
                    let deleted = Self::bucket_dir_deleted_on_vol(vol, &name).await;
                    let slot = counts.entry(name).or_insert((0, 0));
                    if deleted {
                        slot.1 += 1;
                    } else {
                        slot.0 += 1;
                    }
                }
            }
        }
        counts
    }

    async fn list_all_bucket_names(&self) -> Vec<String> {
        self.scan_bucket_votes()
            .await
            .into_iter()
            .filter(|(_, (active, deleted))| *active >= self.inner.data_shards && active > deleted)
            .map(|(name, _)| name)
            .collect()
    }

    pub async fn heal(&self, bucket_filter: Option<&str>) -> Result<HealReport> {
        let mut report = HealReport {
            backend: "ecstore".into(),
            objects_scanned: 0,
            objects_healed: 0,
            shards_repaired: 0,
            objects_failed: 0,
        };
        let (target_bucket, target_prefix) = match bucket_filter {
            Some(spec) => match spec.split_once('/') {
                Some((b, p)) => (Some(b), Some(p)),
                None => (Some(spec), None),
            },
            None => (None, None),
        };

        let mut all_online = true;
        for vol in &self.inner.volumes {
            if !Self::volume_online(vol).await {
                all_online = false;
                break;
            }
        }

        let bucket_votes = self.scan_bucket_votes().await;
        if all_online {
            for (bucket, (active, deleted)) in &bucket_votes {
                if let Some(tb) = target_bucket
                    && bucket != tb
                {
                    continue;
                }
                if *deleted >= self.inner.data_shards && deleted >= active {
                    let _bucket_guard = self.bucket_lock(bucket).write().await;
                    if !self.bucket_exists(bucket).await {
                        for vol in &self.inner.volumes {
                            let _ = tokio::fs::remove_dir_all(Self::bucket_dir(vol, bucket)).await;
                        }
                    }
                }
            }
        }

        let buckets: Vec<String> = bucket_votes
            .into_iter()
            .filter(|(_, (active, deleted))| *active >= self.inner.data_shards && active > deleted)
            .map(|(name, _)| name)
            .collect();

        for bucket in buckets {
            if let Some(tb) = target_bucket
                && bucket != tb
            {
                continue;
            }
            let _bucket_guard = self.bucket_lock(&bucket).read().await;
            if !self.bucket_exists(&bucket).await {
                continue;
            }
            for vol in &self.inner.volumes {
                if !Self::volume_online(vol).await {
                    continue;
                }
                let bdir = Self::bucket_dir(vol, &bucket);
                let _ = tokio::fs::remove_file(bdir.join(BUCKET_DELETED_FILE)).await;
                let _ = tokio::fs::create_dir_all(bdir.join(OBJECTS_DIR)).await;
                let _ = tokio::fs::create_dir_all(bdir.join(UPLOADS_DIR)).await;
            }
            self.heal_lifecycle_record(&bucket).await;
            let candidates = self.list_all_manifests_raw(&bucket).await;
            for candidate in candidates {
                if let Some(tp) = target_prefix
                    && !candidate.key.starts_with(tp)
                {
                    continue;
                }
                let _obj_guard = self.object_lock(&bucket, &candidate.key).write().await;
                let Some(manifest) = self.read_manifest_raw(&bucket, &candidate.key).await else {
                    continue;
                };
                report.objects_scanned += 1;
                let manifest_bytes = serde_json::to_vec(&manifest)?;
                let mut obj_repaired = false;
                let mut obj_failed = false;

                if manifest.deleted {
                    let mut online_vols = 0usize;
                    for vol in &self.inner.volumes {
                        if Self::volume_online(vol).await {
                            online_vols += 1;
                        }
                    }
                    if online_vols == self.inner.volumes.len()
                        && !self.has_any_pinned_generation(&bucket, &manifest.key)
                    {
                        let mut purged = 0usize;
                        for vol in &self.inner.volumes {
                            let odir = Self::object_dir(vol, &bucket, &manifest.key);
                            match tokio::fs::remove_dir_all(&odir).await {
                                Ok(()) => purged += 1,
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    purged += 1;
                                }
                                Err(_) => {}
                            }
                        }
                        if purged == self.inner.volumes.len() {
                            report.objects_healed += 1;
                            continue;
                        }
                    }
                    for vol in &self.inner.volumes {
                        if !Self::volume_online(vol).await {
                            continue;
                        }
                        self.remove_all_object_blocks_on_vol(vol, &bucket, &manifest.key)
                            .await;
                        let mpath =
                            Self::object_dir(vol, &bucket, &manifest.key).join(MANIFEST_FILE);
                        let needs_write = match tokio::fs::read(&mpath).await {
                            Ok(existing) => existing != manifest_bytes,
                            Err(_) => true,
                        };
                        if needs_write && Self::atomic_write(&mpath, &manifest_bytes).await.is_ok()
                        {
                            obj_repaired = true;
                        }
                    }
                    if obj_repaired {
                        report.objects_healed += 1;
                    }
                    continue;
                }

                for (block_idx, block) in manifest.blocks.iter().enumerate() {
                    let mut shard_opts: Vec<Option<Vec<u8>>> =
                        Vec::with_capacity(self.inner.volumes.len());
                    let mut degraded = Vec::new();
                    for (i, vol) in self.inner.volumes.iter().enumerate() {
                        let spath = Self::block_path(
                            vol,
                            &bucket,
                            &manifest.key,
                            &manifest.generation_id,
                            block_idx,
                        );
                        let shard_ok = match tokio::fs::read(&spath).await {
                            Ok(bytes) => {
                                let hash = hex::encode(Sha256::digest(&bytes));
                                if block.shard_hashes.get(i).is_some_and(|h| *h == hash)
                                    && bytes.len() == block.shard_size
                                {
                                    Some(bytes)
                                } else {
                                    None
                                }
                            }
                            Err(_) => None,
                        };
                        if shard_ok.is_none() {
                            degraded.push(i);
                        }
                        shard_opts.push(shard_ok);
                    }
                    if degraded.is_empty() {
                        continue;
                    }
                    match self.reconstruct_block(&manifest, block, shard_opts) {
                        Ok((_, shards)) => {
                            for idx in degraded {
                                if !Self::volume_online(&self.inner.volumes[idx]).await {
                                    continue;
                                }
                                let spath = Self::block_path(
                                    &self.inner.volumes[idx],
                                    &bucket,
                                    &manifest.key,
                                    &manifest.generation_id,
                                    block_idx,
                                );
                                if Self::atomic_write(&spath, &shards[idx]).await.is_ok() {
                                    report.shards_repaired += 1;
                                    obj_repaired = true;
                                }
                            }
                        }
                        Err(_) => {
                            obj_failed = true;
                            break;
                        }
                    }
                }

                if !obj_failed {
                    for vol in &self.inner.volumes {
                        if !Self::volume_online(vol).await {
                            continue;
                        }
                        let mpath =
                            Self::object_dir(vol, &bucket, &manifest.key).join(MANIFEST_FILE);
                        let needs_write = match tokio::fs::read(&mpath).await {
                            Ok(existing) => existing != manifest_bytes,
                            Err(_) => true,
                        };
                        if needs_write && Self::atomic_write(&mpath, &manifest_bytes).await.is_ok()
                        {
                            obj_repaired = true;
                        }
                    }
                    self.cleanup_old_generations(&bucket, &manifest.key, &manifest.generation_id)
                        .await;
                }

                if obj_failed {
                    report.objects_failed += 1;
                } else if obj_repaired {
                    report.objects_healed += 1;
                }
            }
        }
        Ok(report)
    }

    pub async fn topology(&self) -> TopologyReport {
        let mut drives = Vec::with_capacity(self.inner.volumes.len());
        let mut online_drives = 0usize;
        for (index, vol) in self.inner.volumes.iter().enumerate() {
            let online = tokio::fs::metadata(vol).await.is_ok_and(|m| m.is_dir());
            let probe = vol.join(format!(".silo-probe-{}", Uuid::new_v4()));
            let writable = if online {
                let mut guard = TempFileGuard::new(probe.clone());
                let ok = tokio::fs::write(&probe, b"ok").await.is_ok();
                guard.remove_now().await;
                ok
            } else {
                false
            };
            if online {
                online_drives += 1;
            }
            drives.push(DriveStatus {
                index,
                path: vol.display().to_string(),
                online,
                writable,
            });
        }
        TopologyReport {
            backend: "ecstore".into(),
            data_shards: self.inner.data_shards,
            parity_shards: self.inner.parity_shards,
            total_drives: self.inner.volumes.len(),
            online_drives,
            drives,
        }
    }
}

fn no_such_bucket() -> HandlerError {
    HandlerErrorContext::missing_bucket().into()
}

fn no_such_key(key: &str) -> HandlerError {
    match ObjectKey::new(key.to_owned()) {
        Ok(k) => HandlerErrorContext::missing_object_for(
            k,
            MissingObject::Key,
            ResourceVisibility::Visible,
        )
        .into(),
        Err(_) => HandlerError::internal_error("invalid object key"),
    }
}

fn make_etag(raw: &str) -> Result<ETag, HandlerError> {
    let stripped = raw.trim().trim_matches('"').to_owned();
    ETag::new(stripped).map_err(|_| HandlerError::internal_error("invalid stored etag"))
}

fn etag_matches(header: &str, stored_hex: &str) -> bool {
    let h = header.trim();
    if h == "*" {
        return true;
    }
    h.trim_matches('"') == stored_hex.trim_matches('"')
}

fn check_read_preconditions(
    manifest: &ObjectManifest,
    if_match: Option<&str>,
    if_unmodified_since: Option<Timestamp>,
    if_none_match: Option<&str>,
    if_modified_since: Option<Timestamp>,
) -> Result<(), HandlerError> {
    if let Some(im) = if_match {
        if !etag_matches(im, &manifest.etag) {
            return Err(HandlerError::new(
                ErrorCode::PRECONDITION_FAILED,
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    } else if let Some(ius) = if_unmodified_since
        && manifest.last_modified_secs > ius.secs()
    {
        return Err(HandlerError::new(
            ErrorCode::PRECONDITION_FAILED,
            "At least one of the pre-conditions you specified did not hold",
        ));
    }

    if let Some(inm) = if_none_match {
        if etag_matches(inm, &manifest.etag) {
            return Err(HandlerError::new(ErrorCode::NOT_MODIFIED, "Not Modified"));
        }
    } else if let Some(ims) = if_modified_since
        && manifest.last_modified_secs <= ims.secs()
    {
        return Err(HandlerError::new(ErrorCode::NOT_MODIFIED, "Not Modified"));
    }

    Ok(())
}

fn parse_byte_range(header: &str, total_len: u64) -> Result<Option<(u64, u64)>, HandlerError> {
    let spec = header
        .strip_prefix("bytes=")
        .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_RANGE, "invalid Range header"))?;
    if spec.contains(',') {
        return Ok(None);
    }
    let first = spec.trim();
    let (start_s, end_s) = first
        .split_once('-')
        .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_RANGE, "invalid Range header"))?;
    if total_len == 0 {
        return Err(HandlerError::new(ErrorCode::INVALID_RANGE, "empty object"));
    }
    if start_s.is_empty() {
        let suffix: u64 = end_s
            .parse()
            .map_err(|_| HandlerError::new(ErrorCode::INVALID_RANGE, "invalid suffix range"))?;
        if suffix == 0 {
            return Err(HandlerError::new(ErrorCode::INVALID_RANGE, "zero suffix"));
        }
        let start = total_len.saturating_sub(suffix);
        return Ok(Some((start, total_len - 1)));
    }
    let start: u64 = start_s
        .parse()
        .map_err(|_| HandlerError::new(ErrorCode::INVALID_RANGE, "invalid range start"))?;
    if start >= total_len {
        return Err(HandlerError::new(
            ErrorCode::INVALID_RANGE,
            "range start exceeds object size",
        ));
    }
    let end: u64 = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s
            .parse::<u64>()
            .map_err(|_| HandlerError::new(ErrorCode::INVALID_RANGE, "invalid range end"))?
            .min(total_len - 1)
    };
    if end < start {
        return Err(HandlerError::new(
            ErrorCode::INVALID_RANGE,
            "range end before start",
        ));
    }
    Ok(Some((start, end)))
}

struct PaginatedListing {
    contents: Vec<Object>,
    common_prefixes: Vec<CommonPrefix>,
    is_truncated: bool,
    next_cursor: Option<String>,
}

fn paginate_manifests(
    manifests: Vec<ObjectManifest>,
    prefix: &str,
    cursor: &str,
    delimiter: Option<&str>,
    max_keys: usize,
) -> PaginatedListing {
    if max_keys == 0 {
        return PaginatedListing {
            contents: Vec::new(),
            common_prefixes: Vec::new(),
            is_truncated: false,
            next_cursor: None,
        };
    }

    let delim = delimiter.filter(|d| !d.is_empty());
    let mut contents = Vec::new();
    let mut common_set = BTreeSet::new();
    let mut is_truncated = false;
    let mut last_cursor: Option<String> = None;

    for m in manifests {
        if !m.key.starts_with(prefix) {
            continue;
        }
        if let Some(d) = delim {
            let rest = &m.key[prefix.len()..];
            if let Some(pos) = rest.find(d) {
                let cp = format!("{prefix}{}", &rest[..pos + d.len()]);
                if !cursor.is_empty() && cp.as_str() <= cursor {
                    continue;
                }
                if common_set.contains(&cp) {
                    continue;
                }
                if contents.len() + common_set.len() >= max_keys {
                    is_truncated = true;
                    break;
                }
                last_cursor = Some(cp.clone());
                common_set.insert(cp);
                continue;
            }
        }
        if !cursor.is_empty() && m.key.as_str() <= cursor {
            continue;
        }
        if contents.len() + common_set.len() >= max_keys {
            is_truncated = true;
            break;
        }
        if let Ok(obj_key) = ObjectKey::new(m.key) {
            last_cursor = Some(obj_key.as_str().to_owned());
            contents.push(Object {
                key: obj_key,
                last_modified: Timestamp::from_secs(m.last_modified_secs),
                e_tag: make_etag(&m.etag).ok(),
                size: m.size as i64,
                ..Object::default()
            });
        }
    }

    let common_prefixes = common_set
        .into_iter()
        .map(|p| CommonPrefix { prefix: p })
        .collect();
    let next_cursor = if is_truncated { last_cursor } else { None };
    PaginatedListing {
        contents,
        common_prefixes,
        is_truncated,
        next_cursor,
    }
}

impl Handler<ListBuckets> for EcStoreBackend {
    async fn call(&self, request: Req<ListBuckets>) -> HandlerResult<ListBuckets> {
        let input = request.into_input();
        let names = self.list_all_bucket_names().await;
        let mut buckets = Vec::new();
        for name in names {
            if let Some(ref prefix) = input.prefix
                && !name.starts_with(prefix)
            {
                continue;
            }
            if let Ok(bn) = BucketName::new(name.clone()) {
                let mut ctime = 0i64;
                for vol in &self.inner.volumes {
                    if let Ok(meta) = tokio::fs::metadata(Self::bucket_dir(vol, &name)).await
                        && let Ok(modified) = meta.modified()
                        && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
                    {
                        ctime = dur.as_secs() as i64;
                        break;
                    }
                }
                buckets.push(Bucket {
                    name: bn,
                    creation_date: Timestamp::from_secs(ctime),
                    bucket_region: Some(self.inner.region.clone()),
                    bucket_arn: None,
                });
            }
        }
        Ok(Resp::new(ListBucketsOutput {
            buckets,
            owner: Owner::default(),
            prefix: input.prefix,
            continuation_token: None,
        }))
    }
}

impl Handler<CreateBucket> for EcStoreBackend {
    async fn call(&self, request: Req<CreateBucket>) -> HandlerResult<CreateBucket> {
        enum PriorBucketState {
            Missing,
            Tombstoned(Vec<u8>),
            Active,
        }

        let bucket = request.input().bucket.as_str().to_owned();
        let _bucket_guard = self.bucket_lock(&bucket).write().await;
        if self.bucket_exists(&bucket).await {
            return Err(HandlerError::new(
                ErrorCode::BUCKET_ALREADY_EXISTS,
                "The requested bucket name is not available.",
            ));
        }

        let mut modified: Vec<(usize, PriorBucketState)> = Vec::new();
        let mut created = 0usize;
        for (idx, vol) in self.inner.volumes.iter().enumerate() {
            if !Self::volume_online(vol).await {
                continue;
            }
            let bdir = Self::bucket_dir(vol, &bucket);
            let marker_path = bdir.join(BUCKET_DELETED_FILE);
            let prior = if !tokio::fs::metadata(&bdir).await.is_ok_and(|m| m.is_dir()) {
                PriorBucketState::Missing
            } else if let Ok(bytes) = tokio::fs::read(&marker_path).await {
                PriorBucketState::Tombstoned(bytes)
            } else {
                PriorBucketState::Active
            };

            if matches!(prior, PriorBucketState::Tombstoned(_)) {
                let _ = tokio::fs::remove_file(&marker_path).await;
            }
            if tokio::fs::create_dir_all(bdir.join(OBJECTS_DIR))
                .await
                .is_ok()
                && tokio::fs::create_dir_all(bdir.join(UPLOADS_DIR))
                    .await
                    .is_ok()
            {
                created += 1;
                modified.push((idx, prior));
            } else if !matches!(prior, PriorBucketState::Active) {
                modified.push((idx, prior));
            }
        }
        if created < self.inner.write_quorum {
            for (idx, prior) in modified {
                let bdir = Self::bucket_dir(&self.inner.volumes[idx], &bucket);
                match prior {
                    PriorBucketState::Missing => {
                        let _ = tokio::fs::remove_dir_all(&bdir).await;
                    }
                    PriorBucketState::Tombstoned(bytes) => {
                        let _ = tokio::fs::remove_dir_all(bdir.join(OBJECTS_DIR)).await;
                        let _ = tokio::fs::remove_dir_all(bdir.join(UPLOADS_DIR)).await;
                        let _ = Self::atomic_write(&bdir.join(BUCKET_DELETED_FILE), &bytes).await;
                    }
                    PriorBucketState::Active => {}
                }
            }
            return Err(HandlerError::internal_error(
                "failed to create bucket quorum",
            ));
        }
        let lc_tombstone = EcLifecycleRecord {
            updated_nanos: now_nanos(),
            deleted: true,
            xml: String::new(),
            minimum_object_size: None,
        };
        let _ = self.write_lifecycle_record(&bucket, &lc_tombstone).await;
        Ok(Resp::new(CreateBucketOutput {
            location: Some(format!("/{bucket}")),
        }))
    }
}

impl Handler<HeadBucket> for EcStoreBackend {
    async fn call(&self, request: Req<HeadBucket>) -> HandlerResult<HeadBucket> {
        self.require_bucket(request.input().bucket.as_str()).await?;
        Ok(Resp::new(HeadBucketOutput {
            bucket_region: self.inner.region.clone(),
        }))
    }
}

impl Handler<GetBucketLocation> for EcStoreBackend {
    async fn call(&self, request: Req<GetBucketLocation>) -> HandlerResult<GetBucketLocation> {
        self.require_bucket(request.input().bucket.as_str()).await?;
        let constraint = if self.inner.region == "us-east-1" {
            None
        } else {
            Some(LocationConstraint::custom(self.inner.region.clone()))
        };
        Ok(Resp::new(GetBucketLocationOutput {
            location_constraint: constraint,
        }))
    }
}

impl Handler<DeleteBucket> for EcStoreBackend {
    async fn call(&self, request: Req<DeleteBucket>) -> HandlerResult<DeleteBucket> {
        let bucket = request.input().bucket.as_str().to_owned();
        let _bucket_guard = self.bucket_lock(&bucket).write().await;
        self.require_bucket(&bucket).await?;
        if !self.list_all_manifests(&bucket).await.is_empty() {
            return Err(HandlerError::new(
                ErrorCode::BUCKET_NOT_EMPTY,
                "The bucket you tried to delete is not empty.",
            ));
        }

        let mut online_vols = 0usize;
        for vol in &self.inner.volumes {
            if Self::volume_online(vol).await {
                online_vols += 1;
            }
        }

        if online_vols == self.inner.volumes.len() {
            let mut removed = 0usize;
            for vol in &self.inner.volumes {
                match tokio::fs::remove_dir_all(Self::bucket_dir(vol, &bucket)).await {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => removed += 1,
                    Err(_) => {}
                }
            }
            if removed == self.inner.volumes.len() {
                return Ok(Resp::new(DeleteBucketOutput::default()));
            }
        }

        let lc_tombstone_bytes = serde_json::to_vec(&EcLifecycleRecord {
            updated_nanos: now_nanos(),
            deleted: true,
            xml: String::new(),
            minimum_object_size: None,
        })
        .ok();
        let mut tombstoned = 0usize;
        for vol in &self.inner.volumes {
            if !Self::volume_online(vol).await {
                continue;
            }
            let bdir = Self::bucket_dir(vol, &bucket);
            let _ = tokio::fs::remove_dir_all(bdir.join(OBJECTS_DIR)).await;
            let _ = tokio::fs::remove_dir_all(bdir.join(UPLOADS_DIR)).await;
            if let Some(ref lc_bytes) = lc_tombstone_bytes {
                let _ = Self::atomic_write(&bdir.join(LIFECYCLE_FILE), lc_bytes).await;
            }
            if Self::atomic_write(&bdir.join(BUCKET_DELETED_FILE), b"deleted")
                .await
                .is_ok()
            {
                tombstoned += 1;
            }
        }
        if tombstoned < self.inner.write_quorum {
            return Err(HandlerError::internal_error(
                "failed to achieve delete bucket quorum",
            ));
        }
        Ok(Resp::new(DeleteBucketOutput::default()))
    }
}

impl Handler<PutObject> for EcStoreBackend {
    async fn call(&self, request: Req<PutObject>) -> HandlerResult<PutObject> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();

        self.require_bucket(bucket).await?;

        let content_type = input
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let user_metadata: BTreeMap<String, String> = input.metadata.into_iter().collect();
        let tags = parse_tagging_header(input.tagging.as_deref());

        let generation_id = Uuid::now_v7().to_string();
        let mut gen_guard =
            UncommittedGenerationGuard::new(&self.inner, bucket, key, &generation_id);

        let mut md5 = Md5::new();
        let mut total_size = 0u64;
        let mut blocks = Vec::new();
        let mut buf = Vec::with_capacity(BLOCK_SIZE.min(64 * 1024));

        let write_result: Result<(), HandlerError> = async {
            if let Some(stream) = input.body {
                let mut body = stream.into_body();
                while let Some(frame_res) = body.frame().await {
                    let frame = frame_res.map_err(|_| {
                        HandlerError::new(ErrorCode::INCOMPLETE_BODY, "incomplete request body")
                    })?;
                    if let Ok(mut chunk) = frame.into_data() {
                        while !chunk.is_empty() {
                            let space = BLOCK_SIZE - buf.len();
                            let take = space.min(chunk.len());
                            let slice = chunk.split_to(take);
                            md5.update(&slice);
                            buf.extend_from_slice(&slice);
                            total_size += take as u64;
                            if buf.len() == BLOCK_SIZE {
                                let bmeta = self
                                    .write_block(bucket, key, &generation_id, blocks.len(), &buf)
                                    .await?;
                                blocks.push(bmeta);
                                buf.clear();
                            }
                        }
                    }
                }
            }
            if !buf.is_empty() {
                let bmeta = self
                    .write_block(bucket, key, &generation_id, blocks.len(), &buf)
                    .await?;
                blocks.push(bmeta);
                buf.clear();
            }
            Ok(())
        }
        .await;

        if let Err(err) = write_result {
            gen_guard.abort_now().await;
            return Err(err);
        }

        let bucket_guard = self.bucket_lock_arc(bucket).read_owned().await;
        let obj_guard = self.object_lock_arc(bucket, key).write_owned().await;
        if let Err(err) = self.require_bucket(bucket).await {
            gen_guard.abort_now().await;
            return Err(err);
        }

        let etag_hex = hex::encode(md5.finalize());
        let (last_modified_secs, last_modified_nanos) = self.next_timestamp();
        let manifest = ObjectManifest {
            key: key.to_owned(),
            size: total_size,
            etag: etag_hex.clone(),
            content_type,
            last_modified_secs,
            last_modified_nanos,
            generation_id,
            deleted: false,
            data_shards: self.inner.data_shards,
            parity_shards: self.inner.parity_shards,
            block_size: BLOCK_SIZE,
            blocks,
            user_metadata,
            tags,
        };

        let in_flight_pin = gen_guard.take_for_commit();
        self.commit_generation_non_cancellable(CommitGenerationTask {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            manifest,
            in_flight_pin,
            bucket_guard,
            obj_guard,
            upload_cleanup: None,
        })
        .await?;

        Ok(Resp::new(PutObjectOutput {
            e_tag: make_etag(&etag_hex)?,
            ..PutObjectOutput::default()
        }))
    }
}

impl Handler<GetObject> for EcStoreBackend {
    async fn call(&self, request: Req<GetObject>) -> HandlerResult<GetObject> {
        let input = request.into_input();
        let bucket = input.bucket.as_str().to_owned();
        let key = input.key.as_str().to_owned();
        self.require_bucket(&bucket).await?;

        let (manifest, gen_pin) = {
            let _obj_guard = self.object_lock(&bucket, &key).read().await;
            let manifest = self
                .read_manifest(&bucket, &key)
                .await
                .ok_or_else(|| no_such_key(&key))?;
            let pin = GenerationPin::acquire(&self.inner, &bucket, &key, &manifest.generation_id);
            (manifest, pin)
        };

        check_read_preconditions(
            &manifest,
            input.if_match.as_deref(),
            input.if_unmodified_since,
            input.if_none_match.as_deref(),
            input.if_modified_since,
        )?;

        let parsed_range = match input.range {
            Some(ref range_hdr) => parse_byte_range(range_hdr.as_str(), manifest.size)?,
            None => None,
        };

        let (status, range_start, range_end, content_range) =
            if let Some((start, end)) = parsed_range {
                let cr = format!("bytes {start}-{end}/{}", manifest.size);
                (206u16, start, end, Some(cr))
            } else if manifest.size == 0 {
                let output = GetObjectOutput {
                    body: Some(ByteStream::from_bytes(Bytes::new())),
                    content_length: Some(0),
                    content_type: Some(manifest.content_type),
                    content_range: None,
                    accept_ranges: Some("bytes".to_owned()),
                    e_tag: Some(make_etag(&manifest.etag)?),
                    last_modified: Some(Timestamp::from_secs(manifest.last_modified_secs)),
                    metadata: manifest.user_metadata.into_iter().collect(),
                    ..GetObjectOutput::default()
                };
                return Ok(Resp::with_status(output, 200));
            } else {
                (200u16, 0, manifest.size - 1, None)
            };

        let out_len = range_end - range_start + 1;
        let block_size = manifest.block_size.max(1) as u64;
        let first_block = (range_start / block_size) as usize;
        let last_block = (range_end / block_size) as usize;

        let first_data = self
            .read_block(&bucket, &key, &manifest, first_block)
            .await?;
        let first_offset = (range_start % block_size) as usize;
        let first_end = if first_block == last_block {
            ((range_end % block_size) as usize + 1).min(first_data.len())
        } else {
            first_data.len()
        };
        if first_offset > first_end || first_end > first_data.len() {
            return Err(HandlerError::internal_error(
                "computed byte range exceeds reconstructed block length",
            ));
        }
        let first_chunk = Bytes::copy_from_slice(&first_data[first_offset..first_end]);

        let body_stream = if first_block == last_block {
            drop(gen_pin);
            ByteStream::from_bytes(first_chunk)
        } else {
            let (tx, rx) = mpsc::channel::<Result<Bytes, StreamError>>(2);
            let reader = self.clone();
            let manifest_clone = manifest.clone();
            let bucket_clone = bucket.clone();
            let key_clone = key.clone();
            tokio::spawn(async move {
                let _pin = gen_pin;
                if tx.send(Ok(first_chunk)).await.is_err() {
                    return;
                }
                for bidx in (first_block + 1)..=last_block {
                    match reader
                        .read_block(&bucket_clone, &key_clone, &manifest_clone, bidx)
                        .await
                    {
                        Ok(block_bytes) => {
                            let end = if bidx == last_block {
                                ((range_end % block_size) as usize + 1).min(block_bytes.len())
                            } else {
                                block_bytes.len()
                            };
                            let chunk = if end == block_bytes.len() {
                                Bytes::from(block_bytes)
                            } else {
                                Bytes::copy_from_slice(&block_bytes[..end])
                            };
                            if tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            let _ = tx.send(Err(StreamError::incomplete_body())).await;
                            return;
                        }
                    }
                }
            });
            ByteStream::new(Box::pin(ChannelPayloadStream {
                rx,
                remaining: out_len,
                ended: false,
            }))
            .map_err(|_| HandlerError::internal_error("failed to initialize response stream"))?
        };

        let output = GetObjectOutput {
            body: Some(body_stream),
            content_length: Some(out_len as i64),
            content_type: Some(manifest.content_type),
            content_range,
            accept_ranges: Some("bytes".to_owned()),
            e_tag: Some(make_etag(&manifest.etag)?),
            last_modified: Some(Timestamp::from_secs(manifest.last_modified_secs)),
            metadata: manifest.user_metadata.into_iter().collect(),
            ..GetObjectOutput::default()
        };
        Ok(Resp::with_status(output, status))
    }
}

impl Handler<HeadObject> for EcStoreBackend {
    async fn call(&self, request: Req<HeadObject>) -> HandlerResult<HeadObject> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();
        self.require_bucket(bucket).await?;
        let _obj_guard = self.object_lock(bucket, key).read().await;
        let manifest = self
            .read_manifest(bucket, key)
            .await
            .ok_or_else(|| no_such_key(key))?;
        check_read_preconditions(
            &manifest,
            input.if_match.as_deref(),
            input.if_unmodified_since,
            input.if_none_match.as_deref(),
            input.if_modified_since,
        )?;
        Ok(Resp::new(HeadObjectOutput {
            content_length: Some(manifest.size as i64),
            content_type: Some(manifest.content_type),
            accept_ranges: Some("bytes".to_owned()),
            e_tag: Some(make_etag(&manifest.etag)?),
            last_modified: Some(Timestamp::from_secs(manifest.last_modified_secs)),
            metadata: manifest.user_metadata.into_iter().collect(),
            ..HeadObjectOutput::default()
        }))
    }
}

impl Handler<DeleteObject> for EcStoreBackend {
    async fn call(&self, request: Req<DeleteObject>) -> HandlerResult<DeleteObject> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        let _obj_guard = self.object_lock(bucket, key).write().await;
        self.require_bucket(bucket).await?;
        self.delete_object_locked(bucket, key).await?;
        Ok(Resp::new(DeleteObjectOutput::default()))
    }
}

impl Handler<DeleteObjects> for EcStoreBackend {
    async fn call(&self, request: Req<DeleteObjects>) -> HandlerResult<DeleteObjects> {
        let entries = request
            .resources()
            .resolve_objects(request.read_proof())
            .ok_or_else(|| {
                HandlerError::internal_error("the delete authorization proof did not match")
            })?
            .cloned()
            .collect::<Vec<_>>();
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        self.require_bucket(bucket).await?;
        let mut deleted = Vec::new();
        for entry in entries {
            let key_str = entry.key.as_str().to_owned();
            let _obj_guard = self.object_lock(bucket, &key_str).write().await;
            self.delete_object_locked(bucket, &key_str).await?;
            if !input.delete.quiet.unwrap_or(false) {
                deleted.push(DeletedObject {
                    key: ObjectKey::new(key_str).ok(),
                    version_id: entry.version_id,
                    ..DeletedObject::default()
                });
            }
        }
        Ok(Resp::new(DeleteObjectsOutput {
            deleted,
            ..DeleteObjectsOutput::default()
        }))
    }
}

impl Handler<CopyObject> for EcStoreBackend {
    async fn call(&self, request: Req<CopyObject>) -> HandlerResult<CopyObject> {
        let source = request
            .resources()
            .source()
            .resolve(request.read_proof())
            .ok_or_else(|| {
                HandlerError::internal_error("the copy-source authorization proof did not match")
            })?;
        let src_bucket = source
            .bucket()
            .ok_or_else(|| {
                HandlerError::new(ErrorCode::INVALID_ARGUMENT, "unsupported copy source")
            })?
            .as_str()
            .to_owned();
        let src_key = source.key().as_str().to_owned();
        let input = request.into_input();
        let dst_bucket = input.bucket.as_str();
        let dst_key = input.key.as_str();

        let replace_metadata = match input
            .metadata_directive
            .as_ref()
            .map(MetadataDirective::as_str)
        {
            None | Some("COPY") => false,
            Some("REPLACE") => true,
            Some(_) => {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_ARGUMENT,
                    "x-amz-metadata-directive must be COPY or REPLACE",
                ));
            }
        };

        self.require_bucket(dst_bucket).await?;
        let (src_manifest, src_pin) = {
            let _src_bucket_guard = self.bucket_lock(&src_bucket).read().await;
            let _src_obj_guard = self.object_lock(&src_bucket, &src_key).read().await;
            let src_manifest = self
                .read_manifest(&src_bucket, &src_key)
                .await
                .ok_or_else(|| HandlerError::as_copy_source_refusal(no_such_key(&src_key)))?;
            let pin = GenerationPin::acquire(
                &self.inner,
                &src_bucket,
                &src_key,
                &src_manifest.generation_id,
            );
            (src_manifest, pin)
        };

        let generation_id = Uuid::now_v7().to_string();
        let mut gen_guard =
            UncommittedGenerationGuard::new(&self.inner, dst_bucket, dst_key, &generation_id);

        let mut md5 = Md5::new();
        let mut dst_blocks = Vec::with_capacity(src_manifest.blocks.len());
        let mut buf = Vec::with_capacity(BLOCK_SIZE.min(64 * 1024));

        let copy_res: Result<(), HandlerError> = async {
            for bidx in 0..src_manifest.blocks.len() {
                let data = self
                    .read_block(&src_bucket, &src_key, &src_manifest, bidx)
                    .await
                    .map_err(HandlerError::as_copy_source_refusal)?;
                let mut offset = 0usize;
                while offset < data.len() {
                    let take = (BLOCK_SIZE - buf.len()).min(data.len() - offset);
                    let slice = &data[offset..offset + take];
                    md5.update(slice);
                    buf.extend_from_slice(slice);
                    offset += take;
                    if buf.len() == BLOCK_SIZE {
                        let bmeta = self
                            .write_block(
                                dst_bucket,
                                dst_key,
                                &generation_id,
                                dst_blocks.len(),
                                &buf,
                            )
                            .await?;
                        dst_blocks.push(bmeta);
                        buf.clear();
                    }
                }
            }
            if !buf.is_empty() {
                let bmeta = self
                    .write_block(dst_bucket, dst_key, &generation_id, dst_blocks.len(), &buf)
                    .await?;
                dst_blocks.push(bmeta);
                buf.clear();
            }
            Ok(())
        }
        .await;

        drop(src_pin);

        if let Err(err) = copy_res {
            gen_guard.abort_now().await;
            return Err(err);
        }

        let bucket_guard = self.bucket_lock_arc(dst_bucket).read_owned().await;
        let obj_guard = self
            .object_lock_arc(dst_bucket, dst_key)
            .write_owned()
            .await;
        if let Err(err) = self.require_bucket(dst_bucket).await {
            gen_guard.abort_now().await;
            return Err(err);
        }

        let (content_type, user_metadata) = if replace_metadata {
            (
                input
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                input.metadata.into_iter().collect(),
            )
        } else {
            (src_manifest.content_type, src_manifest.user_metadata)
        };

        let etag_hex = hex::encode(md5.finalize());
        let (last_modified_secs, last_modified_nanos) = self.next_timestamp();
        let manifest = ObjectManifest {
            key: dst_key.to_owned(),
            size: src_manifest.size,
            etag: etag_hex.clone(),
            content_type,
            last_modified_secs,
            last_modified_nanos,
            generation_id,
            deleted: false,
            data_shards: self.inner.data_shards,
            parity_shards: self.inner.parity_shards,
            block_size: BLOCK_SIZE,
            blocks: dst_blocks,
            user_metadata,
            tags: src_manifest.tags,
        };

        let in_flight_pin = gen_guard.take_for_commit();
        self.commit_generation_non_cancellable(CommitGenerationTask {
            bucket: dst_bucket.to_owned(),
            key: dst_key.to_owned(),
            manifest,
            in_flight_pin,
            bucket_guard,
            obj_guard,
            upload_cleanup: None,
        })
        .await?;

        Ok(Resp::new(CopyObjectOutput {
            e_tag: Some(make_etag(&etag_hex)?),
            last_modified: Some(Timestamp::from_secs(last_modified_secs)),
            ..CopyObjectOutput::default()
        }))
    }
}

impl Handler<ListObjects> for EcStoreBackend {
    async fn call(&self, request: Req<ListObjects>) -> HandlerResult<ListObjects> {
        let input = request.into_input();
        let bucket_name = input.bucket;
        let bucket = bucket_name.as_str().to_owned();
        self.require_bucket(&bucket).await?;
        let prefix = input.prefix.clone().unwrap_or_default();
        let max_keys = input.max_keys.unwrap_or(1000).clamp(0, 1000) as usize;
        let marker = input.marker.clone().unwrap_or_default();

        let manifests = self.list_all_manifests(&bucket).await;
        let page = paginate_manifests(
            manifests,
            &prefix,
            &marker,
            input.delimiter.as_deref(),
            max_keys,
        );

        Ok(Resp::new(ListObjectsOutput {
            name: bucket_name,
            prefix,
            marker,
            next_marker: page.next_cursor,
            max_keys: max_keys as i32,
            delimiter: input.delimiter,
            is_truncated: page.is_truncated,
            contents: page.contents,
            common_prefixes: page.common_prefixes,
            ..ListObjectsOutput::default()
        }))
    }
}

impl Handler<ListObjectsV2> for EcStoreBackend {
    async fn call(&self, request: Req<ListObjectsV2>) -> HandlerResult<ListObjectsV2> {
        let input = request.into_input();
        let bucket_name = input.bucket;
        let bucket = bucket_name.as_str().to_owned();
        self.require_bucket(&bucket).await?;
        let prefix = input.prefix.clone().unwrap_or_default();
        let max_keys = input.max_keys.unwrap_or(1000).clamp(0, 1000) as usize;
        let start_after = input
            .continuation_token
            .as_ref()
            .map(|t| t.as_str().to_owned())
            .or_else(|| input.start_after.clone())
            .unwrap_or_default();

        let manifests = self.list_all_manifests(&bucket).await;
        let page = paginate_manifests(
            manifests,
            &prefix,
            &start_after,
            input.delimiter.as_deref(),
            max_keys,
        );
        let key_count = (page.contents.len() + page.common_prefixes.len()) as i32;
        let next_token = page.next_cursor.map(OpaqueString::new);

        Ok(Resp::new(ListObjectsV2Output {
            is_truncated: page.is_truncated,
            contents: page.contents,
            name: bucket_name,
            prefix,
            delimiter: input.delimiter,
            max_keys: max_keys as i32,
            common_prefixes: page.common_prefixes,
            encoding_type: input.encoding_type,
            key_count,
            continuation_token: input.continuation_token,
            next_continuation_token: next_token,
            start_after: input.start_after,
            ..ListObjectsV2Output::default()
        }))
    }
}

impl Handler<CreateMultipartUpload> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<CreateMultipartUpload>,
    ) -> HandlerResult<CreateMultipartUpload> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        self.require_bucket(bucket).await?;
        let upload_id = Uuid::now_v7().to_string();
        let (initiated_secs, _) = self.next_timestamp();
        let meta = UploadMeta {
            upload_id: upload_id.clone(),
            bucket: bucket.to_owned(),
            key: input.key.as_str().to_owned(),
            content_type: input
                .content_type
                .unwrap_or_else(|| "application/octet-stream".to_owned()),
            initiated_secs,
            user_metadata: input.metadata.into_iter().collect(),
            tags: parse_tagging_header(input.tagging.as_deref()),
            aborted_or_completed: false,
        };
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|e| HandlerError::internal_error(e.to_string()))?;

        let mut written = 0usize;
        for vol in &self.inner.volumes {
            if !Self::volume_online(vol).await {
                continue;
            }
            if let Some(dir) = Self::upload_dir(vol, bucket, &upload_id)
                && Self::atomic_write(&dir.join("meta.json"), &meta_bytes)
                    .await
                    .is_ok()
            {
                written += 1;
            }
        }
        if written < self.inner.write_quorum {
            self.remove_upload_dirs(bucket, &upload_id).await;
            return Err(HandlerError::internal_error(
                "failed to achieve multipart upload metadata write quorum",
            ));
        }

        Ok(Resp::new(CreateMultipartUploadOutput {
            bucket: input.bucket,
            key: input.key,
            upload_id,
            ..CreateMultipartUploadOutput::default()
        }))
    }
}

impl Handler<UploadPart> for EcStoreBackend {
    async fn call(&self, request: Req<UploadPart>) -> HandlerResult<UploadPart> {
        let input = request.into_input();
        if !(MIN_PART_NUMBER..=MAX_PART_NUMBER).contains(&input.part_number) {
            return Err(HandlerError::new(
                ErrorCode::INVALID_ARGUMENT,
                "Part number must be an integer between 1 and 10000, inclusive.",
            ));
        }
        let bucket = input.bucket.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        self.require_bucket(bucket).await?;
        let (upload_id, _) = self
            .resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await?;

        let _upload_guard = self.upload_lock(bucket, &upload_id).read().await;
        let _part_guard = self
            .part_lock(bucket, &upload_id, input.part_number)
            .write()
            .await;
        self.resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await?;

        let part_filename = format!("part-{:05}.bin", input.part_number);
        let sidecar_filename = format!("part-{:05}.meta.json", input.part_number);

        let mut primary: Option<(usize, PathBuf, PathBuf, PathBuf, tokio::fs::File)> = None;
        for (idx, vol) in self.inner.volumes.iter().enumerate() {
            if !Self::volume_online(vol).await {
                continue;
            }
            let Some(dir) = Self::upload_dir(vol, bucket, &upload_id) else {
                continue;
            };
            if tokio::fs::create_dir_all(&dir).await.is_err() {
                continue;
            }
            let part_path = dir.join(&part_filename);
            let tmp_path = temp_sibling_path(&part_path);
            if let Ok(file) = tokio::fs::File::create(&tmp_path).await {
                primary = Some((idx, dir, part_path, tmp_path, file));
                break;
            }
        }
        let Some((primary_idx, primary_dir, primary_part_path, primary_tmp_path, mut file)) =
            primary
        else {
            return Err(HandlerError::internal_error(
                "no writable erasure volume available for multipart part",
            ));
        };

        let mut primary_guard = TempFileGuard::new(primary_tmp_path.clone());
        let mut md5 = Md5::new();
        let mut part_size = 0u64;

        let stream_res: Result<(), HandlerError> = async {
            if let Some(stream) = input.body {
                let mut body = stream.into_body();
                while let Some(frame_res) = body.frame().await {
                    let frame = frame_res.map_err(|_| {
                        HandlerError::new(ErrorCode::INCOMPLETE_BODY, "incomplete request body")
                    })?;
                    if let Ok(chunk) = frame.into_data() {
                        md5.update(&chunk);
                        part_size = part_size.saturating_add(chunk.len() as u64);
                        file.write_all(&chunk)
                            .await
                            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
                    }
                }
            }
            file.sync_all()
                .await
                .map_err(|e| HandlerError::internal_error(e.to_string()))?;
            drop(file);
            Ok(())
        }
        .await;

        if let Err(err) = stream_res {
            primary_guard.remove_now().await;
            return Err(err);
        }

        let mut staged: Vec<(PathBuf, PathBuf, PathBuf, TempFileGuard)> =
            Vec::with_capacity(self.inner.volumes.len());
        staged.push((
            primary_dir,
            primary_part_path,
            primary_tmp_path.clone(),
            primary_guard,
        ));

        for (idx, vol) in self.inner.volumes.iter().enumerate() {
            if idx == primary_idx || !Self::volume_online(vol).await {
                continue;
            }
            let Some(dir) = Self::upload_dir(vol, bucket, &upload_id) else {
                continue;
            };
            if tokio::fs::create_dir_all(&dir).await.is_err() {
                continue;
            }
            let part_path = dir.join(&part_filename);
            let tmp_path = temp_sibling_path(&part_path);
            let mut guard = TempFileGuard::new(tmp_path.clone());
            let copy_ok: std::io::Result<()> = async {
                let mut src = tokio::fs::File::open(&primary_tmp_path).await?;
                let mut dst = tokio::fs::File::create(&tmp_path).await?;
                tokio::io::copy(&mut src, &mut dst).await?;
                dst.sync_all().await?;
                Ok(())
            }
            .await;
            if copy_ok.is_ok() {
                staged.push((dir, part_path, tmp_path, guard));
            } else {
                guard.remove_now().await;
            }
        }

        if staged.len() < self.inner.write_quorum {
            for (_, _, _, mut guard) in staged {
                guard.remove_now().await;
            }
            return Err(HandlerError::internal_error(
                "failed to achieve multipart part write quorum across erasure volumes",
            ));
        }

        let etag_hex = hex::encode(md5.finalize());
        let (last_modified_secs, last_modified_nanos) = self.next_timestamp();
        let sidecar = PartMeta {
            part_number: input.part_number,
            size: part_size,
            etag: etag_hex.clone(),
            last_modified_secs,
            last_modified_nanos,
        };
        let sidecar_bytes = serde_json::to_vec(&sidecar)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;

        let mut committed = 0usize;
        for (dir, part_path, tmp_path, mut guard) in staged {
            let publish_ok = tokio::fs::rename(&tmp_path, &part_path).await.is_ok();
            if !publish_ok {
                guard.remove_now().await;
                continue;
            }
            guard.disarm();
            if sync_dir(&dir).await.is_err() {
                continue;
            }
            let sidecar_path = dir.join(&sidecar_filename);
            if Self::atomic_write(&sidecar_path, &sidecar_bytes)
                .await
                .is_ok()
            {
                committed += 1;
            }
        }

        if committed < self.inner.write_quorum {
            return Err(HandlerError::internal_error(
                "failed to commit multipart part quorum across erasure volumes",
            ));
        }

        Ok(Resp::new(UploadPartOutput {
            e_tag: make_etag(&etag_hex)?,
            ..UploadPartOutput::default()
        }))
    }
}

impl Handler<CompleteMultipartUpload> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<CompleteMultipartUpload>,
    ) -> HandlerResult<CompleteMultipartUpload> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();
        let completed_parts = input.multipart_upload.parts;
        if completed_parts.is_empty() {
            return Err(HandlerError::new(
                ErrorCode::MALFORMED_XML,
                "CompleteMultipartUpload requires at least one part",
            ));
        }

        let mut prev_part_num = 0i32;
        let mut expected_parts: Vec<(i32, String)> = Vec::with_capacity(completed_parts.len());
        for part in &completed_parts {
            let num = part.part_number;
            if !(MIN_PART_NUMBER..=MAX_PART_NUMBER).contains(&num) {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_ARGUMENT,
                    "Part number must be an integer between 1 and 10000, inclusive.",
                ));
            }
            if num <= prev_part_num {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_PART_ORDER,
                    "The list of parts was not in ascending order. Parts must be ordered by part number.",
                ));
            }
            prev_part_num = num;
            let expected_etag = part
                .e_tag
                .as_ref()
                .ok_or_else(|| {
                    HandlerError::new(ErrorCode::INVALID_PART, "completed part is missing ETag")
                })?
                .opaque_tag()
                .trim_matches('"')
                .to_owned();
            expected_parts.push((num, expected_etag));
        }

        self.require_bucket(bucket).await?;
        let (upload_id, meta) = self
            .resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await?;

        let generation_id = Uuid::now_v7().to_string();
        let mut gen_guard =
            UncommittedGenerationGuard::new(&self.inner, bucket, key, &generation_id);

        let mut total_size = 0u64;
        let mut md5_concat = Vec::new();
        let mut blocks = Vec::new();
        let mut buf = Vec::with_capacity(BLOCK_SIZE.min(64 * 1024));
        let mut io_buf = vec![0u8; 256 * 1024];

        let assemble_res: Result<(), HandlerError> = async {
            for (num, expected_etag) in &expected_parts {
                let mut file = {
                    let _part_guard = self.part_lock(bucket, &upload_id, *num).read().await;
                    let part_path = self
                        .find_part_file(bucket, &upload_id, *num)
                        .await
                        .ok_or_else(|| {
                            HandlerError::new(ErrorCode::INVALID_PART, "specified part not found")
                        })?;
                    tokio::fs::File::open(&part_path).await.map_err(|_| {
                        HandlerError::new(ErrorCode::INVALID_PART, "specified part not found")
                    })?
                };
                let mut part_md5 = Md5::new();
                loop {
                    let n = file
                        .read(&mut io_buf)
                        .await
                        .map_err(|e| HandlerError::internal_error(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    let data = &io_buf[..n];
                    part_md5.update(data);
                    total_size = total_size.saturating_add(n as u64);
                    let mut offset = 0usize;
                    while offset < data.len() {
                        let take = (BLOCK_SIZE - buf.len()).min(data.len() - offset);
                        buf.extend_from_slice(&data[offset..offset + take]);
                        offset += take;
                        if buf.len() == BLOCK_SIZE {
                            let bmeta = self
                                .write_block(bucket, key, &generation_id, blocks.len(), &buf)
                                .await?;
                            blocks.push(bmeta);
                            buf.clear();
                        }
                    }
                }
                let digest = part_md5.finalize();
                let actual_etag = hex::encode(digest);
                if !actual_etag.eq_ignore_ascii_case(expected_etag) {
                    return Err(HandlerError::new(
                        ErrorCode::INVALID_PART,
                        "One or more of the specified parts could not be found or the ETag did not match.",
                    ));
                }
                md5_concat.extend_from_slice(&digest);
            }
            if !buf.is_empty() {
                let bmeta = self
                    .write_block(bucket, key, &generation_id, blocks.len(), &buf)
                    .await?;
                blocks.push(bmeta);
                buf.clear();
            }
            Ok(())
        }
        .await;

        if let Err(err) = assemble_res {
            gen_guard.abort_now().await;
            return Err(err);
        }

        let bucket_guard = self.bucket_lock_arc(bucket).read_owned().await;
        let obj_guard = self.object_lock_arc(bucket, key).write_owned().await;
        let upload_guard = self.upload_lock_arc(bucket, &upload_id).write_owned().await;

        if let Err(err) = self.require_bucket(bucket).await {
            gen_guard.abort_now().await;
            return Err(err);
        }
        let (_, verified_meta) = match self
            .resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await
        {
            Ok(v) => v,
            Err(err) => {
                gen_guard.abort_now().await;
                return Err(err);
            }
        };

        let multipart_etag = format!(
            "{}-{}",
            hex::encode(Md5::digest(&md5_concat)),
            expected_parts.len()
        );
        let (last_modified_secs, last_modified_nanos) = self.next_timestamp();
        let manifest = ObjectManifest {
            key: key.to_owned(),
            size: total_size,
            etag: multipart_etag.clone(),
            content_type: meta.content_type,
            last_modified_secs,
            last_modified_nanos,
            generation_id,
            deleted: false,
            data_shards: self.inner.data_shards,
            parity_shards: self.inner.parity_shards,
            block_size: BLOCK_SIZE,
            blocks,
            user_metadata: meta.user_metadata,
            tags: meta.tags,
        };

        let in_flight_pin = gen_guard.take_for_commit();
        self.commit_generation_non_cancellable(CommitGenerationTask {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            manifest,
            in_flight_pin,
            bucket_guard,
            obj_guard,
            upload_cleanup: Some((upload_id, verified_meta, upload_guard)),
        })
        .await?;

        Ok(Resp::new(CompleteMultipartUploadOutput {
            location: Some(format!("/{bucket}/{key}")),
            bucket: Some(input.bucket),
            key: Some(input.key),
            e_tag: Some(make_etag(&multipart_etag)?),
            ..CompleteMultipartUploadOutput::default()
        }))
    }
}

impl Handler<AbortMultipartUpload> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<AbortMultipartUpload>,
    ) -> HandlerResult<AbortMultipartUpload> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        self.require_bucket(bucket).await?;
        let (upload_id, _) = self
            .resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await?;
        let _upload_guard = self.upload_lock(bucket, &upload_id).write().await;
        let (upload_id, meta) = self
            .resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await?;
        self.cleanup_or_tombstone_upload(bucket, &upload_id, &meta)
            .await?;
        Ok(Resp::new(AbortMultipartUploadOutput::default()))
    }
}

impl Handler<ListParts> for EcStoreBackend {
    async fn call(&self, request: Req<ListParts>) -> HandlerResult<ListParts> {
        let input = request.into_input();
        self.require_bucket(input.bucket.as_str()).await?;
        let (upload_id, _) = self
            .resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)
            .await?;

        let marker = input
            .part_number_marker
            .as_deref()
            .map(str::parse::<i32>)
            .transpose()
            .map_err(|_| {
                HandlerError::new(
                    ErrorCode::INVALID_ARGUMENT,
                    "part-number-marker must be an integer",
                )
            })?
            .unwrap_or(0);
        let max_parts_i32 = input.max_parts.unwrap_or(1000).min(1000);
        if max_parts_i32 < 0 {
            return Err(HandlerError::new(
                ErrorCode::INVALID_ARGUMENT,
                "max-parts must be a non-negative integer",
            ));
        }
        let max_parts = max_parts_i32 as usize;

        let mut by_num: BTreeMap<i32, PartMeta> = BTreeMap::new();
        for vol in &self.inner.volumes {
            let Some(dir) = Self::upload_dir(vol, input.bucket.as_str(), &upload_id) else {
                continue;
            };
            let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            let mut bin_only: Vec<(i32, PathBuf)> = Vec::new();
            let mut local_meta_nums: BTreeSet<i32> = BTreeSet::new();
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if let Some(num_s) = s
                    .strip_prefix("part-")
                    .and_then(|r| r.strip_suffix(".meta.json"))
                    && let Ok(num) = num_s.parse::<i32>()
                    && let Ok(bytes) = tokio::fs::read(entry.path()).await
                    && let Ok(pm) = serde_json::from_slice::<PartMeta>(&bytes)
                {
                    local_meta_nums.insert(num);
                    let replace = by_num
                        .get(&num)
                        .is_none_or(|old| part_version_key(&pm) > part_version_key(old));
                    if replace {
                        by_num.insert(num, pm);
                    }
                } else if let Some(num_s) =
                    s.strip_prefix("part-").and_then(|r| r.strip_suffix(".bin"))
                    && let Ok(num) = num_s.parse::<i32>()
                {
                    bin_only.push((num, entry.path()));
                }
            }
            for (num, path) in bin_only {
                if local_meta_nums.contains(&num) || by_num.contains_key(&num) {
                    continue;
                }
                if let Ok((etag, size, mtime_secs, mtime_nanos)) =
                    stream_file_md5_and_size(&path).await
                {
                    by_num.insert(
                        num,
                        PartMeta {
                            part_number: num,
                            size,
                            etag,
                            last_modified_secs: mtime_secs,
                            last_modified_nanos: mtime_nanos,
                        },
                    );
                }
            }
        }

        let filtered: Vec<PartMeta> = by_num
            .into_values()
            .filter(|p| p.part_number > marker)
            .collect();
        let (is_truncated, selected) = if max_parts == 0 {
            (false, Vec::new())
        } else if filtered.len() > max_parts {
            (true, filtered.into_iter().take(max_parts).collect())
        } else {
            (false, filtered)
        };

        let mut parts = Vec::with_capacity(selected.len());
        for pm in selected {
            if let Ok(e_tag) = make_etag(&pm.etag) {
                parts.push(Part {
                    part_number: pm.part_number,
                    last_modified: Some(Timestamp::from_secs(pm.last_modified_secs)),
                    e_tag,
                    size: pm.size as i64,
                    ..Part::default()
                });
            }
        }
        let next_part_number_marker = is_truncated
            .then(|| parts.last().map(|p| p.part_number.to_string()))
            .flatten();

        Ok(Resp::new(ListPartsOutput {
            bucket: input.bucket,
            key: input.key,
            upload_id,
            part_number_marker: input.part_number_marker,
            next_part_number_marker,
            max_parts: max_parts_i32,
            is_truncated,
            parts,
            ..ListPartsOutput::default()
        }))
    }
}

enum UploadListCandidate {
    Upload(UploadMeta),
    CommonPrefix(String),
}

impl UploadListCandidate {
    fn name(&self) -> &str {
        match self {
            Self::Upload(meta) => &meta.key,
            Self::CommonPrefix(prefix) => prefix,
        }
    }

    fn upload_id(&self) -> Option<&str> {
        match self {
            Self::Upload(meta) => Some(&meta.upload_id),
            Self::CommonPrefix(_) => None,
        }
    }
}

impl Handler<ListMultipartUploads> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<ListMultipartUploads>,
    ) -> HandlerResult<ListMultipartUploads> {
        let input = request.into_input();
        let bucket_name = input.bucket;
        let bucket = bucket_name.as_str().to_owned();
        self.require_bucket(&bucket).await?;

        let prefix = input.prefix.clone().unwrap_or_default();
        let delimiter = input.delimiter.clone();
        let delim = delimiter.as_deref().filter(|d| !d.is_empty());
        let key_marker = input.key_marker.clone().unwrap_or_default();
        let upload_id_marker = input.upload_id_marker.clone().unwrap_or_default();
        if key_marker.is_empty() && !upload_id_marker.is_empty() {
            return Err(HandlerError::new(
                ErrorCode::INVALID_ARGUMENT,
                "upload-id-marker requires key-marker",
            ));
        }
        let max_uploads_i32 = input.max_uploads.unwrap_or(1000);
        if !(0..=1000).contains(&max_uploads_i32) {
            return Err(HandlerError::new(
                ErrorCode::INVALID_ARGUMENT,
                "max-uploads must be between 0 and 1000",
            ));
        }
        let max_uploads = max_uploads_i32 as usize;

        let mut by_id: HashMap<String, Vec<UploadMeta>> = HashMap::new();
        for vol in &self.inner.volumes {
            let udir = Self::bucket_dir(vol, &bucket).join(UPLOADS_DIR);
            let Ok(mut rd) = tokio::fs::read_dir(&udir).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                if let Ok(bytes) = tokio::fs::read(entry.path().join("meta.json")).await
                    && let Ok(meta) = serde_json::from_slice::<UploadMeta>(&bytes)
                {
                    by_id.entry(meta.upload_id.clone()).or_default().push(meta);
                }
            }
        }

        let mut candidates: Vec<UploadListCandidate> = Vec::new();
        let mut common_set: BTreeSet<String> = BTreeSet::new();
        for group in by_id.into_values() {
            let Some(meta) = select_quorum_upload_meta(group, self.inner.data_shards)
                .filter(|m| !m.aborted_or_completed)
            else {
                continue;
            };
            if !meta.key.starts_with(&prefix) {
                continue;
            }
            if let Some(d) = delim {
                let rest = &meta.key[prefix.len()..];
                if let Some(pos) = rest.find(d) {
                    common_set.insert(format!("{prefix}{}", &rest[..pos + d.len()]));
                    continue;
                }
            }
            candidates.push(UploadListCandidate::Upload(meta));
        }
        candidates.extend(
            common_set
                .into_iter()
                .map(UploadListCandidate::CommonPrefix),
        );
        candidates.sort_by(|a, b| {
            a.name().as_bytes().cmp(b.name().as_bytes()).then_with(|| {
                a.upload_id()
                    .unwrap_or_default()
                    .as_bytes()
                    .cmp(b.upload_id().unwrap_or_default().as_bytes())
            })
        });

        let start = if key_marker.is_empty() {
            0
        } else {
            candidates.partition_point(|cand| {
                match cand.name().as_bytes().cmp(key_marker.as_bytes()) {
                    std::cmp::Ordering::Less => true,
                    std::cmp::Ordering::Greater => false,
                    std::cmp::Ordering::Equal if upload_id_marker.is_empty() => true,
                    std::cmp::Ordering::Equal => cand
                        .upload_id()
                        .is_none_or(|id| id.as_bytes() <= upload_id_marker.as_bytes()),
                }
            })
        };

        let remaining = candidates.len().saturating_sub(start);
        let page_len = remaining.min(max_uploads);
        let is_truncated = max_uploads > 0 && remaining > page_len;
        let page = &candidates[start..start + page_len];
        let (next_key_marker, next_upload_id_marker) = if is_truncated {
            page.last().map_or((None, None), |c| {
                (Some(c.name().to_owned()), c.upload_id().map(str::to_owned))
            })
        } else {
            (None, None)
        };

        let mut uploads = Vec::new();
        let mut common_prefixes = Vec::new();
        for cand in page {
            match cand {
                UploadListCandidate::Upload(meta) => {
                    if let Ok(obj_key) = ObjectKey::new(meta.key.clone()) {
                        uploads.push(MultipartUpload {
                            upload_id: Some(meta.upload_id.clone()),
                            key: Some(obj_key),
                            initiated: Some(Timestamp::from_secs(meta.initiated_secs)),
                            ..MultipartUpload::default()
                        });
                    }
                }
                UploadListCandidate::CommonPrefix(cp) => {
                    common_prefixes.push(CommonPrefix { prefix: cp.clone() });
                }
            }
        }

        Ok(Resp::new(ListMultipartUploadsOutput {
            bucket: bucket_name,
            key_marker: Some(key_marker),
            upload_id_marker: Some(upload_id_marker),
            next_key_marker,
            prefix: Some(prefix),
            delimiter,
            next_upload_id_marker,
            max_uploads: max_uploads_i32,
            is_truncated,
            uploads,
            common_prefixes,
            encoding_type: input.encoding_type,
            ..ListMultipartUploadsOutput::default()
        }))
    }
}

impl Handler<GetObjectTagging> for EcStoreBackend {
    async fn call(&self, request: Req<GetObjectTagging>) -> HandlerResult<GetObjectTagging> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();
        self.require_bucket(bucket).await?;
        let _obj_guard = self.object_lock(bucket, key).read().await;
        let manifest = self
            .read_manifest(bucket, key)
            .await
            .ok_or_else(|| no_such_key(key))?;
        let tag_set = manifest
            .tags
            .into_iter()
            .map(|(k, v)| Tag {
                key: Some(k),
                value: Some(v),
            })
            .collect();
        Ok(Resp::new(GetObjectTaggingOutput {
            tag_set,
            version_id: None,
        }))
    }
}

impl Handler<PutObjectTagging> for EcStoreBackend {
    async fn call(&self, request: Req<PutObjectTagging>) -> HandlerResult<PutObjectTagging> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        let _obj_guard = self.object_lock(bucket, key).write().await;
        self.require_bucket(bucket).await?;
        let mut manifest = self
            .read_manifest(bucket, key)
            .await
            .ok_or_else(|| no_such_key(key))?;
        manifest.tags = input
            .tagging
            .tag_set
            .into_iter()
            .filter_map(|t| Some((t.key?, t.value.unwrap_or_default())))
            .collect();
        let (_, nanos) = self.next_timestamp();
        manifest.last_modified_nanos = nanos;
        self.commit_manifest(bucket, key, &manifest).await?;
        Ok(Resp::new(PutObjectTaggingOutput::default()))
    }
}

impl Handler<DeleteObjectTagging> for EcStoreBackend {
    async fn call(&self, request: Req<DeleteObjectTagging>) -> HandlerResult<DeleteObjectTagging> {
        let input = request.into_input();
        let bucket = input.bucket.as_str();
        let key = input.key.as_str();
        let _bucket_guard = self.bucket_lock(bucket).read().await;
        let _obj_guard = self.object_lock(bucket, key).write().await;
        self.require_bucket(bucket).await?;
        let mut manifest = self
            .read_manifest(bucket, key)
            .await
            .ok_or_else(|| no_such_key(key))?;
        manifest.tags.clear();
        let (_, nanos) = self.next_timestamp();
        manifest.last_modified_nanos = nanos;
        self.commit_manifest(bucket, key, &manifest).await?;
        Ok(Resp::new(DeleteObjectTaggingOutput::default()))
    }
}

fn normalize_lifecycle_rules(cfg: &mut BucketLifecycleConfiguration) -> Result<(), HandlerError> {
    let mut taken: BTreeSet<String> = cfg.rules.iter().filter_map(|r| r.id.clone()).collect();
    for (idx, rule) in cfg.rules.iter_mut().enumerate() {
        if rule.id.is_none() {
            let mut suffix = 0usize;
            let mut generated = format!("rule-{idx}");
            while taken.contains(&generated) {
                suffix += 1;
                generated = format!("rule-{idx}-{suffix}");
            }
            taken.insert(generated.clone());
            rule.id = Some(generated);
        }
        if rule.status.as_str() != Status::ENABLED.as_str()
            && rule.status.as_str() != Status::DISABLED.as_str()
        {
            return Err(HandlerError::new(
                ErrorCode::MALFORMED_XML,
                "Malformed XML: Rule status must be either Enabled or Disabled",
            ));
        }
    }
    Ok(())
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn parse_tagging_header(raw: Option<&str>) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    let Some(header) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return tags;
    };
    for (k, v) in url::form_urlencoded::parse(header.as_bytes()) {
        if !k.is_empty() {
            tags.insert(k.into_owned(), v.into_owned());
        }
    }
    tags
}

impl EcStoreBackend {
    async fn read_lifecycle_record_raw(&self, bucket: &str) -> Option<EcLifecycleRecord> {
        let mut counts: HashMap<(u128, bool, String), (usize, EcLifecycleRecord)> = HashMap::new();
        for vol in &self.inner.volumes {
            let path = Self::bucket_dir(vol, bucket).join(LIFECYCLE_FILE);
            let Ok(bytes) = tokio::fs::read(&path).await else {
                continue;
            };
            let Ok(rec) = serde_json::from_slice::<EcLifecycleRecord>(&bytes) else {
                continue;
            };
            let key = (rec.updated_nanos, rec.deleted, rec.xml.clone());
            counts
                .entry(key)
                .and_modify(|(c, _)| *c += 1)
                .or_insert((1, rec));
        }
        counts
            .into_values()
            .filter(|(c, _)| *c >= self.inner.data_shards)
            .max_by_key(|(_, rec)| rec.updated_nanos)
            .map(|(_, rec)| rec)
    }

    async fn read_lifecycle_record(&self, bucket: &str) -> Option<EcLifecycleRecord> {
        self.read_lifecycle_record_raw(bucket)
            .await
            .filter(|r| !r.deleted)
    }

    async fn heal_lifecycle_record(&self, bucket: &str) {
        let Some(rec) = self.read_lifecycle_record_raw(bucket).await else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec(&rec) else {
            return;
        };
        for vol in &self.inner.volumes {
            if !Self::volume_online(vol).await {
                continue;
            }
            let bdir = Self::bucket_dir(vol, bucket);
            if !tokio::fs::metadata(&bdir).await.is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let path = bdir.join(LIFECYCLE_FILE);
            let needs_write = tokio::fs::read(&path)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<EcLifecycleRecord>(&b).ok())
                .is_none_or(|existing| {
                    existing.updated_nanos != rec.updated_nanos
                        || existing.deleted != rec.deleted
                        || existing.xml != rec.xml
                });
            if needs_write {
                let _ = Self::atomic_write(&path, &bytes).await;
            }
        }
    }

    async fn write_lifecycle_record(
        &self,
        bucket: &str,
        record: &EcLifecycleRecord,
    ) -> Result<(), HandlerError> {
        let bytes = serde_json::to_vec(record)
            .map_err(|_| HandlerError::internal_error("failed to serialize lifecycle record"))?;
        let mut prior_records: Vec<Option<Vec<u8>>> =
            Vec::with_capacity(self.inner.volumes.len());
        let mut modified_indices: Vec<usize> = Vec::with_capacity(self.inner.volumes.len());
        let mut written = 0usize;
        for (idx, vol) in self.inner.volumes.iter().enumerate() {
            if !Self::volume_online(vol).await {
                prior_records.push(None);
                continue;
            }
            let bdir = Self::bucket_dir(vol, bucket);
            if !tokio::fs::metadata(&bdir).await.is_ok_and(|m| m.is_dir()) {
                prior_records.push(None);
                continue;
            }
            let path = bdir.join(LIFECYCLE_FILE);
            prior_records.push(tokio::fs::read(&path).await.ok());
            if Self::atomic_write(&path, &bytes).await.is_ok() {
                written += 1;
                modified_indices.push(idx);
            }
        }
        if written < self.inner.write_quorum {
            for idx in modified_indices {
                let path = Self::bucket_dir(&self.inner.volumes[idx], bucket).join(LIFECYCLE_FILE);
                match &prior_records[idx] {
                    Some(old) => {
                        let _ = Self::atomic_write(&path, old).await;
                    }
                    None => {
                        let _ = tokio::fs::remove_file(&path).await;
                    }
                }
            }
            return Err(HandlerError::internal_error(
                "failed to achieve lifecycle write quorum",
            ));
        }
        Ok(())
    }

    pub async fn run_lifecycle_pass(&self) -> Result<LifecycleReport> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let mut report = LifecycleReport::default();

        for bucket in self.list_all_bucket_names().await {
            let Some(rec) = self.read_lifecycle_record(&bucket).await else {
                continue;
            };
            let Ok(dto_cfg) = parse_lifecycle_dto(rec.xml.as_bytes()) else {
                continue;
            };
            let Ok(persisted_cfg) = parse_lifecycle(rec.xml.as_bytes()) else {
                continue;
            };

            let manifests = self.list_all_manifests(&bucket).await;
            for manifest in manifests {
                let size = i64::try_from(manifest.size).unwrap_or(i64::MAX);
                let should_expire = dto_cfg.rules.iter().any(|rule| {
                    lifecycle_rule_expires_object(
                        rule,
                        &manifest.key,
                        size,
                        &manifest.tags,
                        manifest.last_modified_secs,
                        now_secs,
                    )
                });
                if !should_expire {
                    continue;
                }
                let _bucket_guard = self.bucket_lock(&bucket).read().await;
                let _obj_guard = self.object_lock(&bucket, &manifest.key).write().await;
                let Some(current) = self.read_manifest(&bucket, &manifest.key).await else {
                    continue;
                };
                if current.generation_id != manifest.generation_id
                    || current.last_modified_nanos != manifest.last_modified_nanos
                {
                    continue;
                }
                if self
                    .delete_object_locked(&bucket, &manifest.key)
                    .await
                    .is_ok()
                {
                    report.expired_objects = report.expired_objects.saturating_add(1);
                }
            }

            let abort_rules = lifecycle_abort_rules(&persisted_cfg);
            if abort_rules.is_empty() {
                continue;
            }
            let mut upload_dirs: BTreeSet<String> = BTreeSet::new();
            for vol in &self.inner.volumes {
                let udir = Self::bucket_dir(vol, &bucket).join(UPLOADS_DIR);
                let Ok(mut rd) = tokio::fs::read_dir(&udir).await else {
                    continue;
                };
                while let Ok(Some(entry)) = rd.next_entry().await {
                    if let Some(name) = entry.file_name().to_str()
                        && name.starts_with("u-")
                    {
                        upload_dirs.insert(name.to_owned());
                    }
                }
            }
            for dir_name in upload_dirs {
                let _bucket_guard = self.bucket_lock(&bucket).read().await;
                let _upload_guard = self.upload_lock_by_dir(&bucket, &dir_name).write().await;
                let mut candidates = Vec::with_capacity(self.inner.volumes.len());
                for vol in &self.inner.volumes {
                    let path = Self::bucket_dir(vol, &bucket)
                        .join(UPLOADS_DIR)
                        .join(&dir_name)
                        .join("meta.json");
                    if let Ok(bytes) = tokio::fs::read(&path).await
                        && let Ok(meta) = serde_json::from_slice::<UploadMeta>(&bytes)
                    {
                        candidates.push(meta);
                    }
                }
                let Some(meta) = select_quorum_upload_meta(candidates, self.inner.data_shards)
                else {
                    continue;
                };
                if meta.aborted_or_completed {
                    continue;
                }
                let age = now_secs.saturating_sub(meta.initiated_secs);
                let should_abort = abort_rules.iter().any(|(prefix, days)| {
                    prefix.as_deref().is_none_or(|p| meta.key.starts_with(p))
                        && age >= days.saturating_mul(86_400)
                });
                if should_abort
                    && self
                        .cleanup_or_tombstone_upload_by_dir(&bucket, &dir_name, &meta)
                        .await
                        .is_ok()
                {
                    report.aborted_uploads = report.aborted_uploads.saturating_add(1);
                }
            }
        }

        Ok(report)
    }
}

impl Handler<GetBucketLifecycleConfiguration> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<GetBucketLifecycleConfiguration>,
    ) -> HandlerResult<GetBucketLifecycleConfiguration> {
        let bucket = request.input().bucket.as_str().to_owned();
        let _bucket_guard = self.bucket_lock(&bucket).read().await;
        self.require_bucket(&bucket).await?;
        let rec = self.read_lifecycle_record(&bucket).await.ok_or_else(|| {
            HandlerError::new(
                ErrorCode::NO_SUCH_LIFECYCLE_CONFIGURATION,
                "The lifecycle configuration does not exist",
            )
        })?;
        let cfg = parse_lifecycle_dto(rec.xml.as_bytes()).map_err(|_| {
            HandlerError::internal_error("stored lifecycle configuration is unreadable")
        })?;
        Ok(Resp::new(GetBucketLifecycleConfigurationOutput {
            rules: cfg.rules,
            transition_default_minimum_object_size: rec
                .minimum_object_size
                .map(TransitionDefaultMinimumObjectSize::custom),
        }))
    }
}

impl Handler<PutBucketLifecycleConfiguration> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<PutBucketLifecycleConfiguration>,
    ) -> HandlerResult<PutBucketLifecycleConfiguration> {
        let input = request.into_input();
        let bucket = input.bucket.as_str().to_owned();
        let _bucket_guard = self.bucket_lock(&bucket).read().await;
        self.require_bucket(&bucket).await?;
        let Some(mut cfg) = input.lifecycle_configuration else {
            return Err(HandlerError::new(
                ErrorCode::INVALID_ARGUMENT,
                "Invalid argument.",
            ));
        };
        validate_lifecycle(&cfg).map_err(|rej| HandlerError::new(rej.code(), rej.reason()))?;
        normalize_lifecycle_rules(&mut cfg)?;
        let xml_bytes = serialize_lifecycle_dto(&cfg).map_err(|_| {
            HandlerError::internal_error("failed to encode lifecycle configuration")
        })?;
        let xml = String::from_utf8(xml_bytes).map_err(|_| {
            HandlerError::internal_error("encoded lifecycle configuration was not UTF-8")
        })?;
        let (_, nanos) = self.next_timestamp();
        let rec = EcLifecycleRecord {
            updated_nanos: nanos,
            deleted: false,
            xml,
            minimum_object_size: input
                .transition_default_minimum_object_size
                .as_ref()
                .map(|m| m.as_str().to_owned()),
        };
        self.write_lifecycle_record(&bucket, &rec).await?;
        Ok(Resp::new(PutBucketLifecycleConfigurationOutput {
            transition_default_minimum_object_size: input.transition_default_minimum_object_size,
        }))
    }
}

impl Handler<DeleteBucketLifecycle> for EcStoreBackend {
    async fn call(
        &self,
        request: Req<DeleteBucketLifecycle>,
    ) -> HandlerResult<DeleteBucketLifecycle> {
        let bucket = request.input().bucket.as_str().to_owned();
        let _bucket_guard = self.bucket_lock(&bucket).read().await;
        self.require_bucket(&bucket).await?;
        let (_, nanos) = self.next_timestamp();
        let rec = EcLifecycleRecord {
            updated_nanos: nanos,
            deleted: true,
            xml: String::new(),
            minimum_object_size: None,
        };
        self.write_lifecycle_record(&bucket, &rec).await?;
        Ok(Resp::new(DeleteBucketLifecycleOutput::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(
        key: &str,
        secs: i64,
        nanos: u128,
        gen_id: &str,
        etag: &str,
        deleted: bool,
    ) -> ObjectManifest {
        ObjectManifest {
            key: key.to_owned(),
            size: 16,
            etag: etag.to_owned(),
            content_type: "application/octet-stream".to_owned(),
            last_modified_secs: secs,
            last_modified_nanos: nanos,
            generation_id: gen_id.to_owned(),
            deleted,
            data_shards: 2,
            parity_shards: 2,
            block_size: BLOCK_SIZE,
            blocks: Vec::new(),
            user_metadata: BTreeMap::new(),
            tags: BTreeMap::new(),
        }
    }

    #[test]
    fn write_quorum_matches_expected_topology_rules() {
        assert_eq!(compute_write_quorum(4, 2), 3);
        assert_eq!(compute_write_quorum(2, 1), 2);
        assert_eq!(compute_write_quorum(1, 1), 1);
        assert_eq!(compute_write_quorum(6, 4), 4);
        assert_eq!(compute_write_quorum(3, 2), 2);
    }

    #[test]
    fn quorum_voting_breaks_same_second_tie_by_nanos_not_drive_index() {
        let newer_drive0 = sample_manifest("k", 1700, 1_700_000_000_200, "gen-2", "aaaa", false);
        let older_drive3 = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "bbbb", false);
        let chosen = select_quorum_manifest(
            vec![
                newer_drive0.clone(),
                newer_drive0,
                older_drive3.clone(),
                older_drive3,
            ],
            2,
        )
        .unwrap();
        assert_eq!(chosen.generation_id, "gen-2");
        assert_eq!(chosen.etag, "aaaa");
    }

    #[test]
    fn quorum_voting_rejects_split_votes_below_data_shards() {
        let m1 = sample_manifest("k", 1700, 1_700_000_000_200, "gen-2", "aaaa", false);
        let m2 = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "bbbb", false);
        assert!(select_quorum_manifest(vec![m1, m2], 2).is_none());
    }

    #[test]
    fn quorum_voting_hashes_full_canonical_manifest_payload() {
        let mut a = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "aaaa", false);
        let mut b = a.clone();
        b.size = 999;
        assert!(select_quorum_manifest(vec![a.clone(), b], 2).is_none());

        let mut c = a.clone();
        c.tags.insert("env".into(), "prod".into());
        assert!(select_quorum_manifest(vec![a.clone(), c], 2).is_none());

        let mut d = a.clone();
        d.content_type = "text/plain".into();
        assert!(select_quorum_manifest(vec![a.clone(), d], 2).is_none());

        a.user_metadata.insert("k".into(), "v".into());
        let mut e = a.clone();
        e.user_metadata.insert("k".into(), "other".into());
        assert!(select_quorum_manifest(vec![a, e], 2).is_none());
    }

    #[test]
    fn quorum_voting_prefers_majority_over_single_rogue_manifest() {
        let committed = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "aaaa", false);
        let rogue = sample_manifest("k", 1700, 1_700_000_000_999, "gen-2", "bbbb", false);
        let chosen = select_quorum_manifest(
            vec![committed.clone(), committed.clone(), committed, rogue],
            2,
        )
        .unwrap();
        assert_eq!(chosen.generation_id, "gen-1");
    }

    #[test]
    fn quorum_voting_rejects_single_manifest_below_data_shards() {
        let lone = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "aaaa", false);
        assert!(select_quorum_manifest(vec![lone], 2).is_none());
    }

    #[test]
    fn quorum_voting_tombstone_prevents_resurrection() {
        let tombstone = sample_manifest("k", 1701, 1_701_000_000_100, "gen-2", "", true);
        let stale = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "aaaa", false);
        let chosen = select_quorum_manifest(
            vec![tombstone.clone(), tombstone.clone(), tombstone, stale],
            2,
        )
        .unwrap();
        assert!(chosen.deleted);
    }

    #[test]
    fn parse_byte_range_ignores_multi_range_and_validates_single() {
        assert_eq!(parse_byte_range("bytes=0-9,20-29", 100).unwrap(), None);
        assert_eq!(parse_byte_range("bytes=5-15", 100).unwrap(), Some((5, 15)));
        assert_eq!(parse_byte_range("bytes=-10", 100).unwrap(), Some((90, 99)));
        assert!(parse_byte_range("bytes=100-110", 100).is_err());
        assert!(parse_byte_range("bytes=0-0", 0).is_err());
    }

    #[test]
    fn upload_dir_validates_uuid_and_hashes_id() {
        let vol = Path::new("/tmp/vol0");
        assert!(EcStoreBackend::upload_dir(vol, "b", "../etc/passwd").is_none());
        assert!(EcStoreBackend::upload_dir(vol, "b", "not-a-uuid").is_none());
        let id = Uuid::now_v7().to_string();
        let dir = EcStoreBackend::upload_dir(vol, "b", &id).unwrap();
        let leaf = dir.file_name().unwrap().to_str().unwrap();
        assert!(leaf.starts_with("u-"));
        assert_ne!(leaf, id);
    }

    #[test]
    fn open_tolerates_degraded_offline_volumes_up_to_parity() {
        let dir = tempfile::tempdir().unwrap();
        let blocker1 = dir.path().join("blocker1");
        let blocker2 = dir.path().join("blocker2");
        let blocker3 = dir.path().join("blocker3");
        std::fs::write(&blocker1, b"not-a-dir").unwrap();
        std::fs::write(&blocker2, b"not-a-dir").unwrap();
        std::fs::write(&blocker3, b"not-a-dir").unwrap();

        let degraded_ok = EcStoreBackend::open(
            vec![
                dir.path().join("v0"),
                dir.path().join("v1"),
                blocker1.join("sub"),
                blocker2.join("sub"),
            ],
            Some(2),
            "us-east-1",
        );
        assert!(degraded_ok.is_ok());

        let too_few = EcStoreBackend::open(
            vec![
                dir.path().join("v0"),
                blocker1.join("sub"),
                blocker2.join("sub"),
                blocker3.join("sub"),
            ],
            Some(2),
            "us-east-1",
        );
        assert!(too_few.is_err());
    }

    #[tokio::test]
    async fn atomic_write_removes_temp_file_on_rename_failure() {
        let dir = tempfile::tempdir().unwrap();
        let target_is_dir = dir.path().join("target");
        tokio::fs::create_dir(&target_is_dir).await.unwrap();

        let err = EcStoreBackend::atomic_write(&target_is_dir, b"hello").await;
        assert!(err.is_err());

        let mut leftover_tmps = Vec::new();
        let mut rd = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = rd.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") {
                leftover_tmps.push(name);
            }
        }
        assert!(
            leftover_tmps.is_empty(),
            "leftover temps: {leftover_tmps:?}"
        );
    }

    #[test]
    fn reconstruct_block_verifies_reconstructed_shard_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let vols: Vec<_> = (0..4).map(|i| dir.path().join(format!("d{i}"))).collect();
        let store = EcStoreBackend::open(vols, Some(2), "us-east-1").unwrap();
        let (shards, mut block) = store.encode_block(b"integrity check payload").unwrap();
        let manifest = sample_manifest("k", 1, 1, "g1", "e1", false);

        // Tamper expected hash of a missing shard so post-reconstruction verification fails.
        block.shard_hashes[0] = "0".repeat(64);
        let shard_opts = vec![
            None,
            Some(shards[1].clone()),
            Some(shards[2].clone()),
            Some(shards[3].clone()),
        ];
        assert!(
            store
                .reconstruct_block(&manifest, &block, shard_opts)
                .is_err()
        );
    }

    #[test]
    fn paginate_manifests_counts_common_prefixes_and_handles_zero_max_keys() {
        let manifests = vec![
            sample_manifest("a/1.txt", 1, 1, "g1", "e1", false),
            sample_manifest("a/2.txt", 1, 2, "g2", "e2", false),
            sample_manifest("b.txt", 1, 3, "g3", "e3", false),
            sample_manifest("c/1.txt", 1, 4, "g4", "e4", false),
        ];

        let zero = paginate_manifests(manifests.clone(), "", "", Some("/"), 0);
        assert!(!zero.is_truncated);
        assert!(zero.contents.is_empty());
        assert!(zero.common_prefixes.is_empty());

        let page1 = paginate_manifests(manifests.clone(), "", "", Some("/"), 1);
        assert!(page1.is_truncated);
        assert_eq!(page1.contents.len(), 0);
        assert_eq!(page1.common_prefixes.len(), 1);
        assert_eq!(page1.common_prefixes[0].prefix, "a/");
        assert_eq!(page1.next_cursor.as_deref(), Some("a/"));

        let page2 = paginate_manifests(manifests.clone(), "", "a/", Some("/"), 1);
        assert!(page2.is_truncated);
        assert_eq!(page2.contents.len(), 1);
        assert_eq!(page2.contents[0].key.as_str(), "b.txt");
        assert_eq!(page2.next_cursor.as_deref(), Some("b.txt"));

        let page3 = paginate_manifests(manifests, "", "b.txt", Some("/"), 1);
        assert!(!page3.is_truncated);
        assert_eq!(page3.contents.len(), 0);
        assert_eq!(page3.common_prefixes.len(), 1);
        assert_eq!(page3.common_prefixes[0].prefix, "c/");
        assert!(page3.next_cursor.is_none());
    }

    #[tokio::test]
    async fn commit_manifest_rolls_back_prior_manifests_and_cleans_new_gen_on_quorum_failure() {
        let dir = tempfile::tempdir().unwrap();
        let vols: Vec<_> = (0..4).map(|i| dir.path().join(format!("d{i}"))).collect();
        let store = EcStoreBackend::open(vols.clone(), Some(2), "us-east-1").unwrap();

        for vol in &vols {
            let bdir = EcStoreBackend::bucket_dir(vol, "b");
            std::fs::create_dir_all(bdir.join(OBJECTS_DIR)).unwrap();
            std::fs::create_dir_all(bdir.join(UPLOADS_DIR)).unwrap();
        }

        let m1 = sample_manifest("obj", 1700, 1_700_000_000_100, "gen-1", "aaaa", false);
        store.commit_manifest("b", "obj", &m1).await.unwrap();

        // Take 2 drives offline so remaining 2 < write_quorum (3).
        std::fs::remove_dir_all(&vols[2]).unwrap();
        std::fs::write(&vols[2], b"offline").unwrap();
        std::fs::remove_dir_all(&vols[3]).unwrap();
        std::fs::write(&vols[3], b"offline").unwrap();

        // Stage a new generation dir on the 2 online drives.
        for vol in &vols[0..2] {
            let gdir = EcStoreBackend::generation_dir(vol, "b", "obj", "gen-2");
            std::fs::create_dir_all(&gdir).unwrap();
            std::fs::write(gdir.join("b-000000.bin"), b"partial").unwrap();
        }

        let m2 = sample_manifest("obj", 1701, 1_701_000_000_200, "gen-2", "bbbb", false);
        let res = store
            .commit_manifest_inner("b", "obj", &m2, Some("gen-2"))
            .await;
        assert!(res.is_err());

        // Online drives must be rolled back to gen-1 and gen-2 dir cleaned up.
        for vol in &vols[0..2] {
            let mpath = EcStoreBackend::object_dir(vol, "b", "obj").join(MANIFEST_FILE);
            let current: ObjectManifest =
                serde_json::from_slice(&std::fs::read(&mpath).unwrap()).unwrap();
            assert_eq!(current.generation_id, "gen-1");
            assert!(!EcStoreBackend::generation_dir(vol, "b", "obj", "gen-2").exists());
        }

        // Also test rollback when no prior manifest existed (must remove manifest.json).
        let m_new = sample_manifest("fresh", 1702, 1_702_000_000_100, "gen-fresh", "cccc", false);
        let res2 = store
            .commit_manifest_inner("b", "fresh", &m_new, Some("gen-fresh"))
            .await;
        assert!(res2.is_err());
        for vol in &vols[0..2] {
            let mpath = EcStoreBackend::object_dir(vol, "b", "fresh").join(MANIFEST_FILE);
            assert!(!mpath.exists());
        }
    }

    #[tokio::test]
    async fn generation_pin_protects_blocks_on_delete_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let vols: Vec<_> = (0..4).map(|i| dir.path().join(format!("d{i}"))).collect();
        let store = EcStoreBackend::open(vols.clone(), Some(2), "us-east-1").unwrap();

        for vol in &vols {
            let bdir = EcStoreBackend::bucket_dir(vol, "b");
            std::fs::create_dir_all(bdir.join(OBJECTS_DIR)).unwrap();
            std::fs::create_dir_all(bdir.join(UPLOADS_DIR)).unwrap();
        }

        let bmeta = store
            .write_block("b", "k", "gen-1", 0, b"pinned payload")
            .await
            .unwrap();
        let mut m = sample_manifest("k", 1700, 1_700_000_000_100, "gen-1", "aaaa", false);
        m.size = 14;
        m.blocks = vec![bmeta];
        store.commit_manifest("b", "k", &m).await.unwrap();

        let pin = GenerationPin::acquire(&store.inner, "b", "k", "gen-1");
        {
            let _bg = store.bucket_lock("b").read().await;
            let _og = store.object_lock("b", "k").write().await;
            store.delete_object_locked("b", "k").await.unwrap();
        }

        // Manifest is removed, but pinned generation blocks remain readable.
        assert!(store.read_manifest("b", "k").await.is_none());
        let data = store.read_block("b", "k", &m, 0).await.unwrap();
        assert_eq!(data, b"pinned payload");

        // Dropping the last pin spawns cleanup which removes the superseded generation dir.
        drop(pin);
        for _ in 0..40 {
            if !EcStoreBackend::generation_dir(&vols[0], "b", "k", "gen-1").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        for vol in &vols {
            assert!(!EcStoreBackend::generation_dir(vol, "b", "k", "gen-1").exists());
        }
    }

    #[test]
    fn upload_meta_quorum_prevents_tombstone_resurrection_and_part_nanos_orders_same_second() {
        let active = UploadMeta {
            upload_id: Uuid::now_v7().to_string(),
            bucket: "b".into(),
            key: "k".into(),
            content_type: "application/octet-stream".into(),
            initiated_secs: 1700,
            user_metadata: BTreeMap::new(),
            tags: BTreeMap::new(),
            aborted_or_completed: false,
        };
        let mut tomb = active.clone();
        tomb.aborted_or_completed = true;

        let chosen = select_quorum_upload_meta(
            vec![tomb.clone(), tomb.clone(), tomb.clone(), active.clone()],
            2,
        )
        .unwrap();
        assert!(chosen.aborted_or_completed);

        let tie =
            select_quorum_upload_meta(vec![tomb.clone(), tomb, active.clone(), active], 2).unwrap();
        assert!(tie.aborted_or_completed);

        let p_old = PartMeta {
            part_number: 1,
            size: 10,
            etag: "aaaa".into(),
            last_modified_secs: 1700,
            last_modified_nanos: 1_700_000_000_100,
        };
        let p_new = PartMeta {
            part_number: 1,
            size: 10,
            etag: "bbbb".into(),
            last_modified_secs: 1700,
            last_modified_nanos: 1_700_000_000_200,
        };
        assert!(part_version_key(&p_new) > part_version_key(&p_old));
    }
}
