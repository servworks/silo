use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::BodyExt;
use md5::{Digest as _, Md5};
use rustfs_erasure_codec::galois_8::ReedSolomon;
use rustfs_gateway::{
    BucketName, ByteStream, ETag, ErrorCode, Handler, HandlerError, HandlerErrorContext,
    HandlerResult, MissingObject, ObjectKey, Req, ResourceVisibility, Resp, ServiceBuilder,
    Timestamp, UploadIdClaim,
    dto::{
        AbortMultipartUpload, AbortMultipartUploadOutput, Bucket, CommonPrefix,
        CompleteMultipartUpload, CompleteMultipartUploadOutput, CopyObject, CopyObjectOutput,
        CreateBucket, CreateBucketOutput, CreateMultipartUpload, CreateMultipartUploadOutput,
        DeleteBucket, DeleteBucketOutput, DeleteObject, DeleteObjectOutput, DeleteObjectTagging,
        DeleteObjectTaggingOutput, DeleteObjects, DeleteObjectsOutput, DeletedObject,
        GetBucketLocation, GetBucketLocationOutput, GetObject, GetObjectOutput, GetObjectTagging,
        GetObjectTaggingOutput, HeadBucket, HeadBucketOutput, HeadObject, HeadObjectOutput,
        ListBuckets, ListBucketsOutput, ListMultipartUploads, ListMultipartUploadsOutput,
        ListObjects, ListObjectsOutput, ListObjectsV2, ListObjectsV2Output, ListParts,
        ListPartsOutput, LocationConstraint, MultipartUpload, Object, Owner, Part, PutObject,
        PutObjectOutput, PutObjectTagging, PutObjectTaggingOutput, Tag, UploadPart,
        UploadPartOutput,
    },
    resolve_upload,
};
use rustfs_gateway_stream::{
    PayloadCaps, PayloadRead, PayloadStream, StreamError, TrailingHeaders,
};
use rustfs_gateway_types::{OpaqueString, RecordedUpload};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
use uuid::Uuid;

use crate::server::{
    storage::{DriveStatus, HealReport, TopologyReport},
    token::unix_now,
};

const OBJECTS_DIR: &str = "objects";
const UPLOADS_DIR: &str = "uploads";
const MANIFEST_FILE: &str = "manifest.json";
const BLOCK_SIZE: usize = 1024 * 1024;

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
}

impl RecordedUpload for UploadMeta {
    fn bucket(&self) -> &str {
        &self.bucket
    }

    fn key(&self) -> &str {
        &self.key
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

pub struct EcStoreBackend {
    volumes: Vec<PathBuf>,
    data_shards: usize,
    parity_shards: usize,
    codec: Option<ReedSolomon>,
    region: String,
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
        for vol in &volumes {
            std::fs::create_dir_all(vol)
                .with_context(|| format!("creating ecstore volume {}", vol.display()))?;
        }
        let codec = if parity > 0 {
            Some(ReedSolomon::new(data_shards, parity).map_err(|e| {
                anyhow::anyhow!("initializing Reed-Solomon ({data_shards}+{parity}): {e:?}")
            })?)
        } else {
            None
        };
        Ok(Self {
            volumes,
            data_shards,
            parity_shards: parity,
            codec,
            region: region.to_owned(),
        })
    }

    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    pub fn volumes(&self) -> &[PathBuf] {
        &self.volumes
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

    fn upload_dir(vol: &Path, bucket: &str, upload_id: &str) -> PathBuf {
        Self::bucket_dir(vol, bucket)
            .join(UPLOADS_DIR)
            .join(upload_id)
    }

    fn resolve_upload_meta(
        &self,
        claim: &UploadIdClaim,
        bucket: &BucketName,
        key: &ObjectKey,
    ) -> Result<(String, UploadMeta), HandlerError> {
        let (_resolved, meta) = resolve_upload(claim, bucket, key, |id| {
            let dir = Self::upload_dir(&self.volumes[0], bucket.as_str(), id);
            let bytes = std::fs::read(dir.join("meta.json")).ok()?;
            serde_json::from_slice::<UploadMeta>(&bytes).ok()
        })
        .map_err(|_| {
            HandlerError::new(
                ErrorCode::NO_SUCH_UPLOAD,
                "The specified multipart upload does not exist.",
            )
        })?;
        Ok((meta.upload_id.clone(), meta))
    }

    fn encode_block(&self, data: &[u8]) -> Result<(Vec<Vec<u8>>, BlockMeta)> {
        let total = self.data_shards + self.parity_shards;
        let shard_size = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(self.data_shards)
        };
        let mut shards: Vec<Vec<u8>> = (0..total).map(|_| vec![0u8; shard_size]).collect();
        for (i, chunk) in data.chunks(shard_size).enumerate() {
            shards[i][..chunk.len()].copy_from_slice(chunk);
        }
        if let Some(rs) = &self.codec {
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
        data_shards: usize,
        block: &BlockMeta,
        mut shard_opts: Vec<Option<Vec<u8>>>,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let available = shard_opts.iter().filter(|s| s.is_some()).count();
        ensure!(
            available >= data_shards,
            "insufficient healthy shards ({available}/{data_shards})"
        );
        if available < shard_opts.len() {
            let rs = self
                .codec
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing shard with parity=0"))?;
            rs.reconstruct(&mut shard_opts)
                .map_err(|e| anyhow::anyhow!("Reed-Solomon reconstruct failed: {e:?}"))?;
        }
        let shards: Vec<Vec<u8>> = shard_opts
            .into_iter()
            .map(|s| s.ok_or_else(|| anyhow::anyhow!("unreconstructed shard")))
            .collect::<Result<Vec<_>>>()?;

        let mut payload = Vec::with_capacity(block.plain_len);
        let mut remaining = block.plain_len;
        for shard in shards.iter().take(data_shards) {
            let take = remaining.min(shard.len());
            payload.extend_from_slice(&shard[..take]);
            remaining -= take;
        }
        Ok((payload, shards))
    }

    async fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
        tokio::fs::write(&tmp, bytes).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }

    async fn bucket_exists(&self, bucket: &str) -> bool {
        let mut present = 0usize;
        for vol in &self.volumes {
            if tokio::fs::metadata(Self::bucket_dir(vol, bucket))
                .await
                .is_ok_and(|m| m.is_dir())
            {
                present += 1;
            }
        }
        present >= self.data_shards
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
        block_idx: usize,
        data: &[u8],
    ) -> Result<BlockMeta, HandlerError> {
        let (shards, meta) = self
            .encode_block(data)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let fname = Self::block_filename(block_idx);
        let mut written = 0usize;
        for (i, vol) in self.volumes.iter().enumerate() {
            let path = Self::object_dir(vol, bucket, key).join(&fname);
            if Self::atomic_write(&path, &shards[i]).await.is_ok() {
                written += 1;
            }
        }
        if written < self.data_shards {
            return Err(HandlerError::internal_error(
                "failed to achieve write quorum across erasure volumes",
            ));
        }
        Ok(meta)
    }

    async fn remove_stale_blocks(&self, bucket: &str, key: &str, keep_count: usize) {
        for vol in &self.volumes {
            let dir = Self::object_dir(vol, bucket, key);
            let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if let Some(rest) = s.strip_prefix("b-").and_then(|r| r.strip_suffix(".bin"))
                    && let Ok(idx) = rest.parse::<usize>()
                    && idx >= keep_count
                {
                    let _ = tokio::fs::remove_file(entry.path()).await;
                }
            }
        }
    }

    async fn commit_manifest(
        &self,
        bucket: &str,
        key: &str,
        manifest: &ObjectManifest,
    ) -> Result<(), HandlerError> {
        let manifest_bytes = serde_json::to_vec(manifest)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let mut written = 0usize;
        for vol in &self.volumes {
            let path = Self::object_dir(vol, bucket, key).join(MANIFEST_FILE);
            if Self::atomic_write(&path, &manifest_bytes).await.is_ok() {
                written += 1;
            }
        }
        if written < self.data_shards {
            return Err(HandlerError::internal_error(
                "failed to achieve manifest write quorum across erasure volumes",
            ));
        }
        Ok(())
    }

    async fn read_manifest(&self, bucket: &str, key: &str) -> Option<ObjectManifest> {
        let mut best: Option<ObjectManifest> = None;
        for vol in &self.volumes {
            let path = Self::object_dir(vol, bucket, key).join(MANIFEST_FILE);
            if let Ok(bytes) = tokio::fs::read(&path).await
                && let Ok(m) = serde_json::from_slice::<ObjectManifest>(&bytes)
                && best
                    .as_ref()
                    .is_none_or(|b| m.last_modified_secs >= b.last_modified_secs)
            {
                best = Some(m);
            }
        }
        best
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
        let fname = Self::block_filename(block_idx);
        let mut shard_opts: Vec<Option<Vec<u8>>> = Vec::with_capacity(self.volumes.len());
        for (i, vol) in self.volumes.iter().enumerate() {
            let shard_path = Self::object_dir(vol, bucket, key).join(&fname);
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
            .reconstruct_block(manifest.data_shards, block, shard_opts)
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        Ok(payload)
    }

    async fn list_all_manifests(&self, bucket: &str) -> Vec<ObjectManifest> {
        let mut by_key: BTreeMap<String, ObjectManifest> = BTreeMap::new();
        for vol in &self.volumes {
            let objs_dir = Self::bucket_dir(vol, bucket).join(OBJECTS_DIR);
            let Ok(mut rd) = tokio::fs::read_dir(&objs_dir).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let mpath = entry.path().join(MANIFEST_FILE);
                if let Ok(bytes) = tokio::fs::read(&mpath).await
                    && let Ok(m) = serde_json::from_slice::<ObjectManifest>(&bytes)
                {
                    let replace = by_key
                        .get(&m.key)
                        .is_none_or(|old| m.last_modified_secs >= old.last_modified_secs);
                    if replace {
                        by_key.insert(m.key.clone(), m);
                    }
                }
            }
        }
        by_key.into_values().collect()
    }

    pub async fn bucket_usage_bytes(&self, bucket: &str) -> u64 {
        self.list_all_manifests(bucket)
            .await
            .into_iter()
            .map(|m| m.size)
            .sum()
    }

    pub async fn object_size_bytes(&self, bucket: &str, key: &str) -> Option<u64> {
        self.read_manifest(bucket, key).await.map(|m| m.size)
    }

    pub async fn multipart_parts_size_bytes(
        &self,
        bucket: &BucketName,
        key: &ObjectKey,
        claim: &UploadIdClaim,
        part_numbers: &[i32],
    ) -> u64 {
        let Ok((upload_id, _)) = self.resolve_upload_meta(claim, bucket, key) else {
            return 0;
        };
        let dir = Self::upload_dir(&self.volumes[0], bucket.as_str(), &upload_id);
        let mut total = 0u64;
        for num in part_numbers {
            if let Ok(meta) = tokio::fs::metadata(dir.join(format!("part-{num:05}.bin"))).await {
                total = total.saturating_add(meta.len());
            }
        }
        total
    }

    async fn list_all_bucket_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for vol in &self.volumes {
            let Ok(mut rd) = tokio::fs::read_dir(vol).await else {
                continue;
            };
            while let Ok(Some(entry)) = rd.next_entry().await {
                let fname = entry.file_name();
                let Some(s) = fname.to_str() else { continue };
                if let Some(hex_part) = s.strip_prefix("b-")
                    && let Ok(raw) = hex::decode(hex_part)
                    && let Ok(name) = String::from_utf8(raw)
                {
                    names.insert(name);
                }
            }
        }
        names.into_iter().collect()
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

        let buckets = self.list_all_bucket_names().await;
        for bucket in buckets {
            if let Some(tb) = target_bucket
                && bucket != tb
            {
                continue;
            }
            for vol in &self.volumes {
                let bdir = Self::bucket_dir(vol, &bucket);
                let _ = tokio::fs::create_dir_all(bdir.join(OBJECTS_DIR)).await;
                let _ = tokio::fs::create_dir_all(bdir.join(UPLOADS_DIR)).await;
            }
            let manifests = self.list_all_manifests(&bucket).await;
            for manifest in manifests {
                if let Some(tp) = target_prefix
                    && !manifest.key.starts_with(tp)
                {
                    continue;
                }
                report.objects_scanned += 1;
                let manifest_bytes = serde_json::to_vec(&manifest)?;
                let mut obj_repaired = false;
                let mut obj_failed = false;

                for (block_idx, block) in manifest.blocks.iter().enumerate() {
                    let fname = Self::block_filename(block_idx);
                    let mut shard_opts: Vec<Option<Vec<u8>>> =
                        Vec::with_capacity(self.volumes.len());
                    let mut degraded = Vec::new();
                    for (i, vol) in self.volumes.iter().enumerate() {
                        let odir = Self::object_dir(vol, &bucket, &manifest.key);
                        let shard_ok = match tokio::fs::read(odir.join(&fname)).await {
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
                    match self.reconstruct_block(manifest.data_shards, block, shard_opts) {
                        Ok((_, shards)) => {
                            for idx in degraded {
                                let odir =
                                    Self::object_dir(&self.volumes[idx], &bucket, &manifest.key);
                                if Self::atomic_write(&odir.join(&fname), &shards[idx])
                                    .await
                                    .is_ok()
                                {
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

                for vol in &self.volumes {
                    let mpath = Self::object_dir(vol, &bucket, &manifest.key).join(MANIFEST_FILE);
                    if !mpath.exists() && Self::atomic_write(&mpath, &manifest_bytes).await.is_ok()
                    {
                        obj_repaired = true;
                    }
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
        let mut drives = Vec::with_capacity(self.volumes.len());
        let mut online_drives = 0usize;
        for (index, vol) in self.volumes.iter().enumerate() {
            let online = tokio::fs::metadata(vol).await.is_ok_and(|m| m.is_dir());
            let probe = vol.join(format!(".silo-probe-{}", Uuid::new_v4()));
            let writable = if online && tokio::fs::write(&probe, b"ok").await.is_ok() {
                let _ = tokio::fs::remove_file(&probe).await;
                true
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
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            total_drives: self.volumes.len(),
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

fn parse_byte_range(header: &str, total_len: u64) -> Result<(u64, u64), HandlerError> {
    let spec = header
        .strip_prefix("bytes=")
        .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_RANGE, "invalid Range header"))?;
    let first = spec.split(',').next().unwrap_or_default().trim();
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
        return Ok((start, total_len - 1));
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
    Ok((start, end))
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
                let ctime = tokio::fs::metadata(Self::bucket_dir(&self.volumes[0], &name))
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs() as i64);
                buckets.push(Bucket {
                    name: bn,
                    creation_date: Timestamp::from_secs(ctime),
                    bucket_region: Some(self.region.clone()),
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
        let bucket = request.input().bucket.as_str().to_owned();
        if self.bucket_exists(&bucket).await {
            return Ok(Resp::new(CreateBucketOutput {
                location: Some(format!("/{bucket}")),
            }));
        }
        let mut created = 0usize;
        for vol in &self.volumes {
            let bdir = Self::bucket_dir(vol, &bucket);
            if tokio::fs::create_dir_all(bdir.join(OBJECTS_DIR))
                .await
                .is_ok()
                && tokio::fs::create_dir_all(bdir.join(UPLOADS_DIR))
                    .await
                    .is_ok()
            {
                created += 1;
            }
        }
        if created < self.data_shards {
            return Err(HandlerError::internal_error(
                "failed to create bucket quorum",
            ));
        }
        Ok(Resp::new(CreateBucketOutput {
            location: Some(format!("/{bucket}")),
        }))
    }
}

impl Handler<HeadBucket> for EcStoreBackend {
    async fn call(&self, request: Req<HeadBucket>) -> HandlerResult<HeadBucket> {
        self.require_bucket(request.input().bucket.as_str()).await?;
        Ok(Resp::new(HeadBucketOutput {
            bucket_region: self.region.clone(),
        }))
    }
}

impl Handler<GetBucketLocation> for EcStoreBackend {
    async fn call(&self, request: Req<GetBucketLocation>) -> HandlerResult<GetBucketLocation> {
        self.require_bucket(request.input().bucket.as_str()).await?;
        let constraint = if self.region == "us-east-1" {
            None
        } else {
            Some(LocationConstraint::custom(self.region.clone()))
        };
        Ok(Resp::new(GetBucketLocationOutput {
            location_constraint: constraint,
        }))
    }
}

impl Handler<DeleteBucket> for EcStoreBackend {
    async fn call(&self, request: Req<DeleteBucket>) -> HandlerResult<DeleteBucket> {
        let bucket = request.input().bucket.as_str().to_owned();
        self.require_bucket(&bucket).await?;
        if !self.list_all_manifests(&bucket).await.is_empty() {
            return Err(HandlerError::new(
                ErrorCode::BUCKET_NOT_EMPTY,
                "The bucket you tried to delete is not empty.",
            ));
        }
        for vol in &self.volumes {
            let _ = tokio::fs::remove_dir_all(Self::bucket_dir(vol, &bucket)).await;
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

        let mut md5 = Md5::new();
        let mut total_size = 0u64;
        let mut blocks = Vec::new();
        let mut buf = Vec::with_capacity(BLOCK_SIZE.min(64 * 1024));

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
                            let bmeta = self.write_block(bucket, key, blocks.len(), &buf).await?;
                            blocks.push(bmeta);
                            buf.clear();
                        }
                    }
                }
            }
        }
        if !buf.is_empty() {
            let bmeta = self.write_block(bucket, key, blocks.len(), &buf).await?;
            blocks.push(bmeta);
            buf.clear();
        }

        self.remove_stale_blocks(bucket, key, blocks.len()).await;

        let etag_hex = hex::encode(md5.finalize());
        let manifest = ObjectManifest {
            key: key.to_owned(),
            size: total_size,
            etag: etag_hex,
            content_type,
            last_modified_secs: unix_now() as i64,
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            block_size: BLOCK_SIZE,
            blocks,
            user_metadata,
            tags: BTreeMap::new(),
        };
        self.commit_manifest(bucket, key, &manifest).await?;

        Ok(Resp::new(PutObjectOutput {
            e_tag: make_etag(&manifest.etag)?,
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
        let manifest = self
            .read_manifest(&bucket, &key)
            .await
            .ok_or_else(|| no_such_key(&key))?;

        if let Some(ref im) = input.if_match
            && !etag_matches(im, &manifest.etag)
        {
            return Err(HandlerError::new(
                ErrorCode::PRECONDITION_FAILED,
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
        if let Some(ref inm) = input.if_none_match
            && etag_matches(inm, &manifest.etag)
        {
            return Err(HandlerError::new(ErrorCode::NOT_MODIFIED, "Not Modified"));
        }

        let (status, range_start, range_end, content_range) =
            if let Some(ref range_hdr) = input.range {
                let (start, end) = parse_byte_range(range_hdr.as_str(), manifest.size)?;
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

        // Read the first block eagerly so quorum failure surfaces as an S3 error before headers commit.
        let first_data = self
            .read_block(&bucket, &key, &manifest, first_block)
            .await?;
        let first_offset = (range_start % block_size) as usize;
        let first_end = if first_block == last_block {
            ((range_end % block_size) as usize + 1).min(first_data.len())
        } else {
            first_data.len()
        };
        let first_chunk = Bytes::copy_from_slice(&first_data[first_offset..first_end]);

        let body_stream = if first_block == last_block {
            ByteStream::from_bytes(first_chunk)
        } else {
            let (tx, rx) = mpsc::channel::<Result<Bytes, StreamError>>(2);
            let volumes = self.volumes.clone();
            let data_shards = self.data_shards;
            let parity_shards = self.parity_shards;
            let region = self.region.clone();
            let manifest_clone = manifest.clone();
            let bucket_clone = bucket.clone();
            let key_clone = key.clone();
            tokio::spawn(async move {
                if tx.send(Ok(first_chunk)).await.is_err() {
                    return;
                }
                let Ok(reader) = EcStoreBackend::open(volumes, Some(parity_shards), &region) else {
                    let _ = tx.send(Err(StreamError::incomplete_body())).await;
                    return;
                };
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
                let _ = data_shards;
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
        self.require_bucket(input.bucket.as_str()).await?;
        let manifest = self
            .read_manifest(input.bucket.as_str(), input.key.as_str())
            .await
            .ok_or_else(|| no_such_key(input.key.as_str()))?;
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
        self.require_bucket(input.bucket.as_str()).await?;
        for vol in &self.volumes {
            let _ = tokio::fs::remove_dir_all(Self::object_dir(
                vol,
                input.bucket.as_str(),
                input.key.as_str(),
            ))
            .await;
        }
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
        self.require_bucket(input.bucket.as_str()).await?;
        let mut deleted = Vec::new();
        for entry in entries {
            let key_str = entry.key.as_str().to_owned();
            for vol in &self.volumes {
                let _ = tokio::fs::remove_dir_all(Self::object_dir(
                    vol,
                    input.bucket.as_str(),
                    &key_str,
                ))
                .await;
            }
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
        self.require_bucket(dst_bucket).await?;

        let src_manifest = self
            .read_manifest(&src_bucket, &src_key)
            .await
            .ok_or_else(|| HandlerError::as_copy_source_refusal(no_such_key(&src_key)))?;

        let mut md5 = Md5::new();
        let mut dst_blocks = Vec::with_capacity(src_manifest.blocks.len());
        let mut buf = Vec::with_capacity(BLOCK_SIZE.min(64 * 1024));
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
                        .write_block(dst_bucket, dst_key, dst_blocks.len(), &buf)
                        .await?;
                    dst_blocks.push(bmeta);
                    buf.clear();
                }
            }
        }
        if !buf.is_empty() {
            let bmeta = self
                .write_block(dst_bucket, dst_key, dst_blocks.len(), &buf)
                .await?;
            dst_blocks.push(bmeta);
            buf.clear();
        }
        self.remove_stale_blocks(dst_bucket, dst_key, dst_blocks.len())
            .await;

        let manifest = ObjectManifest {
            key: dst_key.to_owned(),
            size: src_manifest.size,
            etag: hex::encode(md5.finalize()),
            content_type: src_manifest.content_type,
            last_modified_secs: unix_now() as i64,
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            block_size: BLOCK_SIZE,
            blocks: dst_blocks,
            user_metadata: src_manifest.user_metadata,
            tags: src_manifest.tags,
        };
        self.commit_manifest(dst_bucket, dst_key, &manifest).await?;

        Ok(Resp::new(CopyObjectOutput {
            e_tag: Some(make_etag(&manifest.etag)?),
            last_modified: Some(Timestamp::from_secs(manifest.last_modified_secs)),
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
        let mut contents = Vec::new();
        let mut common_set = BTreeSet::new();
        let mut is_truncated = false;
        let mut next_marker = None;

        for m in manifests {
            if !m.key.starts_with(&prefix) || (!marker.is_empty() && m.key <= marker) {
                continue;
            }
            if let Some(ref delim) = input.delimiter {
                let rest = &m.key[prefix.len()..];
                if let Some(pos) = rest.find(delim.as_str()) {
                    common_set.insert(format!("{prefix}{}", &rest[..pos + delim.len()]));
                    continue;
                }
            }
            if contents.len() >= max_keys {
                is_truncated = true;
                next_marker = contents.last().map(|o: &Object| o.key.as_str().to_owned());
                break;
            }
            if let Ok(obj_key) = ObjectKey::new(m.key) {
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
        Ok(Resp::new(ListObjectsOutput {
            name: bucket_name,
            prefix,
            marker,
            next_marker,
            max_keys: max_keys as i32,
            delimiter: input.delimiter,
            is_truncated,
            contents,
            common_prefixes,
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
        let mut contents = Vec::new();
        let mut common_set = BTreeSet::new();
        let mut is_truncated = false;
        let mut next_token = None;

        for m in manifests {
            if !m.key.starts_with(&prefix) || (!start_after.is_empty() && m.key <= start_after) {
                continue;
            }
            if let Some(ref delim) = input.delimiter {
                let rest = &m.key[prefix.len()..];
                if let Some(pos) = rest.find(delim.as_str()) {
                    common_set.insert(format!("{prefix}{}", &rest[..pos + delim.len()]));
                    continue;
                }
            }
            if contents.len() >= max_keys {
                is_truncated = true;
                next_token = contents
                    .last()
                    .map(|o: &Object| OpaqueString::new(o.key.as_str().to_owned()));
                break;
            }
            if let Ok(obj_key) = ObjectKey::new(m.key) {
                contents.push(Object {
                    key: obj_key,
                    last_modified: Timestamp::from_secs(m.last_modified_secs),
                    e_tag: make_etag(&m.etag).ok(),
                    size: m.size as i64,
                    ..Object::default()
                });
            }
        }
        let common_prefixes: Vec<CommonPrefix> = common_set
            .into_iter()
            .map(|p| CommonPrefix { prefix: p })
            .collect();
        let key_count = (contents.len() + common_prefixes.len()) as i32;
        Ok(Resp::new(ListObjectsV2Output {
            is_truncated,
            contents,
            name: bucket_name,
            prefix,
            delimiter: input.delimiter,
            max_keys: max_keys as i32,
            common_prefixes,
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
        self.require_bucket(input.bucket.as_str()).await?;
        let upload_id = Uuid::now_v7().to_string();
        let meta = UploadMeta {
            upload_id: upload_id.clone(),
            bucket: input.bucket.as_str().to_owned(),
            key: input.key.as_str().to_owned(),
            content_type: input
                .content_type
                .unwrap_or_else(|| "application/octet-stream".to_owned()),
            initiated_secs: unix_now() as i64,
            user_metadata: input.metadata.into_iter().collect(),
        };
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let dir = Self::upload_dir(&self.volumes[0], input.bucket.as_str(), &upload_id);
        Self::atomic_write(&dir.join("meta.json"), &meta_bytes)
            .await
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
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
        self.require_bucket(input.bucket.as_str()).await?;
        let (upload_id, _) =
            self.resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)?;
        let dir = Self::upload_dir(&self.volumes[0], input.bucket.as_str(), &upload_id);
        let part_path = dir.join(format!("part-{:05}.bin", input.part_number));
        let tmp_path = part_path.with_extension(format!("tmp-{}", Uuid::new_v4()));

        let mut file = tokio::fs::File::create(&tmp_path)
            .await
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        let mut md5 = Md5::new();
        if let Some(stream) = input.body {
            let mut body = stream.into_body();
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res.map_err(|_| {
                    HandlerError::new(ErrorCode::INCOMPLETE_BODY, "incomplete request body")
                })?;
                if let Ok(chunk) = frame.into_data() {
                    md5.update(&chunk);
                    file.write_all(&chunk)
                        .await
                        .map_err(|e| HandlerError::internal_error(e.to_string()))?;
                }
            }
        }
        file.flush()
            .await
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;
        drop(file);
        tokio::fs::rename(&tmp_path, &part_path)
            .await
            .map_err(|e| HandlerError::internal_error(e.to_string()))?;

        let etag_hex = hex::encode(md5.finalize());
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
        self.require_bucket(bucket).await?;
        let (upload_id, meta) =
            self.resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)?;
        let dir = Self::upload_dir(&self.volumes[0], bucket, &upload_id);
        let completed_parts = input.multipart_upload.parts;
        if completed_parts.is_empty() {
            return Err(HandlerError::new(
                ErrorCode::MALFORMED_XML,
                "CompleteMultipartUpload requires at least one part",
            ));
        }

        let mut total_size = 0u64;
        let mut md5_concat = Vec::new();
        let mut blocks = Vec::new();
        let mut buf = Vec::with_capacity(BLOCK_SIZE.min(64 * 1024));
        let mut io_buf = vec![0u8; 256 * 1024];

        for part in &completed_parts {
            let num = part.part_number;
            let mut file = tokio::fs::File::open(dir.join(format!("part-{num:05}.bin")))
                .await
                .map_err(|_| {
                    HandlerError::new(ErrorCode::INVALID_PART, "specified part not found")
                })?;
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
                total_size += n as u64;
                let mut offset = 0usize;
                while offset < data.len() {
                    let take = (BLOCK_SIZE - buf.len()).min(data.len() - offset);
                    buf.extend_from_slice(&data[offset..offset + take]);
                    offset += take;
                    if buf.len() == BLOCK_SIZE {
                        let bmeta = self.write_block(bucket, key, blocks.len(), &buf).await?;
                        blocks.push(bmeta);
                        buf.clear();
                    }
                }
            }
            md5_concat.extend_from_slice(&part_md5.finalize());
        }
        if !buf.is_empty() {
            let bmeta = self.write_block(bucket, key, blocks.len(), &buf).await?;
            blocks.push(bmeta);
            buf.clear();
        }
        self.remove_stale_blocks(bucket, key, blocks.len()).await;

        let multipart_etag = format!(
            "{}-{}",
            hex::encode(Md5::digest(&md5_concat)),
            completed_parts.len()
        );
        let manifest = ObjectManifest {
            key: key.to_owned(),
            size: total_size,
            etag: multipart_etag,
            content_type: meta.content_type,
            last_modified_secs: unix_now() as i64,
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            block_size: BLOCK_SIZE,
            blocks,
            user_metadata: meta.user_metadata,
            tags: BTreeMap::new(),
        };
        self.commit_manifest(bucket, key, &manifest).await?;
        let _ = tokio::fs::remove_dir_all(&dir).await;

        Ok(Resp::new(CompleteMultipartUploadOutput {
            location: Some(format!("/{bucket}/{key}")),
            bucket: Some(input.bucket),
            key: Some(input.key),
            e_tag: Some(make_etag(&manifest.etag)?),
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
        self.require_bucket(input.bucket.as_str()).await?;
        let (upload_id, _) =
            self.resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)?;
        let dir = Self::upload_dir(&self.volumes[0], input.bucket.as_str(), &upload_id);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(Resp::new(AbortMultipartUploadOutput::default()))
    }
}

impl Handler<ListParts> for EcStoreBackend {
    async fn call(&self, request: Req<ListParts>) -> HandlerResult<ListParts> {
        let input = request.into_input();
        self.require_bucket(input.bucket.as_str()).await?;
        let (upload_id, _) =
            self.resolve_upload_meta(&input.upload_id, &input.bucket, &input.key)?;
        let dir = Self::upload_dir(&self.volumes[0], input.bucket.as_str(), &upload_id);
        let mut parts = Vec::new();
        if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if let Some(num_s) = s.strip_prefix("part-").and_then(|r| r.strip_suffix(".bin"))
                    && let Ok(num) = num_s.parse::<i32>()
                    && let Ok(bytes) = tokio::fs::read(entry.path()).await
                {
                    let etag_hex = hex::encode(Md5::digest(&bytes));
                    if let Ok(e_tag) = make_etag(&etag_hex) {
                        parts.push(Part {
                            part_number: num,
                            last_modified: Some(Timestamp::from_secs(unix_now() as i64)),
                            e_tag,
                            size: bytes.len() as i64,
                            ..Part::default()
                        });
                    }
                }
            }
        }
        parts.sort_by_key(|p| p.part_number);
        Ok(Resp::new(ListPartsOutput {
            bucket: input.bucket,
            key: input.key,
            upload_id,
            max_parts: input.max_parts.unwrap_or(1000),
            is_truncated: false,
            parts,
            ..ListPartsOutput::default()
        }))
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
        let udir = Self::bucket_dir(&self.volumes[0], &bucket).join(UPLOADS_DIR);
        let mut uploads = Vec::new();
        if let Ok(mut rd) = tokio::fs::read_dir(&udir).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                if let Ok(bytes) = tokio::fs::read(entry.path().join("meta.json")).await
                    && let Ok(meta) = serde_json::from_slice::<UploadMeta>(&bytes)
                {
                    if let Some(ref prefix) = input.prefix
                        && !meta.key.starts_with(prefix)
                    {
                        continue;
                    }
                    if let Ok(obj_key) = ObjectKey::new(meta.key) {
                        uploads.push(MultipartUpload {
                            upload_id: Some(meta.upload_id),
                            key: Some(obj_key),
                            initiated: Some(Timestamp::from_secs(meta.initiated_secs)),
                            ..MultipartUpload::default()
                        });
                    }
                }
            }
        }
        Ok(Resp::new(ListMultipartUploadsOutput {
            bucket: bucket_name,
            prefix: input.prefix,
            max_uploads: input.max_uploads.unwrap_or(1000),
            is_truncated: false,
            uploads,
            ..ListMultipartUploadsOutput::default()
        }))
    }
}

impl Handler<GetObjectTagging> for EcStoreBackend {
    async fn call(&self, request: Req<GetObjectTagging>) -> HandlerResult<GetObjectTagging> {
        let input = request.into_input();
        self.require_bucket(input.bucket.as_str()).await?;
        let manifest = self
            .read_manifest(input.bucket.as_str(), input.key.as_str())
            .await
            .ok_or_else(|| no_such_key(input.key.as_str()))?;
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
        self.require_bucket(input.bucket.as_str()).await?;
        let mut manifest = self
            .read_manifest(input.bucket.as_str(), input.key.as_str())
            .await
            .ok_or_else(|| no_such_key(input.key.as_str()))?;
        manifest.tags = input
            .tagging
            .tag_set
            .into_iter()
            .filter_map(|t| Some((t.key?, t.value.unwrap_or_default())))
            .collect();
        self.commit_manifest(input.bucket.as_str(), input.key.as_str(), &manifest)
            .await?;
        Ok(Resp::new(PutObjectTaggingOutput::default()))
    }
}

impl Handler<DeleteObjectTagging> for EcStoreBackend {
    async fn call(&self, request: Req<DeleteObjectTagging>) -> HandlerResult<DeleteObjectTagging> {
        let input = request.into_input();
        self.require_bucket(input.bucket.as_str()).await?;
        let mut manifest = self
            .read_manifest(input.bucket.as_str(), input.key.as_str())
            .await
            .ok_or_else(|| no_such_key(input.key.as_str()))?;
        manifest.tags.clear();
        self.commit_manifest(input.bucket.as_str(), input.key.as_str(), &manifest)
            .await?;
        Ok(Resp::new(DeleteObjectTaggingOutput::default()))
    }
}
