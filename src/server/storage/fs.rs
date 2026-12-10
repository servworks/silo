use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result};
use rustfs_gateway::{BucketName, ObjectKey, ServiceBuilder, UploadIdClaim, resolve_upload};
use rustfs_gateway_fs::FsBackend;
use rustfs_gateway_types::RecordedUpload;
use sha2::{Digest, Sha256};

pub fn open_fs_backend(path: &Path, region: &str) -> Result<Arc<FsBackend>> {
    let backend = FsBackend::open(path)
        .with_context(|| format!("opening fs storage backend at {}", path.display()))?
        .with_region(region)
        .with_context(|| format!("configuring fs storage region {region:?}"))?;
    Ok(Arc::new(backend))
}

pub fn register_fs_handlers(backend: &Arc<FsBackend>, builder: ServiceBuilder) -> ServiceBuilder {
    let b = backend.register_crud(builder);
    let b = backend.register_multipart(b);
    let b = backend.register_versioning(b);
    let b = backend.register_listing(b);
    let b = backend.register_tagging(b);
    let b = backend.register_policy(b);
    let b = backend.register_encryption(b);
    let b = backend.register_cors(b);
    let b = backend.register_acl(b);
    backend.register_lifecycle(b)
}

fn bucket_dir(root: &Path, bucket: &str) -> PathBuf {
    root.join(format!("b-{}", hex::encode(bucket.as_bytes())))
}

pub async fn bucket_usage_bytes(root: &Path, bucket: &str) -> u64 {
    let bdir = bucket_dir(root, bucket);
    let mut total = 0u64;

    if let Ok(mut rd) = tokio::fs::read_dir(bdir.join("objects")).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            if s.starts_with("o-")
                && let Ok(meta) = entry.metadata().await
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }

    if let Ok(mut rd) = tokio::fs::read_dir(bdir.join("versions")).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let body_path = entry.path().join("body");
            if let Ok(meta) = tokio::fs::metadata(&body_path).await
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }

    total
}

pub async fn object_size_bytes(root: &Path, bucket: &str, key: &str) -> Option<u64> {
    let digest = hex::encode(Sha256::digest(key.as_bytes()));
    let path = bucket_dir(root, bucket)
        .join("objects")
        .join(format!("o-{digest}"));
    tokio::fs::metadata(&path)
        .await
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
}

struct FsUploadProbe {
    bucket: String,
    key: String,
    id: String,
}

impl RecordedUpload for FsUploadProbe {
    fn bucket(&self) -> &str {
        &self.bucket
    }

    fn key(&self) -> &str {
        &self.key
    }
}

pub async fn multipart_parts_size_bytes(
    root: &Path,
    bucket: &BucketName,
    key: &ObjectKey,
    claim: &UploadIdClaim,
    part_numbers: &[i32],
) -> u64 {
    let Ok((_, probe)) = resolve_upload(claim, bucket, key, |id| {
        let digest = hex::encode(Sha256::digest(id.as_bytes()));
        let dir = bucket_dir(root, bucket.as_str())
            .join("uploads")
            .join(format!("u-{digest}"));
        if dir.is_dir() {
            Some(FsUploadProbe {
                bucket: bucket.as_str().to_owned(),
                key: key.as_str().to_owned(),
                id: id.to_owned(),
            })
        } else {
            None
        }
    }) else {
        return 0;
    };
    let digest = hex::encode(Sha256::digest(probe.id.as_bytes()));
    let parts_dir = bucket_dir(root, bucket.as_str())
        .join("uploads")
        .join(format!("u-{digest}"))
        .join("parts");
    let mut total = 0u64;
    for num in part_numbers {
        if let Ok(meta) = tokio::fs::metadata(parts_dir.join(format!("p-{num:05}"))).await {
            total = total.saturating_add(meta.len());
        }
    }
    total
}
