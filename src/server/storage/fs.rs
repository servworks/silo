use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use rustfs_gateway::{BucketName, ObjectKey, ServiceBuilder, UploadIdClaim, resolve_upload_async};
use rustfs_gateway_fs::FsBackend;
use rustfs_gateway_types::{
    RecordedUpload,
    persistence::{PersistedLifecycleRule, parse_lifecycle},
};
use sha2::{Digest, Sha256};

use crate::server::storage::LifecycleReport;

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

fn upload_dir(root: &Path, bucket: &str, upload_id: &str) -> PathBuf {
    let digest = hex::encode(Sha256::digest(upload_id.as_bytes()));
    bucket_dir(root, bucket)
        .join("uploads")
        .join(format!("u-{digest}"))
}

fn is_part_filename(name: &str) -> bool {
    name.strip_prefix("p-")
        .and_then(|v| v.parse::<i32>().ok())
        .is_some()
}

struct ParsedVersionRecord {
    sequence: u64,
    key: String,
    version_id: String,
    is_object: bool,
    size: u64,
}

fn parse_version_record(encoded: &str) -> Option<ParsedVersionRecord> {
    let mut lines = encoded.lines();
    let sequence = lines.next()?.parse::<u64>().ok()?;
    let key = String::from_utf8(hex::decode(lines.next()?).ok()?).ok()?;
    let version_id = String::from_utf8(hex::decode(lines.next()?).ok()?).ok()?;
    let is_object = match lines.next()? {
        "object" => true,
        "delete" => false,
        _ => return None,
    };
    let _modified = lines.next()?;
    let _etag = lines.next()?;
    let size = lines
        .next()?
        .parse::<i64>()
        .ok()
        .and_then(|s| u64::try_from(s).ok())?;
    Some(ParsedVersionRecord {
        sequence,
        key,
        version_id,
        is_object,
        size,
    })
}

async fn dir_parts_bytes(parts_dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(mut rd) = tokio::fs::read_dir(parts_dir).await else {
        return 0;
    };
    while let Ok(Some(entry)) = rd.next_entry().await {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else { continue };
        if is_part_filename(s)
            && let Ok(meta) = tokio::fs::symlink_metadata(entry.path()).await
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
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
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            if !s.starts_with("v-") {
                continue;
            }
            let body_path = entry.path().join("body");
            if let Ok(meta) = tokio::fs::metadata(&body_path).await
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }

    if let Ok(mut rd) = tokio::fs::read_dir(bdir.join("uploads")).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            if !s.starts_with("u-") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
                continue;
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                total = total.saturating_add(dir_parts_bytes(&path.join("parts")).await);
            }
        }
    }

    total
}

async fn legacy_object_size_bytes(root: &Path, bucket: &str, key: &str) -> Option<u64> {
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

async fn version_body_size(entry_dir: &Path, fallback_size: u64) -> u64 {
    tokio::fs::symlink_metadata(entry_dir.join("body"))
        .await
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink())
        .map_or(fallback_size, |m| m.len())
}

pub async fn object_size_bytes(root: &Path, bucket: &str, key: &str) -> Option<u64> {
    let versions_dir = bucket_dir(root, bucket).join("versions");
    let mut latest: Option<(u64, bool, PathBuf, u64)> = None;
    if let Ok(mut rd) = tokio::fs::read_dir(&versions_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            if !s.starts_with("v-") {
                continue;
            }
            let dir = entry.path();
            let Ok(encoded) = tokio::fs::read_to_string(dir.join("record")).await else {
                continue;
            };
            let Some(rec) = parse_version_record(&encoded) else {
                continue;
            };
            if rec.key != key {
                continue;
            }
            if latest
                .as_ref()
                .is_none_or(|(seq, _, _, _)| rec.sequence > *seq)
            {
                latest = Some((rec.sequence, rec.is_object, dir, rec.size));
            }
        }
    }
    if let Some((_, is_object, dir, rec_size)) = latest {
        if is_object {
            return Some(version_body_size(&dir, rec_size).await);
        }
        return None;
    }
    legacy_object_size_bytes(root, bucket, key).await
}

pub async fn object_size_bytes_versioned(
    root: &Path,
    bucket: &str,
    key: &str,
    version_id: Option<&str>,
) -> u64 {
    let Some(vid) = version_id else {
        return object_size_bytes(root, bucket, key).await.unwrap_or(0);
    };
    let versions_dir = bucket_dir(root, bucket).join("versions");
    let mut matched: Option<(u64, bool, PathBuf, u64)> = None;
    if let Ok(mut rd) = tokio::fs::read_dir(&versions_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            if !s.starts_with("v-") {
                continue;
            }
            let dir = entry.path();
            let Ok(encoded) = tokio::fs::read_to_string(dir.join("record")).await else {
                continue;
            };
            let Some(rec) = parse_version_record(&encoded) else {
                continue;
            };
            if rec.key == key
                && rec.version_id == vid
                && matched
                    .as_ref()
                    .is_none_or(|(seq, _, _, _)| rec.sequence > *seq)
            {
                matched = Some((rec.sequence, rec.is_object, dir, rec.size));
            }
        }
    }
    if let Some((_, is_object, dir, rec_size)) = matched {
        if is_object {
            return version_body_size(&dir, rec_size).await;
        }
        return 0;
    }
    if vid == "null" {
        return legacy_object_size_bytes(root, bucket, key)
            .await
            .unwrap_or(0);
    }
    0
}

pub async fn part_size_bytes(root: &Path, bucket: &str, upload_id: &str, part_number: i32) -> u64 {
    let path = upload_dir(root, bucket, upload_id)
        .join("parts")
        .join(format!("p-{part_number:05}"));
    tokio::fs::symlink_metadata(&path)
        .await
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink())
        .map_or(0, |m| m.len())
}

pub async fn upload_staged_bytes(root: &Path, bucket: &str, upload_id: &str) -> u64 {
    dir_parts_bytes(&upload_dir(root, bucket, upload_id).join("parts")).await
}

pub async fn is_bucket_versioned(root: &Path, bucket: &str) -> bool {
    let path = bucket_dir(root, bucket).join("versioning-status");
    let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    tokio::fs::read_to_string(&path)
        .await
        .is_ok_and(|content| content.trim() == "Enabled")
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

pub async fn is_healthy(root: &Path) -> bool {
    tokio::fs::metadata(root).await.is_ok_and(|m| m.is_dir())
}

async fn upload_last_activity(
    upload_path: &Path,
    dir_meta: &std::fs::Metadata,
) -> Option<SystemTime> {
    let mut latest = dir_meta.modified().ok();
    let update = |latest: &mut Option<SystemTime>, cand: Option<SystemTime>| {
        if let Some(t) = cand {
            *latest = Some(match *latest {
                Some(prev) if prev >= t => prev,
                _ => t,
            });
        }
    };
    if let Ok(rec_meta) = tokio::fs::symlink_metadata(upload_path.join("record")).await {
        update(&mut latest, rec_meta.modified().ok());
    }
    let parts_dir = upload_path.join("parts");
    if let Ok(parts_meta) = tokio::fs::symlink_metadata(&parts_dir).await {
        update(&mut latest, parts_meta.modified().ok());
    }
    if let Ok(mut parts) = tokio::fs::read_dir(&parts_dir).await {
        while let Ok(Some(part_entry)) = parts.next_entry().await {
            if let Ok(pmeta) = tokio::fs::symlink_metadata(part_entry.path()).await {
                update(&mut latest, pmeta.modified().ok());
            }
        }
    }
    latest
}

pub async fn gc_expired_uploads(root: &Path, max_age: Duration) -> u64 {
    let now = SystemTime::now();
    let mut reaped = 0u64;
    let Ok(mut buckets) = tokio::fs::read_dir(root).await else {
        return 0;
    };
    while let Ok(Some(bucket_entry)) = buckets.next_entry().await {
        let bname = bucket_entry.file_name();
        let Some(bs) = bname.to_str() else { continue };
        if !bs.starts_with("b-") {
            continue;
        }
        let uploads_dir = bucket_entry.path().join("uploads");
        let Ok(mut uploads) = tokio::fs::read_dir(&uploads_dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = uploads.next_entry().await {
            let uname = entry.file_name();
            let Some(us) = uname.to_str() else { continue };
            if !us.starts_with("u-") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let last_activity = upload_last_activity(&path, &meta).await;
            let expired = if max_age.is_zero() {
                last_activity.is_some()
            } else {
                last_activity
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= max_age)
            };
            if expired && tokio::fs::remove_dir_all(&path).await.is_ok() {
                reaped = reaped.saturating_add(1);
            }
        }
    }
    reaped
}

fn lifecycle_rule_prefix(rule: &PersistedLifecycleRule) -> Option<&str> {
    rule.prefix.as_deref().or_else(|| {
        rule.filter.as_ref().and_then(|f| {
            f.prefix
                .as_deref()
                .or_else(|| f.and.as_ref().and_then(|a| a.prefix.as_deref()))
        })
    })
}

async fn read_bucket_abort_rules(bdir: &Path) -> Vec<(Option<String>, i64)> {
    let lc_path = bdir.join("lifecycle");
    let Ok(meta) = tokio::fs::symlink_metadata(&lc_path).await else {
        return Vec::new();
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Vec::new();
    }
    let Ok(bytes) = tokio::fs::read(&lc_path).await else {
        return Vec::new();
    };
    let Some(rest) = bytes.strip_prefix(b"FSLC1\n") else {
        return Vec::new();
    };
    let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
        return Vec::new();
    };
    let Ok(cfg) = parse_lifecycle(&rest[nl + 1..]) else {
        return Vec::new();
    };
    cfg.rules
        .iter()
        .filter(|r| r.enabled())
        .filter_map(|r| {
            let days = r
                .abort_incomplete_multipart_upload
                .as_ref()
                .and_then(|a| a.days_after_initiation)
                .filter(|&d| d > 0)?;
            let prefix = lifecycle_rule_prefix(r)
                .filter(|p| !p.is_empty())
                .map(str::to_owned);
            Some((prefix, i64::from(days)))
        })
        .collect()
}

async fn parse_upload_key_and_initiated(
    upload_dir: &Path,
    dir_meta: &std::fs::Metadata,
) -> Option<(String, i64)> {
    let rec_path = upload_dir.join("record");
    let rec_meta = tokio::fs::symlink_metadata(&rec_path).await.ok()?;
    if !rec_meta.is_file() || rec_meta.file_type().is_symlink() {
        return None;
    }
    let raw = tokio::fs::read_to_string(&rec_path).await.ok()?;
    let mut lines = raw.lines();
    let _bucket_hex = lines.next()?;
    let key_hex = lines.next()?;
    let key = String::from_utf8(hex::decode(key_hex).ok()?).ok()?;
    let _upload_id = lines.next();
    let initiated = lines
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .or_else(|| {
            dir_meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
        })?;
    Some((key, initiated))
}

async fn abort_lifecycle_expired_uploads(root: &Path) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    let mut aborted = 0u64;
    let Ok(mut buckets) = tokio::fs::read_dir(root).await else {
        return 0;
    };
    while let Ok(Some(bucket_entry)) = buckets.next_entry().await {
        let bname = bucket_entry.file_name();
        let Some(bs) = bname.to_str() else { continue };
        if !bs.starts_with("b-") {
            continue;
        }
        let bdir = bucket_entry.path();
        let rules = read_bucket_abort_rules(&bdir).await;
        if rules.is_empty() {
            continue;
        }
        let Ok(mut uploads) = tokio::fs::read_dir(bdir.join("uploads")).await else {
            continue;
        };
        while let Ok(Some(entry)) = uploads.next_entry().await {
            let uname = entry.file_name();
            let Some(us) = uname.to_str() else { continue };
            if !us.starts_with("u-") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let Some((key, initiated)) = parse_upload_key_and_initiated(&path, &meta).await else {
                continue;
            };
            let age = now.saturating_sub(initiated);
            let should_abort = rules.iter().any(|(prefix, days)| {
                prefix.as_deref().is_none_or(|p| key.starts_with(p))
                    && age >= days.saturating_mul(86_400)
            });
            if should_abort && tokio::fs::remove_dir_all(&path).await.is_ok() {
                aborted = aborted.saturating_add(1);
            }
        }
    }
    aborted
}

pub async fn run_lifecycle_pass(root: &Path, inner: &FsBackend) -> Result<LifecycleReport> {
    let expired = inner
        .expire_lifecycle_once()
        .await
        .map_err(|e| anyhow::anyhow!("fs lifecycle expiration failed: {e}"))?;
    let aborted = abort_lifecycle_expired_uploads(root).await;
    Ok(LifecycleReport {
        expired_objects: u64::try_from(expired).unwrap_or(u64::MAX),
        aborted_uploads: aborted,
    })
}

pub async fn multipart_parts_size_bytes(
    root: &Path,
    bucket: &BucketName,
    key: &ObjectKey,
    claim: &UploadIdClaim,
    part_numbers: &[i32],
) -> u64 {
    let Ok(Ok((_, probe))) = resolve_upload_async(claim, bucket, key, |id| async move {
        let digest = hex::encode(Sha256::digest(id.as_bytes()));
        let dir = bucket_dir(root, bucket.as_str())
            .join("uploads")
            .join(format!("u-{digest}"));
        let is_dir = tokio::fs::metadata(&dir).await.is_ok_and(|m| m.is_dir());
        Ok::<_, std::convert::Infallible>(is_dir.then(|| FsUploadProbe {
            bucket: bucket.as_str().to_owned(),
            key: key.as_str().to_owned(),
            id: id.to_owned(),
        }))
    })
    .await
    else {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn write_version_entry(
        bdir: &Path,
        seq: u64,
        key: &str,
        version_id: &str,
        kind: &str,
        body: Option<&[u8]>,
    ) {
        let vdir = bdir.join("versions").join(format!("v-{seq:020}-deadbeef"));
        std::fs::create_dir_all(&vdir).unwrap();
        let size = body.map_or(0, <[u8]>::len);
        if let Some(bytes) = body {
            std::fs::write(vdir.join("body"), bytes).unwrap();
        }
        let rec = format!(
            "{seq}\n{}\n{}\n{kind}\n1700000000\netag\n{size}\n",
            hex::encode(key.as_bytes()),
            hex::encode(version_id.as_bytes()),
        );
        std::fs::write(vdir.join("record"), rec).unwrap();
    }

    #[tokio::test]
    async fn usage_and_versioned_size_helpers_account_for_versions_and_staged_parts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let bdir = bucket_dir(root, "b1");
        std::fs::create_dir_all(bdir.join("objects")).unwrap();
        std::fs::create_dir_all(bdir.join("versions")).unwrap();
        std::fs::create_dir_all(bdir.join("uploads")).unwrap();

        assert!(!is_bucket_versioned(root, "b1").await);
        std::fs::write(bdir.join("versioning-status"), "Enabled\n").unwrap();
        assert!(is_bucket_versioned(root, "b1").await);
        std::fs::write(bdir.join("versioning-status"), "Suspended\n").unwrap();
        assert!(!is_bucket_versioned(root, "b1").await);

        write_version_entry(&bdir, 1, "k.txt", "v1", "object", Some(&[1u8; 100]));
        write_version_entry(&bdir, 2, "k.txt", "v2", "object", Some(&[2u8; 250]));
        write_version_entry(&bdir, 3, "deleted.txt", "vd1", "object", Some(&[3u8; 50]));
        write_version_entry(&bdir, 4, "deleted.txt", "vd2", "delete", None);

        let up_id = "upload-abc";
        let parts_dir = upload_dir(root, "b1", up_id).join("parts");
        std::fs::create_dir_all(&parts_dir).unwrap();
        std::fs::write(parts_dir.join("p-00001"), vec![0u8; 300]).unwrap();
        std::fs::write(parts_dir.join("p-00002"), vec![0u8; 400]).unwrap();

        assert_eq!(
            bucket_usage_bytes(root, "b1").await,
            100 + 250 + 50 + 300 + 400
        );
        assert_eq!(object_size_bytes(root, "b1", "k.txt").await, Some(250));
        assert_eq!(object_size_bytes(root, "b1", "deleted.txt").await, None);
        assert_eq!(
            object_size_bytes_versioned(root, "b1", "k.txt", Some("v1")).await,
            100
        );
        assert_eq!(
            object_size_bytes_versioned(root, "b1", "k.txt", Some("v2")).await,
            250
        );
        assert_eq!(
            object_size_bytes_versioned(root, "b1", "k.txt", None).await,
            250
        );
        assert_eq!(
            object_size_bytes_versioned(root, "b1", "deleted.txt", Some("vd1")).await,
            50
        );
        assert_eq!(
            object_size_bytes_versioned(root, "b1", "deleted.txt", Some("vd2")).await,
            0
        );
        assert_eq!(part_size_bytes(root, "b1", up_id, 1).await, 300);
        assert_eq!(part_size_bytes(root, "b1", up_id, 2).await, 400);
        assert_eq!(part_size_bytes(root, "b1", up_id, 3).await, 0);
        assert_eq!(upload_staged_bytes(root, "b1", up_id).await, 700);
    }

    #[tokio::test]
    async fn gc_expired_uploads_preserves_upload_with_recent_part_activity() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let active_dir = upload_dir(root, "b1", "active-upload");
        let stale_dir = upload_dir(root, "b1", "stale-upload");
        std::fs::create_dir_all(active_dir.join("parts")).unwrap();
        std::fs::create_dir_all(stale_dir.join("parts")).unwrap();

        let old_time = SystemTime::now() - Duration::from_secs(48 * 3600);
        let stale_part = stale_dir.join("parts").join("p-00001");
        std::fs::write(&stale_part, b"old").unwrap();
        std::fs::File::open(&stale_part)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        std::fs::File::open(stale_dir.join("parts"))
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        std::fs::File::open(&stale_dir)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let active_part = active_dir.join("parts").join("p-00001");
        std::fs::write(&active_part, b"fresh").unwrap();
        std::fs::File::open(active_dir.join("parts"))
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        std::fs::File::open(&active_dir)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let reaped = gc_expired_uploads(root, Duration::from_secs(24 * 3600)).await;
        assert_eq!(reaped, 1);
        assert!(!stale_dir.exists());
        assert!(active_dir.exists());
    }
}
