pub mod ecstore;
pub mod fs;

use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use anyhow::Result;
use rustfs_gateway::{
    BucketName, Handler, HandlerError, HandlerResult, ObjectKey, Req, ServiceBuilder,
    UploadIdClaim,
    dto::{
        DeleteBucket, LifecycleRule, ListMultipartUploads, ListObjectVersions, ListObjects,
        ListObjectsV2, Status, Tag,
    },
};
use rustfs_gateway_fs::FsBackend;
use rustfs_gateway_types::persistence::{PersistedLifecycleConfiguration, PersistedLifecycleRule};
use serde::Serialize;

use crate::server::config::StorageConfig;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LifecycleReport {
    pub expired_objects: u64,
    pub aborted_uploads: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealReport {
    pub backend: String,
    pub objects_scanned: u64,
    pub objects_healed: u64,
    pub shards_repaired: u64,
    pub objects_failed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriveStatus {
    pub index: usize,
    pub path: String,
    pub online: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopologyReport {
    pub backend: String,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub total_drives: usize,
    pub online_drives: usize,
    pub drives: Vec<DriveStatus>,
}

#[derive(Clone)]
pub enum StorageBackend {
    Fs {
        path: PathBuf,
        inner: Arc<FsBackend>,
    },
    EcStore(Arc<ecstore::EcStoreBackend>),
}

impl StorageBackend {
    pub fn open(cfg: &StorageConfig, region: &str) -> Result<Self> {
        match cfg {
            StorageConfig::Fs { path } => {
                let inner = fs::open_fs_backend(path, region)?;
                Ok(Self::Fs {
                    path: path.clone(),
                    inner,
                })
            }
            StorageConfig::Ecstore {
                volumes,
                erasure_parity,
                ..
            } => {
                let paths: Vec<PathBuf> = volumes.iter().map(PathBuf::from).collect();
                let inner = ecstore::EcStoreBackend::open(paths, *erasure_parity, region)?;
                Ok(Self::EcStore(Arc::new(inner)))
            }
        }
    }

    pub fn register_handlers(&self, builder: ServiceBuilder) -> ServiceBuilder {
        match self {
            Self::Fs { inner, .. } => fs::register_fs_handlers(inner, builder),
            Self::EcStore(inner) => inner.register_all(builder),
        }
    }

    pub async fn heal(&self, bucket_filter: Option<&str>) -> Result<HealReport> {
        match self {
            Self::Fs { .. } => Ok(HealReport {
                backend: "fs".into(),
                objects_scanned: 0,
                objects_healed: 0,
                shards_repaired: 0,
                objects_failed: 0,
            }),
            Self::EcStore(inner) => inner.heal(bucket_filter).await,
        }
    }

    pub async fn bucket_usage_bytes(&self, bucket: &str) -> u64 {
        match self {
            Self::Fs { path, .. } => fs::bucket_usage_bytes(path, bucket).await,
            Self::EcStore(inner) => inner.bucket_usage_bytes(bucket).await,
        }
    }

    pub async fn object_size_bytes(&self, bucket: &str, key: &str) -> Option<u64> {
        match self {
            Self::Fs { path, .. } => fs::object_size_bytes(path, bucket, key).await,
            Self::EcStore(inner) => inner.object_size_bytes(bucket, key).await,
        }
    }

    pub async fn object_size_bytes_versioned(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> u64 {
        match self {
            Self::Fs { path, .. } => {
                fs::object_size_bytes_versioned(path, bucket, key, version_id).await
            }
            Self::EcStore(inner) => {
                inner
                    .object_size_bytes_versioned(bucket, key, version_id)
                    .await
            }
        }
    }

    pub async fn part_size_bytes(&self, bucket: &str, upload_id: &str, part_number: i32) -> u64 {
        match self {
            Self::Fs { path, .. } => {
                fs::part_size_bytes(path, bucket, upload_id, part_number).await
            }
            Self::EcStore(inner) => inner.part_size_bytes(bucket, upload_id, part_number).await,
        }
    }

    pub async fn upload_staged_bytes(&self, bucket: &str, upload_id: &str) -> u64 {
        match self {
            Self::Fs { path, .. } => fs::upload_staged_bytes(path, bucket, upload_id).await,
            Self::EcStore(inner) => inner.upload_staged_bytes(bucket, upload_id).await,
        }
    }

    pub async fn is_bucket_versioned(&self, bucket: &str) -> bool {
        match self {
            Self::Fs { path, .. } => fs::is_bucket_versioned(path, bucket).await,
            Self::EcStore(inner) => inner.is_bucket_versioned(bucket).await,
        }
    }

    pub async fn multipart_parts_size_bytes(
        &self,
        bucket: &BucketName,
        key: &ObjectKey,
        claim: &UploadIdClaim,
        part_numbers: &[i32],
    ) -> u64 {
        match self {
            Self::Fs { path, .. } => {
                fs::multipart_parts_size_bytes(path, bucket, key, claim, part_numbers).await
            }
            Self::EcStore(inner) => {
                inner
                    .multipart_parts_size_bytes(bucket, key, claim, part_numbers)
                    .await
            }
        }
    }

    pub async fn is_healthy(&self) -> bool {
        match self {
            Self::Fs { path, .. } => fs::is_healthy(path).await,
            Self::EcStore(inner) => inner.is_healthy().await,
        }
    }

    pub async fn gc_expired_uploads(&self, max_age: Duration) -> u64 {
        match self {
            Self::Fs { path, .. } => fs::gc_expired_uploads(path, max_age).await,
            Self::EcStore(inner) => inner.gc_expired_uploads(max_age).await,
        }
    }

    pub async fn run_lifecycle_pass(&self) -> Result<LifecycleReport> {
        match self {
            Self::Fs { path, inner } => fs::run_lifecycle_pass(path, inner).await,
            Self::EcStore(inner) => inner.run_lifecycle_pass().await,
        }
    }

    pub async fn topology(&self) -> TopologyReport {
        match self {
            Self::Fs { path, .. } => {
                let online = tokio::fs::metadata(path).await.is_ok_and(|m| m.is_dir());
                TopologyReport {
                    backend: "fs".into(),
                    data_shards: 1,
                    parity_shards: 0,
                    total_drives: 1,
                    online_drives: usize::from(online),
                    drives: vec![DriveStatus {
                        index: 0,
                        path: path.display().to_string(),
                        online,
                        writable: online,
                    }],
                }
            }
            Self::EcStore(inner) => inner.topology().await,
        }
    }

    pub async fn call_list_objects(&self, req: Req<ListObjects>) -> HandlerResult<ListObjects> {
        match self {
            Self::Fs { inner, .. } => Handler::<ListObjects>::call(inner.as_ref(), req).await,
            Self::EcStore(inner) => Handler::<ListObjects>::call(inner.as_ref(), req).await,
        }
    }

    pub async fn call_list_objects_v2(
        &self,
        req: Req<ListObjectsV2>,
    ) -> HandlerResult<ListObjectsV2> {
        match self {
            Self::Fs { inner, .. } => Handler::<ListObjectsV2>::call(inner.as_ref(), req).await,
            Self::EcStore(inner) => Handler::<ListObjectsV2>::call(inner.as_ref(), req).await,
        }
    }

    pub async fn call_list_object_versions(
        &self,
        req: Req<ListObjectVersions>,
    ) -> HandlerResult<ListObjectVersions> {
        match self {
            Self::Fs { inner, .. } => {
                Handler::<ListObjectVersions>::call(inner.as_ref(), req).await
            }
            Self::EcStore(_) => Err(HandlerError::not_implemented("ListObjectVersions")),
        }
    }

    pub async fn call_list_multipart_uploads(
        &self,
        req: Req<ListMultipartUploads>,
    ) -> HandlerResult<ListMultipartUploads> {
        match self {
            Self::Fs { inner, .. } => {
                Handler::<ListMultipartUploads>::call(inner.as_ref(), req).await
            }
            Self::EcStore(inner) => {
                Handler::<ListMultipartUploads>::call(inner.as_ref(), req).await
            }
        }
    }

    pub async fn call_delete_bucket(&self, req: Req<DeleteBucket>) -> HandlerResult<DeleteBucket> {
        match self {
            Self::Fs { inner, .. } => Handler::<DeleteBucket>::call(inner.as_ref(), req).await,
            Self::EcStore(inner) => Handler::<DeleteBucket>::call(inner.as_ref(), req).await,
        }
    }
}

pub(crate) fn lifecycle_rule_prefix(rule: &PersistedLifecycleRule) -> Option<&str> {
    rule.prefix.as_deref().or_else(|| {
        rule.filter.as_ref().and_then(|f| {
            f.prefix
                .as_deref()
                .or_else(|| f.and.as_ref().and_then(|a| a.prefix.as_deref()))
        })
    })
}

pub(crate) fn lifecycle_abort_rules(
    cfg: &PersistedLifecycleConfiguration,
) -> Vec<(Option<String>, i64)> {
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

fn lifecycle_tag_matches(tags: &BTreeMap<String, String>, required: &Tag) -> bool {
    let Some((k, v)) = required.key.as_deref().zip(required.value.as_deref()) else {
        return false;
    };
    tags.get(k).is_some_and(|held| held == v)
}

fn lifecycle_rule_selects(
    rule: &LifecycleRule,
    key: &str,
    size: i64,
    tags: &BTreeMap<String, String>,
) -> bool {
    if rule.prefix.as_deref().is_some_and(|p| !key.starts_with(p)) {
        return false;
    }
    let Some(filter) = rule.filter.as_ref() else {
        return true;
    };
    if filter
        .tag
        .as_ref()
        .is_some_and(|req| !lifecycle_tag_matches(tags, req))
        || filter
            .prefix
            .as_deref()
            .is_some_and(|p| !key.starts_with(p))
        || filter
            .object_size_greater_than
            .is_some_and(|min| size <= min)
        || filter.object_size_less_than.is_some_and(|max| size >= max)
    {
        return false;
    }
    let Some(and) = filter.and.as_ref() else {
        return true;
    };
    and.tags.iter().all(|req| lifecycle_tag_matches(tags, req))
        && and.prefix.as_deref().is_none_or(|p| key.starts_with(p))
        && and.object_size_greater_than.is_none_or(|min| size > min)
        && and.object_size_less_than.is_none_or(|max| size < max)
}

pub(crate) fn lifecycle_rule_expires_object(
    rule: &LifecycleRule,
    key: &str,
    size: i64,
    tags: &BTreeMap<String, String>,
    modified_secs: i64,
    now_secs: i64,
) -> bool {
    if rule.status.as_str() != Status::ENABLED.as_str()
        || !lifecycle_rule_selects(rule, key, size, tags)
    {
        return false;
    }
    let Some(exp) = rule.expiration.as_ref() else {
        return false;
    };
    let date_elapsed = exp.date.as_ref().is_some_and(|d| now_secs >= d.secs());
    let days_elapsed = exp.days.is_some_and(|days| {
        let Some(required_age) = i64::from(days).checked_mul(86_400) else {
            return false;
        };
        now_secs
            .checked_sub(modified_secs)
            .is_some_and(|age| age >= required_age)
    });
    date_elapsed || days_elapsed
}
