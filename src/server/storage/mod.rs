pub mod ecstore;
pub mod fs;

use std::{path::PathBuf, sync::Arc};

use anyhow::Result;
use rustfs_gateway::{BucketName, ObjectKey, ServiceBuilder, UploadIdClaim};
use rustfs_gateway_fs::FsBackend;
use serde::Serialize;

use crate::server::config::StorageConfig;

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

    pub async fn topology(&self) -> TopologyReport {
        match self {
            Self::Fs { path, .. } => {
                let online = path.is_dir();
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
}
