use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use aws_credential_types::Credentials;
use aws_sdk_s3::{
    Client as S3Client,
    config::{BehaviorVersion, Region},
    primitives::{ByteStream, DateTime},
    types::{CompletedMultipartUpload, CompletedPart, MetadataDirective},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use silo::server::{
    AppState,
    config::{AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig},
    crypto::generate_kek_b64,
    db::tokens,
    serve::build_unified_router,
    token::{SiloAccess, generate_hs512_key_b64},
};
use tokio::{io::AsyncWriteExt, net::TcpListener};

struct TestCluster {
    _dir: tempfile::TempDir,
    disk_paths: Vec<PathBuf>,
    state: AppState,
    s3: S3Client,
    addr: SocketAddr,
    base: String,
    admin_jwt: String,
}

async fn spawn_ecstore_cluster(erasure_parity: usize) -> TestCluster {
    spawn_ecstore_cluster_with_disks(4, erasure_parity).await
}

async fn spawn_ecstore_cluster_with_disks(disk_count: usize, erasure_parity: usize) -> TestCluster {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let hs512_path = dir.path().join("hs512.key");
    let kek_path = dir.path().join("kek");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let disk_paths: Vec<_> = (1..=disk_count)
        .map(|i| dir.path().join(format!("disk{i}")))
        .collect();
    let volumes: Vec<String> = disk_paths.iter().map(|p| p.display().to_string()).collect();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain: None,
        allowed_hosts: vec![],
        lifecycle_interval: None,
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}?mode=rwc", dir.path().join("silo.db").display()),
        },
        storage: StorageConfig::Ecstore {
            volumes,
            erasure_parity: Some(erasure_parity),
            heal_interval: None,
        },
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                hs512_secret_file: Some(hs512_path),
                mldsa65_secret_file: None,
                mldsa65_pubkey_file: None,
                hs256_secret_file: None,
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("silo".into()),
                require_registered_jti: false,
                ..TokenAuthConfig::default()
            }),
            proxy: None,
            s3: Some(S3AuthConfig {
                kek_file: kek_path,
                allow_sigv2: false,
                sts_default_ttl: Duration::from_secs(3600),
                sts_max_ttl: Duration::from_secs(43200),
                presign_max_ttl: Duration::from_secs(7 * 86400),
            }),
        },
    };
    let state = AppState::initialize(cfg).await.unwrap();
    let (admin_jwt, claims, alg) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "admin".into(),
            Duration::from_secs(3600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    tokens::insert(
        &state.db,
        &claims.jti,
        "admin",
        "admin",
        alg.as_str(),
        claims.exp as i64,
    )
    .await
    .unwrap();

    let app = build_unified_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let key_resp: Value = http
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "name": "durability" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let creds = Credentials::new(
        key_resp["access_key_id"].as_str().unwrap(),
        key_resp["secret_access_key"].as_str().unwrap(),
        None,
        None,
        "test",
    );
    let s3 = S3Client::from_conf(
        aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .endpoint_url(&base)
            .force_path_style(true)
            .credentials_provider(creds)
            .build(),
    );

    TestCluster {
        _dir: dir,
        disk_paths,
        state,
        s3,
        addr,
        base,
        admin_jwt,
    }
}

fn object_dir(disk: &Path, bucket: &str, key: &str) -> PathBuf {
    let bucket_dir_name = format!("b-{}", hex::encode(bucket.as_bytes()));
    let obj_hash = hex::encode(Sha256::digest(key.as_bytes()));
    disk.join(bucket_dir_name).join("objects").join(obj_hash)
}

fn read_generation_id(disk: &Path, bucket: &str, key: &str) -> String {
    let mpath = object_dir(disk, bucket, key).join("manifest.json");
    let v: Value = serde_json::from_slice(&std::fs::read(mpath).unwrap()).unwrap();
    v["generation_id"].as_str().unwrap().to_owned()
}

fn block_shard_path(disk: &Path, bucket: &str, key: &str, gen_id: &str, bidx: usize) -> PathBuf {
    object_dir(disk, bucket, key)
        .join(format!("g-{gen_id}"))
        .join(format!("b-{bidx:06}.bin"))
}

#[tokio::test]
async fn ecstore_reconstructs_missing_and_corrupted_shards_and_heals() {
    let cluster = spawn_ecstore_cluster(2).await;
    let topo = cluster.state.storage.topology().await;
    assert_eq!(topo.backend, "ecstore");
    assert_eq!(topo.data_shards, 2);
    assert_eq!(topo.parity_shards, 2);
    assert_eq!(topo.total_drives, 4);
    assert_eq!(topo.online_drives, 4);

    cluster
        .s3
        .create_bucket()
        .bucket("durable")
        .send()
        .await
        .unwrap();
    let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024 + 13))
        .map(|i| ((i * 31) % 251) as u8)
        .collect();
    cluster
        .s3
        .put_object()
        .bucket("durable")
        .key("archive/data.bin")
        .body(ByteStream::from(payload.clone()))
        .send()
        .await
        .unwrap();

    let gen_id = read_generation_id(&cluster.disk_paths[0], "durable", "archive/data.bin");
    assert!(!gen_id.is_empty());

    // Delete disk 0 blocks 0 & 2 and bit-flip disk 1 blocks 0 & 1 across the 3-block object.
    for bidx in [0usize, 2usize] {
        let shard = block_shard_path(
            &cluster.disk_paths[0],
            "durable",
            "archive/data.bin",
            &gen_id,
            bidx,
        );
        std::fs::remove_file(&shard).unwrap();
    }
    for bidx in [0usize, 1usize] {
        let shard = block_shard_path(
            &cluster.disk_paths[1],
            "durable",
            "archive/data.bin",
            &gen_id,
            bidx,
        );
        let mut corrupted = std::fs::read(&shard).unwrap();
        let mid = corrupted.len() / 2;
        corrupted[0] ^= 0xFF;
        corrupted[mid] ^= 0xAA;
        std::fs::write(&shard, &corrupted).unwrap();
    }

    // Full streaming read reconstructs all 3 blocks bit-exact.
    let got = cluster
        .s3
        .get_object()
        .bucket("durable")
        .key("archive/data.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got.as_ref(), payload.as_slice());

    // Byte-range spanning across block 0 -> block 1 -> block 2 boundary reconstructs bit-exact.
    let range_start = 1024 * 1024 - 100;
    let range_end = 2 * 1024 * 1024 + 100;
    let ranged = cluster
        .s3
        .get_object()
        .bucket("durable")
        .key("archive/data.bin")
        .range(format!("bytes={range_start}-{range_end}"))
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(ranged.as_ref(), &payload[range_start..=range_end]);

    // Heal repairs all 4 damaged block shards across disks 0 & 1.
    let report = cluster.state.storage.heal(None).await.unwrap();
    assert_eq!(report.objects_scanned, 1);
    assert_eq!(report.objects_healed, 1);
    assert_eq!(report.shards_repaired, 4);
    assert_eq!(report.objects_failed, 0);

    // Delete all block shards on disks 2 & 3 to prove disks 0 & 1 were truly repaired.
    for disk in &cluster.disk_paths[2..4] {
        for bidx in 0..3usize {
            let shard = block_shard_path(disk, "durable", "archive/data.bin", &gen_id, bidx);
            std::fs::remove_file(&shard).unwrap();
        }
    }
    let got_after_heal = cluster
        .s3
        .get_object()
        .bucket("durable")
        .key("archive/data.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got_after_heal.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn aborted_overwrite_preserves_original_and_concurrent_writes_stay_consistent() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("atomic")
        .send()
        .await
        .unwrap();

    let original: Vec<u8> = (0..(1024 * 1024 + 50_000))
        .map(|i| ((i * 17) % 251) as u8)
        .collect();
    cluster
        .s3
        .put_object()
        .bucket("atomic")
        .key("item.bin")
        .body(ByteStream::from(original.clone()))
        .send()
        .await
        .unwrap();

    // Send a truncated HTTP PUT with a Bearer JWT and abruptly close the socket mid-stream.
    let mut tcp = tokio::net::TcpStream::connect(cluster.addr).await.unwrap();
    let declared_len = 2 * 1024 * 1024 + 4096;
    let partial_body = vec![0xEEu8; 1024 * 1024 + 1024];
    let headers = format!(
        "PUT /atomic/item.bin HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Authorization: Bearer {}\r\n\
         Content-Length: {declared_len}\r\n\
         Connection: close\r\n\r\n",
        cluster.admin_jwt
    );
    tcp.write_all(headers.as_bytes()).await.unwrap();
    tcp.write_all(&partial_body).await.unwrap();
    tcp.flush().await.unwrap();
    drop(tcp);

    tokio::time::sleep(Duration::from_millis(150)).await;

    let intact = cluster
        .s3
        .get_object()
        .bucket("atomic")
        .key("item.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(intact.as_ref(), original.as_slice());

    // Self-copy with MetadataDirective::Replace updates metadata without corrupting blocks.
    cluster
        .s3
        .copy_object()
        .copy_source("atomic/item.bin")
        .bucket("atomic")
        .key("item.bin")
        .metadata_directive(MetadataDirective::Replace)
        .content_type("application/x-custom")
        .metadata("rev", "2")
        .send()
        .await
        .unwrap();
    let head = cluster
        .s3
        .head_object()
        .bucket("atomic")
        .key("item.bin")
        .send()
        .await
        .unwrap();
    assert_eq!(head.content_type(), Some("application/x-custom"));
    assert_eq!(
        head.metadata()
            .and_then(|m| m.get("rev"))
            .map(String::as_str),
        Some("2")
    );
    let after_self_copy = cluster
        .s3
        .get_object()
        .bucket("atomic")
        .key("item.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(after_self_copy.as_ref(), original.as_slice());

    // Concurrent overwrites and reads on the same key must never observe torn or corrupt data.
    let valid_payloads: Vec<Vec<u8>> = (0..10u8)
        .map(|v| vec![v.wrapping_add(0x30); 64 * 1024 + (v as usize) * 1024])
        .collect();
    let mut handles = Vec::new();
    for payload in valid_payloads.clone() {
        let s3 = cluster.s3.clone();
        handles.push(tokio::spawn(async move {
            s3.put_object()
                .bucket("atomic")
                .key("concurrent.bin")
                .body(ByteStream::from(payload))
                .send()
                .await
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let final_bytes = cluster
        .s3
        .get_object()
        .bucket("atomic")
        .key("concurrent.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert!(
        valid_payloads
            .iter()
            .any(|p| p.as_slice() == final_bytes.as_ref()),
        "final object bytes did not match any written version"
    );
}

#[tokio::test]
async fn multiblock_get_succeeds_when_volume_replaced_with_inaccessible_file() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("degraded")
        .send()
        .await
        .unwrap();

    let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 256 * 1024))
        .map(|i| ((i * 73) % 251) as u8)
        .collect();
    cluster
        .s3
        .put_object()
        .bucket("degraded")
        .key("big.bin")
        .body(ByteStream::from(payload.clone()))
        .send()
        .await
        .unwrap();

    // Replace disk 3 directory with a regular file so create_dir_all fails on that volume.
    std::fs::remove_dir_all(&cluster.disk_paths[3]).unwrap();
    std::fs::write(&cluster.disk_paths[3], b"offline-volume-placeholder").unwrap();

    assert!(cluster.state.storage.is_healthy().await);

    let got = cluster
        .s3
        .get_object()
        .bucket("degraded")
        .key("big.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got.as_ref(), payload.as_slice());

    // Taking 2 more volumes offline drops below data_shards (2) -> unhealthy.
    std::fs::remove_dir_all(&cluster.disk_paths[2]).unwrap();
    std::fs::write(&cluster.disk_paths[2], b"offline").unwrap();
    assert!(cluster.state.storage.is_healthy().await);
    std::fs::remove_dir_all(&cluster.disk_paths[1]).unwrap();
    std::fs::write(&cluster.disk_paths[1], b"offline").unwrap();
    assert!(!cluster.state.storage.is_healthy().await);
}

#[tokio::test]
async fn legacy_ungenerationed_object_remains_readable() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("legacy")
        .send()
        .await
        .unwrap();
    let payload = b"legacy object payload without generation subdir".to_vec();
    cluster
        .s3
        .put_object()
        .bucket("legacy")
        .key("old.txt")
        .body(ByteStream::from(payload.clone()))
        .send()
        .await
        .unwrap();

    let gen_id = read_generation_id(&cluster.disk_paths[0], "legacy", "old.txt");
    for disk in &cluster.disk_paths {
        let odir = object_dir(disk, "legacy", "old.txt");
        let gdir = odir.join(format!("g-{gen_id}"));
        std::fs::rename(gdir.join("b-000000.bin"), odir.join("b-000000.bin")).unwrap();
        std::fs::remove_dir_all(&gdir).unwrap();
        let mpath = odir.join("manifest.json");
        let mut v: Value = serde_json::from_slice(&std::fs::read(&mpath).unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("generation_id");
        v.as_object_mut().unwrap().remove("last_modified_nanos");
        v.as_object_mut().unwrap().remove("deleted");
        std::fs::write(&mpath, serde_json::to_vec(&v).unwrap()).unwrap();
    }

    let got = cluster
        .s3
        .get_object()
        .bucket("legacy")
        .key("old.txt")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn delete_tombstone_prevents_resurrection_when_offline_drive_returns() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("tombstone")
        .send()
        .await
        .unwrap();
    cluster
        .s3
        .put_object()
        .bucket("tombstone")
        .key("ephemeral.txt")
        .body(ByteStream::from_static(b"temporary secret"))
        .send()
        .await
        .unwrap();

    // Move disk 3 aside to simulate an offline drive during deletion.
    let disk3_backup = cluster.disk_paths[3].with_extension("offline-backup");
    std::fs::rename(&cluster.disk_paths[3], &disk3_backup).unwrap();

    cluster
        .s3
        .delete_object()
        .bucket("tombstone")
        .key("ephemeral.txt")
        .send()
        .await
        .unwrap();

    // Bring disk 3 back online with the stale pre-delete object.
    std::fs::rename(&disk3_backup, &cluster.disk_paths[3]).unwrap();

    assert!(
        cluster
            .s3
            .get_object()
            .bucket("tombstone")
            .key("ephemeral.txt")
            .send()
            .await
            .is_err()
    );
    let listed = cluster
        .s3
        .list_objects_v2()
        .bucket("tombstone")
        .send()
        .await
        .unwrap();
    assert!(listed.contents().is_empty());

    // Heal propagates the tombstone to disk 3 and cleans up its stale generation directory.
    let report = cluster.state.storage.heal(None).await.unwrap();
    assert_eq!(report.objects_healed, 1);
    assert_eq!(report.objects_failed, 0);

    cluster
        .s3
        .delete_bucket()
        .bucket("tombstone")
        .send()
        .await
        .unwrap();
}

#[tokio::test]
async fn multipart_validation_pagination_multi_volume_resilience_and_gc() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("mpu")
        .send()
        .await
        .unwrap();

    // Duplicate CreateBucket must fail with BucketAlreadyExists.
    assert!(
        cluster
            .s3
            .create_bucket()
            .bucket("mpu")
            .send()
            .await
            .is_err()
    );

    // Take volume 0 offline to verify multipart upload does not depend on volumes[0].
    let disk0_backup = cluster.disk_paths[0].with_extension("offline-backup");
    std::fs::rename(&cluster.disk_paths[0], &disk0_backup).unwrap();

    let created = cluster
        .s3
        .create_multipart_upload()
        .bucket("mpu")
        .key("multi.bin")
        .send()
        .await
        .unwrap();
    let upload_id = created.upload_id().unwrap().to_owned();

    // Invalid part numbers rejected.
    assert!(
        cluster
            .s3
            .upload_part()
            .bucket("mpu")
            .key("multi.bin")
            .upload_id(&upload_id)
            .part_number(0)
            .body(ByteStream::from_static(b"bad"))
            .send()
            .await
            .is_err()
    );
    assert!(
        cluster
            .s3
            .upload_part()
            .bucket("mpu")
            .key("multi.bin")
            .upload_id(&upload_id)
            .part_number(10_001)
            .body(ByteStream::from_static(b"bad"))
            .send()
            .await
            .is_err()
    );

    let mut etags = Vec::new();
    for pnum in 1..=5 {
        let data = vec![pnum as u8; 1024 * pnum as usize];
        let resp = cluster
            .s3
            .upload_part()
            .bucket("mpu")
            .key("multi.bin")
            .upload_id(&upload_id)
            .part_number(pnum)
            .body(ByteStream::from(data))
            .send()
            .await
            .unwrap();
        etags.push(resp.e_tag().unwrap().to_owned());
    }

    // Paginate ListParts 2 at a time using next_part_number_marker.
    let mut collected_nums = Vec::new();
    let mut marker: Option<String> = None;
    loop {
        let mut req = cluster
            .s3
            .list_parts()
            .bucket("mpu")
            .key("multi.bin")
            .upload_id(&upload_id)
            .max_parts(2);
        if let Some(ref m) = marker {
            req = req.part_number_marker(m);
        }
        let page = req.send().await.unwrap();
        for p in page.parts() {
            collected_nums.push(p.part_number().unwrap());
        }
        if page.is_truncated() == Some(true) {
            marker = page.next_part_number_marker().map(ToOwned::to_owned);
            assert!(marker.is_some());
        } else {
            break;
        }
    }
    assert_eq!(collected_nums, vec![1, 2, 3, 4, 5]);

    // Out-of-order completion rejected.
    assert!(
        cluster
            .s3
            .complete_multipart_upload()
            .bucket("mpu")
            .key("multi.bin")
            .upload_id(&upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .parts(
                        CompletedPart::builder()
                            .part_number(2)
                            .e_tag(&etags[1])
                            .build(),
                    )
                    .parts(
                        CompletedPart::builder()
                            .part_number(1)
                            .e_tag(&etags[0])
                            .build(),
                    )
                    .build(),
            )
            .send()
            .await
            .is_err()
    );

    // Mismatched ETag rejected.
    assert!(
        cluster
            .s3
            .complete_multipart_upload()
            .bucket("mpu")
            .key("multi.bin")
            .upload_id(&upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .parts(
                        CompletedPart::builder()
                            .part_number(1)
                            .e_tag("\"00000000000000000000000000000000\"")
                            .build(),
                    )
                    .build(),
            )
            .send()
            .await
            .is_err()
    );

    // Valid completion succeeds even with disk 0 offline.
    let mut cmp_builder = CompletedMultipartUpload::builder();
    for (idx, etag) in etags.iter().enumerate() {
        cmp_builder = cmp_builder.parts(
            CompletedPart::builder()
                .part_number((idx + 1) as i32)
                .e_tag(etag)
                .build(),
        );
    }
    cluster
        .s3
        .complete_multipart_upload()
        .bucket("mpu")
        .key("multi.bin")
        .upload_id(&upload_id)
        .multipart_upload(cmp_builder.build())
        .send()
        .await
        .unwrap();

    let got = cluster
        .s3
        .get_object()
        .bucket("mpu")
        .key("multi.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got.len(), 1024 * (1 + 2 + 3 + 4 + 5));

    // Abandoned multipart upload gets reaped by gc_expired_uploads.
    let abandoned = cluster
        .s3
        .create_multipart_upload()
        .bucket("mpu")
        .key("abandoned.bin")
        .send()
        .await
        .unwrap();
    let abandoned_id = abandoned.upload_id().unwrap().to_owned();
    let reaped = cluster
        .state
        .storage
        .gc_expired_uploads(Duration::ZERO)
        .await;
    assert_eq!(reaped, 1);
    assert!(
        cluster
            .s3
            .list_parts()
            .bucket("mpu")
            .key("abandoned.bin")
            .upload_id(&abandoned_id)
            .send()
            .await
            .is_err()
    );

    std::fs::rename(&disk0_backup, &cluster.disk_paths[0]).unwrap();
}

#[tokio::test]
async fn listing_pagination_and_conditional_and_multirange_get() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("misc")
        .send()
        .await
        .unwrap();

    for key in ["a/1.txt", "a/2.txt", "b.txt", "c/1.txt"] {
        cluster
            .s3
            .put_object()
            .bucket("misc")
            .key(key)
            .body(ByteStream::from_static(b"0123456789"))
            .send()
            .await
            .unwrap();
    }

    // ListObjectsV2 paginates common_prefixes and contents together against max_keys=1.
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let mut req = cluster
            .s3
            .list_objects_v2()
            .bucket("misc")
            .delimiter("/")
            .max_keys(1);
        if let Some(ref t) = token {
            req = req.continuation_token(t);
        }
        let page = req.send().await.unwrap();
        for cp in page.common_prefixes() {
            items.push(format!("cp:{}", cp.prefix().unwrap()));
        }
        for obj in page.contents() {
            items.push(format!("obj:{}", obj.key().unwrap()));
        }
        if page.is_truncated() == Some(true) {
            token = page.next_continuation_token().map(ToOwned::to_owned);
            assert!(token.is_some());
        } else {
            break;
        }
    }
    assert_eq!(items, vec!["cp:a/", "obj:b.txt", "cp:c/"]);

    // Multi-range GetObject returns the full object per S3 spec.
    let http = reqwest::Client::new();
    let resp = http
        .get(format!("{}/misc/b.txt", cluster.base))
        .bearer_auth(&cluster.admin_jwt)
        .header("Range", "bytes=0-2,5-7")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"0123456789");

    // If-Unmodified-Since in the past fails (412), If-Modified-Since in the future returns 304.
    let past = DateTime::from_secs(1_000_000);
    let future = DateTime::from_secs(4_000_000_000);
    assert!(
        cluster
            .s3
            .get_object()
            .bucket("misc")
            .key("b.txt")
            .if_unmodified_since(past)
            .send()
            .await
            .is_err()
    );
    assert!(
        cluster
            .s3
            .get_object()
            .bucket("misc")
            .key("b.txt")
            .if_modified_since(future)
            .send()
            .await
            .is_err()
    );
    let ok_mod = cluster
        .s3
        .get_object()
        .bucket("misc")
        .key("b.txt")
        .if_modified_since(past)
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(ok_mod.as_ref(), b"0123456789");
}

#[tokio::test]
async fn multipart_replication_same_second_overwrite_tombstone_and_usage_accounting() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("mpu-r2")
        .send()
        .await
        .unwrap();

    let created = cluster
        .s3
        .create_multipart_upload()
        .bucket("mpu-r2")
        .key("replicated.bin")
        .send()
        .await
        .unwrap();
    let upload_id = created.upload_id().unwrap().to_owned();

    // Upload part 1 and immediately overwrite it in the same second.
    let v1 = vec![0x11u8; 5000];
    cluster
        .s3
        .upload_part()
        .bucket("mpu-r2")
        .key("replicated.bin")
        .upload_id(&upload_id)
        .part_number(1)
        .body(ByteStream::from(v1))
        .send()
        .await
        .unwrap();
    let v2 = vec![0x22u8; 4000];
    let resp_v2 = cluster
        .s3
        .upload_part()
        .bucket("mpu-r2")
        .key("replicated.bin")
        .upload_id(&upload_id)
        .part_number(1)
        .body(ByteStream::from(v2.clone()))
        .send()
        .await
        .unwrap();
    let etag_v2 = resp_v2.e_tag().unwrap().to_owned();

    // Logical staged usage is counted once (4000 bytes), not multiplied by 4 volumes.
    assert_eq!(
        cluster.state.storage.bucket_usage_bytes("mpu-r2").await,
        4000
    );
    assert_eq!(
        cluster
            .state
            .storage
            .part_size_bytes("mpu-r2", &upload_id, 1)
            .await,
        4000
    );
    assert_eq!(
        cluster
            .state
            .storage
            .upload_staged_bytes("mpu-r2", &upload_id)
            .await,
        4000
    );

    // Take disk 0 offline: replicated part remains intact and completes with v2.
    let disk0_backup = cluster.disk_paths[0].with_extension("offline-backup");
    std::fs::rename(&cluster.disk_paths[0], &disk0_backup).unwrap();

    cluster
        .s3
        .complete_multipart_upload()
        .bucket("mpu-r2")
        .key("replicated.bin")
        .upload_id(&upload_id)
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .parts(
                    CompletedPart::builder()
                        .part_number(1)
                        .e_tag(&etag_v2)
                        .build(),
                )
                .build(),
        )
        .send()
        .await
        .unwrap();

    // Bring disk 0 back online: upload tombstone prevents completed upload from resurrecting.
    std::fs::rename(&disk0_backup, &cluster.disk_paths[0]).unwrap();
    let listed_mpus = cluster
        .s3
        .list_multipart_uploads()
        .bucket("mpu-r2")
        .send()
        .await
        .unwrap();
    assert!(listed_mpus.uploads().is_empty());
    assert!(
        cluster
            .s3
            .list_parts()
            .bucket("mpu-r2")
            .key("replicated.bin")
            .upload_id(&upload_id)
            .send()
            .await
            .is_err()
    );

    let got = cluster
        .s3
        .get_object()
        .bucket("mpu-r2")
        .key("replicated.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(got.as_ref(), v2.as_slice());
    assert_eq!(
        cluster.state.storage.bucket_usage_bytes("mpu-r2").await,
        4000
    );

    // Aborted upload with an offline volume also writes a tombstone preventing resurrection.
    let aborted = cluster
        .s3
        .create_multipart_upload()
        .bucket("mpu-r2")
        .key("abort-me.bin")
        .send()
        .await
        .unwrap();
    let abort_id = aborted.upload_id().unwrap().to_owned();
    cluster
        .s3
        .upload_part()
        .bucket("mpu-r2")
        .key("abort-me.bin")
        .upload_id(&abort_id)
        .part_number(1)
        .body(ByteStream::from(vec![0x33u8; 1024]))
        .send()
        .await
        .unwrap();

    let disk3_backup = cluster.disk_paths[3].with_extension("offline-backup");
    std::fs::rename(&cluster.disk_paths[3], &disk3_backup).unwrap();
    cluster
        .s3
        .abort_multipart_upload()
        .bucket("mpu-r2")
        .key("abort-me.bin")
        .upload_id(&abort_id)
        .send()
        .await
        .unwrap();
    std::fs::rename(&disk3_backup, &cluster.disk_paths[3]).unwrap();

    assert!(
        cluster
            .s3
            .list_multipart_uploads()
            .bucket("mpu-r2")
            .send()
            .await
            .unwrap()
            .uploads()
            .is_empty()
    );
    assert_eq!(
        cluster.state.storage.bucket_usage_bytes("mpu-r2").await,
        4000
    );
}

#[tokio::test]
async fn bucket_tombstone_prevents_resurrection_and_create_bucket_rolls_back() {
    // 6 drives, parity=4 => data_shards=2, write_quorum=4, N - write_quorum = 2 >= data_shards.
    let cluster = spawn_ecstore_cluster_with_disks(6, 4).await;
    cluster
        .s3
        .create_bucket()
        .bucket("ghost")
        .send()
        .await
        .unwrap();

    let b4 = cluster.disk_paths[4].with_extension("offline");
    let b5 = cluster.disk_paths[5].with_extension("offline");
    std::fs::rename(&cluster.disk_paths[4], &b4).unwrap();
    std::fs::rename(&cluster.disk_paths[5], &b5).unwrap();

    cluster
        .s3
        .delete_bucket()
        .bucket("ghost")
        .send()
        .await
        .unwrap();

    // Return the 2 offline drives that still hold stale b-ghost/ directories.
    std::fs::rename(&b4, &cluster.disk_paths[4]).unwrap();
    std::fs::rename(&b5, &cluster.disk_paths[5]).unwrap();

    assert!(
        cluster
            .s3
            .head_bucket()
            .bucket("ghost")
            .send()
            .await
            .is_err()
    );
    let listed = cluster.s3.list_buckets().send().await.unwrap();
    assert!(listed.buckets().iter().all(|b| b.name() != Some("ghost")));

    // Re-creating the tombstoned bucket clears tombstones and succeeds.
    cluster
        .s3
        .create_bucket()
        .bucket("ghost")
        .send()
        .await
        .unwrap();
    cluster
        .s3
        .head_bucket()
        .bucket("ghost")
        .send()
        .await
        .unwrap();

    // Taking 3 drives offline drops below write_quorum (4): CreateBucket fails and rolls back.
    let mut backups = Vec::new();
    for (idx, disk_path) in cluster.disk_paths.iter().enumerate().take(6).skip(3) {
        let bk = disk_path.with_extension("offline-rb");
        std::fs::rename(disk_path, &bk).unwrap();
        backups.push((idx, bk));
    }
    assert!(
        cluster
            .s3
            .create_bucket()
            .bucket("rollback-bkt")
            .send()
            .await
            .is_err()
    );
    let bkt_dir_name = format!("b-{}", hex::encode(b"rollback-bkt"));
    for disk_path in cluster.disk_paths.iter().take(3) {
        assert!(!disk_path.join(&bkt_dir_name).exists());
    }
    for (idx, bk) in backups {
        std::fs::rename(&bk, &cluster.disk_paths[idx]).unwrap();
    }
}

#[tokio::test]
async fn heal_purges_tombstones_and_gc_preserves_active_uploads() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("maint")
        .send()
        .await
        .unwrap();
    cluster
        .s3
        .put_object()
        .bucket("maint")
        .key("ephemeral.bin")
        .body(ByteStream::from_static(b"bye"))
        .send()
        .await
        .unwrap();

    let disk3_backup = cluster.disk_paths[3].with_extension("offline-tomb");
    std::fs::rename(&cluster.disk_paths[3], &disk3_backup).unwrap();
    cluster
        .s3
        .delete_object()
        .bucket("maint")
        .key("ephemeral.bin")
        .send()
        .await
        .unwrap();
    std::fs::rename(&disk3_backup, &cluster.disk_paths[3]).unwrap();

    // First heal purges the tombstone across all 4 online drives; second heal sees 0 objects.
    let r1 = cluster.state.storage.heal(None).await.unwrap();
    assert_eq!(r1.objects_scanned, 1);
    assert_eq!(r1.objects_healed, 1);
    for disk in &cluster.disk_paths {
        assert!(!object_dir(disk, "maint", "ephemeral.bin").exists());
    }
    let r2 = cluster.state.storage.heal(None).await.unwrap();
    assert_eq!(r2.objects_scanned, 0);

    // Active upload with old initiated_secs but recent part activity must NOT be reaped.
    let up = cluster
        .s3
        .create_multipart_upload()
        .bucket("maint")
        .key("long-running.bin")
        .send()
        .await
        .unwrap();
    let up_id = up.upload_id().unwrap().to_owned();
    let udir_name = format!("u-{}", hex::encode(Sha256::digest(up_id.as_bytes())));
    let bdir_name = format!("b-{}", hex::encode(b"maint"));
    let old_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 48 * 3600;
    let old_time = std::time::SystemTime::now() - Duration::from_secs(48 * 3600);
    for disk in &cluster.disk_paths {
        let udir = disk.join(&bdir_name).join("uploads").join(&udir_name);
        let mpath = udir.join("meta.json");
        let mut v: Value = serde_json::from_slice(&std::fs::read(&mpath).unwrap()).unwrap();
        v["initiated_secs"] = json!(old_secs);
        std::fs::write(&mpath, serde_json::to_vec(&v).unwrap()).unwrap();
        std::fs::File::open(&mpath)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        std::fs::File::open(&udir)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    // Upload a fresh part now, updating last-activity beyond the 24h threshold.
    let part = cluster
        .s3
        .upload_part()
        .bucket("maint")
        .key("long-running.bin")
        .upload_id(&up_id)
        .part_number(1)
        .body(ByteStream::from_static(b"recent-part"))
        .send()
        .await
        .unwrap();
    let reaped = cluster
        .state
        .storage
        .gc_expired_uploads(Duration::from_secs(24 * 3600))
        .await;
    assert_eq!(reaped, 0);

    // Upload remains completable after GC.
    cluster
        .s3
        .complete_multipart_upload()
        .bucket("maint")
        .key("long-running.bin")
        .upload_id(&up_id)
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .parts(
                    CompletedPart::builder()
                        .part_number(1)
                        .e_tag(part.e_tag().unwrap())
                        .build(),
                )
                .build(),
        )
        .send()
        .await
        .unwrap();
}

#[tokio::test]
async fn list_multipart_uploads_pagination_and_head_object_preconditions() {
    let cluster = spawn_ecstore_cluster(2).await;
    cluster
        .s3
        .create_bucket()
        .bucket("paging")
        .send()
        .await
        .unwrap();

    for key in ["a/1.bin", "a/2.bin", "b.bin", "b.bin", "c/1.bin"] {
        cluster
            .s3
            .create_multipart_upload()
            .bucket("paging")
            .key(key)
            .send()
            .await
            .unwrap();
    }

    // Paginate 1 item at a time with delimiter="/": expects cp:a/, u:b.bin (x2), cp:c/.
    let mut entries = Vec::new();
    let mut key_marker: Option<String> = None;
    let mut upload_id_marker: Option<String> = None;
    loop {
        let mut req = cluster
            .s3
            .list_multipart_uploads()
            .bucket("paging")
            .delimiter("/")
            .max_uploads(1);
        if let Some(ref km) = key_marker {
            req = req.key_marker(km);
        }
        if let Some(ref um) = upload_id_marker {
            req = req.upload_id_marker(um);
        }
        let page = req.send().await.unwrap();
        for cp in page.common_prefixes() {
            entries.push(format!("cp:{}", cp.prefix().unwrap()));
        }
        for u in page.uploads() {
            entries.push(format!("u:{}", u.key().unwrap()));
        }
        if page.is_truncated() == Some(true) {
            key_marker = page.next_key_marker().map(ToOwned::to_owned);
            upload_id_marker = page.next_upload_id_marker().map(ToOwned::to_owned);
            assert!(key_marker.is_some());
        } else {
            break;
        }
    }
    assert_eq!(entries, vec!["cp:a/", "u:b.bin", "u:b.bin", "cp:c/"]);

    // HeadObject shares conditional preconditions with GetObject.
    let put = cluster
        .s3
        .put_object()
        .bucket("paging")
        .key("cond.txt")
        .body(ByteStream::from_static(b"hello-cond"))
        .send()
        .await
        .unwrap();
    let etag = put.e_tag().unwrap().to_owned();
    let past = DateTime::from_secs(1_000_000);
    let future = DateTime::from_secs(4_000_000_000);

    assert!(
        cluster
            .s3
            .head_object()
            .bucket("paging")
            .key("cond.txt")
            .if_match("\"00000000000000000000000000000000\"")
            .send()
            .await
            .is_err()
    );
    assert!(
        cluster
            .s3
            .head_object()
            .bucket("paging")
            .key("cond.txt")
            .if_none_match(&etag)
            .send()
            .await
            .is_err()
    );
    assert!(
        cluster
            .s3
            .head_object()
            .bucket("paging")
            .key("cond.txt")
            .if_unmodified_since(past)
            .send()
            .await
            .is_err()
    );
    assert!(
        cluster
            .s3
            .head_object()
            .bucket("paging")
            .key("cond.txt")
            .if_modified_since(future)
            .send()
            .await
            .is_err()
    );
    let ok_head = cluster
        .s3
        .head_object()
        .bucket("paging")
        .key("cond.txt")
        .if_match(&etag)
        .if_modified_since(past)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_head.content_length(), Some(10));
}
