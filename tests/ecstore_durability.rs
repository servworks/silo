use std::{net::SocketAddr, time::Duration};

use aws_credential_types::Credentials;
use aws_sdk_s3::{
    Client as S3Client,
    config::{BehaviorVersion, Region},
    primitives::ByteStream,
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
use tokio::net::TcpListener;

#[tokio::test]
async fn ecstore_reconstructs_missing_and_corrupted_shards_and_heals() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let hs512_path = dir.path().join("hs512.key");
    let kek_path = dir.path().join("kek");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let disk_paths: Vec<_> = (1..=4)
        .map(|i| dir.path().join(format!("disk{i}")))
        .collect();
    let volumes: Vec<String> = disk_paths.iter().map(|p| p.display().to_string()).collect();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain: None,
        allowed_hosts: vec![],
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}?mode=rwc", dir.path().join("silo.db").display()),
        },
        storage: StorageConfig::Ecstore {
            volumes,
            erasure_parity: Some(2),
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
    let topo = state.storage.topology().await;
    assert_eq!(topo.backend, "ecstore");
    assert_eq!(topo.data_shards, 2);
    assert_eq!(topo.parity_shards, 2);
    assert_eq!(topo.total_drives, 4);
    assert_eq!(topo.online_drives, 4);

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

    s3.create_bucket().bucket("durable").send().await.unwrap();
    let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024 + 13))
        .map(|i| ((i * 31) % 251) as u8)
        .collect();
    s3.put_object()
        .bucket("durable")
        .key("archive/data.bin")
        .body(ByteStream::from(payload.clone()))
        .send()
        .await
        .unwrap();

    let bucket_dir_name = format!("b-{}", hex::encode(b"durable"));
    let obj_hash = hex::encode(Sha256::digest(b"archive/data.bin"));

    // Delete disk 0 blocks 0 & 2 and bit-flip disk 1 blocks 0 & 1 across the 3-block object.
    for bidx in [0usize, 2usize] {
        let shard = disk_paths[0]
            .join(&bucket_dir_name)
            .join("objects")
            .join(&obj_hash)
            .join(format!("b-{bidx:06}.bin"));
        std::fs::remove_file(&shard).unwrap();
    }
    for bidx in [0usize, 1usize] {
        let shard = disk_paths[1]
            .join(&bucket_dir_name)
            .join("objects")
            .join(&obj_hash)
            .join(format!("b-{bidx:06}.bin"));
        let mut corrupted = std::fs::read(&shard).unwrap();
        let mid = corrupted.len() / 2;
        corrupted[0] ^= 0xFF;
        corrupted[mid] ^= 0xAA;
        std::fs::write(&shard, &corrupted).unwrap();
    }

    // Full streaming read reconstructs all 3 blocks bit-exact.
    let got = s3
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
    let ranged = s3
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
    let report = state.storage.heal(None).await.unwrap();
    assert_eq!(report.objects_scanned, 1);
    assert_eq!(report.objects_healed, 1);
    assert_eq!(report.shards_repaired, 4);
    assert_eq!(report.objects_failed, 0);

    // Delete all block shards on disks 2 & 3 to prove disks 0 & 1 were truly repaired.
    for disk in &disk_paths[2..4] {
        for bidx in 0..3usize {
            let shard = disk
                .join(&bucket_dir_name)
                .join("objects")
                .join(&obj_hash)
                .join(format!("b-{bidx:06}.bin"));
            std::fs::remove_file(&shard).unwrap();
        }
    }
    let got_after_heal = s3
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
