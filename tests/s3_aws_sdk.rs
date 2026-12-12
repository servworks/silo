use std::{net::SocketAddr, path::Path, time::Duration};

use aws_credential_types::Credentials;
use aws_sdk_s3::{
    Client as S3Client,
    config::{BehaviorVersion, Region},
    primitives::ByteStream,
    types::{CompletedMultipartUpload, CompletedPart, Delete, ObjectIdentifier, Tag, Tagging},
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use silo::{
    client::s3_ops::presign_sigv4,
    server::{
        AppState,
        config::{
            AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig,
        },
        crypto::generate_kek_b64,
        db::tokens,
        serve::build_unified_router,
        token::{BucketPermissions, PrefixPermissions, SiloAccess, generate_hs512_key_b64},
    },
};
use tokio::net::TcpListener;

async fn spawn_s3_server(dir: &Path, storage: StorageConfig) -> (SocketAddr, AppState, String) {
    let hs512_path = dir.join("hs512.key");
    let kek_path = dir.join("kek");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain: None,
        allowed_hosts: vec![],
        lifecycle_interval: None,
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}?mode=rwc", dir.join("silo.db").display()),
        },
        storage,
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
        "test-admin",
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
    (addr, state, admin_jwt)
}

fn make_s3_client(
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<String>,
) -> S3Client {
    let creds = Credentials::new(access_key, secret_key, session_token, None, "test");
    let cfg = aws_sdk_s3::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .endpoint_url(endpoint)
        .force_path_style(true)
        .credentials_provider(creds)
        .build();
    S3Client::from_conf(cfg)
}

async fn run_full_s3_suite(storage: StorageConfig) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_s3_server(dir.path(), storage).await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. Mint a long-lived S3 access key via control plane.
    let key_resp: Value = http
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "name": "ci-key" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ak = key_resp["access_key_id"].as_str().unwrap().to_owned();
    let sk = key_resp["secret_access_key"].as_str().unwrap().to_owned();
    let s3 = make_s3_client(&base, &ak, &sk, None);

    // 2. Reserved bucket name `api` must be rejected.
    assert!(s3.create_bucket().bucket("api").send().await.is_err());

    // 3. Bucket CRUD + Object PUT/GET/HEAD/RANGE/COPY/TAG/DELETE.
    s3.create_bucket().bucket("alpha").send().await.unwrap();
    s3.create_bucket().bucket("beta").send().await.unwrap();
    s3.head_bucket().bucket("alpha").send().await.unwrap();

    let payload = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let put = s3
        .put_object()
        .bucket("alpha")
        .key("docs/hello.txt")
        .content_type("text/plain")
        .body(ByteStream::from_static(payload))
        .send()
        .await
        .unwrap();
    let etag = put.e_tag().unwrap().to_owned();

    let head = s3
        .head_object()
        .bucket("alpha")
        .key("docs/hello.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(head.content_length(), Some(payload.len() as i64));

    let got = s3
        .get_object()
        .bucket("alpha")
        .key("docs/hello.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(
        got.body.collect().await.unwrap().into_bytes().as_ref(),
        payload
    );

    // Byte-range read.
    let ranged = s3
        .get_object()
        .bucket("alpha")
        .key("docs/hello.txt")
        .range("bytes=10-15")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ranged.body.collect().await.unwrap().into_bytes().as_ref(),
        b"abcdef"
    );

    // Conditional If-Match mismatch fails.
    assert!(
        s3.get_object()
            .bucket("alpha")
            .key("docs/hello.txt")
            .if_match("\"00000000000000000000000000000000\"")
            .send()
            .await
            .is_err()
    );
    let matched = s3
        .get_object()
        .bucket("alpha")
        .key("docs/hello.txt")
        .if_match(&etag)
        .send()
        .await
        .unwrap();
    assert_eq!(
        matched.body.collect().await.unwrap().into_bytes().as_ref(),
        payload
    );

    // CopyObject + Tagging + ListObjectsV2.
    s3.copy_object()
        .copy_source("alpha/docs/hello.txt")
        .bucket("beta")
        .key("copied/hello.txt")
        .send()
        .await
        .unwrap();
    s3.put_object_tagging()
        .bucket("alpha")
        .key("docs/hello.txt")
        .tagging(
            Tagging::builder()
                .tag_set(Tag::builder().key("env").value("prod").build().unwrap())
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let tags = s3
        .get_object_tagging()
        .bucket("alpha")
        .key("docs/hello.txt")
        .send()
        .await
        .unwrap();
    assert_eq!(tags.tag_set().len(), 1);
    assert_eq!(tags.tag_set()[0].key(), "env");
    assert_eq!(tags.tag_set()[0].value(), "prod");

    let listed = s3
        .list_objects_v2()
        .bucket("alpha")
        .prefix("docs/")
        .send()
        .await
        .unwrap();
    assert_eq!(listed.contents().len(), 1);
    assert_eq!(listed.contents()[0].key(), Some("docs/hello.txt"));

    // 4. Multipart upload (> 10 MiB across 2 parts).
    let part1 = vec![0x41u8; 5 * 1024 * 1024 + 17];
    let part2 = vec![0x42u8; 5 * 1024 * 1024 + 29];
    let mut expected_hasher = Sha256::new();
    expected_hasher.update(&part1);
    expected_hasher.update(&part2);
    let expected_sha = expected_hasher.finalize();

    let create_mp = s3
        .create_multipart_upload()
        .bucket("alpha")
        .key("big/archive.bin")
        .send()
        .await
        .unwrap();
    let upload_id = create_mp.upload_id().unwrap().to_owned();
    let up1 = s3
        .upload_part()
        .bucket("alpha")
        .key("big/archive.bin")
        .upload_id(&upload_id)
        .part_number(1)
        .body(ByteStream::from(part1))
        .send()
        .await
        .unwrap();
    let up2 = s3
        .upload_part()
        .bucket("alpha")
        .key("big/archive.bin")
        .upload_id(&upload_id)
        .part_number(2)
        .body(ByteStream::from(part2))
        .send()
        .await
        .unwrap();
    let listed_parts = s3
        .list_parts()
        .bucket("alpha")
        .key("big/archive.bin")
        .upload_id(&upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(listed_parts.parts().len(), 2);

    s3.complete_multipart_upload()
        .bucket("alpha")
        .key("big/archive.bin")
        .upload_id(&upload_id)
        .multipart_upload(
            CompletedMultipartUpload::builder()
                .parts(
                    CompletedPart::builder()
                        .part_number(1)
                        .e_tag(up1.e_tag().unwrap())
                        .build(),
                )
                .parts(
                    CompletedPart::builder()
                        .part_number(2)
                        .e_tag(up2.e_tag().unwrap())
                        .build(),
                )
                .build(),
        )
        .send()
        .await
        .unwrap();
    let big_bytes = s3
        .get_object()
        .bucket("alpha")
        .key("big/archive.bin")
        .send()
        .await
        .unwrap()
        .body
        .collect()
        .await
        .unwrap()
        .into_bytes();
    assert_eq!(Sha256::digest(&big_bytes), expected_sha);

    // 5. Presigned GET URL works before revocation, fails after revocation.
    let presigned = presign_sigv4(
        &url::Url::parse(&base).unwrap(),
        "GET",
        "alpha",
        "docs/hello.txt",
        &ak,
        &sk,
        None,
        "us-east-1",
        300,
    )
    .unwrap();
    let pre_ok = http.get(&presigned).send().await.unwrap();
    assert_eq!(pre_ok.status(), StatusCode::OK);
    assert_eq!(pre_ok.bytes().await.unwrap().as_ref(), payload);

    // 6. Prefix-scoped RBAC & ListBuckets filtering + Bearer JWS on S3.
    let mut alice_access = SiloAccess::default();
    alice_access.prefixes.insert(
        "alpha/docs/*".into(),
        PrefixPermissions {
            read: true,
            write: true,
            delete: false,
        },
    );
    let (alice_jwt, alice_claims, alice_alg) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "alice".into(),
            Duration::from_secs(3600),
            false,
            alice_access,
            None,
        )
        .unwrap();
    tokens::insert(
        &state.db,
        &alice_claims.jti,
        "alice",
        "alice",
        alice_alg.as_str(),
        alice_claims.exp as i64,
    )
    .await
    .unwrap();

    // Direct Bearer PQ JWS works on allowed prefix and denies disallowed bucket.
    let bearer_ok = http
        .get(format!("{base}/alpha/docs/hello.txt"))
        .bearer_auth(&alice_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_ok.status(), StatusCode::OK);
    let bearer_denied = http
        .get(format!("{base}/beta/copied/hello.txt"))
        .bearer_auth(&alice_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_denied.status(), StatusCode::FORBIDDEN);

    // 7. Ephemeral STS exchange + ListBuckets filtering + parent_jti revocation cascade!
    let sts: Value = http
        .post(format!("{base}/api/v1/auth/s3-credentials"))
        .bearer_auth(&alice_jwt)
        .json(&json!({ "ttl_seconds": 600 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sts_s3 = make_s3_client(
        &base,
        sts["access_key_id"].as_str().unwrap(),
        sts["secret_access_key"].as_str().unwrap(),
        Some(sts["session_token"].as_str().unwrap().to_owned()),
    );
    let visible = sts_s3.list_buckets().send().await.unwrap();
    let names: Vec<_> = visible.buckets().iter().filter_map(|b| b.name()).collect();
    assert_eq!(names, vec!["alpha"]);
    assert!(
        sts_s3
            .get_object()
            .bucket("alpha")
            .key("docs/hello.txt")
            .send()
            .await
            .is_ok()
    );
    assert!(
        sts_s3
            .delete_object()
            .bucket("alpha")
            .key("docs/hello.txt")
            .send()
            .await
            .is_err()
    );

    // Revoking Alice's parent JWT immediately kills her derived STS S3 credentials.
    tokens::revoke(&state.db, &alice_claims.jti).await.unwrap();
    assert!(
        sts_s3
            .get_object()
            .bucket("alpha")
            .key("docs/hello.txt")
            .send()
            .await
            .is_err()
    );

    // 8. Public-read bucket toggle: anonymous denied by default, allowed after PATCH.
    let anon_denied = http
        .get(format!("{base}/alpha/docs/hello.txt"))
        .send()
        .await
        .unwrap();
    assert!(
        anon_denied.status() == StatusCode::FORBIDDEN
            || anon_denied.status() == StatusCode::UNAUTHORIZED
    );
    let patched = http
        .patch(format!("{base}/api/v1/buckets/alpha"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "public_read": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(patched.status(), StatusCode::OK);
    let anon_ok = http
        .get(format!("{base}/alpha/docs/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(anon_ok.status(), StatusCode::OK);

    // 8.5 Bucket quota enforcement: reject oversized PUT/Copy, allow after clearing quota.
    let quota_set = http
        .patch(format!("{base}/api/v1/buckets/beta"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "quota_bytes": 64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(quota_set.status(), StatusCode::OK);
    assert!(
        s3.put_object()
            .bucket("beta")
            .key("too-big.bin")
            .body(ByteStream::from(vec![0xABu8; 128]))
            .send()
            .await
            .is_err()
    );
    let quota_clear = http
        .patch(format!("{base}/api/v1/buckets/beta"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "quota_bytes": null }))
        .send()
        .await
        .unwrap();
    assert_eq!(quota_clear.status(), StatusCode::OK);
    s3.put_object()
        .bucket("beta")
        .key("too-big.bin")
        .body(ByteStream::from(vec![0xABu8; 128]))
        .send()
        .await
        .unwrap();
    let beta_info: Value = http
        .get(format!("{base}/api/v1/buckets/beta"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(beta_info["used_bytes"].as_u64().unwrap() >= 128);

    // 9. Batch DeleteObjects + DeleteBucket + Key revocation kills presigned URL.
    s3.delete_objects()
        .bucket("alpha")
        .delete(
            Delete::builder()
                .objects(
                    ObjectIdentifier::builder()
                        .key("docs/hello.txt")
                        .build()
                        .unwrap(),
                )
                .objects(
                    ObjectIdentifier::builder()
                        .key("big/archive.bin")
                        .build()
                        .unwrap(),
                )
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    s3.delete_bucket().bucket("alpha").send().await.unwrap();

    let rev = http
        .delete(format!("{base}/api/v1/keys/{ak}"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::NO_CONTENT);
    let pre_revoked = http.get(&presigned).send().await.unwrap();
    assert_eq!(pre_revoked.status(), StatusCode::FORBIDDEN);

    let _ = BucketPermissions::default();
}

#[tokio::test]
async fn aws_sdk_s3_full_suite_fs_backend() {
    let dir = tempfile::tempdir().unwrap();
    run_full_s3_suite(StorageConfig::Fs {
        path: dir.path().join("fs-data"),
    })
    .await;
}

#[tokio::test]
async fn aws_sdk_s3_full_suite_ecstore_backend() {
    let dir = tempfile::tempdir().unwrap();
    let volumes = (1..=4)
        .map(|i| dir.path().join(format!("disk{i}")).display().to_string())
        .collect();
    run_full_s3_suite(StorageConfig::Ecstore {
        volumes,
        erasure_parity: Some(2),
        heal_interval: None,
    })
    .await;
}
