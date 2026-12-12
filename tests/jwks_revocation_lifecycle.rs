use std::{net::SocketAddr, path::Path, time::Duration};

use axum::{Json, Router, routing::get};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest as _, Md5};
use oath::{
    claims::{ServworksClaims, SiloAccess, SiloBucketPermissions},
    token::{
        REVOCATION_SIGNATURE_HEADER, RevocationWebhookPayload, TokenAlg,
        TokenVerifier as OathVerifier, generate_mldsa65_keypair_b64, parse_mldsa65_secret_bytes,
        sign_revocation_webhook,
    },
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use silo::{
    client::s3_ops::presign_sigv4,
    server::{
        AppState,
        config::{
            AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig,
        },
        crypto::generate_kek_b64,
        db::s3_keys,
        s3::authorizer::is_key_active,
        serve::{build_unified_router, run_lifecycle_pass},
        token::{generate_hs512_key_b64, unix_now},
    },
};
use tokio::net::TcpListener;

async fn spawn_mock_jwks_server(signer: OathVerifier) -> SocketAddr {
    let doc = signer.pq_jwks();
    let app = Router::new().route(
        "/.well-known/servworks-pq-jwks.json",
        get(move || {
            let doc = doc.clone();
            async move { Json(doc) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn spawn_silo(cfg: Config) -> (SocketAddr, AppState) {
    let state = AppState::initialize(cfg).await.unwrap();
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
    (addr, state)
}

#[tokio::test]
async fn jwks_only_verification_and_signed_revocation_cascade_to_s3_credentials() {
    oath::tls::install_pq_crypto_provider();
    let dir = tempfile::tempdir().unwrap();

    // External PQ issuer (silo has zero static pubkey/secret files).
    let (sk_b64, _pk_b64) = generate_mldsa65_keypair_b64();
    let sk = parse_mldsa65_secret_bytes(sk_b64.as_bytes()).unwrap();
    let issuer_url = "https://idp.example.test/".to_owned();
    let signer = OathVerifier::from_materials(
        None,
        Some(sk),
        None,
        None,
        Some(issuer_url.clone()),
        Some("silo".into()),
    )
    .unwrap();

    let jwks_addr = spawn_mock_jwks_server(signer.clone()).await;
    let jwks_url = format!("http://{jwks_addr}/.well-known/servworks-pq-jwks.json");

    let webhook_secret = "silo-revocation-webhook-secret-0123456789";
    let webhook_secret_path = dir.path().join("revocation-webhook.secret");
    let kek_path = dir.path().join("kek");
    std::fs::write(&webhook_secret_path, format!("{webhook_secret}\n")).unwrap();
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
            url: format!("sqlite://{}?mode=rwc", dir.path().join("silo.db").display()),
        },
        storage: StorageConfig::Fs {
            path: dir.path().join("data"),
        },
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                hs512_secret_file: None,
                mldsa65_secret_file: None,
                mldsa65_pubkey_file: None,
                hs256_secret_file: None,
                jwks_url: Some(jwks_url),
                jwks_refresh_secs: 60,
                revocations_url: None,
                revocations_bearer_token_file: None,
                revocation_webhook_secret_file: Some(webhook_secret_path),
                issuer: Some(issuer_url),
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

    let (addr, state) = spawn_silo(cfg).await;
    let base = format!("http://{addr}");
    let base_url = url::Url::parse(&base).unwrap();
    let http = reqwest::Client::new();

    // /healthz and /health alias report service and crate version.
    for path in ["/healthz", "/health"] {
        let health: Value = http
            .get(format!("{base}{path}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["service"], "silo");
        assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    }

    // Issue ML-DSA-65 JWT with bucket access; silo verifies strictly via dynamic JWKS.
    let mut silo_access = SiloAccess {
        create_bucket: true,
        ..Default::default()
    };
    silo_access.buckets.insert(
        "jwks-bucket".into(),
        SiloBucketPermissions {
            read: true,
            write: true,
            delete: true,
            admin: true,
        },
    );
    let claims_payload = ServworksClaims {
        admin: false,
        silo: Some(silo_access),
        ..Default::default()
    };
    let (jwt, issued_claims, _) = signer
        .issue(
            "alice".into(),
            Duration::from_secs(600),
            vec!["silo".into()],
            claims_payload,
            Some(TokenAlg::MlDsa65),
        )
        .unwrap();

    let who = http
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(who.status(), StatusCode::OK);
    let who_json: Value = who.json().await.unwrap();
    assert_eq!(who_json["sub"], "alice");
    assert_eq!(who_json["service"], "silo");

    // Create bucket using JWKS-verified bearer JWT.
    let mk = http
        .put(format!("{base}/jwks-bucket"))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(mk.status(), StatusCode::OK);

    // Exchange bearer JWT for ephemeral SILT... S3 credentials.
    let creds_resp = http
        .post(format!("{base}/api/v1/auth/s3-credentials"))
        .bearer_auth(&jwt)
        .json(&json!({ "ttl_seconds": 300 }))
        .send()
        .await
        .unwrap();
    assert_eq!(creds_resp.status(), StatusCode::OK);
    let creds: Value = creds_resp.json().await.unwrap();
    let access_key = creds["access_key_id"].as_str().unwrap();
    let secret_key = creds["secret_access_key"].as_str().unwrap();
    let session_token = creds["session_token"].as_str().unwrap();
    assert!(access_key.starts_with("SILT"));

    // Derived SILT... credentials can PUT and GET an S3 object before revocation.
    let put_url = presign_sigv4(
        &base_url,
        "PUT",
        "jwks-bucket",
        "hello.txt",
        access_key,
        secret_key,
        Some(session_token),
        "us-east-1",
        120,
    )
    .unwrap();
    let put_res = http.put(&put_url).body("hello jwks").send().await.unwrap();
    assert_eq!(put_res.status(), StatusCode::OK);

    let get_url = presign_sigv4(
        &base_url,
        "GET",
        "jwks-bucket",
        "hello.txt",
        access_key,
        secret_key,
        Some(session_token),
        "us-east-1",
        120,
    )
    .unwrap();
    let get_res = http.get(&get_url).send().await.unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    assert_eq!(get_res.text().await.unwrap(), "hello jwks");

    // Build revocation webhook payload for the parent JTI.
    let payload = RevocationWebhookPayload {
        jti: issued_claims.jti.clone(),
        subject: Some("alice".into()),
        expires_at: Some(i64::try_from(issued_claims.exp).unwrap()),
        revoked: true,
    };
    let body = serde_json::to_vec(&payload).unwrap();

    // Invalid X-Oath-Signature-256 must be rejected.
    let bad_sig = http
        .post(format!("{base}/api/v1/internal/revocations"))
        .header("content-type", "application/json")
        .header(REVOCATION_SIGNATURE_HEADER, "sha256=0000")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // Valid X-Oath-Signature-256 revokes parent JTI and cascades to derived SILT... creds.
    let sig = sign_revocation_webhook(webhook_secret.as_bytes(), &body).unwrap();
    let rev_res = http
        .post(format!("{base}/api/v1/internal/revocations"))
        .header("content-type", "application/json")
        .header(REVOCATION_SIGNATURE_HEADER, sig)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_res.status(), StatusCode::OK);

    // Parent JWT immediately fails with 401.
    let who_after = http
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(who_after.status(), StatusCode::UNAUTHORIZED);

    // Derived SILT... S3 credential is marked revoked and S3 GET fails.
    let rec = s3_keys::find_by_access_key_id(&state.db, access_key)
        .await
        .unwrap()
        .unwrap();
    assert!(rec.revoked);
    assert!(!is_key_active(&state.db, &rec).await.unwrap());

    let get_after = http.get(&get_url).send().await.unwrap();
    assert!(
        get_after.status() == StatusCode::FORBIDDEN
            || get_after.status() == StatusCode::UNAUTHORIZED,
        "expected revoked SILT credential to be rejected, got {}",
        get_after.status()
    );
}

fn backdate_upload_record(data_root: &Path, bucket: &str, target_key: &str, initiated_secs: i64) {
    let uploads_dir = data_root
        .join(format!("b-{}", hex::encode(bucket.as_bytes())))
        .join("uploads");
    for entry in std::fs::read_dir(&uploads_dir).unwrap() {
        let entry = entry.unwrap();
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("u-"))
        {
            continue;
        }
        let rec_path = entry.path().join("record");
        let raw = std::fs::read_to_string(&rec_path).unwrap();
        let mut lines: Vec<String> = raw.lines().map(str::to_owned).collect();
        if lines.len() >= 4 && lines[1] == hex::encode(target_key.as_bytes()) {
            lines[3] = initiated_secs.to_string();
            let mut updated = lines.join("\n");
            updated.push('\n');
            std::fs::write(&rec_path, updated).unwrap();
            return;
        }
    }
    panic!("upload record for {target_key:?} not found");
}

#[tokio::test]
async fn lifecycle_worker_reaps_expired_objects_and_uploads_while_keeping_fresh() {
    oath::tls::install_pq_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let hs512_path = dir.path().join("hs512.key");
    let kek_path = dir.path().join("kek");
    let data_root = dir.path().join("data");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain: None,
        allowed_hosts: vec![],
        lifecycle_interval: Some(Duration::from_secs(3600)),
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}?mode=rwc", dir.path().join("silo.db").display()),
        },
        storage: StorageConfig::Fs {
            path: data_root.clone(),
        },
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                hs512_secret_file: Some(hs512_path),
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("silo".into()),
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

    let (addr, state) = spawn_silo(cfg).await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let (admin_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "admin".into(),
            Duration::from_secs(600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();

    // Create bucket and configure lifecycle rules.
    assert_eq!(
        http.put(format!("{base}/lc-bucket"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let lifecycle_xml = concat!(
        "<LifecycleConfiguration>",
        "<Rule>",
        "<ID>expire-tmp</ID>",
        "<Filter><Prefix>tmp/</Prefix></Filter>",
        "<Status>Enabled</Status>",
        "<Expiration><Date>2020-01-01T00:00:00Z</Date></Expiration>",
        "</Rule>",
        "<Rule>",
        "<ID>keep-future</ID>",
        "<Filter><Prefix>keep/</Prefix></Filter>",
        "<Status>Enabled</Status>",
        "<Expiration><Date>2099-01-01T00:00:00Z</Date></Expiration>",
        "</Rule>",
        "<Rule>",
        "<ID>abort-tmp-mpu</ID>",
        "<Filter><Prefix>tmp/</Prefix></Filter>",
        "<Status>Enabled</Status>",
        "<AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>",
        "</Rule>",
        "</LifecycleConfiguration>"
    );
    let content_md5 = STANDARD.encode(Md5::digest(lifecycle_xml.as_bytes()));
    let put_lc = http
        .put(format!("{base}/lc-bucket?lifecycle"))
        .bearer_auth(&admin_jwt)
        .header("content-md5", content_md5)
        .body(lifecycle_xml)
        .send()
        .await
        .unwrap();
    assert_eq!(
        put_lc.status(),
        StatusCode::OK,
        "put lifecycle failed: {}",
        put_lc.text().await.unwrap()
    );

    // Upload an expired-prefix object and a non-expired object.
    assert_eq!(
        http.put(format!("{base}/lc-bucket/tmp/old.txt"))
            .bearer_auth(&admin_jwt)
            .body("reap-me")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.put(format!("{base}/lc-bucket/keep/fresh.txt"))
            .bearer_auth(&admin_jwt)
            .body("keep-me")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Initiate two multipart uploads under tmp/: backdate one by 2 days, keep the other fresh.
    assert_eq!(
        http.post(format!("{base}/lc-bucket/tmp/stale.bin?uploads"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base}/lc-bucket/tmp/active.bin?uploads"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let two_days_ago = i64::try_from(unix_now()).unwrap() - 2 * 86_400;
    backdate_upload_record(&data_root, "lc-bucket", "tmp/stale.bin", two_days_ago);

    // Execute lifecycle pass directly.
    let report = run_lifecycle_pass(&state).await.unwrap();
    assert_eq!(report.expired_objects, 1);
    assert_eq!(report.aborted_uploads, 1);

    // Expired object is gone; non-expired object remains intact.
    assert_eq!(
        http.get(format!("{base}/lc-bucket/tmp/old.txt"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let kept = http
        .get(format!("{base}/lc-bucket/keep/fresh.txt"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(kept.status(), StatusCode::OK);
    assert_eq!(kept.text().await.unwrap(), "keep-me");

    // Stale multipart upload was aborted; fresh multipart upload remains listed.
    let uploads_xml = http
        .get(format!("{base}/lc-bucket?uploads"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(uploads_xml.contains("tmp/active.bin"));
    assert!(!uploads_xml.contains("tmp/stale.bin"));

    // /readyz reports 503 {"status":"degraded","service":"silo",...} when storage root disappears.
    std::fs::remove_dir_all(&data_root).unwrap();
    let degraded = http.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(degraded.status(), StatusCode::SERVICE_UNAVAILABLE);
    let degraded_json: Value = degraded.json().await.unwrap();
    assert_eq!(degraded_json["status"], "degraded");
    assert_eq!(degraded_json["service"], "silo");
    assert_eq!(degraded_json["checks"]["storage"], "error");
}

fn backdate_ecstore_upload(
    volumes: &[std::path::PathBuf],
    bucket: &str,
    target_key: &str,
    secs: i64,
) {
    let mut updated_any = false;
    for vol in volumes {
        let uploads_dir = vol
            .join(format!("b-{}", hex::encode(bucket.as_bytes())))
            .join("uploads");
        let Ok(rd) = std::fs::read_dir(&uploads_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if !entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("u-"))
            {
                continue;
            }
            let meta_path = entry.path().join("meta.json");
            let Ok(raw) = std::fs::read_to_string(&meta_path) else {
                continue;
            };
            let Ok(mut val) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if val["key"].as_str() == Some(target_key) {
                val["initiated_secs"] = json!(secs);
                std::fs::write(&meta_path, serde_json::to_vec(&val).unwrap()).unwrap();
                updated_any = true;
            }
        }
    }
    assert!(
        updated_any,
        "ecstore upload meta for {target_key:?} not found"
    );
}

#[tokio::test]
async fn ecstore_lifecycle_worker_reaps_expired_objects_and_uploads() {
    oath::tls::install_pq_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let hs512_path = dir.path().join("hs512.key");
    let kek_path = dir.path().join("kek");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let vol_paths: Vec<std::path::PathBuf> = (1..=4)
        .map(|i| dir.path().join(format!("disk{i}")))
        .collect();
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain: None,
        allowed_hosts: vec![],
        lifecycle_interval: Some(Duration::from_secs(3600)),
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}?mode=rwc", dir.path().join("silo.db").display()),
        },
        storage: StorageConfig::Ecstore {
            volumes: vol_paths.iter().map(|p| p.display().to_string()).collect(),
            erasure_parity: Some(2),
            heal_interval: None,
        },
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                hs512_secret_file: Some(hs512_path),
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("silo".into()),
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

    let (addr, state) = spawn_silo(cfg).await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let (admin_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "admin".into(),
            Duration::from_secs(600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();

    assert_eq!(
        http.put(format!("{base}/ec-lc"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let lifecycle_xml = concat!(
        "<LifecycleConfiguration>",
        "<Rule>",
        "<ID>ec-expire-tmp</ID>",
        "<Filter><Prefix>tmp/</Prefix></Filter>",
        "<Status>Enabled</Status>",
        "<Expiration><Date>2020-01-01T00:00:00Z</Date></Expiration>",
        "</Rule>",
        "<Rule>",
        "<ID>ec-keep-future</ID>",
        "<Filter><Prefix>keep/</Prefix></Filter>",
        "<Status>Enabled</Status>",
        "<Expiration><Date>2099-01-01T00:00:00Z</Date></Expiration>",
        "</Rule>",
        "<Rule>",
        "<ID>ec-abort-mpu</ID>",
        "<Filter><Prefix>tmp/</Prefix></Filter>",
        "<Status>Enabled</Status>",
        "<AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>",
        "</Rule>",
        "</LifecycleConfiguration>"
    );
    let content_md5 = STANDARD.encode(Md5::digest(lifecycle_xml.as_bytes()));
    assert_eq!(
        http.put(format!("{base}/ec-lc?lifecycle"))
            .bearer_auth(&admin_jwt)
            .header("content-md5", content_md5)
            .body(lifecycle_xml)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let got_lc = http
        .get(format!("{base}/ec-lc?lifecycle"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(got_lc.status(), StatusCode::OK);
    assert!(got_lc.text().await.unwrap().contains("ec-expire-tmp"));

    assert_eq!(
        http.put(format!("{base}/ec-lc/tmp/gone.txt"))
            .bearer_auth(&admin_jwt)
            .body("old")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.put(format!("{base}/ec-lc/keep/stay.txt"))
            .bearer_auth(&admin_jwt)
            .body("fresh")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base}/ec-lc/tmp/stale.bin?uploads"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base}/ec-lc/tmp/fresh.bin?uploads"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let two_days_ago = i64::try_from(unix_now()).unwrap() - 2 * 86_400;
    backdate_ecstore_upload(&vol_paths, "ec-lc", "tmp/stale.bin", two_days_ago);

    let report = run_lifecycle_pass(&state).await.unwrap();
    assert_eq!(report.expired_objects, 1);
    assert_eq!(report.aborted_uploads, 1);

    assert_eq!(
        http.get(format!("{base}/ec-lc/tmp/gone.txt"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let kept = http
        .get(format!("{base}/ec-lc/keep/stay.txt"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(kept.status(), StatusCode::OK);
    assert_eq!(kept.text().await.unwrap(), "fresh");

    let uploads_xml = http
        .get(format!("{base}/ec-lc?uploads"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(uploads_xml.contains("tmp/fresh.bin"));
    assert!(!uploads_xml.contains("tmp/stale.bin"));

    assert_eq!(
        http.delete(format!("{base}/ec-lc?lifecycle"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        http.get(format!("{base}/ec-lc?lifecycle"))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}
