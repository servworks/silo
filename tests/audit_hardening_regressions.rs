use std::{
    net::SocketAddr,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use axum::{Router, routing::get};
use reqwest::StatusCode;
use serde_json::{Value, json};
use silo::server::{
    AppState,
    config::{AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig},
    crypto::generate_kek_b64,
    db::{
        DbPool,
        s3_keys::{self, NewS3Key},
        ssh_keys::StoredScope,
        tokens,
    },
    s3::authorizer::is_key_active,
    serve::build_unified_router,
    token::{PrefixPermissions, SiloAccess, generate_hs512_key_b64, unix_now},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

fn silo_bin() -> &'static str {
    env!("CARGO_BIN_EXE_silo")
}

async fn spawn_test_server(dir: &Path) -> (SocketAddr, AppState, String) {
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
        storage: StorageConfig::Fs {
            path: dir.join("data"),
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
                presign_max_ttl: Duration::from_secs(300),
            }),
        },
    };
    let state = AppState::initialize(cfg).await.unwrap();
    let verifier = state.token_verifier.as_ref().unwrap();
    let (admin_jwt, claims, alg) = verifier
        .issue(
            "admin".into(),
            Duration::from_secs(3600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    tokens::insert_with_parent_and_scope(
        &state.db,
        &claims.jti,
        "admin-root",
        "admin",
        alg.as_str(),
        i64::try_from(claims.exp).unwrap(),
        None,
        Some(&StoredScope {
            admin: true,
            access: SiloAccess::default(),
        }),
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

#[tokio::test]
async fn silo_access_prefix_slash_boundary_blocks_escalation_across_endpoints() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, _admin_jwt) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let mut caller_access = SiloAccess::default();
    caller_access.prefixes.insert(
        "a*/secret".into(),
        PrefixPermissions {
            read: true,
            write: true,
            delete: false,
        },
    );
    let verifier = state.token_verifier.as_ref().unwrap();
    let (alice_jwt, alice_claims, alg) = verifier
        .issue(
            "alice".into(),
            Duration::from_secs(3600),
            false,
            caller_access.clone(),
            None,
        )
        .unwrap();
    tokens::insert_with_parent_and_scope(
        &state.db,
        &alice_claims.jti,
        "alice-prefix",
        "alice",
        alg.as_str(),
        i64::try_from(alice_claims.exp).unwrap(),
        None,
        Some(&StoredScope {
            admin: false,
            access: caller_access,
        }),
    )
    .await
    .unwrap();

    let key_path = dir.path().join("alice_id");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let pub_key = std::fs::read_to_string(dir.path().join("alice_id.pub"))
        .unwrap()
        .trim()
        .to_owned();

    let escalated_access = json!({
        "prefixes": {
            "a/b/secret": { "read": true }
        }
    });

    let ssh_resp = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "esc-ssh",
            "public_key": pub_key,
            "access": escalated_access,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ssh_resp.status(), StatusCode::FORBIDDEN);

    let sts_resp = client
        .post(format!("{base}/api/v1/auth/s3-credentials"))
        .bearer_auth(&alice_jwt)
        .json(&json!({ "access": escalated_access }))
        .send()
        .await
        .unwrap();
    assert_eq!(sts_resp.status(), StatusCode::FORBIDDEN);

    let key_resp = client
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "esc-s3-key",
            "access": escalated_access,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(key_resp.status(), StatusCode::FORBIDDEN);

    let rot_resp = client
        .post(format!("{base}/api/v1/tokens/{}/rotate", alice_claims.jti))
        .bearer_auth(&alice_jwt)
        .json(&json!({ "access": escalated_access }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::FORBIDDEN);

    let valid_subset = json!({
        "prefixes": {
            "ab/secret": { "read": true }
        }
    });
    let ok_sts = client
        .post(format!("{base}/api/v1/auth/s3-credentials"))
        .bearer_auth(&alice_jwt)
        .json(&json!({ "access": valid_subset }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_sts.status(), StatusCode::OK);

    let ok_key = client
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "valid-s3-key",
            "access": valid_subset,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_key.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn is_revoked_chain_fails_closed_on_cycles_depth_and_s3_authorizer() {
    let db = DbPool::connect("sqlite::memory:").await.unwrap();
    let exp = i64::try_from(unix_now() + 3600).unwrap();

    tokens::insert_with_parent(
        &db,
        "self-cyc",
        "n",
        "alice",
        "HS512",
        exp,
        Some("self-cyc"),
    )
    .await
    .unwrap();
    assert!(tokens::is_revoked_chain(&db, "self-cyc").await.unwrap());

    tokens::insert_with_parent(&db, "cyc-a", "n", "alice", "HS512", exp, Some("cyc-b"))
        .await
        .unwrap();
    tokens::insert_with_parent(&db, "cyc-b", "n", "alice", "HS512", exp, Some("cyc-a"))
        .await
        .unwrap();
    assert!(tokens::is_revoked_chain(&db, "cyc-a").await.unwrap());
    assert!(tokens::is_revoked_chain(&db, "cyc-b").await.unwrap());

    for i in 0..16 {
        let jti = format!("ok-{i}");
        let parent = (i + 1 < 16).then(|| format!("ok-{}", i + 1));
        tokens::insert_with_parent(&db, &jti, "n", "alice", "HS512", exp, parent.as_deref())
            .await
            .unwrap();
    }
    assert!(!tokens::is_revoked_chain(&db, "ok-0").await.unwrap());

    for i in 0..17 {
        let jti = format!("deep-{i}");
        let parent = (i + 1 < 17).then(|| format!("deep-{}", i + 1));
        tokens::insert_with_parent(&db, &jti, "n", "alice", "HS512", exp, parent.as_deref())
            .await
            .unwrap();
    }
    assert!(tokens::is_revoked_chain(&db, "deep-0").await.unwrap());

    tokens::insert_with_parent(&db, "gp-root", "n", "alice", "HS512", exp, None)
        .await
        .unwrap();
    tokens::revoke(&db, "gp-root").await.unwrap();
    tokens::insert_with_parent(
        &db,
        "mid-active",
        "n",
        "alice",
        "HS512",
        exp,
        Some("gp-root"),
    )
    .await
    .unwrap();

    let scope = StoredScope {
        admin: false,
        access: SiloAccess::default(),
    };
    s3_keys::insert(
        &db,
        NewS3Key {
            access_key_id: "SILOGPCHAIN",
            subject: "alice",
            name: "gp-key",
            secret_ciphertext: &[1, 2, 3],
            secret_nonce: &[4, 5, 6],
            kek_version: 1,
            scope: &scope,
            is_ephemeral: false,
            parent_jti: Some("mid-active"),
            session_token_hash: None,
            expires_at: Some(exp),
        },
    )
    .await
    .unwrap();
    let rec = s3_keys::find_by_access_key_id(&db, "SILOGPCHAIN")
        .await
        .unwrap()
        .unwrap();
    assert!(!is_key_active(&db, &rec).await.unwrap());

    s3_keys::insert(
        &db,
        NewS3Key {
            access_key_id: "SILOCYCLE",
            subject: "alice",
            name: "cyc-key",
            secret_ciphertext: &[1, 2, 3],
            secret_nonce: &[4, 5, 6],
            kek_version: 1,
            scope: &scope,
            is_ephemeral: false,
            parent_jti: Some("cyc-a"),
            session_token_hash: None,
            expires_at: Some(exp),
        },
    )
    .await
    .unwrap();
    let cyc_rec = s3_keys::find_by_access_key_id(&db, "SILOCYCLE")
        .await
        .unwrap()
        .unwrap();
    assert!(!is_key_active(&db, &cyc_rec).await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_token_concurrent_and_double_returns_409() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let created: Value = client
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "sub": "race-user",
            "name": "race-token",
            "ttl_seconds": 1800,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let target_jti = created["jti"].as_str().unwrap().to_owned();

    let mut set = JoinSet::new();
    for _ in 0..8 {
        let c = client.clone();
        let url = format!("{base}/api/v1/tokens/{target_jti}/rotate");
        let auth = admin_jwt.clone();
        set.spawn(async move {
            c.post(url)
                .bearer_auth(auth)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status()
        });
    }

    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("unexpected status during concurrent rotation: {other}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly one concurrent rotation must succeed");
    assert_eq!(
        conflict_count, 7,
        "all losing concurrent rotations must return 409 Conflict"
    );

    let second = client
        .post(format!("{base}/api/v1/tokens/{target_jti}/rotate"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CONFLICT);

    let rows = tokens::list_for_subject(&state.db, Some("race-user"))
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.iter().filter(|r| !r.revoked).count(), 1);
}

#[tokio::test]
async fn legacy_null_permissions_token_fails_closed_for_non_admin() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let verifier = state.token_verifier.as_ref().unwrap();

    let (_legacy_jwt, legacy_claims, legacy_alg) = verifier
        .issue(
            "alice".into(),
            Duration::from_secs(3600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    tokens::insert(
        &state.db,
        &legacy_claims.jti,
        "legacy-admin",
        "alice",
        legacy_alg.as_str(),
        i64::try_from(legacy_claims.exp).unwrap(),
    )
    .await
    .unwrap();

    let (low_jwt, low_claims, low_alg) = verifier
        .issue(
            "alice".into(),
            Duration::from_secs(3600),
            false,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    tokens::insert_with_parent_and_scope(
        &state.db,
        &low_claims.jti,
        "low-priv",
        "alice",
        low_alg.as_str(),
        i64::try_from(low_claims.exp).unwrap(),
        None,
        Some(&StoredScope {
            admin: false,
            access: SiloAccess::default(),
        }),
    )
    .await
    .unwrap();

    let rot_denied = client
        .post(format!("{base}/api/v1/tokens/{}/rotate", legacy_claims.jti))
        .bearer_auth(&low_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_denied.status(), StatusCode::FORBIDDEN);

    let rev_denied = client
        .delete(format!("{base}/api/v1/tokens/{}", legacy_claims.jti))
        .bearer_auth(&low_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_denied.status(), StatusCode::FORBIDDEN);

    let row = tokens::get(&state.db, &legacy_claims.jti)
        .await
        .unwrap()
        .unwrap();
    assert!(!row.revoked);

    let admin_rev = client
        .delete(format!("{base}/api/v1/tokens/{}", legacy_claims.jti))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_rev.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn admin_heal_single_flight_returns_409_when_busy_and_succeeds_after() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let (non_admin_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "bob".into(),
            Duration::from_secs(3600),
            false,
            SiloAccess::default(),
            None,
        )
        .unwrap();

    let guard = state.heal_lock.lock().await;

    let forbidden = client
        .post(format!("{base}/api/v1/admin/heal"))
        .bearer_auth(&non_admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let conflict = client
        .post(format!("{base}/api/v1/admin/heal"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    drop(guard);

    let ok = client
        .post(format!("{base}/api/v1/admin/heal"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_legacy_migration_and_cli_health_plaintext_and_schema_quiet() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    {
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let pool = sqlx::SqlitePool::connect_with(opts).await.unwrap();
        sqlx::query(
            "CREATE TABLE tokens (
                jti TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                subject TEXT NOT NULL,
                alg TEXT NOT NULL DEFAULT '',
                parent_jti TEXT,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }

    let db = DbPool::connect(&db_url).await.unwrap();
    let (r1, r2) = tokio::join!(db.migrate(), db.migrate());
    r1.unwrap();
    r2.unwrap();

    let mock_app = Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(|| async { r#"{"status":"ok"}"# }))
        .route("/api/v1/schema", get(|| async { r#"{"openapi":"3.1.0"}"# }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });
    let base = format!("http://{addr}");

    let health_out = Command::new(silo_bin())
        .args(["--json", "--url", &base, "system", "health"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        health_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&health_out.stderr)
    );
    let health_val: Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(health_val["healthz"]["status"], "ok");
    assert_eq!(health_val["readyz"]["status"], "ok");

    let quiet_schema = Command::new(silo_bin())
        .args(["--quiet", "--url", &base, "system", "schema"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(quiet_schema.status.success());
    assert!(
        quiet_schema.stdout.is_empty(),
        "expected empty stdout with --quiet"
    );

    let loud_schema = Command::new(silo_bin())
        .args(["--url", &base, "system", "schema"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(loud_schema.status.success());
    let schema_val: Value = serde_json::from_slice(&loud_schema.stdout).unwrap();
    assert_eq!(schema_val["openapi"], "3.1.0");
}

async fn send_stalled_heal_request(addr: SocketAddr, bearer: Option<&str>) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = String::from(
        "POST /api/v1/admin/heal HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n",
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("server must reject before waiting for stalled request body")
        .unwrap();
    assert!(n > 0, "expected HTTP response bytes");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn admin_heal_rejects_unauthenticated_and_non_admin_before_reading_body() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let (non_admin_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "bob".into(),
            Duration::from_secs(3600),
            false,
            SiloAccess::default(),
            None,
        )
        .unwrap();

    let unauth_resp = send_stalled_heal_request(addr, None).await;
    assert!(
        unauth_resp.starts_with("HTTP/1.1 401 "),
        "expected 401 before body read, got: {unauth_resp}"
    );

    let forbidden_resp = send_stalled_heal_request(addr, Some(&non_admin_jwt)).await;
    assert!(
        forbidden_resp.starts_with("HTTP/1.1 403 "),
        "expected 403 before body read, got: {forbidden_resp}"
    );

    let mut oversized_stream = TcpStream::connect(addr).await.unwrap();
    let chunk = "a".repeat(70 * 1024);
    let chunked_req = format!(
        "POST /api/v1/admin/heal HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_jwt}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk.len(),
        chunk
    );
    oversized_stream
        .write_all(chunked_req.as_bytes())
        .await
        .unwrap();
    oversized_stream.flush().await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), oversized_stream.read(&mut buf))
        .await
        .expect("oversized body response timed out")
        .unwrap();
    let oversized_resp = String::from_utf8_lossy(&buf[..n]);
    assert!(
        oversized_resp.starts_with("HTTP/1.1 413 "),
        "expected 413 Payload Too Large, got: {oversized_resp}"
    );

    let bad_json = client
        .post(format!("{base}/api/v1/admin/heal"))
        .bearer_auth(&admin_jwt)
        .header("content-type", "application/json")
        .body("{not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);

    let empty_ok = client
        .post(format!("{base}/api/v1/admin/heal"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(empty_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn rotate_token_rejects_token_with_revoked_ancestor() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_test_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let exp = i64::try_from(unix_now() + 3600).unwrap();

    tokens::insert_with_parent(&state.db, "anc-root", "root", "carol", "HS512", exp, None)
        .await
        .unwrap();
    tokens::revoke(&state.db, "anc-root").await.unwrap();

    tokens::insert_with_parent_and_scope(
        &state.db,
        "anc-child",
        "child",
        "carol",
        "HS512",
        exp,
        Some("anc-root"),
        Some(&StoredScope {
            admin: false,
            access: SiloAccess::default(),
        }),
    )
    .await
    .unwrap();

    let row = tokens::get(&state.db, "anc-child").await.unwrap().unwrap();
    assert!(!row.revoked);

    let resp = client
        .post(format!("{base}/api/v1/tokens/anc-child/rotate"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    let carol_rows = tokens::list_for_subject(&state.db, Some("carol"))
        .await
        .unwrap();
    assert_eq!(carol_rows.len(), 2);

    tokens::insert_with_parent(
        &state.db,
        "rot-cyc-a",
        "cyc-a",
        "dave",
        "HS512",
        exp,
        Some("rot-cyc-b"),
    )
    .await
    .unwrap();
    tokens::insert_with_parent(
        &state.db,
        "rot-cyc-b",
        "cyc-b",
        "dave",
        "HS512",
        exp,
        Some("rot-cyc-a"),
    )
    .await
    .unwrap();

    let cyc_resp = client
        .post(format!("{base}/api/v1/tokens/rot-cyc-a/rotate"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(cyc_resp.status(), StatusCode::CONFLICT);
}
