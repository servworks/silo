use std::{
    net::{IpAddr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    time::Duration,
};

use aws_credential_types::Credentials;
use aws_sdk_s3::{
    Client as S3Client,
    config::{BehaviorVersion, Region},
    primitives::ByteStream,
};
use axum::http::{HeaderMap, HeaderValue};
use reqwest::StatusCode;
use serde_json::{Value, json};
use silo::{
    client::s3_ops::presign_sigv4,
    server::{
        AppState,
        auth::proxy::extract_proxy_identity,
        config::{
            AuthConfig, Config, DatabaseConfig, ProxyAuthConfig, S3AuthConfig, StorageConfig,
            TokenAuthConfig, parse_proxy_net,
        },
        crypto::generate_kek_b64,
        db::{buckets, s3_keys, tokens},
        serve::build_unified_router,
        token::{
            BucketPermissions, PrefixPermissions, SiloAccess, generate_hs512_key_b64, unix_now,
        },
    },
};
use tokio::net::TcpListener;

const TEST_PROXY_SECRET: &str = "round1-hardening-proxy-secret-0123456789abcdef";

fn silo_bin() -> &'static str {
    env!("CARGO_BIN_EXE_silo")
}

async fn spawn_hardened_server(
    dir: &Path,
    allowed_hosts: Vec<String>,
    s3_domain: Option<String>,
) -> (SocketAddr, AppState, String) {
    let hs512_path = dir.join("hs512.key");
    let proxy_secret_path = dir.join("proxy.secret");
    let kek_path = dir.join("kek");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(&proxy_secret_path, format!("{TEST_PROXY_SECRET}\n")).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain,
        allowed_hosts,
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
                mldsa65_secret_file: None,
                mldsa65_pubkey_file: None,
                hs256_secret_file: None,
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("silo".into()),
                require_registered_jti: false,
                ..TokenAuthConfig::default()
            }),
            proxy: Some(ProxyAuthConfig {
                trusted_proxies: vec!["127.0.0.1".into()],
                trusted_unix_socket: false,
                proxy_secret_file: Some(proxy_secret_path),
                header: "X-Forwarded-Preferred-Username".into(),
                groups_header: "X-Forwarded-Groups".into(),
                admin_group: "servworks_admins".into(),
            }),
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
        i64::try_from(claims.exp).unwrap(),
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

fn generate_ed25519_pubkey(dir: &Path, name: &str, comment: &str) -> String {
    let path = dir.join(name);
    let status = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(&path)
        .status()
        .expect("ssh-keygen available");
    assert!(status.success());
    std::fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_owned()
}

#[tokio::test]
async fn c1_control_body_limit_username_validation_and_per_ip_rate_caps() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, _admin_jwt) = spawn_hardened_server(dir.path(), vec![], None).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // >64 KiB JSON payload on control plane rejected with 413.
    let big_body = format!(r#"{{"username":"{}"}}"#, "a".repeat(70 * 1024));
    let too_big = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .header("content-type", "application/json")
        .body(big_body)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Oversized username (>256) and control chars rejected with 400.
    let long_user = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "u".repeat(257) }))
        .send()
        .await
        .unwrap();
    assert_eq!(long_user.status(), StatusCode::BAD_REQUEST);

    let ctrl_user = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "alice\nbob" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ctrl_user.status(), StatusCode::BAD_REQUEST);

    // Per-IP cap of 16 pending SSH challenges, with rightmost untrusted XFF IP resolution.
    for _ in 0..16 {
        let r = client
            .post(format!("{base}/api/v1/auth/ssh/challenge"))
            .header("X-Forwarded-For", "198.51.100.10, 127.0.0.1")
            .json(&json!({ "username": "alice" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let blocked = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .header("X-Forwarded-For", "198.51.100.10")
        .json(&json!({ "username": "alice" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Different client IP via XFF is NOT affected by the first IP's cap.
    let other_ip = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .header("X-Forwarded-For", "198.51.100.11")
        .json(&json!({ "username": "alice" }))
        .send()
        .await
        .unwrap();
    assert_eq!(other_ip.status(), StatusCode::OK);

    // Per-IP cap of 16 pending cli-login codes.
    let state_param = "valid-cli-state-0123456789";
    for _ in 0..16 {
        let r = client
            .get(format!(
                "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state={state_param}"
            ))
            .header("X-Forwarded-For", "203.0.113.5")
            .header("X-Proxy-Secret", TEST_PROXY_SECRET)
            .header("X-Forwarded-Preferred-Username", "alice")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FOUND);
    }
    let cli_blocked = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state={state_param}"
        ))
        .header("X-Forwarded-For", "203.0.113.5")
        .header("X-Proxy-Secret", TEST_PROXY_SECRET)
        .header("X-Forwarded-Preferred-Username", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(cli_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn c2_duplicate_header_smuggling_and_proxy_canonicalization() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, admin_jwt) = spawn_hardened_server(dir.path(), vec![], None).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Duplicate Authorization headers rejected with 401 on control plane and S3.
    let mut dup_auth = HeaderMap::new();
    dup_auth.append(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {admin_jwt}")).unwrap(),
    );
    dup_auth.append(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {admin_jwt}")).unwrap(),
    );
    let ctrl_dup = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .headers(dup_auth.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ctrl_dup.status(), StatusCode::UNAUTHORIZED);

    let s3_dup = client
        .get(format!("{base}/"))
        .headers(dup_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(s3_dup.status(), StatusCode::UNAUTHORIZED);

    // Duplicate X-Proxy-Secret, username header, and groups header all fail closed with 401.
    for dup_hdr in [
        ("X-Proxy-Secret", TEST_PROXY_SECRET),
        ("X-Forwarded-Preferred-Username", "bob"),
        ("X-Forwarded-Groups", "servworks_admins"),
    ] {
        let mut hdrs = HeaderMap::new();
        hdrs.append(
            "X-Proxy-Secret",
            HeaderValue::from_static(TEST_PROXY_SECRET),
        );
        hdrs.append(
            "X-Forwarded-Preferred-Username",
            HeaderValue::from_static("alice"),
        );
        hdrs.append("X-Forwarded-Groups", HeaderValue::from_static("devs"));
        hdrs.append(dup_hdr.0, HeaderValue::from_static(dup_hdr.1));

        let resp = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .headers(hdrs)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "duplicate {} must fail closed with 401",
            dup_hdr.0
        );
    }

    // IPv4-mapped IPv6 peer matches canonicalized IPv4 trusted net, and empty anchors fail closed.
    let cfg = ProxyAuthConfig {
        trusted_proxies: vec!["::ffff:127.0.0.0/104".into()],
        trusted_unix_socket: false,
        proxy_secret_file: None,
        header: "X-Forwarded-Preferred-Username".into(),
        groups_header: "X-Forwarded-Groups".into(),
        admin_group: "servworks_admins".into(),
    };
    let nets = vec![parse_proxy_net("::ffff:127.0.0.0/104").unwrap()];
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "X-Forwarded-Preferred-Username",
        HeaderValue::from_static("alice"),
    );
    let mapped_peer: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    let ok = extract_proxy_identity(&cfg, &nets, None, Some(mapped_peer), false, &hdrs)
        .unwrap()
        .expect("IPv4-mapped IPv6 peer should match canonical net");
    assert_eq!(ok.sub, "alice");

    // Empty trust anchors defensively fail closed.
    let empty_res =
        extract_proxy_identity(&cfg, &[], None, Some(mapped_peer), false, &hdrs).unwrap();
    assert!(empty_res.is_none());
}

#[test]
fn h6_admin_keygen_writes_atomic_0600_secret_file() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("nested/hs512.secret");
    let status = Command::new(silo_bin())
        .args(["admin", "token", "keygen", "--alg", "hs512", "--out"])
        .arg(&out_path)
        .status()
        .expect("run silo admin token keygen");
    assert!(status.success());
    let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn h1_h2_h5_l1_keys_ssh_cli_login_csrf_and_ttl_caps() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_hardened_server(dir.path(), vec![], None).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let verifier = state.token_verifier.as_ref().unwrap();

    // Mint two tokens for alice: one admin-scoped, one read-only on bucket "b1", plus bob's token.
    let mut ro_access = SiloAccess::default();
    ro_access.buckets.insert(
        "b1".into(),
        BucketPermissions {
            read: true,
            write: false,
            delete: false,
            admin: false,
        },
    );
    let (alice_admin_jwt, _, _) = verifier
        .issue(
            "alice".into(),
            Duration::from_secs(3600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    let (alice_low_jwt, alice_low_claims, _) = verifier
        .issue(
            "alice".into(),
            Duration::from_secs(120),
            false,
            ro_access.clone(),
            None,
        )
        .unwrap();
    let (bob_jwt, _, _) = verifier
        .issue(
            "bob".into(),
            Duration::from_secs(3600),
            false,
            ro_access,
            None,
        )
        .unwrap();

    // Alice registers an admin SSH key (with comment that must be stripped) and an admin S3 key.
    let alice_pub = generate_ed25519_pubkey(dir.path(), "alice_id", "secret-host-comment");
    let ssh_created: Value = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_admin_jwt)
        .json(&json!({ "name": "admin-ssh", "public_key": alice_pub }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_ssh_id = ssh_created["id"].as_str().unwrap().to_owned();

    // Verify comment was stripped in DB.
    let listed_ssh: Value = client
        .get(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !listed_ssh["ssh_keys"][0]["public_key"]
            .as_str()
            .unwrap()
            .contains("secret-host-comment")
    );

    // Duplicate SSH key registration returns 409 Conflict.
    let dup_ssh = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_admin_jwt)
        .json(&json!({ "name": "dup", "public_key": alice_pub }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_ssh.status(), StatusCode::CONFLICT);

    // Oversized SSH public key (>8192) returns 400.
    let huge_ssh = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_admin_jwt)
        .json(&json!({ "name": "huge", "public_key": "a".repeat(9000) }))
        .send()
        .await
        .unwrap();
    assert_eq!(huge_ssh.status(), StatusCode::BAD_REQUEST);

    // Oversized ssh_verify inputs return 400.
    let huge_verify = client
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": "none",
            "public_key": "a".repeat(9000),
            "signature": "sig",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(huge_verify.status(), StatusCode::BAD_REQUEST);

    let s3_created: Value = client
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&alice_admin_jwt)
        .json(&json!({ "name": "admin-s3" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_ak = s3_created["access_key_id"].as_str().unwrap().to_owned();

    // Existence oracle closed: bob gets 404 (not 403) when trying to delete alice's SSH or S3 key.
    let bob_del_ssh = client
        .delete(format!("{base}/api/v1/auth/ssh-keys/{alice_ssh_id}"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_ssh.status(), StatusCode::NOT_FOUND);

    let bob_del_s3 = client
        .delete(format!("{base}/api/v1/keys/{alice_ak}"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_s3.status(), StatusCode::NOT_FOUND);

    // Horizontal privilege escalation closed: alice's low-priv token gets 403 deleting her admin keys.
    let low_del_ssh = client
        .delete(format!("{base}/api/v1/auth/ssh-keys/{alice_ssh_id}"))
        .bearer_auth(&alice_low_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(low_del_ssh.status(), StatusCode::FORBIDDEN);

    let low_del_s3 = client
        .delete(format!("{base}/api/v1/keys/{alice_ak}"))
        .bearer_auth(&alice_low_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(low_del_s3.status(), StatusCode::FORBIDDEN);

    // cli-login CSRF protection & callback validation.
    let state_param = "valid-state-param-0123456789";
    let csrf = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state={state_param}"
        ))
        .header("Sec-Fetch-Site", "cross-site")
        .bearer_auth(&alice_low_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(csrf.status(), StatusCode::FORBIDDEN);

    let port0 = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:0/cb&state={state_param}"
        ))
        .bearer_auth(&alice_low_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(port0.status(), StatusCode::BAD_REQUEST);

    // JWT-authenticated cli-login -> cli-exchange caps minted token exp to parent JWT exp.
    let login_ok = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state={state_param}"
        ))
        .bearer_auth(&alice_low_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(login_ok.status(), StatusCode::FOUND);
    let loc = login_ok
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let code = url::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let exchanged: Value = client
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": state_param }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(exchanged["expires_at"].as_u64().unwrap() <= alice_low_claims.exp);

    // JWT-authenticated s3-credentials caps expires_at to parent JWT exp.
    let sts: Value = client
        .post(format!("{base}/api/v1/auth/s3-credentials"))
        .bearer_auth(&alice_low_jwt)
        .json(&json!({ "ttl_seconds": 3600 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sts["expires_at"].as_u64().unwrap() <= alice_low_claims.exp);

    // Non-admin JWT POST /api/v1/keys binds parent_jti AND caps expires_at to caller exp.
    let child_key: Value = client
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&alice_low_jwt)
        .json(&json!({ "name": "bounded-key" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let child_ak = child_key["access_key_id"].as_str().unwrap();
    assert!(child_key["expires_at"].as_u64().unwrap() <= alice_low_claims.exp);
    let rec = s3_keys::find_by_access_key_id(&state.db, child_ak)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rec.parent_jti.as_deref(),
        Some(alice_low_claims.jti.as_str())
    );

    // ttl_seconds == 0 and overflow rejected with 400 on both /api/v1/keys and s3-credentials.
    for bad_ttl in [0u64, u64::MAX] {
        let k_bad = client
            .post(format!("{base}/api/v1/keys"))
            .bearer_auth(&admin_jwt)
            .json(&json!({ "name": "bad-ttl", "ttl_seconds": bad_ttl }))
            .send()
            .await
            .unwrap();
        assert_eq!(k_bad.status(), StatusCode::BAD_REQUEST);

        let sts_bad = client
            .post(format!("{base}/api/v1/auth/s3-credentials"))
            .bearer_auth(&admin_jwt)
            .json(&json!({ "ttl_seconds": bad_ttl }))
            .send()
            .await
            .unwrap();
        assert_eq!(sts_bad.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn h3_bucket_update_quota_admin_atomic_and_readyz_storage_check() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_hardened_server(dir.path(), vec![], None).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Create a bucket via admin.
    let key: Value = client
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "name": "admin-s3" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let s3 = make_s3_client(
        &base,
        key["access_key_id"].as_str().unwrap(),
        key["secret_access_key"].as_str().unwrap(),
        None,
    );
    s3.create_bucket().bucket("bkt").send().await.unwrap();

    // Non-global bucket-admin cannot modify quota_bytes (403) and partial update does NOT happen.
    let mut bkt_admin_access = SiloAccess::default();
    bkt_admin_access.buckets.insert(
        "bkt".into(),
        BucketPermissions {
            read: true,
            write: true,
            delete: true,
            admin: true,
        },
    );
    let (bkt_admin_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "bkt-admin".into(),
            Duration::from_secs(3600),
            false,
            bkt_admin_access,
            None,
        )
        .unwrap();
    let denied_quota = client
        .patch(format!("{base}/api/v1/buckets/bkt"))
        .bearer_auth(&bkt_admin_jwt)
        .json(&json!({ "public_read": true, "quota_bytes": 1024 }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_quota.status(), StatusCode::FORBIDDEN);
    assert!(!buckets::is_public_read(&state.db, "bkt").await.unwrap());

    // Global admin sending negative quota_bytes gets 400 and public_read is NOT modified.
    let bad_quota = client
        .patch(format!("{base}/api/v1/buckets/bkt"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "public_read": true, "quota_bytes": -5 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_quota.status(), StatusCode::BAD_REQUEST);
    assert!(!buckets::is_public_read(&state.db, "bkt").await.unwrap());

    // readyz returns 200 when storage healthy, 503 when storage root is gone.
    let ready_ok = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(ready_ok.status(), StatusCode::OK);
    std::fs::remove_dir_all(dir.path().join("data")).unwrap();
    let ready_bad = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(ready_bad.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn s3_xss_prefix_list_filtering_quota_sync_split_brain_presign_and_public_read() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state, admin_jwt) = spawn_hardened_server(dir.path(), vec![], None).await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let key: Value = http
        .post(format!("{base}/api/v1/keys"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "name": "admin-s3" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ak = key["access_key_id"].as_str().unwrap().to_owned();
    let sk = key["secret_access_key"].as_str().unwrap().to_owned();
    let s3 = make_s3_client(&base, &ak, &sk, None);

    s3.create_bucket().bucket("sec").send().await.unwrap();

    // 1. S3 XSS C1 headers: HTML/SVG force Content-Disposition: attachment; all get nosniff + CSP.
    s3.put_object()
        .bucket("sec")
        .key("alice/page.html")
        .content_type("text/html; charset=utf-8")
        .body(ByteStream::from_static(b"<script>alert(1)</script>"))
        .send()
        .await
        .unwrap();
    s3.put_object()
        .bucket("sec")
        .key("alice/pic.svg")
        .content_type("image/svg+xml")
        .body(ByteStream::from_static(b"<svg/>"))
        .send()
        .await
        .unwrap();
    s3.put_object()
        .bucket("sec")
        .key("bob/secret.txt")
        .content_type("text/plain")
        .body(ByteStream::from_static(b"top-secret"))
        .send()
        .await
        .unwrap();

    let html_resp = http
        .get(format!("{base}/sec/alice/page.html"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert_eq!(
        html_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        html_resp.headers().get("content-security-policy").unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        html_resp.headers().get("content-disposition").unwrap(),
        "attachment"
    );

    let svg_resp = http
        .get(format!("{base}/sec/alice/pic.svg"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        svg_resp.headers().get("content-disposition").unwrap(),
        "attachment"
    );

    let txt_resp = http
        .get(format!("{base}/sec/bob/secret.txt"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        txt_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert!(txt_resp.headers().get("content-disposition").is_none());

    // 2. Prefix-scoped list filtering (ListObjects, ListObjectsV2, ListObjectVersions, ListMultipartUploads).
    s3.create_multipart_upload()
        .bucket("sec")
        .key("alice/mp.bin")
        .send()
        .await
        .unwrap();
    s3.create_multipart_upload()
        .bucket("sec")
        .key("bob/mp.bin")
        .send()
        .await
        .unwrap();

    let mut alice_access = SiloAccess::default();
    alice_access.prefixes.insert(
        "sec/alice/*".into(),
        PrefixPermissions {
            read: true,
            write: false,
            delete: false,
        },
    );
    let (alice_jwt, _, _) = state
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
    let alice_sts: Value = http
        .post(format!("{base}/api/v1/auth/s3-credentials"))
        .bearer_auth(&alice_jwt)
        .json(&json!({ "ttl_seconds": 600 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_s3 = make_s3_client(
        &base,
        alice_sts["access_key_id"].as_str().unwrap(),
        alice_sts["secret_access_key"].as_str().unwrap(),
        Some(alice_sts["session_token"].as_str().unwrap().to_owned()),
    );

    let v2 = alice_s3
        .list_objects_v2()
        .bucket("sec")
        .send()
        .await
        .unwrap();
    let v2_keys: Vec<_> = v2.contents().iter().filter_map(|o| o.key()).collect();
    assert_eq!(v2_keys, vec!["alice/page.html", "alice/pic.svg"]);
    assert_eq!(v2.key_count(), Some(2));

    #[allow(deprecated)]
    let v1 = alice_s3.list_objects().bucket("sec").send().await.unwrap();
    let v1_keys: Vec<_> = v1.contents().iter().filter_map(|o| o.key()).collect();
    assert_eq!(v1_keys, vec!["alice/page.html", "alice/pic.svg"]);

    let vers = alice_s3
        .list_object_versions()
        .bucket("sec")
        .send()
        .await
        .unwrap();
    let ver_keys: Vec<_> = vers.versions().iter().filter_map(|v| v.key()).collect();
    assert!(!ver_keys.iter().any(|k| k.starts_with("bob/")));

    let mpus = alice_s3
        .list_multipart_uploads()
        .bucket("sec")
        .send()
        .await
        .unwrap();
    let mpu_keys: Vec<_> = mpus.uploads().iter().filter_map(|u| u.key()).collect();
    assert_eq!(mpu_keys, vec!["alice/mp.bin"]);

    // 3. Bearer + SigV4 split-brain rejected with 400; encoded X-Amz-Expires > max rejected with 403.
    let split_brain = http
        .get(format!(
            "{base}/sec/alice/page.html?X-Amz-Signature=deadbeef"
        ))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(split_brain.status(), StatusCode::BAD_REQUEST);

    let long_presign = presign_sigv4(
        &url::Url::parse(&base).unwrap(),
        "GET",
        "sec",
        "alice/page.html",
        &ak,
        &sk,
        None,
        "us-east-1",
        3600,
    )
    .unwrap();
    let long_resp = http.get(&long_presign).send().await.unwrap();
    assert_eq!(long_resp.status(), StatusCode::FORBIDDEN);
    let encoded_presign = long_presign.replace("X-Amz-Expires=", "%58-Amz-Expires=");
    let encoded_resp = http.get(&encoded_presign).send().await.unwrap();
    assert!(
        encoded_resp.status() == StatusCode::FORBIDDEN
            || encoded_resp.status() == StatusCode::BAD_REQUEST
    );

    // 4. Authenticated user with zero grants can read public_read bucket (S3 L5).
    let (nobody_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "nobody".into(),
            Duration::from_secs(3600),
            false,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    let before_pub = http
        .get(format!("{base}/sec/bob/secret.txt"))
        .bearer_auth(&nobody_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(before_pub.status(), StatusCode::FORBIDDEN);

    let make_pub = http
        .patch(format!("{base}/api/v1/buckets/sec"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "public_read": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(make_pub.status(), StatusCode::OK);

    let after_pub = http
        .get(format!("{base}/sec/bob/secret.txt"))
        .bearer_auth(&nobody_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(after_pub.status(), StatusCode::OK);

    // 5. Recreated bucket resets stale public_read metadata (S3 H7).
    s3.create_bucket().bucket("ephem").send().await.unwrap();
    buckets::set_public_read(&state.db, "ephem", true)
        .await
        .unwrap();
    s3.delete_bucket().bucket("ephem").send().await.unwrap();
    // Simulate stale row left behind before re-creation.
    buckets::upsert(&state.db, "ephem", "old-owner")
        .await
        .unwrap();
    buckets::set_public_read(&state.db, "ephem", true)
        .await
        .unwrap();
    s3.create_bucket().bucket("ephem").send().await.unwrap();
    assert!(!buckets::is_public_read(&state.db, "ephem").await.unwrap());

    // 6. Quota enforced on UploadPart and concurrent PutObjects (S3 H1).
    s3.create_bucket().bucket("qbucket").send().await.unwrap();
    let set_q = http
        .patch(format!("{base}/api/v1/buckets/qbucket"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "quota_bytes": 100 }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_q.status(), StatusCode::OK);

    let mp = s3
        .create_multipart_upload()
        .bucket("qbucket")
        .key("part-test.bin")
        .send()
        .await
        .unwrap();
    let up_err = s3
        .upload_part()
        .bucket("qbucket")
        .key("part-test.bin")
        .upload_id(mp.upload_id().unwrap())
        .part_number(1)
        .body(ByteStream::from(vec![0xAAu8; 150]))
        .send()
        .await;
    assert!(up_err.is_err());

    // Concurrent 60-byte puts against a 100-byte quota: only one can fit!
    let mut handles = Vec::new();
    for i in 0..4 {
        let s3_clone = s3.clone();
        handles.push(tokio::spawn(async move {
            s3_clone
                .put_object()
                .bucket("qbucket")
                .key(format!("c-{i}.bin"))
                .body(ByteStream::from(vec![0x42u8; 60]))
                .send()
                .await
                .is_ok()
        }));
    }
    let mut succeeded = 0usize;
    for h in handles {
        if h.await.unwrap() {
            succeeded += 1;
        }
    }
    assert_eq!(succeeded, 1);
}

#[tokio::test]
async fn db_revoke_transaction_and_prune_expired_non_revoked() {
    let db = silo::server::db::DbPool::connect("sqlite::memory:")
        .await
        .unwrap();
    let now = i64::try_from(unix_now()).unwrap();
    tokens::insert(&db, "expired-active", "n", "alice", "HS512", now - 10)
        .await
        .unwrap();
    tokens::insert(&db, "expired-revoked", "n", "alice", "HS512", now - 10)
        .await
        .unwrap();
    tokens::revoke(&db, "expired-revoked").await.unwrap();
    tokens::insert(&db, "live-active", "n", "alice", "HS512", now + 3600)
        .await
        .unwrap();

    let pruned = tokens::prune_expired_non_revoked(&db).await.unwrap();
    assert_eq!(pruned, 1);
    assert_eq!(
        tokens::check_jti(&db, "expired-active").await.unwrap(),
        tokens::JtiStatus::NotFound
    );
    assert_eq!(
        tokens::check_jti(&db, "expired-revoked").await.unwrap(),
        tokens::JtiStatus::Revoked
    );
    assert_eq!(
        tokens::check_jti(&db, "live-active").await.unwrap(),
        tokens::JtiStatus::Active
    );
}

#[tokio::test]
async fn allowed_hosts_middleware_blocks_unlisted_and_allows_s3_domain() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, _admin_jwt) = spawn_hardened_server(
        dir.path(),
        vec!["silo.internal".into()],
        Some("s3.internal".into()),
    )
    .await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let allowed = client
        .get(format!("{base}/healthz"))
        .header("Host", "silo.internal")
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);

    let vhost = client
        .get(format!("{base}/healthz"))
        .header("Host", "assets.s3.internal:9000")
        .send()
        .await
        .unwrap();
    assert_eq!(vhost.status(), StatusCode::OK);

    let denied = client
        .get(format!("{base}/healthz"))
        .header("Host", "evil.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}
