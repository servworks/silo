use std::{net::SocketAddr, path::Path, process::Command, time::Duration};

use reqwest::StatusCode;
use serde_json::{Value, json};
use silo::server::{
    AppState,
    config::{
        AuthConfig, Config, DatabaseConfig, ProxyAuthConfig, S3AuthConfig, StorageConfig,
        TokenAuthConfig,
    },
    crypto::generate_kek_b64,
    serve::build_unified_router,
    token::{BucketPermissions, SiloAccess, generate_hs512_key_b64},
};
use tokio::net::TcpListener;

async fn spawn_auth_server(dir: &Path) -> (SocketAddr, AppState) {
    let hs512_path = dir.join("hs512.key");
    let proxy_secret_path = dir.join("proxy.secret");
    let kek_path = dir.join("kek");
    std::fs::write(&hs512_path, generate_hs512_key_b64()).unwrap();
    std::fs::write(
        &proxy_secret_path,
        "top-secret-proxy-value-0123456789abcdef\n",
    )
    .unwrap();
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
                presign_max_ttl: Duration::from_secs(7 * 86400),
            }),
        },
    };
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
async fn proxy_auth_no_fallthrough_and_web_login_exchange() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state) = spawn_auth_server(dir.path()).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    // Valid proxy headers + secret authenticate as admin.
    let ok = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("X-Proxy-Secret", "top-secret-proxy-value-0123456789abcdef")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "devs, servworks_admins")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let who: Value = ok.json().await.unwrap();
    assert_eq!(who["sub"], "alice");
    assert_eq!(who["admin"], true);
    assert_eq!(who["auth_method"], "proxy");

    // Wrong proxy secret rejected with 401.
    let bad_secret = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("X-Proxy-Secret", "wrong")
        .header("X-Forwarded-Preferred-Username", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_secret.status(), StatusCode::UNAUTHORIZED);

    // Invalid Authorization header NEVER falls through to valid proxy headers.
    let no_fallthrough = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("Authorization", "Bearer invalid.jwt.token")
        .header("X-Proxy-Secret", "top-secret-proxy-value-0123456789abcdef")
        .header("X-Forwarded-Preferred-Username", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(no_fallthrough.status(), StatusCode::UNAUTHORIZED);

    // Open-redirect callback on cli-login rejected with 400.
    let open_redirect = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=https://evil.example/cb&state=abcdefghijklmnop"
        ))
        .header("X-Proxy-Secret", "top-secret-proxy-value-0123456789abcdef")
        .header("X-Forwarded-Preferred-Username", "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(open_redirect.status(), StatusCode::BAD_REQUEST);

    // Valid loopback cli-login -> 302 -> cli-exchange -> PQ JWS works -> replay fails.
    let state_param = "valid-state-0123456789";
    let login_resp = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state={state_param}"
        ))
        .header("X-Proxy-Secret", "top-secret-proxy-value-0123456789abcdef")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "servworks_admins")
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::FOUND);
    let loc = login_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed = url::Url::parse(loc).unwrap();
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let ex = client
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": state_param }))
        .send()
        .await
        .unwrap();
    assert_eq!(ex.status(), StatusCode::OK);
    let ex_body: Value = ex.json().await.unwrap();
    let minted_token = ex_body["token"].as_str().unwrap().to_owned();
    assert_eq!(ex_body["alg"], "HS512");
    assert_eq!(ex_body["sub"], "alice");

    // Replaying the consumed code returns 401.
    let replay = client
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": state_param }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // Minted token works on /api/v1/auth/whoami.
    let who2 = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&minted_token)
        .send()
        .await
        .unwrap();
    assert_eq!(who2.status(), StatusCode::OK);
    let who2_body: Value = who2.json().await.unwrap();
    assert_eq!(who2_body["sub"], "alice");
    assert_eq!(who2_body["admin"], true);
}

#[tokio::test]
async fn ssh_key_registration_challenge_verify_and_permission_cap() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state) = spawn_auth_server(dir.path()).await;
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // Mint a restricted user token (read-only on prod-*).
    let mut access = SiloAccess::default();
    access.buckets.insert(
        "prod-*".into(),
        BucketPermissions {
            read: true,
            write: false,
            delete: false,
            admin: false,
        },
    );
    let (bob_tok, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue("bob".into(), Duration::from_secs(3600), false, access, None)
        .unwrap();

    // Generate a real Ed25519 SSH keypair via ssh-keygen.
    let key_path = dir.path().join("id_ed25519");
    let keygen_status = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .expect("ssh-keygen available in devShell");
    assert!(keygen_status.success());
    let pub_key = std::fs::read_to_string(dir.path().join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_owned();

    // Trying to escalate to write permission on an SSH key must fail with 403.
    let escalate = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&bob_tok)
        .json(&json!({
            "name": "evil",
            "public_key": pub_key,
            "access": { "buckets": { "prod-*": { "read": true, "write": true } } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(escalate.status(), StatusCode::FORBIDDEN);

    // Register SSH key capped to caller's own scope.
    let reg = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&bob_tok)
        .json(&json!({ "name": "laptop", "public_key": pub_key }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_body: Value = reg.json().await.unwrap();
    let key_id = reg_body["id"].as_str().unwrap().to_owned();
    assert_eq!(reg_body["subject"], "bob");

    // Request SSH challenge.
    let chal: Value = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chal["namespace"], "servworks-login:silo");
    let challenge = chal["challenge"].as_str().unwrap();
    let challenge_id = chal["challenge_id"].as_str().unwrap();

    // Sign challenge with ssh-keygen -Y sign.
    let msg_path = dir.path().join("msg.txt");
    std::fs::write(&msg_path, challenge.as_bytes()).unwrap();
    let sign = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", "servworks-login:silo"])
        .arg(&msg_path)
        .status()
        .unwrap();
    assert!(sign.success());
    let sig = std::fs::read_to_string(dir.path().join("msg.txt.sig")).unwrap();

    // Verify SSH signature and receive PQ JWS.
    let verify = client
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": challenge_id,
            "public_key": pub_key,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify.status(), StatusCode::OK);
    let v_body: Value = verify.json().await.unwrap();
    let ssh_jwt = v_body["token"].as_str().unwrap();
    assert_eq!(v_body["sub"], "bob");

    let who = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(ssh_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(who.status(), StatusCode::OK);

    // Delete SSH key.
    let del = client
        .delete(format!("{base}/api/v1/auth/ssh-keys/{key_id}"))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
}
