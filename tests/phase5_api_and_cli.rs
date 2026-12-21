use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use reqwest::StatusCode;
use serde_json::{Value, json};
use silo::server::{
    AppState,
    config::{AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig},
    crypto::generate_kek_b64,
    db::tokens,
    serve::build_unified_router,
    token::{BucketPermissions, SiloAccess, generate_hs512_key_b64},
};
use tokio::net::TcpListener;

fn silo_bin() -> &'static str {
    env!("CARGO_BIN_EXE_silo")
}

async fn spawn_server(dir: &Path) -> (SocketAddr, AppState, String, String, String) {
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
        storage: StorageConfig::Ecstore {
            volumes: (1..=4)
                .map(|i| dir.path_vol(i).display().to_string())
                .collect(),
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
    let state = AppState::initialize(cfg).await.unwrap();
    let verifier = state.token_verifier.as_ref().unwrap();

    let (admin_jwt, admin_claims, alg) = verifier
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
        &admin_claims.jti,
        "admin-root",
        "admin",
        alg.as_str(),
        admin_claims.exp as i64,
    )
    .await
    .unwrap();

    let mut bob_access = SiloAccess::default();
    bob_access.buckets.insert(
        "team-*".into(),
        BucketPermissions {
            read: true,
            write: false,
            delete: false,
            admin: false,
        },
    );
    let (bob_jwt, bob_claims, bob_alg) = verifier
        .issue(
            "bob".into(),
            Duration::from_secs(3600),
            false,
            bob_access,
            None,
        )
        .unwrap();
    tokens::insert(
        &state.db,
        &bob_claims.jti,
        "bob-session",
        "bob",
        bob_alg.as_str(),
        bob_claims.exp as i64,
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
    (addr, state, admin_jwt, bob_jwt, bob_claims.jti)
}

trait PathVolExt {
    fn path_vol(&self, i: usize) -> std::path::PathBuf;
}

impl PathVolExt for Path {
    fn path_vol(&self, i: usize) -> std::path::PathBuf {
        self.join(format!("vol{i}"))
    }
}

#[tokio::test]
async fn tokens_crud_rotate_and_rbac_gating() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, admin_jwt, bob_jwt, bob_jti) = spawn_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Non-admin cannot create tokens via POST /api/v1/tokens.
    let denied = client
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&bob_jwt)
        .json(&json!({ "sub": "bob", "name": "nope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // Admin creates a scoped token for alice.
    let created_resp = client
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "sub": "alice",
            "name": "ci-deploy",
            "ttl_seconds": 1800,
            "access": { "buckets": { "releases": { "read": true, "write": true } } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::CREATED);
    let created: Value = created_resp.json().await.unwrap();
    let alice_tok = created["token"].as_str().unwrap().to_owned();
    let alice_jti = created["jti"].as_str().unwrap().to_owned();

    // GET /api/v1/tokens/{jti} works for admin and alice, 403 for bob.
    let show_admin = client
        .get(format!("{base}/api/v1/tokens/{alice_jti}"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(show_admin.status(), StatusCode::OK);
    let show_bob = client
        .get(format!("{base}/api/v1/tokens/{alice_jti}"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(show_bob.status(), StatusCode::FORBIDDEN);

    // GET /api/v1/tokens returns all for admin, only own for bob.
    let list_bob: Value = client
        .get(format!("{base}/api/v1/tokens"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_rows = list_bob["tokens"].as_array().unwrap();
    assert!(bob_rows.iter().all(|r| r["subject"] == "bob"));

    // Rotate alice's token: old token immediately revoked, new token works.
    let rot_resp = client
        .post(format!("{base}/api/v1/tokens/{alice_jti}/rotate"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "ttl_seconds": 3600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot: Value = rot_resp.json().await.unwrap();
    let new_tok = rot["token"].as_str().unwrap().to_owned();
    let new_jti = rot["jti"].as_str().unwrap().to_owned();
    assert_ne!(new_jti, alice_jti);
    assert_eq!(rot["rotated_from"], alice_jti);

    let old_who = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(old_who.status(), StatusCode::UNAUTHORIZED);

    let new_who = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&new_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(new_who.status(), StatusCode::OK);
    let new_who_val: Value = new_who.json().await.unwrap();
    assert_eq!(new_who_val["sub"], "alice");
    assert_eq!(new_who_val["jti"], new_jti);
    assert_eq!(new_who_val["service"], "silo");

    // Rotating an already-revoked token returns 409 Conflict.
    let rot_again = client
        .post(format!("{base}/api/v1/tokens/{alice_jti}/rotate"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_again.status(), StatusCode::CONFLICT);

    // Bob cannot revoke alice's token, but can revoke his own active token.
    let bob_del_alice = client
        .delete(format!("{base}/api/v1/tokens/{new_jti}"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_alice.status(), StatusCode::FORBIDDEN);

    let bob_del_self = client
        .delete(format!("{base}/api/v1/tokens/{bob_jti}"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_self.status(), StatusCode::NO_CONTENT);

    let bob_after = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_after.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_heal_topology_and_schema_endpoints() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, admin_jwt, bob_jwt, _) = spawn_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Non-admin rejected on admin heal & topology.
    assert_eq!(
        client
            .post(format!("{base}/api/v1/admin/heal"))
            .bearer_auth(&bob_jwt)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/admin/topology"))
            .bearer_auth(&bob_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Admin succeeds on heal and topology.
    let heal: Value = client
        .post(format!("{base}/api/v1/admin/heal"))
        .bearer_auth(&admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(heal["backend"], "ecstore");
    assert_eq!(heal["objects_failed"], 0);

    let topo: Value = client
        .get(format!("{base}/api/v1/admin/topology"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(topo["backend"], "ecstore");
    assert_eq!(topo["total_drives"], 4);
    assert_eq!(topo["online_drives"], 4);

    // OpenAPI 3.1 schema is publicly readable and lists core endpoints.
    let schema: Value = client
        .get(format!("{base}/api/v1/schema"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(schema["openapi"], "3.1.0");
    assert!(schema["paths"]["/api/v1/tokens"].is_object());
    assert!(schema["paths"]["/api/v1/admin/heal"].is_object());
    assert!(schema["paths"]["/api/v1/admin/topology"].is_object());
    assert!(schema["paths"]["/api/v1/schema"].is_object());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_parent_jti_cascade_and_scoping_subset_checks() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, _admin_jwt, bob_jwt, bob_jti) = spawn_server(dir.path()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let key_path = dir.path().join("bob_id");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let pub_path = dir.path().join("bob_id.pub");
    let pub_key = std::fs::read_to_string(&pub_path)
        .unwrap()
        .trim()
        .to_owned();

    // Non-admin CLI trying to escalate with --admin on ssh-key add or creds gets exit code 4 (Forbidden).
    let esc_ssh = Command::new(silo_bin())
        .args([
            "--url",
            &base,
            "--token",
            &bob_jwt,
            "auth",
            "ssh-key",
            "add",
            "esc",
            pub_path.to_str().unwrap(),
            "--admin",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(esc_ssh.status.code(), Some(4));

    let esc_creds = Command::new(silo_bin())
        .args([
            "--url", &base, "--token", &bob_jwt, "auth", "creds", "--bucket", "team-a", "--write",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(esc_creds.status.code(), Some(4));

    // Valid subset scoping on creds succeeds with --json.
    let ok_creds = Command::new(silo_bin())
        .args([
            "--json",
            "--url",
            &base,
            "--token",
            &bob_jwt,
            "auth",
            "creds",
            "--bucket",
            "team-alpha",
            "--read",
        ])
        .output()
        .unwrap();
    assert!(ok_creds.status.success());
    let creds_val: Value = serde_json::from_slice(&ok_creds.stdout).unwrap();
    assert!(
        creds_val["access_key_id"]
            .as_str()
            .unwrap()
            .starts_with("SILT")
    );

    // Valid subset scoping on ssh-key add succeeds.
    let ok_ssh = Command::new(silo_bin())
        .args([
            "--json",
            "--url",
            &base,
            "--token",
            &bob_jwt,
            "auth",
            "ssh-key",
            "add",
            "scoped-laptop",
            pub_path.to_str().unwrap(),
            "--bucket",
            "team-alpha",
            "--read",
        ])
        .output()
        .unwrap();
    assert!(ok_ssh.status.success());

    // Revoking bob's parent_jti cascades and blocks ssh_verify!
    let rev = client
        .delete(format!("{base}/api/v1/tokens/{bob_jti}"))
        .bearer_auth(&bob_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::NO_CONTENT);

    let chal: Value = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_path = dir.path().join("msg.txt");
    std::fs::write(&msg_path, chal["challenge"].as_str().unwrap().as_bytes()).unwrap();
    assert!(
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "servworks-login:silo"])
            .arg(&msg_path)
            .status()
            .unwrap()
            .success()
    );
    let sig = std::fs::read_to_string(dir.path().join("msg.txt.sig")).unwrap();
    let ver = client
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": chal["challenge_id"],
            "public_key": pub_key,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ver.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn admin_token_keygen_mldsa65_appends_pub_without_clobbering_and_supports_json() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("silo.mldsa65.key");
    let expected_pub = dir.path().join("silo.mldsa65.key.pub");

    let output = Command::new(silo_bin())
        .args([
            "--json", "admin", "token", "keygen", "--alg", "mldsa65", "--out",
        ])
        .arg(&out_path)
        .output()
        .expect("run admin token keygen");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let val: Value = serde_json::from_slice(&output.stdout).expect("valid json output");
    assert_eq!(val["alg"], "ML-DSA-65");
    assert_eq!(val["path"], out_path.display().to_string());
    assert_eq!(val["public_key_path"], expected_pub.display().to_string());

    assert!(out_path.exists());
    assert!(expected_pub.exists());
    assert!(!dir.path().join("silo.mldsa65.pub").exists());
    let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_auth_token_lifecycle_status_profile_and_logout_revoke() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _state, admin_jwt, _, _) = spawn_server(dir.path()).await;
    let base = format!("http://{addr}");

    let cfg_dir = dir.path().join("xdg_config");
    let state_dir = dir.path().join("xdg_state");
    let runtime_dir = dir.path().join("xdg_runtime");

    let run = |args: &[&str]| -> String {
        let out = Command::new(silo_bin())
            .env("XDG_CONFIG_HOME", &cfg_dir)
            .env("XDG_STATE_HOME", &state_dir)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .args(args)
            .output()
            .expect("run silo");
        assert!(
            out.status.success(),
            "silo {:?} failed ({:?})\nstdout: {}\nstderr: {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // Login stores profile in XDG_CONFIG_HOME (no token) and token in XDG_STATE_HOME/oath/tokens.toml.
    let login_json: Value = serde_json::from_str(&run(&[
        "--json",
        "auth",
        "login",
        "dev",
        &base,
        &admin_jwt,
        "--set-default",
    ]))
    .unwrap();
    assert_eq!(login_json["profile"], "dev");
    assert_eq!(login_json["authenticated"], true);

    let cfg_file = cfg_dir.join("silo/config.toml");
    let cfg_contents = std::fs::read_to_string(&cfg_file).unwrap();
    assert!(!cfg_contents.contains(&admin_jwt));
    let tokens_file = state_dir.join("oath/tokens.toml");
    assert!(tokens_file.exists());
    assert_eq!(
        std::fs::metadata(&tokens_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // auth status & profile ls/show with --json.
    let status: Value = serde_json::from_str(&run(&["--json", "auth", "status"])).unwrap();
    assert_eq!(status["authenticated"], true);
    assert_eq!(status["reachable"], true);
    let profiles: Value = serde_json::from_str(&run(&["--json", "auth", "profile", "ls"])).unwrap();
    assert_eq!(profiles.as_array().unwrap().len(), 1);

    // auth token create -> ls -> show -> rotate -> revoke.
    let created: Value = serde_json::from_str(&run(&[
        "--json", "auth", "token", "create", "--sub", "ci-bot", "--name", "nightly", "--bucket",
        "builds", "--read", "--write", "--ttl", "1h",
    ]))
    .unwrap();
    let jti = created["jti"].as_str().unwrap().to_owned();
    assert_eq!(created["sub"], "ci-bot");

    let list_table = run(&["auth", "token", "ls"]);
    assert!(list_table.contains("JTI"));
    assert!(list_table.contains(&jti));

    let shown: Value =
        serde_json::from_str(&run(&["--json", "auth", "token", "show", &jti])).unwrap();
    assert_eq!(shown["jti"], jti);
    assert_eq!(shown["subject"], "ci-bot");

    let rotated: Value =
        serde_json::from_str(&run(&["--json", "auth", "token", "rotate", &jti])).unwrap();
    let rotated_jti = rotated["jti"].as_str().unwrap().to_owned();
    assert_ne!(rotated_jti, jti);

    let revoked: Value =
        serde_json::from_str(&run(&["--json", "auth", "token", "revoke", &rotated_jti])).unwrap();
    assert_eq!(revoked["revoked"], rotated_jti);

    // auth logout --revoke removes local token and revokes active JTI on server.
    let logout: Value =
        serde_json::from_str(&run(&["--json", "auth", "logout", "--revoke"])).unwrap();
    assert_eq!(logout["token_removed"], true);
    assert_eq!(logout["revoked"], true);
}
