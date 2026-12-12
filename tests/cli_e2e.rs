use std::{
    io::Write,
    net::SocketAddr,
    process::{Command, Stdio},
    time::Duration,
};

use serde_json::Value;
use silo::server::{
    AppState,
    config::{AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig},
    crypto::generate_kek_b64,
    db::tokens,
    serve::build_unified_router,
    token::{SiloAccess, generate_hs512_key_b64},
};
use tokio::net::TcpListener;

fn silo_bin() -> &'static str {
    env!("CARGO_BIN_EXE_silo")
}

fn run_silo(cfg_path: &std::path::Path, args: &[&str], stdin_data: Option<&str>) -> String {
    let mut cmd = Command::new(silo_bin());
    cmd.env("SILO_CONFIG", cfg_path)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn silo binary");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().expect("wait silo");
    assert!(
        out.status.success(),
        "silo {:?} failed ({:?})\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_end_to_end_auth_keys_and_object_ops() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let hs512_path = dir.path().join("hs512.key");
    let kek_path = dir.path().join("kek");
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
            url: format!("sqlite://{}?mode=rwc", dir.path().join("silo.db").display()),
        },
        storage: StorageConfig::Ecstore {
            volumes: (1..=4)
                .map(|i| dir.path().join(format!("d{i}")).display().to_string())
                .collect(),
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
            "cli-admin".into(),
            Duration::from_secs(3600),
            true,
            SiloAccess::default(),
            None,
        )
        .unwrap();
    tokens::insert(
        &state.db,
        &claims.jti,
        "cli-admin",
        "cli-admin",
        alg.as_str(),
        claims.exp as i64,
    )
    .await
    .unwrap();

    let app = build_unified_router(state);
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
    let cli_cfg = dir.path().join("client/config.toml");

    // 1. Login via stdin token, switch profile, and verify whoami.
    run_silo(
        &cli_cfg,
        &["login", "local", &base, "-", "--set-default"],
        Some(&format!("{admin_jwt}\n")),
    );
    run_silo(&cli_cfg, &["use", "local"], None);
    let whoami_out = run_silo(&cli_cfg, &["whoami"], None);
    let whoami: Value = serde_json::from_str(&whoami_out).unwrap();
    assert_eq!(whoami["sub"], "cli-admin");
    assert_eq!(whoami["admin"], true);

    // 2. Register an SSH key, verify `login --ssh`, list & revoke SSH key.
    let ssh_key_path = dir.path().join("id_ed25519");
    let status = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&ssh_key_path)
        .status()
        .expect("ssh-keygen");
    assert!(status.success());
    let pub_path = dir.path().join("id_ed25519.pub");
    let add_out = run_silo(
        &cli_cfg,
        &["ssh-key", "add", "laptop", pub_path.to_str().unwrap()],
        None,
    );
    let added: Value = serde_json::from_str(&add_out).unwrap();
    let ssh_id = added["id"].as_str().unwrap().to_owned();
    let list_ssh = run_silo(&cli_cfg, &["ssh-key", "list"], None);
    assert!(list_ssh.contains(&ssh_id));

    run_silo(
        &cli_cfg,
        &[
            "login",
            "ssh-prof",
            &base,
            "--ssh",
            "--identity",
            ssh_key_path.to_str().unwrap(),
        ],
        None,
    );
    let ssh_who: Value = serde_json::from_str(&run_silo(
        &cli_cfg,
        &["--server", "ssh-prof", "whoami"],
        None,
    ))
    .unwrap();
    assert_eq!(ssh_who["sub"], "cli-admin");
    run_silo(&cli_cfg, &["ssh-key", "revoke", &ssh_id], None);

    // 3. Long-lived S3 key lifecycle + ephemeral STS creds.
    let key_json: Value = serde_json::from_str(&run_silo(
        &cli_cfg,
        &["key", "create", "ci-key", "--bucket", "cli-test:r,w,d,a"],
        None,
    ))
    .unwrap();
    let ak = key_json["access_key_id"].as_str().unwrap().to_owned();
    assert!(run_silo(&cli_cfg, &["key", "list"], None).contains(&ak));
    let creds_json: Value = serde_json::from_str(&run_silo(
        &cli_cfg,
        &["creds", "--ttl", "10m", "--format", "json"],
        None,
    ))
    .unwrap();
    assert!(
        creds_json["access_key_id"]
            .as_str()
            .unwrap()
            .starts_with("SILT")
    );

    // 4. Bucket + Object CLI ops: mb, ls, cp (up & down), stat, presign, bucket, rm, rb.
    run_silo(&cli_cfg, &["mb", "cli-test"], None);
    assert!(run_silo(&cli_cfg, &["ls"], None).contains("s3://cli-test"));

    let upload_src = dir.path().join("upload.bin");
    let download_dst = dir.path().join("download.bin");
    let payload: Vec<u8> = (0..(1500 * 1024 + 7)).map(|i| (i % 239) as u8).collect();
    std::fs::write(&upload_src, &payload).unwrap();

    run_silo(
        &cli_cfg,
        &[
            "cp",
            upload_src.to_str().unwrap(),
            "s3://cli-test/dir/blob.bin",
        ],
        None,
    );
    assert!(
        run_silo(&cli_cfg, &["ls", "s3://cli-test/dir/"], None)
            .contains("s3://cli-test/dir/blob.bin")
    );
    let stat_out = run_silo(&cli_cfg, &["stat", "s3://cli-test/dir/blob.bin"], None);
    let stat_val: Value = serde_json::from_str(&stat_out).unwrap();
    assert_eq!(stat_val["content_length"], payload.len().to_string());

    run_silo(
        &cli_cfg,
        &[
            "cp",
            "s3://cli-test/dir/blob.bin",
            download_dst.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(std::fs::read(&download_dst).unwrap(), payload);

    // Presigned URL generated by `silo presign` works over plain HTTP GET.
    let presigned = run_silo(
        &cli_cfg,
        &["presign", "s3://cli-test/dir/blob.bin", "--ttl", "5m"],
        None,
    )
    .trim()
    .to_owned();
    let fetched = reqwest::get(&presigned).await.unwrap();
    assert_eq!(fetched.status(), reqwest::StatusCode::OK);
    assert_eq!(fetched.bytes().await.unwrap().as_ref(), payload.as_slice());

    // Bucket policy & quota subcommands.
    run_silo(
        &cli_cfg,
        &["bucket", "set-public", "cli-test", "true"],
        None,
    );
    run_silo(&cli_cfg, &["bucket", "quota", "cli-test", "10485760"], None);
    let binfo: Value =
        serde_json::from_str(&run_silo(&cli_cfg, &["bucket", "info", "cli-test"], None)).unwrap();
    assert_eq!(binfo["public_read"], true);
    assert_eq!(binfo["quota_bytes"], 10_485_760);
    assert_eq!(binfo["used_bytes"].as_u64(), Some(payload.len() as u64));
    run_silo(&cli_cfg, &["bucket", "quota", "cli-test", "none"], None);
    let binfo2: Value =
        serde_json::from_str(&run_silo(&cli_cfg, &["bucket", "info", "cli-test"], None)).unwrap();
    assert!(binfo2["quota_bytes"].is_null());

    // Cleanup via CLI rm + rb + key revoke.
    run_silo(&cli_cfg, &["rm", "s3://cli-test/dir/blob.bin"], None);
    run_silo(&cli_cfg, &["rb", "cli-test"], None);
    run_silo(&cli_cfg, &["key", "revoke", &ak], None);
}
