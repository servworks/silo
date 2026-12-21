use std::{
    io::Write,
    net::SocketAddr,
    path::Path,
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

struct CliEnv {
    cfg_dir: std::path::PathBuf,
    state_dir: std::path::PathBuf,
    runtime_dir: std::path::PathBuf,
    cfg_path: std::path::PathBuf,
}

impl CliEnv {
    fn new(root: &Path) -> Self {
        let cfg_dir = root.join("xdg_config");
        let state_dir = root.join("xdg_state");
        let runtime_dir = root.join("xdg_runtime");
        let cfg_path = cfg_dir.join("silo/config.toml");
        Self {
            cfg_dir,
            state_dir,
            runtime_dir,
            cfg_path,
        }
    }

    fn run(&self, args: &[&str], stdin_data: Option<&str>) -> String {
        let mut cmd = Command::new(silo_bin());
        cmd.env("XDG_CONFIG_HOME", &self.cfg_dir)
            .env("XDG_STATE_HOME", &self.state_dir)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("SILO_CONFIG", &self.cfg_path)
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
    let cli = CliEnv::new(dir.path());

    // 1. Login via stdin token, switch profile, verify whoami, and verify zero secrets in XDG_CONFIG_HOME.
    cli.run(
        &["auth", "login", "local", &base, "-", "--set-default"],
        Some(&format!("{admin_jwt}\n")),
    );
    let cfg_raw = std::fs::read_to_string(&cli.cfg_path).unwrap();
    assert!(
        !cfg_raw.contains(&admin_jwt),
        "config.toml must never contain bearer tokens"
    );
    assert!(cli.state_dir.join("oath/tokens.toml").exists());

    cli.run(&["auth", "profile", "use", "local"], None);
    let whoami_out = cli.run(&["--json", "auth", "whoami"], None);
    let whoami: Value = serde_json::from_str(&whoami_out).unwrap();
    assert_eq!(whoami["sub"], "cli-admin");
    assert_eq!(whoami["admin"], true);
    assert_eq!(whoami["jti"], claims.jti);
    assert_eq!(whoami["exp"], claims.exp);
    assert_eq!(whoami["service"], "silo");
    assert!(whoami["groups"].is_array());

    // Hidden top-level whoami shortcut also works.
    let whoami_short: Value = serde_json::from_str(&cli.run(&["--json", "whoami"], None)).unwrap();
    assert_eq!(whoami_short["sub"], "cli-admin");

    // 2. Register an SSH key, verify `auth login --ssh`, list & revoke SSH key.
    let ssh_key_path = dir.path().join("id_ed25519");
    let status = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&ssh_key_path)
        .status()
        .expect("ssh-keygen");
    assert!(status.success());
    let pub_path = dir.path().join("id_ed25519.pub");
    let add_out = cli.run(
        &[
            "--json",
            "auth",
            "ssh-key",
            "add",
            "laptop",
            pub_path.to_str().unwrap(),
        ],
        None,
    );
    let added: Value = serde_json::from_str(&add_out).unwrap();
    let ssh_id = added["id"].as_str().unwrap().to_owned();
    let list_ssh = cli.run(&["auth", "ssh-key", "ls"], None);
    assert!(list_ssh.contains(&ssh_id));

    cli.run(
        &[
            "auth",
            "login",
            "ssh-prof",
            &base,
            "--ssh",
            "--identity",
            ssh_key_path.to_str().unwrap(),
        ],
        None,
    );
    let ssh_who: Value =
        serde_json::from_str(&cli.run(&["--json", "--server", "ssh-prof", "auth", "whoami"], None))
            .unwrap();
    assert_eq!(ssh_who["sub"], "cli-admin");
    cli.run(&["auth", "ssh-key", "rm", &ssh_id], None);

    // 3. Long-lived S3 key lifecycle + ephemeral STS creds.
    let key_json: Value = serde_json::from_str(&cli.run(
        &[
            "--json",
            "auth",
            "s3-key",
            "create",
            "ci-key",
            "--bucket",
            "cli-test:r,w,d,a",
        ],
        None,
    ))
    .unwrap();
    let ak = key_json["access_key_id"].as_str().unwrap().to_owned();
    assert!(cli.run(&["auth", "s3-key", "ls"], None).contains(&ak));
    let creds_json: Value =
        serde_json::from_str(&cli.run(&["--json", "auth", "creds", "--ttl", "10m"], None)).unwrap();
    assert!(
        creds_json["access_key_id"]
            .as_str()
            .unwrap()
            .starts_with("SILT")
    );

    // 4. Bucket + Object CLI ops: create, ls (control-plane), cp, stat, presign, public, quota, rm.
    cli.run(&["bucket", "create", "cli-test"], None);
    let bucket_ls: Value =
        serde_json::from_str(&cli.run(&["--json", "bucket", "ls"], None)).unwrap();
    assert!(
        bucket_ls["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "cli-test")
    );
    assert!(cli.run(&["object", "ls"], None).contains("s3://cli-test"));

    let upload_src = dir.path().join("upload.bin");
    let download_dst = dir.path().join("download.bin");
    let payload: Vec<u8> = (0..(1500 * 1024 + 7)).map(|i| (i % 239) as u8).collect();
    std::fs::write(&upload_src, &payload).unwrap();

    cli.run(
        &[
            "object",
            "cp",
            upload_src.to_str().unwrap(),
            "s3://cli-test/dir/blob.bin",
        ],
        None,
    );
    assert!(
        cli.run(&["object", "ls", "s3://cli-test/dir/"], None)
            .contains("s3://cli-test/dir/blob.bin")
    );
    let stat_out = cli.run(
        &["--json", "object", "stat", "s3://cli-test/dir/blob.bin"],
        None,
    );
    let stat_val: Value = serde_json::from_str(&stat_out).unwrap();
    assert_eq!(stat_val["content_length"], payload.len().to_string());

    cli.run(
        &[
            "object",
            "cp",
            "s3://cli-test/dir/blob.bin",
            download_dst.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(std::fs::read(&download_dst).unwrap(), payload);

    // Presigned URL generated by `silo object presign` works over plain HTTP GET.
    let presigned = cli
        .run(
            &[
                "object",
                "presign",
                "s3://cli-test/dir/blob.bin",
                "--ttl",
                "5m",
            ],
            None,
        )
        .trim()
        .to_owned();
    let fetched = reqwest::get(&presigned).await.unwrap();
    assert_eq!(fetched.status(), reqwest::StatusCode::OK);
    assert_eq!(fetched.bytes().await.unwrap().as_ref(), payload.as_slice());

    // Bucket policy & quota subcommands.
    cli.run(&["bucket", "public", "cli-test", "true"], None);
    cli.run(&["bucket", "quota", "cli-test", "10485760"], None);
    let binfo: Value =
        serde_json::from_str(&cli.run(&["--json", "bucket", "show", "cli-test"], None)).unwrap();
    assert_eq!(binfo["public_read"], true);
    assert_eq!(binfo["quota_bytes"], 10_485_760);
    assert_eq!(binfo["used_bytes"].as_u64(), Some(payload.len() as u64));
    cli.run(&["bucket", "quota", "cli-test", "none"], None);
    let binfo2: Value =
        serde_json::from_str(&cli.run(&["--json", "bucket", "show", "cli-test"], None)).unwrap();
    assert!(binfo2["quota_bytes"].is_null());

    // System ops: heal, topology, health, schema.
    let heal_val: Value =
        serde_json::from_str(&cli.run(&["--json", "system", "heal"], None)).unwrap();
    assert_eq!(heal_val["backend"], "ecstore");
    let topo_val: Value =
        serde_json::from_str(&cli.run(&["--json", "system", "topology"], None)).unwrap();
    assert_eq!(topo_val["total_drives"], 4);
    let health_val: Value =
        serde_json::from_str(&cli.run(&["--json", "system", "health"], None)).unwrap();
    assert_eq!(health_val["healthz"]["status"], "ok");
    let schema_val: Value = serde_json::from_str(&cli.run(&["system", "schema"], None)).unwrap();
    assert_eq!(schema_val["openapi"], "3.1.0");
    assert!(schema_val["paths"]["/api/v1/tokens"].is_object());

    // Cleanup via CLI object rm + bucket rm + s3-key rm.
    cli.run(&["object", "rm", "s3://cli-test/dir/blob.bin"], None);
    cli.run(&["bucket", "rm", "cli-test"], None);
    cli.run(&["auth", "s3-key", "rm", &ak], None);
}
