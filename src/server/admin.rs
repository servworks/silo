use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, anyhow};
use clap::Subcommand;
use zeroize::Zeroizing;

use crate::{
    client::key::parse_access_specs,
    server::{
        config::Config,
        crypto::generate_kek_b64,
        db::{DbPool, tokens},
        storage::StorageBackend,
        token::{
            SiloAccessExt, TokenAlg, generate_hs512_key_b64, generate_mldsa65_seed_and_pk_b64,
        },
    },
};

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Manage PQ JWS tokens and signing keys
    Token {
        #[command(subcommand)]
        command: TokenAdminCommand,
    },
    /// Manage S3 key-encryption keys (KEK)
    Kek {
        #[command(subcommand)]
        command: KekAdminCommand,
    },
    /// Database administration
    Db {
        #[command(subcommand)]
        command: DbAdminCommand,
    },
    /// Scan and repair missing or bitrot-corrupted erasure shards
    Heal {
        /// Optional bucket prefix filter
        prefix: Option<String>,
    },
    /// Inspect storage drive topology and erasure geometry
    Topology,
}

#[derive(Debug, Subcommand)]
pub enum TokenAdminCommand {
    /// Generate a new HS512 or ML-DSA-65 signing key
    Keygen {
        #[arg(long, default_value = "hs512")]
        alg: TokenAlg,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint a new PQ JWS token and record it in the token ledger
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[arg(long = "bucket")]
        buckets: Vec<String>,
        #[arg(long = "prefix")]
        prefixes: Vec<String>,
        #[arg(long)]
        create_bucket: bool,
        #[arg(long)]
        admin: bool,
        #[arg(long, alias = "validity", default_value = "30d", value_parser = humantime::parse_duration)]
        ttl: Duration,
        #[arg(long, default_value = "admin-cli")]
        name: String,
    },
    /// List recorded tokens in the ledger
    List,
    /// Revoke a token by jti (upserts tombstone if minted externally)
    Revoke { jti: String },
}

#[derive(Debug, Subcommand)]
pub enum KekAdminCommand {
    /// Generate a 32-byte AES-256-GCM key-encryption key
    Keygen {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DbAdminCommand {
    /// Apply embedded database schema migrations
    Migrate,
}

pub async fn run(config_path: Option<PathBuf>, cmd: AdminCommand) -> Result<()> {
    match cmd {
        AdminCommand::Token {
            command: TokenAdminCommand::Keygen { alg, out },
        } => {
            run_token_keygen(alg, out)?;
            return Ok(());
        }
        AdminCommand::Kek {
            command: KekAdminCommand::Keygen { out },
        } => {
            let kek = Zeroizing::new(generate_kek_b64());
            write_secret_or_stdout(out.as_deref(), &kek)?;
            return Ok(());
        }
        _ => {}
    }

    let path = config_path
        .or_else(|| std::env::var_os("SILO_SERVER_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("server.toml"));
    let cfg = Config::load(&path)?;

    match cmd {
        AdminCommand::Token { command } => match command {
            TokenAdminCommand::Keygen { .. } => unreachable!(),
            TokenAdminCommand::Create {
                sub,
                alg,
                buckets,
                prefixes,
                create_bucket,
                admin,
                ttl,
                name,
            } => {
                let verifier = cfg
                    .load_token_verifier()?
                    .ok_or_else(|| anyhow!("[auth.token] is not configured"))?;
                let access =
                    parse_access_specs(&buckets, &prefixes, create_bucket)?.unwrap_or_default();
                access.validate()?;
                let (encoded, claims, used_alg) =
                    verifier.issue(sub.clone(), ttl, admin, access, alg)?;
                let exp = i64::try_from(claims.exp).context("token expiry overflow")?;
                let db = DbPool::connect(&cfg.database.url).await?;
                tokens::insert(&db, &claims.jti, &name, &sub, used_alg.as_str(), exp).await?;
                println!("{encoded}");
                eprintln!(
                    "jti={} sub={} alg={} expires_at={}",
                    claims.jti, sub, used_alg, claims.exp
                );
                Ok(())
            }
            TokenAdminCommand::List => {
                let db = DbPool::connect(&cfg.database.url).await?;
                let rows = tokens::list(&db).await?;
                println!("{}", serde_json::to_string_pretty(&rows)?);
                Ok(())
            }
            TokenAdminCommand::Revoke { jti } => {
                let db = DbPool::connect(&cfg.database.url).await?;
                tokens::revoke(&db, &jti).await?;
                eprintln!("Revoked token jti={jti}");
                Ok(())
            }
        },
        AdminCommand::Kek { .. } => unreachable!(),
        AdminCommand::Db {
            command: DbAdminCommand::Migrate,
        } => {
            let _ = DbPool::connect(&cfg.database.url).await?;
            eprintln!("Database migrations applied");
            Ok(())
        }
        AdminCommand::Heal { prefix } => {
            let storage = StorageBackend::open(&cfg.storage, &cfg.region)?;
            let report = storage.heal(prefix.as_deref()).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        AdminCommand::Topology => {
            let storage = StorageBackend::open(&cfg.storage, &cfg.region)?;
            let topo = storage.topology().await;
            println!("{}", serde_json::to_string_pretty(&topo)?);
            Ok(())
        }
    }
}

fn run_token_keygen(alg: TokenAlg, out: Option<PathBuf>) -> Result<()> {
    match alg {
        TokenAlg::Hs512 => {
            let key = Zeroizing::new(generate_hs512_key_b64());
            write_secret_or_stdout(out.as_deref(), &key)
        }
        TokenAlg::MlDsa65 => {
            let (seed, pk) = generate_mldsa65_seed_and_pk_b64();
            let seed = Zeroizing::new(seed);
            if let Some(ref path) = out {
                write_secret_file(path, &seed)?;
                let pub_path = path.with_extension("pub");
                std::fs::write(&pub_path, format!("{pk}\n"))
                    .with_context(|| format!("writing pubkey {}", pub_path.display()))?;
                eprintln!(
                    "Wrote private seed to {} and public key to {}",
                    path.display(),
                    pub_path.display()
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "alg": "ML-DSA-65",
                        "seed": seed.as_str(),
                        "public_key": pk,
                    }))?
                );
            }
            Ok(())
        }
        TokenAlg::Hs256 => {
            anyhow::bail!("HS256 is legacy verify-only; generate HS512 or ML-DSA-65 keys instead")
        }
    }
}

fn write_secret_or_stdout(out: Option<&std::path::Path>, content: &str) -> Result<()> {
    match out {
        Some(path) => {
            write_secret_file(path, content)?;
            eprintln!("Wrote secret to {}", path.display());
            Ok(())
        }
        None => {
            println!("{content}");
            Ok(())
        }
    }
}

fn write_secret_file(path: &std::path::Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".silo-secret-")
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)
        .with_context(|| format!("creating temp secret file in {}", parent.display()))?;
    tmp.write_all(content.as_bytes())?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persisting secret file {}: {}", path.display(), e.error))?;
    Ok(())
}
