use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    client::key::parse_access_specs,
    server::{
        config::Config,
        crypto::generate_kek_b64,
        db::{DbPool, ssh_keys::StoredScope, tokens},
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
    #[command(alias = "list")]
    Ls,
    /// Revoke a token by jti (upserts tombstone if minted externally)
    #[command(aliases = ["rm", "delete", "remove"])]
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

pub fn pubkey_path_for(secret_path: &Path) -> PathBuf {
    let mut os: OsString = secret_path.as_os_str().to_os_string();
    os.push(".pub");
    PathBuf::from(os)
}

pub async fn run(global: &GlobalArgs, cmd: AdminCommand) -> Result<()> {
    match cmd {
        AdminCommand::Token {
            command: TokenAdminCommand::Keygen { alg, out },
        } => {
            run_token_keygen(global, alg, out)?;
            return Ok(());
        }
        AdminCommand::Kek {
            command: KekAdminCommand::Keygen { out },
        } => {
            let kek = Zeroizing::new(generate_kek_b64());
            write_secret_or_stdout(global, "AES-256-GCM-KEK", out.as_deref(), &kek)?;
            return Ok(());
        }
        _ => {}
    }

    let path = global
        .config
        .clone()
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
                let scope = StoredScope {
                    admin,
                    access: access.clone(),
                };
                let (encoded, claims, used_alg) =
                    verifier.issue(sub.clone(), ttl, admin, access, alg)?;
                let exp = i64::try_from(claims.exp).context("token expiry overflow")?;
                let db = DbPool::connect(&cfg.database.url).await?;
                tokens::insert_with_parent_and_scope(
                    &db,
                    &claims.jti,
                    &name,
                    &sub,
                    used_alg.as_str(),
                    exp,
                    None,
                    Some(&scope),
                )
                .await?;
                let out = json!({
                    "token": encoded,
                    "jti": claims.jti,
                    "name": name,
                    "sub": sub,
                    "alg": used_alg.as_str(),
                    "admin": admin,
                    "expires_at": claims.exp,
                });
                emit_output(global, &out, |_| {
                    println!("{encoded}");
                    eprintln!(
                        "jti={} sub={} alg={} expires_at={}",
                        claims.jti, sub, used_alg, claims.exp
                    );
                })
            }
            TokenAdminCommand::Ls => {
                let db = DbPool::connect(&cfg.database.url).await?;
                let rows = tokens::list(&db).await?;
                let out = json!({ "tokens": rows });
                emit_output(global, &out, |fmt| {
                    let mut t =
                        Table::new(&["JTI", "SUBJECT", "NAME", "ALG", "EXPIRES", "REVOKED"]);
                    for row in &rows {
                        t.row([
                            row.jti.as_str(),
                            row.subject.as_str(),
                            row.name.as_str(),
                            row.alg.as_str(),
                            &row.expires_at.to_string(),
                            if row.revoked { "yes" } else { "no" },
                        ]);
                    }
                    t.print(fmt);
                })
            }
            TokenAdminCommand::Revoke { jti } => {
                let db = DbPool::connect(&cfg.database.url).await?;
                tokens::revoke(&db, &jti).await?;
                let out = json!({ "revoked": jti });
                emit_output(global, &out, |fmt| {
                    print_kv(&[("Revoked", jti.clone())], fmt);
                })
            }
        },
        AdminCommand::Kek { .. } => unreachable!(),
        AdminCommand::Db {
            command: DbAdminCommand::Migrate,
        } => {
            let _ = DbPool::connect(&cfg.database.url).await?;
            let out = json!({ "status": "ok", "migrated": true });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Status", "Database migrations applied".into())], fmt);
            })
        }
        AdminCommand::Heal { prefix } => {
            let storage = StorageBackend::open(&cfg.storage, &cfg.region)?;
            let report = storage.heal(prefix.as_deref()).await?;
            emit_output(global, &report, |fmt| {
                print_kv(
                    &[
                        ("Backend", report.backend.clone()),
                        ("Objects Scanned", report.objects_scanned.to_string()),
                        ("Objects Healed", report.objects_healed.to_string()),
                        ("Shards Repaired", report.shards_repaired.to_string()),
                        ("Objects Failed", report.objects_failed.to_string()),
                    ],
                    fmt,
                );
            })
        }
        AdminCommand::Topology => {
            let storage = StorageBackend::open(&cfg.storage, &cfg.region)?;
            let topo = storage.topology().await;
            emit_output(global, &topo, |fmt| {
                print_kv(
                    &[
                        ("Backend", topo.backend.clone()),
                        (
                            "Shards",
                            format!("{} data / {} parity", topo.data_shards, topo.parity_shards),
                        ),
                        (
                            "Drives",
                            format!("{}/{} online", topo.online_drives, topo.total_drives),
                        ),
                    ],
                    fmt,
                );
                let mut t = Table::new(&["INDEX", "PATH", "ONLINE", "WRITABLE"]);
                for d in &topo.drives {
                    t.row([
                        d.index.to_string(),
                        d.path.clone(),
                        d.online.to_string(),
                        d.writable.to_string(),
                    ]);
                }
                t.print(fmt);
            })
        }
    }
}

fn run_token_keygen(global: &GlobalArgs, alg: TokenAlg, out: Option<PathBuf>) -> Result<()> {
    match alg {
        TokenAlg::Hs512 => {
            let key = Zeroizing::new(generate_hs512_key_b64());
            write_secret_or_stdout(global, "HS512", out.as_deref(), &key)
        }
        TokenAlg::MlDsa65 => {
            let (seed, pk) = generate_mldsa65_seed_and_pk_b64();
            let seed = Zeroizing::new(seed);
            if let Some(ref path) = out {
                write_secret_file(path, &seed)?;
                let pub_path = pubkey_path_for(path);
                std::fs::write(&pub_path, format!("{pk}\n"))
                    .with_context(|| format!("writing pubkey {}", pub_path.display()))?;
                let payload = json!({
                    "alg": "ML-DSA-65",
                    "path": path.display().to_string(),
                    "public_key_path": pub_path.display().to_string(),
                    "public_key": pk,
                });
                emit_output(global, &payload, |fmt| {
                    print_kv(
                        &[
                            ("Alg", "ML-DSA-65".into()),
                            ("Private Seed", path.display().to_string()),
                            ("Public Key", pub_path.display().to_string()),
                        ],
                        fmt,
                    );
                })
            } else {
                let payload = json!({
                    "alg": "ML-DSA-65",
                    "seed": seed.as_str(),
                    "public_key": pk,
                });
                emit_output(global, &payload, |fmt| {
                    print_kv(
                        &[
                            ("Alg", "ML-DSA-65".into()),
                            ("Seed", seed.as_str().to_owned()),
                            ("Public Key", pk.clone()),
                        ],
                        fmt,
                    );
                })
            }
        }
        TokenAlg::Hs256 => {
            anyhow::bail!("HS256 is legacy verify-only; generate HS512 or ML-DSA-65 keys instead")
        }
    }
}

fn write_secret_or_stdout(
    global: &GlobalArgs,
    alg: &str,
    out: Option<&Path>,
    content: &str,
) -> Result<()> {
    match out {
        Some(path) => {
            write_secret_file(path, content)?;
            let payload = json!({
                "alg": alg,
                "path": path.display().to_string(),
            });
            emit_output(global, &payload, |fmt| {
                print_kv(
                    &[
                        ("Alg", alg.to_owned()),
                        ("Path", path.display().to_string()),
                    ],
                    fmt,
                );
            })
        }
        None => {
            let payload = json!({
                "alg": alg,
                "key": content,
            });
            emit_output(global, &payload, |_| {
                println!("{content}");
            })
        }
    }
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pubkey_path_appends_pub_without_clobbering_extension() {
        assert_eq!(
            pubkey_path_for(Path::new("/tmp/silo.mldsa65.key")),
            PathBuf::from("/tmp/silo.mldsa65.key.pub")
        );
        assert_eq!(
            pubkey_path_for(Path::new("/tmp/mldsa65")),
            PathBuf::from("/tmp/mldsa65.pub")
        );
        assert_eq!(
            pubkey_path_for(Path::new("/tmp/key.pub")),
            PathBuf::from("/tmp/key.pub.pub")
        );
    }
}
