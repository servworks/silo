use anyhow::Result;
use serde::Serialize;
use sqlx::Row;

use crate::server::{db::DbPool, token::unix_now};

#[derive(Debug, Clone, Serialize)]
pub struct TokenRow {
    pub jti: String,
    pub name: String,
    pub subject: String,
    pub alg: String,
    pub expires_at: i64,
    pub revoked: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JtiStatus {
    Active,
    Revoked,
    NotFound,
}

pub async fn insert(
    db: &DbPool,
    jti: &str,
    name: &str,
    subject: &str,
    alg: &str,
    expires_at: i64,
) -> Result<()> {
    let now = unix_now() as i64;
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, expires_at, revoked, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            )
            .bind(jti)
            .bind(name)
            .bind(subject)
            .bind(alg)
            .bind(expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, expires_at, revoked, created_at)
                 VALUES ($1, $2, $3, $4, $5, FALSE, $6)",
            )
            .bind(jti)
            .bind(name)
            .bind(subject)
            .bind(alg)
            .bind(expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

pub async fn check_jti(db: &DbPool, jti: &str) -> Result<JtiStatus> {
    if jti.is_empty() {
        return Ok(JtiStatus::NotFound);
    }
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query("SELECT revoked FROM tokens WHERE jti = ?1")
                .bind(jti)
                .fetch_optional(pool)
                .await?;
            Ok(match row {
                None => JtiStatus::NotFound,
                Some(r) => {
                    let rev: i64 = r.get(0);
                    if rev != 0 {
                        JtiStatus::Revoked
                    } else {
                        JtiStatus::Active
                    }
                }
            })
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query("SELECT revoked FROM tokens WHERE jti = $1")
                .bind(jti)
                .fetch_optional(pool)
                .await?;
            Ok(match row {
                None => JtiStatus::NotFound,
                Some(r) => {
                    let rev: bool = r.get(0);
                    if rev {
                        JtiStatus::Revoked
                    } else {
                        JtiStatus::Active
                    }
                }
            })
        }
    }
}

/// Revokes a token by jti, inserting a tombstone row if minted externally,
/// and cascades revocation to any ephemeral S3 keys derived from this jti.
pub async fn revoke(db: &DbPool, jti: &str) -> Result<()> {
    let now = unix_now() as i64;
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, expires_at, revoked, created_at)
                 VALUES (?1, 'revoked-tombstone', '', '', 0, 1, ?2)
                 ON CONFLICT(jti) DO UPDATE SET revoked = 1",
            )
            .bind(jti)
            .bind(now)
            .execute(pool)
            .await?;
            sqlx::query("UPDATE s3_access_keys SET revoked = 1 WHERE parent_jti = ?1")
                .bind(jti)
                .execute(pool)
                .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, expires_at, revoked, created_at)
                 VALUES ($1, 'revoked-tombstone', '', '', 0, TRUE, $2)
                 ON CONFLICT(jti) DO UPDATE SET revoked = TRUE",
            )
            .bind(jti)
            .bind(now)
            .execute(pool)
            .await?;
            sqlx::query("UPDATE s3_access_keys SET revoked = TRUE WHERE parent_jti = $1")
                .bind(jti)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

pub async fn list(db: &DbPool) -> Result<Vec<TokenRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let rows = sqlx::query(
                "SELECT jti, name, subject, alg, expires_at, revoked, created_at
                 FROM tokens ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await?;
            Ok(rows
                .into_iter()
                .map(|r| TokenRow {
                    jti: r.get(0),
                    name: r.get(1),
                    subject: r.get(2),
                    alg: r.get(3),
                    expires_at: r.get(4),
                    revoked: r.get::<i64, _>(5) != 0,
                    created_at: r.get(6),
                })
                .collect())
        }
        DbPool::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT jti, name, subject, alg, expires_at, revoked, created_at
                 FROM tokens ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await?;
            Ok(rows
                .into_iter()
                .map(|r| TokenRow {
                    jti: r.get(0),
                    name: r.get(1),
                    subject: r.get(2),
                    alg: r.get(3),
                    expires_at: r.get(4),
                    revoked: r.get(5),
                    created_at: r.get(6),
                })
                .collect())
        }
    }
}
