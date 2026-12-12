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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_jti: Option<String>,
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

const TOKENS_LIST_LIMIT: i64 = 10_000;

pub async fn insert(
    db: &DbPool,
    jti: &str,
    name: &str,
    subject: &str,
    alg: &str,
    expires_at: i64,
) -> Result<()> {
    insert_with_parent(db, jti, name, subject, alg, expires_at, None).await
}

pub async fn insert_with_parent(
    db: &DbPool,
    jti: &str,
    name: &str,
    subject: &str,
    alg: &str,
    expires_at: i64,
    parent_jti: Option<&str>,
) -> Result<()> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, parent_jti, expires_at, revoked, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            )
            .bind(jti)
            .bind(name)
            .bind(subject)
            .bind(alg)
            .bind(parent_jti)
            .bind(expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, parent_jti, expires_at, revoked, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, FALSE, $7)",
            )
            .bind(jti)
            .bind(name)
            .bind(subject)
            .bind(alg)
            .bind(parent_jti)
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
                    let rev: i64 = r.try_get(0)?;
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
                    let rev: bool = r.try_get(0)?;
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
/// and cascades revocation to derived tokens, S3 keys, and SSH keys.
pub async fn revoke(db: &DbPool, jti: &str) -> Result<()> {
    revoke_with_metadata(db, jti, None, None).await
}

/// Revokes a token by jti with optional tombstone metadata (`subject`, `expires_at`),
/// and cascades revocation to derived tokens, S3 keys, and SSH keys.
pub async fn revoke_with_metadata(
    db: &DbPool,
    jti: &str,
    subject: Option<&str>,
    expires_at: Option<i64>,
) -> Result<()> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let sub = subject.unwrap_or("");
    let exp = expires_at.unwrap_or(0);
    match db {
        DbPool::Sqlite(pool) => {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, expires_at, revoked, created_at)
                 VALUES (?1, 'revoked-tombstone', ?2, '', ?3, 1, ?4)
                 ON CONFLICT(jti) DO UPDATE SET revoked = 1",
            )
            .bind(jti)
            .bind(sub)
            .bind(exp)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE tokens SET revoked = 1
                 WHERE jti IN (
                     WITH RECURSIVE chain(jti) AS (
                         SELECT ?1
                         UNION
                         SELECT t.jti FROM tokens t INNER JOIN chain c ON t.parent_jti = c.jti
                     )
                     SELECT jti FROM chain
                 )",
            )
            .bind(jti)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE s3_access_keys SET revoked = 1
                 WHERE parent_jti IN (
                     WITH RECURSIVE chain(jti) AS (
                         SELECT ?1
                         UNION
                         SELECT t.jti FROM tokens t INNER JOIN chain c ON t.parent_jti = c.jti
                     )
                     SELECT jti FROM chain
                 )",
            )
            .bind(jti)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM ssh_keys
                 WHERE parent_jti IN (
                     WITH RECURSIVE chain(jti) AS (
                         SELECT ?1
                         UNION
                         SELECT t.jti FROM tokens t INNER JOIN chain c ON t.parent_jti = c.jti
                     )
                     SELECT jti FROM chain
                 )",
            )
            .bind(jti)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        DbPool::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            sqlx::query(
                "INSERT INTO tokens (jti, name, subject, alg, expires_at, revoked, created_at)
                 VALUES ($1, 'revoked-tombstone', $2, '', $3, TRUE, $4)
                 ON CONFLICT(jti) DO UPDATE SET revoked = TRUE",
            )
            .bind(jti)
            .bind(sub)
            .bind(exp)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "WITH RECURSIVE chain(jti) AS (
                     SELECT $1::TEXT
                     UNION
                     SELECT t.jti FROM tokens t INNER JOIN chain c ON t.parent_jti = c.jti
                 )
                 UPDATE tokens SET revoked = TRUE WHERE jti IN (SELECT jti FROM chain)",
            )
            .bind(jti)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "WITH RECURSIVE chain(jti) AS (
                     SELECT $1::TEXT
                     UNION
                     SELECT t.jti FROM tokens t INNER JOIN chain c ON t.parent_jti = c.jti
                 )
                 UPDATE s3_access_keys SET revoked = TRUE WHERE parent_jti IN (SELECT jti FROM chain)",
            )
            .bind(jti)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "WITH RECURSIVE chain(jti) AS (
                     SELECT $1::TEXT
                     UNION
                     SELECT t.jti FROM tokens t INNER JOIN chain c ON t.parent_jti = c.jti
                 )
                 DELETE FROM ssh_keys WHERE parent_jti IN (SELECT jti FROM chain)",
            )
            .bind(jti)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
    }
    Ok(())
}

pub async fn prune_expired_non_revoked(db: &DbPool) -> Result<u64> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query(
            "DELETE FROM tokens WHERE revoked = 0 AND expires_at > 0 AND expires_at <= ?1",
        )
        .bind(now)
        .execute(pool)
        .await?
        .rows_affected(),
        DbPool::Postgres(pool) => sqlx::query(
            "DELETE FROM tokens WHERE revoked = FALSE AND expires_at > 0 AND expires_at <= $1",
        )
        .bind(now)
        .execute(pool)
        .await?
        .rows_affected(),
    };
    Ok(affected)
}

pub async fn list(db: &DbPool) -> Result<Vec<TokenRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let rows = sqlx::query(
                "SELECT jti, name, subject, alg, parent_jti, expires_at, revoked, created_at
                 FROM tokens ORDER BY created_at DESC LIMIT ?1",
            )
            .bind(TOKENS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter()
                .map(|r| {
                    Ok(TokenRow {
                        jti: r.try_get(0)?,
                        name: r.try_get(1)?,
                        subject: r.try_get(2)?,
                        alg: r.try_get(3)?,
                        parent_jti: r.try_get(4)?,
                        expires_at: r.try_get(5)?,
                        revoked: r.try_get::<i64, _>(6)? != 0,
                        created_at: r.try_get(7)?,
                    })
                })
                .collect()
        }
        DbPool::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT jti, name, subject, alg, parent_jti, expires_at, revoked, created_at
                 FROM tokens ORDER BY created_at DESC LIMIT $1",
            )
            .bind(TOKENS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter()
                .map(|r| {
                    Ok(TokenRow {
                        jti: r.try_get(0)?,
                        name: r.try_get(1)?,
                        subject: r.try_get(2)?,
                        alg: r.try_get(3)?,
                        parent_jti: r.try_get(4)?,
                        expires_at: r.try_get(5)?,
                        revoked: r.try_get(6)?,
                        created_at: r.try_get(7)?,
                    })
                })
                .collect()
        }
    }
}
