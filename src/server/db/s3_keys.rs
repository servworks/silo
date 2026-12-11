use anyhow::Result;
use serde::Serialize;
use sqlx::Row;

use crate::server::{
    db::{DbPool, ssh_keys::StoredScope},
    token::unix_now,
};

#[derive(Debug, Clone)]
pub struct S3KeyRecord {
    pub access_key_id: String,
    pub subject: String,
    pub name: String,
    pub secret_ciphertext: Vec<u8>,
    pub secret_nonce: Vec<u8>,
    pub kek_version: i32,
    pub scope: StoredScope,
    pub is_ephemeral: bool,
    pub parent_jti: Option<String>,
    pub session_token_hash: Option<Vec<u8>>,
    pub expires_at: Option<i64>,
    pub revoked: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct S3KeySummary {
    pub access_key_id: String,
    pub subject: String,
    pub name: String,
    pub is_ephemeral: bool,
    pub expires_at: Option<i64>,
    pub revoked: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

pub struct NewS3Key<'a> {
    pub access_key_id: &'a str,
    pub subject: &'a str,
    pub name: &'a str,
    pub secret_ciphertext: &'a [u8],
    pub secret_nonce: &'a [u8],
    pub kek_version: i32,
    pub scope: &'a StoredScope,
    pub is_ephemeral: bool,
    pub parent_jti: Option<&'a str>,
    pub session_token_hash: Option<&'a [u8]>,
    pub expires_at: Option<i64>,
}

const S3_KEYS_LIST_LIMIT: i64 = 1_000;

pub async fn insert(db: &DbPool, key: NewS3Key<'_>) -> Result<()> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let perms_json = serde_json::to_string(key.scope)?;
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO s3_access_keys (
                    access_key_id, subject, name, secret_ciphertext, secret_nonce,
                    kek_version, permissions_json, is_ephemeral, parent_jti,
                    session_token_hash, expires_at, revoked, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12)",
            )
            .bind(key.access_key_id)
            .bind(key.subject)
            .bind(key.name)
            .bind(key.secret_ciphertext)
            .bind(key.secret_nonce)
            .bind(key.kek_version)
            .bind(perms_json)
            .bind(if key.is_ephemeral { 1i64 } else { 0i64 })
            .bind(key.parent_jti)
            .bind(key.session_token_hash)
            .bind(key.expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO s3_access_keys (
                    access_key_id, subject, name, secret_ciphertext, secret_nonce,
                    kek_version, permissions_json, is_ephemeral, parent_jti,
                    session_token_hash, expires_at, revoked, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, FALSE, $12)",
            )
            .bind(key.access_key_id)
            .bind(key.subject)
            .bind(key.name)
            .bind(key.secret_ciphertext)
            .bind(key.secret_nonce)
            .bind(key.kek_version)
            .bind(perms_json)
            .bind(key.is_ephemeral)
            .bind(key.parent_jti)
            .bind(key.session_token_hash)
            .bind(key.expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

pub async fn find_by_access_key_id(
    db: &DbPool,
    access_key_id: &str,
) -> Result<Option<S3KeyRecord>> {
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT access_key_id, subject, name, secret_ciphertext, secret_nonce,
                        kek_version, permissions_json, is_ephemeral, parent_jti,
                        session_token_hash, expires_at, revoked, created_at, last_used_at
                 FROM s3_access_keys WHERE access_key_id = ?1",
            )
            .bind(access_key_id)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_sqlite_record(&r)).transpose()
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT access_key_id, subject, name, secret_ciphertext, secret_nonce,
                        kek_version, permissions_json, is_ephemeral, parent_jti,
                        session_token_hash, expires_at, revoked, created_at, last_used_at
                 FROM s3_access_keys WHERE access_key_id = $1",
            )
            .bind(access_key_id)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_pg_record(&r)).transpose()
        }
    }
}

pub async fn count_active_for_subject(db: &DbPool, subject: &str) -> Result<i64> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT COUNT(*) FROM s3_access_keys
                 WHERE subject = ?1 AND is_ephemeral = 0 AND revoked = 0
                   AND (expires_at IS NULL OR expires_at > ?2)",
            )
            .bind(subject)
            .bind(now)
            .fetch_one(pool)
            .await?;
            Ok(row.try_get(0)?)
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT COUNT(*) FROM s3_access_keys
                 WHERE subject = $1 AND is_ephemeral = FALSE AND revoked = FALSE
                   AND (expires_at IS NULL OR expires_at > $2)",
            )
            .bind(subject)
            .bind(now)
            .fetch_one(pool)
            .await?;
            Ok(row.try_get(0)?)
        }
    }
}

pub async fn count_active_ephemeral_for_subject(db: &DbPool, subject: &str) -> Result<i64> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT COUNT(*) FROM s3_access_keys
                 WHERE subject = ?1 AND is_ephemeral = 1 AND revoked = 0
                   AND expires_at IS NOT NULL AND expires_at > ?2",
            )
            .bind(subject)
            .bind(now)
            .fetch_one(pool)
            .await?;
            Ok(row.try_get(0)?)
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT COUNT(*) FROM s3_access_keys
                 WHERE subject = $1 AND is_ephemeral = TRUE AND revoked = FALSE
                   AND expires_at IS NOT NULL AND expires_at > $2",
            )
            .bind(subject)
            .bind(now)
            .fetch_one(pool)
            .await?;
            Ok(row.try_get(0)?)
        }
    }
}

pub async fn list_for_subject(db: &DbPool, subject: Option<&str>) -> Result<Vec<S3KeySummary>> {
    match (db, subject) {
        (DbPool::Sqlite(pool), Some(sub)) => {
            let rows = sqlx::query(
                "SELECT access_key_id, subject, name, is_ephemeral, expires_at, revoked, created_at, last_used_at
                 FROM s3_access_keys WHERE subject = ?1 AND is_ephemeral = 0 ORDER BY created_at DESC LIMIT ?2",
            )
            .bind(sub)
            .bind(S3_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter().map(parse_sqlite_summary).collect()
        }
        (DbPool::Sqlite(pool), None) => {
            let rows = sqlx::query(
                "SELECT access_key_id, subject, name, is_ephemeral, expires_at, revoked, created_at, last_used_at
                 FROM s3_access_keys WHERE is_ephemeral = 0 ORDER BY created_at DESC LIMIT ?1",
            )
            .bind(S3_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter().map(parse_sqlite_summary).collect()
        }
        (DbPool::Postgres(pool), Some(sub)) => {
            let rows = sqlx::query(
                "SELECT access_key_id, subject, name, is_ephemeral, expires_at, revoked, created_at, last_used_at
                 FROM s3_access_keys WHERE subject = $1 AND is_ephemeral = FALSE ORDER BY created_at DESC LIMIT $2",
            )
            .bind(sub)
            .bind(S3_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter().map(parse_pg_summary).collect()
        }
        (DbPool::Postgres(pool), None) => {
            let rows = sqlx::query(
                "SELECT access_key_id, subject, name, is_ephemeral, expires_at, revoked, created_at, last_used_at
                 FROM s3_access_keys WHERE is_ephemeral = FALSE ORDER BY created_at DESC LIMIT $1",
            )
            .bind(S3_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter().map(parse_pg_summary).collect()
        }
    }
}

pub async fn revoke(db: &DbPool, access_key_id: &str) -> Result<bool> {
    let affected = match db {
        DbPool::Sqlite(pool) => {
            sqlx::query("UPDATE s3_access_keys SET revoked = 1 WHERE access_key_id = ?1")
                .bind(access_key_id)
                .execute(pool)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(pool) => {
            sqlx::query("UPDATE s3_access_keys SET revoked = TRUE WHERE access_key_id = $1")
                .bind(access_key_id)
                .execute(pool)
                .await?
                .rows_affected()
        }
    };
    Ok(affected > 0)
}

pub async fn prune_expired_ephemeral(db: &DbPool) -> Result<u64> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let affected = match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "DELETE FROM s3_access_keys WHERE is_ephemeral = 1 AND expires_at IS NOT NULL AND expires_at <= ?1",
            )
            .bind(now)
            .execute(pool)
            .await?
            .rows_affected()
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "DELETE FROM s3_access_keys WHERE is_ephemeral = TRUE AND expires_at IS NOT NULL AND expires_at <= $1",
            )
            .bind(now)
            .execute(pool)
            .await?
            .rows_affected()
        }
    };
    Ok(affected)
}

fn parse_sqlite_record(r: &sqlx::sqlite::SqliteRow) -> Result<S3KeyRecord> {
    let perms_json: String = r.try_get(6)?;
    let scope: StoredScope = serde_json::from_str(&perms_json)?;
    Ok(S3KeyRecord {
        access_key_id: r.try_get(0)?,
        subject: r.try_get(1)?,
        name: r.try_get(2)?,
        secret_ciphertext: r.try_get(3)?,
        secret_nonce: r.try_get(4)?,
        kek_version: r.try_get(5)?,
        scope,
        is_ephemeral: r.try_get::<i64, _>(7)? != 0,
        parent_jti: r.try_get(8)?,
        session_token_hash: r.try_get(9)?,
        expires_at: r.try_get(10)?,
        revoked: r.try_get::<i64, _>(11)? != 0,
        created_at: r.try_get(12)?,
        last_used_at: r.try_get(13)?,
    })
}

fn parse_pg_record(r: &sqlx::postgres::PgRow) -> Result<S3KeyRecord> {
    let perms_json: String = r.try_get(6)?;
    let scope: StoredScope = serde_json::from_str(&perms_json)?;
    Ok(S3KeyRecord {
        access_key_id: r.try_get(0)?,
        subject: r.try_get(1)?,
        name: r.try_get(2)?,
        secret_ciphertext: r.try_get(3)?,
        secret_nonce: r.try_get(4)?,
        kek_version: r.try_get(5)?,
        scope,
        is_ephemeral: r.try_get(7)?,
        parent_jti: r.try_get(8)?,
        session_token_hash: r.try_get(9)?,
        expires_at: r.try_get(10)?,
        revoked: r.try_get(11)?,
        created_at: r.try_get(12)?,
        last_used_at: r.try_get(13)?,
    })
}

fn parse_sqlite_summary(r: &sqlx::sqlite::SqliteRow) -> Result<S3KeySummary> {
    Ok(S3KeySummary {
        access_key_id: r.try_get(0)?,
        subject: r.try_get(1)?,
        name: r.try_get(2)?,
        is_ephemeral: r.try_get::<i64, _>(3)? != 0,
        expires_at: r.try_get(4)?,
        revoked: r.try_get::<i64, _>(5)? != 0,
        created_at: r.try_get(6)?,
        last_used_at: r.try_get(7)?,
    })
}

fn parse_pg_summary(r: &sqlx::postgres::PgRow) -> Result<S3KeySummary> {
    Ok(S3KeySummary {
        access_key_id: r.try_get(0)?,
        subject: r.try_get(1)?,
        name: r.try_get(2)?,
        is_ephemeral: r.try_get(3)?,
        expires_at: r.try_get(4)?,
        revoked: r.try_get(5)?,
        created_at: r.try_get(6)?,
        last_used_at: r.try_get(7)?,
    })
}
