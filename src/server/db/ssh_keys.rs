use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::server::{
    db::DbPool,
    token::{SiloAccess, unix_now},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredScope {
    pub admin: bool,
    pub access: SiloAccess,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshKeyRow {
    pub id: String,
    pub subject: String,
    pub name: String,
    pub fingerprint: String,
    pub public_key: String,
    #[serde(skip_serializing)]
    pub scope: StoredScope,
    #[serde(skip_serializing)]
    pub parent_jti: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

const SSH_KEYS_LIST_LIMIT: i64 = 1_000;

#[allow(clippy::too_many_arguments)]
pub async fn insert(
    db: &DbPool,
    id: &str,
    subject: &str,
    name: &str,
    fingerprint: &str,
    public_key: &str,
    scope: &StoredScope,
    parent_jti: Option<&str>,
    expires_at: Option<i64>,
) -> Result<()> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let perms_json = serde_json::to_string(scope)?;
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO ssh_keys (id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .bind(id)
            .bind(subject)
            .bind(name)
            .bind(fingerprint)
            .bind(public_key)
            .bind(perms_json)
            .bind(parent_jti)
            .bind(expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO ssh_keys (id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(id)
            .bind(subject)
            .bind(name)
            .bind(fingerprint)
            .bind(public_key)
            .bind(perms_json)
            .bind(parent_jti)
            .bind(expires_at)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

pub async fn count_for_subject(db: &DbPool, subject: &str) -> Result<i64> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT COUNT(*) FROM ssh_keys
                 WHERE subject = ?1 AND (expires_at IS NULL OR expires_at > ?2)",
            )
            .bind(subject)
            .bind(now)
            .fetch_one(pool)
            .await?;
            Ok(row.try_get(0)?)
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT COUNT(*) FROM ssh_keys
                 WHERE subject = $1 AND (expires_at IS NULL OR expires_at > $2)",
            )
            .bind(subject)
            .bind(now)
            .fetch_one(pool)
            .await?;
            Ok(row.try_get(0)?)
        }
    }
}

pub async fn list_for_subject(db: &DbPool, subject: Option<&str>) -> Result<Vec<SshKeyRow>> {
    match (db, subject) {
        (DbPool::Sqlite(pool), Some(sub)) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys WHERE subject = ?1 ORDER BY created_at DESC LIMIT ?2",
            )
            .bind(sub)
            .bind(SSH_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            parse_sqlite_rows(rows)
        }
        (DbPool::Sqlite(pool), None) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys ORDER BY created_at DESC LIMIT ?1",
            )
            .bind(SSH_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            parse_sqlite_rows(rows)
        }
        (DbPool::Postgres(pool), Some(sub)) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys WHERE subject = $1 ORDER BY created_at DESC LIMIT $2",
            )
            .bind(sub)
            .bind(SSH_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            parse_pg_rows(rows)
        }
        (DbPool::Postgres(pool), None) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys ORDER BY created_at DESC LIMIT $1",
            )
            .bind(SSH_KEYS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            parse_pg_rows(rows)
        }
    }
}

pub async fn find_by_fingerprint(db: &DbPool, fingerprint: &str) -> Result<Option<SshKeyRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys WHERE fingerprint = ?1",
            )
            .bind(fingerprint)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_sqlite_row(&r)).transpose()
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys WHERE fingerprint = $1",
            )
            .bind(fingerprint)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_pg_row(&r)).transpose()
        }
    }
}

pub async fn find_by_id(db: &DbPool, id: &str) -> Result<Option<SshKeyRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys WHERE id = ?1",
            )
            .bind(id)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_sqlite_row(&r)).transpose()
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, parent_jti, expires_at, created_at
                 FROM ssh_keys WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_pg_row(&r)).transpose()
        }
    }
}

pub async fn delete_by_id(db: &DbPool, id: &str) -> Result<bool> {
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query("DELETE FROM ssh_keys WHERE id = ?1")
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected(),
        DbPool::Postgres(pool) => sqlx::query("DELETE FROM ssh_keys WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn delete_by_parent_jti(db: &DbPool, parent_jti: &str) -> Result<u64> {
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query("DELETE FROM ssh_keys WHERE parent_jti = ?1")
            .bind(parent_jti)
            .execute(pool)
            .await?
            .rows_affected(),
        DbPool::Postgres(pool) => sqlx::query("DELETE FROM ssh_keys WHERE parent_jti = $1")
            .bind(parent_jti)
            .execute(pool)
            .await?
            .rows_affected(),
    };
    Ok(affected)
}

fn parse_sqlite_row(r: &sqlx::sqlite::SqliteRow) -> Result<SshKeyRow> {
    let perms_json: String = r.try_get(5)?;
    let scope: StoredScope = serde_json::from_str(&perms_json)?;
    Ok(SshKeyRow {
        id: r.try_get(0)?,
        subject: r.try_get(1)?,
        name: r.try_get(2)?,
        fingerprint: r.try_get(3)?,
        public_key: r.try_get(4)?,
        scope,
        parent_jti: r.try_get(6)?,
        expires_at: r.try_get(7)?,
        created_at: r.try_get(8)?,
    })
}

fn parse_sqlite_rows(rows: Vec<sqlx::sqlite::SqliteRow>) -> Result<Vec<SshKeyRow>> {
    rows.iter().map(parse_sqlite_row).collect()
}

fn parse_pg_row(r: &sqlx::postgres::PgRow) -> Result<SshKeyRow> {
    let perms_json: String = r.try_get(5)?;
    let scope: StoredScope = serde_json::from_str(&perms_json)?;
    Ok(SshKeyRow {
        id: r.try_get(0)?,
        subject: r.try_get(1)?,
        name: r.try_get(2)?,
        fingerprint: r.try_get(3)?,
        public_key: r.try_get(4)?,
        scope,
        parent_jti: r.try_get(6)?,
        expires_at: r.try_get(7)?,
        created_at: r.try_get(8)?,
    })
}

fn parse_pg_rows(rows: Vec<sqlx::postgres::PgRow>) -> Result<Vec<SshKeyRow>> {
    rows.iter().map(parse_pg_row).collect()
}
