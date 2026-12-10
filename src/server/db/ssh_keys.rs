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
    pub created_at: i64,
}

pub async fn insert(
    db: &DbPool,
    id: &str,
    subject: &str,
    name: &str,
    fingerprint: &str,
    public_key: &str,
    scope: &StoredScope,
) -> Result<()> {
    let now = unix_now() as i64;
    let perms_json = serde_json::to_string(scope)?;
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO ssh_keys (id, subject, name, fingerprint, public_key, permissions_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(id)
            .bind(subject)
            .bind(name)
            .bind(fingerprint)
            .bind(public_key)
            .bind(perms_json)
            .bind(now)
            .execute(pool)
            .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO ssh_keys (id, subject, name, fingerprint, public_key, permissions_json, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(id)
            .bind(subject)
            .bind(name)
            .bind(fingerprint)
            .bind(public_key)
            .bind(perms_json)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

pub async fn list_for_subject(db: &DbPool, subject: Option<&str>) -> Result<Vec<SshKeyRow>> {
    match (db, subject) {
        (DbPool::Sqlite(pool), Some(sub)) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
                 FROM ssh_keys WHERE subject = ?1 ORDER BY created_at DESC",
            )
            .bind(sub)
            .fetch_all(pool)
            .await?;
            parse_sqlite_rows(rows)
        }
        (DbPool::Sqlite(pool), None) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
                 FROM ssh_keys ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await?;
            parse_sqlite_rows(rows)
        }
        (DbPool::Postgres(pool), Some(sub)) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
                 FROM ssh_keys WHERE subject = $1 ORDER BY created_at DESC",
            )
            .bind(sub)
            .fetch_all(pool)
            .await?;
            parse_pg_rows(rows)
        }
        (DbPool::Postgres(pool), None) => {
            let rows = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
                 FROM ssh_keys ORDER BY created_at DESC",
            )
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
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
                 FROM ssh_keys WHERE fingerprint = ?1",
            )
            .bind(fingerprint)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_sqlite_row(&r)).transpose()
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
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
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
                 FROM ssh_keys WHERE id = ?1",
            )
            .bind(id)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_sqlite_row(&r)).transpose()
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT id, subject, name, fingerprint, public_key, permissions_json, created_at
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

fn parse_sqlite_row(r: &sqlx::sqlite::SqliteRow) -> Result<SshKeyRow> {
    let perms_json: String = r.get(5);
    let scope: StoredScope = serde_json::from_str(&perms_json)?;
    Ok(SshKeyRow {
        id: r.get(0),
        subject: r.get(1),
        name: r.get(2),
        fingerprint: r.get(3),
        public_key: r.get(4),
        scope,
        created_at: r.get(6),
    })
}

fn parse_sqlite_rows(rows: Vec<sqlx::sqlite::SqliteRow>) -> Result<Vec<SshKeyRow>> {
    rows.iter().map(parse_sqlite_row).collect()
}

fn parse_pg_row(r: &sqlx::postgres::PgRow) -> Result<SshKeyRow> {
    let perms_json: String = r.get(5);
    let scope: StoredScope = serde_json::from_str(&perms_json)?;
    Ok(SshKeyRow {
        id: r.get(0),
        subject: r.get(1),
        name: r.get(2),
        fingerprint: r.get(3),
        public_key: r.get(4),
        scope,
        created_at: r.get(6),
    })
}

fn parse_pg_rows(rows: Vec<sqlx::postgres::PgRow>) -> Result<Vec<SshKeyRow>> {
    rows.iter().map(parse_pg_row).collect()
}
