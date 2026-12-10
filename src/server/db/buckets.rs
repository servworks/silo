use anyhow::Result;
use serde::Serialize;
use sqlx::Row;

use crate::server::{db::DbPool, token::unix_now};

#[derive(Debug, Clone, Serialize)]
pub struct BucketRow {
    pub name: String,
    pub owner_sub: String,
    pub public_read: bool,
    pub quota_bytes: Option<i64>,
    pub created_at: i64,
}

pub async fn upsert(db: &DbPool, name: &str, owner_sub: &str) -> Result<()> {
    let now = unix_now() as i64;
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO buckets (name, owner_sub, public_read, quota_bytes, created_at)
                 VALUES (?1, ?2, 0, NULL, ?3)
                 ON CONFLICT(name) DO NOTHING",
            )
            .bind(name)
            .bind(owner_sub)
            .bind(now)
            .execute(pool)
            .await?;
        }
        DbPool::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO buckets (name, owner_sub, public_read, quota_bytes, created_at)
                 VALUES ($1, $2, FALSE, NULL, $3)
                 ON CONFLICT(name) DO NOTHING",
            )
            .bind(name)
            .bind(owner_sub)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

pub async fn get(db: &DbPool, name: &str) -> Result<Option<BucketRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let row = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at FROM buckets WHERE name = ?1",
            )
            .bind(name)
            .fetch_optional(pool)
            .await?;
            Ok(row.map(|r| BucketRow {
                name: r.get(0),
                owner_sub: r.get(1),
                public_read: r.get::<i64, _>(2) != 0,
                quota_bytes: r.get(3),
                created_at: r.get(4),
            }))
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at FROM buckets WHERE name = $1",
            )
            .bind(name)
            .fetch_optional(pool)
            .await?;
            Ok(row.map(|r| BucketRow {
                name: r.get(0),
                owner_sub: r.get(1),
                public_read: r.get(2),
                quota_bytes: r.get(3),
                created_at: r.get(4),
            }))
        }
    }
}

pub async fn list(db: &DbPool) -> Result<Vec<BucketRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let rows = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at FROM buckets ORDER BY name",
            )
            .fetch_all(pool)
            .await?;
            Ok(rows
                .into_iter()
                .map(|r| BucketRow {
                    name: r.get(0),
                    owner_sub: r.get(1),
                    public_read: r.get::<i64, _>(2) != 0,
                    quota_bytes: r.get(3),
                    created_at: r.get(4),
                })
                .collect())
        }
        DbPool::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at FROM buckets ORDER BY name",
            )
            .fetch_all(pool)
            .await?;
            Ok(rows
                .into_iter()
                .map(|r| BucketRow {
                    name: r.get(0),
                    owner_sub: r.get(1),
                    public_read: r.get(2),
                    quota_bytes: r.get(3),
                    created_at: r.get(4),
                })
                .collect())
        }
    }
}

pub async fn set_public_read(db: &DbPool, name: &str, public_read: bool) -> Result<bool> {
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query("UPDATE buckets SET public_read = ?1 WHERE name = ?2")
            .bind(if public_read { 1i64 } else { 0i64 })
            .bind(name)
            .execute(pool)
            .await?
            .rows_affected(),
        DbPool::Postgres(pool) => {
            sqlx::query("UPDATE buckets SET public_read = $1 WHERE name = $2")
                .bind(public_read)
                .bind(name)
                .execute(pool)
                .await?
                .rows_affected()
        }
    };
    Ok(affected > 0)
}

pub async fn set_quota(db: &DbPool, name: &str, quota_bytes: Option<i64>) -> Result<bool> {
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query("UPDATE buckets SET quota_bytes = ?1 WHERE name = ?2")
            .bind(quota_bytes)
            .bind(name)
            .execute(pool)
            .await?
            .rows_affected(),
        DbPool::Postgres(pool) => {
            sqlx::query("UPDATE buckets SET quota_bytes = $1 WHERE name = $2")
                .bind(quota_bytes)
                .bind(name)
                .execute(pool)
                .await?
                .rows_affected()
        }
    };
    Ok(affected > 0)
}

pub async fn delete(db: &DbPool, name: &str) -> Result<bool> {
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query("DELETE FROM buckets WHERE name = ?1")
            .bind(name)
            .execute(pool)
            .await?
            .rows_affected(),
        DbPool::Postgres(pool) => sqlx::query("DELETE FROM buckets WHERE name = $1")
            .bind(name)
            .execute(pool)
            .await?
            .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn is_public_read(db: &DbPool, name: &str) -> Result<bool> {
    Ok(get(db, name).await?.is_some_and(|b| b.public_read))
}
