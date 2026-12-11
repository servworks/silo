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

const BUCKETS_LIST_LIMIT: i64 = 10_000;

pub async fn upsert(db: &DbPool, name: &str, owner_sub: &str) -> Result<()> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    match db {
        DbPool::Sqlite(pool) => {
            sqlx::query(
                "INSERT INTO buckets (name, owner_sub, public_read, quota_bytes, created_at)
                 VALUES (?1, ?2, 0, NULL, ?3)
                 ON CONFLICT(name) DO UPDATE SET
                     owner_sub = excluded.owner_sub,
                     public_read = 0,
                     quota_bytes = NULL,
                     created_at = excluded.created_at",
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
                 ON CONFLICT(name) DO UPDATE SET
                     owner_sub = excluded.owner_sub,
                     public_read = FALSE,
                     quota_bytes = NULL,
                     created_at = excluded.created_at",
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
            row.map(|r| parse_sqlite_bucket(&r)).transpose()
        }
        DbPool::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at FROM buckets WHERE name = $1",
            )
            .bind(name)
            .fetch_optional(pool)
            .await?;
            row.map(|r| parse_pg_bucket(&r)).transpose()
        }
    }
}

pub async fn list(db: &DbPool) -> Result<Vec<BucketRow>> {
    match db {
        DbPool::Sqlite(pool) => {
            let rows = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at
                 FROM buckets ORDER BY name LIMIT ?1",
            )
            .bind(BUCKETS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter().map(parse_sqlite_bucket).collect()
        }
        DbPool::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT name, owner_sub, public_read, quota_bytes, created_at
                 FROM buckets ORDER BY name LIMIT $1",
            )
            .bind(BUCKETS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter().map(parse_pg_bucket).collect()
        }
    }
}

pub async fn list_public_read(db: &DbPool) -> Result<Vec<String>> {
    match db {
        DbPool::Sqlite(pool) => {
            let rows = sqlx::query(
                "SELECT name FROM buckets WHERE public_read != 0 ORDER BY name LIMIT ?1",
            )
            .bind(BUCKETS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter()
                .map(|r| Ok(r.try_get::<String, _>(0)?))
                .collect()
        }
        DbPool::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT name FROM buckets WHERE public_read = TRUE ORDER BY name LIMIT $1",
            )
            .bind(BUCKETS_LIST_LIMIT)
            .fetch_all(pool)
            .await?;
            rows.iter()
                .map(|r| Ok(r.try_get::<String, _>(0)?))
                .collect()
        }
    }
}

pub async fn update(
    db: &DbPool,
    name: &str,
    public_read: Option<bool>,
    quota_bytes: Option<Option<i64>>,
) -> Result<bool> {
    let set_public = public_read.is_some();
    let public_val = public_read.unwrap_or(false);
    let set_quota = quota_bytes.is_some();
    let quota_val = quota_bytes.flatten();
    let affected = match db {
        DbPool::Sqlite(pool) => sqlx::query(
            "UPDATE buckets
             SET public_read = CASE WHEN ?1 != 0 THEN ?2 ELSE public_read END,
                 quota_bytes = CASE WHEN ?3 != 0 THEN ?4 ELSE quota_bytes END
             WHERE name = ?5",
        )
        .bind(if set_public { 1i64 } else { 0i64 })
        .bind(if public_val { 1i64 } else { 0i64 })
        .bind(if set_quota { 1i64 } else { 0i64 })
        .bind(quota_val)
        .bind(name)
        .execute(pool)
        .await?
        .rows_affected(),
        DbPool::Postgres(pool) => sqlx::query(
            "UPDATE buckets
             SET public_read = CASE WHEN $1 THEN $2 ELSE public_read END,
                 quota_bytes = CASE WHEN $3 THEN $4 ELSE quota_bytes END
             WHERE name = $5",
        )
        .bind(set_public)
        .bind(public_val)
        .bind(set_quota)
        .bind(quota_val)
        .bind(name)
        .execute(pool)
        .await?
        .rows_affected(),
    };
    Ok(affected > 0)
}

pub async fn set_public_read(db: &DbPool, name: &str, public_read: bool) -> Result<bool> {
    update(db, name, Some(public_read), None).await
}

pub async fn set_quota(db: &DbPool, name: &str, quota_bytes: Option<i64>) -> Result<bool> {
    update(db, name, None, Some(quota_bytes)).await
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

fn parse_sqlite_bucket(r: &sqlx::sqlite::SqliteRow) -> Result<BucketRow> {
    Ok(BucketRow {
        name: r.try_get(0)?,
        owner_sub: r.try_get(1)?,
        public_read: r.try_get::<i64, _>(2)? != 0,
        quota_bytes: r.try_get(3)?,
        created_at: r.try_get(4)?,
    })
}

fn parse_pg_bucket(r: &sqlx::postgres::PgRow) -> Result<BucketRow> {
    Ok(BucketRow {
        name: r.try_get(0)?,
        owner_sub: r.try_get(1)?,
        public_read: r.try_get(2)?,
        quota_bytes: r.try_get(3)?,
        created_at: r.try_get(4)?,
    })
}
