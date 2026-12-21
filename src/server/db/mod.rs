pub mod buckets;
pub mod s3_keys;
pub mod ssh_keys;
pub mod tokens;

use std::{str::FromStr, time::Duration};

use anyhow::{Context, Result, bail};
use sqlx::{
    PgPool, SqlitePool,
    postgres::PgPoolOptions,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

const SQLITE_INIT_SQL: &str = include_str!("../../../migrations/sqlite/0001_init.sql");
const POSTGRES_INIT_SQL: &str = include_str!("../../../migrations/postgres/0001_init.sql");

#[derive(Clone, Debug)]
pub enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl DbPool {
    pub async fn connect(url: &str) -> Result<Self> {
        if url.starts_with("sqlite:") {
            let is_memory = url == "sqlite::memory:" || url.contains(":memory:");
            let opts = SqliteConnectOptions::from_str(url)
                .with_context(|| format!("parsing sqlite URL {url:?}"))?
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .busy_timeout(Duration::from_secs(10))
                .foreign_keys(true);
            let pool = SqlitePoolOptions::new()
                .max_connections(if is_memory { 1 } else { 16 })
                .connect_with(opts)
                .await
                .with_context(|| format!("connecting to sqlite database {url:?}"))?;
            let db = Self::Sqlite(pool);
            db.migrate().await?;
            Ok(db)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            let pool = PgPoolOptions::new()
                .max_connections(32)
                .connect(url)
                .await
                .context("connecting to postgresql database")?;
            let db = Self::Postgres(pool);
            db.migrate().await?;
            Ok(db)
        } else {
            bail!("unsupported database URL scheme; expected sqlite: or postgres://")
        }
    }

    pub async fn migrate(&self) -> Result<()> {
        match self {
            Self::Sqlite(pool) => {
                let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
                for stmt in SQLITE_INIT_SQL.split(';') {
                    let trimmed = stmt.trim();
                    if !trimmed.is_empty() {
                        sqlx::query(trimmed).execute(&mut *tx).await?;
                    }
                }
                let cols = sqlx::query("PRAGMA table_info(tokens)")
                    .fetch_all(&mut *tx)
                    .await?;
                let has_perms = cols.iter().any(|row| {
                    sqlx::Row::try_get::<String, _>(row, 1)
                        .is_ok_and(|name| name == "permissions_json")
                });
                if !has_perms
                    && let Err(err) =
                        sqlx::query("ALTER TABLE tokens ADD COLUMN permissions_json TEXT")
                            .execute(&mut *tx)
                            .await
                {
                    let is_dup = err.as_database_error().is_some_and(|d| {
                        d.message()
                            .to_ascii_lowercase()
                            .contains("duplicate column name")
                    });
                    if !is_dup {
                        return Err(err.into());
                    }
                }
                tx.commit().await?;
            }
            Self::Postgres(pool) => {
                const MIGRATION_LOCK_KEY: i64 = 0x7369_6c6f_6d69_6772;
                let mut tx = pool.begin().await?;
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(MIGRATION_LOCK_KEY)
                    .execute(&mut *tx)
                    .await?;
                for stmt in POSTGRES_INIT_SQL.split(';') {
                    let trimmed = stmt.trim();
                    if !trimmed.is_empty() {
                        sqlx::query(trimmed).execute(&mut *tx).await?;
                    }
                }
                sqlx::query("ALTER TABLE tokens ADD COLUMN IF NOT EXISTS permissions_json TEXT")
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    pub async fn ping(&self) -> Result<()> {
        match self {
            Self::Sqlite(pool) => {
                sqlx::query("SELECT 1").execute(pool).await?;
            }
            Self::Postgres(pool) => {
                sqlx::query("SELECT 1").execute(pool).await?;
            }
        }
        Ok(())
    }
}
