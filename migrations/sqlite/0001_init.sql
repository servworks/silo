CREATE TABLE IF NOT EXISTS tokens (
    jti              TEXT PRIMARY KEY,
    name             TEXT NOT NULL DEFAULT '',
    subject          TEXT NOT NULL,
    alg              TEXT NOT NULL DEFAULT '',
    parent_jti       TEXT,
    permissions_json TEXT,
    expires_at       INTEGER NOT NULL,
    revoked          INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_subject ON tokens(subject);
CREATE INDEX IF NOT EXISTS idx_tokens_parent_jti ON tokens(parent_jti);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id               TEXT PRIMARY KEY,
    subject          TEXT NOT NULL,
    name             TEXT NOT NULL,
    fingerprint      TEXT NOT NULL UNIQUE,
    public_key       TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    parent_jti       TEXT,
    expires_at       INTEGER,
    created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ssh_keys_subject ON ssh_keys(subject);
CREATE INDEX IF NOT EXISTS idx_ssh_keys_parent_jti ON ssh_keys(parent_jti);

CREATE TABLE IF NOT EXISTS s3_access_keys (
    access_key_id      TEXT PRIMARY KEY,
    subject            TEXT NOT NULL,
    name               TEXT NOT NULL,
    secret_ciphertext  BLOB NOT NULL,
    secret_nonce       BLOB NOT NULL,
    kek_version        INTEGER NOT NULL DEFAULT 1,
    permissions_json   TEXT NOT NULL,
    is_ephemeral       INTEGER NOT NULL DEFAULT 0,
    parent_jti         TEXT,
    session_token_hash BLOB,
    expires_at         INTEGER,
    revoked            INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    last_used_at       INTEGER
);
CREATE INDEX IF NOT EXISTS idx_s3_keys_subject ON s3_access_keys(subject);
CREATE INDEX IF NOT EXISTS idx_s3_keys_parent_jti ON s3_access_keys(parent_jti);
CREATE INDEX IF NOT EXISTS idx_s3_keys_expires ON s3_access_keys(expires_at);

CREATE TABLE IF NOT EXISTS buckets (
    name         TEXT PRIMARY KEY,
    owner_sub    TEXT NOT NULL,
    public_read  INTEGER NOT NULL DEFAULT 0,
    quota_bytes  INTEGER,
    created_at   INTEGER NOT NULL
);
