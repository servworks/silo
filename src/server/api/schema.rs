//! OpenAPI 3.1 schema endpoint (`GET /api/v1/schema`) for `silo`.

use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

use crate::server::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/v1/schema", get(openapi_schema))
}

async fn openapi_schema() -> Json<Value> {
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Servworks Silo API",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "paths": {
            "/healthz": { "get": { "summary": "Liveness probe" } },
            "/health": { "get": { "summary": "Liveness probe alias" } },
            "/readyz": { "get": { "summary": "Readiness probe (database and storage)" } },
            "/metrics": { "get": { "summary": "Prometheus metrics" } },
            "/api/v1/schema": { "get": { "summary": "OpenAPI 3.1 schema" } },
            "/api/v1/auth/whoami": { "get": { "summary": "Inspect caller identity" } },
            "/api/v1/auth/cli-login": { "get": { "summary": "Start CLI browser login" } },
            "/api/v1/auth/cli-exchange": { "post": { "summary": "Exchange CLI login code for PQ JWS" } },
            "/api/v1/auth/ssh-keys": { "get": { "summary": "List SSH keys" }, "post": { "summary": "Register scoped SSH key" } },
            "/api/v1/auth/ssh-keys/{id}": { "delete": { "summary": "Delete SSH key" } },
            "/api/v1/auth/ssh/challenge": { "post": { "summary": "Request SSH login challenge" } },
            "/api/v1/auth/ssh/verify": { "post": { "summary": "Verify SSH signature and issue PQ JWS" } },
            "/api/v1/auth/s3-credentials": { "post": { "summary": "Mint ephemeral STS S3 SigV4 credentials" } },
            "/api/v1/internal/revocations": { "post": { "summary": "Receive revocation webhook" } },
            "/api/v1/tokens": { "get": { "summary": "List tokens" }, "post": { "summary": "Create PQ JWS token (admin)" } },
            "/api/v1/tokens/{jti}": { "get": { "summary": "Get token metadata" }, "delete": { "summary": "Revoke token" } },
            "/api/v1/tokens/{jti}/rotate": { "post": { "summary": "Rotate token and revoke previous JTI" } },
            "/api/v1/keys": { "get": { "summary": "List S3 access keys" }, "post": { "summary": "Create long-lived S3 access key" } },
            "/api/v1/keys/{access_key_id}": { "delete": { "summary": "Revoke S3 access key" } },
            "/api/v1/buckets": { "get": { "summary": "List visible buckets with metadata" } },
            "/api/v1/buckets/{name}": { "get": { "summary": "Show bucket metadata and usage" }, "patch": { "summary": "Update bucket public_read or quota_bytes" } },
            "/api/v1/admin/heal": { "post": { "summary": "Trigger storage scrub/heal pass (admin)" } },
            "/api/v1/admin/topology": { "get": { "summary": "Inspect storage drive topology (admin)" } }
        }
    }))
}
