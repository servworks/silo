use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use clap::{Args, ValueEnum};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto::Builder as AutoBuilder, graceful::GracefulShutdown},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::MissedTickBehavior,
};
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tower_http::trace::TraceLayer;

use crate::server::{
    AppState, api,
    auth::proxy::{SingleHeaderError, get_single_header},
    config::{Config, StorageConfig, resolve_credential_path},
    db::{s3_keys, tokens},
    s3,
    storage::LifecycleReport,
};

const MAX_CONCURRENT_CONNECTIONS: usize = 4096;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);
const LIFECYCLE_INTERVAL: Duration = Duration::from_secs(3600);
const REVOCATIONS_POLL_INTERVAL: Duration = Duration::from_secs(30);
const EXPIRED_UPLOAD_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ServeMode {
    Monolithic,
    CheckConfig,
    Heal,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[arg(long, value_enum, default_value = "monolithic")]
    pub mode: ServeMode,
}

fn safe_trace_layer() -> TraceLayer<
    tower_http::classify::SharedClassifier<tower_http::classify::ServerErrorsAsFailures>,
    impl Fn(&axum::http::Request<Body>) -> tracing::Span + Clone,
> {
    TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<Body>| {
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path(),
            version = ?req.version(),
        )
    })
}

fn extract_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return None;
        }
        let valid_suffix = suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if !valid_suffix {
            return None;
        }
        return Some(format!("[{}]", host.to_ascii_lowercase()));
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return None;
    }
    let host = match trimmed.rsplit_once(':') {
        Some((h, port)) => {
            if h.is_empty()
                || h.contains(':')
                || port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            h
        }
        None => trimmed,
    };
    if host.starts_with('.')
        || host.ends_with("..")
        || host.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'@' | b'\\')
        })
    {
        return None;
    }
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    Some(normalized)
}

fn is_loopback_hostname(hostname: &str) -> bool {
    if hostname == "localhost" {
        return true;
    }
    let bare = hostname
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(hostname);
    bare.parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

pub fn is_host_allowed(raw_host: &str, allowed_hosts: &[String], s3_domain: Option<&str>) -> bool {
    let Some(hostname) = extract_hostname(raw_host) else {
        return false;
    };
    if allowed_hosts.is_empty() {
        return true;
    }
    let normalized_full = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();

    for entry in allowed_hosts {
        let trimmed = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == normalized_full || trimmed == hostname {
            return true;
        }
    }

    if let Some(domain) = s3_domain {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !d.is_empty()
            && (hostname == d
                || hostname
                    .strip_suffix(&format!(".{d}"))
                    .is_some_and(|prefix| {
                        !prefix.is_empty()
                            && !prefix.starts_with('.')
                            && !prefix.ends_with('.')
                            && !prefix.contains("..")
                    }))
        {
            return true;
        }
    }
    false
}

async fn enforce_host_policy(
    state: AppState,
    req: Request,
    next: Next,
    control_only: bool,
) -> Response {
    let header_host = match get_single_header(req.headers(), header::HOST) {
        Ok(h) => h,
        Err(SingleHeaderError::Duplicate | SingleHeaderError::InvalidUtf8) => {
            return (StatusCode::BAD_REQUEST, "invalid Host header").into_response();
        }
    };
    let uri_authority = req.uri().authority().map(|a| a.as_str());
    if let (Some(h), Some(a)) = (header_host, uri_authority)
        && !h.trim().eq_ignore_ascii_case(a.trim())
    {
        return (
            StatusCode::BAD_REQUEST,
            "conflicting Host header and request authority",
        )
            .into_response();
    }

    if state.config.allowed_hosts.is_empty() {
        return next.run(req).await;
    }
    let Some(host) = header_host.or(uri_authority) else {
        return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
    };
    let Some(hostname) = extract_hostname(host) else {
        return (StatusCode::BAD_REQUEST, "invalid Host header").into_response();
    };
    if control_only && is_loopback_hostname(&hostname) {
        return next.run(req).await;
    }
    let s3_domain = if control_only {
        None
    } else {
        state.config.s3_domain.as_deref()
    };
    if !is_host_allowed(host, &state.config.allowed_hosts, s3_domain) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    next.run(req).await
}

async fn enforce_allowed_hosts(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    enforce_host_policy(state, req, next, false).await
}

async fn enforce_control_allowed_hosts(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    enforce_host_policy(state, req, next, true).await
}

pub fn build_unified_router(state: AppState) -> Router {
    api::control_router()
        .fallback(s3::handle_s3_request)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_allowed_hosts,
        ))
        .layer(safe_trace_layer())
        .with_state(state)
}

pub fn build_s3_only_router(state: AppState) -> Router {
    Router::new()
        .fallback(s3::handle_s3_request)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_allowed_hosts,
        ))
        .layer(safe_trace_layer())
        .with_state(state)
}

pub fn build_control_only_router(state: AppState) -> Router {
    api::control_router()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_control_allowed_hosts,
        ))
        .layer(safe_trace_layer())
        .with_state(state)
}

pub fn revocation_cursor_path(database_url: &str) -> Option<PathBuf> {
    let rest = database_url
        .strip_prefix("sqlite://")
        .or_else(|| database_url.strip_prefix("sqlite:"))?;
    let path_str = rest.split('?').next().unwrap_or("").trim();
    if path_str.is_empty() || path_str == ":memory:" {
        return None;
    }
    let db_path = PathBuf::from(path_str);
    Some(match db_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("revocations.cursor"),
        _ => PathBuf::from("revocations.cursor"),
    })
}

pub async fn run_lifecycle_pass(state: &AppState) -> Result<LifecycleReport> {
    let report = state.storage.run_lifecycle_pass().await?;
    if report.expired_objects > 0 || report.aborted_uploads > 0 {
        tracing::info!(
            expired_objects = report.expired_objects,
            aborted_uploads = report.aborted_uploads,
            "S3 lifecycle expiration pass completed"
        );
    }
    Ok(report)
}

fn spawn_background_tasks(
    state: &AppState,
    shutdown_rx: &watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();

    if let Some(ref token_cfg) = state.config.auth.token {
        if let Some(ref verifier) = state.token_verifier
            && let Some(jwks_url) = token_cfg
                .jwks_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
        {
            let jwks_handle = verifier.spawn_jwks_refresher(
                jwks_url.to_owned(),
                Duration::from_secs(token_cfg.jwks_refresh_secs),
            );
            let mut rx = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                let _ = rx.changed().await;
                jwks_handle.abort();
                let _ = jwks_handle.await;
            }));
        }

        if let Some(rev_url) = token_cfg
            .revocations_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
        {
            let db = state.db.clone();
            let cursor_path = revocation_cursor_path(&state.config.database.url);
            let poller_handle = oath::revocation::spawn_revocation_poller_with_cursor(
                oath::revocation::RevocationPollerConfig::new(
                    rev_url.to_owned(),
                    None,
                    token_cfg.revocations_bearer_token_file.clone(),
                    REVOCATIONS_POLL_INTERVAL,
                ),
                cursor_path,
                move |entries| {
                    let db = db.clone();
                    async move {
                        for entry in entries {
                            let jti = entry.jti.trim();
                            if jti.is_empty() {
                                continue;
                            }
                            tokens::revoke_with_metadata(
                                &db,
                                jti,
                                (!entry.subject.is_empty()).then_some(entry.subject.as_str()),
                                (entry.expires_at > 0).then_some(entry.expires_at),
                            )
                            .await?;
                        }
                        Ok(())
                    }
                },
            );
            let mut rx = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                let _ = rx.changed().await;
                poller_handle.abort();
                let _ = poller_handle.await;
            }));
        }
    }

    if let StorageConfig::Ecstore {
        heal_interval: Some(interval_dur),
        ..
    } = &state.config.storage
        && !interval_dur.is_zero()
    {
        let storage = state.storage.clone();
        let heal_lock = Arc::clone(&state.heal_lock);
        let dur = *interval_dur;
        let mut rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(dur);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    _ = ticker.tick() => {
                        let Ok(_guard) = heal_lock.try_lock() else {
                            tracing::info!("skipping periodic ecstore heal; heal already in progress");
                            continue;
                        };
                        match storage.heal(None).await {
                            Ok(report) => tracing::info!(
                                objects_scanned = report.objects_scanned,
                                objects_healed = report.objects_healed,
                                shards_repaired = report.shards_repaired,
                                objects_failed = report.objects_failed,
                                "periodic ecstore heal completed"
                            ),
                            Err(err) => tracing::error!(error = %err, "periodic ecstore heal failed"),
                        }
                    }
                }
            }
        }));
    }

    let lifecycle_interval = state
        .config
        .lifecycle_interval
        .unwrap_or(LIFECYCLE_INTERVAL);
    if !lifecycle_interval.is_zero() {
        let lifecycle_state = state.clone();
        let mut rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(lifecycle_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = run_lifecycle_pass(&lifecycle_state).await {
                            tracing::warn!(error = %err, "periodic S3 lifecycle expiration pass failed");
                        }
                    }
                }
            }
        }));
    }

    let storage = state.storage.clone();
    let db = state.db.clone();
    let mut rx = shutdown_rx.clone();
    handles.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(MAINTENANCE_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                _ = ticker.tick() => {
                    let reaped_uploads = storage.gc_expired_uploads(EXPIRED_UPLOAD_MAX_AGE).await;
                    let pruned_ephemeral = s3_keys::prune_expired_ephemeral(&db).await.unwrap_or(0);
                    let pruned_tokens = tokens::prune_expired_non_revoked(&db).await.unwrap_or(0);
                    if reaped_uploads > 0 || pruned_ephemeral > 0 || pruned_tokens > 0 {
                        tracing::info!(
                            reaped_uploads,
                            pruned_ephemeral,
                            pruned_tokens,
                            "periodic maintenance cleanup completed"
                        );
                    }
                }
            }
        }
    }));

    handles
}

pub async fn run(config_path: Option<PathBuf>, args: ServeArgs) -> Result<()> {
    let path = config_path
        .or_else(|| std::env::var_os("SILO_SERVER_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("server.toml"));
    let cfg = Config::load(&path)?;

    match args.mode {
        ServeMode::CheckConfig => {
            cfg.validate()?;
            eprintln!("Configuration {} is valid", path.display());
            return Ok(());
        }
        ServeMode::Heal => {
            let state = AppState::initialize(cfg).await?;
            let report = state.storage.heal(None).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        ServeMode::Monolithic => {}
    }

    let state = AppState::initialize(cfg).await?;
    let listen = state.config.listen;
    let control_listen = state.config.control_listen;
    let tls_acceptor = state
        .config
        .tls
        .as_ref()
        .map(load_tls_acceptor)
        .transpose()?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let bg_tasks = spawn_background_tasks(&state, &shutdown_rx);

    let serve_result = if let Some(ctrl_addr) = control_listen {
        let ctrl_router = build_control_only_router(state.clone());
        let s3_router = build_s3_only_router(state.clone());
        let ctrl_listener = TcpListener::bind(ctrl_addr)
            .await
            .with_context(|| format!("binding control listener on {ctrl_addr}"))?;
        let s3_listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding S3 listener on {listen}"))?;
        tracing::info!(%listen, %ctrl_addr, "silo server listening (split mode)");

        let ctrl_shutdown = shutdown_rx.clone();
        let s3_shutdown = shutdown_rx.clone();
        let ctrl_tls = if ctrl_addr.ip().to_canonical().is_loopback() {
            None
        } else {
            tls_acceptor.clone()
        };
        let ctrl_fail_tx = shutdown_tx.clone();
        let s3_fail_tx = shutdown_tx.clone();

        let ctrl_fut = async move {
            let res = serve_http_or_tls(ctrl_listener, ctrl_router, ctrl_tls, ctrl_shutdown).await;
            let _ = ctrl_fail_tx.send(true);
            res
        };
        let s3_fut = async move {
            let res = serve_http_or_tls(s3_listener, s3_router, tls_acceptor, s3_shutdown).await;
            let _ = s3_fail_tx.send(true);
            res
        };
        let (ctrl_res, s3_res) = tokio::join!(ctrl_fut, s3_fut);
        ctrl_res.and(s3_res)
    } else {
        let router = build_unified_router(state);
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding unified listener on {listen}"))?;
        tracing::info!(%listen, "silo server listening (unified mode)");
        serve_http_or_tls(listener, router, tls_acceptor, shutdown_rx.clone()).await
    };

    let _ = shutdown_tx.send(true);
    signal_task.abort();
    for handle in bg_tasks {
        let _ = handle.await;
    }

    serve_result
}

fn hyper_auto_builder() -> AutoBuilder<TokioExecutor> {
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
    builder
}

pub async fn serve_http_or_tls(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let graceful = GracefulShutdown::new();
    let mut make_svc = router.into_make_service_with_connect_info::<SocketAddr>();

    loop {
        if *shutdown.borrow() {
            break;
        }
        let permit = tokio::select! {
            _ = shutdown.changed() => break,
            res = Arc::clone(&semaphore).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let accepted = tokio::select! {
            _ = shutdown.changed() => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };

        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                drop(permit);
                tracing::warn!(error = %err, "TCP accept error; backing off");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };

        let Ok(svc) = make_svc.call(peer).await;
        let tls = tls.clone();
        let watcher = graceful.watcher();

        tokio::spawn(async move {
            let _permit = permit;
            let hyper_svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let mut svc = svc.clone();
                    async move {
                        let req = req.map(Body::new);
                        svc.call(req).await
                    }
                });
            let builder = hyper_auto_builder();
            match tls {
                Some(acceptor) => {
                    let tls_stream =
                        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                            .await
                        {
                            Ok(Ok(s)) => s,
                            Ok(Err(err)) => {
                                tracing::debug!(error = %err, %peer, "TLS handshake failed");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!(%peer, "TLS handshake timed out");
                                return;
                            }
                        };
                    let io = TokioIo::new(tls_stream);
                    let conn = builder.serve_connection_with_upgrades(io, hyper_svc);
                    let _ = watcher.watch(conn).await;
                }
                None => {
                    let io = TokioIo::new(stream);
                    let conn = builder.serve_connection_with_upgrades(io, hyper_svc);
                    let _ = watcher.watch(conn).await;
                }
            }
        });
    }

    drop(listener);
    if tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("graceful connection drain timed out after 15s");
    }
    Ok(())
}

pub fn load_tls_acceptor(cfg: &crate::server::config::TlsConfig) -> Result<TlsAcceptor> {
    oath::tls::install_pq_crypto_provider();
    let cert_path = resolve_credential_path(&cfg.cert_file);
    let key_path = resolve_credential_path(&cfg.key_file);
    oath::tls::load_tls_acceptor(&cert_path, &key_path)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_hosts_and_s3_domain_matching() {
        let allowed = vec!["silo.example.com".to_owned(), "[::1]:9000".to_owned()];
        assert!(is_host_allowed(
            "silo.example.com",
            &allowed,
            Some("s3.example.com")
        ));
        assert!(is_host_allowed(
            "silo.example.com:9000",
            &allowed,
            Some("s3.example.com")
        ));
        assert!(is_host_allowed(
            "bucket.s3.example.com:9000",
            &allowed,
            Some("s3.example.com")
        ));
        assert!(is_host_allowed(
            "s3.example.com",
            &allowed,
            Some("s3.example.com")
        ));
        assert!(is_host_allowed("[::1]:9000", &allowed, None));
        assert!(!is_host_allowed(
            "evil.example.com",
            &allowed,
            Some("s3.example.com")
        ));
        assert!(!is_host_allowed(
            "evils3.example.com",
            &allowed,
            Some("s3.example.com")
        ));
        assert!(!is_host_allowed(
            ".s3.example.com",
            &allowed,
            Some("s3.example.com")
        ));
    }

    #[test]
    fn revocation_cursor_path_resolves_for_sqlite_files_only() {
        assert_eq!(
            revocation_cursor_path("sqlite:///var/lib/silo/silo.db?mode=rwc"),
            Some(PathBuf::from("/var/lib/silo/revocations.cursor"))
        );
        assert_eq!(
            revocation_cursor_path("sqlite:local.db"),
            Some(PathBuf::from("revocations.cursor"))
        );
        assert_eq!(revocation_cursor_path("sqlite::memory:"), None);
        assert_eq!(
            revocation_cursor_path("postgres://user:pass@localhost/silo"),
            None
        );
    }
}
