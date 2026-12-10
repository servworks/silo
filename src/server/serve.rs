use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use axum::Router;
use clap::{Args, ValueEnum};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_http::trace::TraceLayer;

use crate::server::{AppState, api, config::Config, s3};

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

pub fn build_unified_router(state: AppState) -> Router {
    api::control_router()
        .fallback(s3::handle_s3_request)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub fn build_s3_only_router(state: AppState) -> Router {
    Router::new()
        .fallback(s3::handle_s3_request)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub fn build_control_only_router(state: AppState) -> Router {
    api::control_router()
        .layer(TraceLayer::new_for_http())
        .with_state(state)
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

    if let Some(ctrl_addr) = control_listen {
        let ctrl_router = build_control_only_router(state.clone());
        let s3_router = build_s3_only_router(state.clone());
        let ctrl_listener = TcpListener::bind(ctrl_addr)
            .await
            .with_context(|| format!("binding control listener on {ctrl_addr}"))?;
        let s3_listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding S3 listener on {listen}"))?;
        tracing::info!(%listen, %ctrl_addr, "silo server listening (split mode)");
        let ctrl_task = tokio::spawn(async move {
            let _ = axum::serve(
                ctrl_listener,
                ctrl_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await;
        });
        serve_http_or_tls(s3_listener, s3_router, tls_acceptor).await?;
        let _ = ctrl_task.await;
    } else {
        let router = build_unified_router(state);
        let listener = TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding unified listener on {listen}"))?;
        tracing::info!(%listen, "silo server listening (unified mode)");
        serve_http_or_tls(listener, router, tls_acceptor).await?;
    }
    Ok(())
}

async fn serve_http_or_tls(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    match tls {
        None => {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
            Ok(())
        }
        Some(acceptor) => {
            use hyper_util::{
                rt::{TokioExecutor, TokioIo},
                server::conn::auto::Builder as AutoBuilder,
            };
            use tower::Service;

            let mut make_svc = router.into_make_service_with_connect_info::<SocketAddr>();
            let shutdown = shutdown_signal();
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    _ = &mut shutdown => break,
                    accepted = listener.accept() => {
                        let (stream, peer) = accepted?;
                        let acceptor = acceptor.clone();
                        let Ok(svc) = make_svc.call(peer).await;
                        tokio::spawn(async move {
                            let Ok(tls_stream) = acceptor.accept(stream).await else { return };
                            let io = TokioIo::new(tls_stream);
                            let hyper_svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let mut svc = svc.clone();
                                async move {
                                    let req = req.map(axum::body::Body::new);
                                    svc.call(req).await
                                }
                            });
                            let _ = AutoBuilder::new(TokioExecutor::new())
                                .serve_connection(io, hyper_svc)
                                .await;
                        });
                    }
                }
            }
            Ok(())
        }
    }
}

fn load_tls_acceptor(cfg: &crate::server::config::TlsConfig) -> Result<TlsAcceptor> {
    let cert_bytes = std::fs::read(&cfg.cert_file)
        .with_context(|| format!("reading TLS cert {}", cfg.cert_file.display()))?;
    let key_bytes = std::fs::read(&cfg.key_file)
        .with_context(|| format!("reading TLS key {}", cfg.key_file.display()))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_bytes.as_slice())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing TLS certificates")?;
    let key = rustls_pemfile::private_key(&mut key_bytes.as_slice())
        .context("parsing TLS private key")?
        .context("no private key found in TLS key file")?;
    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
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
