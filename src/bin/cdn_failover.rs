use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use tracing::{error, info, warn};

use echovr_cdn_publisher::audit::AuditLog;
use echovr_cdn_publisher::failover::{
    build_api_client, build_download_client, FailoverConfig, FailoverSyncer,
};
use echovr_cdn_publisher::manifest::{push_matches_branch, verify_github_signature};

struct AppState {
    cfg: FailoverConfig,
    syncer: Arc<FailoverSyncer>,
    audit: Arc<AuditLog>,
    trigger_notify: Arc<Notify>,
    pending_trigger: Mutex<Option<(String, bool)>>,
}

impl AppState {
    async fn schedule_sync(&self, source: &str, force: bool) {
        let mut guard = self.pending_trigger.lock().await;
        match guard.as_mut() {
            Some((existing_src, existing_force)) => {
                *existing_src = source.to_string();
                *existing_force = *existing_force || force;
            }
            None => {
                *guard = Some((source.to_string(), force));
            }
        }
        drop(guard);
        self.trigger_notify.notify_one();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cdn_failover=info,echovr_cdn_publisher=info".into()),
        )
        .init();

    let config_path = parse_config_path();
    let cfg = FailoverConfig::load(&config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;

    let audit = Arc::new(AuditLog::new(cfg.audit_log_path.clone()));
    let api_http = build_api_client()?;
    let download_http = build_download_client(cfg.download_timeout_secs)?;
    let syncer = Arc::new(FailoverSyncer::new(
        cfg.clone(),
        Arc::clone(&audit),
        api_http,
        download_http,
    ));

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        syncer: Arc::clone(&syncer),
        audit,
        trigger_notify: Arc::new(Notify::new()),
        pending_trigger: Mutex::new(None),
    });

    // Serialized sync worker with automatic short retry backoff when the primary CDN
    // hasn't finished promoting a newly merged file yet.
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            st.schedule_sync("startup", true).await;

            loop {
                let next = { st.pending_trigger.lock().await.take() };
                let Some((source, force)) = next else {
                    st.trigger_notify.notified().await;
                    continue;
                };

                if source == "github-webhook" {
                    let delay = st.syncer.webhook_delay();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }

                let mut retry_idx = 0usize;
                loop {
                    match st.syncer.sync_from_github(&source, force || retry_idx > 0).await {
                        Ok(status) => {
                            if !status.needs_retry() {
                                if !status.synced_last_run.is_empty()
                                    || !status.trashed_last_run.is_empty()
                                    || source == "startup"
                                {
                                    info!(
                                        source = %source,
                                        synced = status.synced_last_run.len(),
                                        trashed = status.trashed_last_run.len(),
                                        live = status.manifest_files.len(),
                                        "failover sync complete"
                                    );
                                }
                                break;
                            }

                            let delays = st.syncer.retry_delays();
                            if retry_idx < delays.len() {
                                let wait_secs = delays[retry_idx];
                                retry_idx += 1;
                                warn!(
                                    pending = ?status.pending_files,
                                    locked_trash = ?status.locked_trash_files,
                                    wait_secs,
                                    "some files pending or locked; scheduling retry"
                                );
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                                    _ = st.trigger_notify.notified() => {
                                        // New webhook/poll arrived; reset retry schedule.
                                        break;
                                    }
                                }
                            } else {
                                warn!(
                                    pending = ?status.pending_files,
                                    locked_trash = ?status.locked_trash_files,
                                    "files still pending or locked; will retry on next poll/webhook"
                                );
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(source = %source, "failover manifest sync failed: {e:#}");
                            break;
                        }
                    }
                }
            }
        });
    }

    // Background polling fallback (ETag conditional GET; 304 Not Modified doesn't burn GitHub quota).
    if cfg.github.poll_interval_secs > 0 {
        let st = Arc::clone(&state);
        let interval = Duration::from_secs(cfg.github.poll_interval_secs);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let needs_retry = st.syncer.status().await.needs_retry();
                st.schedule_sync("poll", needs_retry).await;
            }
        });
    }

    let addr: SocketAddr = cfg
        .bind_addr
        .parse()
        .with_context(|| format!("invalid bind_addr '{}'", cfg.bind_addr))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind {addr}"))?;

    info!(
        bind = %addr,
        primary = %cfg.primary_cdn_base_url,
        cdn_dir = %cfg.cdn_files_dir.display(),
        repo = %format!("{}/{} ({})", cfg.github.owner, cfg.github.repo, cfg.github.branch),
        "EchoVR CDN Failover Mirror listening"
    );

    loop {
        tokio::select! {
            accept = listener.accept() => {
                let (stream, peer) = match accept {
                    Ok(v) => v,
                    Err(e) => {
                        error!("TCP accept error: {e}");
                        continue;
                    }
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| handle_request(req, Arc::clone(&st)));
                    if let Err(e) = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await
                    {
                        warn!(%peer, "connection error: {e}");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                break;
            }
        }
    }

    Ok(())
}

fn parse_config_path() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" || arg == "-c" {
            if let Some(p) = args.next() {
                return PathBuf::from(p);
            }
        }
    }
    if let Ok(env_path) = std::env::var("CDN_FAILOVER_CONFIG") {
        if !env_path.trim().is_empty() {
            return PathBuf::from(env_path);
        }
    }
    PathBuf::from("failoverconfig.json")
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> std::result::Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let resp = route(req, state).await;
    Ok(resp)
}

async fn route(req: Request<Incoming>, state: Arc<AppState>) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    match (&method, path.as_str()) {
        (&Method::GET, "/healthz") => text_response(StatusCode::OK, "ok"),
        (&Method::GET, "/status") => {
            let status = state.syncer.status().await;
            let audit = state.audit.read_recent(25);
            json_response(StatusCode::OK, json!({ "sync": status, "audit": audit }))
        }
        (&Method::POST, "/webhooks/github") => handle_github_webhook(req, &state).await,
        _ => text_response(StatusCode::NOT_FOUND, "Not Found"),
    }
}

async fn handle_github_webhook(
    req: Request<Incoming>,
    state: &Arc<AppState>,
) -> Response<Full<Bytes>> {
    let event = req
        .headers()
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let sig = req
        .headers()
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let body = match read_body_limited(req.into_body(), 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(code) => return json_error(code, "Webhook payload too large or unreadable"),
    };

    if !verify_github_signature(&state.cfg.github.webhook_secret, &body, sig.as_deref()) {
        warn!("rejected GitHub webhook with invalid signature");
        return json_error(StatusCode::UNAUTHORIZED, "Invalid webhook signature");
    }

    if event == "ping" {
        state
            .audit
            .record("webhook_ping", "github", "failover webhook verified");
        return json_response(StatusCode::OK, json!({ "ok": true, "event": "ping" }));
    }

    if event == "push" {
        if !push_matches_branch(&body, &state.cfg.github.branch) {
            return json_response(
                StatusCode::OK,
                json!({ "ok": true, "ignored": "different branch" }),
            );
        }
        state.audit.record(
            "webhook_push",
            "github",
            format!("push to {}", state.cfg.github.branch),
        );
        state.schedule_sync("github-webhook", true).await;
        return json_response(
            StatusCode::ACCEPTED,
            json!({ "ok": true, "sync": "triggered" }),
        );
    }

    json_response(StatusCode::OK, json!({ "ok": true, "ignored": event }))
}

async fn read_body_limited(
    mut body: Incoming,
    limit: usize,
) -> std::result::Result<Bytes, StatusCode> {
    let mut buf = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf.freeze())
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn json_error(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, json!({ "error": message }))
}

fn text_response(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from_static(text.as_bytes())))
        .unwrap()
}
