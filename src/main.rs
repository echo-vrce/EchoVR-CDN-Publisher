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
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::{error, info, warn};
use url::form_urlencoded;

use echovr_cdn_publisher::audit::AuditLog;
use echovr_cdn_publisher::auth::{
    self, authenticate_request, build_authorize_url, clear_cookie, complete_discord_oauth,
    get_cookie, make_cookie, sign_session, verify_csrf, AuthFailure, OAUTH_STATE_COOKIE,
    SESSION_COOKIE,
};
use echovr_cdn_publisher::config::{DiscordConfig, PublisherConfig};
use echovr_cdn_publisher::manifest::{
    push_matches_branch, verify_github_signature, ManifestSyncer, SyncStatus,
};
use echovr_cdn_publisher::staging::StagingStore;

const UI_HTML: &str = include_str!("ui.html");

struct AppState {
    cfg: PublisherConfig,
    http: reqwest::Client,
    staging: StagingStore,
    syncer: ManifestSyncer,
    audit: Arc<AuditLog>,
    retry_locked_notify: Arc<Notify>,
}

impl AppState {
    fn maybe_schedule_locked_retry(&self, status: &SyncStatus) {
        if status.has_locked() {
            self.retry_locked_notify.notify_one();
        }
    }
}

#[derive(Debug, Deserialize)]
struct InitUploadBody {
    suggested_path: String,
    filename: String,
    total_size: u64,
    total_chunks: u32,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cdn_publisher=info,echovr_cdn_publisher=info".into()),
        )
        .init();

    let config_path = parse_config_path();
    let cfg = PublisherConfig::load(&config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;

    // Validate `discordconfig.json` on startup so config issues fail fast with a clear message.
    let discord_cfg = DiscordConfig::load(&cfg.discord_config_path).with_context(|| {
        format!(
            "failed to load Discord config at {}",
            cfg.discord_config_path.display()
        )
    })?;
    info!(
        guild_id = %discord_cfg.guild_id,
        roles = ?discord_cfg.effective_role_ids(),
        "loaded discordconfig.json"
    );

    let staging = StagingStore::new(
        cfg.staging_dir.clone(),
        cfg.max_chunk_bytes,
        cfg.max_upload_bytes,
    )?;
    staging.cleanup_abandoned_uploads(Duration::from_secs(24 * 3600));

    let audit = Arc::new(AuditLog::new(cfg.audit_log_path.clone()));
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(20))
        .build()?;
    let syncer = ManifestSyncer::new(
        cfg.clone(),
        staging.clone(),
        Arc::clone(&audit),
        http_client.clone(),
    );

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        http: http_client,
        staging,
        syncer,
        audit,
        retry_locked_notify: Arc::new(Notify::new()),
    });

    // Fast background retry when any live file replacement or trash move was deferred because
    // Caddy (on Windows) was actively streaming that file to a client or failover mirror.
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                st.retry_locked_notify.notified().await;
                loop {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    match st.syncer.reconcile_cached("retry-locked").await {
                        Ok(Some(status)) => {
                            if !status.promoted_last_run.is_empty()
                                || !status.trashed_last_run.is_empty()
                            {
                                info!(
                                    promoted = status.promoted_last_run.len(),
                                    trashed = status.trashed_last_run.len(),
                                    locked = status.locked_files.len()
                                        + status.locked_trash_files.len(),
                                    "completed deferred locked-file sync"
                                );
                            }
                            if !status.has_locked() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            warn!("deferred locked-file retry failed: {e:#}");
                            break;
                        }
                    }
                }
            }
        });
    }

    // Initial sync on startup (non-fatal if GitHub is momentarily unreachable).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            match st.syncer.sync_from_github("startup", true).await {
                Ok(s) => {
                    st.maybe_schedule_locked_retry(&s);
                    info!(
                        promoted = s.promoted_last_run.len(),
                        missing = s.missing_in_staging.len(),
                        locked = s.locked_files.len() + s.locked_trash_files.len(),
                        "initial GitHub manifest sync complete"
                    );
                }
                Err(e) => warn!("initial GitHub manifest sync failed: {e:#}"),
            }
        });
    }

    // Background polling fallback + stale upload cleanup.
    if cfg.github.poll_interval_secs > 0 {
        let st = Arc::clone(&state);
        let interval = Duration::from_secs(cfg.github.poll_interval_secs);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate tick since startup task already runs.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match st.syncer.sync_from_github("poll", false).await {
                    Ok(s) => st.maybe_schedule_locked_retry(&s),
                    Err(e) => warn!("background manifest poll failed: {e:#}"),
                }
                st.staging
                    .cleanup_abandoned_uploads(Duration::from_secs(24 * 3600));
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
        public_origin = %cfg.public_origin,
        cdn_dir = %cfg.cdn_files_dir.display(),
        staging_dir = %cfg.staging_dir.display(),
        "EchoVR CDN Publisher listening"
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
    if let Ok(env_path) = std::env::var("CDN_PUBLISHER_CONFIG") {
        if !env_path.trim().is_empty() {
            return PathBuf::from(env_path);
        }
    }
    PathBuf::from("publisherconfig.json")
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
    let query = req.uri().query().unwrap_or("").to_string();

    match (&method, path.as_str()) {
        (&Method::GET, "/") => html_response(StatusCode::OK, UI_HTML),
        (&Method::GET, "/healthz") => text_response(StatusCode::OK, "ok"),
        (&Method::GET, "/auth/discord/login") => handle_discord_login(&state),
        (&Method::GET, "/auth/discord/callback") => {
            handle_discord_callback(&req, &query, &state).await
        }
        (&Method::POST, "/auth/logout") => {
            if !verify_csrf(req.headers(), &state.cfg.public_origin) {
                return json_error(StatusCode::FORBIDDEN, "CSRF validation failed");
            }
            let cookie = clear_cookie(SESSION_COOKIE, state.cfg.secure_cookies());
            let mut resp = json_response(StatusCode::OK, json!({ "ok": true }));
            if let Ok(v) = cookie.parse() {
                resp.headers_mut().append(header::SET_COOKIE, v);
            }
            resp
        }
        (&Method::POST, "/webhooks/github") => handle_github_webhook(req, &state).await,

        // Session info (returns `{ authenticated: false }` when logged out)
        (&Method::GET, "/api/me") => {
            let user = authenticate_request(req.headers(), &state.cfg);
            match user {
                Some(u) => json_response(
                    StatusCode::OK,
                    json!({
                        "authenticated": true,
                        "user": u,
                        "config": {
                            "max_chunk_bytes": state.cfg.max_chunk_bytes,
                            "max_upload_bytes": state.cfg.max_upload_bytes,
                            "cdn_public_base_url": state.cfg.cdn_public_base_url,
                            "github_repo": format!("{}/{}", state.cfg.github.owner, state.cfg.github.repo),
                            "github_branch": state.cfg.github.branch,
                            "github_manifest_path": state.cfg.github.manifest_path,
                        }
                    }),
                ),
                None => json_response(StatusCode::OK, json!({ "authenticated": false })),
            }
        }

        // Everything below requires an authenticated Discord session with the required role.
        _ if path.starts_with("/api/") => {
            let Some(user) = authenticate_request(req.headers(), &state.cfg) else {
                return json_error(StatusCode::UNAUTHORIZED, "Authentication required");
            };
            if matches!(method, Method::POST | Method::PUT | Method::DELETE)
                && !verify_csrf(req.headers(), &state.cfg.public_origin)
            {
                return json_error(StatusCode::FORBIDDEN, "CSRF validation failed");
            }
            route_authed_api(method, &path, req, user, state).await
        }

        _ => text_response(StatusCode::NOT_FOUND, "Not Found"),
    }
}

fn handle_discord_login(state: &AppState) -> Response<Full<Bytes>> {
    let discord = match DiscordConfig::load(&state.cfg.discord_config_path) {
        Ok(c) => c,
        Err(e) => {
            error!("failed to load discordconfig.json: {e:#}");
            return redirect_response("/?auth_error=discord_error", None);
        }
    };
    let (auth_url, oauth_state) = match build_authorize_url(&discord) {
        Ok(v) => v,
        Err(e) => {
            error!("failed to build Discord OAuth URL: {e:#}");
            return redirect_response("/?auth_error=discord_error", None);
        }
    };
    let state_cookie = make_cookie(
        OAUTH_STATE_COOKIE,
        &oauth_state,
        600,
        state.cfg.secure_cookies(),
    );
    redirect_response(&auth_url, Some(state_cookie))
}

async fn handle_discord_callback(
    req: &Request<Incoming>,
    query: &str,
    state: &AppState,
) -> Response<Full<Bytes>> {
    let mut code = None;
    let mut returned_state = None;
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => returned_state = Some(v.into_owned()),
            _ => {}
        }
    }

    let cookie_state = get_cookie(req.headers(), OAUTH_STATE_COOKIE);
    let clear_state = clear_cookie(OAUTH_STATE_COOKIE, state.cfg.secure_cookies());

    let state_ok = match (cookie_state.as_deref(), returned_state.as_deref()) {
        (Some(a), Some(b)) if !a.is_empty() && a.len() == b.len() => {
            bool::from(a.as_bytes().ct_eq(b.as_bytes()))
        }
        _ => false,
    };
    if !state_ok {
        return redirect_response("/?auth_error=state_mismatch", Some(clear_state));
    }

    let Some(code) = code else {
        return redirect_response("/?auth_error=discord_error", Some(clear_state));
    };

    let discord = match DiscordConfig::load(&state.cfg.discord_config_path) {
        Ok(c) => c,
        Err(e) => {
            error!("failed to load discordconfig.json: {e:#}");
            return redirect_response("/?auth_error=discord_error", Some(clear_state));
        }
    };

    match complete_discord_oauth(&state.http, &discord, &code, state.cfg.session_ttl_hours).await {
        Ok(user) => {
            let token = match sign_session(&state.cfg.session_secret, &user) {
                Ok(t) => t,
                Err(e) => {
                    error!("sign_session failed: {e:#}");
                    return redirect_response("/?auth_error=discord_error", Some(clear_state));
                }
            };
            state.audit.record(
                "login",
                &format!("{} ({})", user.username, user.user_id),
                format!("verified role in guild {}", user.guild_id),
            );
            let session_cookie = make_cookie(
                SESSION_COOKIE,
                &token,
                (state.cfg.session_ttl_hours as i64) * 3600,
                state.cfg.secure_cookies(),
            );
            let mut resp = redirect_response("/", Some(clear_state));
            if let Ok(v) = session_cookie.parse() {
                resp.headers_mut().append(header::SET_COOKIE, v);
            }
            resp
        }
        Err(AuthFailure::NotInGuild) => {
            state.audit.record(
                "login_denied",
                "unknown",
                format!("not a member of guild {}", discord.guild_id),
            );
            redirect_response("/?auth_error=not_in_guild", Some(clear_state))
        }
        Err(AuthFailure::MissingRole { username }) => {
            state.audit.record(
                "login_denied",
                &username,
                format!("missing required role in guild {}", discord.guild_id),
            );
            redirect_response("/?auth_error=missing_role", Some(clear_state))
        }
        Err(AuthFailure::DiscordApi(msg)) => {
            warn!("Discord OAuth error: {msg}");
            redirect_response("/?auth_error=discord_error", Some(clear_state))
        }
    }
}

async fn handle_github_webhook(req: Request<Incoming>, state: &Arc<AppState>) -> Response<Full<Bytes>> {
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
            .record("webhook_ping", "github", "webhook verified");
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
        let st = Arc::clone(state);
        tokio::spawn(async move {
            match st.syncer.sync_from_github("github-webhook", true).await {
                Ok(s) => st.maybe_schedule_locked_retry(&s),
                Err(e) => error!("webhook-triggered manifest sync failed: {e:#}"),
            }
        });
        return json_response(StatusCode::ACCEPTED, json!({ "ok": true, "sync": "triggered" }));
    }

    json_response(StatusCode::OK, json!({ "ok": true, "ignored": event }))
}

async fn route_authed_api(
    method: Method,
    path: &str,
    req: Request<Incoming>,
    user: auth::SessionUser,
    state: Arc<AppState>,
) -> Response<Full<Bytes>> {
    let actor = format!("{} ({})", user.username, user.user_id);

    if method == Method::GET && path == "/api/state" {
        let staging = state.staging.clone();
        let staged = tokio::task::spawn_blocking(move || staging.list_staged())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let sync = state.syncer.status().await;
        let audit = state.audit.read_recent(50);
        return json_response(
            StatusCode::OK,
            json!({ "staged": staged, "sync": sync, "audit": audit }),
        );
    }

    if method == Method::POST && path == "/api/sync" {
        return match state
            .syncer
            .sync_from_github(&format!("manual:{}", user.username), true)
            .await
        {
            Ok(status) => {
                state.maybe_schedule_locked_retry(&status);
                json_response(StatusCode::OK, json!({ "ok": true, "sync": status }))
            }
            Err(e) => json_error(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
        };
    }

    if method == Method::POST && path == "/api/uploads/init" {
        let body = match read_body_limited(req.into_body(), 64 * 1024).await {
            Ok(b) => b,
            Err(code) => return json_error(code, "Invalid request body"),
        };
        let payload: InitUploadBody = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(e) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}")),
        };
        let staging = state.staging.clone();
        let uid = user.user_id.clone();
        let uname = user.display_name.clone();
        let res = tokio::task::spawn_blocking(move || {
            staging.init_upload(
                &payload.suggested_path,
                &payload.filename,
                payload.total_size,
                payload.total_chunks,
                &uid,
                &uname,
            )
        })
        .await;
        return match res {
            Ok(Ok(upload_id)) => json_response(StatusCode::OK, json!({ "upload_id": upload_id })),
            Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, &format!("{e:#}")),
            Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        };
    }

    // PUT /api/uploads/<id>/chunk/<index>
    if method == Method::PUT && path.starts_with("/api/uploads/") {
        let rest = &path["/api/uploads/".len()..];
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 3 && parts[1] == "chunk" {
            let upload_id = parts[0].to_string();
            let Ok(chunk_index) = parts[2].parse::<u32>() else {
                return json_error(StatusCode::BAD_REQUEST, "invalid chunk index");
            };
            let max_bytes = state.cfg.max_chunk_bytes as usize;
            let bytes = match read_body_limited(req.into_body(), max_bytes).await {
                Ok(b) => b,
                Err(code) => return json_error(code, "Chunk exceeds max_chunk_bytes or unreadable"),
            };
            let staging = state.staging.clone();
            let uid = user.user_id.clone();
            let res = tokio::task::spawn_blocking(move || {
                staging.write_chunk(&upload_id, chunk_index, &uid, &bytes)
            })
            .await;
            return match res {
                Ok(Ok(())) => json_response(StatusCode::OK, json!({ "ok": true })),
                Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, &format!("{e:#}")),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
            };
        }
    }

    // POST /api/uploads/<id>/complete
    if method == Method::POST && path.starts_with("/api/uploads/") && path.ends_with("/complete") {
        let id = path["/api/uploads/".len()..path.len() - "/complete".len()].to_string();
        let staging = state.staging.clone();
        let uid = user.user_id.clone();
        let res = tokio::task::spawn_blocking(move || staging.complete_upload(&id, &uid)).await;
        return match res {
            Ok(Ok(staged)) => {
                state.audit.record(
                    "upload_complete",
                    &actor,
                    format!(
                        "{} ({}, {} bytes)",
                        staged.suggested_path, staged.sha256, staged.size
                    ),
                );
                // If an approved manifest PR was already waiting on this hash, promote it now!
                let promoted_immediately = match state
                    .syncer
                    .reconcile_cached(&format!("upload:{}", user.username))
                    .await
                {
                    Ok(Some(st)) => {
                        state.maybe_schedule_locked_retry(&st);
                        !st.promoted_last_run.is_empty()
                    }
                    _ => false,
                };
                json_response(
                    StatusCode::OK,
                    json!({
                        "staged": staged,
                        "promoted_immediately": promoted_immediately
                    }),
                )
            }
            Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, &format!("{e:#}")),
            Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        };
    }

    // DELETE /api/uploads/<id>
    if method == Method::DELETE && path.starts_with("/api/uploads/") {
        let id = path["/api/uploads/".len()..].to_string();
        let staging = state.staging.clone();
        let uid = user.user_id.clone();
        let _ = tokio::task::spawn_blocking(move || staging.cancel_upload(&id, &uid)).await;
        return json_response(StatusCode::OK, json!({ "ok": true }));
    }

    // DELETE /api/staged/<sha256>
    if method == Method::DELETE && path.starts_with("/api/staged/") {
        let sha = path["/api/staged/".len()..].to_string();
        let sha_for_log = sha.clone();
        let staging = state.staging.clone();
        let res = tokio::task::spawn_blocking(move || staging.delete_staged(&sha)).await;
        return match res {
            Ok(Ok(true)) => {
                state
                    .audit
                    .record("staged_deleted", &actor, format!("deleted {sha_for_log}"));
                json_response(StatusCode::OK, json!({ "ok": true }))
            }
            Ok(Ok(false)) => json_error(StatusCode::NOT_FOUND, "Staged file not found"),
            Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, &format!("{e:#}")),
            Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        };
    }

    json_error(StatusCode::NOT_FOUND, "API route not found")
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

fn html_response(status: StatusCode, html: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .body(Full::new(Bytes::from_static(html.as_bytes())))
        .unwrap()
}

fn text_response(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from_static(text.as_bytes())))
        .unwrap()
}

fn redirect_response(location: &str, set_cookie: Option<String>) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(cookie) = set_cookie {
        builder = builder.header(header::SET_COOKIE, cookie);
    }
    builder.body(Full::new(Bytes::new())).unwrap()
}
