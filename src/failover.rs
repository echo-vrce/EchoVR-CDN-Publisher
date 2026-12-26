use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use reqwest::header::{ACCEPT, CONTENT_RANGE, ETAG, IF_NONE_MATCH, RANGE, USER_AGENT};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::audit::AuditLog;
use crate::config::{GitHubConfig, SigningConfig};
use crate::crypto::{is_valid_sha256, random_hex, sha256_file};
use crate::fs_ops::{self, MoveOutcome, ReplaceOutcome};
use crate::manifest::Manifest;
use crate::signing::{
    manifest_sig_path, sidecar_sig_path, verify_file_matches_package_payload, verify_manifest_sig,
    verify_package_sig, SerialState, TrustedKey, VerifiedPackageSig,
};
use crate::staging::{join_safe_rel, sanitize_rel_path};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FailoverConfig {
    /// Local address for the failover webhook + status HTTP server (e.g. `127.0.0.1:8082`).
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    /// Public base URL of the primary CDN to pull approved files from (e.g. `https://cdn.example.com`).
    pub primary_cdn_base_url: String,
    /// Directory served publicly by this failover server's Caddy instance.
    #[serde(default = "default_cdn_files_dir")]
    pub cdn_files_dir: PathBuf,
    /// Soft-delete directory for files removed from `manifest.json`.
    #[serde(default = "default_trash_dir")]
    pub trash_dir: PathBuf,
    /// JSON Lines audit log for syncs, downloads, promotions, and removals.
    #[serde(default = "default_audit_log_path")]
    pub audit_log_path: PathBuf,
    /// Move files in `cdn-files/` not in `manifest.json` (and not protected) into `trash/`.
    #[serde(default = "default_true")]
    pub delete_unlisted_files: bool,
    /// Relative paths in `cdn-files/` that will never be deleted even if omitted from `manifest.json`.
    #[serde(default = "default_protected_files")]
    pub protected_files: Vec<String>,
    /// If a protected file (like `randomDownloadTestFile`) is missing locally and not in `manifest.json`,
    /// download it once from the primary CDN so launcher mirror probes succeed automatically.
    #[serde(default = "default_true")]
    pub sync_protected_from_primary: bool,
    /// Timeout in seconds for downloading a single large file from the primary CDN (default 1 hour).
    #[serde(default = "default_download_timeout_secs")]
    pub download_timeout_secs: u64,
    /// Short retry backoff delays (in seconds) when a newly merged file isn't live on primary yet.
    #[serde(default = "default_retry_delays")]
    pub retry_delays_secs: Vec<u64>,
    /// Brief delay (in seconds) after a GitHub push webhook before pulling from primary, giving
    /// the primary CDN publisher a head start to promote newly approved files without racing.
    #[serde(default = "default_webhook_delay_secs")]
    pub webhook_delay_secs: u64,
    pub github: GitHubConfig,
    /// Optional Ed25519 manifest & package signature verification settings.
    #[serde(default)]
    pub signing: SigningConfig,
}

fn default_bind_addr() -> String {
    "127.0.0.1:8082".to_string()
}

fn default_cdn_files_dir() -> PathBuf {
    PathBuf::from("cdn-files")
}

fn default_trash_dir() -> PathBuf {
    PathBuf::from("trash")
}

fn default_audit_log_path() -> PathBuf {
    PathBuf::from("failover-audit.jsonl")
}

fn default_true() -> bool {
    true
}

fn default_protected_files() -> Vec<String> {
    vec!["randomDownloadTestFile".to_string()]
}

fn default_download_timeout_secs() -> u64 {
    3600
}

fn default_retry_delays() -> Vec<u64> {
    vec![5, 15, 30, 60]
}

fn default_webhook_delay_secs() -> u64 {
    5
}

impl FailoverConfig {
    pub fn load(config_path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(config_path)
            .with_context(|| format!("failed to read failover config at {}", config_path.display()))?;
        let mut cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse JSON in {}", config_path.display()))?;

        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        cfg.cdn_files_dir = resolve_rel(&base_dir, &cfg.cdn_files_dir);
        cfg.trash_dir = resolve_rel(&base_dir, &cfg.trash_dir);
        cfg.audit_log_path = resolve_rel(&base_dir, &cfg.audit_log_path);
        cfg.signing.serial_state_path = resolve_rel(&base_dir, &cfg.signing.serial_state_path);

        cfg.validate(config_path)?;
        Ok(cfg)
    }

    pub fn validate(&self, config_path: &Path) -> Result<()> {
        let base = self.primary_cdn_base_url.trim();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            bail!("failoverconfig.json: primary_cdn_base_url must start with https:// or http://");
        }
        if self.github.owner.trim().is_empty() || self.github.repo.trim().is_empty() {
            bail!("failoverconfig.json: github.owner and github.repo must be set");
        }

        fs::create_dir_all(&self.cdn_files_dir).with_context(|| {
            format!(
                "failed to create cdn_files_dir {}",
                self.cdn_files_dir.display()
            )
        })?;
        let canonical_cdn = fs::canonicalize(&self.cdn_files_dir)?;
        for (label, p) in [
            ("failoverconfig.json", config_path),
            ("trash_dir", self.trash_dir.as_path()),
            ("audit_log_path", self.audit_log_path.as_path()),
        ] {
            if let Ok(canon) = fs::canonicalize(p) {
                if canon.starts_with(&canonical_cdn) {
                    bail!(
                        "SECURITY ERROR: {} ({}) is inside public cdn_files_dir ({})! Move it outside cdn-files/ so Caddy never serves it publicly.",
                        label,
                        canon.display(),
                        canonical_cdn.display()
                    );
                }
            }
        }
        self.signing.validate(&canonical_cdn)?;
        Ok(())
    }
}

fn resolve_rel(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FailoverFileStatus {
    pub path: String,
    pub sha256: String,
    pub notes: Option<String>,
    /// `"live"` or `"pending"`
    pub status: String,
    pub size: Option<u64>,
    /// `"signed"`, `"unsigned"`, or `"invalid"`
    pub signature_status: String,
    #[serde(default)]
    pub signers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct FailoverSyncStatus {
    pub last_sync_at: Option<String>,
    pub last_source: Option<String>,
    pub last_etag: Option<String>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub manifest_signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_serial: Option<u64>,
    #[serde(default)]
    pub manifest_signers: Vec<String>,
    pub synced_last_run: Vec<String>,
    pub trashed_last_run: Vec<String>,
    pub pending_files: Vec<String>,
    #[serde(default)]
    pub locked_trash_files: Vec<String>,
    pub manifest_files: Vec<FailoverFileStatus>,
}

impl FailoverSyncStatus {
    pub fn needs_retry(&self) -> bool {
        !self.pending_files.is_empty() || !self.locked_trash_files.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

impl FileStamp {
    fn from_path(path: &Path) -> Option<Self> {
        let md = fs::metadata(path).ok()?;
        let modified = md.modified().ok()?;
        let dur = modified.duration_since(UNIX_EPOCH).ok()?;
        Some(Self {
            len: md.len(),
            mtime_secs: dur.as_secs(),
            mtime_nanos: dur.subsec_nanos(),
        })
    }
}

struct FailoverInner {
    etag: Option<String>,
    last_manifest: Option<Manifest>,
    last_manifest_bytes: Option<Vec<u8>>,
    manifest_signed: bool,
    manifest_serial: Option<u64>,
    manifest_signers: Vec<String>,
    serial_state: SerialState,
    status: FailoverSyncStatus,
    hash_cache: HashMap<PathBuf, (FileStamp, String)>,
    live_etags: HashMap<PathBuf, String>,
    stale_etags: HashMap<(String, String), (String, u32)>,
}

const MAX_STALE_ETAG_SKIPS: u32 = 10;

pub struct FailoverSyncer {
    cfg: FailoverConfig,
    trusted_keys: Vec<TrustedKey>,
    audit: Arc<AuditLog>,
    api_http: reqwest::Client,
    download_http: reqwest::Client,
    inner: Mutex<FailoverInner>,
}

impl FailoverSyncer {
    pub fn new(
        cfg: FailoverConfig,
        audit: Arc<AuditLog>,
        api_http: reqwest::Client,
        download_http: reqwest::Client,
    ) -> Self {
        let trusted_keys = cfg.signing.parsed_keys().unwrap_or_default();
        let serial_state = SerialState::load(&cfg.signing.serial_state_path);
        Self {
            cfg,
            trusted_keys,
            audit,
            api_http,
            download_http,
            inner: Mutex::new(FailoverInner {
                etag: None,
                last_manifest: None,
                last_manifest_bytes: None,
                manifest_signed: false,
                manifest_serial: None,
                manifest_signers: Vec::new(),
                serial_state,
                status: FailoverSyncStatus::default(),
                hash_cache: HashMap::new(),
                live_etags: HashMap::new(),
                stale_etags: HashMap::new(),
            }),
        }
    }

    pub fn retry_delays(&self) -> &[u64] {
        &self.cfg.retry_delays_secs
    }

    pub fn webhook_delay(&self) -> Duration {
        Duration::from_secs(self.cfg.webhook_delay_secs)
    }

    pub async fn status(&self) -> FailoverSyncStatus {
        self.inner.lock().await.status.clone()
    }

    async fn fetch_github_file(&self, repo_rel_path: &str) -> Result<Option<Vec<u8>>> {
        let gh = &self.cfg.github;
        let url = format!(
            "https://api.github.com/repos/{}/{}/contents/{}?ref={}",
            gh.owner.trim(),
            gh.repo.trim(),
            repo_rel_path.trim().trim_start_matches('/'),
            gh.branch.trim()
        );
        let mut req = self
            .api_http
            .get(&url)
            .header(ACCEPT, "application/vnd.github.raw+json")
            .header(USER_AGENT, "EchoVR-CDN-Failover/0.1")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if !gh.token.trim().is_empty() {
            req = req.bearer_auth(gh.token.trim());
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("GitHub fetch failed for {repo_rel_path}"))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("GitHub API returned {status} for {repo_rel_path}: {body}");
        }
        Ok(Some(resp.bytes().await?.to_vec()))
    }

    async fn fetch_primary_sig(&self, rel_path: &str) -> Result<Option<Vec<u8>>> {
        let sig_url = build_primary_url(&self.cfg.primary_cdn_base_url, &sidecar_sig_path(rel_path));
        let resp = self
            .api_http
            .get(&sig_url)
            .header(USER_AGENT, "EchoVR-CDN-Failover/0.1")
            .send()
            .await
            .with_context(|| format!("request to {sig_url} failed"))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!("primary CDN returned HTTP {} for {sig_url}", resp.status());
        }
        Ok(Some(resp.bytes().await?.to_vec()))
    }

    /// Fetch `manifest.json` from GitHub, pull any missing/changed files from the primary CDN
    /// with resumable downloads + strict SHA-256 verification, and soft-delete removed files.
    pub async fn sync_from_github(&self, trigger: &str, force: bool) -> Result<FailoverSyncStatus> {
        let mut inner = self.inner.lock().await;
        let gh = &self.cfg.github;
        let url = format!(
            "https://api.github.com/repos/{}/{}/contents/{}?ref={}",
            gh.owner.trim(),
            gh.repo.trim(),
            gh.manifest_path.trim().trim_start_matches('/'),
            gh.branch.trim()
        );

        let mut req = self
            .api_http
            .get(&url)
            .header(ACCEPT, "application/vnd.github.raw+json")
            .header(USER_AGENT, "EchoVR-CDN-Failover/0.1")
            .header("X-GitHub-Api-Version", "2022-11-28");

        if !gh.token.trim().is_empty() {
            req = req.bearer_auth(gh.token.trim());
        }
        if !force {
            if let Some(etag) = &inner.etag {
                req = req.header(IF_NONE_MATCH, etag);
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("GitHub fetch failed: {e:?}");
                inner.status.last_error = Some(msg.clone());
                self.audit.record("failover_sync_error", trigger, &msg);
                bail!(msg);
            }
        };

        let (manifest, manifest_bytes, manifest_changed) =
            if resp.status() == StatusCode::NOT_MODIFIED {
                match (inner.last_manifest.clone(), inner.last_manifest_bytes.clone()) {
                    (Some(m), Some(b)) => (m, b, false),
                    _ => {
                        inner.etag = None;
                        bail!("received 304 Not Modified without cached manifest");
                    }
                }
            } else if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                let msg = format!("GitHub API returned {status}: {body}");
                inner.status.last_error = Some(msg.clone());
                self.audit.record("failover_sync_error", trigger, &msg);
                bail!(msg);
            } else {
                let new_etag = resp
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let body_bytes = resp
                    .bytes()
                    .await
                    .context("read GitHub manifest body")?
                    .to_vec();
                let parsed: Manifest = match serde_json::from_slice(&body_bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        let msg = format!("invalid manifest.json JSON: {e}");
                        inner.status.last_error = Some(msg.clone());
                        self.audit.record("failover_sync_error", trigger, &msg);
                        bail!(msg);
                    }
                };
                inner.etag = new_etag;
                (parsed, body_bytes, true)
            };

        if !self.trusted_keys.is_empty() && (manifest_changed || force || !inner.manifest_signed) {
            let msig_repo_path = manifest_sig_path(&gh.manifest_path);
            match self.fetch_github_file(&msig_repo_path).await {
                Ok(Some(msig_bytes)) => {
                    match verify_manifest_sig(
                        &manifest_bytes,
                        &msig_bytes,
                        &self.trusted_keys,
                        self.cfg.signing.threshold,
                        inner.serial_state.last_serial,
                    ) {
                        Ok(v) => {
                            if v.payload.serial > inner.serial_state.last_serial {
                                inner.serial_state.last_serial = v.payload.serial;
                                if let Err(e) =
                                    inner.serial_state.save(&self.cfg.signing.serial_state_path)
                                {
                                    warn!("failed to persist failover signing serial state: {e:#}");
                                }
                            }
                            inner.manifest_signed = true;
                            inner.manifest_serial = Some(v.payload.serial);
                            inner.manifest_signers = v.signers;
                        }
                        Err(e) => {
                            let msg = format!("manifest signature verification failed: {e:#}");
                            inner.status.last_error = Some(msg.clone());
                            self.audit.record("failover_sig_error", trigger, &msg);
                            bail!(msg);
                        }
                    }
                }
                Ok(None) => {
                    inner.manifest_signed = false;
                    inner.manifest_serial = None;
                    inner.manifest_signers.clear();
                    if self.cfg.signing.require_signed_manifest {
                        let msg = format!(
                            "missing required manifest signature '{msig_repo_path}' on branch '{}'",
                            gh.branch
                        );
                        inner.status.last_error = Some(msg.clone());
                        self.audit.record("failover_sig_error", trigger, &msg);
                        bail!(msg);
                    }
                }
                Err(e) => {
                    let msg = format!("failed to fetch manifest signature: {e:#}");
                    inner.status.last_error = Some(msg.clone());
                    self.audit.record("failover_sig_error", trigger, &msg);
                    bail!(msg);
                }
            }
        }

        inner.last_manifest = Some(manifest.clone());
        inner.last_manifest_bytes = Some(manifest_bytes);

        let res = self.reconcile_locked(&mut inner, &manifest, trigger).await;
        match res {
            Ok(st) => Ok(st),
            Err(e) => {
                let msg = format!("{e:#}");
                inner.status.last_error = Some(msg.clone());
                self.audit.record("failover_sync_error", trigger, &msg);
                Err(e)
            }
        }
    }

    /// Reconcile a manifest directly (used in unit tests without hitting GitHub).
    #[cfg(test)]
    pub async fn apply_manifest_direct(
        &self,
        manifest: &Manifest,
        trigger: &str,
    ) -> Result<FailoverSyncStatus> {
        let mut inner = self.inner.lock().await;
        inner.last_manifest = Some(manifest.clone());
        inner.last_manifest_bytes = Some(serde_json::to_vec(manifest)?);
        self.reconcile_locked(&mut inner, manifest, trigger).await
    }

    /// Reconcile a signed manifest directly (used in unit tests without hitting GitHub).
    #[cfg(test)]
    pub async fn apply_signed_manifest_direct(
        &self,
        manifest_bytes: &[u8],
        manifest_sig: Option<&[u8]>,
        trigger: &str,
    ) -> Result<FailoverSyncStatus> {
        let mut inner = self.inner.lock().await;
        let manifest: Manifest = serde_json::from_slice(manifest_bytes)?;
        if !self.trusted_keys.is_empty() {
            match manifest_sig {
                Some(msig) => {
                    let v = verify_manifest_sig(
                        manifest_bytes,
                        msig,
                        &self.trusted_keys,
                        self.cfg.signing.threshold,
                        inner.serial_state.last_serial,
                    )?;
                    if v.payload.serial > inner.serial_state.last_serial {
                        inner.serial_state.last_serial = v.payload.serial;
                        let _ = inner.serial_state.save(&self.cfg.signing.serial_state_path);
                    }
                    inner.manifest_signed = true;
                    inner.manifest_serial = Some(v.payload.serial);
                    inner.manifest_signers = v.signers;
                }
                None => {
                    inner.manifest_signed = false;
                    inner.manifest_serial = None;
                    inner.manifest_signers.clear();
                    if self.cfg.signing.require_signed_manifest {
                        bail!("missing required manifest signature");
                    }
                }
            }
        }
        inner.last_manifest = Some(manifest.clone());
        inner.last_manifest_bytes = Some(manifest_bytes.to_vec());
        self.reconcile_locked(&mut inner, &manifest, trigger).await
    }

    async fn reconcile_locked(
        &self,
        inner: &mut FailoverInner,
        manifest: &Manifest,
        trigger: &str,
    ) -> Result<FailoverSyncStatus> {
        // 1. Validate EVERY entry before touching `cdn-files/`.
        let mut validated: Vec<(String, String, Option<String>)> = Vec::new();
        let mut desired_paths: HashSet<String> = HashSet::new();
        for (raw_path, entry) in &manifest.files {
            let clean_path = sanitize_rel_path(raw_path)
                .with_context(|| format!("invalid manifest path '{raw_path}'"))?;
            let sha = entry.sha256().to_ascii_lowercase();
            if !is_valid_sha256(&sha) {
                bail!(
                    "invalid sha256 '{}' for manifest path '{}'",
                    entry.sha256(),
                    clean_path
                );
            }
            if !desired_paths.insert(clean_path.clone()) {
                bail!("duplicate manifest path '{clean_path}'");
            }
            validated.push((clean_path, sha, entry.notes().map(ToString::to_string)));
        }

        fs::create_dir_all(&self.cfg.cdn_files_dir)?;
        let tmp_dir = self.cfg.cdn_files_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)?;

        // Build an index of already-live hashes so renamed files can be hard-linked locally
        // instead of re-downloaded over the network.
        let mut live_by_hash: HashMap<String, PathBuf> = HashMap::new();
        for rel in walk_relative_files(&self.cfg.cdn_files_dir)? {
            if let Ok(p) = join_safe_rel(&self.cfg.cdn_files_dir, &rel) {
                if let Ok(h) = cached_sha256(&mut inner.hash_cache, &p) {
                    live_by_hash.entry(h).or_insert(p);
                }
            }
        }

        let mut synced = Vec::new();
        let mut pending = Vec::new();
        let mut manifest_files = Vec::new();

        // 2. Sync each file listed in `manifest.json`.
        for (rel_path, expected_sha, notes) in &validated {
            let target_path = join_safe_rel(&self.cfg.cdn_files_dir, rel_path)?;
            let sig_rel_path = sidecar_sig_path(rel_path);
            let target_sig_path = join_safe_rel(&self.cfg.cdn_files_dir, &sig_rel_path)?;

            // Resolve & verify per-package `.sig` sidecar whenever trusted keys are configured.
            let mut verified_pkg: Option<(VerifiedPackageSig, Vec<u8>)> = None;
            let mut sig_status = "unsigned".to_string();
            let mut sig_signers: Vec<String> = Vec::new();

            if !self.trusted_keys.is_empty() {
                let existing_valid = fs::read(&target_sig_path).ok().and_then(|bytes| {
                    verify_package_sig(
                        &bytes,
                        rel_path,
                        expected_sha,
                        &self.trusted_keys,
                        self.cfg.signing.threshold,
                    )
                    .ok()
                    .map(|v| (v, bytes))
                });

                if let Some((v, bytes)) = existing_valid {
                    sig_status = "signed".to_string();
                    sig_signers = v.signers.clone();
                    verified_pkg = Some((v, bytes));
                } else {
                    match self.fetch_primary_sig(rel_path).await {
                        Ok(Some(bytes)) => match verify_package_sig(
                            &bytes,
                            rel_path,
                            expected_sha,
                            &self.trusted_keys,
                            self.cfg.signing.threshold,
                        ) {
                            Ok(v) => {
                                sig_status = "signed".to_string();
                                sig_signers = v.signers.clone();
                                verified_pkg = Some((v, bytes));
                            }
                            Err(e) => {
                                let err_msg = format!("package signature invalid from primary CDN: {e:#}");
                                warn!(path = %rel_path, error = %err_msg, "refusing file with invalid signature (will retry)");
                                pending.push(rel_path.clone());
                                manifest_files.push(FailoverFileStatus {
                                    path: rel_path.clone(),
                                    sha256: expected_sha.clone(),
                                    notes: notes.clone(),
                                    status: "pending".to_string(),
                                    size: fs::metadata(&target_path).ok().map(|m| m.len()),
                                    signature_status: "invalid".to_string(),
                                    signers: Vec::new(),
                                    error: Some(err_msg),
                                });
                                continue;
                            }
                        },
                        Ok(None) => {
                            if self.cfg.signing.require_signed_packages {
                                let err_msg = format!("missing required package signature '{sig_rel_path}' on primary CDN");
                                warn!(path = %rel_path, error = %err_msg, "waiting for signed sidecar on primary CDN");
                                pending.push(rel_path.clone());
                                manifest_files.push(FailoverFileStatus {
                                    path: rel_path.clone(),
                                    sha256: expected_sha.clone(),
                                    notes: notes.clone(),
                                    status: "pending".to_string(),
                                    size: fs::metadata(&target_path).ok().map(|m| m.len()),
                                    signature_status: "unsigned".to_string(),
                                    signers: Vec::new(),
                                    error: Some(err_msg),
                                });
                                continue;
                            }
                        }
                        Err(e) => {
                            if self.cfg.signing.require_signed_packages {
                                let err_msg = format!("failed to fetch package signature from primary CDN: {e:#}");
                                warn!(path = %rel_path, error = %err_msg, "will retry fetching package signature");
                                pending.push(rel_path.clone());
                                manifest_files.push(FailoverFileStatus {
                                    path: rel_path.clone(),
                                    sha256: expected_sha.clone(),
                                    notes: notes.clone(),
                                    status: "pending".to_string(),
                                    size: fs::metadata(&target_path).ok().map(|m| m.len()),
                                    signature_status: "unsigned".to_string(),
                                    signers: Vec::new(),
                                    error: Some(err_msg),
                                });
                                continue;
                            }
                        }
                    }
                }
            }

            // Already live with matching SHA-256?
            if target_path.exists() {
                if let Ok(live_sha) = cached_sha256(&mut inner.hash_cache, &target_path) {
                    if live_sha == *expected_sha {
                        if let Some((vpkg, sig_bytes)) = verified_pkg.as_ref() {
                            let need_write_sig = fs::read(&target_sig_path)
                                .map(|existing| existing != *sig_bytes)
                                .unwrap_or(true);
                            if need_write_sig {
                                if let Err(e) = verify_file_matches_package_payload(&target_path, &vpkg.payload) {
                                    let err_msg = format!("live file failed signed payload verification: {e:#}");
                                    warn!(path = %rel_path, error = %err_msg, "refusing to write .sig for mismatched live file");
                                    pending.push(rel_path.clone());
                                    manifest_files.push(FailoverFileStatus {
                                        path: rel_path.clone(),
                                        sha256: expected_sha.clone(),
                                        notes: notes.clone(),
                                        status: "pending".to_string(),
                                        size: fs::metadata(&target_path).ok().map(|m| m.len()),
                                        signature_status: "invalid".to_string(),
                                        signers: Vec::new(),
                                        error: Some(err_msg),
                                    });
                                    continue;
                                }
                                let tmp_sig = tmp_dir.join(format!("sig_{}", random_hex(8)));
                                fs::write(&tmp_sig, sig_bytes)?;
                                let _ = fs_ops::atomic_replace(&tmp_sig, &target_sig_path, &tmp_dir)?;
                            }
                        }
                        let size = fs::metadata(&target_path).ok().map(|m| m.len());
                        manifest_files.push(FailoverFileStatus {
                            path: rel_path.clone(),
                            sha256: expected_sha.clone(),
                            notes: notes.clone(),
                            status: "live".to_string(),
                            size,
                            signature_status: sig_status,
                            signers: sig_signers,
                            error: None,
                        });
                        continue;
                    }
                }
            }

            // Can we copy/hard-link from another already-verified local file with the same hash?
            if let Some(existing_local) = live_by_hash.get(expected_sha).cloned() {
                if existing_local.exists() {
                    let local_ok = if let Some((vpkg, _)) = verified_pkg.as_ref() {
                        verify_file_matches_package_payload(&existing_local, &vpkg.payload).ok()
                    } else {
                        sha256_file(&existing_local)
                            .ok()
                            .filter(|(actual, _)| actual == expected_sha)
                    };
                    if let Some((_, size)) = local_ok {
                        match promote_local_copy(&existing_local, &target_path, &tmp_dir) {
                            Ok(ReplaceOutcome::Replaced) => {
                                if let Some((_, sig_bytes)) = verified_pkg.as_ref() {
                                    let tmp_sig = tmp_dir.join(format!("sig_{}", random_hex(8)));
                                    fs::write(&tmp_sig, sig_bytes)?;
                                    let _ = fs_ops::atomic_replace(&tmp_sig, &target_sig_path, &tmp_dir)?;
                                }
                                if let Some(stamp) = FileStamp::from_path(&target_path) {
                                    inner
                                        .hash_cache
                                        .insert(target_path.clone(), (stamp, expected_sha.clone()));
                                }
                                synced.push(rel_path.clone());
                                self.audit.record(
                                    "file_synced_local",
                                    trigger,
                                    format!("{rel_path} ({expected_sha}, {size} bytes, sig={sig_status})"),
                                );
                                manifest_files.push(FailoverFileStatus {
                                    path: rel_path.clone(),
                                    sha256: expected_sha.clone(),
                                    notes: notes.clone(),
                                    status: "live".to_string(),
                                    size: Some(size),
                                    signature_status: sig_status,
                                    signers: sig_signers,
                                    error: None,
                                });
                                continue;
                            }
                            Ok(ReplaceOutcome::Locked(err)) => {
                                let err_msg = format!(
                                    "target file is currently in use ({err}); will retry automatically"
                                );
                                warn!(path = %rel_path, error = %err, "deferred local replace because target file is in use");
                                pending.push(rel_path.clone());
                                manifest_files.push(FailoverFileStatus {
                                    path: rel_path.clone(),
                                    sha256: expected_sha.clone(),
                                    notes: notes.clone(),
                                    status: "pending".to_string(),
                                    size: fs::metadata(&target_path).ok().map(|m| m.len()),
                                    signature_status: sig_status,
                                    signers: sig_signers,
                                    error: Some(err_msg),
                                });
                                continue;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }

            // Otherwise, download from the primary CDN with Range resume + SHA-256 verification.
            let url = build_primary_url(&self.cfg.primary_cdn_base_url, rel_path);
            let part_path = tmp_dir.join(format!("{expected_sha}.part"));
            let stale_key = (rel_path.clone(), expected_sha.clone());

            // Avoid repeatedly downloading (and locking on Windows!) the previous version from
            // primary when primary's Caddy still advertises the exact same ETag.
            let known_stale_etag = inner
                .stale_etags
                .get(&stale_key)
                .filter(|(_, skips)| *skips < MAX_STALE_ETAG_SKIPS)
                .map(|(etag, _)| etag.clone())
                .or_else(|| {
                    if target_path.exists() {
                        inner.live_etags.get(&target_path).cloned()
                    } else {
                        None
                    }
                });

            if !part_matches_hash(&part_path, expected_sha) {
                if let Some(stale_etag) = known_stale_etag {
                    if self.primary_has_same_etag(&url, &stale_etag).await {
                        let entry = inner
                            .stale_etags
                            .entry(stale_key.clone())
                            .or_insert_with(|| (stale_etag, 0));
                        entry.1 = entry.1.saturating_add(1);
                        let err_msg = "primary CDN still serving previous version (unchanged ETag); waiting for primary promotion".to_string();
                        warn!(path = %rel_path, "skipping download: {err_msg}");
                        pending.push(rel_path.clone());
                        manifest_files.push(FailoverFileStatus {
                            path: rel_path.clone(),
                            sha256: expected_sha.clone(),
                            notes: notes.clone(),
                            status: "pending".to_string(),
                            size: None,
                            signature_status: sig_status,
                            signers: sig_signers,
                            error: Some(err_msg),
                        });
                        continue;
                    } else {
                        inner.stale_etags.remove(&stale_key);
                    }
                }
            }

            match self
                .download_and_verify(&url, &part_path, expected_sha)
                .await
            {
                Ok(DownloadOutcome::Verified { size, etag }) => {
                    if let Some((vpkg, _)) = verified_pkg.as_ref() {
                        if let Err(e) = verify_file_matches_package_payload(&part_path, &vpkg.payload) {
                            let _ = fs::remove_file(&part_path);
                            let err_msg = format!("downloaded file failed signed payload check: {e:#}");
                            warn!(path = %rel_path, error = %err_msg, "discarded downloaded file failing signed payload verification");
                            pending.push(rel_path.clone());
                            manifest_files.push(FailoverFileStatus {
                                path: rel_path.clone(),
                                sha256: expected_sha.clone(),
                                notes: notes.clone(),
                                status: "pending".to_string(),
                                size: None,
                                signature_status: "invalid".to_string(),
                                signers: Vec::new(),
                                error: Some(err_msg),
                            });
                            continue;
                        }
                    }
                    match fs_ops::atomic_replace(&part_path, &target_path, &tmp_dir)? {
                        ReplaceOutcome::Replaced => {
                            if let Some((_, sig_bytes)) = verified_pkg.as_ref() {
                                let tmp_sig = tmp_dir.join(format!("sig_{}", random_hex(8)));
                                fs::write(&tmp_sig, sig_bytes)?;
                                let _ = fs_ops::atomic_replace(&tmp_sig, &target_sig_path, &tmp_dir)?;
                            }
                            if let Some(stamp) = FileStamp::from_path(&target_path) {
                                inner
                                    .hash_cache
                                    .insert(target_path.clone(), (stamp, expected_sha.clone()));
                            }
                            if let Some(etag) = etag {
                                inner.live_etags.insert(target_path.clone(), etag);
                            }
                            inner.stale_etags.remove(&stale_key);
                            live_by_hash.insert(expected_sha.clone(), target_path.clone());
                            synced.push(rel_path.clone());
                            info!(path = %rel_path, sha256 = %expected_sha, size, sig = %sig_status, "synced file from primary CDN");
                            self.audit.record(
                                "file_synced",
                                trigger,
                                format!("{rel_path} ({expected_sha}, {size} bytes, sig={sig_status})"),
                            );
                            manifest_files.push(FailoverFileStatus {
                                path: rel_path.clone(),
                                sha256: expected_sha.clone(),
                                notes: notes.clone(),
                                status: "live".to_string(),
                                size: Some(size),
                                signature_status: sig_status,
                                signers: sig_signers,
                                error: None,
                            });
                        }
                        ReplaceOutcome::Locked(err) => {
                            let err_msg = format!(
                                "verified download ready, but target file is currently in use ({err}); will retry automatically"
                            );
                            warn!(path = %rel_path, error = %err, "deferred promote because live file is in use");
                            pending.push(rel_path.clone());
                            manifest_files.push(FailoverFileStatus {
                                path: rel_path.clone(),
                                sha256: expected_sha.clone(),
                                notes: notes.clone(),
                                status: "pending".to_string(),
                                size: Some(size),
                                signature_status: sig_status,
                                signers: sig_signers,
                                error: Some(err_msg),
                            });
                        }
                    }
                }
                Ok(DownloadOutcome::HashMismatch { actual_sha, etag }) => {
                    if let Some(etag) = etag {
                        inner.stale_etags.insert(stale_key, (etag, 0));
                    }
                    let err_msg = format!(
                        "SHA-256 mismatch from primary CDN for {url}: expected {expected_sha}, got {actual_sha}"
                    );
                    warn!(path = %rel_path, error = %err_msg, "failed to sync file from primary CDN (will retry)");
                    pending.push(rel_path.clone());
                    manifest_files.push(FailoverFileStatus {
                        path: rel_path.clone(),
                        sha256: expected_sha.clone(),
                        notes: notes.clone(),
                        status: "pending".to_string(),
                        size: None,
                        signature_status: sig_status,
                        signers: sig_signers,
                        error: Some(err_msg),
                    });
                }
                Err(e) => {
                    let err_msg = format!("{e:#}");
                    warn!(path = %rel_path, error = %err_msg, "failed to sync file from primary CDN (will retry)");
                    pending.push(rel_path.clone());
                    manifest_files.push(FailoverFileStatus {
                        path: rel_path.clone(),
                        sha256: expected_sha.clone(),
                        notes: notes.clone(),
                        status: "pending".to_string(),
                        size: None,
                        signature_status: sig_status,
                        signers: sig_signers,
                        error: Some(err_msg),
                    });
                }
            }
        }

        // 3. Optionally bootstrap missing protected files (e.g. `randomDownloadTestFile`) from primary.
        if self.cfg.sync_protected_from_primary {
            for raw_prot in &self.cfg.protected_files {
                let Ok(rel) = sanitize_rel_path(raw_prot) else {
                    continue;
                };
                if desired_paths.contains(&rel) {
                    continue;
                }
                let Ok(target_path) = join_safe_rel(&self.cfg.cdn_files_dir, &rel) else {
                    continue;
                };
                if target_path.exists() {
                    continue;
                }
                let url = build_primary_url(&self.cfg.primary_cdn_base_url, &rel);
                let tmp_file = tmp_dir.join(format!("prot_{}", random_hex(8)));
                match self.download_unverified(&url, &tmp_file).await {
                    Ok(size) => match fs_ops::atomic_replace(&tmp_file, &target_path, &tmp_dir) {
                        Ok(ReplaceOutcome::Replaced) => {
                            info!(path = %rel, size, "bootstrapped protected file from primary CDN");
                            self.audit.record(
                                "protected_synced",
                                trigger,
                                format!("{rel} ({size} bytes)"),
                            );
                        }
                        Ok(ReplaceOutcome::Locked(_)) | Err(_) => {
                            let _ = fs::remove_file(&tmp_file);
                        }
                    },
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_file);
                        warn!(path = %rel, error = %format!("{e:#}"), "could not bootstrap protected file from primary");
                    }
                }
            }
        }

        // 4. Soft-delete unlisted files in `cdn-files/` into `trash/<timestamp>/`.
        let mut trashed = Vec::new();
        let mut locked_trash_files = Vec::new();
        if self.cfg.delete_unlisted_files {
            let protected: HashSet<String> = self
                .cfg
                .protected_files
                .iter()
                .filter_map(|p| sanitize_rel_path(p).ok())
                .collect();

            let desired_sidecars: HashSet<String> = desired_paths
                .iter()
                .chain(protected.iter())
                .map(|p| sidecar_sig_path(p))
                .collect();

            let live_files = walk_relative_files(&self.cfg.cdn_files_dir)?;
            let trash_stamp = OffsetDateTime::now_utc().unix_timestamp().to_string();
            let trash_batch_dir = self.cfg.trash_dir.join(&trash_stamp);

            for rel in live_files {
                if desired_paths.contains(&rel)
                    || protected.contains(&rel)
                    || desired_sidecars.contains(&rel)
                {
                    continue;
                }
                let src = join_safe_rel(&self.cfg.cdn_files_dir, &rel)?;
                let dst = join_safe_rel(&trash_batch_dir, &rel)?;
                match fs_ops::move_to_trash(&src, &dst)? {
                    MoveOutcome::Moved => {
                        inner.hash_cache.remove(&src);
                        inner.live_etags.remove(&src);
                        trashed.push(rel.clone());
                        self.audit.record(
                            "file_trashed",
                            trigger,
                            format!("{rel} -> trash/{trash_stamp}/{rel}"),
                        );
                    }
                    MoveOutcome::Locked(err) => {
                        warn!(
                            path = %rel,
                            error = %err,
                            "unlisted file is currently in use by an active download; deferring move to trash"
                        );
                        locked_trash_files.push(rel.clone());
                    }
                }
            }
            if trash_batch_dir.exists() {
                prune_empty_dirs(&trash_batch_dir, &trash_batch_dir);
                let _ = fs::remove_dir(&trash_batch_dir);
            }
            prune_empty_dirs(&self.cfg.cdn_files_dir, &self.cfg.cdn_files_dir);
        }

        // Clean up empty `.tmp` only if no `.part` resume files remain.
        if fs::read_dir(&tmp_dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false)
        {
            let _ = fs::remove_dir(&tmp_dir);
        }

        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();

        if !synced.is_empty() || !trashed.is_empty() {
            self.audit.record(
                "failover_sync",
                trigger,
                format!(
                    "synced={}, trashed={}, pending={}, locked_trash={}",
                    synced.len(),
                    trashed.len(),
                    pending.len(),
                    locked_trash_files.len()
                ),
            );
        }

        let status = FailoverSyncStatus {
            last_sync_at: Some(now),
            last_source: Some(trigger.to_string()),
            last_etag: inner.etag.clone(),
            last_error: None,
            manifest_signed: inner.manifest_signed,
            manifest_serial: inner.manifest_serial,
            manifest_signers: inner.manifest_signers.clone(),
            synced_last_run: synced,
            trashed_last_run: trashed,
            pending_files: pending,
            locked_trash_files,
            manifest_files,
        };
        inner.status = status.clone();
        Ok(status)
    }

    async fn primary_has_same_etag(&self, url: &str, expected_stale_etag: &str) -> bool {
        let Ok(resp) = self
            .api_http
            .head(url)
            .header(USER_AGENT, "EchoVR-CDN-Failover/0.1")
            .send()
            .await
        else {
            return false;
        };
        if !resp.status().is_success() {
            return false;
        }
        resp.headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|etag| etag == expected_stale_etag)
    }

    /// Stream-download `url` into `part_path` with HTTP `Range` resume, then strictly verify
    /// that its SHA-256 matches `expected_sha`. If the hash mismatches, removes `part_path` and
    /// returns `DownloadOutcome::HashMismatch`.
    async fn download_and_verify(
        &self,
        url: &str,
        part_path: &Path,
        expected_sha: &str,
    ) -> Result<DownloadOutcome> {
        // Check if an existing `.part` file already has the full expected hash.
        if part_path.exists() {
            if let Ok((existing_sha, size)) = sha256_file(part_path) {
                if existing_sha == expected_sha {
                    return Ok(DownloadOutcome::Verified { size, etag: None });
                }
            }
        }

        let mut existing_len = fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
        let mut req = self
            .download_http
            .get(url)
            .header(USER_AGENT, "EchoVR-CDN-Failover/0.1");

        if existing_len > 0 {
            req = req.header(RANGE, format!("bytes={existing_len}-"));
        }

        let mut resp = req
            .send()
            .await
            .with_context(|| format!("request to {url} failed"))?;

        // If the existing partial file is larger than the remote file (416), restart from 0.
        if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE && existing_len > 0 {
            let _ = fs::remove_file(part_path);
            existing_len = 0;
            resp = self
                .download_http
                .get(url)
                .header(USER_AGENT, "EchoVR-CDN-Failover/0.1")
                .send()
                .await
                .with_context(|| format!("retry request to {url} failed"))?;
        }

        let status = resp.status();
        if status != StatusCode::OK && status != StatusCode::PARTIAL_CONTENT {
            bail!("primary CDN returned HTTP {status} for {url}");
        }

        let resp_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let resuming = if status == StatusCode::PARTIAL_CONTENT && existing_len > 0 {
            resp.headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|cr| cr.starts_with(&format!("bytes {existing_len}-")))
        } else {
            false
        };

        let mut file = if resuming {
            OpenOptions::new().append(true).open(part_path)?
        } else {
            File::create(part_path)?
        };

        while let Some(chunk) = resp
            .chunk()
            .await
            .with_context(|| format!("stream interrupted while downloading {url}"))?
        {
            file.write_all(&chunk)?;
        }
        file.flush()?;
        drop(file);

        // Strictly verify SHA-256 of the completed download against the approved manifest.
        let (actual_sha, size) = sha256_file(part_path)?;
        if actual_sha != expected_sha {
            // Discard mismatched file (e.g. primary still serving previous version during promotion).
            let _ = fs::remove_file(part_path);
            return Ok(DownloadOutcome::HashMismatch {
                actual_sha,
                // Only treat the ETag as definitively stale when we downloaded the full file from
                // byte 0 (a resumed partial file could have mismatched due to an interrupted swap).
                etag: if resuming { None } else { resp_etag },
            });
        }

        Ok(DownloadOutcome::Verified {
            size,
            etag: resp_etag,
        })
    }

    async fn download_unverified(&self, url: &str, dst_path: &Path) -> Result<u64> {
        let mut resp = self
            .download_http
            .get(url)
            .header(USER_AGENT, "EchoVR-CDN-Failover/0.1")
            .send()
            .await
            .with_context(|| format!("request to {url} failed"))?;
        if !resp.status().is_success() {
            bail!("primary CDN returned HTTP {} for {url}", resp.status());
        }
        let mut file = File::create(dst_path)?;
        let mut total = 0u64;
        while let Some(chunk) = resp.chunk().await? {
            file.write_all(&chunk)?;
            total += chunk.len() as u64;
        }
        file.flush()?;
        Ok(total)
    }
}

enum DownloadOutcome {
    Verified { size: u64, etag: Option<String> },
    HashMismatch { actual_sha: String, etag: Option<String> },
}

fn part_matches_hash(part_path: &Path, expected_sha: &str) -> bool {
    if !part_path.exists() {
        return false;
    }
    sha256_file(part_path)
        .map(|(sha, _)| sha == expected_sha)
        .unwrap_or(false)
}

fn build_primary_url(base: &str, rel_path: &str) -> String {
    let base = base.trim().trim_end_matches('/');
    let encoded_segments: Vec<String> = rel_path
        .split('/')
        .map(|seg| url::form_urlencoded::byte_serialize(seg.as_bytes()).collect::<String>())
        .collect();
    format!("{base}/{}", encoded_segments.join("/"))
}

fn promote_local_copy(src: &Path, dst: &Path, tmp_dir: &Path) -> Result<ReplaceOutcome> {
    let tmp_target = tmp_dir.join(format!("link_{}", random_hex(8)));
    if fs::hard_link(src, &tmp_target).is_err() {
        fs::copy(src, &tmp_target)?;
    }
    let outcome = fs_ops::atomic_replace(&tmp_target, dst, tmp_dir);
    match &outcome {
        Ok(ReplaceOutcome::Replaced) => {}
        _ => {
            let _ = fs::remove_file(&tmp_target);
        }
    }
    outcome
}

fn cached_sha256(
    cache: &mut HashMap<PathBuf, (FileStamp, String)>,
    path: &Path,
) -> Result<String> {
    if let Some(stamp) = FileStamp::from_path(path) {
        if let Some((cached_stamp, cached_hash)) = cache.get(path) {
            if cached_stamp == &stamp {
                return Ok(cached_hash.clone());
            }
        }
        let (hash, _) = sha256_file(path)?;
        cache.insert(path.to_path_buf(), (stamp, hash.clone()));
        return Ok(hash);
    }
    let (hash, _) = sha256_file(path)?;
    Ok(hash)
}

fn walk_relative_files(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    walk_rec(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_rec(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if name.to_string_lossy() == ".tmp" {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            walk_rec(root, &path, out)?;
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(rel_str);
            }
        }
    }
    Ok(())
}

fn prune_empty_dirs(root: &Path, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            prune_empty_dirs(root, &p);
            if p != root {
                let _ = fs::remove_dir(&p);
            }
        }
    }
}

/// Build an API HTTP client with a short idle pool timeout to avoid stale keep-alive errors.
pub fn build_api_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(20))
        .build()?)
}

/// Build a streaming download HTTP client with a generous per-file transfer timeout.
pub fn build_download_client(timeout_secs: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(timeout_secs.max(30)))
        .pool_idle_timeout(Duration::from_secs(20))
        .build()?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bytes::Bytes;
    use http::{header, Request, Response, StatusCode as HttpStatus};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoBuilder;
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;

    use super::*;
    use crate::manifest::ManifestEntry;

    /// Tiny local mock primary CDN server supporting HTTP Range (`206 Partial Content`).
    async fn spawn_mock_primary(files: HashMap<String, Vec<u8>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let files = Arc::new(files);

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let files = Arc::clone(&files);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let files = Arc::clone(&files);
                        async move {
                            let path = req.uri().path().trim_start_matches('/').to_string();
                            let range_hdr = req
                                .headers()
                                .get(header::RANGE)
                                .and_then(|v| v.to_str().ok())
                                .map(ToString::to_string);

                            let resp = match files.get(&path) {
                                Some(data) => {
                                    if let Some(start) = range_hdr
                                        .as_deref()
                                        .and_then(|r| r.strip_prefix("bytes="))
                                        .and_then(|r| r.strip_suffix('-'))
                                        .and_then(|n| n.parse::<usize>().ok())
                                    {
                                        if start < data.len() {
                                            let slice = data[start..].to_vec();
                                            let end = data.len() - 1;
                                            Response::builder()
                                                .status(HttpStatus::PARTIAL_CONTENT)
                                                .header(
                                                    header::CONTENT_RANGE,
                                                    format!("bytes {start}-{end}/{}", data.len()),
                                                )
                                                .body(Full::new(Bytes::from(slice)))
                                                .unwrap()
                                        } else {
                                            Response::builder()
                                                .status(HttpStatus::RANGE_NOT_SATISFIABLE)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap()
                                        }
                                    } else {
                                        Response::builder()
                                            .status(HttpStatus::OK)
                                            .body(Full::new(Bytes::from(data.clone())))
                                            .unwrap()
                                    }
                                }
                                None => Response::builder()
                                    .status(HttpStatus::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"not found")))
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        format!("http://{addr}")
    }

    #[tokio::test]
    async fn failover_downloads_resumes_verifies_and_trashes_unlisted() {
        let build_bytes = b"echo vr failover mirror test payload with range resume!".to_vec();
        let build_sha = hex::encode(Sha256::digest(&build_bytes));
        let tampered_bytes = b"wrong bytes on primary".to_vec();
        let expected_missing_sha = hex::encode(Sha256::digest(b"real expected bytes"));

        let mut served = HashMap::new();
        served.insert("builds/v36/echovr.zip".to_string(), build_bytes.clone());
        served.insert("builds/v36/mismatch.bin".to_string(), tampered_bytes);
        served.insert(
            "randomDownloadTestFile".to_string(),
            b"probe-bytes".to_vec(),
        );

        let primary_url = spawn_mock_primary(served).await;

        let tmp = tempfile::tempdir().unwrap();
        let cdn_dir = tmp.path().join("cdn-files");
        let trash_dir = tmp.path().join("trash");
        let audit_path = tmp.path().join("failover-audit.jsonl");

        // Pre-seed an obsolete file and a half-downloaded `.part` file to verify Range resume!
        fs::create_dir_all(cdn_dir.join(".tmp")).unwrap();
        fs::write(cdn_dir.join("obsolete.zip"), b"remove-me").unwrap();
        fs::write(
            cdn_dir.join(".tmp").join(format!("{build_sha}.part")),
            &build_bytes[..12],
        )
        .unwrap();

        let cfg = FailoverConfig {
            bind_addr: "127.0.0.1:0".into(),
            primary_cdn_base_url: primary_url,
            cdn_files_dir: cdn_dir.clone(),
            trash_dir: trash_dir.clone(),
            audit_log_path: audit_path.clone(),
            delete_unlisted_files: true,
            protected_files: vec!["randomDownloadTestFile".into()],
            sync_protected_from_primary: true,
            download_timeout_secs: 60,
            retry_delays_secs: vec![1],
            webhook_delay_secs: 0,
            github: GitHubConfig {
                owner: "org".into(),
                repo: "cdn-manifest".into(),
                branch: "main".into(),
                manifest_path: "manifest.json".into(),
                token: String::new(),
                webhook_secret: "whsec".into(),
                poll_interval_secs: 30,
            },
            signing: Default::default(),
        };

        let audit = Arc::new(AuditLog::new(audit_path));
        let syncer = FailoverSyncer::new(
            cfg,
            audit,
            build_api_client().unwrap(),
            build_download_client(60).unwrap(),
        );

        let mut files = BTreeMap::new();
        files.insert(
            "builds/v36/echovr.zip".to_string(),
            ManifestEntry::Short(build_sha.clone()),
        );
        files.insert(
            "builds/v36/mismatch.bin".to_string(),
            ManifestEntry::Short(expected_missing_sha),
        );
        let manifest = Manifest { version: 1, files };

        let status = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();

        // Resumed & verified file is live; mismatched file was rejected and marked pending.
        assert_eq!(status.synced_last_run, vec!["builds/v36/echovr.zip"]);
        assert_eq!(status.pending_files, vec!["builds/v36/mismatch.bin"]);
        assert_eq!(status.trashed_last_run, vec!["obsolete.zip"]);

        assert_eq!(
            fs::read(cdn_dir.join("builds/v36/echovr.zip")).unwrap(),
            build_bytes
        );
        assert!(!cdn_dir.join("builds/v36/mismatch.bin").exists());
        assert!(!cdn_dir.join("obsolete.zip").exists());
        // Protected mirror probe file was automatically bootstrapped from primary!
        assert_eq!(
            fs::read(cdn_dir.join("randomDownloadTestFile")).unwrap(),
            b"probe-bytes"
        );
    }

    #[tokio::test]
    async fn failover_skips_redownloading_stale_etag_until_primary_updates() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::RwLock;

        let old_bytes = b"primary-old-version-payload".to_vec();
        let new_bytes = b"primary-new-version-payload-v2".to_vec();
        let new_sha = hex::encode(Sha256::digest(&new_bytes));

        let served: Arc<RwLock<(Vec<u8>, String)>> =
            Arc::new(RwLock::new((old_bytes.clone(), "\"etag-v1\"".to_string())));
        let get_count = Arc::new(AtomicUsize::new(0));
        let head_count = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        {
            let served = Arc::clone(&served);
            let get_count = Arc::clone(&get_count);
            let head_count = Arc::clone(&head_count);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let served = Arc::clone(&served);
                    let get_count = Arc::clone(&get_count);
                    let head_count = Arc::clone(&head_count);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let served = Arc::clone(&served);
                            let get_count = Arc::clone(&get_count);
                            let head_count = Arc::clone(&head_count);
                            async move {
                                let (data, etag) = served.read().unwrap().clone();
                                let resp = if req.method() == http::Method::HEAD {
                                    head_count.fetch_add(1, Ordering::SeqCst);
                                    Response::builder()
                                        .status(HttpStatus::OK)
                                        .header(header::ETAG, etag)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()
                                } else {
                                    get_count.fetch_add(1, Ordering::SeqCst);
                                    Response::builder()
                                        .status(HttpStatus::OK)
                                        .header(header::ETAG, etag)
                                        .body(Full::new(Bytes::from(data)))
                                        .unwrap()
                                };
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        });
                        let _ = AutoBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            });
        }

        let tmp = tempfile::tempdir().unwrap();
        let cdn_dir = tmp.path().join("cdn-files");
        let trash_dir = tmp.path().join("trash");
        let audit_path = tmp.path().join("failover-audit.jsonl");

        let cfg = FailoverConfig {
            bind_addr: "127.0.0.1:0".into(),
            primary_cdn_base_url: format!("http://{addr}"),
            cdn_files_dir: cdn_dir.clone(),
            trash_dir,
            audit_log_path: audit_path.clone(),
            delete_unlisted_files: true,
            protected_files: vec![],
            sync_protected_from_primary: false,
            download_timeout_secs: 60,
            retry_delays_secs: vec![1],
            webhook_delay_secs: 0,
            github: GitHubConfig {
                owner: "org".into(),
                repo: "cdn-manifest".into(),
                branch: "main".into(),
                manifest_path: "manifest.json".into(),
                token: String::new(),
                webhook_secret: "whsec".into(),
                poll_interval_secs: 30,
            },
            signing: Default::default(),
        };

        let audit = Arc::new(AuditLog::new(audit_path));
        let syncer = FailoverSyncer::new(
            cfg,
            audit,
            build_api_client().unwrap(),
            build_download_client(60).unwrap(),
        );

        let mut files = BTreeMap::new();
        files.insert("game.zip".to_string(), ManifestEntry::Short(new_sha));
        let manifest = Manifest { version: 1, files };

        // 1st attempt: primary still serves v1 -> GET downloads v1, detects mismatch, records stale ETag.
        let s1 = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();
        assert_eq!(s1.pending_files, vec!["game.zip"]);
        assert_eq!(get_count.load(Ordering::SeqCst), 1);

        // 2nd attempt: primary still serves v1 with same ETag -> HEAD short-circuits, NO GET!
        let s2 = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();
        assert_eq!(s2.pending_files, vec!["game.zip"]);
        assert_eq!(get_count.load(Ordering::SeqCst), 1);
        assert_eq!(head_count.load(Ordering::SeqCst), 1);

        // Primary finishes promoting v2 with a new ETag -> HEAD sees new ETag, GET downloads v2!
        *served.write().unwrap() = (new_bytes.clone(), "\"etag-v2\"".to_string());
        let s3 = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();
        assert!(s3.pending_files.is_empty());
        assert_eq!(s3.synced_last_run, vec!["game.zip"]);
        assert_eq!(get_count.load(Ordering::SeqCst), 2);
        assert_eq!(fs::read(cdn_dir.join("game.zip")).unwrap(), new_bytes);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn failover_defers_locked_target_keeping_verified_part_and_locked_trash() {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;

        let new_bytes = b"failover-new-build-bytes".to_vec();
        let new_sha = hex::encode(Sha256::digest(&new_bytes));

        let mut served = HashMap::new();
        served.insert("game.zip".to_string(), new_bytes.clone());
        let primary_url = spawn_mock_primary(served).await;

        let tmp = tempfile::tempdir().unwrap();
        let cdn_dir = tmp.path().join("cdn-files");
        let trash_dir = tmp.path().join("trash");
        let audit_path = tmp.path().join("failover-audit.jsonl");

        fs::create_dir_all(&cdn_dir).unwrap();
        let live_game = cdn_dir.join("game.zip");
        let old_unlisted = cdn_dir.join("obsolete.zip");
        fs::write(&live_game, b"old-live-bytes").unwrap();
        fs::write(&old_unlisted, b"old-unlisted-bytes").unwrap();

        let cfg = FailoverConfig {
            bind_addr: "127.0.0.1:0".into(),
            primary_cdn_base_url: primary_url,
            cdn_files_dir: cdn_dir.clone(),
            trash_dir: trash_dir.clone(),
            audit_log_path: audit_path.clone(),
            delete_unlisted_files: true,
            protected_files: vec![],
            sync_protected_from_primary: false,
            download_timeout_secs: 60,
            retry_delays_secs: vec![1],
            webhook_delay_secs: 0,
            github: GitHubConfig {
                owner: "org".into(),
                repo: "cdn-manifest".into(),
                branch: "main".into(),
                manifest_path: "manifest.json".into(),
                token: String::new(),
                webhook_secret: "whsec".into(),
                poll_interval_secs: 30,
            },
            signing: Default::default(),
        };

        let audit = Arc::new(AuditLog::new(audit_path));
        let syncer = FailoverSyncer::new(
            cfg,
            audit,
            build_api_client().unwrap(),
            build_download_client(60).unwrap(),
        );

        let mut files = BTreeMap::new();
        files.insert("game.zip".to_string(), ManifestEntry::Short(new_sha.clone()));
        let manifest = Manifest { version: 1, files };

        // Lock both live `game.zip` and unlisted `obsolete.zip` like Caddy serving downloads.
        let h1 = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&live_game)
            .unwrap();
        let h2 = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&old_unlisted)
            .unwrap();

        let s1 = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();
        assert!(s1.last_error.is_none());
        assert_eq!(s1.pending_files, vec!["game.zip"]);
        assert_eq!(s1.locked_trash_files, vec!["obsolete.zip"]);
        assert!(s1.needs_retry());
        // Verified `.part` file was preserved in `.tmp/`, and `obsolete.zip` was NOT copied to trash.
        assert!(cdn_dir.join(".tmp").join(format!("{new_sha}.part")).exists());
        assert!(!trash_dir.exists() || fs::read_dir(&trash_dir).unwrap().next().is_none());

        drop(h1);
        drop(h2);

        let s2 = syncer.apply_manifest_direct(&manifest, "retry").await.unwrap();
        assert!(!s2.needs_retry());
        assert_eq!(s2.synced_last_run, vec!["game.zip"]);
        assert_eq!(s2.trashed_last_run, vec!["obsolete.zip"]);
        assert_eq!(fs::read(&live_game).unwrap(), new_bytes);
        assert!(!old_unlisted.exists());
    }

    #[tokio::test]
    async fn failover_verifies_signed_manifest_and_package_sidecars() {
        use crate::config::SigningConfig;
        use crate::signing::{sign_manifest_bytes, sign_package_metadata, TrustedKey};
        use ed25519_dalek::SigningKey;

        let sk = SigningKey::from_bytes(&[88u8; 32]);
        let wrong_sk = SigningKey::from_bytes(&[99u8; 32]);
        let tk = TrustedKey {
            label: "CDN1".into(),
            verifying_key: sk.verifying_key(),
        };

        let good_bytes = b"signed-failover-payload".to_vec();
        let good_sha = hex::encode(Sha256::digest(&good_bytes));
        let good_sig = serde_json::to_vec(
            &sign_package_metadata(
                "pc/prod/good.kfclvl",
                &good_sha,
                good_bytes.len() as u64,
                BTreeMap::new(),
                &[("CDN1", &sk)],
                1_700_000_000,
            )
            .unwrap(),
        )
        .unwrap();

        let forged_bytes = b"forged-failover-payload".to_vec();
        let forged_sha = hex::encode(Sha256::digest(&forged_bytes));
        let forged_sig = serde_json::to_vec(
            &sign_package_metadata(
                "pc/prod/forged.kfclvl",
                &forged_sha,
                forged_bytes.len() as u64,
                BTreeMap::new(),
                &[("CDN1", &wrong_sk)],
                1_700_000_000,
            )
            .unwrap(),
        )
        .unwrap();

        let mut served = HashMap::new();
        served.insert("pc/prod/good.kfclvl".into(), good_bytes.clone());
        served.insert("pc/prod/good.kfclvl.sig".into(), good_sig.clone());
        served.insert("pc/prod/forged.kfclvl".into(), forged_bytes);
        served.insert("pc/prod/forged.kfclvl.sig".into(), forged_sig);
        let primary_url = spawn_mock_primary(served).await;

        let tmp = tempfile::tempdir().unwrap();
        let cdn_dir = tmp.path().join("cdn-files");
        let trash_dir = tmp.path().join("trash");
        let audit_path = tmp.path().join("failover-audit.jsonl");

        let cfg = FailoverConfig {
            bind_addr: "127.0.0.1:0".into(),
            primary_cdn_base_url: primary_url,
            cdn_files_dir: cdn_dir.clone(),
            trash_dir,
            audit_log_path: audit_path.clone(),
            delete_unlisted_files: true,
            protected_files: vec![],
            sync_protected_from_primary: false,
            download_timeout_secs: 60,
            retry_delays_secs: vec![1],
            webhook_delay_secs: 0,
            github: GitHubConfig {
                owner: "org".into(),
                repo: "cdn-manifest".into(),
                branch: "signed".into(),
                manifest_path: "manifest.json".into(),
                token: String::new(),
                webhook_secret: "whsec".into(),
                poll_interval_secs: 30,
            },
            signing: SigningConfig {
                trusted_keys: vec![tk.to_pinned_line()],
                threshold: 1,
                require_signed_manifest: true,
                require_signed_packages: true,
                serial_state_path: tmp.path().join("failover-serial.json"),
            },
        };

        let audit = Arc::new(AuditLog::new(audit_path));
        let syncer = FailoverSyncer::new(
            cfg,
            audit,
            build_api_client().unwrap(),
            build_download_client(60).unwrap(),
        );

        let mut files = BTreeMap::new();
        files.insert("pc/prod/good.kfclvl".into(), ManifestEntry::Short(good_sha));
        files.insert("pc/prod/forged.kfclvl".into(), ManifestEntry::Short(forged_sha));
        let m_bytes = serde_json::to_vec(&Manifest { version: 1, files }).unwrap();
        let msig = serde_json::to_vec(
            &sign_manifest_bytes(&m_bytes, 3, &[("CDN1", &sk)], 1_700_000_000).unwrap(),
        )
        .unwrap();

        let st = syncer
            .apply_signed_manifest_direct(&m_bytes, Some(&msig), "test")
            .await
            .unwrap();
        assert!(st.manifest_signed);
        assert_eq!(st.manifest_serial, Some(3));
        assert_eq!(st.synced_last_run, vec!["pc/prod/good.kfclvl"]);
        assert_eq!(st.pending_files, vec!["pc/prod/forged.kfclvl"]);
        assert_eq!(fs::read(cdn_dir.join("pc/prod/good.kfclvl")).unwrap(), good_bytes);
        assert_eq!(fs::read(cdn_dir.join("pc/prod/good.kfclvl.sig")).unwrap(), good_sig);
        assert!(!cdn_dir.join("pc/prod/forged.kfclvl").exists());

        // Rollback serial rejected.
        let msig_old = serde_json::to_vec(
            &sign_manifest_bytes(&m_bytes, 2, &[("CDN1", &sk)], 1_700_000_000).unwrap(),
        )
        .unwrap();
        assert!(syncer
            .apply_signed_manifest_direct(&m_bytes, Some(&msig_old), "rollback")
            .await
            .is_err());
    }
}
