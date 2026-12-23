use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::warn;

use crate::audit::AuditLog;
use crate::config::PublisherConfig;
use crate::crypto::{is_valid_sha256, random_hex, sha256_file, verify_hmac_sha256_hex};
use crate::fs_ops::{self, MoveOutcome, ReplaceOutcome};
use crate::staging::{join_safe_rel, sanitize_rel_path, StagingStore};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ManifestEntry {
    Short(String),
    Detailed {
        sha256: String,
        #[serde(default)]
        notes: Option<String>,
    },
}

impl ManifestEntry {
    pub fn sha256(&self) -> &str {
        match self {
            ManifestEntry::Short(s) => s.trim(),
            ManifestEntry::Detailed { sha256, .. } => sha256.trim(),
        }
    }

    pub fn notes(&self) -> Option<&str> {
        match self {
            ManifestEntry::Short(_) => None,
            ManifestEntry::Detailed { notes, .. } => notes.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Manifest {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub files: BTreeMap<String, ManifestEntry>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveFileStatus {
    pub path: String,
    pub sha256: String,
    pub notes: Option<String>,
    /// `"live"`, `"locked"`, or `"missing_in_staging"`
    pub status: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SyncStatus {
    pub last_sync_at: Option<String>,
    pub last_source: Option<String>,
    pub last_etag: Option<String>,
    pub last_error: Option<String>,
    pub promoted_last_run: Vec<String>,
    pub trashed_last_run: Vec<String>,
    pub missing_in_staging: Vec<String>,
    #[serde(default)]
    pub locked_files: Vec<String>,
    #[serde(default)]
    pub locked_trash_files: Vec<String>,
    pub manifest_files: Vec<LiveFileStatus>,
}

impl SyncStatus {
    pub fn has_locked(&self) -> bool {
        !self.locked_files.is_empty() || !self.locked_trash_files.is_empty()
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

struct SyncInner {
    etag: Option<String>,
    last_manifest: Option<Manifest>,
    status: SyncStatus,
    hash_cache: HashMap<PathBuf, (FileStamp, String)>,
}

pub struct ManifestSyncer {
    cfg: PublisherConfig,
    staging: StagingStore,
    audit: Arc<AuditLog>,
    http: reqwest::Client,
    inner: Mutex<SyncInner>,
}

impl ManifestSyncer {
    pub fn new(
        cfg: PublisherConfig,
        staging: StagingStore,
        audit: Arc<AuditLog>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            cfg,
            staging,
            audit,
            http,
            inner: Mutex::new(SyncInner {
                etag: None,
                last_manifest: None,
                status: SyncStatus::default(),
                hash_cache: HashMap::new(),
            }),
        }
    }

    pub async fn status(&self) -> SyncStatus {
        self.inner.lock().await.status.clone()
    }

    /// Fetch `manifest.json` from the GitHub repository and reconcile `cdn-files/`.
    pub async fn sync_from_github(&self, trigger: &str, force: bool) -> Result<SyncStatus> {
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
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github.raw+json")
            .header(reqwest::header::USER_AGENT, "EchoVR-CDN-Publisher/0.1")
            .header("X-GitHub-Api-Version", "2022-11-28");

        if !gh.token.trim().is_empty() {
            req = req.bearer_auth(gh.token.trim());
        }

        if !force {
            if let Some(etag) = &inner.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag);
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("GitHub fetch failed: {e}");
                inner.status.last_error = Some(msg.clone());
                self.audit.record("manifest_sync_error", trigger, &msg);
                bail!(msg);
            }
        };

        let manifest = if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            match inner.last_manifest.clone() {
                Some(m) => m,
                None => {
                    // Shouldn't happen, force refetch next time.
                    inner.etag = None;
                    bail!("received 304 Not Modified without cached manifest");
                }
            }
        } else if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let msg = format!("GitHub API returned {status}: {body}");
            inner.status.last_error = Some(msg.clone());
            self.audit.record("manifest_sync_error", trigger, &msg);
            bail!(msg);
        } else {
            let new_etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let body = resp.text().await.context("read GitHub manifest body")?;
            let parsed: Manifest = match serde_json::from_str(&body) {
                Ok(m) => m,
                Err(e) => {
                    let msg = format!("invalid manifest.json JSON: {e}");
                    inner.status.last_error = Some(msg.clone());
                    self.audit.record("manifest_sync_error", trigger, &msg);
                    bail!(msg);
                }
            };
            inner.etag = new_etag;
            inner.last_manifest = Some(parsed.clone());
            parsed
        };

        let result = self.apply_manifest_locked(&mut inner, &manifest, trigger);
        match result {
            Ok(st) => Ok(st),
            Err(e) => {
                let msg = format!("{e:#}");
                inner.status.last_error = Some(msg.clone());
                self.audit.record("manifest_sync_error", trigger, &msg);
                Err(e)
            }
        }
    }

    /// Re-apply the already-fetched GitHub manifest against local `staging/` (e.g. right after
    /// someone finishes uploading a file whose PR was already merged, or when retrying a locked file).
    pub async fn reconcile_cached(&self, trigger: &str) -> Result<Option<SyncStatus>> {
        let mut inner = self.inner.lock().await;
        let Some(manifest) = inner.last_manifest.clone() else {
            return Ok(None);
        };
        match self.apply_manifest_locked(&mut inner, &manifest, trigger) {
            Ok(status) => Ok(Some(status)),
            Err(e) => {
                let msg = format!("{e:#}");
                inner.status.last_error = Some(msg.clone());
                self.audit.record("manifest_sync_error", trigger, &msg);
                Err(e)
            }
        }
    }

    /// Apply a manifest directly (used in unit tests without hitting GitHub).
    #[cfg(test)]
    pub async fn apply_manifest_direct(&self, manifest: &Manifest, trigger: &str) -> Result<SyncStatus> {
        let mut inner = self.inner.lock().await;
        inner.last_manifest = Some(manifest.clone());
        self.apply_manifest_locked(&mut inner, manifest, trigger)
    }

    fn apply_manifest_locked(
        &self,
        inner: &mut SyncInner,
        manifest: &Manifest,
        trigger: &str,
    ) -> Result<SyncStatus> {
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

        fs::create_dir_all(&self.cfg.cdn_files_dir).with_context(|| {
            format!(
                "create cdn_files_dir {}",
                self.cfg.cdn_files_dir.display()
            )
        })?;
        let tmp_dir = self.cfg.cdn_files_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("create temp dir {}", tmp_dir.display()))?;

        let mut promoted = Vec::new();
        let mut promoted_hashes: HashSet<String> = HashSet::new();
        let mut missing_in_staging = Vec::new();
        let mut missing_hashes: HashSet<String> = HashSet::new();
        let mut locked_files = Vec::new();
        let mut locked_hashes: HashSet<String> = HashSet::new();
        let mut manifest_files = Vec::new();

        // 2. Promote any missing or outdated files from `staging/blobs/<sha256>`.
        for (rel_path, expected_sha, notes) in &validated {
            let target_path = join_safe_rel(&self.cfg.cdn_files_dir, rel_path)?;

            if target_path.exists() {
                if let Ok(live_sha) = cached_sha256(&mut inner.hash_cache, &target_path) {
                    if live_sha == *expected_sha {
                        let size = fs::metadata(&target_path).ok().map(|m| m.len());
                        manifest_files.push(LiveFileStatus {
                            path: rel_path.clone(),
                            sha256: expected_sha.clone(),
                            notes: notes.clone(),
                            status: "live".to_string(),
                            size,
                        });
                        continue;
                    }
                }
            }

            let blob_path = self.staging.blob_path(expected_sha)?;
            if !blob_path.exists() {
                missing_in_staging.push(rel_path.clone());
                missing_hashes.insert(expected_sha.clone());
                manifest_files.push(LiveFileStatus {
                    path: rel_path.clone(),
                    sha256: expected_sha.clone(),
                    notes: notes.clone(),
                    status: "missing_in_staging".to_string(),
                    size: None,
                });
                continue;
            }

            // On Windows, if Caddy is currently streaming the existing live file to a client or
            // failover mirror, defer before re-hashing/copying a potentially multi-GB staged blob.
            if target_path.exists() && !fs_ops::can_replace_or_delete(&target_path) {
                warn!(
                    path = %rel_path,
                    "live file is currently in use by an active download; deferring replacement"
                );
                locked_files.push(rel_path.clone());
                locked_hashes.insert(expected_sha.clone());
                let size = fs::metadata(&target_path).ok().map(|m| m.len());
                manifest_files.push(LiveFileStatus {
                    path: rel_path.clone(),
                    sha256: expected_sha.clone(),
                    notes: notes.clone(),
                    status: "locked".to_string(),
                    size,
                });
                continue;
            }

            // Re-verify the staged blob's SHA-256 on disk before promoting.
            let (actual_sha, size) = sha256_file(&blob_path)?;
            if actual_sha != *expected_sha {
                bail!(
                    "staged blob integrity mismatch for '{}': expected {}, got {}",
                    rel_path,
                    expected_sha,
                    actual_sha
                );
            }

            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create parent dir {}", parent.display()))?;
            }

            let tmp_target = tmp_dir.join(format!("promote_{}", random_hex(8)));
            // Prefer hard-link (instant, zero extra disk space on same volume); fall back to copy.
            if fs::hard_link(&blob_path, &tmp_target).is_err() {
                fs::copy(&blob_path, &tmp_target).with_context(|| {
                    format!(
                        "copy staged blob {} to {}",
                        blob_path.display(),
                        tmp_target.display()
                    )
                })?;
            }

            match fs_ops::atomic_replace(&tmp_target, &target_path, &tmp_dir)? {
                ReplaceOutcome::Replaced => {}
                ReplaceOutcome::Locked(err) => {
                    let _ = fs::remove_file(&tmp_target);
                    warn!(
                        path = %rel_path,
                        error = %err,
                        "live file is currently in use by an active download; deferring replacement"
                    );
                    locked_files.push(rel_path.clone());
                    locked_hashes.insert(expected_sha.clone());
                    let existing_size = fs::metadata(&target_path).ok().map(|m| m.len());
                    manifest_files.push(LiveFileStatus {
                        path: rel_path.clone(),
                        sha256: expected_sha.clone(),
                        notes: notes.clone(),
                        status: "locked".to_string(),
                        size: existing_size,
                    });
                    continue;
                }
            }

            if let Some(stamp) = FileStamp::from_path(&target_path) {
                inner
                    .hash_cache
                    .insert(target_path.clone(), (stamp, expected_sha.clone()));
            }

            promoted.push(rel_path.clone());
            promoted_hashes.insert(expected_sha.clone());
            self.audit.record(
                "file_promoted",
                trigger,
                format!("{rel_path} ({expected_sha}, {size} bytes)"),
            );
            manifest_files.push(LiveFileStatus {
                path: rel_path.clone(),
                sha256: expected_sha.clone(),
                notes: notes.clone(),
                status: "live".to_string(),
                size: Some(size),
            });
        }

        // 3. Optionally prune staged blobs that were promoted and are not still needed.
        if self.cfg.prune_staged_after_promote {
            for sha in &promoted_hashes {
                if !missing_hashes.contains(sha) && !locked_hashes.contains(sha) {
                    let _ = self.staging.delete_staged(sha);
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

            let live_files = walk_relative_files(&self.cfg.cdn_files_dir)?;
            let trash_stamp = OffsetDateTime::now_utc().unix_timestamp().to_string();
            let trash_batch_dir = self.cfg.trash_dir.join(&trash_stamp);

            for rel in live_files {
                if desired_paths.contains(&rel) || protected.contains(&rel) {
                    continue;
                }
                let src = join_safe_rel(&self.cfg.cdn_files_dir, &rel)?;
                let dst = join_safe_rel(&trash_batch_dir, &rel)?;
                match fs_ops::move_to_trash(&src, &dst)? {
                    MoveOutcome::Moved => {
                        inner.hash_cache.remove(&src);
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

        let _ = fs::remove_dir_all(&tmp_dir);

        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();

        if !promoted.is_empty() || !trashed.is_empty() {
            self.audit.record(
                "manifest_sync",
                trigger,
                format!(
                    "promoted={}, trashed={}, missing_in_staging={}, locked={}",
                    promoted.len(),
                    trashed.len(),
                    missing_in_staging.len(),
                    locked_files.len() + locked_trash_files.len()
                ),
            );
        }

        let status = SyncStatus {
            last_sync_at: Some(now),
            last_source: Some(trigger.to_string()),
            last_etag: inner.etag.clone(),
            last_error: None,
            promoted_last_run: promoted,
            trashed_last_run: trashed,
            missing_in_staging,
            locked_files,
            locked_trash_files,
            manifest_files,
        };
        inner.status = status.clone();
        Ok(status)
    }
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
        let name_str = name.to_string_lossy();
        if name_str == ".tmp" {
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

#[derive(Debug, Deserialize)]
struct GitHubPushPayload {
    #[serde(rename = "ref")]
    git_ref: Option<String>,
}

/// Verify GitHub's `X-Hub-Signature-256` HMAC-SHA256 header.
pub fn verify_github_signature(secret: &str, body: &[u8], signature_header: Option<&str>) -> bool {
    if secret.trim().is_empty() {
        return false;
    }
    let Some(sig) = signature_header else {
        return false;
    };
    let Some(hex_sig) = sig.strip_prefix("sha256=") else {
        return false;
    };
    verify_hmac_sha256_hex(secret.as_bytes(), body, hex_sig)
}

/// Check if a GitHub `push` webhook payload targets the configured branch.
pub fn push_matches_branch(body: &[u8], branch: &str) -> bool {
    let Ok(payload) = serde_json::from_slice::<GitHubPushPayload>(body) else {
        return false;
    };
    let expected = format!("refs/heads/{}", branch.trim());
    payload.git_ref.as_deref() == Some(expected.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GitHubConfig;
    use crate::crypto::hmac_sha256;

    #[tokio::test]
    async fn promotes_staged_file_and_trashes_unlisted_preserving_protected() {
        let tmp = tempfile::tempdir().unwrap();
        let staging_dir = tmp.path().join("staging");
        let cdn_dir = tmp.path().join("cdn-files");
        let trash_dir = tmp.path().join("trash");
        let audit_path = tmp.path().join("audit.jsonl");

        fs::create_dir_all(&cdn_dir).unwrap();
        fs::write(cdn_dir.join("randomDownloadTestFile"), b"keep-me").unwrap();
        fs::write(cdn_dir.join("obsolete.zip"), b"old-build").unwrap();

        let staging = StagingStore::new(staging_dir.clone(), 1024 * 1024, 10_000_000).unwrap();
        let payload = b"echo vr new build bytes";
        let id = staging
            .init_upload("builds/v35/game.zip", "game.zip", payload.len() as u64, 1, "u1", "Tester")
            .unwrap();
        staging.write_chunk(&id, 0, "u1", payload).unwrap();
        let staged = staging.complete_upload(&id, "u1").unwrap();

        let cfg = PublisherConfig {
            bind_addr: "127.0.0.1:0".into(),
            public_origin: "https://publish.example.com".into(),
            cdn_public_base_url: "https://cdn.example.com".into(),
            discord_config_path: tmp.path().join("discordconfig.json"),
            staging_dir,
            cdn_files_dir: cdn_dir.clone(),
            trash_dir: trash_dir.clone(),
            audit_log_path: audit_path.clone(),
            session_secret: "0123456789abcdef0123456789abcdef".into(),
            session_ttl_hours: 8,
            max_chunk_bytes: 1024 * 1024,
            max_upload_bytes: 10_000_000,
            delete_unlisted_files: true,
            prune_staged_after_promote: true,
            protected_files: vec!["randomDownloadTestFile".into()],
            github: GitHubConfig {
                owner: "org".into(),
                repo: "repo".into(),
                branch: "main".into(),
                manifest_path: "manifest.json".into(),
                token: "tok".into(),
                webhook_secret: "whsec".into(),
                poll_interval_secs: 60,
            },
        };

        let audit = Arc::new(AuditLog::new(audit_path));
        let syncer = ManifestSyncer::new(cfg, staging.clone(), audit, reqwest::Client::new());

        let mut files = BTreeMap::new();
        files.insert(
            "builds/v35/game.zip".to_string(),
            ManifestEntry::Detailed {
                sha256: staged.sha256.clone(),
                notes: Some("v35".into()),
            },
        );
        let manifest = Manifest { version: 1, files };

        let status = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();
        assert_eq!(status.promoted_last_run, vec!["builds/v35/game.zip"]);
        assert_eq!(status.trashed_last_run, vec!["obsolete.zip"]);
        assert!(status.missing_in_staging.is_empty());

        // Promoted file exists and matches bytes; protected file preserved; obsolete moved to trash.
        assert_eq!(fs::read(cdn_dir.join("builds/v35/game.zip")).unwrap(), payload);
        assert!(cdn_dir.join("randomDownloadTestFile").exists());
        assert!(!cdn_dir.join("obsolete.zip").exists());
        // Staged copy was pruned after promotion.
        assert!(staging.list_staged().unwrap().is_empty());
    }

    #[test]
    fn verifies_github_webhook_signature_and_branch() {
        let secret = "super-secret";
        let body = br#"{"ref":"refs/heads/main"}"#;
        let mac = hex::encode(hmac_sha256(secret.as_bytes(), body));
        let hdr = format!("sha256={mac}");
        assert!(verify_github_signature(secret, body, Some(&hdr)));
        assert!(!verify_github_signature(secret, body, Some("sha256=deadbeef")));
        assert!(push_matches_branch(body, "main"));
        assert!(!push_matches_branch(body, "dev"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn defers_locked_files_without_failing_sync_and_completes_on_retry() {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;

        let tmp = tempfile::tempdir().unwrap();
        let staging_dir = tmp.path().join("staging");
        let cdn_dir = tmp.path().join("cdn-files");
        let trash_dir = tmp.path().join("trash");
        let audit_path = tmp.path().join("audit.jsonl");

        fs::create_dir_all(cdn_dir.join("builds")).unwrap();
        let locked_replace_path = cdn_dir.join("builds/game.zip");
        let locked_trash_path = cdn_dir.join("old_removed.zip");
        fs::write(&locked_replace_path, b"old-game-bytes").unwrap();
        fs::write(&locked_trash_path, b"obsolete-being-downloaded").unwrap();

        let staging = StagingStore::new(staging_dir.clone(), 1024 * 1024, 10_000_000).unwrap();

        // Stage a replacement for `builds/game.zip` AND a brand-new unlocked file `builds/new.bin`.
        let new_game = b"new-game-bytes-v2";
        let id1 = staging
            .init_upload("builds/game.zip", "game.zip", new_game.len() as u64, 1, "u1", "Tester")
            .unwrap();
        staging.write_chunk(&id1, 0, "u1", new_game).unwrap();
        let staged_game = staging.complete_upload(&id1, "u1").unwrap();

        let other_bytes = b"unlocked-new-file";
        let id2 = staging
            .init_upload("builds/new.bin", "new.bin", other_bytes.len() as u64, 1, "u1", "Tester")
            .unwrap();
        staging.write_chunk(&id2, 0, "u1", other_bytes).unwrap();
        let staged_other = staging.complete_upload(&id2, "u1").unwrap();

        let cfg = PublisherConfig {
            bind_addr: "127.0.0.1:0".into(),
            public_origin: "https://publish.example.com".into(),
            cdn_public_base_url: "https://cdn.example.com".into(),
            discord_config_path: tmp.path().join("discordconfig.json"),
            staging_dir,
            cdn_files_dir: cdn_dir.clone(),
            trash_dir: trash_dir.clone(),
            audit_log_path: audit_path.clone(),
            session_secret: "0123456789abcdef0123456789abcdef".into(),
            session_ttl_hours: 8,
            max_chunk_bytes: 1024 * 1024,
            max_upload_bytes: 10_000_000,
            delete_unlisted_files: true,
            prune_staged_after_promote: true,
            protected_files: vec!["randomDownloadTestFile".into()],
            github: GitHubConfig {
                owner: "org".into(),
                repo: "repo".into(),
                branch: "main".into(),
                manifest_path: "manifest.json".into(),
                token: String::new(),
                webhook_secret: "whsec".into(),
                poll_interval_secs: 60,
            },
        };

        let audit = Arc::new(AuditLog::new(audit_path));
        let syncer = ManifestSyncer::new(cfg, staging.clone(), audit, reqwest::Client::new());

        let mut files = BTreeMap::new();
        files.insert(
            "builds/game.zip".to_string(),
            ManifestEntry::Short(staged_game.sha256.clone()),
        );
        files.insert(
            "builds/new.bin".to_string(),
            ManifestEntry::Short(staged_other.sha256.clone()),
        );
        let manifest = Manifest { version: 1, files };

        // Simulate Caddy holding open read handles without `FILE_SHARE_DELETE`.
        let h1 = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&locked_replace_path)
            .unwrap();
        let h2 = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&locked_trash_path)
            .unwrap();

        let status = syncer.apply_manifest_direct(&manifest, "test").await.unwrap();
        assert!(status.last_error.is_none());
        assert_eq!(status.promoted_last_run, vec!["builds/new.bin"]);
        assert_eq!(status.locked_files, vec!["builds/game.zip"]);
        assert_eq!(status.locked_trash_files, vec!["old_removed.zip"]);
        assert!(status.has_locked());

        // Unlocked file was promoted; locked file still serves old version; staged blob retained;
        // locked unlisted file was NOT duplicated into `trash/`.
        assert_eq!(fs::read(cdn_dir.join("builds/new.bin")).unwrap(), other_bytes);
        assert_eq!(fs::read(&locked_replace_path).unwrap(), b"old-game-bytes");
        assert!(staging.blob_path(&staged_game.sha256).unwrap().exists());
        assert!(locked_trash_path.exists());
        assert!(!trash_dir.exists() || fs::read_dir(&trash_dir).unwrap().next().is_none());

        // Release Caddy's read handles and retry via `reconcile_cached`.
        drop(h1);
        drop(h2);

        let status2 = syncer.reconcile_cached("retry-locked").await.unwrap().unwrap();
        assert!(!status2.has_locked());
        assert_eq!(status2.promoted_last_run, vec!["builds/game.zip"]);
        assert_eq!(status2.trashed_last_run, vec!["old_removed.zip"]);
        assert_eq!(fs::read(&locked_replace_path).unwrap(), new_game);
        assert!(!locked_trash_path.exists());
        assert!(!staging.blob_path(&staged_game.sha256).unwrap().exists());
    }
}
