use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::signing::{parse_trusted_keys, TrustedKey};

/// Discord OAuth2 & guild role configuration loaded from `discordconfig.json`.
///
/// Re-read from disk on login/auth checks so changing `guild_id` or `required_role_ids`
/// takes effect immediately without restarting the server.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DiscordConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub guild_id: String,
    /// Optional singular role ID (accepted alongside `required_role_ids` for convenience).
    #[serde(default)]
    pub required_role_id: Option<String>,
    /// One or more Discord role IDs; the user must hold at least one of them in `guild_id`.
    #[serde(default)]
    pub required_role_ids: Vec<String>,
}

impl DiscordConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read Discord config at {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse JSON in {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn effective_role_ids(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .required_role_ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(single) = self.required_role_id.as_deref() {
            let trimmed = single.trim();
            if !trimmed.is_empty() && !out.contains(&trimmed) {
                out.push(trimmed);
            }
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if self.client_id.trim().is_empty() {
            bail!("discordconfig.json: client_id must not be empty");
        }
        if self.client_secret.trim().is_empty() {
            bail!("discordconfig.json: client_secret must not be empty");
        }
        if self.redirect_uri.trim().is_empty() {
            bail!("discordconfig.json: redirect_uri must not be empty");
        }
        if self.guild_id.trim().is_empty() {
            bail!("discordconfig.json: guild_id must not be empty");
        }
        if self.effective_role_ids().is_empty() {
            bail!("discordconfig.json: specify at least one role ID in required_role_ids (or required_role_id)");
        }
        Ok(())
    }

    pub fn user_has_required_role(&self, user_roles: &[String]) -> bool {
        let required = self.effective_role_ids();
        user_roles
            .iter()
            .any(|role| required.iter().any(|req| req == &role.as_str()))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GitHubConfig {
    pub owner: String,
    pub repo: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_manifest_path")]
    pub manifest_path: String,
    /// Optional GitHub Personal Access Token (leave empty for a public manifest repo;
    /// add a read-only `Contents` token for private repos or a higher API rate limit).
    #[serde(default)]
    pub token: String,
    /// Shared secret configured in the GitHub repository webhook (`X-Hub-Signature-256`).
    #[serde(default)]
    pub webhook_secret: String,
    /// Background polling fallback interval in seconds (0 disables polling).
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
}

fn default_branch() -> String {
    "main".to_string()
}

fn default_manifest_path() -> String {
    "manifest.json".to_string()
}

fn default_poll_interval() -> u64 {
    60
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SigningConfig {
    /// Pinned Ed25519 public keys (`"LABEL BASE64_PUBKEY"` lines).
    #[serde(default)]
    pub trusted_keys: Vec<String>,
    /// Minimum number of distinct trusted keys that must sign (default 1).
    #[serde(default = "default_signature_threshold")]
    pub threshold: usize,
    /// Require a valid `manifest.json.sig` (with monotonic `serial`) before syncing.
    #[serde(default)]
    pub require_signed_manifest: bool,
    /// Require a valid `<path>.sig` for every promoted/synced package.
    #[serde(default)]
    pub require_signed_packages: bool,
    /// Persistent anti-rollback state storing the highest accepted manifest `serial`.
    #[serde(default = "default_serial_state_path")]
    pub serial_state_path: PathBuf,
}

impl Default for SigningConfig {
    fn default() -> Self {
        Self {
            trusted_keys: Vec::new(),
            threshold: default_signature_threshold(),
            require_signed_manifest: false,
            require_signed_packages: false,
            serial_state_path: default_serial_state_path(),
        }
    }
}

fn default_signature_threshold() -> usize {
    1
}

fn default_serial_state_path() -> PathBuf {
    PathBuf::from("signing-state.json")
}

impl SigningConfig {
    pub fn parsed_keys(&self) -> Result<Vec<TrustedKey>> {
        parse_trusted_keys(&self.trusted_keys)
    }

    pub fn validate(&self, canonical_cdn: &Path) -> Result<()> {
        let keys = self.parsed_keys()?;
        if (self.require_signed_manifest || self.require_signed_packages) && keys.is_empty() {
            bail!(
                "signing config requires signatures, but signing.trusted_keys is empty"
            );
        }
        if !keys.is_empty() && self.threshold == 0 {
            bail!("signing.threshold must be at least 1");
        }
        if let Ok(canon) = std::fs::canonicalize(&self.serial_state_path) {
            if canon.starts_with(canonical_cdn) {
                bail!(
                    "SECURITY ERROR: signing.serial_state_path ({}) is inside public cdn_files_dir ({})!",
                    canon.display(),
                    canonical_cdn.display()
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PublisherConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    pub public_origin: String,
    #[serde(default = "default_cdn_public_base_url")]
    pub cdn_public_base_url: String,
    #[serde(default = "default_discord_config_path")]
    pub discord_config_path: PathBuf,
    #[serde(default = "default_staging_dir")]
    pub staging_dir: PathBuf,
    #[serde(default = "default_cdn_files_dir")]
    pub cdn_files_dir: PathBuf,
    #[serde(default = "default_trash_dir")]
    pub trash_dir: PathBuf,
    #[serde(default = "default_audit_log_path")]
    pub audit_log_path: PathBuf,
    /// Secret used to sign session cookies (HMAC-SHA256). Must be at least 32 characters.
    pub session_secret: String,
    #[serde(default = "default_session_ttl_hours")]
    pub session_ttl_hours: u64,
    /// Maximum size per uploaded chunk in bytes (keep under Cloudflare's 100 MiB proxy limit).
    #[serde(default = "default_max_chunk_bytes")]
    pub max_chunk_bytes: u64,
    /// Maximum total size for a single uploaded file in bytes (default 20 GiB).
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    /// Move files in `cdn-files/` that are not in `manifest.json` (and not protected) into `trash/`.
    #[serde(default = "default_true")]
    pub delete_unlisted_files: bool,
    /// Remove the staged blob after it has been promoted into `cdn-files/` to save disk space.
    #[serde(default = "default_true")]
    pub prune_staged_after_promote: bool,
    /// Relative paths in `cdn-files/` that will never be deleted even if omitted from `manifest.json`.
    #[serde(default = "default_protected_files")]
    pub protected_files: Vec<String>,
    pub github: GitHubConfig,
    /// Optional Ed25519 manifest & package signature verification settings.
    #[serde(default)]
    pub signing: SigningConfig,
}

fn default_bind_addr() -> String {
    "127.0.0.1:8081".to_string()
}

fn default_cdn_public_base_url() -> String {
    "https://cdn.example.com".to_string()
}

fn default_discord_config_path() -> PathBuf {
    PathBuf::from("discordconfig.json")
}

fn default_staging_dir() -> PathBuf {
    PathBuf::from("staging")
}

fn default_cdn_files_dir() -> PathBuf {
    PathBuf::from("cdn-files")
}

fn default_trash_dir() -> PathBuf {
    PathBuf::from("trash")
}

fn default_audit_log_path() -> PathBuf {
    PathBuf::from("audit.jsonl")
}

fn default_session_ttl_hours() -> u64 {
    8
}

fn default_max_chunk_bytes() -> u64 {
    50 * 1024 * 1024 // 50 MiB (safe margin below Cloudflare's 100 MiB limit)
}

fn default_max_upload_bytes() -> u64 {
    20 * 1024 * 1024 * 1024 // 20 GiB
}

fn default_true() -> bool {
    true
}

fn default_protected_files() -> Vec<String> {
    vec!["randomDownloadTestFile".to_string()]
}

impl PublisherConfig {
    /// Load `publisherconfig.json` and resolve relative paths against its parent directory.
    pub fn load(config_path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(config_path)
            .with_context(|| format!("failed to read publisher config at {}", config_path.display()))?;
        let mut cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse JSON in {}", config_path.display()))?;

        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        cfg.discord_config_path = resolve_rel(&base_dir, &cfg.discord_config_path);
        cfg.staging_dir = resolve_rel(&base_dir, &cfg.staging_dir);
        cfg.cdn_files_dir = resolve_rel(&base_dir, &cfg.cdn_files_dir);
        cfg.trash_dir = resolve_rel(&base_dir, &cfg.trash_dir);
        cfg.audit_log_path = resolve_rel(&base_dir, &cfg.audit_log_path);
        cfg.signing.serial_state_path = resolve_rel(&base_dir, &cfg.signing.serial_state_path);

        cfg.validate(config_path)?;
        Ok(cfg)
    }

    pub fn validate(&self, config_path: &Path) -> Result<()> {
        if self.session_secret.trim().len() < 32 {
            bail!("publisherconfig.json: session_secret must be at least 32 characters long");
        }
        if self.max_chunk_bytes == 0 || self.max_chunk_bytes > 95 * 1024 * 1024 {
            bail!("publisherconfig.json: max_chunk_bytes must be between 1 and 99614720 (95 MiB)");
        }
        if self.github.owner.trim().is_empty() || self.github.repo.trim().is_empty() {
            bail!("publisherconfig.json: github.owner and github.repo must be set");
        }

        // Security safeguard: ensure secrets and staging are NEVER placed inside public `cdn-files/`.
        std::fs::create_dir_all(&self.cdn_files_dir).with_context(|| {
            format!(
                "failed to create cdn_files_dir {}",
                self.cdn_files_dir.display()
            )
        })?;
        let canonical_cdn = std::fs::canonicalize(&self.cdn_files_dir)?;
        for (label, p) in [
            ("publisherconfig.json", config_path),
            ("discordconfig.json", self.discord_config_path.as_path()),
            ("staging_dir", self.staging_dir.as_path()),
            ("trash_dir", self.trash_dir.as_path()),
            ("audit_log_path", self.audit_log_path.as_path()),
        ] {
            if let Ok(canon) = std::fs::canonicalize(p) {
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

    pub fn secure_cookies(&self) -> bool {
        self.public_origin.trim().starts_with("https://")
    }
}

fn resolve_rel(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_config_supports_singular_and_plural_roles() {
        let cfg: DiscordConfig = serde_json::from_str(
            r#"{
                "client_id": "123",
                "client_secret": "sec",
                "redirect_uri": "https://publish.example.com/auth/discord/callback",
                "guild_id": "999",
                "required_role_id": "role_a",
                "required_role_ids": ["role_b"]
            }"#,
        )
        .unwrap();
        assert!(cfg.validate().is_ok());
        assert!(cfg.user_has_required_role(&["other".into(), "role_a".into()]));
        assert!(cfg.user_has_required_role(&["role_b".into()]));
        assert!(!cfg.user_has_required_role(&["other".into()]));
    }
}
