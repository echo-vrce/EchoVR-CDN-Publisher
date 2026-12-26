use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::crypto::{is_valid_sha256, random_hex};
use crate::signing::inspect_package_content_hashes;

/// Strictly validate and normalize a relative CDN path (forward-slash separated).
/// Rejects path traversal, drive prefixes, backslashes, dotfiles like `.git`/`.tmp`, and control chars.
pub fn sanitize_rel_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("path must not be empty");
    }
    if trimmed.starts_with('/') || trimmed.ends_with('/') {
        bail!("path must not start or end with '/'");
    }
    if trimmed.contains('\\') || trimmed.contains(':') || trimmed.contains('\0') {
        bail!("path contains forbidden characters ('\\', ':', or NUL)");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("path contains control characters");
    }

    let mut clean_parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("path contains invalid segment '{seg}'");
        }
        if seg.eq_ignore_ascii_case(".git")
            || seg.eq_ignore_ascii_case(".tmp")
            || seg.eq_ignore_ascii_case(".uploads")
        {
            bail!("path uses reserved segment '{seg}'");
        }
        // Reject Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            bail!("path uses reserved Windows filename '{seg}'");
        }
        clean_parts.push(seg);
    }

    Ok(clean_parts.join("/"))
}

/// Convert a validated relative forward-slash path into a `PathBuf` under `root`.
pub fn join_safe_rel(root: &Path, rel: &str) -> Result<PathBuf> {
    let clean = sanitize_rel_path(rel)?;
    let mut full = root.to_path_buf();
    for seg in clean.split('/') {
        full.push(seg);
    }
    Ok(full)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedFileMeta {
    pub sha256: String,
    pub size: u64,
    pub suggested_path: String,
    pub original_filename: String,
    pub uploaded_by_id: String,
    pub uploaded_by_name: String,
    pub uploaded_at: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub content_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UploadSessionMeta {
    pub upload_id: String,
    pub suggested_path: String,
    pub original_filename: String,
    pub total_size: u64,
    pub total_chunks: u32,
    pub uploaded_by_id: String,
    pub uploaded_by_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct StagingStore {
    root: PathBuf,
    max_chunk_bytes: u64,
    max_upload_bytes: u64,
}

impl StagingStore {
    pub fn new(root: PathBuf, max_chunk_bytes: u64, max_upload_bytes: u64) -> Result<Self> {
        let store = Self {
            root,
            max_chunk_bytes,
            max_upload_bytes,
        };
        fs::create_dir_all(store.uploads_dir())?;
        fs::create_dir_all(store.blobs_dir())?;
        fs::create_dir_all(store.meta_dir())?;
        Ok(store)
    }

    pub fn uploads_dir(&self) -> PathBuf {
        self.root.join(".uploads")
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    pub fn meta_dir(&self) -> PathBuf {
        self.root.join("meta")
    }

    pub fn blob_path(&self, sha256: &str) -> Result<PathBuf> {
        let lower = sha256.trim().to_ascii_lowercase();
        if !is_valid_sha256(&lower) {
            bail!("invalid sha256 '{sha256}'");
        }
        Ok(self.blobs_dir().join(lower))
    }

    pub fn meta_path(&self, sha256: &str) -> Result<PathBuf> {
        let lower = sha256.trim().to_ascii_lowercase();
        if !is_valid_sha256(&lower) {
            bail!("invalid sha256 '{sha256}'");
        }
        Ok(self.meta_dir().join(format!("{lower}.json")))
    }

    pub fn init_upload(
        &self,
        suggested_path: &str,
        original_filename: &str,
        total_size: u64,
        total_chunks: u32,
        user_id: &str,
        user_name: &str,
    ) -> Result<String> {
        let clean_path = sanitize_rel_path(suggested_path)
            .with_context(|| format!("invalid target CDN path '{suggested_path}'"))?;
        if total_size > self.max_upload_bytes {
            bail!(
                "file size ({} bytes) exceeds maximum allowed ({} bytes)",
                total_size,
                self.max_upload_bytes
            );
        }
        if total_chunks == 0 || total_chunks > 20_000 {
            bail!("total_chunks must be between 1 and 20000");
        }
        if total_size > (total_chunks as u64).saturating_mul(self.max_chunk_bytes) {
            bail!("total_size exceeds total_chunks * max_chunk_bytes");
        }

        let upload_id = random_hex(16);
        let dir = self.uploads_dir().join(&upload_id);
        fs::create_dir_all(&dir)?;

        let meta = UploadSessionMeta {
            upload_id: upload_id.clone(),
            suggested_path: clean_path,
            original_filename: original_filename.trim().to_string(),
            total_size,
            total_chunks,
            uploaded_by_id: user_id.to_string(),
            uploaded_by_name: user_name.to_string(),
            created_at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
        };
        let json = serde_json::to_vec_pretty(&meta)?;
        fs::write(dir.join("session.json"), json)?;
        Ok(upload_id)
    }

    fn load_upload_session(&self, upload_id: &str) -> Result<(PathBuf, UploadSessionMeta)> {
        if upload_id.len() != 32 || !upload_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid upload_id");
        }
        let dir = self.uploads_dir().join(upload_id);
        let raw = fs::read_to_string(dir.join("session.json"))
            .map_err(|_| anyhow!("upload session not found"))?;
        let meta: UploadSessionMeta = serde_json::from_str(&raw)?;
        Ok((dir, meta))
    }

    pub fn write_chunk(
        &self,
        upload_id: &str,
        chunk_index: u32,
        user_id: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let (dir, meta) = self.load_upload_session(upload_id)?;
        if meta.uploaded_by_id != user_id {
            bail!("upload session belongs to another user");
        }
        if chunk_index >= meta.total_chunks {
            bail!("chunk index out of bounds");
        }
        if bytes.len() as u64 > self.max_chunk_bytes {
            bail!("chunk exceeds max_chunk_bytes");
        }

        let tmp = dir.join(format!("chunk_{chunk_index:06}.tmp"));
        let dst = dir.join(format!("chunk_{chunk_index:06}.part"));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        if dst.exists() {
            let _ = fs::remove_file(&dst);
        }
        fs::rename(&tmp, &dst)?;
        Ok(())
    }

    pub fn complete_upload(&self, upload_id: &str, user_id: &str) -> Result<StagedFileMeta> {
        let (dir, meta) = self.load_upload_session(upload_id)?;
        if meta.uploaded_by_id != user_id {
            bail!("upload session belongs to another user");
        }

        // Verify all chunks exist before assembling.
        for i in 0..meta.total_chunks {
            let p = dir.join(format!("chunk_{i:06}.part"));
            if !p.exists() {
                bail!("missing chunk {i} of {}", meta.total_chunks);
            }
        }

        // Stream chunks in order into a temp blob while computing SHA-256.
        let tmp_blob = self.blobs_dir().join(format!(".tmp_{upload_id}"));
        let mut out = File::create(&tmp_blob)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut written = 0u64;

        for i in 0..meta.total_chunks {
            let part_path = dir.join(format!("chunk_{i:06}.part"));
            let mut part = File::open(&part_path)?;
            loop {
                let n = part.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                written += n as u64;
            }
        }
        out.sync_all()?;
        drop(out);

        if written != meta.total_size {
            let _ = fs::remove_file(&tmp_blob);
            bail!(
                "assembled size mismatch: expected {} bytes, got {} bytes",
                meta.total_size,
                written
            );
        }

        let sha256 = hex::encode(hasher.finalize());
        let final_blob = self.blobs_dir().join(&sha256);
        if final_blob.exists() {
            let _ = fs::remove_file(&tmp_blob);
        } else {
            fs::rename(&tmp_blob, &final_blob)?;
        }

        let content_hashes = inspect_package_content_hashes(&final_blob, &meta.suggested_path)
            .unwrap_or_default();

        let staged = StagedFileMeta {
            sha256: sha256.clone(),
            size: written,
            suggested_path: meta.suggested_path,
            original_filename: meta.original_filename,
            uploaded_by_id: meta.uploaded_by_id,
            uploaded_by_name: meta.uploaded_by_name,
            uploaded_at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            content_hashes,
        };
        let meta_json = serde_json::to_vec_pretty(&staged)?;
        fs::write(self.meta_dir().join(format!("{sha256}.json")), meta_json)?;

        let _ = fs::remove_dir_all(&dir);
        Ok(staged)
    }

    pub fn cancel_upload(&self, upload_id: &str, user_id: &str) -> Result<()> {
        let (dir, meta) = self.load_upload_session(upload_id)?;
        if meta.uploaded_by_id != user_id {
            bail!("upload session belongs to another user");
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    pub fn list_staged(&self) -> Result<Vec<StagedFileMeta>> {
        let mut items = Vec::new();
        for entry in fs::read_dir(self.meta_dir())? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(meta) = serde_json::from_str::<StagedFileMeta>(&raw) {
                    if self.blobs_dir().join(&meta.sha256).exists() {
                        items.push(meta);
                    }
                }
            }
        }
        items.sort_by(|a, b| b.uploaded_at.cmp(&a.uploaded_at));
        Ok(items)
    }

    pub fn delete_staged(&self, sha256: &str) -> Result<bool> {
        let blob = self.blob_path(sha256)?;
        let meta = self.meta_path(sha256)?;
        let existed = blob.exists() || meta.exists();
        if blob.exists() {
            fs::remove_file(&blob)?;
        }
        if meta.exists() {
            fs::remove_file(&meta)?;
        }
        Ok(existed)
    }

    pub fn cleanup_abandoned_uploads(&self, max_age: Duration) {
        let Ok(entries) = fs::read_dir(self.uploads_dir()) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(md) = entry.metadata() {
                if let Ok(modified) = md.modified() {
                    if now.duration_since(modified).unwrap_or_default() > max_age {
                        let _ = fs::remove_dir_all(&p);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rel_path_blocks_traversal_and_reserved() {
        assert_eq!(sanitize_rel_path("builds/v34/game.zip").unwrap(), "builds/v34/game.zip");
        assert!(sanitize_rel_path("../secret.json").is_err());
        assert!(sanitize_rel_path("a/../b").is_err());
        assert!(sanitize_rel_path("/leading/slash").is_err());
        assert!(sanitize_rel_path("win\\backslash").is_err());
        assert!(sanitize_rel_path("C:drive.bin").is_err());
        assert!(sanitize_rel_path("foo/CON.txt").is_err());
        assert!(sanitize_rel_path(".git/config").is_err());
    }

    #[test]
    fn chunked_upload_assembles_and_hashes_correctly() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StagingStore::new(tmp.path().to_path_buf(), 1024, 10_000).unwrap();

        let data = b"hello echo vr cdn chunked upload test!";
        let mid = 15;
        let id = store
            .init_upload("builds/test.bin", "test.bin", data.len() as u64, 2, "u1", "Tester")
            .unwrap();
        store.write_chunk(&id, 0, "u1", &data[..mid]).unwrap();
        store.write_chunk(&id, 1, "u1", &data[mid..]).unwrap();

        let staged = store.complete_upload(&id, "u1").unwrap();
        let expected = hex::encode(Sha256::digest(data));
        assert_eq!(staged.sha256, expected);
        assert_eq!(staged.size, data.len() as u64);
        assert!(store.blob_path(&expected).unwrap().exists());
        assert_eq!(store.list_staged().unwrap().len(), 1);
    }
}
