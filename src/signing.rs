use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::crypto::{is_valid_sha256, sha256_file};
use crate::staging::sanitize_rel_path;

pub const PACKAGE_SIG_SCHEMA: u32 = 1;
pub const MANIFEST_SIG_SCHEMA: u32 = 1;
pub const PACKAGE_DOMAIN: &str = "evr-cdn-package";
pub const MANIFEST_DOMAIN: &str = "evr-cdn-manifest";

/// A pinned Ed25519 public key (`LABEL BASE64_32B_PUBKEY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub label: String,
    pub verifying_key: VerifyingKey,
}

impl TrustedKey {
    /// Parse a single `"LABEL BASE64_PUBKEY"` line.
    pub fn parse_line(line: &str) -> Result<Self> {
        let trimmed = line.trim();
        let (label, b64) = trimmed
            .split_once(char::is_whitespace)
            .ok_or_else(|| anyhow!("expected 'LABEL BASE64_PUBKEY', got '{trimmed}'"))?;
        let label = label.trim();
        let b64 = b64.trim();
        if label.is_empty() || label.chars().any(|c| c.is_whitespace()) {
            bail!("invalid key label '{label}'");
        }
        let raw = B64
            .decode(b64)
            .with_context(|| format!("invalid base64 public key for '{label}'"))?;
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow!("public key for '{label}' must be exactly 32 bytes"))?;
        let verifying_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| anyhow!("invalid Ed25519 public key for '{label}': {e}"))?;
        Ok(Self {
            label: label.to_string(),
            verifying_key,
        })
    }

    /// Format as `"LABEL BASE64_PUBKEY"`.
    pub fn to_pinned_line(&self) -> String {
        format!("{} {}", self.label, B64.encode(self.verifying_key.to_bytes()))
    }
}

/// Parse a list of `"LABEL BASE64_PUBKEY"` strings (or multiline text with `#` comments).
pub fn parse_trusted_keys<I, S>(lines: I) -> Result<Vec<TrustedKey>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for entry in lines {
        for raw_line in entry.as_ref().lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let k = TrustedKey::parse_line(line)?;
            if !seen.insert(k.label.clone()) {
                bail!("duplicate trusted key label '{}'", k.label);
            }
            keys.push(k);
        }
    }
    Ok(keys)
}

/// Generate a fresh Ed25519 signing key using OS CSPRNG (`rand`).
pub fn generate_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed[..]);
    SigningKey::from_bytes(&seed)
}

/// Encode a 32-byte Ed25519 secret seed as Base64 (same format as `evr-sign`).
pub fn encode_signing_key(sk: &SigningKey) -> String {
    B64.encode(sk.to_bytes())
}

/// Decode a Base64-encoded 32-byte Ed25519 secret seed.
pub fn decode_signing_key(raw_b64: &str) -> Result<SigningKey> {
    let bytes = B64
        .decode(raw_b64.trim())
        .context("failed to base64-decode Ed25519 signing key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("Ed25519 signing key must be exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Read a Base64-encoded Ed25519 secret key from disk.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("read signing key at {}", path.display()))?;
    decode_signing_key(&raw)
}

/// Single Ed25519 signature entry inside an envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigEntry {
    pub key: String,
    pub sig: String,
}

/// Signed payload for a single CDN package (`<path>.sig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagePayload {
    pub schema: u32,
    pub domain: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub content_hashes: BTreeMap<String, String>,
    pub signed_at: u64,
}

/// Wire envelope for `<path>.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSigEnvelope {
    pub package: String,
    pub sigs: Vec<SigEntry>,
}

/// Signed payload for `manifest.json.sig` (monotonic `serial`, no expiration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSigPayload {
    pub schema: u32,
    pub domain: String,
    pub serial: u64,
    pub manifest_sha256: String,
    pub signed_at: u64,
}

/// Wire envelope for `manifest.json.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSigEnvelope {
    pub manifest_meta: String,
    pub sigs: Vec<SigEntry>,
}

/// Result of verifying an envelope's signatures against trusted keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifestSig {
    pub payload: ManifestSigPayload,
    pub signers: Vec<String>,
}

/// Result of verifying a package signature envelope against trusted keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackageSig {
    pub payload: PackagePayload,
    pub signers: Vec<String>,
}

fn verify_sigs_over_bytes(
    message: &[u8],
    sigs: &[SigEntry],
    trusted: &[TrustedKey],
    threshold: usize,
) -> Result<Vec<String>> {
    if trusted.is_empty() {
        bail!("no trusted signing keys configured");
    }
    let need = threshold.max(1);
    let mut signers = Vec::new();
    for s in sigs {
        let Some(tk) = trusted.iter().find(|k| k.label == s.key) else {
            continue;
        };
        if signers.contains(&tk.label) {
            continue;
        }
        let Ok(raw_sig) = B64.decode(s.sig.trim()) else {
            continue;
        };
        let Ok(sig) = Signature::from_slice(&raw_sig) else {
            continue;
        };
        if tk.verifying_key.verify(message, &sig).is_ok() {
            signers.push(tk.label.clone());
        }
    }
    if signers.len() < need {
        bail!(
            "insufficient valid signatures: got {} of {} required",
            signers.len(),
            need
        );
    }
    Ok(signers)
}

pub fn now_unix_secs() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Sign `manifest_bytes` with a monotonic `serial` using one or more `(label, &SigningKey)` pairs.
pub fn sign_manifest_bytes(
    manifest_bytes: &[u8],
    serial: u64,
    signers: &[(&str, &SigningKey)],
    signed_at: u64,
) -> Result<ManifestSigEnvelope> {
    if serial == 0 {
        bail!("manifest serial must be >= 1");
    }
    if signers.is_empty() {
        bail!("at least one signing key is required");
    }
    let payload = ManifestSigPayload {
        schema: MANIFEST_SIG_SCHEMA,
        domain: MANIFEST_DOMAIN.to_string(),
        serial,
        manifest_sha256: sha256_bytes_hex(manifest_bytes),
        signed_at,
    };
    let manifest_meta = serde_json::to_string(&payload)?;
    let sigs = signers
        .iter()
        .map(|(label, sk)| SigEntry {
            key: (*label).to_string(),
            sig: B64.encode(sk.sign(manifest_meta.as_bytes()).to_bytes()),
        })
        .collect();
    Ok(ManifestSigEnvelope {
        manifest_meta,
        sigs,
    })
}

/// Verify `manifest.json.sig` against exact `manifest.json` bytes, trusted keys, threshold,
/// and optional minimum monotonic `serial`.
pub fn verify_manifest_sig(
    manifest_bytes: &[u8],
    sig_envelope_bytes: &[u8],
    trusted: &[TrustedKey],
    threshold: usize,
    min_serial: u64,
) -> Result<VerifiedManifestSig> {
    let env: ManifestSigEnvelope = serde_json::from_slice(sig_envelope_bytes)
        .context("malformed manifest.json.sig envelope")?;
    let signers =
        verify_sigs_over_bytes(env.manifest_meta.as_bytes(), &env.sigs, trusted, threshold)
            .context("manifest.json.sig signature verification failed")?;

    let payload: ManifestSigPayload = serde_json::from_str(&env.manifest_meta)
        .context("malformed manifest_meta JSON inside manifest.json.sig")?;
    if payload.schema != MANIFEST_SIG_SCHEMA {
        bail!("unsupported manifest signature schema {}", payload.schema);
    }
    if payload.domain != MANIFEST_DOMAIN {
        bail!("unexpected manifest signature domain '{}'", payload.domain);
    }
    if payload.serial == 0 {
        bail!("manifest signature serial must be >= 1");
    }
    if payload.serial < min_serial {
        bail!(
            "manifest rollback rejected: serial {} < last accepted serial {}",
            payload.serial,
            min_serial
        );
    }
    let actual_sha = sha256_bytes_hex(manifest_bytes);
    if !payload.manifest_sha256.eq_ignore_ascii_case(&actual_sha) {
        bail!(
            "manifest.json SHA-256 mismatch: signed {}, actual {}",
            payload.manifest_sha256,
            actual_sha
        );
    }
    Ok(VerifiedManifestSig { payload, signers })
}

/// Sign a package entry's metadata (`path`, `sha256`, `size`, `content_hashes`).
pub fn sign_package_metadata(
    path: &str,
    sha256: &str,
    size: u64,
    content_hashes: BTreeMap<String, String>,
    signers: &[(&str, &SigningKey)],
    signed_at: u64,
) -> Result<PackageSigEnvelope> {
    let clean_path = sanitize_rel_path(path)?;
    let lower_sha = sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256(&lower_sha) {
        bail!("invalid package sha256 '{sha256}'");
    }
    if signers.is_empty() {
        bail!("at least one signing key is required");
    }
    let mut normalized_hashes = BTreeMap::new();
    for (member, hash) in content_hashes {
        let clean_member = sanitize_rel_path(&member)
            .with_context(|| format!("invalid content_hashes member path '{member}'"))?;
        let lower_hash = hash.trim().to_ascii_lowercase();
        if !is_valid_sha256(&lower_hash) {
            bail!("invalid content hash '{hash}' for member '{clean_member}'");
        }
        normalized_hashes.insert(clean_member, lower_hash);
    }

    let payload = PackagePayload {
        schema: PACKAGE_SIG_SCHEMA,
        domain: PACKAGE_DOMAIN.to_string(),
        path: clean_path,
        sha256: lower_sha,
        size,
        content_hashes: normalized_hashes,
        signed_at,
    };
    let package = serde_json::to_string(&payload)?;
    let sigs = signers
        .iter()
        .map(|(label, sk)| SigEntry {
            key: (*label).to_string(),
            sig: B64.encode(sk.sign(package.as_bytes()).to_bytes()),
        })
        .collect();
    Ok(PackageSigEnvelope { package, sigs })
}

/// Verify `<path>.sig` against expected `path` and `sha256`, trusted keys, and threshold.
pub fn verify_package_sig(
    sig_envelope_bytes: &[u8],
    expected_path: &str,
    expected_sha256: &str,
    trusted: &[TrustedKey],
    threshold: usize,
) -> Result<VerifiedPackageSig> {
    let clean_expected_path = sanitize_rel_path(expected_path)?;
    let expected_sha = expected_sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256(&expected_sha) {
        bail!("invalid expected sha256 '{expected_sha256}'");
    }

    let env: PackageSigEnvelope =
        serde_json::from_slice(sig_envelope_bytes).context("malformed package .sig envelope")?;
    let signers = verify_sigs_over_bytes(env.package.as_bytes(), &env.sigs, trusted, threshold)
        .context("package .sig signature verification failed")?;

    let payload: PackagePayload = serde_json::from_str(&env.package)
        .context("malformed package JSON inside .sig envelope")?;
    if payload.schema != PACKAGE_SIG_SCHEMA {
        bail!("unsupported package signature schema {}", payload.schema);
    }
    if payload.domain != PACKAGE_DOMAIN {
        bail!("unexpected package signature domain '{}'", payload.domain);
    }
    if payload.path != clean_expected_path {
        bail!(
            "package signature path mismatch: signed '{}', expected '{}'",
            payload.path,
            clean_expected_path
        );
    }
    if !payload.sha256.eq_ignore_ascii_case(&expected_sha) {
        bail!(
            "package signature SHA-256 mismatch: signed {}, expected {}",
            payload.sha256,
            expected_sha
        );
    }
    for (member, hash) in &payload.content_hashes {
        sanitize_rel_path(member)
            .with_context(|| format!("unsafe content_hashes path '{member}'"))?;
        if !is_valid_sha256(hash) {
            bail!("invalid content_hashes sha256 '{hash}' for '{member}'");
        }
    }
    Ok(VerifiedPackageSig { payload, signers })
}

/// Inspect a local file and extract deterministic `content_hashes` for EVR-Runtime zip packs
/// without modifying the archive:
/// - Quest content packs (`pack.json` at zip root): hashes `pack.json` (which itself commits
///   to every member's SHA-256 and size).
/// - Posters/cosmetics packs (`evr_cdn.json` at zip root): hashes `evr_cdn.json` (which
///   commits to every `files/<sha256>`) plus every `data/rad15/...` file in the archive.
/// - `.kfclvl` maps and non-pack files: returns an empty map (the archive file itself stays
///   intact on disk and is verified directly by its archive `sha256` + `size`).
pub fn inspect_package_content_hashes(
    path: &Path,
    rel_cdn_path: &str,
) -> Result<BTreeMap<String, String>> {
    let lower_rel = rel_cdn_path.to_ascii_lowercase();
    if !lower_rel.ends_with(".zip") {
        return Ok(BTreeMap::new());
    }

    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return Ok(BTreeMap::new());
    };

    let mut has_pack_json = false;
    let mut has_evr_cdn_json = false;
    let mut data_indices = Vec::new();
    let mut pack_json_idx = None;
    let mut evr_cdn_json_idx = None;

    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if name == "pack.json" {
            has_pack_json = true;
            pack_json_idx = Some(i);
        } else if name == "evr_cdn.json" {
            has_evr_cdn_json = true;
            evr_cdn_json_idx = Some(i);
        } else if name.starts_with("data/rad15/") {
            sanitize_rel_path(&name)
                .with_context(|| format!("unsafe zip member '{name}' in {}", path.display()))?;
            data_indices.push((name, i));
        }
    }

    let mut hashes = BTreeMap::new();
    if has_pack_json {
        if let Some(i) = pack_json_idx {
            let hash = hash_zip_member(&mut archive, i)?;
            hashes.insert("pack.json".to_string(), hash);
        }
    } else if has_evr_cdn_json {
        if let Some(i) = evr_cdn_json_idx {
            let hash = hash_zip_member(&mut archive, i)?;
            hashes.insert("evr_cdn.json".to_string(), hash);
        }
        data_indices.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, i) in data_indices {
            let hash = hash_zip_member(&mut archive, i)?;
            hashes.insert(name, hash);
        }
    }

    Ok(hashes)
}

fn hash_zip_member(archive: &mut zip::ZipArchive<File>, index: usize) -> Result<String> {
    let mut member = archive.by_index(index)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = member.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify a file on disk matches a verified package signature's `sha256`, `size`, and
/// `content_hashes`.
pub fn verify_file_matches_package_payload(
    file_path: &Path,
    payload: &PackagePayload,
) -> Result<(String, u64)> {
    let (actual_sha, actual_size) = sha256_file(file_path)?;
    if !actual_sha.eq_ignore_ascii_case(&payload.sha256) {
        bail!(
            "file SHA-256 mismatch for '{}': expected {}, got {}",
            payload.path,
            payload.sha256,
            actual_sha
        );
    }
    if payload.size > 0 && actual_size != payload.size {
        bail!(
            "file size mismatch for '{}': expected {} bytes, got {} bytes",
            payload.path,
            payload.size,
            actual_size
        );
    }
    if !payload.content_hashes.is_empty() {
        let actual_content_hashes = inspect_package_content_hashes(file_path, &payload.path)?;
        if actual_content_hashes != payload.content_hashes {
            bail!(
                "zip content_hashes mismatch for '{}': archive contents do not match signed hashes",
                payload.path
            );
        }
    }
    Ok((actual_sha, actual_size))
}

/// Persistent anti-rollback state storing the highest verified manifest serial seen so far.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SerialState {
    pub last_serial: u64,
}

impl SerialState {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Companion `.sig` relative path for a CDN file (`"pc/prod/cosmetics.zip"` -> `"pc/prod/cosmetics.zip.sig"`).
pub fn sidecar_sig_path(rel_path: &str) -> String {
    format!("{rel_path}.sig")
}

/// Location of a package's detached signature in the `signed` branch of `cdn-manifest`
/// (`"pc/prod/cosmetics.zip"` -> `"sigs/pc/prod/cosmetics.zip.sig"`).
pub fn repo_package_sig_path(rel_path: &str) -> String {
    format!("sigs/{rel_path}.sig")
}

/// Companion `.sig` path for `manifest.json` (`"manifest.json"` -> `"manifest.json.sig"`).
pub fn manifest_sig_path(manifest_path: &str) -> String {
    format!("{}.sig", manifest_path.trim().trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_zip(members: &[(&str, &[u8])]) -> tempfile::NamedTempFile {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let mut zw = zip::ZipWriter::new(tmp.as_file_mut());
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, bytes) in members {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(bytes).unwrap();
            }
            zw.finish().unwrap();
        }
        tmp
    }

    #[test]
    fn manifest_sign_verify_and_rollback_protection() {
        let sk1 = SigningKey::from_bytes(&[11u8; 32]);
        let sk2 = SigningKey::from_bytes(&[22u8; 32]);
        let k1 = TrustedKey {
            label: "CDN1".into(),
            verifying_key: sk1.verifying_key(),
        };
        let k2 = TrustedKey {
            label: "CDN2".into(),
            verifying_key: sk2.verifying_key(),
        };
        let trusted = vec![k1.clone(), k2.clone()];

        let manifest = br#"{"version":1,"files":{}}"#;
        let env = sign_manifest_bytes(manifest, 5, &[("CDN1", &sk1)], 1_700_000_000).unwrap();
        let env_bytes = serde_json::to_vec(&env).unwrap();

        let v = verify_manifest_sig(manifest, &env_bytes, &trusted, 1, 5).unwrap();
        assert_eq!(v.payload.serial, 5);
        assert_eq!(v.signers, vec!["CDN1"]);

        // Rollback rejected when min_serial > signed serial.
        assert!(verify_manifest_sig(manifest, &env_bytes, &trusted, 1, 6).is_err());

        // Threshold 2 rejected with only 1 sig.
        assert!(verify_manifest_sig(manifest, &env_bytes, &trusted, 2, 1).is_err());

        // Tampered manifest bytes rejected.
        assert!(verify_manifest_sig(b"{\"version\":1,\"files\":{\"x\":\"y\"}}", &env_bytes, &trusted, 1, 1).is_err());

        // 2-of-2 succeeds when both keys sign.
        let env2 = sign_manifest_bytes(manifest, 6, &[("CDN1", &sk1), ("CDN2", &sk2)], 1_700_000_000).unwrap();
        let env2_bytes = serde_json::to_vec(&env2).unwrap();
        let v2 = verify_manifest_sig(manifest, &env2_bytes, &trusted, 2, 5).unwrap();
        assert_eq!(v2.signers, vec!["CDN1", "CDN2"]);
    }

    #[test]
    fn package_sign_inspect_and_verify_roundtrip() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let trusted = parse_trusted_keys([format!(
            "# comment\nCDN1 {}",
            B64.encode(sk.verifying_key().to_bytes())
        )])
        .unwrap();

        // 1. Cosmetics zip with evr_cdn.json and a data/rad15 model set.
        let evr_cdn = br#"{"schema":1,"entries":[]}"#;
        let model_manifest = b"ZSTD-fake-manifest";
        let model_pkg = b"fake-package-bytes";
        let z = make_zip(&[
            ("evr_cdn.json", evr_cdn),
            ("files/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b"tex"),
            ("data/rad15/win10/manifests/0123456789abcdef", model_manifest),
            ("data/rad15/win10/packages/0123456789abcdef_0", model_pkg),
        ]);

        let rel = "pc/prod/cosmetics.zip";
        let (sha, size) = sha256_file(z.path()).unwrap();
        let content_hashes = inspect_package_content_hashes(z.path(), rel).unwrap();
        assert_eq!(content_hashes.len(), 3);
        assert_eq!(content_hashes["evr_cdn.json"], sha256_bytes_hex(evr_cdn));
        assert_eq!(
            content_hashes["data/rad15/win10/manifests/0123456789abcdef"],
            sha256_bytes_hex(model_manifest)
        );
        assert_eq!(
            content_hashes["data/rad15/win10/packages/0123456789abcdef_0"],
            sha256_bytes_hex(model_pkg)
        );

        let sig_env = sign_package_metadata(rel, &sha, size, content_hashes, &[("CDN1", &sk)], 1_700_000_000).unwrap();
        let sig_bytes = serde_json::to_vec(&sig_env).unwrap();

        let verified = verify_package_sig(&sig_bytes, rel, &sha, &trusted, 1).unwrap();
        verify_file_matches_package_payload(z.path(), &verified.payload).unwrap();

        // Path swap rejected (dev -> prod).
        assert!(verify_package_sig(&sig_bytes, "pc/dev/cosmetics.zip", &sha, &trusted, 1).is_err());

        // 2. Quest content zip with pack.json.
        let pack_json = br#"{"format":1,"id":"combat","files":{}}"#;
        let qz = make_zip(&[
            ("pack.json", pack_json),
            ("data/rad15/android/manifests/48037dc70b0ecab2", b"m"),
        ]);
        let qhashes = inspect_package_content_hashes(qz.path(), "quest/prod/content-combat.zip").unwrap();
        assert_eq!(qhashes.len(), 1);
        assert_eq!(qhashes["pack.json"], sha256_bytes_hex(pack_json));
    }
}
