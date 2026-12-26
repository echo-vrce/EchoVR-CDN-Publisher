//! `cdn-sign`: Ed25519 keygen, manifest/package signing, backfill enrichment, and verification CLI.
//!
//! Subcommands:
//!   cdn-sign keygen --out <key.b64> [--label CDN1]
//!   cdn-sign enrich-manifest --manifest <manifest.json> --cdn-dir <cdn-files/> [--out <manifest.json>]
//!   cdn-sign sign-manifest-repo --key <key.b64> --label <LABEL> --manifest <manifest.json>
//!                               [--serial <N> | --prev-sig <prev_manifest.json.sig>]
//!                               --out-dir <signed_out_dir>
//!   cdn-sign sign-package --key <key.b64> --label <LABEL> --path <cdn/rel/path>
//!                         --file <local_file> [--out <file.sig>]
//!   cdn-sign verify --keys <pinned.txt> [--threshold 1] [--min-serial 0]
//!                   --manifest <manifest.json> [--manifest-sig <manifest.json.sig>]
//!                   [--sigs-dir <sigs_dir>] [--cdn-dir <cdn-files/>]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;

use echovr_cdn_publisher::crypto::{is_valid_sha256, sha256_file};
use echovr_cdn_publisher::manifest::{Manifest, ManifestEntry};
use echovr_cdn_publisher::signing::{
    decode_signing_key, encode_signing_key, generate_signing_key, inspect_package_content_hashes,
    load_signing_key, manifest_sig_path, now_unix_secs, parse_trusted_keys, repo_package_sig_path,
    sign_manifest_bytes, sign_package_metadata, verify_file_matches_package_payload,
    verify_manifest_sig, verify_package_sig, ManifestSigEnvelope, TrustedKey,
};
use echovr_cdn_publisher::staging::{join_safe_rel, sanitize_rel_path};

fn usage() -> &'static str {
    "Usage:
  cdn-sign keygen --out <key.b64> [--label CDN1]
  cdn-sign enrich-manifest --manifest <manifest.json> --cdn-dir <cdn-files/> [--out <manifest.json>]
  cdn-sign sign-manifest-repo (--key <key.b64> | --key-env <ENV_VAR>) --label <LABEL>
                              --manifest <manifest.json>
                              [--serial <N> | --prev-sig <manifest.json.sig>]
                              --out-dir <out_dir>
  cdn-sign sign-package (--key <key.b64> | --key-env <ENV_VAR>) --label <LABEL>
                        --path <cdn/rel/path> --file <local_file> [--out <file.sig>]
  cdn-sign verify --keys <pinned.txt> [--threshold 1] [--min-serial 0]
                  --manifest <manifest.json> [--manifest-sig <manifest.json.sig>]
                  [--sigs-dir <sigs_dir>] [--cdn-dir <cdn-files/>]"
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn req(args: &[String], flag: &str) -> Result<String> {
    arg(args, flag).ok_or_else(|| anyhow::anyhow!("missing required argument {flag}"))
}

fn load_key_from_args(args: &[String]) -> Result<SigningKey> {
    if let Some(env_name) = arg(args, "--key-env") {
        let val = env::var(&env_name)
            .with_context(|| format!("environment variable '{env_name}' is not set"))?;
        return decode_signing_key(&val);
    }
    let path = req(args, "--key")?;
    load_signing_key(Path::new(&path))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("cdn-sign error: {e:#}");
        process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        eprintln!("{}", usage());
        process::exit(2);
    };

    match cmd {
        "keygen" => cmd_keygen(&args[2..]),
        "enrich-manifest" => cmd_enrich_manifest(&args[2..]),
        "sign-manifest-repo" => cmd_sign_manifest_repo(&args[2..]),
        "sign-package" => cmd_sign_package(&args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => {
            eprintln!("unknown subcommand '{other}'\n\n{}", usage());
            process::exit(2);
        }
    }
}

fn cmd_keygen(args: &[String]) -> Result<()> {
    let out = req(args, "--out")?;
    let label = arg(args, "--label").unwrap_or_else(|| "CDN1".to_string());
    let sk = generate_signing_key();
    let out_path = Path::new(&out);
    if out_path.exists() {
        bail!("refusing to overwrite existing key file {}", out_path.display());
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, format!("{}\n", encode_signing_key(&sk)))
        .with_context(|| format!("write {}", out_path.display()))?;
    let tk = TrustedKey {
        label,
        verifying_key: sk.verifying_key(),
    };
    println!("{}", tk.to_pinned_line());
    eprintln!("wrote Ed25519 private key to {}", out_path.display());
    Ok(())
}

/// Phase 1 migration helper: inspect live `cdn-files/` (no private key needed!) and populate
/// `size` + `content_hashes` in `manifest.json` without changing any archive bytes.
fn cmd_enrich_manifest(args: &[String]) -> Result<()> {
    let manifest_path = PathBuf::from(req(args, "--manifest")?);
    let cdn_dir = PathBuf::from(req(args, "--cdn-dir")?);
    let out_path = arg(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_path.clone());

    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let mut manifest: Manifest = serde_json::from_str(&raw)
        .with_context(|| format!("parse {}", manifest_path.display()))?;

    let mut enriched = 0usize;
    let mut missing = 0usize;
    let mut next_files = BTreeMap::new();

    for (raw_path, entry) in manifest.files {
        let clean_path = sanitize_rel_path(&raw_path)?;
        let expected_sha = entry.sha256().to_ascii_lowercase();
        if !is_valid_sha256(&expected_sha) {
            bail!("invalid sha256 '{}' for '{}'", entry.sha256(), clean_path);
        }
        let notes = entry.notes().map(ToString::to_string);
        let live_file = join_safe_rel(&cdn_dir, &clean_path)?;

        if !live_file.exists() {
            eprintln!("warning: {clean_path} not found in {}, keeping existing metadata", cdn_dir.display());
            missing += 1;
            next_files.insert(clean_path, entry);
            continue;
        }

        let (actual_sha, actual_size) = sha256_file(&live_file)?;
        if actual_sha != expected_sha {
            bail!(
                "SHA-256 mismatch for live file '{}': manifest has {}, disk has {}",
                clean_path,
                expected_sha,
                actual_sha
            );
        }
        let content_hashes = inspect_package_content_hashes(&live_file, &clean_path)?;
        next_files.insert(
            clean_path,
            ManifestEntry::Detailed {
                sha256: expected_sha,
                size: Some(actual_size),
                content_hashes: if content_hashes.is_empty() {
                    None
                } else {
                    Some(content_hashes)
                },
                notes,
            },
        );
        enriched += 1;
    }

    manifest.files = next_files;
    let mut out_json = serde_json::to_string_pretty(&manifest)?;
    out_json.push('\n');
    fs::write(&out_path, out_json).with_context(|| format!("write {}", out_path.display()))?;
    eprintln!(
        "enriched {enriched} manifest entries ({missing} missing on disk) -> {}",
        out_path.display()
    );
    Ok(())
}

/// Sign `manifest.json` -> `manifest.json.sig` + every package entry -> `sigs/<path>.sig`.
/// Designed for the `cdn-signing` GitHub Environment workflow to publish an atomic `signed` snapshot.
fn cmd_sign_manifest_repo(args: &[String]) -> Result<()> {
    let sk = load_key_from_args(args)?;
    let label = req(args, "--label")?;
    let manifest_path = PathBuf::from(req(args, "--manifest")?);
    let out_dir = PathBuf::from(req(args, "--out-dir")?);

    let serial = if let Some(s) = arg(args, "--serial") {
        s.parse::<u64>().context("invalid --serial")?
    } else if let Some(prev) = arg(args, "--prev-sig") {
        let prev_path = Path::new(&prev);
        if prev_path.exists() {
            let raw = fs::read(prev_path)
                .with_context(|| format!("read previous manifest sig {}", prev_path.display()))?;
            let env: ManifestSigEnvelope = serde_json::from_slice(&raw)
                .context("parse previous manifest.json.sig")?;
            let payload: echovr_cdn_publisher::signing::ManifestSigPayload =
                serde_json::from_str(&env.manifest_meta)
                    .context("parse previous manifest_meta")?;
            payload.serial.checked_add(1).ok_or_else(|| anyhow::anyhow!("serial overflow"))?
        } else {
            1
        }
    } else {
        1
    };

    let manifest_bytes = fs::read(&manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parse {}", manifest_path.display()))?;

    let signed_at = now_unix_secs();
    let manifest_sig = sign_manifest_bytes(&manifest_bytes, serial, &[(&label, &sk)], signed_at)?;

    fs::create_dir_all(&out_dir)?;
    let manifest_name = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest.json");
    fs::write(out_dir.join(manifest_name), &manifest_bytes)?;
    let mut msig_json = serde_json::to_string_pretty(&manifest_sig)?;
    msig_json.push('\n');
    fs::write(out_dir.join(manifest_sig_path(manifest_name)), msig_json)?;

    let mut count = 0usize;
    for (raw_path, entry) in &manifest.files {
        let clean_path = sanitize_rel_path(raw_path)?;
        let sha = entry.sha256().to_ascii_lowercase();
        if !is_valid_sha256(&sha) {
            bail!("invalid sha256 '{}' for '{}'", entry.sha256(), clean_path);
        }
        let size = entry.size().unwrap_or(0);
        let content_hashes = entry.content_hashes().cloned().unwrap_or_default();
        let pkg_sig = sign_package_metadata(
            &clean_path,
            &sha,
            size,
            content_hashes,
            &[(&label, &sk)],
            signed_at,
        )?;
        let sig_rel = repo_package_sig_path(&clean_path);
        let sig_dst = join_safe_rel(&out_dir, &sig_rel)?;
        if let Some(parent) = sig_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut psig_json = serde_json::to_string_pretty(&pkg_sig)?;
        psig_json.push('\n');
        fs::write(&sig_dst, psig_json)?;
        count += 1;
    }

    eprintln!(
        "signed manifest (serial {serial}, key {label}) and {count} package signatures -> {}",
        out_dir.display()
    );
    Ok(())
}

fn cmd_sign_package(args: &[String]) -> Result<()> {
    let sk = load_key_from_args(args)?;
    let label = req(args, "--label")?;
    let rel_path = sanitize_rel_path(&req(args, "--path")?)?;
    let file_path = PathBuf::from(req(args, "--file")?);
    let out_path = arg(args, "--out").map(PathBuf::from);

    let (sha, size) = sha256_file(&file_path)?;
    let content_hashes = inspect_package_content_hashes(&file_path, &rel_path)?;
    let sig = sign_package_metadata(
        &rel_path,
        &sha,
        size,
        content_hashes,
        &[(&label, &sk)],
        now_unix_secs(),
    )?;
    let mut json = serde_json::to_string_pretty(&sig)?;
    json.push('\n');
    if let Some(out) = out_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&out, &json)?;
        eprintln!("wrote package signature to {} (sha256 {sha}, {size} bytes)", out.display());
    } else {
        print!("{json}");
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<()> {
    let keys_path = PathBuf::from(req(args, "--keys")?);
    let keys_raw = fs::read_to_string(&keys_path)
        .with_context(|| format!("read keys {}", keys_path.display()))?;
    let trusted = parse_trusted_keys([keys_raw])?;
    let threshold: usize = arg(args, "--threshold")
        .map(|s| s.parse())
        .transpose()
        .context("invalid --threshold")?
        .unwrap_or(1);
    let min_serial: u64 = arg(args, "--min-serial")
        .map(|s| s.parse())
        .transpose()
        .context("invalid --min-serial")?
        .unwrap_or(0);

    let manifest_path = PathBuf::from(req(args, "--manifest")?);
    let manifest_bytes = fs::read(&manifest_path)
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parse {}", manifest_path.display()))?;

    let msig_path = arg(args, "--manifest-sig")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}.sig", manifest_path.display())));
    let msig_bytes = fs::read(&msig_path)
        .with_context(|| format!("read {}", msig_path.display()))?;
    let mver = verify_manifest_sig(&manifest_bytes, &msig_bytes, &trusted, threshold, min_serial)?;
    eprintln!(
        "OK manifest.json.sig (serial={}, signers={:?})",
        mver.payload.serial, mver.signers
    );

    let sigs_dir = arg(args, "--sigs-dir").map(PathBuf::from);
    let cdn_dir = arg(args, "--cdn-dir").map(PathBuf::from);

    if sigs_dir.is_some() || cdn_dir.is_some() {
        let mut verified_pkgs = 0usize;
        for (raw_path, entry) in &manifest.files {
            let clean_path = sanitize_rel_path(raw_path)?;
            let expected_sha = entry.sha256().to_ascii_lowercase();
            let sig_path = if let Some(sd) = &sigs_dir {
                join_safe_rel(sd, &format!("{clean_path}.sig"))?
            } else {
                join_safe_rel(cdn_dir.as_ref().unwrap(), &format!("{clean_path}.sig"))?
            };
            let sig_bytes = fs::read(&sig_path)
                .with_context(|| format!("read package sig {}", sig_path.display()))?;
            let pver = verify_package_sig(&sig_bytes, &clean_path, &expected_sha, &trusted, threshold)?;
            if let Some(cd) = &cdn_dir {
                let file_path = join_safe_rel(cd, &clean_path)?;
                verify_file_matches_package_payload(&file_path, &pver.payload)?;
            }
            verified_pkgs += 1;
        }
        eprintln!("OK {verified_pkgs} package signature(s) verified");
    }

    Ok(())
}
