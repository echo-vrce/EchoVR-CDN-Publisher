use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::crypto::random_hex;

/// Short retry intervals (ms) for brief transient locks (e.g. antivirus or tiny HTTP responses).
const TRANSIENT_LOCK_RETRY_MS: &[u64] = &[0, 100, 250, 500];

#[derive(Debug)]
pub enum ReplaceOutcome {
    Replaced,
    /// Destination (or source) is currently held open by another process (e.g. Caddy streaming a
    /// download on Windows without `FILE_SHARE_DELETE`). Neither `src` nor `dst` was modified.
    Locked(io::Error),
}

#[derive(Debug)]
pub enum MoveOutcome {
    Moved,
    /// Source file is currently held open by another process. `src` was left in place and no
    /// duplicate copy was left at `dst`.
    Locked(io::Error),
}

/// Returns `true` if `err` indicates the file is currently locked / in use by another process
/// (Windows `ERROR_SHARING_VIOLATION` = 32 or `ERROR_LOCK_VIOLATION` = 33).
pub fn is_file_in_use_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        if matches!(err.raw_os_error(), Some(32) | Some(33)) {
            return true;
        }
    }
    err.kind() == io::ErrorKind::ResourceBusy
}

/// Returns `true` if `err` indicates a rename failed because source and destination are on
/// different volumes/filesystems (`ERROR_NOT_SAME_DEVICE` = 17 on Windows, `EXDEV` = 18 on Unix).
pub fn is_cross_device_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(windows)]
    {
        if err.raw_os_error() == Some(17) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(18) {
            return true;
        }
    }
    false
}

/// Non-destructively probe whether `path` can currently be renamed or deleted.
///
/// On Windows, web servers like Caddy (Go's `os.Open`) open files with
/// `FILE_SHARE_READ | FILE_SHARE_WRITE` (without `FILE_SHARE_DELETE`), which blocks renames and
/// deletes with `os error 32` while a download is active. Requesting `DELETE` access without
/// marking the file for deletion checks this in <0.1ms with zero disk I/O.
pub fn can_replace_or_delete(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const DELETE: u32 = 0x0001_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;

        match fs::OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path)
        {
            Ok(_) => true,
            Err(e) if is_file_in_use_error(&e) => false,
            Err(_) => true,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        true
    }
}

/// Atomically replace `dst` with `src` (using `tmp_dir` on the same volume for backup rollback).
///
/// - Retries briefly on transient file-in-use errors.
/// - If `dst` remains locked by another process (e.g. an active HTTP download on Windows), returns
///   `Ok(ReplaceOutcome::Locked(_))` without deleting `src` or disturbing `dst`.
pub fn atomic_replace(src: &Path, dst: &Path, tmp_dir: &Path) -> Result<ReplaceOutcome> {
    atomic_replace_with_delays(src, dst, tmp_dir, TRANSIENT_LOCK_RETRY_MS)
}

fn atomic_replace_with_delays(
    src: &Path,
    dst: &Path,
    tmp_dir: &Path,
    delays_ms: &[u64],
) -> Result<ReplaceOutcome> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }

    let mut last_lock_err: Option<io::Error> = None;

    for &delay in delays_ms {
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }

        if dst.exists() {
            let backup = tmp_dir.join(format!("old_{}", random_hex(8)));
            match fs::rename(dst, &backup) {
                Ok(()) => {}
                Err(e) if is_file_in_use_error(&e) => {
                    last_lock_err = Some(e);
                    continue;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "move existing {} aside before replacing",
                            dst.display()
                        )
                    });
                }
            }

            match fs::rename(src, dst) {
                Ok(()) => {
                    let _ = fs::remove_file(&backup);
                    return Ok(ReplaceOutcome::Replaced);
                }
                Err(e) => {
                    // Roll back the original file so live service is never interrupted.
                    let _ = fs::rename(&backup, dst);
                    if is_file_in_use_error(&e) {
                        last_lock_err = Some(e);
                        continue;
                    }
                    return Err(e).with_context(|| {
                        format!("rename {} into {}", src.display(), dst.display())
                    });
                }
            }
        } else {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(ReplaceOutcome::Replaced),
                Err(e) if is_file_in_use_error(&e) => {
                    last_lock_err = Some(e);
                    continue;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("rename {} into {}", src.display(), dst.display())
                    });
                }
            }
        }
    }

    Ok(ReplaceOutcome::Locked(last_lock_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::ResourceBusy, "file is in use by another process")
    })))
}

/// Move `src` to `dst` in the trash directory.
///
/// - Never falls back to `fs::copy` + `fs::remove_file` when `src` is locked (`os error 32`),
///   preventing multi-GB duplicate copies in `trash/` while a download is active.
/// - Only uses `fs::copy` + `fs::remove_file` for genuine cross-volume moves, and probes
///   `can_replace_or_delete` first (and removes `dst` if `remove_file` still fails).
pub fn move_to_trash(src: &Path, dst: &Path) -> Result<MoveOutcome> {
    move_to_trash_with_delays(src, dst, TRANSIENT_LOCK_RETRY_MS)
}

fn move_to_trash_with_delays(
    src: &Path,
    dst: &Path,
    delays_ms: &[u64],
) -> Result<MoveOutcome> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create trash directory {}", parent.display()))?;
    }

    let mut last_lock_err: Option<io::Error> = None;

    for &delay in delays_ms {
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }

        match fs::rename(src, dst) {
            Ok(()) => return Ok(MoveOutcome::Moved),
            Err(e) if is_file_in_use_error(&e) => {
                last_lock_err = Some(e);
                continue;
            }
            Err(e) if is_cross_device_error(&e) => {
                // Probe before copying potentially multi-GB files across volumes.
                if !can_replace_or_delete(src) {
                    last_lock_err = Some(io::Error::from_raw_os_error(32));
                    continue;
                }
                fs::copy(src, dst).with_context(|| {
                    format!(
                        "copy {} to trash {} across volumes",
                        src.display(),
                        dst.display()
                    )
                })?;
                match fs::remove_file(src) {
                    Ok(()) => return Ok(MoveOutcome::Moved),
                    Err(re) if is_file_in_use_error(&re) => {
                        let _ = fs::remove_file(dst);
                        return Ok(MoveOutcome::Locked(re));
                    }
                    Err(re) => {
                        let _ = fs::remove_file(dst);
                        return Err(re).with_context(|| {
                            format!(
                                "remove {} after copying to trash {}",
                                src.display(),
                                dst.display()
                            )
                        });
                    }
                }
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("move {} to trash {}", src.display(), dst.display())
                });
            }
        }
    }

    Ok(MoveOutcome::Locked(last_lock_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::ResourceBusy, "file is in use by another process")
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_replace_and_trash_succeed_normally() {
        let tmp = tempfile::tempdir().unwrap();
        let tmp_dir = tmp.path().join(".tmp");
        fs::create_dir_all(&tmp_dir).unwrap();

        let src = tmp_dir.join("new.bin");
        let dst = tmp.path().join("live.bin");
        fs::write(&dst, b"old-bytes").unwrap();
        fs::write(&src, b"new-bytes").unwrap();

        let res = atomic_replace_with_delays(&src, &dst, &tmp_dir, &[0]).unwrap();
        assert!(matches!(res, ReplaceOutcome::Replaced));
        assert_eq!(fs::read(&dst).unwrap(), b"new-bytes");
        assert!(!src.exists());

        let trash_dst = tmp.path().join("trash").join("live.bin");
        let mres = move_to_trash_with_delays(&dst, &trash_dst, &[0]).unwrap();
        assert!(matches!(mres, MoveOutcome::Moved));
        assert!(!dst.exists());
        assert_eq!(fs::read(&trash_dst).unwrap(), b"new-bytes");
    }

    #[cfg(windows)]
    #[test]
    fn windows_sharing_violation_returns_locked_without_corrupting_or_copying() {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;

        let tmp = tempfile::tempdir().unwrap();
        let tmp_dir = tmp.path().join(".tmp");
        fs::create_dir_all(&tmp_dir).unwrap();

        let live = tmp.path().join("game.zip");
        let staged_new = tmp_dir.join("new_game.zip");
        fs::write(&live, b"old-version").unwrap();
        fs::write(&staged_new, b"new-version").unwrap();

        // Simulate Caddy (Go's `os.Open`) holding a read handle without `FILE_SHARE_DELETE`.
        let reader_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&live)
            .unwrap();

        assert!(!can_replace_or_delete(&live));

        // 1. Replacing while locked must report `Locked`, leaving both files untouched.
        let r = atomic_replace_with_delays(&staged_new, &live, &tmp_dir, &[0]).unwrap();
        assert!(matches!(r, ReplaceOutcome::Locked(_)));
        assert_eq!(fs::read(&live).unwrap(), b"old-version");
        assert_eq!(fs::read(&staged_new).unwrap(), b"new-version");

        // 2. Trashing while locked must report `Locked` and NOT create a copy in `trash/`.
        let trash_dst = tmp.path().join("trash").join("game.zip");
        let m = move_to_trash_with_delays(&live, &trash_dst, &[0]).unwrap();
        assert!(matches!(m, MoveOutcome::Locked(_)));
        assert!(live.exists());
        assert!(!trash_dst.exists());

        // 3. Once Caddy closes the download handle, replace and trash both succeed immediately.
        drop(reader_handle);
        assert!(can_replace_or_delete(&live));

        let r2 = atomic_replace_with_delays(&staged_new, &live, &tmp_dir, &[0]).unwrap();
        assert!(matches!(r2, ReplaceOutcome::Replaced));
        assert_eq!(fs::read(&live).unwrap(), b"new-version");

        let m2 = move_to_trash_with_delays(&live, &trash_dst, &[0]).unwrap();
        assert!(matches!(m2, MoveOutcome::Moved));
        assert!(!live.exists());
        assert_eq!(fs::read(&trash_dst).unwrap(), b"new-version");
    }
}
