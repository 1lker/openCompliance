//! Bounded, non-blocking reader for operator-managed connector credential files
//! (`OPEN_COMPLIANCE_*_FILE`) and volatile zeroing helpers for in-memory secret buffers.
//!
//! Files are opened non-blocking without a controlling terminal, checked via `fstat` on the open
//! descriptor to confirm they are regular files within [`MAX_CREDENTIAL_FILE_BYTES`], read with a
//! hard byte cap, and returned in a [`SecretBuffer`] that redacts `Debug` and wipes its bytes
//! with volatile writes on drop.

use std::{fmt, fs, io::Read, path::Path};

use rustix::fs::{FileType, Mode, OFlags};
use zeroize::Zeroize;

/// Maximum bytes read from an operator-managed credential file, traced to the existing 64 KiB
/// `portable::MAX_BYTES` constant on `main` (holds tokens, client secrets, and RSA private-key +
/// X.509 certificate PEM bundles without unbounded reads).
pub const MAX_CREDENTIAL_FILE_BYTES: u64 = crate::connector_contract::portable::MAX_BYTES as u64;

/// Overwrites every byte in `bytes` with zero via `zeroize` so the optimizer cannot eliminate the
/// wipe on `Drop` or error paths.
pub fn wipe_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Overwrites every byte of `value`'s buffer, spare capacity included, with zero via `zeroize`, in
/// place and without reallocating, so the optimizer cannot eliminate the wipe on `Drop` or error
/// paths. The string keeps its length as NUL characters.
pub fn wipe_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    bytes.spare_capacity_mut().zeroize();
    bytes.as_mut_slice().zeroize();
    *value = String::from_utf8(bytes).unwrap_or_default();
}

/// Why an operator-managed credential file could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFileError {
    /// The path is not a regular file (for example a directory, FIFO, socket, or device) or its
    /// contents exceed [`MAX_CREDENTIAL_FILE_BYTES`].
    NotRegularOrTooLarge,
    /// The path is missing, unreadable, empty, or not valid UTF-8.
    Unreadable,
}

/// Plaintext secret read from an operator-managed file. Never prints and wipes its bytes on drop.
#[derive(PartialEq, Eq)]
pub struct SecretBuffer(String);

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBuffer(..)")
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

impl SecretBuffer {
    /// Exposes the trimmed secret text while the buffer stays in scope.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Exposes the trimmed secret bytes while the buffer stays in scope.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Reads an operator-managed credential file synchronously. Rejects non-regular files (including
/// directories and FIFOs without blocking) and files larger than [`MAX_CREDENTIAL_FILE_BYTES`].
pub fn read_blocking(path: &Path) -> Result<SecretBuffer, SecretFileError> {
    if path.as_os_str().is_empty() {
        return Err(SecretFileError::Unreadable);
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            SecretFileError::NotRegularOrTooLarge
        } else {
            SecretFileError::Unreadable
        }
    })?;
    let stat = rustix::fs::fstat(&fd).map_err(|_| SecretFileError::Unreadable)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(SecretFileError::NotRegularOrTooLarge);
    }
    match u64::try_from(stat.st_size) {
        Ok(size) if size <= MAX_CREDENTIAL_FILE_BYTES => {}
        _ => return Err(SecretFileError::NotRegularOrTooLarge),
    }

    let max_len = usize::try_from(MAX_CREDENTIAL_FILE_BYTES)
        .map_err(|_| SecretFileError::NotRegularOrTooLarge)?;
    // Preallocate the full bounded read buffer once so `read` never reallocates and leaves
    // unwiped copies of the secret on the heap.
    let mut bytes = vec![0u8; max_len + 1];
    let mut file = fs::File::from(fd);
    let mut read_len = 0usize;
    while read_len < bytes.len() {
        match file.read(&mut bytes[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                wipe_bytes(&mut bytes);
                return Err(SecretFileError::Unreadable);
            }
        }
    }
    if read_len > max_len {
        wipe_bytes(&mut bytes);
        return Err(SecretFileError::NotRegularOrTooLarge);
    }
    bytes.truncate(read_len);
    let trimmed_len = bytes
        .iter()
        .rposition(|&byte| byte != b'\r' && byte != b'\n')
        .map_or(0, |index| index + 1);
    if trimmed_len < bytes.len() {
        wipe_bytes(&mut bytes[trimmed_len..]);
        bytes.truncate(trimmed_len);
    }
    let mut value = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let mut raw = error.into_bytes();
            wipe_bytes(&mut raw);
            return Err(SecretFileError::Unreadable);
        }
    };
    if value.trim().is_empty() {
        wipe_string(&mut value);
        return Err(SecretFileError::Unreadable);
    }
    Ok(SecretBuffer(value))
}

/// Reads an operator-managed credential file on Tokio's blocking pool.
pub async fn read(path: &Path) -> Result<SecretBuffer, SecretFileError> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_blocking(&owned))
        .await
        .unwrap_or(Err(SecretFileError::Unreadable))
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, process::Command, sync::mpsc, time::Duration};

    use super::*;

    #[test]
    fn reads_regular_file_and_redacts_debug() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        fs::write(&file, "super-secret-token\r\n").unwrap();
        let secret = read_blocking(&file).unwrap();
        assert_eq!(secret.as_str(), "super-secret-token");
        assert!(!format!("{secret:?}").contains("super-secret-token"));
        assert_eq!(
            secret.0.capacity(),
            usize::try_from(MAX_CREDENTIAL_FILE_BYTES).unwrap() + 1,
            "secret buffer must be preallocated to the bounded cap without reallocating"
        );

        let exact = dir.path().join("exact-limit");
        let max_len = usize::try_from(MAX_CREDENTIAL_FILE_BYTES).unwrap();
        let payload = "s".repeat(max_len);
        fs::write(&exact, &payload).unwrap();
        let max_secret = read_blocking(&exact).unwrap();
        assert_eq!(max_secret.as_str(), payload);
        assert_eq!(max_secret.0.capacity(), max_len + 1);
    }

    #[test]
    fn wipe_string_zeroes_bytes_in_place() {
        let mut raw = b"secret-value-123".to_vec();
        wipe_bytes(&mut raw);
        assert!(raw.iter().all(|&b| b == 0));

        let mut s = String::from("secret-value-123");
        let buffer = (s.as_ptr(), s.len(), s.capacity());
        wipe_string(&mut s);
        assert_eq!(
            (s.as_ptr(), s.len(), s.capacity()),
            buffer,
            "the secret's own buffer must be wiped, not cleared or replaced"
        );
        assert!(s.bytes().all(|b| b == 0));
    }

    #[test]
    fn refuses_missing_unreadable_empty_directory_oversized_and_fifo() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read_blocking(&dir.path().join("missing")),
            Err(SecretFileError::Unreadable)
        );
        let empty = dir.path().join("empty");
        fs::write(&empty, "\n\r\n").unwrap();
        assert_eq!(read_blocking(&empty), Err(SecretFileError::Unreadable));

        if !rustix::process::geteuid().is_root() {
            let unreadable = dir.path().join("unreadable");
            fs::write(&unreadable, "cannot-read-me").unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            let result = read_blocking(&unreadable);
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
            assert_eq!(result, Err(SecretFileError::Unreadable));
        }

        let sub = dir.path().join("folder");
        fs::create_dir(&sub).unwrap();
        assert_eq!(
            read_blocking(&sub),
            Err(SecretFileError::NotRegularOrTooLarge)
        );

        let oversized = dir.path().join("oversized");
        fs::write(
            &oversized,
            "a".repeat(usize::try_from(MAX_CREDENTIAL_FILE_BYTES).unwrap() + 1),
        )
        .unwrap();
        assert_eq!(
            read_blocking(&oversized),
            Err(SecretFileError::NotRegularOrTooLarge)
        );

        let target = dir.path().join("target");
        fs::write(&target, "real-secret\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            read_blocking(&link),
            Err(SecretFileError::NotRegularOrTooLarge)
        );

        let fifo = dir.path().join("fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(read_blocking(&fifo)).unwrap());
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Err(SecretFileError::NotRegularOrTooLarge))
        );
    }
}
