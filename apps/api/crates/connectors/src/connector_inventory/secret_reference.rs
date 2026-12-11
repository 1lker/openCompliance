//! Secret references: where a connector secret is read from, never the secret itself.
//!
//! A reference is a file name inside the connector secret directory, or an absolute path
//! inside it. The value read from it stays in memory and is never stored, returned or logged.
//!
//! The file is opened once, relative to the opened directory, without following a link at
//! any step, and only the opened handle is checked and read: a regular file with one link,
//! no larger than [`MAX_SECRET_BYTES`]. Opening is non-blocking, so a FIFO cannot hold a
//! thread, and reads run on the blocking pool.

use std::{
    ffi::OsStr,
    fs,
    io::{self, Read},
    os::fd::OwnedFd,
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{FileType, Mode, OFlags},
    io::Errno,
};

use super::limits::MAX_SECRET_BYTES;
use crate::config::setting;

/// The directory every runtime secret reference must resolve inside.
pub(crate) const SECRET_DIRECTORY_SETTING: &str = "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceError {
    /// A parent component, a path or link outside the directory, a hard link, or not a
    /// regular file within the size bound.
    Refused,
    /// The reference names nothing that can be read.
    Unreadable,
}

/// The configured secret directory, checked at startup. Without it, runtime references
/// are unavailable and the environment settings stay the only source.
pub fn configured_directory() -> io::Result<Option<PathBuf>> {
    let Some(value) = setting(SECRET_DIRECTORY_SETTING) else {
        return Ok(None);
    };
    let invalid = || {
        io::Error::other(
            "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY must be an absolute path to an existing directory",
        )
    };
    let path = Path::new(&value);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let canonical = fs::canonicalize(path).map_err(|_| invalid())?;
    if !fs::metadata(&canonical).map_err(|_| invalid())?.is_dir() {
        return Err(invalid());
    }
    Ok(Some(canonical))
}

/// The reference's components below `directory`, which must already be canonical.
fn components<'a>(directory: &Path, reference: &'a str) -> Result<Vec<&'a OsStr>, ReferenceError> {
    let candidate = Path::new(reference);
    if reference.is_empty() || reference.trim() != reference || reference.contains('\0') {
        return Err(ReferenceError::Refused);
    }
    let relative = if candidate.is_absolute() {
        candidate
            .strip_prefix(directory)
            .map_err(|_| ReferenceError::Refused)?
    } else {
        candidate
    };
    let parts = relative
        .components()
        .map(|part| match part {
            Component::Normal(name) => Ok(name),
            _ => Err(ReferenceError::Refused),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if parts.is_empty() {
        return Err(ReferenceError::Refused);
    }
    Ok(parts)
}

/// A link where no link may be, or a file where a directory belongs, is refused.
fn open_error(error: Errno) -> ReferenceError {
    if matches!(
        error,
        Errno::LOOP | Errno::NOTDIR | Errno::ISDIR | Errno::INVAL
    ) {
        ReferenceError::Refused
    } else {
        ReferenceError::Unreadable
    }
}

fn open(directory: &Path, reference: &str) -> Result<OwnedFd, ReferenceError> {
    let mut parts = components(directory, reference)?;
    let file = parts.pop().ok_or(ReferenceError::Refused)?;
    let walk = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut current = rustix::fs::open(directory, walk, Mode::empty()).map_err(open_error)?;
    for part in parts {
        current = rustix::fs::openat(&current, part, walk, Mode::empty()).map_err(open_error)?;
    }
    rustix::fs::openat(
        &current,
        file,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(open_error)
}

/// Reads the secret a reference names. Blocking; use [`read`] from async code.
pub(crate) fn read_blocking(directory: &Path, reference: &str) -> Result<Vec<u8>, ReferenceError> {
    let file = open(directory, reference)?;
    let stat = rustix::fs::fstat(&file).map_err(|_| ReferenceError::Unreadable)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || u64::try_from(stat.st_size).map_or(true, |size| size > MAX_SECRET_BYTES)
    {
        return Err(ReferenceError::Refused);
    }
    let mut bytes = Vec::new();
    fs::File::from(file)
        .take(MAX_SECRET_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ReferenceError::Unreadable)?;
    if u64::try_from(bytes.len()).map_or(true, |size| size > MAX_SECRET_BYTES) {
        return Err(ReferenceError::Refused);
    }
    Ok(bytes)
}

/// Reads the secret a reference names on the blocking pool, for a dry read or a run.
pub async fn read(directory: &Path, reference: &str) -> Result<Vec<u8>, ReferenceError> {
    let directory = directory.to_path_buf();
    let reference = reference.to_owned();
    tokio::task::spawn_blocking(move || read_blocking(&directory, &reference))
        .await
        .unwrap_or(Err(ReferenceError::Unreadable))
}

/// Reads an operator-configured secret file path without following a trailing symlink, refusing
/// non-regular files (directories, FIFOs, devices, symlinks) and files larger than
/// [`MAX_SECRET_BYTES`]. Trailing `\r` and `\n` bytes are dropped. Blocking; use [`read_path`]
/// from async code.
pub fn read_path_blocking(path: &Path) -> Result<String, ReferenceError> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return Err(ReferenceError::Refused);
    }
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(open_error)?;
    let stat = rustix::fs::fstat(&file).map_err(|_| ReferenceError::Unreadable)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || u64::try_from(stat.st_size).map_or(true, |size| size > MAX_SECRET_BYTES)
    {
        return Err(ReferenceError::Refused);
    }
    let mut bytes = Vec::new();
    if fs::File::from(file)
        .take(MAX_SECRET_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        bytes.fill(0);
        return Err(ReferenceError::Unreadable);
    }
    if u64::try_from(bytes.len()).map_or(true, |size| size > MAX_SECRET_BYTES) || bytes.contains(&0)
    {
        bytes.fill(0);
        return Err(ReferenceError::Refused);
    }
    let mut value = match String::from_utf8(bytes) {
        Ok(value) => value,
        Err(error) => {
            error.into_bytes().fill(0);
            return Err(ReferenceError::Unreadable);
        }
    };
    while value.ends_with(['\r', '\n']) {
        value.pop();
    }
    if value.is_empty() {
        return Err(ReferenceError::Unreadable);
    }
    Ok(value)
}

/// Reads an operator-configured secret file path on the blocking pool.
pub async fn read_path(path: &Path) -> Result<String, ReferenceError> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_path_blocking(&path))
        .await
        .unwrap_or(Err(ReferenceError::Unreadable))
}

#[cfg(test)]
mod tests {
    use std::{
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };

    use super::*;

    fn directory() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(root.path()).unwrap();
        let secrets = canonical.join("secrets");
        fs::create_dir(&secrets).unwrap();
        fs::write(secrets.join("github_app_key"), b"key").unwrap();
        fs::write(canonical.join("outside"), b"outside").unwrap();
        (root, canonical, secrets)
    }

    #[test]
    fn references_read_only_regular_files_inside_the_directory() {
        let (_root, canonical, secrets) = directory();
        assert_eq!(read_blocking(&secrets, "github_app_key").unwrap(), b"key");
        let absolute = secrets.join("github_app_key");
        assert_eq!(
            read_blocking(&secrets, absolute.to_str().unwrap()).unwrap(),
            b"key"
        );
        fs::create_dir(secrets.join("nested")).unwrap();
        fs::write(secrets.join("nested/key"), b"nested").unwrap();
        assert_eq!(read_blocking(&secrets, "nested/key").unwrap(), b"nested");

        for refused in [
            "../outside",
            "nested/../../outside",
            "./github_app_key",
            "",
            " github_app_key",
        ] {
            assert_eq!(
                read_blocking(&secrets, refused),
                Err(ReferenceError::Refused),
                "{refused}"
            );
        }
        let outside = canonical.join("outside");
        assert_eq!(
            read_blocking(&secrets, outside.to_str().unwrap()),
            Err(ReferenceError::Refused)
        );
        fs::create_dir(secrets.join("folder")).unwrap();
        assert_eq!(
            read_blocking(&secrets, "folder"),
            Err(ReferenceError::Refused)
        );
        assert_eq!(
            read_blocking(&secrets, "missing"),
            Err(ReferenceError::Unreadable)
        );
    }

    #[test]
    fn links_are_never_followed_and_hard_links_are_refused() {
        let (_root, canonical, secrets) = directory();
        let outside = canonical.join("outside");
        std::os::unix::fs::symlink(&outside, secrets.join("escape")).unwrap();
        assert_eq!(
            read_blocking(&secrets, "escape"),
            Err(ReferenceError::Refused)
        );
        std::os::unix::fs::symlink(secrets.join("github_app_key"), secrets.join("inside")).unwrap();
        assert_eq!(
            read_blocking(&secrets, "inside"),
            Err(ReferenceError::Refused)
        );
        std::os::unix::fs::symlink(&canonical, secrets.join("up")).unwrap();
        assert_eq!(
            read_blocking(&secrets, "up/outside"),
            Err(ReferenceError::Refused)
        );
        fs::hard_link(&outside, secrets.join("hard")).unwrap();
        assert_eq!(
            read_blocking(&secrets, "hard"),
            Err(ReferenceError::Refused)
        );
    }

    #[test]
    fn swapping_the_file_for_a_link_never_reads_outside_bytes() {
        let (_root, canonical, secrets) = directory();
        let stop = Arc::new(AtomicBool::new(false));
        let swaps = Arc::new(AtomicUsize::new(0));
        let flipper = {
            let stop = Arc::clone(&stop);
            let swaps = Arc::clone(&swaps);
            let secrets = secrets.clone();
            let outside = canonical.join("outside");
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = fs::remove_file(secrets.join(".link"));
                    std::os::unix::fs::symlink(&outside, secrets.join(".link")).unwrap();
                    fs::rename(secrets.join(".link"), secrets.join("key")).unwrap();
                    fs::write(secrets.join(".file"), b"inside").unwrap();
                    fs::rename(secrets.join(".file"), secrets.join("key")).unwrap();
                    swaps.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        let started = Instant::now();
        let mut read_inside = 0;
        let mut refused = 0;
        let mut transitions = 0;
        let mut last_was_ok = None;
        while (read_inside < 200
            || refused < 20
            || transitions < 20
            || swaps.load(Ordering::Relaxed) < 20)
            && started.elapsed() < Duration::from_secs(1)
        {
            match read_blocking(&secrets, "key") {
                Ok(bytes) => {
                    assert_eq!(bytes, b"inside");
                    read_inside += 1;
                    if last_was_ok == Some(false) {
                        transitions += 1;
                    }
                    last_was_ok = Some(true);
                }
                Err(ReferenceError::Refused) => {
                    refused += 1;
                    if last_was_ok == Some(true) {
                        transitions += 1;
                    }
                    last_was_ok = Some(false);
                }
                Err(_) => {}
            }
        }
        stop.store(true, Ordering::Relaxed);
        flipper.join().unwrap();
        assert!(
            read_inside > 0,
            "expected valid inside reads during swap race"
        );
        assert!(refused > 0, "expected symlink refusals during swap race");
        assert!(
            transitions > 0,
            "expected Ok <-> Refused transitions during swap race"
        );
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let (_root, _canonical, secrets) = directory();
        let fifo = secrets.join("fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || sender.send(read_blocking(&secrets, "fifo")).unwrap());
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(Err(ReferenceError::Refused))
        );
    }

    #[test]
    fn a_file_over_the_bound_is_refused() {
        let (_root, _canonical, secrets) = directory();
        let at_bound = fs::File::create(secrets.join("at_bound")).unwrap();
        at_bound.set_len(MAX_SECRET_BYTES).unwrap();
        assert_eq!(
            read_blocking(&secrets, "at_bound").map(|bytes| bytes.len()),
            Ok(usize::try_from(MAX_SECRET_BYTES).unwrap())
        );
        let over = fs::File::create(secrets.join("over")).unwrap();
        over.set_len(256 << 20).unwrap();
        assert_eq!(
            read_blocking(&secrets, "over"),
            Err(ReferenceError::Refused)
        );
    }

    #[test]
    fn standalone_secret_file_reads_only_small_regular_utf8_files() {
        let (_root, _canonical, secrets) = directory();
        let token = secrets.join("token");
        fs::write(&token, "tok-value\r\n").unwrap();
        assert_eq!(read_path_blocking(&token).unwrap(), "tok-value");

        assert_eq!(
            read_path_blocking(Path::new("")),
            Err(ReferenceError::Refused)
        );
        assert_eq!(
            read_path_blocking(Path::new("bad\0path")),
            Err(ReferenceError::Refused)
        );
        assert_eq!(
            read_path_blocking(&secrets.join("missing")),
            Err(ReferenceError::Unreadable)
        );
        let dir = secrets.join("subdir");
        fs::create_dir(&dir).unwrap();
        assert_eq!(read_path_blocking(&dir), Err(ReferenceError::Refused));

        let link = secrets.join("link-to-token");
        std::os::unix::fs::symlink(&token, &link).unwrap();
        assert_eq!(read_path_blocking(&link), Err(ReferenceError::Refused));

        let fifo = secrets.join("token-fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (sender, receiver) = mpsc::channel();
        let fifo_for_thread = fifo.clone();
        std::thread::spawn(move || sender.send(read_path_blocking(&fifo_for_thread)).unwrap());
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(Err(ReferenceError::Refused))
        );

        let oversized = secrets.join("oversized");
        let file = fs::File::create(&oversized).unwrap();
        file.set_len(MAX_SECRET_BYTES + 1).unwrap();
        assert_eq!(read_path_blocking(&oversized), Err(ReferenceError::Refused));

        let invalid_utf8 = secrets.join("invalid-utf8");
        fs::write(&invalid_utf8, [0xff, 0xfe]).unwrap();
        assert_eq!(
            read_path_blocking(&invalid_utf8),
            Err(ReferenceError::Unreadable)
        );

        let nul_content = secrets.join("nul-content");
        fs::write(&nul_content, b"tok\0en\n").unwrap();
        assert_eq!(
            read_path_blocking(&nul_content),
            Err(ReferenceError::Refused)
        );

        let empty_file = secrets.join("empty");
        fs::write(&empty_file, "\r\n").unwrap();
        assert_eq!(
            read_path_blocking(&empty_file),
            Err(ReferenceError::Unreadable)
        );
    }
}
