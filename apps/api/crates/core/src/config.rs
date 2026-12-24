//! Reading the server's settings: environment values, the secret files they name, and the
//! due-soon window the work views share.

use std::{
    collections::{HashMap, HashSet},
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read},
    sync::{LazyLock, RwLock},
};

use crate::{
    limits::{BODY_LIMIT_1K, BODY_LIMIT_64K},
    secret_wipe::{VecWipeGuard, WipedString, wipe_bytes, wipe_vec},
};

/// Only blank values are absent. Preserve non-Unicode paths and never trim credentials.
pub fn is_blank(value: &OsStr) -> bool {
    value.to_str().is_some_and(|text| text.trim().is_empty())
}

pub fn environment_os(key: &str) -> Option<OsString> {
    env::var_os(key).filter(|value| !is_blank(value))
}

/// Environment only, without connector overrides or masks.
pub fn environment(key: &str) -> Option<String> {
    environment_os(key)?.into_string().ok()
}

/// Reads one server setting: the environment first, then a connector setting an administrator
/// saved in the app (`install_saved_settings`). A setting of a connector an administrator turned
/// off reads as unset from both. Blank values count as unset.
pub fn setting(key: &str) -> Option<String> {
    let saved = SAVED
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if saved.masked.contains(key) {
        return None;
    }
    environment(key).or_else(|| {
        saved
            .values
            .get(key)
            .filter(|value| !value.trim().is_empty())
            .cloned()
    })
}

/// Connector settings saved in the app, which `setting` reads after the environment.
#[derive(Default)]
struct SavedSettings {
    values: HashMap<String, String>,
    masked: HashSet<String>,
}

static SAVED: LazyLock<RwLock<SavedSettings>> = LazyLock::new(Default::default);

/// Replaces the connector settings saved in the app: `values` are read after the environment, and
/// every name in `masked` (the settings of the connectors an administrator turned off) reads as
/// unset. The server calls this before it loads the connectors, and again before each reload.
pub fn install_saved_settings(values: HashMap<String, String>, masked: HashSet<String>) {
    let mut saved = SAVED
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *saved = SavedSettings { values, masked };
}

/// Whether the environment itself sets `key` (not a setting saved in the app).
pub fn set_in_environment(key: &str) -> bool {
    environment(key).is_some()
}

/// Reads one setting; blank values count as unset.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn invalid(key: &str) -> io::Error {
    io::Error::other(format!("{key} is invalid"))
}

pub fn invalid_setting(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{key} {problem}"))
}

/// What to say of a secret file the app may not open; the published image runs as this user.
const UNREADABLE_SECRET_FILE: &str = "names a file the app may not read (the container runs as user 10001; make that user the file's owner)";

/// Reads a secret from the file a setting names into a [`WipedString`] whose buffer is wiped on
/// drop; bytes are read into a `zeroize`-guarded buffer so no unwiped copy remains on invalid
/// UTF-8, I/O errors, capacity growth, or drop, trailing line breaks are stripped in place, and an
/// empty file is invalid.
pub fn secret_file_wiped(lookup: Lookup<'_>, key: &str) -> io::Result<WipedString> {
    let path = lookup(key).ok_or_else(|| invalid(key))?;
    let mut file = fs::File::open(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => invalid_setting(key, "names a file that does not exist"),
        io::ErrorKind::PermissionDenied => invalid_setting(key, UNREADABLE_SECRET_FILE),
        _ => invalid(key),
    })?;
    let initial_capacity = file
        .metadata()
        .ok()
        .filter(|meta| meta.is_file())
        .and_then(|meta| usize::try_from(meta.len()).ok())
        .filter(|&len| len > 0)
        .map_or(BODY_LIMIT_1K, |len| {
            len.saturating_add(1).min(BODY_LIMIT_64K)
        });
    let mut buffer = Vec::new();
    read_secret_wiped_with_buffer(&mut file, &mut buffer, initial_capacity, key, |_| {})
}

fn read_secret_wiped_with_buffer<R: Read>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    initial_capacity: usize,
    key: &str,
    mut on_retired_buffer: impl FnMut(Vec<u8>),
) -> io::Result<WipedString> {
    let mut capacity = initial_capacity.max(1);
    wipe_vec(buffer);
    *buffer = vec![0u8; capacity];
    let mut guard = VecWipeGuard::new(buffer);

    let mut len = 0usize;
    loop {
        if len == guard.len() {
            // Grow into a fresh allocation, copy bytes read so far, and explicitly wipe the
            // retired allocation via `zeroize` before dropping it so `Vec` never calls `realloc`
            // and leaves an unwiped copy on the heap.
            let next_capacity = capacity.checked_mul(2).ok_or_else(|| invalid(key))?;
            let mut grown = vec![0u8; next_capacity];
            grown[..len].copy_from_slice(&guard[..len]);
            let mut retired = std::mem::replace(&mut *guard, grown);
            wipe_vec(&mut retired);
            on_retired_buffer(retired);
            capacity = next_capacity;
        }
        match reader.read(&mut guard[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(invalid(key)),
        }
    }

    if len < guard.len() {
        wipe_bytes(&mut guard[len..]);
        guard.truncate(len);
    }

    let trimmed_len = guard
        .iter()
        .rposition(|&byte| byte != b'\r' && byte != b'\n')
        .map_or(0, |index| index + 1);
    if trimmed_len < guard.len() {
        wipe_bytes(&mut guard[trimmed_len..]);
        guard.truncate(trimmed_len);
    }
    if guard.is_empty() {
        return Err(invalid(key));
    }

    let raw = std::mem::take(&mut *guard);
    match String::from_utf8(raw) {
        Ok(text) => Ok(WipedString::new(text)),
        Err(error) => {
            *guard = error.into_bytes();
            Err(invalid(key))
        }
    }
}

/// Reads a secret from the file a setting names; trailing line breaks are dropped in place and an
/// empty file is invalid.
pub fn secret_file(lookup: Lookup<'_>, key: &str) -> io::Result<String> {
    secret_file_wiped(lookup, key).map(WipedString::into_inner_unwiped)
}

/// Days ahead of today that count as due soon. The server's setting is the starting value; on a
/// guarded route `route_guard` replaces it with what the workspace saved, so a handler that takes
/// this extension follows the workspace. Without either, dated work that is not overdue is
/// upcoming.
#[derive(Clone, Copy)]
pub struct DueSoonWindow(pub u16);

impl DueSoonWindow {
    pub const fn days(self) -> u16 {
        self.0
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn of(days: u16) -> Self {
        Self(days)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    enum ReadStep {
        Bytes(&'static [u8]),
        Interrupted,
        Error(io::ErrorKind),
    }

    struct ScriptedReader {
        steps: VecDeque<ReadStep>,
    }

    impl ScriptedReader {
        fn new(steps: impl IntoIterator<Item = ReadStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(step) = self.steps.pop_front() else {
                return Ok(0);
            };
            match step {
                ReadStep::Bytes(bytes) => {
                    let count = bytes.len().min(buf.len());
                    buf[..count].copy_from_slice(&bytes[..count]);
                    if count < bytes.len() {
                        self.steps.push_front(ReadStep::Bytes(&bytes[count..]));
                    }
                    Ok(count)
                }
                ReadStep::Interrupted => Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                ReadStep::Error(kind) => Err(io::Error::new(kind, "read failed")),
            }
        }
    }

    #[test]
    fn secret_file_wiped_trims_line_breaks_rejects_empty_and_redacts_debug() {
        let dir = tempfile::tempdir().unwrap();
        let valid = dir.path().join("secret");
        fs::write(&valid, "master-secret-sentinel\r\n").unwrap();
        let empty = dir.path().join("empty");
        fs::write(&empty, "\r\n").unwrap();

        let valid_path = valid.to_str().unwrap().to_owned();
        let empty_path = empty.to_str().unwrap().to_owned();

        let wiped = secret_file_wiped(&|_| Some(valid_path.clone()), "TEST_SECRET_FILE").unwrap();
        assert_eq!(wiped.as_str(), "master-secret-sentinel");
        assert!(!format!("{wiped:?}").contains("master-secret-sentinel"));

        assert!(secret_file_wiped(&|_| Some(empty_path.clone()), "TEST_SECRET_FILE").is_err());
        assert!(secret_file_wiped(&|_| None, "TEST_SECRET_FILE").is_err());
    }

    #[test]
    fn secret_file_wiped_rejects_invalid_utf8_and_wipes_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let invalid_utf8 = dir.path().join("binary-key");
        let raw = b"binary-secret-prefix-\xff\xfe-secret-suffix\r\n";
        fs::write(&invalid_utf8, raw).unwrap();
        let path = invalid_utf8.to_str().unwrap().to_owned();

        let err = secret_file_wiped(&|_| Some(path.clone()), "TEST_SECRET_FILE").unwrap_err();
        assert_eq!(err.to_string(), "TEST_SECRET_FILE is invalid");
        assert!(!err.to_string().contains("binary-secret"));
        assert!(secret_file(&|_| Some(path.clone()), "TEST_SECRET_FILE").is_err());

        let mut file = fs::File::open(&invalid_utf8).unwrap();
        let mut buffer = Vec::new();
        let mut retired = Vec::new();
        let err = read_secret_wiped_with_buffer(
            &mut file,
            &mut buffer,
            raw.len() + 1,
            "TEST_SECRET_FILE",
            |old| retired.push(old),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "TEST_SECRET_FILE is invalid");
        assert!(retired.is_empty());
        assert_eq!(
            buffer.len(),
            b"binary-secret-prefix-\xff\xfe-secret-suffix".len()
        );
        assert!(
            buffer.iter().all(|&b| b == 0),
            "invalid UTF-8 secret buffer must be wiped before returning"
        );
    }

    #[test]
    fn secret_file_wiped_wipes_buffer_on_io_error_and_reallocation() {
        // Partial secret bytes read before an I/O error must be wiped.
        let mut failing = ScriptedReader::new([
            ReadStep::Bytes(b"partial-secret-before-error"),
            ReadStep::Interrupted,
            ReadStep::Error(io::ErrorKind::BrokenPipe),
        ]);
        let mut err_buf = Vec::new();
        let err = read_secret_wiped_with_buffer(
            &mut failing,
            &mut err_buf,
            64,
            "TEST_SECRET_FILE",
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "TEST_SECRET_FILE is invalid");
        assert!(err_buf.len() >= b"partial-secret-before-error".len());
        assert!(
            err_buf.iter().all(|&b| b == 0),
            "buffer must be wiped when reading fails after partial secret bytes"
        );

        // Growing past initial capacity must wipe every retired heap buffer before freeing it.
        let secret = "reallocated-secret-spanning-multiple-buffers-0123456789";
        let mut growing = ScriptedReader::new([
            ReadStep::Bytes(b"reallocated-secret-"),
            ReadStep::Interrupted,
            ReadStep::Bytes(b"spanning-multiple-buffers-0123456789\r\n"),
        ]);
        let mut grow_buf = Vec::new();
        let mut retired = Vec::new();
        let wiped = read_secret_wiped_with_buffer(
            &mut growing,
            &mut grow_buf,
            8,
            "TEST_SECRET_FILE",
            |old| retired.push(old),
        )
        .unwrap();
        assert_eq!(wiped.as_str(), secret);
        assert_eq!(
            retired.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![8, 16, 32],
            "growth must double capacity and retire each smaller buffer explicitly"
        );
        assert!(
            retired.iter().all(|old| old.iter().all(|&b| b == 0)),
            "every retired allocation must be wiped before drop on reallocation"
        );

        // Growth followed by invalid UTF-8 must wipe both retired allocations and the final buffer.
        let invalid_payload = b"chunk-one-secret-chunk-two-\xff\xfe-tail";
        let mut growing_invalid = ScriptedReader::new([
            ReadStep::Bytes(b"chunk-one-secret-"),
            ReadStep::Bytes(b"chunk-two-\xff\xfe-tail"),
        ]);
        let mut invalid_buf = Vec::new();
        let mut invalid_retired = Vec::new();
        let err = read_secret_wiped_with_buffer(
            &mut growing_invalid,
            &mut invalid_buf,
            8,
            "TEST_SECRET_FILE",
            |old| invalid_retired.push(old),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "TEST_SECRET_FILE is invalid");
        assert!(!invalid_retired.is_empty());
        assert!(
            invalid_retired
                .iter()
                .all(|old| old.iter().all(|&b| b == 0)),
            "retired allocations must be wiped even when UTF-8 validation later fails"
        );
        assert_eq!(invalid_buf.len(), invalid_payload.len());
        assert!(
            invalid_buf.iter().all(|&b| b == 0),
            "final buffer must be wiped when UTF-8 validation fails after growth"
        );
    }
}
