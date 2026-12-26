//! The policy files visitors downloaded last, kept in memory: a file is written once and then sent
//! again until something it shows changes. Whether a policy is public is never kept here; the
//! download asks the database that each time.
//!
//! A file too large to be kept is still shared while someone downloads it, so that many downloads
//! of it hold it once.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError, Weak},
};

use axum::body::Bytes;
use chrono::{DateTime, NaiveDate, Utc};
use sha2::{Digest, Sha256};

use crate::{AppError, ErrorCode};

/// The memory all kept files take together.
const KEPT_BYTES_MAX: usize = 32 * 1024 * 1024;
/// The largest file that is kept, so that one policy with many pictures leaves room for others.
const FILE_BYTES_MAX: usize = KEPT_BYTES_MAX / 4;

static FILES: Mutex<PolicyFiles> = Mutex::new(PolicyFiles::new());

/// Everything a visitor's file shows. The text names its pictures by their digest, so it covers
/// them too.
#[derive(serde::Serialize)]
pub(super) struct Shown<'a> {
    pub(super) workspace: &'a str,
    pub(super) workspace_name: Option<&'a str>,
    pub(super) logo_updated_at: Option<DateTime<Utc>>,
    pub(super) title: &'a str,
    pub(super) content: &'a str,
    pub(super) revision: i32,
    pub(super) effective_from: NaiveDate,
}

/// The digest of what a file shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Key([u8; 32]);

impl Shown<'_> {
    pub(super) fn key(&self) -> Result<Key, AppError> {
        let shown = serde_json::to_vec(self)
            .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
        Ok(Key(Sha256::digest(shown).into()))
    }
}

/// The bytes of one file, which live as long as someone holds them.
struct FileBytes(Vec<u8>);

/// What a [`Bytes`] keeps of a file.
struct Holder(Arc<FileBytes>);

impl AsRef<[u8]> for Holder {
    fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

/// Files by what they show, the one asked for last at the end.
struct PolicyFiles {
    files: VecDeque<(Key, Bytes)>,
    /// Every file someone still holds, kept or only being downloaded.
    held: Vec<(Key, Weak<FileBytes>)>,
    bytes: usize,
}

impl PolicyFiles {
    const fn new() -> Self {
        Self {
            files: VecDeque::new(),
            held: Vec::new(),
            bytes: 0,
        }
    }

    fn take(&mut self, key: Key) -> Option<Bytes> {
        let at = self.files.iter().position(|(kept, _)| *kept == key)?;
        let (_, file) = self.files.remove(at)?;
        self.bytes -= file.len();
        Some(file)
    }

    fn held(&self, key: Key) -> Option<Bytes> {
        self.held
            .iter()
            .filter(|(held, _)| *held == key)
            .find_map(|(_, file)| file.upgrade())
            .map(|file| Bytes::from_owner(Holder(file)))
    }

    fn keep(&mut self, key: Key, file: Bytes) {
        if file.len() > FILE_BYTES_MAX {
            return;
        }
        self.take(key);
        self.bytes += file.len();
        self.files.push_back((key, file));
        while self.bytes > KEPT_BYTES_MAX {
            let Some((_, oldest)) = self.files.pop_front() else {
                break;
            };
            self.bytes -= oldest.len();
        }
    }
}

/// The kept file, which then counts as asked for last, or the one others download now.
pub(super) fn kept(key: Key) -> Option<Bytes> {
    let mut files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    let file = files.take(key).or_else(|| files.held(key))?;
    files.keep(key, file.clone());
    Some(file)
}

/// Keeps a file that was just written and returns it to be sent.
pub(super) fn keep(key: Key, file: Vec<u8>) -> Bytes {
    let file = Arc::new(FileBytes(file));
    let mut files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    files.held.retain(|(_, held)| held.strong_count() > 0);
    files.held.push((key, Arc::downgrade(&file)));
    let file = Bytes::from_owner(Holder(file));
    files.keep(key, file.clone());
    file
}
