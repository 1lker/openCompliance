//! The policy files visitors downloaded last, kept in memory: a file is written once and then sent
//! again until something it shows changes. Whether a policy is public is never kept here; the
//! download asks the database that each time.

use std::{
    collections::VecDeque,
    sync::{Mutex, PoisonError},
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

/// Files by what they show, the one asked for last at the end.
struct PolicyFiles {
    files: VecDeque<(Key, Bytes)>,
    bytes: usize,
}

impl PolicyFiles {
    const fn new() -> Self {
        Self {
            files: VecDeque::new(),
            bytes: 0,
        }
    }

    fn take(&mut self, key: Key) -> Option<Bytes> {
        let at = self.files.iter().position(|(kept, _)| *kept == key)?;
        let (_, file) = self.files.remove(at)?;
        self.bytes -= file.len();
        Some(file)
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

/// The kept file, which then counts as asked for last.
pub(super) fn kept(key: Key) -> Option<Bytes> {
    let mut files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    let file = files.take(key)?;
    files.keep(key, file.clone());
    Some(file)
}

pub(super) fn keep(key: Key, file: Bytes) {
    FILES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .keep(key, file);
}
