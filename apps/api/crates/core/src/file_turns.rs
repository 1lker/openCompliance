//! Turns for reading and writing large files. Each reader or writer bounds what one file may take;
//! the turns bound how many files are in memory at once.

use std::{sync::Arc, sync::LazyLock, time::Duration};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::errors::{AppError, server_busy_error};

/// Workbooks and publisher files read at once.
const WORKBOOK_TURNS: usize = 1;
/// Migration archives held at once: their evidence files stay in memory until the import ends.
const ARCHIVE_TURNS: usize = 1;
/// Word policies read at once: decoding one of their pictures may take 192 MB.
const WORD_POLICY_TURNS: usize = 1;
/// The longest a Word policy waits for its turn. The web app sets no limit on an upload, and the
/// pictures of one file take a few seconds.
const WORD_POLICY_TURN_WAIT: Duration = Duration::from_secs(30);
/// Downloads put together at once, whatever they hold: each keeps all its rows or pictures in memory
/// until its file is written. Two, so that one company's long file does not keep every other company
/// of a shared server waiting.
const LARGE_DOWNLOAD_TURNS: usize = 2;
/// Single documents written at once: a policy, a register or a statement as a PDF or Word file. They
/// have their own count, because everybody who must read a policy may take it on the same day, and
/// nobody should wait for that behind a long list.
const DOCUMENT_TURNS: usize = 4;
/// The longest a download waits for its turn: half of what the web app gives one
/// (`LARGE_DOWNLOAD_TIMEOUT_MS`), so that the file can still be written in the other half.
const LARGE_DOWNLOAD_TURN_WAIT: Duration = Duration::from_secs(30);
/// The longest a request waits for its turn: half of what the web app gives a preview
/// (`REQUEST_TIMEOUT_MS`), so that the file can still be read in the other half.
const TURN_WAIT: Duration = Duration::from_secs(5);

static WORKBOOKS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(WORKBOOK_TURNS)));
static ARCHIVES: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(ARCHIVE_TURNS)));
static WORD_POLICIES: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(WORD_POLICY_TURNS)));
static LARGE_DOWNLOADS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(LARGE_DOWNLOAD_TURNS)));
static DOCUMENTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(DOCUMENT_TURNS)));

async fn turn(
    of: &LazyLock<Arc<Semaphore>>,
    wait: Duration,
) -> Result<OwnedSemaphorePermit, AppError> {
    tokio::time::timeout(wait, Arc::clone(of).acquire_owned())
        .await
        .map_err(|_| server_busy_error())
        .map(|turn| turn.expect("the semaphores are never closed"))
}

/// The turn to read a workbook, or `503 server_busy` when others take too long. Hold no database
/// connection while waiting, and move the turn into the blocking task that reads, which goes on
/// when the client has left.
pub async fn workbook() -> Result<OwnedSemaphorePermit, AppError> {
    turn(&WORKBOOKS, TURN_WAIT).await
}

/// The turn to read a migration archive, to be kept until its files are let go, or
/// `503 server_busy`. Hold no database connection while waiting.
pub async fn migration_archive() -> Result<OwnedSemaphorePermit, AppError> {
    turn(&ARCHIVES, TURN_WAIT).await
}

/// The turn to read a Word policy with its pictures, or `503 server_busy`. Hold no database
/// connection while waiting, and move the turn into the blocking task that reads.
pub async fn word_policy() -> Result<OwnedSemaphorePermit, AppError> {
    turn(&WORD_POLICIES, WORD_POLICY_TURN_WAIT).await
}

/// The turn to put a large download together, or `503 server_busy`. All of them share one count.
/// Take it before the database transaction, keep it until the file is written, and move it into a
/// blocking task that writes, which goes on when the client has left.
pub async fn large_download() -> Result<OwnedSemaphorePermit, AppError> {
    turn(&LARGE_DOWNLOADS, LARGE_DOWNLOAD_TURN_WAIT).await
}

/// The turn to write a single document with its pictures, or `503 server_busy`. Take and hold it as
/// [`large_download`].
pub async fn document() -> Result<OwnedSemaphorePermit, AppError> {
    turn(&DOCUMENTS, LARGE_DOWNLOAD_TURN_WAIT).await
}
