//! Turns for reading and writing large files. Each reader or writer bounds what one file may take;
//! the turns bound how many files are in memory at once.
//!
//! A download's turn ends when its file is written. The finished file then stays in memory until the
//! reader has taken it, so slow readers still hold one file each.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, PoisonError, Weak},
    time::Duration,
};

use axum::http::HeaderMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    AppState, access,
    error_codes::ErrorCode,
    errors::{AppError, conflict, server_busy_error},
};

/// Workbooks and publisher files read at once.
const WORKBOOK_TURNS: usize = 1;
/// Migration archives held at once: their evidence files stay in memory until the import ends.
const ARCHIVE_TURNS: usize = 1;
/// Word policies read at once: decoding one of their pictures may take 192 MB.
const WORD_POLICY_TURNS: usize = 1;
/// The longest a Word policy waits for its turn. The web app sets no limit on an upload, and the
/// pictures of one file take a few seconds.
const WORD_POLICY_TURN_WAIT: Duration = Duration::from_secs(30);
/// DORA registers written at once: a large one takes tens of megabytes until it is sent.
const DORA_REGISTER_TURNS: usize = 1;
/// The longest a register waits for its turn: half of what the web app gives a download
/// (`EXPORT_TIMEOUT_MS`), so that the file can still be made and sent in the other half.
const DORA_REGISTER_TURN_WAIT: Duration = Duration::from_secs(10);
/// Downloads put together at once, whatever they hold: each keeps all its rows or pictures in memory
/// until its file is written.
const LARGE_DOWNLOAD_TURNS: usize = 2;
/// Large downloads of one workspace put together at once, so that it never takes every turn.
const LARGE_DOWNLOAD_WORKSPACE_TURNS: usize = 1;
/// Single documents, and pages that read as much as one, put together at once. They have their own
/// count, so that nobody waits for a page behind a long list.
const DOCUMENT_TURNS: usize = 4;
/// Single documents of one workspace put together at once: one less than all, so that another
/// workspace finds a turn.
const DOCUMENT_WORKSPACE_TURNS: usize = 3;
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
static DORA_REGISTERS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(DORA_REGISTER_TURNS)));
static LARGE_DOWNLOADS: LazyLock<Line> =
    LazyLock::new(|| Line::new(LARGE_DOWNLOAD_TURNS, LARGE_DOWNLOAD_WORKSPACE_TURNS));
static DOCUMENTS: LazyLock<Line> =
    LazyLock::new(|| Line::new(DOCUMENT_TURNS, DOCUMENT_WORKSPACE_TURNS));

/// One count of turns for each key. A key that nobody holds or waits for is forgotten.
struct Keyed {
    turns: usize,
    of: Mutex<HashMap<String, Weak<Semaphore>>>,
}

impl Keyed {
    fn new(turns: usize) -> Self {
        Self {
            turns,
            of: Mutex::default(),
        }
    }

    fn of(&self, key: String) -> Arc<Semaphore> {
        let mut of = self.of.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(turns) = of.get(&key).and_then(Weak::upgrade) {
            return turns;
        }
        of.retain(|_, turns| turns.strong_count() > 0);
        let turns = Arc::new(Semaphore::new(self.turns));
        of.insert(key, Arc::downgrade(&turns));
        turns
    }
}

/// Turns that nobody can take from the others by asking often. A member has one request in the line, a
/// workspace no more than its own turns, and only those wait for the turns of the server, in the
/// order they came. So workspaces alternate, and so do the members of one.
struct Line {
    members: Keyed,
    workspaces: Keyed,
    all: Arc<Semaphore>,
}

/// A place at the head of a [`Line`], given back when it is dropped.
#[derive(Debug)]
pub struct DownloadTurn {
    _all: OwnedSemaphorePermit,
    _workspace: OwnedSemaphorePermit,
    _member: OwnedSemaphorePermit,
}

/// What happens to a request of a member who has one in the line already.
enum Second {
    Waits,
    Refused,
}

impl Line {
    fn new(turns: usize, of_workspace: usize) -> Self {
        Self {
            members: Keyed::new(1),
            workspaces: Keyed::new(of_workspace),
            all: Arc::new(Semaphore::new(turns)),
        }
    }

    async fn turn(
        &self,
        workspace: &str,
        member: &str,
        second: Second,
    ) -> Result<DownloadTurn, AppError> {
        let own = self.members.of(format!("{workspace}\n{member}"));
        tokio::time::timeout(LARGE_DOWNLOAD_TURN_WAIT, async {
            let own = match second {
                Second::Waits => own.acquire_owned().await.expect(NEVER_CLOSED),
                Second::Refused => own
                    .try_acquire_owned()
                    .map_err(|_| conflict(ErrorCode::DownloadInProgress))?,
            };
            let of_workspace = self.workspaces.of(workspace.to_owned());
            Ok(DownloadTurn {
                _member: own,
                _workspace: of_workspace.acquire_owned().await.expect(NEVER_CLOSED),
                _all: Arc::clone(&self.all)
                    .acquire_owned()
                    .await
                    .expect(NEVER_CLOSED),
            })
        })
        .await
        .unwrap_or_else(|_| Err(server_busy_error()))
    }
}

/// Why taking a turn cannot fail.
const NEVER_CLOSED: &str = "the semaphores are never closed";

async fn turn(
    of: &LazyLock<Arc<Semaphore>>,
    wait: Duration,
) -> Result<OwnedSemaphorePermit, AppError> {
    tokio::time::timeout(wait, Arc::clone(of).acquire_owned())
        .await
        .map_err(|_| server_busy_error())
        .map(|turn| turn.expect(NEVER_CLOSED))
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

/// The turn to load a DORA register and write its files, or `503 server_busy`. Hold no database
/// connection while waiting, and move the turn into the blocking task that writes.
pub async fn dora_register() -> Result<OwnedSemaphorePermit, AppError> {
    turn(&DORA_REGISTERS, DORA_REGISTER_TURN_WAIT).await
}

/// The turn of the signed-in member to put a large download together. All of them share one count.
/// Take it before the database transaction, keep it until the file is written, and move it into a
/// blocking task that writes, which goes on when the client has left.
///
/// # Errors
///
/// `409 download_in_progress` while another large download of the member waits or is written, and
/// `503 server_busy` when others take too long.
pub async fn large_download(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<DownloadTurn, AppError> {
    let member = access::current_member(state, headers).await?;
    LARGE_DOWNLOADS
        .turn(&member.workspace_id, &member.member_id, Second::Refused)
        .await
}

/// The turn of the signed-in member for a single document, or for a page that reads as much as one,
/// or `503 server_busy`. A second request of the member waits for the first. Take and keep it as
/// [`large_download`].
pub async fn document(state: &AppState, headers: &HeaderMap) -> Result<DownloadTurn, AppError> {
    let member = access::current_member(state, headers).await?;
    DOCUMENTS
        .turn(&member.workspace_id, &member.member_id, Second::Waits)
        .await
}
