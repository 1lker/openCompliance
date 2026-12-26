//! The line in which visitors' downloads wait until the server writes their policy file.
//!
//! The server writes few files at a time, so that anonymous downloads never take the processor from
//! members. A download that waits holds no text, picture or database connection.

use std::{net::IpAddr, time::Duration};

use open_compliance_core::visitor_places::{Places, Shares};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::{AppError, ErrorCode};

/// Policy files written for visitors at a time.
const TURNS: usize = 2;
static WRITING: Semaphore = Semaphore::const_new(TURNS);
/// How long a download waits for its turn before it is told to try again.
const TURN_WAIT: Duration = Duration::from_secs(10);
/// Downloads that may wait at the same time. Any further one is told to try again at once. Those
/// without an address are few enough that the next one gets its turn within [`TURN_WAIT`], also
/// when each file is large.
static WAITING: Places = Places::new(Shares {
    all: 100,
    per_address: 4,
    per_address_when_busy: 4,
    without_address: 8,
});

/// The turn to write one file, once the downloads before it have had theirs.
pub(super) async fn turn(source: Option<IpAddr>) -> Result<SemaphorePermit<'static>, AppError> {
    let try_again = || AppError::too_many_requests(ErrorCode::RateLimited);
    let _place = WAITING.take(source).ok_or_else(try_again)?;
    tokio::time::timeout(TURN_WAIT, WRITING.acquire())
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(try_again)
}
