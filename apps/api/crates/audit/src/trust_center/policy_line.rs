//! The line in which visitors' downloads wait until the server writes their policy file.
//!
//! The server writes few files at a time, so that anonymous downloads never take the processor from
//! members. A download that waits holds no text, picture or database connection.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use open_compliance_core::signin_throttle::counted_source;
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::{AppError, ErrorCode};

/// Policy files written for visitors at a time.
const TURNS: usize = 2;
static WRITING: Semaphore = Semaphore::const_new(TURNS);
/// How long a download waits for its turn before it is told to try again.
const TURN_WAIT: Duration = Duration::from_secs(10);
/// Downloads that may wait at the same time. Any further one is told to try again at once.
const PLACES: usize = 100;
/// The places one visitor address may take.
const PLACES_PER_ADDRESS: usize = 4;
/// The places of all visitors whose address the server can't tell, together: few enough
/// that the next download gets its turn within [`TURN_WAIT`], also when each file is large.
const PLACES_WITHOUT_ADDRESS: usize = 8;

/// The places taken, by address; `None` for visitors whose address the server can't tell.
type Taken = BTreeMap<Option<IpAddr>, usize>;
static TAKEN: Mutex<Taken> = Mutex::new(BTreeMap::new());

fn taken() -> MutexGuard<'static, Taken> {
    TAKEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A place in the line, given back when dropped, also when the visitor leaves early.
struct Place(Option<IpAddr>);

impl Place {
    fn take(source: Option<IpAddr>) -> Option<Self> {
        let source = source.map(counted_source);
        let most = if source.is_some() {
            PLACES_PER_ADDRESS
        } else {
            PLACES_WITHOUT_ADDRESS
        };
        let mut taken = taken();
        if taken.values().sum::<usize>() >= PLACES
            || taken.get(&source).is_some_and(|own| *own >= most)
        {
            return None;
        }
        *taken.entry(source).or_default() += 1;
        Some(Self(source))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = taken();
        if let Some(own) = taken.get_mut(&self.0) {
            *own -= 1;
            if *own == 0 {
                taken.remove(&self.0);
            }
        }
    }
}

/// The turn to write one file, once the downloads before it have had theirs.
pub(super) async fn turn(source: Option<IpAddr>) -> Result<SemaphorePermit<'static>, AppError> {
    let try_again = || AppError::too_many_requests(ErrorCode::RateLimited);
    let _place = Place::take(source).ok_or_else(try_again)?;
    tokio::time::timeout(TURN_WAIT, WRITING.acquire())
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(try_again)
}
