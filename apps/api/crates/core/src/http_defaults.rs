//! Outbound HTTP defaults shared by every connector, sign-in provider and server-side client.
//!
//! A client that needs a different value names its own constant next to the client and says why;
//! everything else takes these.

use std::time::Duration;

/// `User-Agent` sent on every outbound request.
pub const USER_AGENT: &str = "Open Compliance";

/// Longest wait to open a connection to an outside service.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Longest wait for one outside request, from sending it to reading the whole answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Google's exponential backoff for Directory API quota errors waits one second, then doubles
/// the wait up to sixteen seconds and stops:
/// <https://developers.google.com/workspace/admin/directory/v1/limits>. A connector whose
/// rate-limited read can name no wait of its own takes the same schedule: the wait of the
/// first retry and the number of times it doubles before the read stops as rate limited.
pub const BACKOFF_UNIT: Duration = Duration::from_secs(1);
/// See [`BACKOFF_UNIT`].
pub const BACKOFF_DOUBLINGS: u32 = 4;
