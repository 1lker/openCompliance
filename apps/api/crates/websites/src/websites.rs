//! Websites: an administrator lists the host names of the organisation's own websites, and the
//! platform connects to each on a schedule, as any visitor's browser would, to say whether its
//! certificate is valid and renewed in time, whether it refuses outdated TLS and whether it sends
//! unencrypted visitors to HTTPS. No credentials: everything read is what the website shows
//! everybody.
//!
//! A member types the names, so nothing here may reach an address inside the operator's network.
//! Only ports 443 and 80 are contacted, only at the addresses [`crate::public_tls`] admits, and no
//! redirect is followed.

mod catalog;
pub mod reader;
pub mod routes;
pub mod rules;
pub mod run;
pub mod schedule;
mod store;

/// The connection signal used by the Websites row before any run.
pub async fn has_websites(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(!store::websites(connection, workspace).await?.is_empty())
}

pub use catalog::CATALOG;
pub use reader::{PublicReader, WebsiteReader, public_reader};
pub use schedule::run as run_scheduled;

/// The most websites one workspace lists. One run reads all of them at once, so this bounds the
/// connections one workspace can make the server open.
pub(crate) const MAX_WEBSITES: i64 = 20;

/// Days before its end by which a certificate must be renewed. Automatic renewal replaces a
/// 90-day certificate 30 days before it ends, so with 14 days left a renewal has failed.
pub(super) const RENEWAL_DAYS: i64 = 14;

/// A certificate that lives shorter than 56 days must be renewed before the last quarter of its
/// life instead, so that a six-day certificate does not always fail.
pub(super) const RENEWAL_LIFETIME_PARTS: i32 = 4;

/// The version of the reader recorded with every result.
pub(super) const COLLECTOR_VERSION: &str = "website-reader-1";
