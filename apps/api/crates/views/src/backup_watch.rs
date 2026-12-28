//! Tells the administrators of an installation when its nightly backup has not finished in time.
//!
//! The backup runs in a container of its own (`deploy/backup/nightly.py`), which writes how it goes to a small
//! file. The server reads that file and does the telling, so silence is noticed too: a backup that fails, one
//! that hangs and one whose container never started all look the same here.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_core::{
    capabilities::Capability,
    config, installation_identity,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
};
use serde::Deserialize;
use serde_json::{Map, json};
use sqlx::PgPool;

use crate::notifications::message::BACKUP_PATH;

/// The file the backup writes. Set by `deploy/compose/nightly-backup.yaml`; unset, nobody promised a backup.
pub const SETTING: &str = "OPEN_COMPLIANCE_BACKUP_STATUS_FILE";

/// How often the file is read. The first look also waits this long after the start: a machine that was off for
/// days makes the missed backup right after its start, and that is no news.
const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);

/// A nightly backup is late this long after the last one was started: a day, and time for a few more tries. The
/// time the last one took comes on top.
const LATE_AFTER: TimeDelta = TimeDelta::hours(28);

/// After a failed try it is late sooner: a day, and the hour in which the first tries follow each other.
const LATE_AFTER_FAILURE: TimeDelta = TimeDelta::hours(25);

/// The longest that comes on top, so that a wrong number cannot hide missing backups.
const LONGEST_BACKUP: TimeDelta = TimeDelta::hours(24);

/// The very first backup starts as soon as nightly backups are turned on.
const FIRST_LATE_AFTER: TimeDelta = TimeDelta::hours(4);

/// The same for the very first backup, when its last try failed.
const FIRST_LATE_AFTER_FAILURE: TimeDelta = TimeDelta::hours(1);

/// A date this far ahead was written while the machine's clock was wrong. Believed, it would hide missing backups
/// until that day.
const CLOCK_SLACK: TimeDelta = TimeDelta::hours(1);

/// While no backup finishes, the administrators are told again after this long.
const TELL_AGAIN_AFTER: TimeDelta = TimeDelta::days(7);

/// What the backup writes and this server uses.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    watched_since: DateTime<Utc>,
    last_success: Option<DateTime<Utc>>,
    /// How many seconds that one took.
    #[serde(default)]
    last_took: u32,
    /// Whether the newest try failed. The file has no word on it before the first try ends.
    #[serde(default)]
    failed: bool,
    /// Whether a try is under way, which can take hours.
    #[serde(default)]
    running: bool,
}

/// How the nightly backup goes.
pub struct State {
    /// When the newest finished backup was started.
    pub last_success: Option<DateTime<Utc>>,
    /// Whether the next one should have finished by now.
    pub is_late: bool,
    /// Whether the newest try failed. It is tried again, so the next one may still be in time.
    pub has_failed: bool,
    /// Whether the backup's file is there and says nothing this server understands.
    pub is_broken: bool,
}

/// Reads how the backup goes, by the rule the administrators are told by.
///
/// # Errors
///
/// When neither the file nor its folder can be read.
pub fn state(file: &Path, now: DateTime<Utc>) -> io::Result<State> {
    let waiting = Waiting::read(file, now)?;
    Ok(State {
        last_success: waiting.last_success,
        is_late: now >= waiting.late_at,
        has_failed: waiting.has_failed,
        is_broken: waiting.is_broken,
    })
}

/// Since when there is no newer backup, and when that became late.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiting {
    last_success: Option<DateTime<Utc>>,
    has_failed: bool,
    is_broken: bool,
    since: DateTime<Utc>,
    late_at: DateTime<Utc>,
}

impl Waiting {
    /// Without a readable file, from when its folder was made: the backup never got as far as writing one.
    /// Dates in the future are passed over.
    fn read(file: &Path, now: DateTime<Utc>) -> io::Result<Self> {
        let status = fs::read(file)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Status>(&bytes).ok());
        // The try under way may still finish in time.
        let is_failing = status
            .as_ref()
            .is_some_and(|status| status.failed && !status.running);
        let is_broken = status.is_none() && file.exists();
        let known = |moment: &DateTime<Utc>| *moment <= now + CLOCK_SLACK;
        let last = status
            .as_ref()
            .and_then(|status| status.last_success)
            .filter(known);
        let took = status.as_ref().map_or(TimeDelta::zero(), |status| {
            TimeDelta::seconds(status.last_took.into()).min(LONGEST_BACKUP)
        });
        let has_failed = status.as_ref().is_some_and(|status| status.failed);
        let watched = status.map(|status| status.watched_since).filter(known);
        let (since, allowed) = match (last, watched) {
            (Some(last), _) if is_failing => (last, LATE_AFTER_FAILURE + took),
            (Some(last), _) => (last, LATE_AFTER + took),
            (None, Some(watched)) if is_failing => (watched, FIRST_LATE_AFTER_FAILURE),
            (None, Some(watched)) => (watched, FIRST_LATE_AFTER),
            (None, None) => {
                let folder = file.parent().unwrap_or(Path::new("/"));
                (fs::metadata(folder)?.modified()?.into(), FIRST_LATE_AFTER)
            }
        };
        Ok(Self {
            last_success: last,
            has_failed,
            is_broken,
            since,
            late_at: since + allowed,
        })
    }

    /// Which telling is due: none before it is late, then a new one every [`TELL_AGAIN_AFTER`].
    fn round(self, now: DateTime<Utc>) -> Option<i64> {
        (now >= self.late_at)
            .then(|| (now - self.late_at).num_seconds() / TELL_AGAIN_AFTER.num_seconds())
    }
}

/// The file to watch, when this installation has a nightly backup.
pub fn configured() -> Option<PathBuf> {
    config::environment_os(SETTING).map(PathBuf::from)
}

/// Looks at the backup every hour. On a server many organizations share, their administrators cannot reach the
/// backup, so only the server's log says it.
pub async fn run(pool: PgPool, file: PathBuf, shared: bool) {
    loop {
        tokio::time::sleep(LOOK_EVERY).await;
        let now = Utc::now();
        let waiting = match Waiting::read(&file, now) {
            Ok(waiting) => waiting,
            Err(error) => {
                tracing::error!(%error, "The state of the nightly backup cannot be read");
                continue;
            }
        };
        let Some(round) = waiting.round(now) else {
            continue;
        };
        tracing::error!(since = %waiting.since, "No nightly backup has finished in time");
        if shared {
            continue;
        }
        if let Err(error) = tell(&pool, waiting.since, round).await {
            tracing::warn!(%error, "The administrators could not be told about the missing backup");
        }
    }
}

async fn tell(pool: &PgPool, since: DateTime<Utc>, round: i64) -> Result<(), sqlx::Error> {
    // A restored copy tells nobody before an administrator confirmed what it is.
    if installation_identity::is_paused(pool).await? {
        return Ok(());
    }
    let mut connection = pool.acquire().await?;
    let workspaces: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT workspace_id FROM workspace_members ORDER BY 1")
            .fetch_all(&mut *connection)
            .await?;
    let kind = NotificationEventKind::BackupOverdue;
    for workspace in workspaces {
        let mut payload = Map::new();
        payload.insert("since".to_owned(), json!(since.date_naive()));
        let event = NewNotificationEvent::new(
            &workspace,
            kind,
            // Told once in each round: the emit ignores a key it already holds.
            format!("{}:{}:{round}", kind.as_str(), since.timestamp()),
            NotificationTarget::new("installation", "backup", "Nightly backup", BACKUP_PATH),
            RecipientScope::capability(Capability::WorkspaceAdministration),
        )
        .with_payload(payload);
        notification_events::emit_in_connection(&mut connection, event).await?;
    }
    Ok(())
}
