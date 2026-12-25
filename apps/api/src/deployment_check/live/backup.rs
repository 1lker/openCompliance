use std::path::Path;

use chrono::Utc;
use open_compliance_views::backup_watch;

use super::{Probe, ProbeId};

const OVERDUE: &str = "No nightly backup has finished in time. Run docker compose logs backup on the server to see why.";
const FAILED: &str = "The last try of the nightly backup failed. It is tried again on its own. Run docker compose logs backup on the server to see why.";
const UNREADABLE: &str = "The server cannot read how the nightly backup goes. Run docker compose up -d and then docker compose restart backup on the server to connect the two again.";
const PENDING: &str = "The first nightly backup has not finished yet.";

/// How the nightly backup goes, by the same rule the administrators are told by. An installation without one
/// has no probe: it may well be backed up in another way.
pub(super) async fn nightly(status: Option<&Path>) -> Option<Probe> {
    let file = status?.to_path_buf();
    let state = tokio::task::spawn_blocking(move || backup_watch::state(&file, Utc::now()))
        .await
        .ok()
        .and_then(Result::ok);
    let last = state.as_ref().and_then(|state| state.last_success);
    let mut probe = match state {
        Some(state) if state.is_broken => unreadable(),
        Some(state) if state.is_late => {
            Probe::failed(ProbeId::NightlyBackup, "backup_overdue", OVERDUE)
        }
        Some(state) if state.has_failed => {
            Probe::warning(ProbeId::NightlyBackup, "backup_failed", FAILED)
        }
        Some(_) if last.is_some() => Probe::ok(ProbeId::NightlyBackup, "backup_finished"),
        Some(_) => Probe::warning(ProbeId::NightlyBackup, "backup_pending", PENDING),
        None => unreadable(),
    };
    probe.last_backup_at = last;
    Some(probe)
}

fn unreadable() -> Probe {
    Probe::failed(ProbeId::NightlyBackup, "backup_unreadable", UNREADABLE)
}
