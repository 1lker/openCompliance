use std::{io, path::Path};

use crate::evidence_store::EvidenceStore;

use super::{Probe, ProbeId, Threshold};

const BYTES_PER_MEBIBYTE: u64 = 1024 * 1024;
const PROBE_FILE_PREFIX: &str = ".preflight-";

/// Without the directory, uploaded documents, Trust Center files and imported reports have nowhere
/// to go, so the hint says what stops working and the one step that turns storage on.
const NOT_CONFIGURED: &str = "Evidence documents, Trust Center files and imported reports cannot be stored. To turn it on, add compose.evidence-store.yaml to your Docker Compose command, which sets OPEN_COMPLIANCE_EVIDENCE_DIRECTORY, and restart.";
const INVALID_DIRECTORY: &str = "The evidence directory must exist, be owned by the service user and allow access to that user only (mode 0700).";
const NOT_WRITABLE: &str = "The service user cannot write to the evidence directory. Mount it writable and owned by the user the container runs as.";

/// Opens the evidence directory the way the server does, proves a file can be written and
/// removed, and measures the free space on its volume.
pub(super) async fn directory(path: Option<&Path>, minimum_mebibytes: Threshold) -> Probe {
    let Some(path) = path else {
        return Probe::skipped(ProbeId::EvidenceDirectory, "not_configured", NOT_CONFIGURED);
    };
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || inspect(&path, minimum_mebibytes))
        .await
        .unwrap_or_else(|_| {
            Probe::failed(
                ProbeId::EvidenceDirectory,
                "directory_not_writable",
                NOT_WRITABLE,
            )
        })
}

fn inspect(path: &Path, minimum_mebibytes: Threshold) -> Probe {
    let root = path.to_path_buf();
    if EvidenceStore::open(root).is_err() {
        return Probe::failed(
            ProbeId::EvidenceDirectory,
            "directory_invalid",
            INVALID_DIRECTORY,
        );
    }
    if write_probe_file(path).is_err() {
        return Probe::failed(
            ProbeId::EvidenceDirectory,
            "directory_not_writable",
            NOT_WRITABLE,
        );
    }
    let Ok(free) = free_mebibytes(path) else {
        return Probe::failed(
            ProbeId::EvidenceDirectory,
            "free_space_unreadable",
            "The free space on the evidence volume could not be read. Check that the volume is mounted and healthy.",
        );
    };
    let mut probe = match minimum_mebibytes {
        Threshold::Invalid => Probe::failed(
            ProbeId::EvidenceDirectory,
            "invalid_setting",
            "Set OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES to a whole number of mebibytes.",
        ),
        Threshold::Value(minimum) if free < minimum => Probe::failed(
            ProbeId::EvidenceDirectory,
            "low_free_space",
            "Free space on the evidence volume is below the configured minimum. Free space or enlarge the volume.",
        ),
        Threshold::Value(_) => Probe::ok(ProbeId::EvidenceDirectory, "directory_writable"),
        Threshold::Unset => {
            let mut probe = Probe::ok(ProbeId::EvidenceDirectory, "directory_writable");
            probe.hint = Some(
                "No minimum is set, so free space is shown for information. Set OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES to fail when it runs low.",
            );
            probe
        }
    };
    probe.free_mebibytes = Some(free);
    probe
}

fn write_probe_file(directory: &Path) -> io::Result<()> {
    let file = tempfile::Builder::new()
        .prefix(PROBE_FILE_PREFIX)
        .tempfile_in(directory)?;
    file.as_file().sync_all()?;
    file.close()
}

fn free_mebibytes(directory: &Path) -> io::Result<u64> {
    let stats = rustix::fs::statvfs(directory)?;
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize) / BYTES_PER_MEBIBYTE)
}
