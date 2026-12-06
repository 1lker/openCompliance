//! Rehearse and run platform migrations from CISO Assistant `clica.py backup-full` archives.

pub mod archive;
pub mod constants;
mod execute;
pub mod html;
pub mod plan;
pub mod routes;
pub mod types;

pub use routes::{detail, list, preview, run};
pub use types::{
    MigrationCounts, MigrationFindingCategory, MigrationFindingItem, MigrationImportPage,
    MigrationImportStatus, MigrationImportSummary, MigrationLinkDisposition,
    MigrationObservationPeriod, MigrationPreviewPreservedItem, MigrationPreviewResponse,
    MigrationRecordAction, MigrationReportResponse, MigrationSourceLink, MigrationSourcePlatform,
    MigrationUnresolvedItem,
};

/// Test helpers for constructing gzipped CISO Assistant backup archives in unit and router tests.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use std::io::Write;

    use flate2::{Compression, write::GzEncoder};

    /// Gzip-compresses `bytes` deterministically.
    pub fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    /// Builds a `.tar.gz` archive containing regular files from `(path, bytes)` entries.
    pub fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar_builder
                .append_data(&mut header, *path, *data)
                .expect("append tar entry");
        }
        let tar_bytes = tar_builder.into_inner().expect("finish tar");
        gzip_bytes(&tar_bytes)
    }
}

#[cfg(test)]
mod tests;
