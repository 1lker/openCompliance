//! Rehearse and run platform migrations from CISO Assistant `clica.py backup-full` archives
//! (single-request and chunked uploads) and Drata API v2 snapshots.

pub use open_compliance_parsers::platform_migration::{archive, html};

pub mod constants;
pub mod drata_fetch;
pub mod drata_plan;
pub mod drata_snapshot;
mod execute;
pub mod plan;
pub mod routes;
pub mod types;
pub mod uploads;

pub use routes::{append_upload_chunk, create_upload, delete_upload, detail, list, preview, run};
pub use types::{
    CreateMigrationUploadRequest, MigrationCounts, MigrationFindingCategory, MigrationFindingItem,
    MigrationImportPage, MigrationImportStatus, MigrationImportSummary, MigrationLinkDisposition,
    MigrationObservationPeriod, MigrationPreviewPreservedItem, MigrationPreviewResponse,
    MigrationRecordAction, MigrationReportResponse, MigrationSourceLink, MigrationSourcePlatform,
    MigrationUnresolvedItem, MigrationUploadSession,
};

/// Test helpers for constructing gzipped migration archives in unit and router tests.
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

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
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
        tar_builder.into_inner().expect("finish tar")
    }

    /// Builds a `.tar.gz` archive containing regular files from `(path, bytes)` entries.
    pub fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        gzip_bytes(&build_tar(entries))
    }

    /// Builds a valid `.tar.gz` archive using stored (uncompressed) deflate blocks.
    /// Useful for large all-incompressible test fixtures where deflate would emit stored blocks
    /// anyway after spending debug-build CPU hashing high-entropy data.
    pub fn build_tar_gz_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let tar_bytes = build_tar(entries);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::none());
        encoder.write_all(&tar_bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    /// Generates deterministic high-entropy (nearly incompressible) PDF bytes of `size` bytes
    /// (at least 16 bytes) so large-archive tests genuinely exceed compressed size thresholds.
    pub fn incompressible_pdf_bytes(size: usize, seed: u64) -> Vec<u8> {
        const HEADER: &[u8] = b"%PDF-1.7\n%";
        assert!(size >= HEADER.len() + 6);
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(HEADER);
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut remaining = size - HEADER.len() - 6;
        while remaining > 0 {
            // SplitMix64 step produces 8 high-entropy bytes that deflate cannot meaningfully shrink.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let bytes = (z ^ (z >> 31)).to_le_bytes();
            let take = remaining.min(bytes.len());
            out.extend_from_slice(&bytes[..take]);
            remaining -= take;
        }
        out.extend_from_slice(b"\n%%EOF");
        out
    }
}

#[cfg(test)]
mod drata_tests;
#[cfg(test)]
mod tests;
