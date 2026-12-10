#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use open_compliance_controls::prowler_imports::{check_identity, parser};

fuzz_target!(|data: &[u8]| {
    const MAX_BYTES: usize = 64 * 1024;
    if let Ok(report) = parser::parse_stream(Cursor::new(data), MAX_BYTES, None, false) {
        assert!(report.source_size_bytes <= MAX_BYTES);
        assert_eq!(report.source_sha256.len(), 64);
        if let Some(first) = report.findings.first() {
            let _ = check_identity::check_id_for_parsed(&report, first);
        }
    }
    let _ = parser::parse_stream(Cursor::new(data), MAX_BYTES, Some("111122223333"), true);
});
