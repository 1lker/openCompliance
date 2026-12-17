#![no_main]
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::prowler_imports::parser;

fuzz_target!(|data: &[u8]| {
    const MAX_BYTES: usize = 64 * 1024;
    if let Ok(report) = parser::parse_stream(Cursor::new(data), MAX_BYTES, None, false) {
        assert!(report.source_size_bytes <= MAX_BYTES);
        assert_eq!(report.source_sha256.len(), 64);
    }
    let _ = parser::parse_stream(Cursor::new(data), MAX_BYTES, Some("111122223333"), true);
});
