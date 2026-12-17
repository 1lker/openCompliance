#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::platform_migration::{
    archive::parse_ciso_backup_archive,
    drata_snapshot::parse_drata_snapshot,
    html::{PolicyTextOutcome, convert_policy_html},
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_ciso_backup_archive(data);
    let _ = parse_drata_snapshot(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let converted = convert_policy_html(text);
        if let PolicyTextOutcome::Valid {
            text: out,
            char_count,
        } = converted.outcome
        {
            assert!(char_count <= 16_000);
            assert_eq!(out.chars().count(), char_count);
        }
    }
});
