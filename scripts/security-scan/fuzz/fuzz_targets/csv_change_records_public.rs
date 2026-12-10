#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_controls::change_records::{
    ChangeCategory, ChangeType,
    csv_import::{
        compute_dedup_key, parse_category, parse_change_type, parse_flexible_timestamp,
        parse_outcome,
    },
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let category = parse_category(text).unwrap_or(ChangeCategory::CloudConsoleAndIam);
    let change_type = parse_change_type(text).unwrap_or(ChangeType::Normal);
    let _ = parse_outcome(text);
    let ts = parse_flexible_timestamp(text);
    let _ = compute_dedup_key(
        text,
        Some(text),
        None,
        text,
        category,
        change_type,
        None,
        ts,
        ts,
        text,
    );
    let _ = compute_dedup_key(
        text,
        None,
        None,
        text,
        category,
        change_type,
        Some(1),
        ts,
        None,
        text,
    );
});
