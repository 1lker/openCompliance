#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::evidence_retention::redactions::redact_csv_terms_bounded;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let terms = vec![
        "secret".to_owned(),
        "password".to_owned(),
        "token".to_owned(),
        "\"".to_owned(),
    ];
    if let Ok((out, _)) = redact_csv_terms_bounded(text, &terms, 64 * 1024) {
        assert!(out.len() <= 64 * 1024);
    }
});
