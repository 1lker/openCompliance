#![no_main]
//! A customer's questionnaire in Excel, Word or CSV: finding its questions and writing answers
//! back. The public Trust Center takes such a file from a visitor.
mod bundle;
use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::security_questionnaires::{document, parse, workbook};

fuzz_target!(|data: &[u8]| {
    if data.first() != Some(&0x1e) {
        let _ = parse::preview(data.to_vec());
        let _ = parse::visitor(data.to_vec(), true);
        return;
    }
    let Some(file) = bundle::archive(data) else {
        return;
    };
    let _ = parse::preview(file.clone());
    if let Some(found) = parse::visitor(file.clone(), false) {
        assert!(found.len() <= parse::VISITOR_QUESTIONS_MAX);
    }
    let Ok(questions) = parse::parse(file.clone()) else {
        return;
    };
    if document::is_document(&file) {
        let asked = document::locate(file.clone(), false, &questions);
        if let Some(filled) = document::fill(file, workbook::trial(&asked)) {
            assert!(document::returnable(&filled, false));
        }
    } else {
        let asked = workbook::locate(file.clone(), false, &questions);
        if let Some(filled) = workbook::fill(file, workbook::trial(&asked)) {
            assert!(workbook::returnable(&filled, false));
        }
    }
});
