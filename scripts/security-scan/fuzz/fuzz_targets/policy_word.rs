#![no_main]
//! A policy imported from a Word file, with the pictures in it.
mod bundle;
use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::control_register::policies::docx;

fuzz_target!(|data: &[u8]| {
    if let Some(file) = bundle::archive(data) {
        let _ = docx::read(&file);
    }
});
