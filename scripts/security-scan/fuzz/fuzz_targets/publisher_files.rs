#![no_main]
//! A framework imported from its publisher's own file: a ZIP of YAML, Excel workbooks and an EPUB.
mod bundle;
use libfuzzer_sys::fuzz_target;
use open_compliance_parsers::framework_packs::publisher::{Publisher, parse};

fuzz_target!(|data: &[u8]| {
    let Some(file) = bundle::archive(data) else {
        return;
    };
    for publisher in [
        Publisher::BsiC5,
        Publisher::CisControls,
        Publisher::VdaIsa,
        Publisher::IsoIec42001,
    ] {
        let _ = parse(publisher, file.clone());
    }
});
