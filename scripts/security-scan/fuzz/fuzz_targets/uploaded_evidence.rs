#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_controls::evidence_documents::{
    attachment, settings::DocumentLimits, unsafe_file_name_char, verify_import_file,
};

fn check_headers(ct: &str, name: &str, payload: &[u8]) {
    let resp = attachment(ct, name, payload.to_vec());
    let headers = resp.headers();
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("sandbox; default-src 'none'")
    );
    let disp = headers
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .expect("valid ASCII Content-Disposition");
    assert!(disp.starts_with("attachment"));
    assert!(!disp.contains('\r') && !disp.contains('\n'));
}

fuzz_target!(|data: &[u8]| {
    let limits = DocumentLimits::default();
    for fname in [
        "evidence.pdf",
        "evidence.png",
        "evidence.txt",
        "evidence.csv",
    ] {
        if let Ok(verified) = verify_import_file(&limits, fname, data) {
            assert_eq!(verified.digest.len(), 64);
            assert!(!verified.file_name.chars().any(unsafe_file_name_char));
            check_headers(&verified.content_type, &verified.file_name, data);
        }
    }
    let fuzz_name = String::from_utf8_lossy(&data[..data.len().min(300)]);
    let _ = verify_import_file(&limits, &fuzz_name, b"%PDF-1.7\nbody");
    check_headers("application/pdf", &fuzz_name, b"%PDF-1.7\n");
});
