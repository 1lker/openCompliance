#![no_main]
//! A SAML answer from an identity provider. The input is a list of edits to a genuine signed
//! answer: whatever they do to it, only the signed person may come out.
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use nornir_auth_saml::{
    sp,
    test_support::{ResponseParams, Sign, idp_cert_der, response_xml, sign_response},
};
use open_compliance_identity::saml::fuzzing;

const NOW: i64 = 1_800_000_000;
const PERSON: &str = "person@example.org";
const ACS_URL: &str = "https://example.org/acs";

static SIGNED: LazyLock<String> = LazyLock::new(|| {
    let mut answer = ResponseParams::new("issuer", PERSON, "workspace", ACS_URL, NOW);
    answer.attributes = vec![("email".to_owned(), vec![PERSON.to_owned()])];
    sign_response(&response_xml(&answer), Sign::Assertion)
});
static CERTIFICATES: LazyLock<[Vec<u8>; 1]> = LazyLock::new(|| [idp_cert_der()]);

/// Where in a text of `length` bytes two input bytes point.
fn place(bytes: &[u8], length: usize) -> usize {
    usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) % (length + 1)
}

/// Applies the edits: copy, move or remove a range of the genuine answer, or write new bytes.
fn edited(mut input: &[u8]) -> Vec<u8> {
    let genuine = SIGNED.as_bytes();
    let mut answer = genuine.to_vec();
    while input.len() >= 8 {
        let (edit, rest) = input.split_at(8);
        input = rest;
        let (one, two) = (place(&edit[1..], genuine.len()), place(&edit[3..], genuine.len()));
        let range = one.min(two)..one.max(two);
        let at = place(&edit[5..], answer.len());
        match edit[0] % 4 {
            0 => {
                answer.splice(at..at, genuine[range].iter().copied());
            }
            1 => {
                let end = (at + range.len()).min(answer.len());
                answer.drain(at..end);
            }
            2 => {
                let written = input.len().min(usize::from(edit[7]));
                answer.splice(at..at, input[..written].iter().copied());
                input = &input[written..];
            }
            _ => {
                let written = input.len().min(usize::from(edit[7]));
                let end = (at + written).min(answer.len());
                answer.splice(at..end, input[..written].iter().copied());
                input = &input[written..];
            }
        }
        // An answer is at most a few times the genuine one.
        if answer.len() > 4 * genuine.len() {
            break;
        }
    }
    answer
}

fn expect() -> sp::Expect<'static> {
    sp::Expect {
        idp_entity_id: "issuer",
        sp_entity_id: "workspace",
        acs_url: ACS_URL,
        request_id: None,
        now_unix: NOW,
        skew_secs: 120,
        certificates_der: &*CERTIFICATES,
    }
}

// Without this, a genuine answer that no longer passes would leave the target testing nothing.
fuzz_target!(init: assert!(fuzzing::verify(&SIGNED, &expect()).is_some()), |data: &[u8]| {
    if let Ok(answer) = std::str::from_utf8(&edited(data)) {
        if let Some(assertion) = fuzzing::verify(answer, &expect()) {
            assert_eq!(assertion.name_id, PERSON);
            assert_eq!(assertion.attributes.get("email"), Some(&vec![PERSON.to_owned()]));
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        fuzzing::metadata(text);
    }
});
