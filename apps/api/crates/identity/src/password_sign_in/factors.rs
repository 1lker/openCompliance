//! The secrets of a password sign-in, with no database and no clock of their own: the password
//! hash (Argon2id), the authenticator app's codes (RFC 6238) and the one-time recovery codes.

use argon2::{Algorithm, Argon2, Params, Version};
use open_compliance_core::server_secret;
use ring::hmac;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

/// Argon2id, 19 MiB, two passes, one lane: the first choice of the OWASP password storage
/// guidance. Each row keeps the parameters it was made with, so these can be raised later.
pub(super) const MEMORY_KIB: u32 = 19 * 1024;
pub(super) const PASSES: u32 = 2;
pub(super) const LANES: u32 = 1;
pub(super) const SALT_LEN: usize = 16;
pub(super) const HASH_LEN: usize = 32;

/// Length is what makes a password hard to guess (NIST SP 800-63B): no rule about which
/// characters, only a floor, and a ceiling so one request cannot make the server hash a book.
pub(super) const PASSWORD_MIN_CHARS: usize = 12;
pub(super) const PASSWORD_MAX_BYTES: usize = 256;

/// The authenticator secret: 160 bits, the size RFC 4226 recommends for HMAC-SHA-1.
pub(super) const TOTP_SECRET_LEN: usize = 20;
const TOTP_STEP_SECONDS: i64 = 30;
const TOTP_DIGITS: u32 = 6;

pub(super) const RECOVERY_CODES: usize = 10;
/// Letters and digits that are not mistaken for one another when read aloud or copied by hand.
const RECOVERY_ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";
const RECOVERY_CODE_CHARS: usize = 10;

/// A password as it is kept.
pub(super) struct PasswordHash {
    pub hash: Vec<u8>,
    pub salt: Vec<u8>,
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

/// The password as it is hashed: one form (NFKC) for text that looks the same, so a password
/// typed on another keyboard or system is still the same password (NIST SP 800-63B).
fn as_typed(password: &str) -> String {
    password.nfkc().collect()
}

fn argon2id(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
) -> Option<[u8; HASH_LEN]> {
    let params = Params::new(memory_kib, passes, lanes, Some(HASH_LEN)).ok()?;
    let mut hash = [0u8; HASH_LEN];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut hash)
        .ok()?;
    Some(hash)
}

/// Hashes a new password with a fresh salt. Slow on purpose: call it off the async threads.
pub(super) fn hash_password(password: &str) -> Option<PasswordHash> {
    let salt: [u8; SALT_LEN] = server_secret::random_array().ok()?;
    let hash = argon2id(
        as_typed(password).as_bytes(),
        &salt,
        MEMORY_KIB,
        PASSES,
        LANES,
    )?;
    Some(PasswordHash {
        hash: hash.to_vec(),
        salt: salt.to_vec(),
        memory_kib: MEMORY_KIB,
        passes: PASSES,
        lanes: LANES,
    })
}

/// Whether `password` is the one `kept` was made from. Slow on purpose, like the hashing.
pub(super) fn password_matches(password: &str, kept: &PasswordHash) -> bool {
    argon2id(
        as_typed(password).as_bytes(),
        &kept.salt,
        kept.memory_kib,
        kept.passes,
        kept.lanes,
    )
    .is_some_and(|hash| same_bytes(&hash, &kept.hash))
}

/// Spends the time a real check takes, for an email nobody has a password for, so the answer
/// arrives as late as a wrong password's. The salt is fresh and thrown away: no fixed salt in the
/// code, and the random bytes cost nothing next to the hash.
pub(super) fn spend_a_check(password: &str) {
    let Ok(salt) = server_secret::random_array::<SALT_LEN>() else {
        return;
    };
    let _ = argon2id(
        as_typed(password).as_bytes(),
        &salt,
        MEMORY_KIB,
        PASSES,
        LANES,
    );
}

/// Compares without stopping at the first difference.
fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// Whether a new password is long enough and not too long to hash.
pub(super) fn acceptable_password(password: &str) -> bool {
    as_typed(password).chars().count() >= PASSWORD_MIN_CHARS && password.len() <= PASSWORD_MAX_BYTES
}

pub(super) fn new_totp_secret() -> Option<[u8; TOTP_SECRET_LEN]> {
    let mut secret = [0u8; TOTP_SECRET_LEN];
    server_secret::fill_random(&mut secret).ok()?;
    Some(secret)
}

/// The code an authenticator app shows for `secret` during 30-second step `step` (RFC 6238 with
/// HMAC-SHA-1 and six digits, what every authenticator app supports).
fn totp_code(secret: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let offset = usize::from(tag[tag.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        tag[offset] & 0x7f,
        tag[offset + 1],
        tag[offset + 2],
        tag[offset + 3],
    ]);
    binary % 10u32.pow(TOTP_DIGITS)
}

/// The step whose code `code` is, when it is the current one or a neighbour (a phone's clock is
/// rarely exact) and later than `last_step`, the step of the last code accepted: a code works
/// once. `None` for any other input.
pub(super) fn accepted_totp_step(
    secret: &[u8],
    code: &str,
    unix_seconds: i64,
    last_step: i64,
) -> Option<i64> {
    let code = code.trim();
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let code: u32 = code.parse().ok()?;
    let now = unix_seconds.div_euclid(TOTP_STEP_SECONDS);
    let mut accepted = None;
    // Every candidate is computed, whichever matches.
    for step in [now - 1, now, now + 1] {
        if (totp_code(secret, step) ^ code) == 0 && step > last_step && accepted.is_none() {
            accepted = Some(step);
        }
    }
    accepted
}

/// The current code for a secret, for tests that sign in like an authenticator app would.
#[cfg(any(test, feature = "test-support"))]
pub fn current_totp_code(base32_secret: &str, unix_seconds: i64) -> String {
    let mut bits = 0u32;
    let mut held = 0u32;
    let mut secret = Vec::new();
    for character in base32_secret.bytes() {
        let value = BASE32
            .iter()
            .position(|letter| *letter == character)
            .expect("a base32 secret") as u32;
        held = (held << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            secret.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    format!(
        "{:06}",
        totp_code(&secret, unix_seconds.div_euclid(TOTP_STEP_SECONDS))
    )
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding: how an authenticator app takes a secret typed by hand.
pub(super) fn base32(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut held = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        held = (held << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(BASE32[((held >> bits) & 31) as usize]));
        }
        held &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(BASE32[((held << (5 - bits)) & 31) as usize]));
    }
    text
}

/// The `otpauth://` address an authenticator app reads from a QR code (the Key URI format every
/// such app follows). `issuer` and `account` are what the app shows beside the code.
pub(super) fn otpauth_uri(issuer: &str, account: &str, base32_secret: &str) -> String {
    let issuer = percent_encoded(issuer);
    let account = percent_encoded(account);
    format!(
        "otpauth://totp/{issuer}:{account}?secret={base32_secret}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}"
    )
}

fn percent_encoded(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The QR code of `text` as rows of `1` (dark) and `0` (light), for the page to draw. The image
/// is made in the browser, so the secret is in no image file and no log.
pub(super) fn qr_rows(text: &str) -> Option<Vec<String>> {
    let code =
        qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    Some(
        colors
            .chunks(width)
            .map(|row| {
                row.iter()
                    .map(|color| {
                        if *color == qrcode::Color::Dark {
                            '1'
                        } else {
                            '0'
                        }
                    })
                    .collect()
            })
            .collect(),
    )
}

/// Fresh recovery codes as the member reads them (`xxxxx-xxxxx`).
pub(super) fn new_recovery_codes() -> Option<Vec<String>> {
    (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect()
}

fn new_recovery_code() -> Option<String> {
    let mut code = String::with_capacity(RECOVERY_CODE_CHARS + 1);
    let mut letters = 0;
    while letters < RECOVERY_CODE_CHARS {
        let mut bytes = [0u8; 16];
        server_secret::fill_random(&mut bytes).ok()?;
        for byte in bytes {
            // 248 is the largest multiple of 31 a byte holds: above it a letter would be favoured.
            if byte < 248 && letters < RECOVERY_CODE_CHARS {
                if letters == RECOVERY_CODE_CHARS / 2 {
                    code.push('-');
                }
                code.push(char::from(RECOVERY_ALPHABET[usize::from(byte % 31)]));
                letters += 1;
            }
        }
    }
    Some(code)
}

/// What is kept of a recovery code: a digest bound to its member, of the code as typed without
/// regard to case, hyphens or spaces. `None` for text that cannot be a code.
pub(super) fn recovery_code_digest(workspace: &str, member: &str, code: &str) -> Option<[u8; 32]> {
    let typed: String = code
        .chars()
        .filter(|character| !matches!(character, '-' | ' '))
        .map(|character| character.to_ascii_lowercase())
        .collect();
    if typed.len() != RECOVERY_CODE_CHARS
        || !typed.bytes().all(|byte| RECOVERY_ALPHABET.contains(&byte))
    {
        return None;
    }
    let mut digest = Sha256::new();
    digest.update(b"open-compliance/recovery-code/v1\0");
    digest.update(workspace.as_bytes());
    digest.update([0]);
    digest.update(member.as_bytes());
    digest.update([0]);
    digest.update(typed.as_bytes());
    Some(digest.finalize().into())
}
