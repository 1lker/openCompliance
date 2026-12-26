//! The server encryption secret comes from a file or key service. Each use derives its
//! own AES-256-GCM or HMAC-SHA256 key with HKDF-SHA256 and an info string of its own. A key
//! derived for one use never opens or verifies another use's output. A new use adds a [`Purpose`]
//! and its info string.

use std::io;

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    digest::SHA256_OUTPUT_LEN,
    error::Unspecified,
    hkdf::{HKDF_SHA256, Prk, Salt},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};

use crate::{
    config::{Lookup, invalid_setting, secret_file_wiped, setting},
    secret_wipe::{VecWipeGuard, WipedBytes},
};

/// The setting naming the file that holds the server encryption secret.
pub(crate) const SETTING: &str = "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE";

/// The size of a raw ML-DSA-65 public key (FIPS 204).
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// What a derived key protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// The workspaces' private handoff signing keys.
    HandoffSigningKey,
    /// Workspace Ed25519 private key for completed signature requests.
    DocumentSealKey,
    /// The Google Workspace refresh tokens that unattended collection uses.
    GoogleRefreshToken,
    /// The Slack user tokens that scheduled Slack tests use.
    SlackUserToken,
    /// The JumpCloud administrator API keys that JumpCloud collection runs use.
    JumpcloudApiKey,
    /// The Render read-only scoped API keys that Render tests use.
    RenderToken,
    /// The DigitalOcean custom-scoped read-only tokens that DigitalOcean tests use.
    DigitaloceanToken,
    /// The MongoDB Atlas OAuth service account secrets that Atlas tests use.
    MongodbAtlasSecret,
    /// The Azure DevOps credentials that scheduled Azure DevOps tests use.
    AzureDevopsCredential,
    /// The Bitbucket Cloud scoped API tokens that scheduled Bitbucket tests use.
    BitbucketToken,
    /// The GitLab read-only access tokens that scheduled GitLab tests use.
    GitlabToken,
    /// The workspace SMTP passwords used to send notification emails.
    NotificationSmtpPassword,
    /// The workspace notification destination URLs (Slack, Teams, custom webhooks).
    NotificationDestinationUrl,
    /// The workspace custom webhook signing secrets.
    NotificationWebhookSecret,
    /// The bot tokens of the Slack apps that send members their notices as direct messages.
    NotificationSlackToken,
    /// The connector secrets (tokens, keys, passwords) an administrator saved in the app.
    ConnectorSetting,
    /// The members' authenticator app secrets, the second step of a password sign-in.
    MemberTotpSecret,
    /// The client secrets of the sign-in providers an administrator connected in Settings.
    SignInProviderSecret,
}

impl Purpose {
    /// Every AEAD sealing purpose.
    pub const ALL: [Self; 18] = [
        Self::DocumentSealKey,
        Self::HandoffSigningKey,
        Self::GoogleRefreshToken,
        Self::SlackUserToken,
        Self::JumpcloudApiKey,
        Self::RenderToken,
        Self::DigitaloceanToken,
        Self::MongodbAtlasSecret,
        Self::AzureDevopsCredential,
        Self::BitbucketToken,
        Self::GitlabToken,
        Self::NotificationSmtpPassword,
        Self::NotificationDestinationUrl,
        Self::NotificationWebhookSecret,
        Self::NotificationSlackToken,
        Self::ConnectorSetting,
        Self::MemberTotpSecret,
        Self::SignInProviderSecret,
    ];

    /// The HKDF info string that binds a derived AES-256-GCM key to this use.
    fn info(self) -> &'static [u8] {
        match self {
            Self::DocumentSealKey => b"open-compliance/document-seal/v1",
            Self::HandoffSigningKey => b"open-compliance/handoff-signing-key/v1",
            Self::GoogleRefreshToken => b"open-compliance/google-refresh-token/v1",
            Self::SlackUserToken => b"open-compliance/slack-user-token/v1",
            Self::JumpcloudApiKey => b"open-compliance/jumpcloud-api-key/v1",
            Self::RenderToken => b"open-compliance/render-token/v1",
            Self::DigitaloceanToken => b"open-compliance/digitalocean-token/v1",
            Self::MongodbAtlasSecret => b"open-compliance/mongodb-atlas-secret/v1",
            Self::AzureDevopsCredential => b"open-compliance/azure-devops-credential/v1",
            Self::BitbucketToken => b"open-compliance/bitbucket-token/v1",
            Self::GitlabToken => b"open-compliance/gitlab-token/v1",
            Self::NotificationSmtpPassword => b"open-compliance/notification-smtp-password/v1",
            Self::NotificationDestinationUrl => b"open-compliance/notification-destination-url/v1",
            Self::NotificationWebhookSecret => b"open-compliance/notification-webhook-secret/v1",
            Self::NotificationSlackToken => b"open-compliance/notification-slack-token/v1",
            Self::ConnectorSetting => b"open-compliance/connector-setting/v1",
            Self::MemberTotpSecret => b"open-compliance/member-totp-secret/v1",
            Self::SignInProviderSecret => b"open-compliance/sign-in-provider-secret/v1",
        }
    }
}

/// What a derived HMAC-SHA256 key authenticates.
///
/// Kept separate from [`Purpose`] (AES-256-GCM sealing keys) in both the type system and the
/// HKDF info domain (`open-compliance/hmac/...`) so AEAD and HMAC callers can never accept each
/// other's variants or derive identical key bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HmacPurpose {
    /// Binds rotation recovery to this server, independently of the database.
    ServiceRotation,
    /// The stateless HMAC-SHA256 key that signs and verifies email unsubscribe tokens.
    NotificationUnsubscribeKey,
}

impl HmacPurpose {
    /// The primitive-separated HKDF info string that binds a derived HMAC-SHA256 key to this use.
    fn info(self) -> &'static [u8] {
        match self {
            Self::ServiceRotation => b"open-compliance/hmac/service-rotation/v1",
            Self::NotificationUnsubscribeKey => {
                b"open-compliance/hmac/notification-unsubscribe-key/v1"
            }
        }
    }
}

/// Whether `pkcs8` is the private half of `public_key`. A workspace signs with an Ed25519 and an
/// ML-DSA-65 key; the length of the public key says which one this is.
fn signing_key_matches(pkcs8: &[u8], public_key: &[u8]) -> bool {
    if public_key.len() == ML_DSA_65_PUBLIC_KEY_LEN {
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, pkcs8)
            .is_ok_and(|pair| pair.public_key().as_ref() == public_key)
    } else {
        Ed25519KeyPair::from_pkcs8(pkcs8).is_ok_and(|pair| pair.public_key().as_ref() == public_key)
    }
}

/// The extracted secret. Its bytes never leave this value.
#[derive(Clone)]
pub struct EncryptionSecret(Prk);

impl std::fmt::Debug for EncryptionSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncryptionSecret(..)")
    }
}

impl EncryptionSecret {
    pub fn from_bytes(secret: &[u8]) -> Self {
        Self(Salt::new(HKDF_SHA256, &[]).extract(secret))
    }

    /// The AES-256-GCM key for `purpose`.
    pub fn key(&self, purpose: Purpose) -> LessSafeKey {
        let key = self
            .0
            .expand(&[purpose.info()], &AES_256_GCM)
            .map(UnboundKey::from)
            .expect("an AES-256 key length is a valid HKDF-SHA256 output length");
        LessSafeKey::new(key)
    }

    /// The HMAC-SHA256 key for `purpose`.
    pub fn hmac_key(&self, purpose: HmacPurpose) -> hmac::Key {
        self.0
            .expand(&[purpose.info()], hmac::HMAC_SHA256)
            .map(hmac::Key::from)
            .expect("an HMAC-SHA256 key length is a valid HKDF-SHA256 output length")
    }

    /// The HMAC-SHA256 tag of `data` under the key for `purpose`.
    pub fn sign(&self, purpose: HmacPurpose, data: &[u8]) -> Vec<u8> {
        hmac::sign(&self.hmac_key(purpose), data).as_ref().to_vec()
    }

    /// Whether `tag` is the HMAC-SHA256 tag of `data` under the key for `purpose`, compared in
    /// constant time.
    pub fn verify(&self, purpose: HmacPurpose, data: &[u8], tag: &[u8]) -> bool {
        hmac::verify(&self.hmac_key(purpose), data, tag).is_ok()
    }

    /// Returns true when `sealed` opens under this secret's derived key for `purpose` and `aad`,
    /// wiping the plaintext buffer immediately without exposing any secret bytes.
    pub fn can_open(&self, purpose: Purpose, aad: &[u8], sealed: &[u8]) -> bool {
        let key = self.key(purpose);
        open(&key, aad, sealed, |plain| match purpose {
            Purpose::HandoffSigningKey | Purpose::DocumentSealKey => {
                let split = aad.iter().position(|byte| *byte == 0)?;
                let public_key = &aad[split + 1..];
                signing_key_matches(plain, public_key).then_some(())
            }
            Purpose::GoogleRefreshToken
            | Purpose::SlackUserToken
            | Purpose::JumpcloudApiKey
            | Purpose::RenderToken
            | Purpose::DigitaloceanToken
            | Purpose::MongodbAtlasSecret
            | Purpose::AzureDevopsCredential
            | Purpose::BitbucketToken
            | Purpose::GitlabToken
            | Purpose::NotificationSmtpPassword
            | Purpose::NotificationDestinationUrl
            | Purpose::NotificationWebhookSecret
            | Purpose::NotificationSlackToken
            | Purpose::ConnectorSetting
            | Purpose::MemberTotpSecret
            | Purpose::SignInProviderSecret => (!plain.is_empty()).then_some(()),
        })
        .is_some()
    }

    /// Seals `plain` under the key derived for `purpose` and `aad`.
    pub fn seal_for(
        &self,
        purpose: Purpose,
        aad: &[u8],
        plain: &[u8],
    ) -> Result<Vec<u8>, Unspecified> {
        let key = self.key(purpose);
        seal(&key, aad, plain)
    }

    /// Opens `sealed` under the key derived for `purpose` and `aad`, wiping the plaintext buffer
    /// on return or panic unwind.
    pub fn open_for<T>(
        &self,
        purpose: Purpose,
        aad: &[u8],
        sealed: &[u8],
        read: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<T> {
        let key = self.key(purpose);
        open(&key, aad, sealed, read)
    }
}

/// Fills `dest` with cryptographically strong random bytes from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<(), Unspecified> {
    SystemRandom::new().fill(dest)
}

/// `N` cryptographically strong random bytes from the OS CSPRNG, made without a zeroed buffer
/// first, so a salt or key never starts out as a constant value.
pub fn random_array<const N: usize>() -> Result<[u8; N], Unspecified> {
    ring::rand::generate::<[u8; N]>(&SystemRandom::new()).map(|random| random.expose())
}

/// Seals `plain` under `key` and `aad` with a fresh random nonce. The result is the nonce
/// followed by the ciphertext and its tag. Any working plaintext copy is wiped via `zeroize` on
/// error, unwind, and drop.
pub fn seal(key: &LessSafeKey, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce)?;
    // Pre-reserve space for the GCM tag so `seal_in_place_append_tag` never reallocates and
    // leaves an unwiped copy of `plain` in a freed heap allocation.
    let mut buf = Vec::with_capacity(plain.len() + AES_256_GCM.tag_len());
    buf.extend_from_slice(plain);
    let mut sealed = WipedBytes::new(buf);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        sealed.as_mut_vec(),
    )?;
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Opens what [`seal`] produced under the same key and `aad`, hands the plaintext to `read`, then
/// wipes the plaintext buffer via `zeroize` on return or panic unwind. `None` when the bytes do
/// not open.
pub fn open<T>(
    key: &LessSafeKey,
    aad: &[u8],
    sealed: &[u8],
    read: impl FnOnce(&[u8]) -> Option<T>,
) -> Option<T> {
    let mut buffer = Vec::new();
    open_with_buffer(key, aad, sealed, &mut buffer, read)
}

fn open_with_buffer<T>(
    key: &LessSafeKey,
    aad: &[u8],
    sealed: &[u8],
    buffer: &mut Vec<u8>,
    read: impl FnOnce(&[u8]) -> Option<T>,
) -> Option<T> {
    if sealed.len() < NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    buffer.clear();
    buffer.extend_from_slice(ciphertext);
    let mut guard = VecWipeGuard::new(buffer);
    key.open_in_place(nonce, Aad::from(aad), &mut guard)
        .ok()
        .and_then(|plain| read(plain))
}

/// Cloud sources are resolved once before loading connector or request configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyService {
    Aws,
    Google,
    Azure,
    Oracle,
}

const SOURCE: &str = "OPEN_COMPLIANCE_ENCRYPTION_SOURCE";
static UNWRAPPED: std::sync::OnceLock<EncryptionSecret> = std::sync::OnceLock::new();

fn source(lookup: Lookup<'_>) -> io::Result<Option<KeyService>> {
    let service = match lookup(SOURCE).as_deref() {
        None | Some("file") => return Ok(None),
        Some("aws-kms") => KeyService::Aws,
        Some("google-kms") => KeyService::Google,
        Some("azure-vault") => KeyService::Azure,
        Some("oracle-vault") => KeyService::Oracle,
        _ => return Err(invalid_setting(SOURCE, "unknown encryption source")),
    };
    if lookup(SETTING).is_some() {
        return Err(invalid_setting(
            SOURCE,
            "cannot combine a key service with a secret file",
        ));
    }
    Ok(Some(service))
}

pub async fn initialize_service(
    unwrap: impl AsyncFnOnce(KeyService) -> Option<WipedBytes>,
) -> io::Result<()> {
    let Some(service) = source(&crate::config::environment)? else {
        return Ok(());
    };
    let bytes = unwrap(service)
        .await
        .filter(|v| v.len() >= SHA256_OUTPUT_LEN)
        .ok_or_else(|| invalid_setting(SOURCE, "could not unwrap the server secret"))?;
    UNWRAPPED
        .set(EncryptionSecret::from_bytes(bytes.as_slice()))
        .map_err(|_| invalid_setting(SOURCE, "encryption source already initialized"))
}

/// Reads the secret at startup. `None` when unset: what needs it then answers that it is not set
/// up. A missing, unreadable, empty or short secret stops the server.
pub fn configure() -> io::Result<Option<EncryptionSecret>> {
    if source(&crate::config::environment)?.is_some() {
        return UNWRAPPED
            .get()
            .cloned()
            .map(Some)
            .ok_or_else(|| invalid_setting(SOURCE, "key service unavailable"));
    }
    configure_with(&setting)
}

pub(crate) fn configure_with(lookup: Lookup<'_>) -> io::Result<Option<EncryptionSecret>> {
    if lookup(SETTING).is_none() {
        return Ok(None);
    }
    read_file(lookup, SETTING).map(Some)
}

/// Read a separately staged replacement without opening either file for writing.
pub fn replacement() -> io::Result<EncryptionSecret> {
    read_file(&setting, "OPEN_COMPLIANCE_NEW_ENCRYPTION_SECRET_FILE")
}

fn read_file(lookup: Lookup<'_>, name: &str) -> io::Result<EncryptionSecret> {
    let secret = secret_file_wiped(lookup, name)?;
    // HKDF-SHA256 needs input keying material at least as long as its output to give a full-strength key.
    if secret.len() < SHA256_OUTPUT_LEN {
        return Err(invalid_setting(
            name,
            &format!("must name a file holding at least {SHA256_OUTPUT_LEN} bytes"),
        ));
    }
    Ok(EncryptionSecret::from_bytes(secret.as_bytes()))
}

/// A one-use Ed25519 seal. The retained workspace certificate anchors the public key.
/// The key pair is never serialized or reused for another document.
pub fn document_seal(pdf: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Unspecified> {
    let mut seed = WipedBytes::new(vec![0; 32]);
    fill_random(seed.as_mut_vec())?;
    let pair = Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|_| Unspecified)?;
    Ok((
        pair.public_key().as_ref().to_vec(),
        pair.sign(pdf).as_ref().to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_or_missing_secret_is_refused_and_unset_means_not_set_up() {
        let directory = tempfile::tempdir().unwrap();
        let short = directory.path().join("short");
        std::fs::write(&short, "too short\n").unwrap();
        let long = directory.path().join("long");
        std::fs::write(&long, format!("{}\n", "k".repeat(SHA256_OUTPUT_LEN))).unwrap();
        let path = |file: &std::path::Path| file.to_str().unwrap().to_owned();
        assert_eq!(source(&|_| None).unwrap(), None);
        for (name, service) in [
            ("aws-kms", KeyService::Aws),
            ("google-kms", KeyService::Google),
            ("azure-vault", KeyService::Azure),
            ("oracle-vault", KeyService::Oracle),
        ] {
            assert_eq!(
                source(&|key| (key == SOURCE).then(|| name.to_owned())).unwrap(),
                Some(service)
            );
            assert!(source(&|_| Some(name.to_owned())).is_err());
        }
        assert!(source(&|_| Some("unknown".into())).is_err());
        assert!(configure_with(&|_| None).unwrap().is_none());
        assert!(configure_with(&|_| Some(path(&short))).is_err());
        assert!(configure_with(&|_| Some(path(&directory.path().join("missing")))).is_err());
        assert!(configure_with(&|_| Some(path(&long))).unwrap().is_some());
    }

    #[test]
    fn the_secret_never_prints() {
        let secret = EncryptionSecret::from_bytes(&[3; SHA256_OUTPUT_LEN]);
        assert!(!format!("{secret:?}").contains('3'));
    }

    #[test]
    fn can_open_verifies_purpose_aad_and_signing_key_binding() {
        let secret = EncryptionSecret::from_bytes(&[7; SHA256_OUTPUT_LEN]);
        let wrong_secret = EncryptionSecret::from_bytes(&[8; SHA256_OUTPUT_LEN]);

        // Connector credential round-trip.
        let token_aad = b"ws-1\0team-1";
        let sealed_token = seal(
            &secret.key(Purpose::SlackUserToken),
            token_aad,
            b"synthetic-token",
        )
        .unwrap();
        assert!(secret.can_open(Purpose::SlackUserToken, token_aad, &sealed_token));
        assert!(!wrong_secret.can_open(Purpose::SlackUserToken, token_aad, &sealed_token));
        assert!(!secret.can_open(Purpose::SlackUserToken, b"ws-2\0team-1", &sealed_token));
        assert!(!secret.can_open(Purpose::GitlabToken, token_aad, &sealed_token));

        // Handoff signing key round-trip verifies both AEAD tag and Ed25519 PKCS#8 public-key match.
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let mut signing_aad = b"ws-1\0".to_vec();
        signing_aad.extend_from_slice(pair.public_key().as_ref());
        let sealed_key = seal(
            &secret.key(Purpose::HandoffSigningKey),
            &signing_aad,
            doc.as_ref(),
        )
        .unwrap();
        assert!(secret.can_open(Purpose::HandoffSigningKey, &signing_aad, &sealed_key));
        assert!(!wrong_secret.can_open(Purpose::HandoffSigningKey, &signing_aad, &sealed_key));
        assert!(!secret.can_open(Purpose::HandoffSigningKey, b"ws-1\0wrong-pk", &sealed_key));

        // AEAD opens cleanly, but inner Ed25519 PKCS#8 public-key binding or parsing rejects it.
        let wrong_pk_aad = b"ws-1\0wrong-pk";
        let sealed_mismatched_pk = seal(
            &secret.key(Purpose::HandoffSigningKey),
            wrong_pk_aad,
            doc.as_ref(),
        )
        .unwrap();
        assert!(!secret.can_open(
            Purpose::HandoffSigningKey,
            wrong_pk_aad,
            &sealed_mismatched_pk,
        ));
        let sealed_bad_pkcs8 = seal(
            &secret.key(Purpose::HandoffSigningKey),
            &signing_aad,
            b"not-a-valid-pkcs8-key",
        )
        .unwrap();
        assert!(!secret.can_open(Purpose::HandoffSigningKey, &signing_aad, &sealed_bad_pkcs8));
    }

    #[test]
    fn notification_purposes_roundtrip_and_isolate_purpose_and_aad() {
        let secret = EncryptionSecret::from_bytes(&[11; SHA256_OUTPUT_LEN]);
        let wrong_secret = EncryptionSecret::from_bytes(&[12; SHA256_OUTPUT_LEN]);

        let cases = [
            (
                Purpose::NotificationSmtpPassword,
                b"ws-1\0smtp".as_slice(),
                b"ws-2\0smtp".as_slice(),
                b"smtp-secret-value".as_slice(),
                Purpose::NotificationDestinationUrl,
            ),
            (
                Purpose::NotificationDestinationUrl,
                b"ws-1\0dest\x0042".as_slice(),
                b"ws-1\0dest\x0043".as_slice(),
                b"https://hooks.slack.com/services/T000/B000/XXX".as_slice(),
                Purpose::NotificationWebhookSecret,
            ),
            (
                Purpose::NotificationWebhookSecret,
                b"ws-1\0whsec\x0042".as_slice(),
                b"ws-1\0dest\x0042".as_slice(),
                b"whsec-signing-secret-value".as_slice(),
                Purpose::NotificationSmtpPassword,
            ),
        ];

        for (purpose, aad, wrong_aad, plain, other_purpose) in cases {
            let key = secret.key(purpose);
            let wrong_key = wrong_secret.key(purpose);
            let other_key = secret.key(other_purpose);
            let slack_key = secret.key(Purpose::SlackUserToken);

            let sealed = seal(&key, aad, plain).unwrap();
            let opened = open(&key, aad, &sealed, |bytes| Some(bytes.to_vec())).unwrap();
            assert_eq!(opened, plain);
            assert!(secret.can_open(purpose, aad, &sealed));

            // Wrong encryption secret fails.
            assert!(open(&wrong_key, aad, &sealed, |_| Some(())).is_none());
            assert!(!wrong_secret.can_open(purpose, aad, &sealed));

            // Wrong AAD fails.
            assert!(open(&key, wrong_aad, &sealed, |_| Some(())).is_none());
            assert!(!secret.can_open(purpose, wrong_aad, &sealed));

            // Cross-purpose keys fail.
            assert!(open(&other_key, aad, &sealed, |_| Some(())).is_none());
            assert!(!secret.can_open(other_purpose, aad, &sealed));
            assert!(open(&slack_key, aad, &sealed, |_| Some(())).is_none());

            // Tampered ciphertext fails.
            let mut tampered = sealed.clone();
            let last = tampered.last_mut().unwrap();
            *last ^= 0x01;
            assert!(open(&key, aad, &tampered, |_| Some(())).is_none());
            assert!(!secret.can_open(purpose, aad, &tampered));

            // Empty plaintext is rejected by can_open.
            let empty = seal(&key, aad, b"").unwrap();
            assert!(!secret.can_open(purpose, aad, &empty));
        }
    }

    #[test]
    fn unsubscribe_hmac_key_verifies_and_isolates_from_all_aead_purposes() {
        let secret = EncryptionSecret::from_bytes(&[13; SHA256_OUTPUT_LEN]);
        let wrong_secret = EncryptionSecret::from_bytes(&[14; SHA256_OUTPUT_LEN]);
        let payload = b"ws-1\0member-1\0work_digest\x001\x001700000000";
        let wrong_payload = b"ws-2\0member-1\0work_digest\x001\x001700000000";

        let key = secret.hmac_key(HmacPurpose::NotificationUnsubscribeKey);
        let wrong_key = wrong_secret.hmac_key(HmacPurpose::NotificationUnsubscribeKey);
        let tag = hmac::sign(&key, payload);
        assert!(hmac::verify(&key, payload, tag.as_ref()).is_ok());
        assert!(hmac::verify(&key, wrong_payload, tag.as_ref()).is_err());
        assert!(hmac::verify(&wrong_key, payload, tag.as_ref()).is_err());

        // HMAC info string and derived 32-byte material must be disjoint from every AEAD purpose.
        let mut hmac_raw = [0u8; SHA256_OUTPUT_LEN];
        secret
            .0
            .expand(
                &[HmacPurpose::NotificationUnsubscribeKey.info()],
                hmac::HMAC_SHA256,
            )
            .unwrap()
            .fill(&mut hmac_raw)
            .unwrap();
        for aead_purpose in Purpose::ALL {
            assert_ne!(
                HmacPurpose::NotificationUnsubscribeKey.info(),
                aead_purpose.info(),
                "HMAC and AEAD purposes must not share HKDF info strings"
            );
            let mut aead_raw = [0u8; SHA256_OUTPUT_LEN];
            secret
                .0
                .expand(&[aead_purpose.info()], &AES_256_GCM)
                .unwrap()
                .fill(&mut aead_raw)
                .unwrap();
            assert_ne!(
                hmac_raw, aead_raw,
                "HMAC key bytes must never match AEAD key bytes for {aead_purpose:?}"
            );
        }
    }

    #[test]
    fn open_wipes_plaintext_buffer_on_return_and_panic_unwind() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let secret = EncryptionSecret::from_bytes(&[21; SHA256_OUTPUT_LEN]);
        let key = secret.key(Purpose::NotificationSmtpPassword);
        let aad = b"ws-1\0smtp";
        let plaintext = b"smtp-plaintext-password-must-be-wiped";
        let sealed = seal(&key, aad, plaintext).unwrap();

        // Normal return wipes the decrypted plaintext buffer in place.
        let mut normal_buf = Vec::new();
        let len = open_with_buffer(&key, aad, &sealed, &mut normal_buf, |plain| {
            assert_eq!(plain, plaintext);
            Some(plain.len())
        })
        .unwrap();
        assert_eq!(len, plaintext.len());
        assert!(normal_buf.len() >= plaintext.len());
        assert!(
            normal_buf.iter().all(|&b| b == 0),
            "open() must wipe the plaintext buffer before returning"
        );

        // Panic inside the caller's reader closure must still wipe the plaintext buffer on unwind.
        let mut unwind_buf = Vec::new();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = open_with_buffer::<()>(&key, aad, &sealed, &mut unwind_buf, |plain| {
                assert_eq!(plain, plaintext);
                panic!("simulated reader panic");
            });
        }));
        assert!(res.is_err());
        assert!(unwind_buf.len() >= plaintext.len());
        assert!(
            unwind_buf.iter().all(|&b| b == 0),
            "open() must wipe the plaintext buffer even if the reader panics"
        );
    }
}
