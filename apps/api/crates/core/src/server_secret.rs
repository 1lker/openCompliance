//! The server encryption secret: one file the operator provides, from which each use derives its
//! own AES-256-GCM or HMAC-SHA256 key with HKDF-SHA256 and an info string of its own. A key
//! derived for one use never opens or verifies another use's output. A new use adds a [`Purpose`]
//! and its info string.

use std::io;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    digest::SHA256_OUTPUT_LEN,
    error::Unspecified,
    hkdf::{HKDF_SHA256, Prk, Salt},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};

use crate::config::{Lookup, invalid_setting, secret_file, setting};

/// The setting naming the file that holds the server encryption secret.
pub(crate) const SETTING: &str = "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE";

/// What a derived key protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// The workspaces' private handoff signing keys.
    HandoffSigningKey,
    /// The Google Workspace refresh tokens that unattended collection uses.
    GoogleRefreshToken,
    /// The Slack user tokens that scheduled Slack tests use.
    SlackUserToken,
    /// The JumpCloud administrator API keys that JumpCloud collection runs use.
    JumpcloudApiKey,
    /// The Heroku read-only OAuth tokens that Heroku tests use.
    HerokuToken,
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
    /// The stateless HMAC key that signs and verifies email unsubscribe tokens.
    NotificationUnsubscribeKey,
}

impl Purpose {
    /// The HKDF info string that binds a derived key to this use.
    fn info(self) -> &'static [u8] {
        match self {
            Self::HandoffSigningKey => b"open-compliance/handoff-signing-key/v1",
            Self::GoogleRefreshToken => b"open-compliance/google-refresh-token/v1",
            Self::SlackUserToken => b"open-compliance/slack-user-token/v1",
            Self::JumpcloudApiKey => b"open-compliance/jumpcloud-api-key/v1",
            Self::HerokuToken => b"open-compliance/heroku-token/v1",
            Self::RenderToken => b"open-compliance/render-token/v1",
            Self::DigitaloceanToken => b"open-compliance/digitalocean-token/v1",
            Self::MongodbAtlasSecret => b"open-compliance/mongodb-atlas-secret/v1",
            Self::AzureDevopsCredential => b"open-compliance/azure-devops-credential/v1",
            Self::BitbucketToken => b"open-compliance/bitbucket-token/v1",
            Self::GitlabToken => b"open-compliance/gitlab-token/v1",
            Self::NotificationSmtpPassword => b"open-compliance/notification-smtp-password/v1",
            Self::NotificationDestinationUrl => b"open-compliance/notification-destination-url/v1",
            Self::NotificationWebhookSecret => b"open-compliance/notification-webhook-secret/v1",
            Self::NotificationUnsubscribeKey => b"open-compliance/notification-unsubscribe-key/v1",
        }
    }
}

/// The extracted secret. Its bytes never leave this value.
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
    pub fn hmac_key(&self, purpose: Purpose) -> hmac::Key {
        self.0
            .expand(&[purpose.info()], hmac::HMAC_SHA256)
            .map(hmac::Key::from)
            .expect("an HMAC-SHA256 key length is a valid HKDF-SHA256 output length")
    }

    /// Returns true when `sealed` opens under this secret's derived key for `purpose` and `aad`,
    /// wiping the plaintext buffer immediately without exposing any secret bytes.
    pub fn can_open(&self, purpose: Purpose, aad: &[u8], sealed: &[u8]) -> bool {
        let key = self.key(purpose);
        open(&key, aad, sealed, |plain| match purpose {
            Purpose::HandoffSigningKey => {
                let pair = Ed25519KeyPair::from_pkcs8(plain).ok()?;
                let split = aad.iter().position(|byte| *byte == 0)?;
                let public_key = &aad[split + 1..];
                (pair.public_key().as_ref() == public_key).then_some(())
            }
            Purpose::GoogleRefreshToken
            | Purpose::SlackUserToken
            | Purpose::JumpcloudApiKey
            | Purpose::HerokuToken
            | Purpose::RenderToken
            | Purpose::DigitaloceanToken
            | Purpose::MongodbAtlasSecret
            | Purpose::AzureDevopsCredential
            | Purpose::BitbucketToken
            | Purpose::GitlabToken
            | Purpose::NotificationSmtpPassword
            | Purpose::NotificationDestinationUrl
            | Purpose::NotificationWebhookSecret => (!plain.is_empty()).then_some(()),
            // Stateless HMAC key for email unsubscribe tokens; never sealed at rest.
            Purpose::NotificationUnsubscribeKey => None,
        })
        .is_some()
    }
}

/// Seals `plain` under `key` and `aad` with a fresh random nonce. The result is the nonce
/// followed by the ciphertext and its tag.
pub fn seal(key: &LessSafeKey, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce)?;
    let mut sealed = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut sealed,
    )?;
    let mut out = nonce.to_vec();
    out.append(&mut sealed);
    Ok(out)
}

/// Opens what [`seal`] produced under the same key and `aad`, hands the plaintext to `read`, then
/// wipes it. `None` when the bytes do not open.
pub fn open<T>(
    key: &LessSafeKey,
    aad: &[u8],
    sealed: &[u8],
    read: impl FnOnce(&[u8]) -> Option<T>,
) -> Option<T> {
    if sealed.len() < NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let mut buffer = ciphertext.to_vec();
    let value = key
        .open_in_place(nonce, Aad::from(aad), &mut buffer)
        .ok()
        .and_then(|plain| read(plain));
    buffer.fill(0);
    value
}

/// Reads the secret at startup. `None` when unset: what needs it then answers that it is not set
/// up. A missing, unreadable, empty or short secret stops the server.
pub fn configure() -> io::Result<Option<EncryptionSecret>> {
    configure_with(&setting)
}

pub(crate) fn configure_with(lookup: Lookup<'_>) -> io::Result<Option<EncryptionSecret>> {
    if lookup(SETTING).is_none() {
        return Ok(None);
    }
    let secret = secret_file(lookup, SETTING)?;
    // HKDF-SHA256 needs input keying material at least as long as its output to give a full-strength key.
    if secret.len() < SHA256_OUTPUT_LEN {
        return Err(invalid_setting(
            SETTING,
            &format!("must name a file holding at least {SHA256_OUTPUT_LEN} bytes"),
        ));
    }
    Ok(Some(EncryptionSecret::from_bytes(secret.as_bytes())))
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
            let unsub_key = secret.key(Purpose::NotificationUnsubscribeKey);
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
            assert!(open(&unsub_key, aad, &sealed, |_| Some(())).is_none());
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
    fn unsubscribe_hmac_key_verifies_and_isolates_purpose_and_secret() {
        let secret = EncryptionSecret::from_bytes(&[13; SHA256_OUTPUT_LEN]);
        let wrong_secret = EncryptionSecret::from_bytes(&[14; SHA256_OUTPUT_LEN]);
        let payload = b"ws-1\0member-1\0work_digest\x001\x001700000000";
        let wrong_payload = b"ws-2\0member-1\0work_digest\x001\x001700000000";

        let key = secret.hmac_key(Purpose::NotificationUnsubscribeKey);
        let wrong_key = wrong_secret.hmac_key(Purpose::NotificationUnsubscribeKey);
        let other_key = secret.hmac_key(Purpose::NotificationWebhookSecret);
        let tag = hmac::sign(&key, payload);
        assert!(hmac::verify(&key, payload, tag.as_ref()).is_ok());
        assert!(hmac::verify(&key, wrong_payload, tag.as_ref()).is_err());
        assert!(hmac::verify(&wrong_key, payload, tag.as_ref()).is_err());
        assert!(hmac::verify(&other_key, payload, tag.as_ref()).is_err());

        // NotificationUnsubscribeKey is an HMAC purpose, never a sealed-at-rest DB column.
        let unsub_aad = b"ws-1\0unsub";
        let sealed = seal(
            &secret.key(Purpose::NotificationUnsubscribeKey),
            unsub_aad,
            b"synthetic",
        )
        .unwrap();
        assert!(!secret.can_open(Purpose::NotificationUnsubscribeKey, unsub_aad, &sealed));
    }
}
