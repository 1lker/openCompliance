//! Bounds on what the connector inventory reads from operator-supplied files.

/// The most bytes read from a secret reference. GitHub documents the App private key only
/// as a PEM file in `PKCS#1 RSAPrivateKey` format, with no key size
/// (<https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps>).
/// The largest RSA key the RS256 signer accepts is 4096 bits (`ring` 0.17,
/// `RsaKeyPair`), whose PEM is about 3.3 KB even with CRLF line endings, so 4 KiB holds
/// every key the connector can sign with.
pub(crate) const MAX_SECRET_BYTES: u64 = 4 * 1024;
