# Cryptography inventory and post-quantum status

## Inventory as of 17 December 2026

| Use | What Open Compliance stores or verifies |
| --- | --- |
| Member sign-in | For single sign-on, the identity provider signs the OpenID Connect ID token or SAML assertion. Open Compliance verifies the signature and stores no password. |
| Member passwords (servers without an identity provider) | A member's own password is brought to one Unicode form (NFKC) and stored as an Argon2id hash (19 MiB of memory, 2 passes, 1 lane, a 16-byte random salt, a 32-byte result; the parameters are kept with each hash). The authenticator secret is 160 random bits, used for six-digit time-based codes (RFC 6238, HMAC-SHA-1, 30 seconds) and stored under AES-256-GCM with its own derived key when the server has an encryption secret, and as it is otherwise ([until the server gets one](sign-in-and-access.md#a-server-without-an-encryption-secret)). Each recovery code carries about 50 random bits; the database stores only a SHA-256 digest bound to the member. |
| Member passkeys (the same servers) | WebAuthn, checked with the `webauthn-rs` library: the device keeps the private key and the database stores the public key (ES384, RS256 or ES256, as the device chose), the credential ID and the use counter. Each sign-in signs a fresh 32-byte challenge for this site, user verification is required, and no attestation is asked for. |
| Sign-in codes, identity invitations and sessions | Each code or session token contains 256 random bits. The database stores only its SHA-256 digest. |
| API tokens | Each token has a public identifier and a 256-bit random secret. The database keeps the identifier and an HMAC-SHA256 digest of the secret. |
| Stored secrets | AES-256-GCM protects saved connector credentials, SMTP passwords, webhook secrets, members' authenticator secrets and private handoff signing keys. HKDF-SHA256 derives a separate key for each purpose from the server encryption secret. Each encryption uses a fresh random nonce. |
| Evidence and backups | SHA-256 digests cover evidence objects, the capture and recorded check in a verification bundle, and the database dump and optional evidence archive in a workspace backup. |
| Custom notification webhooks | HMAC-SHA256 authenticates the timestamp and request body with the shared webhook secret. |
| Handoff packages | The workspace signs each version 2 manifest with Ed25519 and ML-DSA-65 (FIPS 204). Version 1 used Ed25519 alone. The manifest lists SHA-256 digests of the files. To [verify the origin](offline-verification.md), obtain both signing key fingerprints independently. |
| Signed policy copies | Each signed PDF gets its own one-use Ed25519 key. The private key is never stored. The completion certificate in the workspace records the public key, the signature and the PDF’s SHA-256 digest. |
| Evidence, documents and database at rest | The application does not encrypt evidence files, document files or database records itself, apart from the stored secrets above. Encryption depends on the storage under the evidence and PostgreSQL volumes. See [storage and encryption at rest](evidence-documents.md#storage-and-encryption-at-rest). |

## TLS key exchange

**Incoming HTTPS.** The bundled nginx proxy accepts TLS 1.2 and 1.3 for the workspace and Trust Center. Both use OpenSSL’s [default group list](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve). [OpenSSL 3.5](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) includes the hybrid group `X25519MLKEM768` by default alongside classical groups such as X25519 and P-256. The installed library and the client determine which group they negotiate. TLS ends at the proxy, which forwards requests to the application over HTTP.

**Outgoing connections.** Connector HTTPS calls, OIDC discovery, SMTP over TLS, PostgreSQL over TLS and the `oc` CLI use rustls with aws-lc-rs. They offer `X25519MLKEM768` first for TLS 1.3. Classical groups including X25519, P-256 and P-384 remain available, as does TLS 1.2. The peer determines which group the connection uses. The AWS SDK also offers ML-KEM-1024.

`open-compliance-api check-deployment --live` reports the group negotiated with `APP_ORIGIN` in `live.tlsKeyExchange.group`. A non-hybrid group produces a warning independent of the certificate check. This probe measures only the connection to that origin.

## What changes with post-quantum cryptography

A TLS 1.3 connection that negotiates `X25519MLKEM768` combines classical X25519 with ML-KEM-768. This helps protect traffic recorded today against future decryption by a quantum computer. The protection applies only to that connection. Each additional TLS hop negotiates separately.

AES-256, SHA-256, HMAC, HKDF and random tokens do not depend on the public-key problems behind RSA and elliptic curves. They do not need replacement as part of this key exchange migration.

Signatures are a separate migration. Handoff packages use the stable ML-DSA-65 API in aws-lc-rs alongside Ed25519. Signed policy copies still use Ed25519. Identity providers must support new sign-in signatures, connector providers must accept new authentication algorithms, and certificate authorities and clients must support new certificate signatures. Connector JWT signing moved to AWS-LC in [#1311](https://github.com/1lker/openCompliance/pull/1311). The Rust `rsa` crate remains a dependency through `openidconnect` and `nornir-auth-saml` ([#772](https://github.com/1lker/openCompliance/issues/772)).

## Operator settings

- **Storage.** Put the evidence and PostgreSQL volumes on an encrypted disk or encrypted volumes.
- **Proxy, ingress or CDN.** Enable TLS 1.3 and include `X25519MLKEM768` in the supported groups. Check the negotiated group with a capable client at each TLS endpoint. TLS 1.3 alone does not establish that a connection used hybrid key exchange.
- **External PostgreSQL.** [PostgreSQL 18](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS) defaults to `ssl_groups = 'X25519:prime256v1'`. If the server’s TLS library supports it, use `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` to allow hybrid connections while retaining classical groups for older clients.
- **Backups.** The [backup checksums](workspace-recovery.md) detect changes but provide no confidentiality. Encrypt backups with a strong symmetric key or a tool that supports post-quantum key protection. Avoid relying solely on RSA or elliptic-curve keys to protect the backup key.
