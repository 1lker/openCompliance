//! The signed audit handoff package: a stored ZIP archive with a manifest listing every file's
//! size and SHA-256, detached Ed25519 and ML-DSA-65 signatures over the manifest, and an
//! offline verifier that needs no database and no network.

pub mod format;
pub mod manifest;
pub mod package;
pub mod routes;
pub mod signing;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod verify;
pub mod zip;

#[cfg(test)]
mod tests;
