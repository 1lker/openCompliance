//! The signed audit handoff package: a stored ZIP archive with a manifest listing every file's
//! size and SHA-256, a detached Ed25519 signature over the manifest made with the workspace's
//! signing key, and an offline verifier that needs no database and no network.

pub(crate) mod format;
pub(crate) mod manifest;
pub(crate) mod package;
pub(crate) mod routes;
pub(crate) mod signing;
pub(crate) mod verify;
mod zip;

#[cfg(test)]
pub(crate) mod tests;
