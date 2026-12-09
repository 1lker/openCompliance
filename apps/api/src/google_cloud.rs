//! `open_compliance_google_cloud::google_cloud`, with the Google Cloud tests that call handlers
//! through the router's helper and read the catalogue through a router-package module.

pub(crate) use open_compliance_google_cloud::google_cloud::*;
#[cfg(test)]
mod tests;
