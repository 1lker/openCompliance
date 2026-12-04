//! Read-only tests of how each selected repository, and the organization the GitHub App is
//! installed on, are configured: branch protection and rulesets on the default branch,
//! required reviews and status checks, code owners, Dependabot alerts, secret scanning and
//! the organization's two-factor requirement.
//!
//! Each test is a catalog rule recorded through the connector contract, once per selected
//! repository (or once for the organization) on every scheduled job and on Run now. A read
//! the installation's permissions do not allow is insufficient evidence that names the
//! permission, never a failure.

pub(crate) mod collect;
pub(crate) mod evaluate;
pub(crate) mod manifest;
pub(crate) mod report;
pub(crate) mod routes;
pub(crate) mod rules;
pub(crate) mod run;

#[cfg(test)]
mod tests;
