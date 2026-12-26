//! Read-only tests of how each selected repository, and the organization the GitHub App is
//! installed on, are configured: branch protection and rulesets on the default branch,
//! required reviews and status checks, code owners, Dependabot alerts, secret scanning and
//! the organization's two-factor requirement.
//!
//! Each test is a catalog rule recorded through the connector contract, once per selected
//! repository (or once for the organization) on every scheduled job and on Run now. A read
//! the installation's permissions do not allow is insufficient evidence that names the
//! permission, never a failure.

pub mod alerts;
pub mod code_security;
pub mod collect;
pub(crate) mod dependabot_feed;
pub mod evaluate;
pub mod linked_people;
pub mod manifest;
pub mod merged_checks;
pub mod owners;
pub mod report;
pub mod routes;
pub mod rules;
pub mod run;
pub mod security_issues;
pub mod visibility;
