//! Snyk connector: a read-only Enterprise Service Account API token reads accessible
//! organizations, targets, active projects, and open project issues from Snyk REST API
//! `2024-10-15`, feeds findings into the vulnerabilities register, evaluates repository scan
//! coverage and critical/high remediation SLA compliance, and stores receipts that replay
//! offline. It uses `core`, `connectors`, and `google-workspace`.

pub mod snyk;

use open_compliance_connectors::{connector_contract, secret_file};
use open_compliance_core::{access, config, evidence_store, valid_id};
