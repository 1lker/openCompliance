//! Versioned, offline replay of one normalized Google Directory receipt.
use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::BTreeSet,
    io::{self, Read},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{AccountObservation, Evaluation, Outcome, RULE_VERSION, Scope, SourceError, evaluate};

pub const MAX_BYTES: usize = 64 * 1024;
pub const FORMAT: &str = "open-compliance.google-directory-run.v1";

#[derive(utoipa::ToSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as=GoogleDirectoryExportV1)]
pub struct Bundle {
    pub format: String,
    pub workspace_id: String,
    pub run_id: String,
    pub recorded_at: DateTime<Utc>,
    pub receipt: Receipt,
}

#[derive(utoipa::ToSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as=GoogleDirectoryExportReceiptV1)]
pub struct Receipt {
    customer_id: String,
    selected_user_ids: Vec<String>,
    coverage: Coverage,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required = true)]
    source_error: Option<SourceError>,
    check: RecordedCheck,
    observations: Vec<AccountObservation>,
}

#[derive(utoipa::ToSchema, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[schema(as=GoogleDirectoryRecordedCoverageV1)]
enum Coverage {
    Complete,
    Incomplete,
}

#[derive(utoipa::ToSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as=GoogleDirectoryRecordedCheckV1)]
struct RecordedCheck {
    rule_version: String,
    outcome: Outcome,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Google Directory evidence",
    )
}

pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(Sha256::digest(bytes)))
}

impl Bundle {
    pub fn replay(&self) -> io::Result<Evaluation> {
        let r = &self.receipt;
        if self.format != FORMAT
            || self.workspace_id.len() > 64
            || self.workspace_id.is_empty()
            || !self
                .workspace_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
            || !self
                .run_id
                .parse::<i64>()
                .is_ok_and(|id| id > 0 && id.to_string() == self.run_id)
            || r.check.rule_version != RULE_VERSION
        {
            return Err(invalid());
        }
        let scope = Scope::new(r.customer_id.clone(), r.selected_user_ids.clone())
            .map_err(|_| invalid())?;
        let seen: BTreeSet<_> = r.observations.iter().map(|a| a.user_id.as_str()).collect();
        match r.coverage {
            Coverage::Complete
                if r.source_error.is_none()
                    && r.observations.len() == scope.user_ids().len()
                    && seen
                        .iter()
                        .copied()
                        .eq(scope.user_ids().iter().map(String::as_str))
                    && r.observations
                        .iter()
                        .all(|a| a.customer_id == scope.customer_id()) => {}
            Coverage::Incomplete if r.source_error.is_some() && r.observations.is_empty() => {}
            _ => return Err(invalid()),
        }
        let result = evaluate(&scope, &r.observations);
        if result.outcome != r.check.outcome {
            return Err(invalid());
        }
        Ok(result)
    }
}

pub fn verify(reader: impl Read, expected: &str) -> io::Result<Evaluation> {
    let mut bytes = Vec::new();
    reader.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES || digest(&bytes) != expected {
        return Err(invalid());
    }
    serde_json::from_slice::<Bundle>(&bytes)
        .map_err(|_| invalid())?
        .replay()
}

#[cfg(test)]
mod tests {}
