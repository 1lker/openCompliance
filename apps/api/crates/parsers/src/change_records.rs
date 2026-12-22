use crate::{AppError, errors::invalid, limits::TITLE_MAX};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub mod csv_import;

pub const TICKET_REF_MAX: usize = TITLE_MAX;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "change_record_type", rename_all = "snake_case")]
pub enum ChangeType {
    Standard,
    Normal,
    Emergency,
}

impl ChangeType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Normal => "normal",
            Self::Emergency => "emergency",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[sqlx(type_name = "change_record_category")]
pub enum ChangeCategory {
    #[serde(rename = "cloud-console-and-iam")]
    #[sqlx(rename = "cloud-console-and-iam")]
    CloudConsoleAndIam,
    #[serde(rename = "idp-and-sso-policies")]
    #[sqlx(rename = "idp-and-sso-policies")]
    IdpAndSsoPolicies,
    #[serde(rename = "saas-security-configuration")]
    #[sqlx(rename = "saas-security-configuration")]
    SaasSecurityConfiguration,
    #[serde(rename = "dns-tls-and-email-auth")]
    #[sqlx(rename = "dns-tls-and-email-auth")]
    DnsTlsAndEmailAuth,
    #[serde(rename = "production-database-manual")]
    #[sqlx(rename = "production-database-manual")]
    ProductionDatabaseManual,
    #[serde(rename = "endpoint-mdm-and-edr-policies")]
    #[sqlx(rename = "endpoint-mdm-and-edr-policies")]
    EndpointMdmAndEdrPolicies,
}

impl ChangeCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudConsoleAndIam => "cloud-console-and-iam",
            Self::IdpAndSsoPolicies => "idp-and-sso-policies",
            Self::SaasSecurityConfiguration => "saas-security-configuration",
            Self::DnsTlsAndEmailAuth => "dns-tls-and-email-auth",
            Self::ProductionDatabaseManual => "production-database-manual",
            Self::EndpointMdmAndEdrPolicies => "endpoint-mdm-and-edr-policies",
        }
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "change_implementation_outcome", rename_all = "snake_case")]
pub enum ChangeOutcome {
    Successful,
    RolledBack,
    Failed,
}

impl ChangeOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Successful => "successful",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }
}

pub fn valid_timestamp(dt: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
    if (1..=9999).contains(&dt.year()) {
        Ok(dt)
    } else {
        Err(invalid())
    }
}

/// How far ahead of this server's clock a recorded time may be: a browser or a pipeline whose clock
/// runs a little fast still records what has just happened.
const CLOCK_DIFFERENCE: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

/// Whether something recorded as done at `at` can have happened by `now`.
pub fn has_happened(at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    at <= now + CLOCK_DIFFERENCE
}

pub fn valid_day(day: NaiveDate) -> Result<NaiveDate, AppError> {
    if (1..=9999).contains(&day.year()) {
        Ok(day)
    } else {
        Err(invalid())
    }
}
