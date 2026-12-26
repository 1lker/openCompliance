//! Verified Prowler AWS check catalog and framework-tag suggestion normalizer.
//!
//! Maps verified Prowler `5.51.0..=5.54.0` AWS check identifiers onto Open Compliance's
//! shipped AWS catalog rules (`test_catalog::SHIPPED`) where check semantics match, records
//! global vs. regional scope semantics, and normalizes SOC 2, ISO 27001, and GDPR compliance
//! tags strictly as operator-confirmable suggestions validated against shipped framework packs.

use std::{collections::HashSet, sync::OnceLock};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{parser, versions};
use crate::framework_packs::catalogue as pack_catalogue;

/// Whether a Prowler AWS check evaluates an account-wide resource or per-region resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProwlerCheckScope {
    Global,
    Regional,
}

impl ProwlerCheckScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Regional => "regional",
        }
    }
}

/// One verified Prowler AWS check, optionally mapped to a shipped Open Compliance AWS catalog rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProwlerCatalogEntry {
    pub prowler_check_id: &'static str,
    pub service: &'static str,
    pub scope_kind: ProwlerCheckScope,
    pub min_prowler_version: &'static str,
    pub catalog_rule_id: Option<&'static str>,
    pub catalog_rule_version: Option<&'static str>,
}

const fn entry(
    prowler_check_id: &'static str,
    service: &'static str,
    scope_kind: ProwlerCheckScope,
    min_prowler_version: &'static str,
    catalog_rule_id: &'static str,
    catalog_rule_version: &'static str,
) -> ProwlerCatalogEntry {
    ProwlerCatalogEntry {
        prowler_check_id,
        service,
        scope_kind,
        min_prowler_version,
        catalog_rule_id: Some(catalog_rule_id),
        catalog_rule_version: Some(catalog_rule_version),
    }
}

const fn unmapped_entry(
    prowler_check_id: &'static str,
    service: &'static str,
    scope_kind: ProwlerCheckScope,
    min_prowler_version: &'static str,
) -> ProwlerCatalogEntry {
    ProwlerCatalogEntry {
        prowler_check_id,
        service,
        scope_kind,
        min_prowler_version,
        catalog_rule_id: None,
        catalog_rule_version: None,
    }
}

/// Verified Prowler `5.51.0..=5.54.0` AWS checks with scope metadata and exact-semantics
/// mappings to shipped AWS catalog rules.
pub const PROWLER_AWS_CATALOG: &[ProwlerCatalogEntry] = &[
    // Unmapped from `aws-s3-account-public-access-block@1`: in Prowler 5.54.0
    // (`s3_account_level_public_access_blocks.py`), this check only verifies
    // `ignore_public_acls` and `restrict_public_buckets`, whereas the native AWS catalog rule
    // requires all four account-level S3 Block Public Access settings. Kept in the catalog to
    // preserve `Global` scope semantics.
    unmapped_entry(
        "s3_account_level_public_access_blocks",
        "s3",
        ProwlerCheckScope::Global,
        "5.51.0",
    ),
    // Unmapped from `aws-s3-object-lock-compliance@1/@2`: in Prowler 5.54.0
    // (`s3_bucket_object_lock.py`), this check only inspects the boolean `bucket.object_lock`
    // flag without checking `COMPLIANCE` mode or positive default retention days, whereas the
    // native AWS catalog rule requires `COMPLIANCE` mode and fails `GOVERNANCE` mode.
    unmapped_entry(
        "s3_bucket_object_lock",
        "s3",
        ProwlerCheckScope::Regional,
        "5.51.0",
    ),
    // Unmapped from `aws-cloudtrail-all-regions@1`: in Prowler 5.54.0
    // (`cloudtrail_multi_region_enabled.py`), this check passes any logging trail (including
    // single-region trails) without verifying multi-region read/write management events or
    // delivery health, whereas the native AWS catalog rule requires all three.
    unmapped_entry(
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        ProwlerCheckScope::Regional,
        "5.51.0",
    ),
    entry(
        "iam_root_mfa_enabled",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-root-mfa",
        "aws-root-mfa@1",
    ),
    // Unmapped from `aws-root-mfa@1`: this check also fails a root user whose MFA device is a
    // virtual one, whereas the native AWS catalog rule passes any active MFA.
    unmapped_entry(
        "iam_root_hardware_mfa_enabled",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
    ),
    entry(
        "iam_no_root_access_key",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-root-no-access-keys",
        "aws-root-no-access-keys@1",
    ),
    entry(
        "iam_password_policy_minimum_length_14",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-password-policy",
        "aws-iam-password-policy@1",
    ),
    entry(
        "iam_password_policy_reuse_24",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-password-policy",
        "aws-iam-password-policy@1",
    ),
    entry(
        "iam_password_policy_expires_passwords_within_90_days_or_less",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-password-policy",
        "aws-iam-password-policy@1",
    ),
    entry(
        "iam_user_mfa_enabled_console_access",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-console-users-mfa",
        "aws-iam-console-users-mfa@1",
    ),
    // The administrator and policy checks stay on version 1. Later ones also judge a policy that
    // allows all but the actions or resources it names, which an imported report does not say it did.
    entry(
        "iam_administrator_access_with_mfa",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-admin-users-mfa",
        "aws-iam-admin-users-mfa@1",
    ),
    entry(
        "iam_customer_attached_policy_no_administrative_privileges",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-no-full-admin-custom-policies",
        "aws-iam-no-full-admin-custom-policies@1",
    ),
    entry(
        "iam_inline_policy_no_administrative_privileges",
        "iam",
        ProwlerCheckScope::Global,
        "5.51.0",
        "aws-iam-no-full-admin-custom-policies",
        "aws-iam-no-full-admin-custom-policies@1",
    ),
    entry(
        "guardduty_is_enabled",
        "guardduty",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-guardduty-enabled",
        "aws-guardduty-enabled@1",
    ),
    entry(
        "ec2_ebs_default_encryption",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-ebs-default-encryption",
        "aws-ec2-ebs-default-encryption@1",
    ),
    entry(
        "ec2_ebs_volume_encryption",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-ebs-volumes-encrypted",
        "aws-ec2-ebs-volumes-encrypted@1",
    ),
    entry(
        "ec2_ebs_public_snapshot",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-ebs-snapshots-not-public",
        "aws-ec2-ebs-snapshots-not-public@1",
    ),
    entry(
        "ec2_ebs_snapshot_account_block_public_access",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-ebs-snapshots-not-public",
        "aws-ec2-ebs-snapshots-not-public@1",
    ),
    entry(
        "ec2_ami_public",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-no-public-amis",
        "aws-ec2-no-public-amis@1",
    ),
    entry(
        "ec2_ami_account_block_public_access",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-no-public-amis",
        "aws-ec2-no-public-amis@1",
    ),
    // The port checks stay on version 1, which judges each range alone. Version 2 also judges
    // prefix lists and ranges together: Prowler 5.51 reads no prefix list, and 5.52 to 5.54
    // (`security_groups.py`, `ec2_service.py`) pass a rule whose list they could not read.
    entry(
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-no-admin-ports-open",
        "aws-ec2-no-admin-ports-open@1",
    ),
    entry(
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-no-admin-ports-open",
        "aws-ec2-no-admin-ports-open@1",
    ),
    entry(
        "ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-no-high-risk-ports-open",
        "aws-ec2-no-high-risk-ports-open@1",
    ),
    entry(
        "ec2_securitygroup_allow_ingress_from_internet_to_all_ports",
        "ec2",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ec2-no-high-risk-ports-open",
        "aws-ec2-no-high-risk-ports-open@1",
    ),
    entry(
        "accessanalyzer_enabled",
        "accessanalyzer",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-access-analyzer-enabled",
        "aws-access-analyzer-enabled@1",
    ),
    entry(
        "config_recorder_all_regions_enabled",
        "config",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-config-recorder-enabled",
        "aws-config-recorder-enabled@1",
    ),
    entry(
        "securityhub_enabled",
        "securityhub",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-securityhub-enabled",
        "aws-securityhub-enabled@1",
    ),
    entry(
        "rds_instance_no_public_access",
        "rds",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-rds-not-public",
        "aws-rds-not-public@1",
    ),
    entry(
        "rds_instance_storage_encrypted",
        "rds",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-rds-encrypted",
        "aws-rds-encrypted@1",
    ),
    entry(
        "rds_snapshots_public_access",
        "rds",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-rds-snapshots-not-public",
        "aws-rds-snapshots-not-public@1",
    ),
    entry(
        "rds_snapshots_encrypted",
        "rds",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-rds-snapshots-encrypted",
        "aws-rds-snapshots-encrypted@1",
    ),
    entry(
        "documentdb_cluster_storage_encrypted",
        "documentdb",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-documentdb-cluster-encrypted-at-rest",
        "aws-documentdb-cluster-encrypted-at-rest@1",
    ),
    entry(
        "documentdb_cluster_public_snapshot",
        "documentdb",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-documentdb-manual-snapshot-not-public",
        "aws-documentdb-manual-snapshot-not-public@1",
    ),
    entry(
        "neptune_cluster_storage_encrypted",
        "neptune",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-neptune-encrypted-at-rest",
        "aws-neptune-encrypted-at-rest@1",
    ),
    entry(
        "neptune_cluster_public_snapshot",
        "neptune",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-neptune-snapshots-not-public",
        "aws-neptune-snapshots-not-public@1",
    ),
    entry(
        "sqs_queues_not_publicly_accessible",
        "sqs",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-sqs-queue-policy-not-public",
        "aws-sqs-queue-policy-not-public@1",
    ),
    entry(
        "sns_topics_not_publicly_accessible",
        "sns",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-sns-topic-policy-not-public",
        "aws-sns-topic-policy-not-public@1",
    ),
    entry(
        "kms_key_not_publicly_accessible",
        "kms",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-kms-keys-not-public",
        "aws-kms-keys-not-public@1",
    ),
    entry(
        "awslambda_function_not_publicly_accessible",
        "awslambda",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-lambda-not-public",
        "aws-lambda-not-public@1",
    ),
    entry(
        "awslambda_function_url_public",
        "awslambda",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-lambda-function-url-auth",
        "aws-lambda-function-url-auth@1",
    ),
    entry(
        "awslambda_function_using_supported_runtimes",
        "awslambda",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-unsupported-online-service-runtimes",
        "aws-unsupported-online-service-runtimes@1",
    ),
    entry(
        "ecr_repositories_not_publicly_accessible",
        "ecr",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ecr-no-public-repository-policy",
        "aws-ecr-no-public-repository-policy@1",
    ),
    entry(
        "ssm_documents_set_as_public",
        "ssm",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-ssm-documents-not-public",
        "aws-ssm-documents-not-public@1",
    ),
    entry(
        "efs_encryption_at_rest_enabled",
        "efs",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-efs-encrypted",
        "aws-efs-encrypted@1",
    ),
    entry(
        "elasticache_redis_cluster_rest_encryption_enabled",
        "elasticache",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-elasticache-replication-group-encrypted-at-rest",
        "aws-elasticache-replication-group-encrypted-at-rest@1",
    ),
    entry(
        "opensearch_service_domains_encryption_at_rest_enabled",
        "opensearch",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-opensearch-encrypted-at-rest",
        "aws-opensearch-encrypted-at-rest@1",
    ),
    entry(
        "redshift_cluster_encrypted_at_rest",
        "redshift",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-redshift-encrypted-at-rest",
        "aws-redshift-encrypted-at-rest@1",
    ),
    entry(
        "redshift_cluster_public_access",
        "redshift",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-redshift-not-public",
        "aws-redshift-not-public@1",
    ),
    entry(
        "backup_recovery_point_encrypted",
        "backup",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-backup-recovery-points-encrypted",
        "aws-backup-recovery-points-encrypted@1",
    ),
    entry(
        "backup_plans_exist",
        "backup",
        ProwlerCheckScope::Regional,
        "5.51.0",
        "aws-backup-plan-coverage-and-jobs",
        "aws-backup-plan-coverage-and-jobs@1",
    ),
    // Unmapped from `aws-backup-vault-lock-immutability@1/@2`: in Prowler 5.54.0
    // (`backup_vaults_lock_enabled.py`), this check passes Governance-mode and Compliance-mode
    // locks alike (`vault.locked`), whereas the native AWS catalog rule fails Governance mode
    // and requires Compliance mode with an expired `LockDate` and `MinRetentionDays`. Kept in
    // the catalog to preserve `Regional` scope and `min_prowler_version = "5.52.0"`.
    unmapped_entry(
        "backup_vaults_lock_enabled",
        "backup",
        ProwlerCheckScope::Regional,
        "5.52.0",
    ),
];

/// Looks up one Prowler AWS check in [`PROWLER_AWS_CATALOG`].
pub fn find_check(check_id: &str) -> Option<&'static ProwlerCatalogEntry> {
    PROWLER_AWS_CATALOG
        .iter()
        .find(|item| item.prowler_check_id == check_id)
}

/// Returns whether a Prowler check is global or regional.
/// Unknown or custom checks default to [`ProwlerCheckScope::Regional`] (fail-safe).
pub fn scope_kind_for(check_id: &str) -> ProwlerCheckScope {
    find_check(check_id).map_or(ProwlerCheckScope::Regional, |item| item.scope_kind)
}

/// Returns every cataloged Prowler AWS check available in `version`.
pub fn checks_for_version(version: &str) -> Vec<&'static ProwlerCatalogEntry> {
    PROWLER_AWS_CATALOG
        .iter()
        .filter(|item| versions::version_gte(version, item.min_prowler_version))
        .collect()
}

/// Returns the sorted, deduplicated AWS service names covered by cataloged checks in `version`.
pub fn services_for_version(version: &str) -> Vec<&'static str> {
    let mut services: Vec<&'static str> = checks_for_version(version)
        .into_iter()
        .map(|item| item.service)
        .collect();
    services.sort_unstable();
    services.dedup();
    services
}

/// Returns every cataloged Prowler AWS check mapped to the given Open Compliance catalog rule ID.
pub fn checks_for_catalog_rule(rule_id: &str) -> Vec<&'static ProwlerCatalogEntry> {
    PROWLER_AWS_CATALOG
        .iter()
        .filter(|item| item.catalog_rule_id == Some(rule_id))
        .collect()
}

/// Historical pre-IAN-549 AWS catalog rule mappings for the four checks unmapped in F-22,
/// retained strictly for offline replay of pre-existing `open-compliance.prowler-finding.v1`
/// receipts.
pub fn legacy_f22_catalog_rule(prowler_check_id: &str) -> Option<(&'static str, &'static str)> {
    match prowler_check_id {
        "s3_account_level_public_access_blocks" => Some((
            "aws-s3-account-public-access-block",
            "aws-s3-account-public-access-block@1",
        )),
        "s3_bucket_object_lock" => Some((
            "aws-s3-object-lock-compliance",
            "aws-s3-object-lock-compliance@1",
        )),
        "cloudtrail_multi_region_enabled" => {
            Some(("aws-cloudtrail-all-regions", "aws-cloudtrail-all-regions@1"))
        }
        "backup_vaults_lock_enabled" => Some((
            "aws-backup-vault-lock-immutability",
            "aws-backup-vault-lock-immutability@1",
        )),
        _ => None,
    }
}

/// The AWS catalog rule a check was mapped to up to 0.3.1, retained strictly for offline replay of
/// the receipts recorded under it.
pub fn formerly_mapped_catalog_rule(
    prowler_check_id: &str,
) -> Option<(&'static str, &'static str)> {
    (prowler_check_id == "iam_root_hardware_mfa_enabled")
        .then_some(("aws-root-mfa", "aws-root-mfa@1"))
}

/// The three compliance frameworks extracted from Prowler's `unmapped.compliance` tags
/// as operator-confirmable suggestions.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FrameworkTagKind {
    Soc2,
    Iso27001,
    Gdpr,
}

impl FrameworkTagKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soc2 => "soc2",
            Self::Iso27001 => "iso27001",
            Self::Gdpr => "gdpr",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "soc2" => Some(Self::Soc2),
            "iso27001" => Some(Self::Iso27001),
            "gdpr" => Some(Self::Gdpr),
            _ => None,
        }
    }

    /// Shipped framework pack `(framework, edition)` targeted by suggestions of this kind.
    pub fn shipped_pack(self) -> (&'static str, &'static str) {
        match self {
            Self::Soc2 => ("aicpa-soc2-security", "2017"),
            Self::Iso27001 => ("iso-iec-27001", "2022"),
            Self::Gdpr => ("eu-gdpr", "2016-679"),
        }
    }
}

/// One normalized Prowler compliance tag suggestion validated against shipped packs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalizedFrameworkTag {
    pub framework: FrameworkTagKind,
    pub source_framework_key: String,
    pub source_requirement_code: String,
    pub suggested_pack_framework: &'static str,
    pub suggested_pack_edition: &'static str,
    pub suggested_requirement_identifier: String,
}

/// Classifies a Prowler `unmapped.compliance` key into SOC 2, ISO 27001, or GDPR.
/// Returns `None` for every other compliance framework (CIS, HIPAA, MITRE, etc.)
/// or for keys containing control or bidirectional characters.
pub fn classify_framework_key(key: &str) -> Option<FrameworkTagKind> {
    if parser::contains_control_or_bidi(key) {
        return None;
    }
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "soc2" || lower.starts_with("soc2-") || lower.starts_with("soc2_") {
        Some(FrameworkTagKind::Soc2)
    } else if lower == "iso27001"
        || lower.starts_with("iso27001-")
        || lower.starts_with("iso27001_")
    {
        Some(FrameworkTagKind::Iso27001)
    } else if lower == "gdpr" || lower.starts_with("gdpr-") || lower.starts_with("gdpr_") {
        Some(FrameworkTagKind::Gdpr)
    } else {
        None
    }
}

/// Normalizes one `(source_framework_key, source_requirement_code)` pair from Prowler's
/// `unmapped.compliance` object. Returns `Some` only when `source_framework_key` is SOC 2,
/// ISO 27001, or GDPR and `source_requirement_code` matches a mappable requirement in that
/// framework's shipped pack; returns `None` for every other pair or when control or
/// bidirectional characters are present.
pub fn normalize_framework_tag(
    source_framework_key: &str,
    source_requirement_code: &str,
) -> Option<NormalizedFrameworkTag> {
    if parser::contains_control_or_bidi(source_framework_key)
        || parser::contains_control_or_bidi(source_requirement_code)
    {
        return None;
    }
    let framework = classify_framework_key(source_framework_key)?;
    let key = source_framework_key.trim();
    let code = source_requirement_code.trim();
    if code.is_empty() || code.chars().count() > 128 {
        return None;
    }

    let (pack_framework, pack_edition) = framework.shipped_pack();
    let suggested_requirement_identifier = match_shipped_requirement(framework, key, code)?;

    Some(NormalizedFrameworkTag {
        framework,
        source_framework_key: key.to_owned(),
        source_requirement_code: code.to_owned(),
        suggested_pack_framework: pack_framework,
        suggested_pack_edition: pack_edition,
        suggested_requirement_identifier,
    })
}

pub(crate) fn mappable_set(framework: FrameworkTagKind) -> &'static HashSet<&'static str> {
    static SOC2: OnceLock<HashSet<&'static str>> = OnceLock::new();
    static ISO27001: OnceLock<HashSet<&'static str>> = OnceLock::new();
    static GDPR: OnceLock<HashSet<&'static str>> = OnceLock::new();

    let cell = match framework {
        FrameworkTagKind::Soc2 => &SOC2,
        FrameworkTagKind::Iso27001 => &ISO27001,
        FrameworkTagKind::Gdpr => &GDPR,
    };
    cell.get_or_init(|| {
        let (pack_framework, pack_edition) = framework.shipped_pack();
        let Some(pack) = pack_catalogue::all()
            .iter()
            .find(|pack| pack.framework() == pack_framework && pack.edition() == pack_edition)
        else {
            return HashSet::new();
        };
        pack.mappable()
    })
}

fn match_shipped_requirement(
    framework: FrameworkTagKind,
    source_framework_key: &str,
    code: &str,
) -> Option<String> {
    let mappable = mappable_set(framework);
    let upper = code.trim().to_ascii_uppercase();

    match framework {
        FrameworkTagKind::Soc2 => {
            if mappable.contains(upper.as_str()) {
                return Some(upper);
            }
            let rest = upper.strip_prefix("CC")?;
            let rest = rest.trim_start_matches(['_', '.', '-', ' ']);
            let parts: Vec<&str> = rest
                .split(['_', '.', '-', ' '])
                .filter(|part| !part.is_empty())
                .collect();
            if parts.len() == 2
                && parts
                    .iter()
                    .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
            {
                let candidate = format!("CC{}.{}", parts[0], parts[1]);
                if mappable.contains(candidate.as_str()) {
                    return Some(candidate);
                }
            }
            None
        }
        FrameworkTagKind::Iso27001 => {
            // ISO/IEC 27001:2013 Annex A identifiers do not correspond 1:1 with the 2022 edition;
            // return `None` so unmatched 2013 tags are dropped at parse time.
            if source_framework_key.to_ascii_lowercase().contains("2013") {
                return None;
            }
            if mappable.contains(upper.as_str()) {
                return Some(upper);
            }
            let rest = upper
                .strip_prefix("A.")
                .or_else(|| upper.strip_prefix("A_"))
                .or_else(|| upper.strip_prefix("A-"))
                .or_else(|| upper.strip_prefix("A "))?;
            let parts: Vec<&str> = rest
                .split(['.', '_', '-', ' '])
                .filter(|part| !part.is_empty())
                .collect();
            if parts.len() == 2
                && parts
                    .iter()
                    .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
            {
                let candidate = format!("A.{}.{}", parts[0], parts[1]);
                if mappable.contains(candidate.as_str()) {
                    return Some(candidate);
                }
            }
            None
        }
        FrameworkTagKind::Gdpr => {
            if mappable.contains(upper.as_str()) {
                return Some(upper);
            }
            let rest = upper
                .strip_prefix("ARTICLE")
                .or_else(|| upper.strip_prefix("ART"))?;
            let rest = rest.trim_start_matches(['_', '-', ' ', '.']);
            let parts: Vec<&str> = rest
                .split(['_', '-', ' ', '.', '(', ')'])
                .filter(|part| !part.is_empty())
                .collect();
            let article_num = *parts.first()?;
            if !article_num.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let valid_subparts = parts[1..].iter().all(|part| {
                part.bytes().all(|byte| byte.is_ascii_digit())
                    || (part.len() == 1 && part.bytes().all(|byte| byte.is_ascii_uppercase()))
            });
            if !valid_subparts {
                return None;
            }
            let candidate = format!("ART-{article_num}");
            if mappable.contains(candidate.as_str()) {
                return Some(candidate);
            }
            None
        }
    }
}
