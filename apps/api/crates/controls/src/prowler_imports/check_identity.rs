//! Pure deterministic IAN-82 check-result and `check_id` builder for imported Prowler findings.
//!
//! Both scan persistence (`store`) and offline verification (`offline`) call this single builder
//! so the canonical check document and SHA-256 `check_id` (`prowler-<64-hex>`) match exactly.

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::sha256_hex;

use super::{
    catalog,
    parser::{
        ParsedFinding, ParsedReport, ReportedVerdict, legacy_suppression_note_for,
        suppression_note_for,
    },
};
use crate::{
    connector_contract::{
        Coverage, Observation, Provider, Target,
        imported::{
            ImportedCheckResult, ImportedCollection, ImportedCollectionRun, ImportedRuleIdentity,
        },
    },
    test_catalog,
};

/// Prefix for every Prowler-imported IAN-82 check identifier (`prowler-<64-hex>`).
pub(crate) const PROWLER_CHECK_PREFIX: &str = "prowler";

/// Maximum Unicode character length for unmapped `prowler.<check_id>` rule IDs so
/// `rule_version = "{rule_id}@1"` never exceeds the 128-character schema limit.
pub(crate) const MAX_UNMAPPED_RULE_ID_CHARS: usize = 126;

/// Maximum Unicode character length for `connector_check_records.target_id`.
pub(crate) const MAX_TARGET_ID_CHARS: usize = 256;

/// Maximum Unicode character length for `connector_check_records.target_name`.
pub(crate) const MAX_TARGET_NAME_CHARS: usize = 256;

const RULE_ID_HASH_HEX_LEN: usize = 16;
const TARGET_ID_HASH_HEX_LEN: usize = 32;

/// Pure inputs needed to construct one deterministic Prowler [`ImportedCheckResult`].
#[derive(Clone, Debug)]
pub struct FindingIdentityInput<'a> {
    pub scanner_version: &'a str,
    /// Content digest in `"sha256:<64-lowercase-hex>"` form.
    pub source_digest: &'a str,
    pub account_id: &'a str,
    pub finding_index: usize,
    pub finding_uid: &'a str,
    pub prowler_check_id: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub resource_id: &'a str,
    pub check_title: &'a str,
    pub observed_at: DateTime<Utc>,
    pub raw_status_code: &'a str,
    pub scanner_suppressed: bool,
    pub suppression_note: Option<&'a str>,
    pub reported_verdict: ReportedVerdict,
}

/// Resolves `(rule_id, rule_version)` for a Prowler check.
///
/// Mapped checks use their exact shipped AWS catalog rule ID and version; unmapped or custom
/// checks use `prowler.<prowler_check_id>` bounded strictly to `<= 126` characters so
/// `{rule_id}@1` is always `<= 128` characters.
pub(crate) fn bounded_rule_identity(prowler_check_id: &str) -> (String, String) {
    if let Some(entry) = catalog::find_check(prowler_check_id)
        && let (Some(rule_id), Some(rule_version)) =
            (entry.catalog_rule_id, entry.catalog_rule_version)
    {
        return (rule_id.to_owned(), rule_version.to_owned());
    }
    let raw = format!("prowler.{prowler_check_id}");
    let rule_id = bound_with_sha256(&raw, MAX_UNMAPPED_RULE_ID_CHARS, RULE_ID_HASH_HEX_LEN);
    let rule_version = format!("{rule_id}@1");
    (rule_id, rule_version)
}

/// Computes the stable, bounded IAN-82 target identifier (`<= 256` characters) for a Prowler
/// check and resource. Remains stable across scans so approved IAN-101 exceptions automatically
/// cover recurring failures, while staying disjoint from native AWS connector targets.
pub(crate) fn bounded_target_id(
    account_id: &str,
    region: &str,
    prowler_check_id: &str,
    resource_id: &str,
) -> String {
    let raw = format!("prowler:{account_id}:{region}:{prowler_check_id}:{resource_id}");
    bound_with_sha256(&raw, MAX_TARGET_ID_CHARS, TARGET_ID_HASH_HEX_LEN)
}

/// Computes the bounded display name (`<= 256` characters) for a Prowler finding target.
pub(crate) fn bounded_target_name(
    account_id: &str,
    region: &str,
    service: &str,
    resource_id: &str,
) -> String {
    let raw = format!("{account_id} · {region} · {service} · {resource_id}");
    bound_display_text(&raw, MAX_TARGET_NAME_CHARS)
}

/// Builds the deterministic [`ImportedCheckResult`] for one Prowler finding, under `legacy_rule`
/// when the finding was recorded while its check was mapped to that rule.
fn build_check_result_with_rule_override(
    input: &FindingIdentityInput<'_>,
    legacy_rule: Option<(&'static str, &'static str)>,
) -> ImportedCheckResult {
    let (rule_id, rule_version, title, statement) = if let Some((legacy_id, legacy_version)) =
        legacy_rule
    {
        let (title, statement) =
            match test_catalog::replayable_rules().find(|rule| rule.version == legacy_version) {
                Some(rule) => (rule.title.to_owned(), rule.statement.to_owned()),
                None => (
                    bound_display_text(input.check_title, MAX_TARGET_NAME_CHARS),
                    format!(
                        "Prowler AWS check {} imported from a Prowler JSON-OCSF report.",
                        input.prowler_check_id
                    ),
                ),
            };
        (
            legacy_id.to_owned(),
            legacy_version.to_owned(),
            title,
            statement,
        )
    } else {
        let (rule_id, rule_version) = bounded_rule_identity(input.prowler_check_id);
        let (title, statement) = match catalog::find_check(input.prowler_check_id)
            .and_then(|entry| entry.catalog_rule_id)
            .and_then(|rule_id| test_catalog::find(test_catalog::SHIPPED, rule_id))
        {
            Some(catalog_rule) => (
                catalog_rule.rule.title.to_owned(),
                catalog_rule.rule.statement.to_owned(),
            ),
            None => (
                bound_display_text(input.check_title, MAX_TARGET_NAME_CHARS),
                format!(
                    "Prowler AWS check {} imported from a Prowler JSON-OCSF report.",
                    input.prowler_check_id
                ),
            ),
        };
        (rule_id, rule_version, title, statement)
    };

    let rule = ImportedRuleIdentity {
        id: rule_id,
        version: rule_version,
        provider: Provider::Aws,
        permissions: Vec::new(),
        check_prefix: PROWLER_CHECK_PREFIX.to_owned(),
        title,
        statement,
    };
    let target = Target {
        id: bounded_target_id(
            input.account_id,
            input.region,
            input.prowler_check_id,
            input.resource_id,
        ),
        name: bounded_target_name(
            input.account_id,
            input.region,
            input.service,
            input.resource_id,
        ),
    };
    let run = ImportedCollectionRun {
        requested_scope: vec![
            format!("account:{}", input.account_id),
            format!("region:{}", input.region),
            format!("service:{}", input.service),
            format!("check:{}", input.prowler_check_id),
        ],
        window_from: None,
        as_of: input.observed_at,
        collector_version: format!("prowler/{}", input.scanner_version),
        started_at: input.observed_at,
        finished_at: input.observed_at,
    };
    let collection = ImportedCollection {
        rule,
        target,
        run,
        coverage: Coverage::complete(),
    };

    let mut observations = vec![Observation {
        key: "finding".to_owned(),
        label: "Prowler finding".to_owned(),
        detail: format!(
            "Finding #{} ({}): check {} on {} ({}, {}) reported {}",
            input.finding_index,
            input.finding_uid,
            input.prowler_check_id,
            input.resource_id,
            input.region,
            input.service,
            input.raw_status_code,
        ),
        source: format!(
            "Prowler {} JSON-OCSF ({})",
            input.scanner_version, input.source_digest
        ),
        observed_at: input.observed_at,
    }];
    if input.scanner_suppressed {
        let note = input.suppression_note.map_or_else(
            || suppression_note_for(input.raw_status_code),
            str::to_owned,
        );
        observations.push(Observation {
            key: "scanner-suppression".to_owned(),
            label: "Scanner suppression (muted)".to_owned(),
            detail: note,
            source: format!("Prowler {} mutelist", input.scanner_version),
            observed_at: input.observed_at,
        });
    }

    let description = if input.scanner_suppressed {
        format!(
            "{} (muted in Prowler scan; raw status_code: {})",
            input.check_title, input.raw_status_code
        )
    } else {
        input.check_title.to_owned()
    };

    ImportedCheckResult::new(
        collection,
        input.reported_verdict.to_outcome(),
        observations,
        description,
    )
}

/// Convenience wrapper building an [`ImportedCheckResult`] directly from a [`ParsedReport`]
/// and one of its [`ParsedFinding`] entries.
pub(crate) fn build_check_result_for_parsed(
    report: &ParsedReport,
    finding: &ParsedFinding,
) -> ImportedCheckResult {
    build_parsed_with_rule_override(report, finding, None)
}

fn build_parsed_with_rule_override(
    report: &ParsedReport,
    finding: &ParsedFinding,
    rule_override: Option<(&'static str, &'static str)>,
) -> ImportedCheckResult {
    let source_digest = report.source_digest();
    let input = FindingIdentityInput {
        scanner_version: report.scanner_version,
        source_digest: &source_digest,
        account_id: &report.account_id,
        finding_index: finding.finding_index,
        finding_uid: &finding.finding_uid,
        prowler_check_id: &finding.prowler_check_id,
        region: &finding.region,
        service: &finding.service,
        resource_id: &finding.resource_id,
        check_title: &finding.check_title,
        observed_at: finding.observed_at,
        raw_status_code: &finding.raw_status_code,
        scanner_suppressed: finding.scanner_suppressed,
        suppression_note: finding.suppression_note.as_deref(),
        reported_verdict: finding.reported_verdict,
    };
    build_check_result_with_rule_override(&input, rule_override)
}

/// Convenience wrapper computing the deterministic `check_id` directly from a [`ParsedReport`]
/// and one of its [`ParsedFinding`] entries.
pub fn check_id_for_parsed(
    report: &ParsedReport,
    finding: &ParsedFinding,
) -> Result<String, serde_json::Error> {
    build_check_result_for_parsed(report, finding).check_id()
}

/// Every earlier `(reported_verdict, check_id)` a receipt of `finding` may carry: the one recorded
/// while its check was mapped to another catalog rule, and the one before the verdicts of muted findings changed.
pub(crate) fn legacy_identities_for_parsed(
    report: &ParsedReport,
    finding: &ParsedFinding,
) -> Result<Vec<(ReportedVerdict, String)>, serde_json::Error> {
    let mut identities = Vec::new();
    if let Some(rule) = catalog::formerly_mapped_catalog_rule(&finding.prowler_check_id) {
        let result = build_parsed_with_rule_override(report, finding, Some(rule));
        identities.push((finding.reported_verdict, result.check_id()?));
    }
    identities.extend(legacy_pre_ian549_identity_for_parsed(report, finding)?);
    Ok(identities)
}

/// Computes the pre-IAN-549 `(reported_verdict, check_id)` for `finding` when pre-IAN-549
/// semantics differ from current semantics (either one of the four F-22 checks that previously
/// mapped to stricter AWS catalog rules, or a scanner-suppressed `PASS`/`MANUAL` finding that
/// previously persisted `reported_verdict = fail` with the legacy suppression note).
fn legacy_pre_ian549_identity_for_parsed(
    report: &ParsedReport,
    finding: &ParsedFinding,
) -> Result<Option<(ReportedVerdict, String)>, serde_json::Error> {
    let legacy_f22 = catalog::legacy_f22_catalog_rule(&finding.prowler_check_id);
    let legacy_muted =
        finding.scanner_suppressed && matches!(finding.raw_status_code.as_str(), "PASS" | "MANUAL");
    if legacy_f22.is_none() && !legacy_muted {
        return Ok(None);
    }

    let legacy_verdict = if finding.scanner_suppressed {
        ReportedVerdict::Fail
    } else {
        finding.reported_verdict
    };
    let legacy_note = finding
        .scanner_suppressed
        .then(|| legacy_suppression_note_for(&finding.raw_status_code));
    let source_digest = report.source_digest();
    let input = FindingIdentityInput {
        scanner_version: report.scanner_version,
        source_digest: &source_digest,
        account_id: &report.account_id,
        finding_index: finding.finding_index,
        finding_uid: &finding.finding_uid,
        prowler_check_id: &finding.prowler_check_id,
        region: &finding.region,
        service: &finding.service,
        resource_id: &finding.resource_id,
        check_title: &finding.check_title,
        observed_at: finding.observed_at,
        raw_status_code: &finding.raw_status_code,
        scanner_suppressed: finding.scanner_suppressed,
        suppression_note: legacy_note.as_deref(),
        reported_verdict: legacy_verdict,
    };
    let legacy_rule =
        legacy_f22.or_else(|| catalog::formerly_mapped_catalog_rule(&finding.prowler_check_id));
    let check_id = build_check_result_with_rule_override(&input, legacy_rule).check_id()?;
    Ok(Some((legacy_verdict, check_id)))
}

fn bound_with_sha256(raw: &str, max_chars: usize, hash_hex_len: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    let digest = sha256_hex(raw.as_bytes());
    let suffix = &digest[..hash_hex_len];
    let prefix_len = max_chars - hash_hex_len - 1;
    let prefix: String = raw.chars().take(prefix_len).collect();
    format!("{prefix}-{suffix}")
}

fn bound_display_text(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    let mut bounded: String = raw.chars().take(max_chars - 1).collect();
    bounded.push('…');
    bounded
}
