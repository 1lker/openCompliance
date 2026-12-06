//! The requirements each shipped test supports directly, reviewed per framework pack from the
//! connector research: a requirement is listed only where a pass or fail of the test is itself
//! evidence of what the requirement asks, and each test carries a note saying what its check
//! evidences. Only these count as a requirement having an automated test: a test never supports
//! a requirement because a control it checks maps to that requirement.

use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

use axum::http::StatusCode;
use serde::Deserialize;

use crate::{
    ApiFailure, api_error,
    control_register::starter_controls::library::EntryMapping,
    framework_packs::{catalogue, format::ValidPack},
};

use super::{CatalogRule, find};

/// The mapping file shipped with this build.
pub(crate) const SHIPPED_FILE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-catalog/requirements.json"
));
const FORMAT_VERSION: u32 = 1;

/// Where the research names a test's requirements: the research file and the test in it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Source {
    file: String,
    test: String,
}

/// The requirements one shipped test supports, per pack edition.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleMapping {
    /// The rule identifier without its version: every version, older results included,
    /// supports the same requirements.
    rule: String,
    source: Source,
    /// One sentence saying what the test's check evidences, the reason each listed requirement
    /// is kept.
    review: String,
    /// May be empty: a test whose check evidences no requirement of a shipped pack supports none.
    mappings: Vec<EntryMapping>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MappingFile {
    format_version: u32,
    version: i32,
    note: String,
    rules: Vec<RuleMapping>,
}

/// A requirement of a shipped pack a test supports, with the names the screens show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Supported {
    pub framework: &'static str,
    /// The shipped framework's display name, such as ISO/IEC 27001.
    pub framework_name: &'static str,
    pub edition: &'static str,
    pub identifier: &'static str,
    pub title: &'static str,
}

/// Every shipped test's direct requirements, checked against the shipped packs and indexed by
/// rule.
#[derive(Clone, Debug, Default)]
pub struct DirectMappings {
    by_rule: HashMap<String, Vec<Supported>>,
}

impl DirectMappings {
    /// The requirements the rule supports directly, in shipped pack order and, within a pack, in
    /// the pack's own order. A rule the file does not list supports none.
    pub fn of(&self, rule_id: &str) -> &[Supported] {
        self.by_rule.get(rule_id).map_or(&[], Vec::as_slice)
    }

    /// Whether the rule supports the requirement of the pack edition directly.
    pub fn supports(
        &self,
        rule_id: &str,
        framework: &str,
        edition: &str,
        identifier: &str,
    ) -> bool {
        self.of(rule_id).iter().any(|supported| {
            supported.framework == framework
                && supported.edition == edition
                && supported.identifier == identifier
        })
    }
}

/// Reads the mapping file as written, before any check of what it says.
fn deserialize(content: &str) -> Result<MappingFile, Vec<String>> {
    serde_json::from_str(content)
        .map_err(|error| vec![format!("test requirement mappings are malformed: {error}")])
}

/// Checks every mapping against the catalog and the packs and indexes it: each rule is a catalog
/// rule listed once with its research source and review note, and each code is a requirement
/// users can map controls to (not a section) of a shipped pack, listed once. Each rule's
/// requirements are put in pack order, whatever order the file lists them in.
fn resolve(
    file: &MappingFile,
    rules: &[CatalogRule],
    packs: &'static [ValidPack],
) -> Result<DirectMappings, Vec<String>> {
    let mut problems = Vec::new();
    if file.format_version != FORMAT_VERSION {
        problems.push("test requirement mappings: unsupported format version".to_owned());
    }
    if file.version < 1 {
        problems.push("test requirement mappings: version must be positive".to_owned());
    }
    let mut by_rule = HashMap::new();
    for entry in &file.rules {
        let rule = entry.rule.as_str();
        if find(rules, rule).is_none() {
            problems.push(format!(
                "{rule} has test requirement mappings but the test catalog does not describe it"
            ));
        }
        if entry.source.file.trim().is_empty() || entry.source.test.trim().is_empty() {
            problems.push(format!("{rule}: the research source is missing"));
        }
        if entry.review.trim().is_empty() {
            problems.push(format!(
                "{rule}: the review note saying what the check evidences is missing"
            ));
        }
        let mut supported = Vec::new();
        let mut packs_seen = HashSet::new();
        for mapping in &entry.mappings {
            let (framework, edition) = (mapping.framework.as_str(), mapping.edition.as_str());
            if !packs_seen.insert((framework, edition)) || mapping.requirements.is_empty() {
                problems.push(format!(
                    "{rule}: repeated or empty mapping for {framework}/{edition}"
                ));
            }
            let Some((pack_position, pack)) = packs
                .iter()
                .enumerate()
                .find(|(_, pack)| pack.file.framework == framework && pack.file.edition == edition)
            else {
                problems.push(format!(
                    "{rule} is mapped to {framework}/{edition}, which is not a shipped pack"
                ));
                continue;
            };
            let mappable = pack.mappable();
            for code in &mapping.requirements {
                let requirement = pack
                    .file
                    .requirements
                    .iter()
                    .enumerate()
                    .find(|(_, requirement)| requirement.identifier == *code)
                    .filter(|(_, requirement)| mappable.contains(requirement.identifier.as_str()));
                match requirement {
                    Some((position, requirement)) => {
                        let item = Supported {
                            framework: pack.file.framework.as_str(),
                            framework_name: pack.file.name.as_str(),
                            edition: pack.file.edition.as_str(),
                            identifier: requirement.identifier.as_str(),
                            title: requirement.title.as_str(),
                        };
                        if supported.iter().any(|(_, listed)| *listed == item) {
                            problems.push(format!(
                                "{rule}: {framework}/{edition} {code} is listed twice"
                            ));
                        } else {
                            supported.push(((pack_position, position), item));
                        }
                    }
                    None => problems.push(format!(
                        "{rule} is mapped to {framework}/{edition} {code}, which is not a mappable requirement of that pack"
                    )),
                }
            }
        }
        supported.sort_by_key(|(order, _)| *order);
        let supported = supported.into_iter().map(|(_, item)| item).collect();
        if by_rule.insert(entry.rule.clone(), supported).is_some() {
            problems.push(format!("{rule} has test requirement mappings twice"));
        }
    }
    if problems.is_empty() {
        Ok(DirectMappings { by_rule })
    } else {
        Err(problems)
    }
}

/// Reads and checks a mapping file against the catalog and the shipped packs.
pub(crate) fn parse(content: &str, rules: &[CatalogRule]) -> Result<DirectMappings, Vec<String>> {
    resolve(&deserialize(content)?, rules, catalogue::all())
}

/// What the router's tests need to build mappings of their own.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::{CatalogRule, DirectMappings};

    /// The mapping file shipped with this build.
    pub const SHIPPED_FILE: &str = super::SHIPPED_FILE;

    /// Reads and checks a mapping file against `rules` and the shipped packs.
    pub fn parse(content: &str, rules: &[CatalogRule]) -> Result<DirectMappings, Vec<String>> {
        super::parse(content, rules)
    }
}

fn loaded() -> &'static Result<DirectMappings, Vec<String>> {
    static DIRECT: OnceLock<Result<DirectMappings, Vec<String>>> = OnceLock::new();
    DIRECT.get_or_init(|| parse(SHIPPED_FILE, super::SHIPPED))
}

/// The shipped direct mappings. The server refuses to start when they are invalid, so this only
/// fails in a process that skipped the startup check.
pub fn shipped() -> Result<&'static DirectMappings, ApiFailure> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped test requirement mappings failed validation");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable")
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::*;
    use crate::{
        control_register::starter_controls::library,
        test_catalog::{LibraryRule, SHIPPED},
    };

    fn mappings() -> &'static DirectMappings {
        loaded().as_ref().unwrap()
    }

    fn file_with(edit: impl FnOnce(&mut Value)) -> String {
        let mut file: Value = serde_json::from_str(SHIPPED_FILE).unwrap();
        edit(&mut file);
        file.to_string()
    }

    fn refused(content: &str) -> String {
        parse(content, SHIPPED).unwrap_err().join("; ")
    }

    /// The position of `rule` in the shipped file.
    fn position(file: &Value, rule: &str) -> usize {
        file["rules"]
            .as_array()
            .unwrap()
            .iter()
            .position(|entry| entry["rule"] == rule)
            .unwrap()
    }

    /// The codes a rule's starter entries map to: what the rule used to support by inheritance.
    fn inherited(rule: &CatalogRule) -> BTreeSet<(String, String)> {
        let library = library::require_valid().unwrap();
        rule.starter_entries(library)
            .flat_map(|entry| &entry.mappings)
            .flat_map(|mapping| {
                mapping
                    .requirements
                    .iter()
                    .map(|code| (mapping.framework.clone(), code.clone()))
            })
            .collect()
    }

    fn listed(direct: &DirectMappings, rule: &str) -> Vec<(String, String)> {
        direct
            .of(rule)
            .iter()
            .map(|supported| {
                (
                    supported.framework.to_owned(),
                    supported.identifier.to_owned(),
                )
            })
            .collect()
    }

    fn direct_codes(rule: &str) -> BTreeSet<(String, String)> {
        listed(mappings(), rule).into_iter().collect()
    }

    fn codes(pairs: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        pairs
            .iter()
            .map(|(framework, code)| ((*framework).to_owned(), (*code).to_owned()))
            .collect()
    }

    #[test]
    fn every_shipped_test_has_its_reviewed_mapping_and_it_matches_the_packs() {
        let direct = mappings();
        let file = deserialize(SHIPPED_FILE).unwrap();
        for rule in SHIPPED {
            let entry = file
                .rules
                .iter()
                .find(|entry| entry.rule == rule.rule.id)
                .unwrap_or_else(|| panic!("{} has no reviewed mapping", rule.rule.id));
            assert!(!entry.source.test.is_empty() && entry.source.file.starts_with("tests-"));
            assert!(!entry.review.trim().is_empty(), "{}", rule.rule.id);
            let written: Vec<(&str, &str)> = entry
                .mappings
                .iter()
                .flat_map(|mapping| {
                    mapping
                        .requirements
                        .iter()
                        .map(|code| (mapping.framework.as_str(), code.as_str()))
                })
                .collect();
            let listed: Vec<(&str, &str)> = direct
                .of(rule.rule.id)
                .iter()
                .map(|supported| (supported.framework, supported.identifier))
                .collect();
            assert_eq!(listed, written, "{}", rule.rule.id);
            assert!(direct.of(rule.rule.id).iter().all(
                |supported| !supported.title.is_empty() && !supported.framework_name.is_empty()
            ));
        }
        assert_eq!(file.rules.len(), SHIPPED.len());
    }

    #[test]
    fn a_test_does_not_support_what_its_starter_controls_map_to() {
        // The starter entries that name the code scanning test map ISO/IEC 27001 A.8.8; the test
        // only shows that code is security-tested, so it supports A.8.29 and not A.8.8.
        let rule = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "github.code-scanning-enabled")
            .unwrap();
        let a_8_8 = ("iso-iec-27001".to_owned(), "A.8.8".to_owned());
        assert!(inherited(rule).contains(&a_8_8));
        assert!(!direct_codes(rule.rule.id).contains(&a_8_8));
        assert_eq!(
            direct_codes(rule.rule.id),
            codes(&[
                ("aicpa-soc2-security", "CC8.1"),
                ("iso-iec-27001", "A.8.29"),
                ("tr-big-rehberi", "3.2.6.7")
            ])
        );

        // An email domain test supports what its DNS check evidences, whatever the
        // configuration management control it evidences maps to.
        assert_eq!(
            direct_codes("email-domain-spf-record-published"),
            codes(&[
                ("aicpa-soc2-security", "CC6.7"),
                ("iso-iec-27001", "A.5.14"),
                ("tr-big-rehberi", "3.1.4.8")
            ])
        );
    }

    #[test]
    fn no_test_supports_a_requirement_its_check_does_not_read() {
        // Codes the research copied from starter controls that also cover other things: software
        // installation, clock synchronisation, web filtering, data masking, test data, privileged
        // utility programs, operating procedures and incident planning. No check reads the access
        // control rules themselves either, only one restriction they produce.
        let never = codes(&[
            ("aicpa-soc2-security", "CC6.8"),
            ("aicpa-soc2-security", "CC5.2"),
            ("iso-iec-27001", "A.8.19"),
            ("iso-iec-27001", "A.8.17"),
            ("iso-iec-27001", "A.8.23"),
            ("iso-iec-27001", "A.8.11"),
            ("iso-iec-27001", "A.8.33"),
            ("iso-iec-27001", "A.8.18"),
            ("iso-iec-27001", "A.5.37"),
            ("iso-iec-27001", "A.5.24"),
            ("iso-iec-27001", "A.5.26"),
            ("iso-iec-27001", "A.6.8"),
            ("iso-iec-27001", "A.5.15"),
        ]);
        for rule in SHIPPED {
            let leaked: Vec<_> = direct_codes(rule.rule.id)
                .intersection(&never)
                .cloned()
                .collect();
            assert!(leaked.is_empty(), "{}: {leaked:?}", rule.rule.id);
        }
        // A check that evidences no requirement of a shipped pack supports none. Where Defender
        // for Cloud emails its alerts is not monitoring: that is whether its plans run.
        assert!(mappings().of("azure-defender-security-contact").is_empty());
        assert!(
            mappings()
                .of("azure-defender-alert-notifications")
                .is_empty()
        );
        // Checks next to a measure of the guide that do not read it: GuardDuty and the Defender
        // plans detect threats but are no log analysis tool (3.1.8.7), a block volume snapshot, a
        // machine image or a message queue is not a database or data store (3.2.7.3), and a
        // network named "default" says nothing of what it exposes to the internet (3.1.6.8).
        for (rule, code) in [
            ("aws-guardduty-enabled", "3.1.8.7"),
            ("azure-defender-plans-enabled", "3.1.8.7"),
            ("aws-ec2-ebs-snapshots-not-public", "3.2.7.3"),
            ("aws-ec2-no-public-amis", "3.2.7.3"),
            ("aws-sqs-queue-policy-not-public", "3.2.7.3"),
            ("google-cloud.no-default-network", "3.1.6.8"),
        ] {
            let guide = ("tr-big-rehberi".to_owned(), code.to_owned());
            assert!(!direct_codes(rule).contains(&guide), "{rule}: {code}");
        }
        // The same network reads no firewall rule either, which CC6.6 and A.8.20 are about and
        // other checks read. It supports neither, and so no requirement at all.
        for (framework, code) in [
            ("aicpa-soc2-security", "CC6.6"),
            ("iso-iec-27001", "A.8.20"),
        ] {
            let pair = (framework.to_owned(), code.to_owned());
            assert!(
                !direct_codes("google-cloud.no-default-network").contains(&pair),
                "google-cloud.no-default-network: {framework} {code}"
            );
        }
        assert!(mappings().of("google-cloud.no-default-network").is_empty());
    }

    #[test]
    fn a_secret_left_open_in_a_repository_supports_the_guide_measure_against_credentials_in_code() {
        // The guide's 3.2.1.7 keeps credentials out of source code and its repositories. Secret
        // scanning being on and every alert it raises being closed in time both read that.
        let guide = ("tr-big-rehberi".to_owned(), "3.2.1.7".to_owned());
        for rule in [
            "github.secret-scanning-enabled",
            "github.secret-alerts-resolved",
        ] {
            assert!(direct_codes(rule).contains(&guide), "{rule}");
        }
    }

    #[test]
    fn the_aws_data_store_tests_support_the_guide_measures_their_sister_tests_support() {
        // Encryption at rest of a database, a data warehouse, a key-value store or a search
        // domain is the guide's data at rest on database servers, as for the RDS encryption
        // test; a Redshift endpoint or port open to the internet is its access from the
        // internet and remote database connections, as for the RDS public access test; DAX's
        // TLS endpoint is its encrypted client connections, as for the Cloud SQL TLS test.
        for (rule, code) in [
            ("aws-redshift-encrypted-at-rest", "5.2.1.20"),
            (
                "aws-elasticache-replication-group-encrypted-at-rest",
                "3.2.7.22",
            ),
            ("aws-opensearch-encrypted-at-rest", "5.2.1.20"),
            ("aws-dax-encryption", "5.2.1.21"),
            ("aws-redshift-not-public", "3.2.7.11"),
            ("aws-redshift-port-not-open-to-internet", "5.2.1.5"),
            ("aws-redshiftserverless-not-public", "3.1.6.8"),
        ] {
            let guide = ("tr-big-rehberi".to_owned(), code.to_owned());
            assert!(direct_codes(rule).contains(&guide), "{rule}: {code}");
        }
        // KVKK MADDE-12-1 stands where the research names GDPR ART-32; no shipped test reads
        // what an Essential Eight control asks.
        let kvkk = ("tr-kvkk".to_owned(), "MADDE-12-1".to_owned());
        for rule in [
            "aws-efs-encrypted",
            "aws-elasticache-replication-group-encrypted-at-rest",
            "aws-opensearch-encrypted-at-rest",
            "aws-redshift-encrypted-at-rest",
            "aws-dax-encryption",
            "aws-backup-recovery-points-encrypted",
            "aws-redshift-not-public",
            "aws-redshift-port-not-open-to-internet",
            "aws-redshiftserverless-not-public",
        ] {
            let supported = direct_codes(rule);
            assert!(supported.contains(&kvkk), "{rule}");
            assert!(
                supported
                    .iter()
                    .all(|(framework, _)| framework != "au-essential-eight"),
                "{rule}"
            );
        }
        // Next to a measure they do not read: a network file system is not the disk of a
        // machine (5.1.1.22); recovery points that mix volumes and file systems with databases
        // are not database backups (5.2.1.11), and encryption alone does not keep a backup
        // from being changed or deleted (4.1.5.5, ISM-1811); data at rest in the guide's data
        // leakage domain asks for a second authenticated tool and a log of every view (3.1.7.9).
        for (rule, framework, code) in [
            ("aws-efs-encrypted", "tr-big-rehberi", "5.1.1.22"),
            (
                "aws-backup-recovery-points-encrypted",
                "tr-big-rehberi",
                "5.2.1.11",
            ),
            (
                "aws-backup-recovery-points-encrypted",
                "tr-big-rehberi",
                "4.1.5.5",
            ),
            (
                "aws-backup-recovery-points-encrypted",
                "au-essential-eight",
                "ISM-1811",
            ),
            (
                "aws-redshift-encrypted-at-rest",
                "tr-big-rehberi",
                "3.1.7.9",
            ),
        ] {
            let pair = (framework.to_owned(), code.to_owned());
            assert!(!direct_codes(rule).contains(&pair), "{rule}: {code}");
        }
    }

    #[test]
    fn gdpr_article_32_and_kvkk_article_12_follow_one_rule_across_shipped_tests() {
        const SECURITY_HUB: &str = "aws-securityhub-enabled";
        let art_32 = ("eu-gdpr".to_owned(), "ART-32".to_owned());
        let madde_12_1 = ("tr-kvkk".to_owned(), "MADDE-12-1".to_owned());
        let madde_12_3 = ("tr-kvkk".to_owned(), "MADDE-12-3".to_owned());

        let mut saw_security_hub = false;
        for rule in SHIPPED {
            let id = rule.rule.id;
            let supported = direct_codes(id);
            let has_art_32 = supported.contains(&art_32);
            let has_madde_12_1 = supported.contains(&madde_12_1);

            if id == SECURITY_HUB {
                saw_security_hub = true;
                assert!(has_art_32, "{id} must carry eu-gdpr ART-32");
                assert!(
                    !has_madde_12_1,
                    "{id} is the named exception to tr-kvkk MADDE-12-1"
                );
                assert!(
                    !supported.contains(&madde_12_3),
                    "{id} must not carry tr-kvkk MADDE-12-3"
                );
            } else {
                if has_art_32 {
                    assert!(
                        has_madde_12_1,
                        "{id} carries eu-gdpr ART-32 without tr-kvkk MADDE-12-1"
                    );
                }
                if has_madde_12_1 {
                    assert!(
                        has_art_32,
                        "{id} carries tr-kvkk MADDE-12-1 without eu-gdpr ART-32"
                    );
                }
            }
        }
        assert!(
            saw_security_hub,
            "{SECURITY_HUB} must be present in the shipped catalog"
        );

        let shipped_ids: BTreeSet<&str> = SHIPPED.iter().map(|rule| rule.rule.id).collect();

        // Peer groups included by the rule: managed database public exposure, Lambda public
        // endpoints, all shipped MFA / 2SV checks, and repository credential-leakage checks.
        let required_peers = [
            "aws-rds-not-public",
            "azure-sql-public-network",
            "google-cloud.sql-not-open-to-internet",
            "aws-redshift-not-public",
            "aws-redshift-port-not-open-to-internet",
            "aws-redshiftserverless-not-public",
            "aws-lambda-not-public",
            "aws-lambda-function-url-auth",
            "aws-root-mfa",
            "aws-iam-admin-users-mfa",
            "aws-iam-console-users-mfa",
            "google-workspace.selected-super-admin-2sv",
            "google-workspace.all-users-2sv",
            "google-workspace.2sv-enforced-policy",
            "slack.admins-2fa-or-sso",
            "slack.all-users-2fa-or-sso",
            "github.org-2fa-required",
            "github.members-without-2fa",
            "github.outside-collaborators-without-2fa",
            "microsoft-entra-id-admin-mfa",
            "okta.admin-mfa",
            "github.secret-scanning-enabled",
            "github.secret-alerts-resolved",
        ];
        let mut missing_required = Vec::new();
        for rule in required_peers {
            assert!(
                shipped_ids.contains(rule),
                "{rule} is not in the shipped catalog"
            );
            let supported = direct_codes(rule);
            if !supported.contains(&art_32) || !supported.contains(&madde_12_1) {
                missing_required.push(rule);
            }
        }
        assert!(
            missing_required.is_empty(),
            "peer rules missing ART-32 or MADDE-12-1: {missing_required:?}"
        );

        // Peer groups excluded by the rule: generic network-perimeter firewall and default-VPC
        // checks, and development-time GitHub SAST and Dependabot checks.
        let excluded_peers = [
            "aws-ec2-no-admin-ports-open",
            "aws-ec2-no-high-risk-ports-open",
            "azure-nsg-no-rdp-from-internet",
            "azure-nsg-no-ssh-from-internet",
            "google-cloud.fw-no-public-rdp",
            "google-cloud.fw-no-public-ssh",
            "google-cloud.no-default-network",
            "github.code-scanning-enabled",
            "github.code-scanning-critical-high-within-sla",
            "github.dependabot-alerts-enabled",
            "github.dependabot-critical-within-sla",
            "github.dependabot-high-within-sla",
            "github.dependabot-medium-low-within-sla",
        ];
        let mut unexpected_excluded = Vec::new();
        for rule in excluded_peers {
            assert!(
                shipped_ids.contains(rule),
                "{rule} is not in the shipped catalog"
            );
            let supported = direct_codes(rule);
            if supported.contains(&art_32) || supported.contains(&madde_12_1) {
                unexpected_excluded.push(rule);
            }
        }
        assert!(
            unexpected_excluded.is_empty(),
            "excluded peer rules carrying ART-32 or MADDE-12-1: {unexpected_excluded:?}"
        );
    }

    #[test]
    fn no_test_supports_a_requirement_of_a_pack_the_research_names_for_no_test() {
        // Neither the connector research nor the framework research names a requirement of these
        // packs for any test. Their starter controls name tests, so each pack had tests through
        // them before; a mapping needs research that names the requirement for the test.
        let unnamed = [
            "eu-nis2",
            "eu-dora",
            "eu-ai-act",
            "eu-cra",
            "uk-gdpr",
            "uk-cyber-essentials",
        ];
        for framework in unnamed {
            assert!(
                SHIPPED.iter().any(|rule| inherited(rule)
                    .iter()
                    .any(|(mapped_to, _)| mapped_to == framework)),
                "{framework}: no starter control of a test maps to it"
            );
        }
        for rule in SHIPPED {
            let mapped: Vec<_> = direct_codes(rule.rule.id)
                .into_iter()
                .filter(|(framework, _)| unnamed.contains(&framework.as_str()))
                .collect();
            assert!(mapped.is_empty(), "{}: {mapped:?}", rule.rule.id);
        }
    }

    #[test]
    fn requirements_follow_pack_order_whatever_order_the_file_lists_them_in() {
        let rule = "github.secret-scanning-enabled";
        let shuffled = file_with(|file| {
            let at = position(file, rule);
            let mappings = file["rules"][at]["mappings"].as_array_mut().unwrap();
            mappings.reverse();
            for mapping in mappings {
                mapping["requirements"].as_array_mut().unwrap().reverse();
            }
        });
        let direct = parse(&shuffled, SHIPPED).unwrap();
        let pairs = listed(&direct, rule);
        assert_eq!(
            pairs,
            [
                ("aicpa-soc2-security", "CC6.1"),
                ("iso-iec-27001", "A.5.17"),
                ("iso-iec-27001", "A.8.12"),
                ("eu-gdpr", "ART-32"),
                ("tr-kvkk", "MADDE-12-1"),
                ("tr-big-rehberi", "3.2.1.7"),
            ]
            .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
        );
        assert_eq!(pairs, listed(mappings(), rule));
    }

    #[test]
    fn an_unknown_pack_requirement_section_or_rule_stops_the_start() {
        assert!(parse(SHIPPED_FILE, SHIPPED).is_ok());
        let unknown_code = refused(&file_with(|file| {
            file["rules"][0]["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push("CC99.9".into());
        }));
        assert!(unknown_code.contains("CC99.9"), "{unknown_code}");
        // A section groups requirements: a test cannot support one.
        assert!(
            refused(&file_with(|file| {
                file["rules"][0]["mappings"][0]["requirements"][0] = "A.5".into();
            }))
            .contains("A.5")
        );
        let unknown_pack = refused(&file_with(|file| {
            file["rules"][0]["mappings"][0]["edition"] = "1999".into();
        }));
        assert!(unknown_pack.contains("/1999"), "{unknown_pack}");
        let unknown_rule = refused(&file_with(|file| {
            file["rules"][0]["rule"] = "planned.rule".into();
        }));
        assert!(unknown_rule.contains("planned.rule"), "{unknown_rule}");
        let twice = refused(&file_with(|file| {
            let first = file["rules"][0].clone();
            file["rules"].as_array_mut().unwrap().push(first);
        }));
        assert!(twice.contains("twice"), "{twice}");
        let repeated = refused(&file_with(|file| {
            let code = file["rules"][0]["mappings"][0]["requirements"][0].clone();
            file["rules"][0]["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push(code);
        }));
        assert!(repeated.contains("twice"), "{repeated}");
        // The same pack listed twice for one test, even with other codes.
        let repeated_pack = refused(&file_with(|file| {
            let at = position(file, "aws-access-analyzer-enabled");
            file["rules"][at]["mappings"].as_array_mut().unwrap().push(
                json!({"framework": "iso-iec-27001", "edition": "2022", "requirements": ["A.8.2"]}),
            );
        }));
        assert!(
            repeated_pack.contains("repeated or empty"),
            "{repeated_pack}"
        );
        let empty = refused(&file_with(|file| {
            file["rules"][0]["mappings"][0]["requirements"] = json!([]);
        }));
        assert!(empty.contains("repeated or empty"), "{empty}");
        for (field, value) in [("file", ""), ("test", ""), ("file", "  "), ("test", " \t")] {
            let missing = refused(&file_with(|file| {
                file["rules"][0]["source"][field] = value.into();
            }));
            assert!(
                missing.contains("research source"),
                "{field} {value:?}: {missing}"
            );
        }
        for review in ["", "   "] {
            let unreviewed = refused(&file_with(|file| {
                file["rules"][0]["review"] = review.into();
            }));
            assert!(
                unreviewed.contains("review note"),
                "{review:?}: {unreviewed}"
            );
        }
        assert!(
            refused(&file_with(|file| {
                file["rules"][0].as_object_mut().unwrap().remove("review");
            }))
            .contains("malformed")
        );
        let format = refused(&file_with(|file| file["formatVersion"] = 2.into()));
        assert!(format.contains("unsupported format version"), "{format}");
        let version = refused(&file_with(|file| file["version"] = 0.into()));
        assert!(version.contains("version must be positive"), "{version}");
        assert!(parse("{}", SHIPPED).is_err());
        assert!(
            crate::test_catalog::ensure_direct_valid(
                SHIPPED,
                &file_with(|file| {
                    file["rules"][0]["mappings"][0]["edition"] = "1999".into();
                })
            )
            .is_err()
        );
        assert!(crate::test_catalog::ensure_direct_valid(SHIPPED, SHIPPED_FILE).is_ok());
    }

    #[test]
    fn a_rule_the_file_does_not_list_supports_nothing() {
        let rule = "github.change-approval";
        assert!(!mappings().of(rule).is_empty());
        let without = file_with(|file| {
            let at = position(file, rule);
            file["rules"].as_array_mut().unwrap().remove(at);
        });
        let direct = parse(&without, SHIPPED).unwrap();
        assert!(direct.of(rule).is_empty());
        assert!(!direct.supports(rule, "aicpa-soc2-security", "2017", "CC8.1"));
        assert!(direct.supports(
            "email-domain-spf-record-published",
            "aicpa-soc2-security",
            "2017",
            "CC6.7"
        ));
        assert!(!direct.supports(
            "email-domain-spf-record-published",
            "aicpa-soc2-security",
            "2017",
            "CC6.1"
        ));
    }

    #[test]
    fn the_essential_eight_azure_entra_and_google_workspace_tests_map_directly_without_excluded_codes()
     {
        let expected: &[(&str, &[&str])] = &[
            (
                "azure-defender-vulnerability-sla",
                &[
                    "ISM-1690", "ISM-1693", "ISM-1876", "ISM-1694", "ISM-1695", "ISM-1696",
                    "ISM-1877", "ISM-1902",
                ],
            ),
            (
                "azure-backup-vault-rbac-controls",
                &[
                    "ISM-1705", "ISM-1706", "ISM-1707", "ISM-1812", "ISM-1813", "ISM-1814",
                ],
            ),
            (
                "azure-machine-config-windows-hardening",
                &[
                    "ISM-1490", "ISM-1656", "ISM-1621", "ISM-1622", "ISM-1654", "ISM-1655",
                ],
            ),
            (
                "azure-defender-vulnerability-scanning-coverage",
                &["ISM-1698", "ISM-1700", "ISM-1701", "ISM-1702"],
            ),
            (
                "azure-monitor-dcr-windows-event-logging",
                &["ISM-1660", "ISM-1623", "ISM-1889"],
            ),
            ("azure-vm-os-version-and-eol", &["ISM-1407", "ISM-1501"]),
            ("azure-backup-coverage-and-jobs", &["ISM-1511"]),
            ("azure-backup-restore-jobs", &["ISM-1515"]),
            ("azure-backup-vault-immutability-lock", &["ISM-1708"]),
            ("azure-backup-vault-security-and-resilience", &["ISM-1811"]),
            ("azure-unsupported-online-service-runtimes", &["ISM-1905"]),
            (
                "microsoft-entra-id-backup-role-assignment-controls",
                &[
                    "ISM-1705", "ISM-1706", "ISM-1707", "ISM-1812", "ISM-1813", "ISM-1814",
                ],
            ),
            (
                "microsoft-entra-id-device-os-version-inventory",
                &["ISM-1407", "ISM-1501"],
            ),
            ("microsoft-entra-id-m365-backup-policies", &["ISM-1511"]),
            (
                "microsoft-entra-id-m365-backup-restore-sessions",
                &["ISM-1515"],
            ),
            (
                "google-workspace.chrome-browser-policies",
                &["ISM-1412", "ISM-1485", "ISM-1486", "ISM-1585"],
            ),
            (
                "google-workspace.chromeos-mobile-os-eol",
                &["ISM-1407", "ISM-1501"],
            ),
            (
                "google-workspace.chrome-browser-version-extensions",
                &["ISM-1704"],
            ),
        ];
        for &(rule, ism_codes) in expected {
            let pairs: Vec<(&str, &str)> = ism_codes
                .iter()
                .map(|code| ("au-essential-eight", *code))
                .collect();
            assert_eq!(direct_codes(rule), codes(&pairs), "{rule}");
        }

        // Excluded manual/non-automatable ISM controls and E8-CC cross-cutting controls must not
        // be directly mapped by any shipped test.
        let pack = catalogue::find("au-essential-eight", "2023-11-ism-2026.09.4").unwrap();
        let mut forbidden: BTreeSet<&str> =
            ["ISM-1810", "ISM-1582", "ISM-1676", "ISM-1890", "ISM-1703"]
                .into_iter()
                .collect();
        for requirement in &pack.file.requirements {
            if requirement.parent.as_deref() == Some("E8-CC") {
                forbidden.insert(requirement.identifier.as_str());
            }
        }
        let mut e8_covered = BTreeSet::new();
        for rule in SHIPPED {
            for supported in mappings().of(rule.rule.id) {
                if supported.framework == "au-essential-eight" {
                    assert!(
                        !forbidden.contains(supported.identifier),
                        "{} maps excluded Essential Eight code {}",
                        rule.rule.id,
                        supported.identifier
                    );
                    e8_covered.insert(supported.identifier);
                }
            }
        }
        assert_eq!(e8_covered.len(), 41, "{e8_covered:?}");

        // Keep requirements.json strictly ordered by rule identifier so each connector's entries
        // remain within its own block for clean merges.
        let file = deserialize(SHIPPED_FILE).unwrap();
        let written_rules: Vec<&str> = file.rules.iter().map(|entry| entry.rule.as_str()).collect();
        let mut sorted_rules = written_rules.clone();
        sorted_rules.sort_unstable();
        assert_eq!(written_rules, sorted_rules);
    }

    #[test]
    fn aws_and_google_cloud_essential_eight_tests_have_direct_mappings_and_raise_tested_coverage() {
        const E8: &str = "au-essential-eight";
        let expected: &[(&str, &[&str])] = &[
            (
                "aws-inspector-vulnerability-sla",
                &[
                    "ISM-1690", "ISM-1693", "ISM-1876", "ISM-1694", "ISM-1695", "ISM-1696",
                    "ISM-1877", "ISM-1902",
                ],
            ),
            (
                "aws-backup-vault-access-controls",
                &[
                    "ISM-1705", "ISM-1706", "ISM-1707", "ISM-1812", "ISM-1813", "ISM-1814",
                ],
            ),
            (
                "aws-inspector-scanning-coverage",
                &["ISM-1698", "ISM-1700", "ISM-1701", "ISM-1702"],
            ),
            (
                "aws-ssm-windows-feature-inventory",
                &["ISM-1621", "ISM-1654", "ISM-1655"],
            ),
            ("aws-ssm-app-control-compliance", &["ISM-1490", "ISM-1656"]),
            ("aws-ssm-os-version-and-eol", &["ISM-1407", "ISM-1501"]),
            ("aws-backup-plan-coverage-and-jobs", &["ISM-1511"]),
            ("aws-backup-restore-testing", &["ISM-1515"]),
            ("aws-backup-vault-lock-immutability", &["ISM-1708"]),
            ("aws-backup-vault-security-and-resilience", &["ISM-1811"]),
            ("aws-cloudwatch-app-control-event-logging", &["ISM-1660"]),
            ("aws-s3-object-lock-compliance", &["ISM-1708"]),
            ("aws-unsupported-online-service-runtimes", &["ISM-1905"]),
            (
                "google-cloud.backupdr-vault-iam-controls",
                &[
                    "ISM-1705", "ISM-1706", "ISM-1707", "ISM-1812", "ISM-1813", "ISM-1814",
                ],
            ),
            (
                "google-cloud.vm-os-vulnerability-remediation-sla",
                &["ISM-1694", "ISM-1695", "ISM-1696", "ISM-1877", "ISM-1902"],
            ),
            (
                "google-cloud.vulnerability-scanning-cadence",
                &["ISM-1698", "ISM-1700", "ISM-1701", "ISM-1702"],
            ),
            (
                "google-cloud.scc-vulnerability-sla",
                &["ISM-1690", "ISM-1693", "ISM-1876"],
            ),
            (
                "google-cloud.osconfig-app-control-policies",
                &["ISM-1490", "ISM-1656"],
            ),
            (
                "google-cloud.osconfig-windows-inventory",
                &["ISM-1654", "ISM-1655"],
            ),
            (
                "google-cloud.vm-os-version-and-eol",
                &["ISM-1407", "ISM-1501"],
            ),
            (
                "google-cloud.backupdr-plan-coverage-and-jobs",
                &["ISM-1511"],
            ),
            ("google-cloud.backupdr-restore-operations", &["ISM-1515"]),
            (
                "google-cloud.backupdr-vault-immutability-lock",
                &["ISM-1708"],
            ),
            (
                "google-cloud.backupdr-vault-security-and-resilience",
                &["ISM-1811"],
            ),
            (
                "google-cloud.cloud-logging-app-control-events",
                &["ISM-1660"],
            ),
            (
                "google-cloud.storage-bucket-lock-immutability",
                &["ISM-1708"],
            ),
            (
                "google-cloud.unsupported-online-service-runtimes",
                &["ISM-1905"],
            ),
        ];

        let mut aws_gcp_e8 = BTreeSet::new();
        for (rule, ism_codes) in expected {
            assert!(
                find(SHIPPED, rule).is_some(),
                "{rule} is missing from SHIPPED"
            );
            let actual: Vec<String> = mappings()
                .of(rule)
                .iter()
                .filter(|supported| supported.framework == E8)
                .map(|supported| supported.identifier.to_owned())
                .collect();
            let want: Vec<String> = ism_codes.iter().map(|code| (*code).to_owned()).collect();
            assert_eq!(actual, want, "{rule}");
            aws_gcp_e8.extend(actual);
        }
        assert_eq!(aws_gcp_e8.len(), 31, "{aws_gcp_e8:?}");

        // GCP OS Config inventory does not expose Windows Optional Features like PowerShell 2.0.
        assert!(
            !direct_codes("google-cloud.osconfig-windows-inventory")
                .contains(&(E8.to_owned(), "ISM-1621".to_owned()))
        );

        // Total tested Essential Eight requirements across AWS, Google Cloud, Azure, Entra ID,
        // Google Workspace, and existing MFA checks reaches 41.
        let tested_e8: BTreeSet<String> = SHIPPED
            .iter()
            .flat_map(|rule| mappings().of(rule.rule.id))
            .filter(|supported| supported.framework == E8)
            .map(|supported| supported.identifier.to_owned())
            .collect();
        assert_eq!(tested_e8.len(), 41, "{tested_e8:?}");

        // Manual-only and out-of-scope controls (ISM-1810, ISM-1582, ISM-1676, ISM-1890,
        // ISM-1703, and E8-CC) remain unmapped.
        for excluded in [
            "ISM-1810", "ISM-1582", "ISM-1676", "ISM-1890", "ISM-1703", "ISM-0109", "ISM-0123",
            "ISM-0140", "ISM-1228", "ISM-1807", "ISM-1808", "ISM-1815", "ISM-1819", "ISM-1906",
            "ISM-1907",
        ] {
            assert!(!tested_e8.contains(excluded), "{excluded} must stay manual");
        }
    }

    #[test]
    fn aws_and_google_cloud_entries_stay_sorted_within_their_connector_blocks() {
        let file = deserialize(SHIPPED_FILE).unwrap();
        for prefix in ["aws-", "google-cloud."] {
            let positions: Vec<(usize, &str)> = file
                .rules
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.rule.starts_with(prefix))
                .map(|(index, entry)| (index, entry.rule.as_str()))
                .collect();
            assert!(!positions.is_empty(), "{prefix}");
            let first = positions.first().unwrap().0;
            let last = positions.last().unwrap().0;
            assert_eq!(
                last - first + 1,
                positions.len(),
                "{prefix} block must stay contiguous"
            );
            let names: Vec<&str> = positions.iter().map(|(_, name)| *name).collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            assert_eq!(names, sorted, "{prefix} block must stay alphabetical");
        }
    }
}
