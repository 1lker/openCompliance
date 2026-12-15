//! The requirements each shipped test supports directly, reviewed per framework pack from the
//! connector research: a requirement is listed only where a pass or fail of the test is itself
//! evidence of what the requirement asks, and each test carries a note saying what its check
//! evidences. Only these count as a requirement having an automated test: a test never supports
//! a requirement because a control it checks maps to that requirement.

use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};

use serde::Deserialize;

use crate::{
    AppError, ErrorCode,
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
pub fn shipped() -> Result<&'static DirectMappings, AppError> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped test requirement mappings failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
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

    fn shipped_file() -> &'static MappingFile {
        static FILE: OnceLock<MappingFile> = OnceLock::new();
        FILE.get_or_init(|| deserialize(SHIPPED_FILE).unwrap())
    }

    fn shipped_json() -> &'static Value {
        static JSON: OnceLock<Value> = OnceLock::new();
        JSON.get_or_init(|| serde_json::from_str(SHIPPED_FILE).unwrap())
    }

    fn single_rule_slice(rule: Option<&str>) -> Value {
        let shipped = shipped_json();
        let entry = match rule {
            Some(name) => shipped["rules"][position(shipped, name)].clone(),
            None => shipped["rules"][0].clone(),
        };
        json!({
            "formatVersion": shipped["formatVersion"],
            "version": shipped["version"],
            "note": shipped["note"],
            "rules": [entry],
        })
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
        let file = shipped_file();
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
                ("tr-big-rehberi", "3.2.6.7"),
                ("eu-nis2", "CIR-6.2.2"),
                ("eu-dora", "RTS-1774-ART-16"),
            ])
        );

        // An email domain test supports what its DNS check evidences, whatever the
        // configuration management control it evidences maps to.
        assert_eq!(
            direct_codes("email-domain-spf-record-published"),
            codes(&[
                ("aicpa-soc2-security", "CC6.7"),
                ("iso-iec-27001", "A.5.14"),
                ("tr-big-rehberi", "3.1.4.8"),
                ("eu-nis2", "CIR-6.7.2"),
                ("eu-dora", "RTS-1774-ART-14"),
                ("eu-dora", "RTS-1774-ART-35"),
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
        assert_eq!(
            rules_with("aicpa-soc2-security", "CC6.8"),
            rule_set(&[
                "crowdstrike-falcon-sensor-coverage",
                "jamf-pro.antimalware-installed",
                "microsoft-defender-endpoint-sensor-coverage",
                "microsoft-intune.antimalware-policy",
                "microsoft-intune.defender-protection-state",
                "sophos-central-sensor-coverage",
            ])
        );
        for rule in [
            "crowdstrike-falcon-sensor-coverage",
            "microsoft-defender-endpoint-sensor-coverage",
            "sophos-central-sensor-coverage",
        ] {
            assert_eq!(
                direct_codes(rule),
                codes(&[
                    ("aicpa-soc2-security", "CC6.8"),
                    ("iso-iec-27001", "A.8.1"),
                    ("iso-iec-27001", "A.8.7"),
                    ("tr-big-rehberi", "3.1.5.1"),
                ]),
                "{rule}"
            );
        }
        // A check that evidences no requirement of a shipped pack supports none. Where Defender
        // for Cloud emails its alerts is not monitoring: that is whether its plans run.
        assert!(mappings().of("azure-defender-security-contact").is_empty());
        assert!(mappings().of("aws-account-security-contact").is_empty());
        assert!(
            mappings()
                .of("google-cloud.essential-contacts-security")
                .is_empty()
        );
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
        assert!(
            !direct_codes("netlify-database-backups-current")
                .contains(&("aicpa-soc2-security".to_owned(), "CC7.5".to_owned())),
            "netlify-database-backups-current must not map CC7.5"
        );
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
        // KVKK MADDE-12-1 follows the GDPR ART-32 one-rule (enforced across all shipped tests by
        // `gdpr_article_32_and_kvkk_article_12_follow_one_rule_across_shipped_tests`); no shipped
        // data-store encryption or network-exposure test reads what an Essential Eight control
        // asks.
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
        const ARTICLE_32_1_D_ONLY: [&str; 3] = [
            "aws-securityhub-enabled",
            "microsoft-entra-id-m365-secure-score-controls",
            "supabase-security-advisor-no-critical-findings",
        ];
        let art_32 = ("eu-gdpr".to_owned(), "ART-32".to_owned());
        let madde_12_1 = ("tr-kvkk".to_owned(), "MADDE-12-1".to_owned());
        let madde_12_3 = ("tr-kvkk".to_owned(), "MADDE-12-3".to_owned());

        let mut saw_exceptions = BTreeSet::new();
        for rule in SHIPPED {
            let id = rule.rule.id;
            let supported = direct_codes(id);
            let has_art_32 = supported.contains(&art_32);
            let has_madde_12_1 = supported.contains(&madde_12_1);

            if ARTICLE_32_1_D_ONLY.contains(&id) {
                saw_exceptions.insert(id);
                assert!(has_art_32, "{id} must carry eu-gdpr ART-32");
                assert!(
                    !has_madde_12_1,
                    "{id} is a named exception to tr-kvkk MADDE-12-1"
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
        assert_eq!(
            saw_exceptions,
            rule_set(&ARTICLE_32_1_D_ONLY),
            "every GDPR Article 32(1)(d) exception must be present in the shipped catalog"
        );

        let shipped_ids: BTreeSet<&str> = SHIPPED.iter().map(|rule| rule.rule.id).collect();

        // Peer groups included by the rule: managed database public exposure, Lambda public
        // endpoints, all shipped MFA / 2SV checks, repository credential-leakage checks, AWS,
        // Google Cloud, Azure and Microsoft Entra ID backup coverage, restore-testing,
        // access-protection, immutability, and encryption/resilience checks, and Microsoft 365
        // SharePoint external-sharing and audit-log activity checks.
        let required_peers = [
            "aws-rds-not-public",
            "azure-sql-public-network",
            "google-cloud.sql-not-open-to-internet",
            "aws-redshift-not-public",
            "aws-redshift-port-not-open-to-internet",
            "aws-redshiftserverless-not-public",
            "aws-lambda-not-public",
            "aws-lambda-function-url-auth",
            "google-cloud.functions-no-public-invoker",
            "google-cloud.run-no-public-invoker",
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
            "jumpcloud.admin-mfa",
            "jumpcloud.users-mfa-configured",
            "github.secret-scanning-enabled",
            "github.secret-alerts-resolved",
            "aws-backup-plan-coverage-and-jobs",
            "aws-backup-restore-testing",
            "aws-backup-vault-access-controls",
            "aws-backup-vault-lock-immutability",
            "aws-backup-vault-security-and-resilience",
            "aws-s3-object-lock-compliance",
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "google-cloud.backupdr-restore-operations",
            "google-cloud.backupdr-vault-iam-controls",
            "google-cloud.backupdr-vault-immutability-lock",
            "google-cloud.backupdr-vault-security-and-resilience",
            "google-cloud.storage-bucket-lock-immutability",
            "azure-backup-coverage-and-jobs",
            "azure-backup-restore-jobs",
            "azure-backup-vault-immutability-lock",
            "azure-backup-vault-rbac-controls",
            "azure-backup-vault-security-and-resilience",
            "microsoft-entra-id-backup-role-assignment-controls",
            "microsoft-entra-id-m365-backup-policies",
            "microsoft-entra-id-m365-backup-restore-sessions",
            "microsoft-entra-id-m365-sharepoint-external-sharing",
            "microsoft-entra-id-m365-audit-log-activity",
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
        // checks, development-time GitHub SAST and Dependabot checks, and Microsoft 365 security
        // alert-triage checks.
        let excluded_peers = [
            "aws-ec2-no-admin-ports-open",
            "aws-ec2-no-high-risk-ports-open",
            "azure-nsg-no-rdp-from-internet",
            "azure-nsg-no-ssh-from-internet",
            "google-cloud.fw-no-public-rdp",
            "google-cloud.fw-no-public-ssh",
            "google-cloud.fw-no-public-all-ports",
            "google-cloud.no-default-network",
            "github.code-scanning-enabled",
            "github.code-scanning-critical-high-within-sla",
            "github.dependabot-alerts-enabled",
            "github.dependabot-critical-within-sla",
            "github.dependabot-high-within-sla",
            "github.dependabot-medium-low-within-sla",
            "microsoft-entra-id-m365-security-alerts-triage",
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

    fn codes_in(rule: &str, framework: &str) -> BTreeSet<String> {
        direct_codes(rule)
            .into_iter()
            .filter_map(|(fw, code)| (fw == framework).then_some(code))
            .collect()
    }

    fn rules_with(framework: &str, code: &str) -> BTreeSet<&'static str> {
        let target = (framework.to_owned(), code.to_owned());
        SHIPPED
            .iter()
            .filter(|rule| direct_codes(rule.rule.id).contains(&target))
            .map(|rule| rule.rule.id)
            .collect()
    }

    fn rule_set(ids: &[&'static str]) -> BTreeSet<&'static str> {
        ids.iter().copied().collect()
    }

    /// SOC 2 Availability follows the NIS2 backup rule: backup coverage, protection and
    /// resilience (NIS2 `CIR-4.2.2`) carry `A1.2`, restore testing (`CIR-4.2.6`) carries `A1.3`,
    /// and no shipped test carries anything else of the four added SOC 2 categories.
    #[test]
    fn soc2_availability_follows_the_nis2_backup_rule_and_the_other_categories_carry_no_test() {
        let availability = "aicpa-soc2-availability";
        assert_eq!(
            rules_with(availability, "A1.2"),
            rules_with("eu-nis2", "CIR-4.2.2")
        );
        assert_eq!(
            rules_with(availability, "A1.3"),
            rules_with("eu-nis2", "CIR-4.2.6")
        );
        assert_eq!(rules_with(availability, "A1.2").len(), 28);
        assert_eq!(rules_with(availability, "A1.3").len(), 5);
        for rule in SHIPPED {
            let id = rule.rule.id;
            assert!(
                codes_in(id, availability)
                    .is_subset(&BTreeSet::from(["A1.2".to_owned(), "A1.3".to_owned()]))
            );
            for framework in [
                "aicpa-soc2-confidentiality",
                "aicpa-soc2-processing-integrity",
                "aicpa-soc2-privacy",
            ] {
                assert!(codes_in(id, framework).is_empty(), "{id} {framework}");
            }
        }
    }

    #[test]
    fn uk_gdpr_article_32_follows_eu_gdpr_article_32_across_shipped_tests() {
        let eu_art_32 = ("eu-gdpr".to_owned(), "ART-32".to_owned());
        let uk_art_32 = ("uk-gdpr".to_owned(), "ART-32".to_owned());
        let mut count = 0usize;

        for rule in SHIPPED {
            let id = rule.rule.id;
            let supported = direct_codes(id);
            let uk_codes = codes_in(id, "uk-gdpr");
            let has_eu = supported.contains(&eu_art_32);
            let has_uk = supported.contains(&uk_art_32);

            assert_eq!(
                has_uk, has_eu,
                "{id}: uk-gdpr ART-32 must mirror eu-gdpr ART-32"
            );
            if has_uk {
                count += 1;
                assert_eq!(
                    uk_codes,
                    BTreeSet::from(["ART-32".to_owned()]),
                    "{id}: only ART-32 may be mapped in uk-gdpr"
                );
            } else {
                assert!(
                    uk_codes.is_empty(),
                    "{id}: unexpected uk-gdpr mappings {uk_codes:?}"
                );
            }
        }
        assert_eq!(count, 201);
        // UK GDPR Article 32(1)(d) preserves the regular-evaluation clause of EU GDPR Article
        // 32(1)(d), so Security Hub, Microsoft 365 Secure Score and Supabase Security Advisor
        // carry uk-gdpr ART-32, and all twenty AWS, Google Cloud, Azure and Microsoft Entra ID
        // backup checks meet the ART-32 backup, protection and recovery rule.
        assert!(direct_codes("aws-securityhub-enabled").contains(&uk_art_32));
        assert!(direct_codes("microsoft-entra-id-m365-secure-score-controls").contains(&uk_art_32));
        assert!(
            direct_codes("supabase-security-advisor-no-critical-findings").contains(&uk_art_32)
        );
        for backup_rule in [
            "aws-backup-plan-coverage-and-jobs",
            "aws-backup-restore-testing",
            "aws-backup-vault-access-controls",
            "aws-backup-vault-lock-immutability",
            "aws-backup-vault-security-and-resilience",
            "aws-s3-object-lock-compliance",
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "google-cloud.backupdr-restore-operations",
            "google-cloud.backupdr-vault-iam-controls",
            "google-cloud.backupdr-vault-immutability-lock",
            "google-cloud.backupdr-vault-security-and-resilience",
            "google-cloud.storage-bucket-lock-immutability",
            "azure-backup-coverage-and-jobs",
            "azure-backup-restore-jobs",
            "azure-backup-vault-immutability-lock",
            "azure-backup-vault-rbac-controls",
            "azure-backup-vault-security-and-resilience",
            "microsoft-entra-id-backup-role-assignment-controls",
            "microsoft-entra-id-m365-backup-policies",
            "microsoft-entra-id-m365-backup-restore-sessions",
        ] {
            assert!(
                direct_codes(backup_rule).contains(&uk_art_32),
                "{backup_rule} must carry uk-gdpr ART-32"
            );
        }
        for excluded in [
            "aws-ec2-no-admin-ports-open",
            "aws-config-recorder-enabled",
            "github.code-scanning-enabled",
            "google-workspace.leavers-suspended",
            "slack.leavers-deactivated",
            "google-cloud.no-default-network",
            "supabase-auth-mfa-enabled",
            "azure-defender-vulnerability-sla",
            "azure-monitor-dcr-windows-event-logging",
            "azure-vm-os-version-and-eol",
            "google-workspace.chrome-browser-policies",
            "microsoft-entra-id-device-os-version-inventory",
            "microsoft-entra-id-m365-security-alerts-triage",
        ] {
            assert!(codes_in(excluded, "uk-gdpr").is_empty(), "{excluded}");
        }
    }

    #[test]
    fn uk_cyber_essentials_follows_one_rule_across_shipped_tests() {
        let allowed = BTreeSet::from([
            "CE-2.3".to_owned(),
            "CE-2.5".to_owned(),
            "CE-3.2".to_owned(),
            "CE-4.3".to_owned(),
            "CE-4.4".to_owned(),
            "CE-5.1".to_owned(),
            "CE-5.2".to_owned(),
            "CE-5.3".to_owned(),
        ]);
        for rule in SHIPPED {
            let mapped = codes_in(rule.rule.id, "uk-cyber-essentials");
            let unexpected: Vec<_> = mapped.difference(&allowed).cloned().collect();
            assert!(
                unexpected.is_empty(),
                "{}: unexpected uk-cyber-essentials codes {unexpected:?}",
                rule.rule.id
            );
        }

        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-2.3"),
            rule_set(&[
                "aws-ssm-windows-feature-inventory",
                "azure-machine-config-windows-hardening",
                "google-cloud.osconfig-windows-inventory",
            ])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-2.5"),
            rule_set(&[
                "ado-public-projects-approved",
                "aws-bedrockagentcore-gateway-authorizer",
                "aws-s3-account-public-access-block",
                "aws-s3-buckets-not-public",
                "azure-storage-no-public-blob-access",
                "bitbucket-repository-visibility-approved",
                "google-cloud.bq-dataset-not-public",
                "google-cloud.bucket-not-public",
                "google-cloud.functions-no-public-invoker",
                "google-cloud.run-no-public-invoker",
                "aws-lambda-function-url-auth",
                "aws-lambda-not-public",
                "aws-ecr-no-public-repository-policy",
                "aws-sns-topic-policy-not-public",
                "aws-sqs-queue-policy-not-public",
                "github.repository-visibility-approved",
                "supabase-security-advisor-rls-protected",
                "supabase-storage-buckets-not-public",
                "vercel-preview-deployment-protection",
            ])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-3.2"),
            rule_set(&[
                "aws-ssm-os-version-and-eol",
                "google-cloud.vm-os-version-and-eol",
                "aws-unsupported-online-service-runtimes",
                "google-cloud.unsupported-online-service-runtimes",
                "azure-vm-os-version-and-eol",
                "azure-unsupported-online-service-runtimes",
                "microsoft-entra-id-device-os-version-inventory",
                "google-workspace.chromeos-mobile-os-eol",
                "google-workspace.chrome-browser-version-extensions",
                "heroku-apps-supported-stack",
                "render-postgres-supported-version",
                "render-key-value-supported-engine",
                "digitalocean-database-supported-version",
                "digitalocean-doks-supported-version-and-auto-upgrade",
                "mongodb-atlas-supported-mongodb-version",
            ])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-4.3"),
            rule_set(&[
                "ado-users-linked-to-current-people",
                "aws-identity-center-leavers-deactivated",
                "bitbucket-accounts-linked-to-current-people",
                "github.accounts-linked-to-current-people",
                "google-workspace.leavers-suspended",
                "jumpcloud.leavers-suspended",
                "slack.leavers-deactivated",
                "supabase-org-leavers-removed",
                "vercel-leavers-removed",
                "cloudflare-leavers-removed",
                "netlify-leavers-removed",
                "heroku-leavers-removed",
                "render-leavers-removed",
                "mongodb-atlas-leavers-removed",
                "onepassword-enrolment-and-leavers",
                "snowflake.leavers-disabled",
            ])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-4.4"),
            rule_set(&[
                "aws-root-mfa",
                "aws-iam-admin-users-mfa",
                "aws-iam-console-users-mfa",
                "bitbucket-members-2fa",
                "bitbucket-workspace-2fa-required",
                "github.org-2fa-required",
                "github.members-without-2fa",
                "github.outside-collaborators-without-2fa",
                "google-workspace.selected-super-admin-2sv",
                "google-workspace.all-users-2sv",
                "google-workspace.2sv-enforced-policy",
                "jumpcloud.admin-mfa",
                "jumpcloud.users-mfa-configured",
                "microsoft-entra-id-admin-mfa",
                "okta.admin-mfa",
                "slack.admins-2fa-or-sso",
                "slack.all-users-2fa-or-sso",
                "supabase-org-admins-mfa",
                "supabase-org-members-mfa",
                "cloudflare-account-2fa-enforced",
                "cloudflare-admins-2fa",
                "cloudflare-all-members-2fa",
                "heroku-admins-mfa-or-sso",
                "heroku-all-members-mfa-or-sso",
                "render-admins-mfa",
                "render-all-members-mfa",
                "mongodb-atlas-org-mfa-required",
                "snowflake.users-mfa-or-sso",
            ])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-5.1"),
            rule_set(&["microsoft-intune.defender-protection-state"])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-5.2"),
            rule_set(&["microsoft-intune.defender-protection-state"])
        );
        assert_eq!(
            rules_with("uk-cyber-essentials", "CE-5.3"),
            rule_set(&[
                "aws-ssm-app-control-compliance",
                "azure-machine-config-windows-hardening",
                "google-cloud.osconfig-app-control-policies",
            ])
        );

        // Cloud port-rule checks, cross-account AWS sharing (SSM documents/snapshots/AMIs),
        // password-policy checks passing at length 8 without a deny list (CE-4.8), vulnerability
        // SLAs allowing 30 days on internal servers (CE-3.4), cloud threat detectors, backups,
        // encryption checks and HR metadata checks carry no uk-cyber-essentials mapping, nor do
        // Cyber Essentials Plus assessor test cases (CEP-*).
        for excluded in [
            "aws-ec2-no-admin-ports-open",
            "aws-ec2-no-high-risk-ports-open",
            "azure-nsg-no-rdp-from-internet",
            "azure-nsg-no-ssh-from-internet",
            "google-cloud.fw-no-public-rdp",
            "google-cloud.fw-no-public-ssh",
            "google-cloud.fw-no-public-all-ports",
            "aws-ssm-documents-not-public",
            "aws-iam-password-policy",
            "aws-inspector-vulnerability-sla",
            "azure-defender-vulnerability-sla",
            "azure-defender-vulnerability-scanning-coverage",
            "google-cloud.scc-vulnerability-sla",
            "google-cloud.vm-os-vulnerability-remediation-sla",
            "github.dependabot-critical-within-sla",
            "aws-guardduty-enabled",
            "azure-defender-plans-enabled",
            "google-cloud.scc-threat-detection-enabled",
            "aws-rds-encrypted",
            "aws-backup-plan-coverage-and-jobs",
            "azure-backup-coverage-and-jobs",
            "google-cloud.sql-automated-backups",
            "azure-backup-vault-rbac-controls",
            "azure-monitor-dcr-windows-event-logging",
            "microsoft-entra-id-m365-backup-policies",
            "microsoft-entra-id-backup-role-assignment-controls",
            "google-workspace.chrome-browser-policies",
            "rippling.leavers-have-end-date",
            "supabase-auth-mfa-enabled",
        ] {
            assert!(
                codes_in(excluded, "uk-cyber-essentials").is_empty(),
                "{excluded}"
            );
        }
    }

    #[test]
    fn eu_nis2_follows_one_rule_across_shipped_tests() {
        let allowed: BTreeSet<String> = [
            "ART-21(2)(g)",
            "ART-21(2)(j)",
            "CIR-1.2.5",
            "CIR-3.2.1",
            "CIR-3.2.2",
            "CIR-4.2.2",
            "CIR-4.2.6",
            "CIR-6.2.2",
            "CIR-6.3.1",
            "CIR-6.4.1",
            "CIR-6.7.2",
            "CIR-6.9.2",
            "CIR-6.10.1",
            "CIR-9.2",
            "CIR-10.2.1",
            "CIR-11.2.2",
            "CIR-11.3.2",
            "CIR-11.5.4",
            "CIR-11.6.2",
            "CIR-11.7.1",
            "CIR-12.4.1",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        for rule in SHIPPED {
            let mapped = codes_in(rule.rule.id, "eu-nis2");
            let unexpected: Vec<_> = mapped.difference(&allowed).cloned().collect();
            assert!(
                unexpected.is_empty(),
                "{}: unexpected eu-nis2 codes {unexpected:?}",
                rule.rule.id
            );
        }

        assert_eq!(
            rules_with("eu-nis2", "ART-21(2)(g)"),
            rule_set(&["knowbe4-training-completion"])
        );

        // MFA checks carry both Directive ART-21(2)(j) and CIR-11.7.1.
        let mfa = rules_with("uk-cyber-essentials", "CE-4.4");
        assert_eq!(rules_with("eu-nis2", "ART-21(2)(j)"), mfa);
        assert_eq!(rules_with("eu-nis2", "CIR-11.7.1"), mfa);

        assert_eq!(
            rules_with("eu-nis2", "CIR-1.2.5"),
            rule_set(&[
                "ado-creator-vote-not-counted",
                "ado-merged-pr-approved",
                "ado-min-reviewers-policy",
                "bitbucket-approvals-required-to-merge",
                "bitbucket-merged-pr-approved",
                "github.change-approval",
                "github.code-owner-review-required",
                "github.required-approving-reviews",
                "gitlab-merged-mr-approved",
                "gitlab-approval-rule-on-production-branch",
                "gitlab-author-and-committers-cannot-approve",
                "jira.change-and-access-approvals",
                "linear.change-and-access-approvals",
            ])
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-3.2.1"),
            rule_set(&[
                "ado-auditing-on",
                "aws-cloudtrail-all-regions",
                "azure-activitylog-diagnostic-setting",
                "azure-sql-auditing-enabled",
                "aws-cloudwatch-app-control-event-logging",
                "azure-monitor-dcr-windows-event-logging",
                "google-cloud.audit-logs-data-access",
                "google-cloud.cloud-logging-app-control-events",
                "aws-guardduty-enabled",
                "azure-defender-plans-enabled",
                "google-cloud.scc-threat-detection-enabled",
                "jumpcloud.directory-insights-enabled",
                "vercel-audit-log-drain-enabled-and-healthy",
                "cloudflare-audit-logs-active",
                "netlify-account-audit-log-active",
                "heroku-enterprise-audit-trail-active",
                "heroku-enterprise-audit-archives-retained",
                "heroku-apps-log-drains-configured-and-encrypted",
                "render-workspace-audit-logs-active",
                "render-org-audit-logs-active",
                "render-log-stream-configured",
                "digitalocean-log-export-configured",
                "digitalocean-database-logsink-and-audit-logging",
                "mongodb-atlas-control-plane-events-no-unremediated-weakening",
                "datadog-log-retention-archives-and-detection-rules",
                "okta.log-streaming-enabled",
                "microsoft-entra-id-m365-audit-log-activity",
            ])
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-3.2.2"),
            rule_set(&[
                "aws-guardduty-enabled",
                "azure-defender-plans-enabled",
                "google-cloud.scc-threat-detection-enabled",
            ])
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-4.2.2"),
            rule_set(&[
                "aws-backup-plan-coverage-and-jobs",
                "google-cloud.backupdr-plan-coverage-and-jobs",
                "google-cloud.sql-automated-backups",
                "aws-backup-vault-access-controls",
                "google-cloud.backupdr-vault-iam-controls",
                "aws-backup-vault-lock-immutability",
                "aws-s3-object-lock-compliance",
                "google-cloud.backupdr-vault-immutability-lock",
                "google-cloud.storage-bucket-lock-immutability",
                "aws-backup-vault-security-and-resilience",
                "google-cloud.backupdr-vault-security-and-resilience",
                "supabase-database-backups-enabled",
                "supabase-database-pitr-enabled",
                "netlify-database-backups-current",
                "azure-backup-coverage-and-jobs",
                "azure-backup-vault-rbac-controls",
                "azure-backup-vault-immutability-lock",
                "azure-backup-vault-security-and-resilience",
                "microsoft-entra-id-backup-role-assignment-controls",
                "microsoft-entra-id-m365-backup-policies",
                "heroku-postgres-production-tier-rollback-capable",
                "render-postgres-pitr-available",
                "render-disks-snapshots-recent",
                "digitalocean-database-backups-present",
                "digitalocean-droplet-backups-enabled",
                "digitalocean-volume-snapshots-recent",
                "mongodb-atlas-cloud-backups-enabled",
                "mongodb-atlas-backup-pitr-and-retention",
            ])
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-4.2.6"),
            rule_set(&[
                "aws-backup-restore-testing",
                "google-cloud.backupdr-restore-operations",
                "azure-backup-restore-jobs",
                "microsoft-entra-id-m365-backup-restore-sessions",
                "mongodb-atlas-backup-restore-tested",
            ])
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-6.2.2"),
            rule_set(&[
                "ado-advsec-scanning-enabled",
                "github.code-scanning-enabled",
            ])
        );
        let config_monitoring: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.9")
            .union(&rule_set(&[
                "aws-ssm-windows-feature-inventory",
                "azure-machine-config-windows-hardening",
                "google-cloud.osconfig-windows-inventory",
                "google-workspace.chrome-browser-policies",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-nis2", "CIR-6.3.1"), config_monitoring);
        assert_eq!(
            rules_with("eu-nis2", "CIR-6.4.1"),
            rules_with("iso-iec-27001", "A.8.32")
        );
        let network_and_email: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.20")
            .union(&rules_with("iso-iec-27001", "A.5.14"))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-nis2", "CIR-6.7.2"), network_and_email);
        assert_eq!(
            rules_with("eu-nis2", "CIR-6.9.2"),
            rule_set(&[
                "aws-ssm-app-control-compliance",
                "azure-machine-config-windows-hardening",
                "google-cloud.osconfig-app-control-policies",
                "microsoft-intune.defender-protection-state",
            ])
        );
        let vuln_handling: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.8")
            .union(&rule_set(&[
                "aws-inspector-scanning-coverage",
                "aws-inspector-vulnerability-sla",
                "azure-defender-vulnerability-scanning-coverage",
                "azure-defender-vulnerability-sla",
                "google-cloud.scc-vulnerability-sla",
                "google-cloud.vm-os-vulnerability-remediation-sla",
                "google-cloud.vulnerability-scanning-cadence",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-nis2", "CIR-6.10.1"), vuln_handling);
        let crypto: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.24")
            .union(&rule_set(&[
                "aws-backup-vault-security-and-resilience",
                "google-cloud.backupdr-vault-security-and-resilience",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-nis2", "CIR-9.2"), crypto);
        assert_eq!(
            rules_with("eu-nis2", "CIR-10.2.1"),
            rule_set(&["people-joins-background-check-before-start"])
        );
        let access_rights: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.3")
            .union(&rules_with("iso-iec-27001", "A.8.4"))
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rules_with("iso-iec-27001", "A.5.18"))
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rule_set(&[
                "aws-backup-vault-access-controls",
                "azure-backup-vault-rbac-controls",
                "google-cloud.backupdr-vault-iam-controls",
                "microsoft-entra-id-backup-role-assignment-controls",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-nis2", "CIR-11.2.2"), access_rights);
        assert_eq!(
            rules_with("eu-nis2", "CIR-11.3.2"),
            rules_with("iso-iec-27001", "A.8.2")
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-11.5.4"),
            rule_set(&[
                "ado-users-linked-to-current-people",
                "aws-identity-center-leavers-deactivated",
                "bitbucket-accounts-linked-to-current-people",
                "github.accounts-linked-to-current-people",
                "google-workspace.leavers-suspended",
                "jumpcloud.leavers-suspended",
                "slack.leavers-deactivated",
                "supabase-org-leavers-removed",
                "vercel-leavers-removed",
                "cloudflare-leavers-removed",
                "netlify-leavers-removed",
                "heroku-leavers-removed",
                "render-leavers-removed",
                "mongodb-atlas-leavers-removed",
                "onepassword-enrolment-and-leavers",
                "snowflake.leavers-disabled",
            ])
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-11.6.2"),
            rules_with("iso-iec-27001", "A.5.17")
        );
        assert_eq!(
            rules_with("eu-nis2", "CIR-12.4.1"),
            rules_with("iso-iec-27001", "A.5.9")
        );

        // Public snapshot/AMI sharing checks (data-copy leakage), OS/runtime EOL lifecycle
        // catalog checks, and zero-requirement checks carry no eu-nis2 mapping; encryption-only
        // recovery-point checks do not carry CIR-4.2.2, and Azure's backup resilience check
        // verifies redundancy, soft delete and immutability without inspecting encryption so it
        // does not carry CIR-9.2.
        assert!(!codes_in("aws-backup-recovery-points-encrypted", "eu-nis2").contains("CIR-4.2.2"));
        assert!(
            !codes_in("azure-backup-vault-security-and-resilience", "eu-nis2").contains("CIR-9.2")
        );
        for excluded in [
            "aws-documentdb-manual-snapshot-not-public",
            "aws-ec2-ebs-snapshots-not-public",
            "aws-ec2-no-public-amis",
            "aws-neptune-snapshots-not-public",
            "aws-rds-snapshots-not-public",
            "aws-ssm-os-version-and-eol",
            "azure-unsupported-online-service-runtimes",
            "azure-vm-os-version-and-eol",
            "google-cloud.vm-os-version-and-eol",
            "aws-unsupported-online-service-runtimes",
            "google-cloud.unsupported-online-service-runtimes",
            "google-workspace.chrome-browser-version-extensions",
            "google-workspace.chromeos-mobile-os-eol",
            "microsoft-entra-id-device-os-version-inventory",
            "azure-defender-alert-notifications",
            "azure-defender-security-contact",
            "email-domain-dmarc-aggregate-report-address",
            "email-domain-dmarc-failure-report-address",
            "email-domain-dmarc-report-destination-authorised",
            "google-cloud.no-default-network",
            "rippling.leavers-have-end-date",
            "supabase-auth-mfa-enabled",
        ] {
            assert!(codes_in(excluded, "eu-nis2").is_empty(), "{excluded}");
        }
    }

    #[test]
    fn eu_dora_follows_one_rule_across_shipped_tests() {
        let allowed: BTreeSet<String> = [
            "DORA-ART-8(4)-(6)",
            "DORA-ART-10",
            "DORA-ART-12(1)-(3)",
            "DORA-ART-13",
            "RTS-1774-ART-6",
            "RTS-1774-ART-7",
            "RTS-1774-ART-10",
            "RTS-1774-ART-11",
            "RTS-1774-ART-12",
            "RTS-1774-ART-13",
            "RTS-1774-ART-14",
            "RTS-1774-ART-16",
            "RTS-1774-ART-17",
            "RTS-1774-ART-20",
            "RTS-1774-ART-21",
            "RTS-1774-ART-23",
            "RTS-1774-ART-33",
            "RTS-1774-ART-34",
            "RTS-1774-ART-35",
            "RTS-1774-ART-38",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let eol_rules = rule_set(&[
            "aws-ssm-os-version-and-eol",
            "azure-vm-os-version-and-eol",
            "google-cloud.vm-os-version-and-eol",
            "aws-unsupported-online-service-runtimes",
            "azure-unsupported-online-service-runtimes",
            "google-cloud.unsupported-online-service-runtimes",
            "microsoft-entra-id-device-os-version-inventory",
            "google-workspace.chromeos-mobile-os-eol",
            "google-workspace.chrome-browser-version-extensions",
            "heroku-apps-supported-stack",
            "render-postgres-supported-version",
            "render-key-value-supported-engine",
            "digitalocean-database-supported-version",
            "digitalocean-doks-supported-version-and-auto-upgrade",
            "mongodb-atlas-supported-mongodb-version",
        ]);

        for rule in SHIPPED {
            let mapped = codes_in(rule.rule.id, "eu-dora");
            let unexpected: Vec<_> = mapped.difference(&allowed).cloned().collect();
            assert!(
                unexpected.is_empty(),
                "{}: unexpected eu-dora codes {unexpected:?}",
                rule.rule.id
            );

            // Title III simplified articles mirror their Title II counterparts: ART-33 mirrors
            // ART-21; ART-34 mirrors ART-10, ART-12 and ART-23 (plus outdated/unsupported OS and
            // runtime checks under Article 34(e)); ART-35 mirrors Title II's data, system, key and
            // network articles (ART-6, ART-7, ART-11, ART-13 and ART-14); ART-38 mirrors ART-17.
            assert_eq!(
                mapped.contains("RTS-1774-ART-33"),
                mapped.contains("RTS-1774-ART-21"),
                "{}: RTS-1774-ART-33 must mirror RTS-1774-ART-21",
                rule.rule.id
            );
            assert_eq!(
                mapped.contains("RTS-1774-ART-34"),
                mapped.contains("RTS-1774-ART-10")
                    || mapped.contains("RTS-1774-ART-12")
                    || mapped.contains("RTS-1774-ART-23")
                    || eol_rules.contains(rule.rule.id),
                "{}: RTS-1774-ART-34 must mirror ART-10 | ART-12 | ART-23 | EOL checks",
                rule.rule.id
            );
            assert_eq!(
                mapped.contains("RTS-1774-ART-35"),
                mapped.contains("RTS-1774-ART-6")
                    || mapped.contains("RTS-1774-ART-7")
                    || mapped.contains("RTS-1774-ART-11")
                    || mapped.contains("RTS-1774-ART-13")
                    || mapped.contains("RTS-1774-ART-14"),
                "{}: RTS-1774-ART-35 must mirror ART-6 | ART-7 | ART-11 | ART-13 | ART-14",
                rule.rule.id
            );
            assert_eq!(
                mapped.contains("RTS-1774-ART-38"),
                mapped.contains("RTS-1774-ART-17"),
                "{}: RTS-1774-ART-38 must mirror RTS-1774-ART-17",
                rule.rule.id
            );
        }

        assert_eq!(
            rules_with("eu-dora", "DORA-ART-8(4)-(6)"),
            rule_set(&["aws-config-recorder-enabled"])
        );
        let threat = rule_set(&[
            "aws-guardduty-enabled",
            "azure-defender-plans-enabled",
            "google-cloud.scc-threat-detection-enabled",
        ]);
        assert_eq!(rules_with("eu-dora", "DORA-ART-10"), threat);
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-23"), threat);

        assert_eq!(
            rules_with("eu-dora", "DORA-ART-12(1)-(3)"),
            rule_set(&[
                "aws-backup-plan-coverage-and-jobs",
                "google-cloud.backupdr-plan-coverage-and-jobs",
                "google-cloud.sql-automated-backups",
                "aws-backup-restore-testing",
                "google-cloud.backupdr-restore-operations",
                "aws-backup-vault-access-controls",
                "google-cloud.backupdr-vault-iam-controls",
                "aws-backup-vault-lock-immutability",
                "aws-s3-object-lock-compliance",
                "google-cloud.backupdr-vault-immutability-lock",
                "google-cloud.storage-bucket-lock-immutability",
                "aws-backup-vault-security-and-resilience",
                "google-cloud.backupdr-vault-security-and-resilience",
                "supabase-database-backups-enabled",
                "supabase-database-pitr-enabled",
                "netlify-database-backups-current",
                "azure-backup-coverage-and-jobs",
                "azure-backup-restore-jobs",
                "azure-backup-vault-rbac-controls",
                "azure-backup-vault-immutability-lock",
                "azure-backup-vault-security-and-resilience",
                "microsoft-entra-id-m365-backup-policies",
                "microsoft-entra-id-m365-backup-restore-sessions",
                "microsoft-entra-id-backup-role-assignment-controls",
                "heroku-postgres-production-tier-rollback-capable",
                "render-postgres-pitr-available",
                "render-disks-snapshots-recent",
                "digitalocean-database-backups-present",
                "digitalocean-droplet-backups-enabled",
                "digitalocean-volume-snapshots-recent",
                "mongodb-atlas-cloud-backups-enabled",
                "mongodb-atlas-backup-pitr-and-retention",
                "mongodb-atlas-backup-restore-tested",
            ])
        );
        assert_eq!(
            rules_with("eu-dora", "DORA-ART-13"),
            rule_set(&["pagerduty-post-incident-reviews-completed"])
        );
        assert!(
            !codes_in("aws-backup-recovery-points-encrypted", "eu-dora")
                .contains("DORA-ART-12(1)-(3)")
        );
        assert!(
            !codes_in("azure-backup-vault-security-and-resilience", "eu-dora")
                .contains("RTS-1774-ART-6")
        );
        assert!(
            !codes_in("azure-backup-vault-security-and-resilience", "eu-dora")
                .contains("RTS-1774-ART-35")
        );

        let key_mgmt = rule_set(&[
            "aws-kms-keys-not-public",
            "azure-keyvault-recoverable",
            "google-cloud.kms-key-not-public",
        ]);
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-7"), key_mgmt);
        let data_encryption: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.24")
            .difference(&key_mgmt)
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rule_set(&[
                "aws-backup-vault-security-and-resilience",
                "google-cloud.backupdr-vault-security-and-resilience",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-6"), data_encryption);

        let dora_vuln: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.8")
            .union(&rule_set(&[
                "aws-inspector-scanning-coverage",
                "aws-inspector-vulnerability-sla",
                "azure-defender-vulnerability-scanning-coverage",
                "azure-defender-vulnerability-sla",
                "google-cloud.scc-vulnerability-sla",
                "google-cloud.vm-os-vulnerability-remediation-sla",
                "google-cloud.vulnerability-scanning-cadence",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-10"), dora_vuln);

        let data_and_system: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.12")
            .union(&rule_set(&[
                "ado-advsec-secret-alerts-resolved",
                "aws-securityhub-enabled",
                "rippling.device-disk-encryption",
                "jamf-pro.filevault-enabled",
                "jumpcloud.disk-encryption",
                "kandji.filevault-enabled",
                "fleet.disk-encryption-enabled",
                "microsoft-intune.defender-protection-state",
                "microsoft-intune.disk-encryption",
                "github.default-code-security-configuration",
                "github.secret-alerts-resolved",
                "aws-ssm-app-control-compliance",
                "azure-machine-config-windows-hardening",
                "google-cloud.osconfig-app-control-policies",
                "aws-ssm-windows-feature-inventory",
                "google-cloud.osconfig-windows-inventory",
                "supabase-security-advisor-no-critical-findings",
                "netlify-env-production-secrets-isolated",
                "vercel-production-secrets-separated",
                "google-workspace.chrome-browser-policies",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-11"), data_and_system);

        let dora_logging: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.15")
            .union(&rule_set(&[
                "aws-cloudwatch-app-control-event-logging",
                "azure-monitor-dcr-windows-event-logging",
                "google-cloud.cloud-logging-app-control-events",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-12"), dora_logging);
        assert_eq!(
            rules_with("eu-dora", "RTS-1774-ART-13"),
            rules_with("iso-iec-27001", "A.8.20")
        );
        let in_transit: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.5.14")
            .union(&rule_set(&[
                "aws-dax-encryption",
                "azure-storage-min-tls",
                "azure-storage-secure-transfer",
                "google-cloud.sql-ssl-enforced",
                "supabase-ssl-enforcement-enabled",
                "vercel-tls-certificates-valid",
                "cloudflare-ssl-mode-full-strict",
                "cloudflare-always-use-https",
                "cloudflare-min-tls-version",
                "netlify-site-https-enforced",
                "netlify-site-tls-certificate-valid",
                "heroku-custom-domains-tls-active",
                "heroku-sni-certificates-valid-and-not-expiring",
                "heroku-private-space-tls-cipher-suite-modern",
                "heroku-apps-log-drains-configured-and-encrypted",
                "digitalocean-lb-https-and-redirect",
                "digitalocean-lb-strong-tls-cipher-policy",
                "digitalocean-database-tls-enforced",
                "digitalocean-certificates-valid-and-not-expiring",
                "digitalocean-cdn-custom-domain-tls",
                "digitalocean-app-platform-tls-and-threat-control",
                "mongodb-atlas-tls-min-version-and-ciphers",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-14"), in_transit);
        assert_eq!(
            rules_with("eu-dora", "RTS-1774-ART-16"),
            rule_set(&[
                "ado-advsec-scanning-enabled",
                "github.code-scanning-enabled",
            ])
        );
        assert_eq!(
            rules_with("eu-dora", "RTS-1774-ART-17"),
            rules_with("iso-iec-27001", "A.8.32")
        );
        assert_eq!(
            rules_with("eu-dora", "RTS-1774-ART-20"),
            rule_set(&[
                "ado-users-linked-to-current-people",
                "aws-identity-center-leavers-deactivated",
                "bitbucket-accounts-linked-to-current-people",
                "github.accounts-linked-to-current-people",
                "google-workspace.leavers-suspended",
                "jumpcloud.leavers-suspended",
                "slack.leavers-deactivated",
                "supabase-org-leavers-removed",
                "vercel-leavers-removed",
                "cloudflare-leavers-removed",
                "netlify-leavers-removed",
                "heroku-leavers-removed",
                "render-leavers-removed",
                "mongodb-atlas-leavers-removed",
                "onepassword-enrolment-and-leavers",
                "snowflake.leavers-disabled",
            ])
        );
        let access_control: BTreeSet<&'static str> = rules_with("iso-iec-27001", "A.8.2")
            .union(&rules_with("iso-iec-27001", "A.8.3"))
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rules_with("iso-iec-27001", "A.8.4"))
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rules_with("iso-iec-27001", "A.8.5"))
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rules_with("iso-iec-27001", "A.5.18"))
            .copied()
            .collect::<BTreeSet<_>>()
            .union(&rule_set(&[
                "aws-backup-vault-access-controls",
                "azure-backup-vault-rbac-controls",
                "google-cloud.backupdr-vault-iam-controls",
                "microsoft-entra-id-backup-role-assignment-controls",
            ]))
            .copied()
            .collect();
        assert_eq!(rules_with("eu-dora", "RTS-1774-ART-21"), access_control);

        // Periodic key rotation (neither ART-21 nor ART-33 requires periodic key rotation) and
        // zero-requirement checks carry no eu-dora mapping, and umbrella/testing/HR clauses carry
        // none.
        for excluded in [
            "google-cloud.iam-sa-keys-rotated",
            "azure-defender-alert-notifications",
            "azure-defender-security-contact",
            "email-domain-dmarc-aggregate-report-address",
            "email-domain-dmarc-failure-report-address",
            "email-domain-dmarc-report-destination-authorised",
            "google-cloud.no-default-network",
            "rippling.leavers-have-end-date",
        ] {
            assert!(codes_in(excluded, "eu-dora").is_empty(), "{excluded}");
        }
    }

    #[test]
    fn eu_ai_act_has_no_direct_mappings_across_shipped_tests() {
        // Starter controls that name shipped tests still map to eu-ai-act, so control-based
        // counting would falsely mark requirements tested; by stated rule, every EU AI Act
        // obligation governs an AI system, GPAI model, dataset, AI QMS or regulatory sandbox,
        // which none of the shipped operational cloud, identity, endpoint, DNS or repository
        // checks verify.
        assert!(
            SHIPPED.iter().any(|rule| inherited(rule)
                .iter()
                .any(|(framework, _)| framework == "eu-ai-act")),
            "eu-ai-act: no starter control of a test maps to it"
        );
        for rule in SHIPPED {
            let mapped = codes_in(rule.rule.id, "eu-ai-act");
            assert!(
                mapped.is_empty(),
                "{} must carry no direct eu-ai-act mapping: {mapped:?}",
                rule.rule.id
            );
        }
    }

    #[test]
    fn eu_cra_has_no_direct_mappings_across_shipped_tests() {
        // Starter controls that name shipped tests still map to eu-cra; by stated rule, every
        // Cyber Resilience Act obligation governs products with digital elements placed on the
        // Union market, their Annex I Part I properties, SBOMs and post-market security updates,
        // which none of the shipped operational cloud, identity, endpoint, DNS or repository
        // checks verify.
        assert!(
            SHIPPED.iter().any(|rule| inherited(rule)
                .iter()
                .any(|(framework, _)| framework == "eu-cra")),
            "eu-cra: no starter control of a test maps to it"
        );
        for rule in SHIPPED {
            let mapped = codes_in(rule.rule.id, "eu-cra");
            assert!(
                mapped.is_empty(),
                "{} must carry no direct eu-cra mapping: {mapped:?}",
                rule.rule.id
            );
        }
    }

    #[test]
    fn requirements_follow_pack_order_whatever_order_the_file_lists_them_in() {
        let rule = "github.secret-scanning-enabled";
        let mut shuffled = single_rule_slice(Some(rule));
        let mappings_arr = shuffled["rules"][0]["mappings"].as_array_mut().unwrap();
        mappings_arr.reverse();
        for mapping in mappings_arr {
            mapping["requirements"].as_array_mut().unwrap().reverse();
        }
        let direct = parse(&shuffled.to_string(), SHIPPED).unwrap();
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
                ("eu-nis2", "CIR-11.6.2"),
                ("eu-dora", "RTS-1774-ART-11"),
                ("eu-dora", "RTS-1774-ART-35"),
                ("uk-gdpr", "ART-32"),
            ]
            .map(|(framework, code)| (framework.to_owned(), code.to_owned()))
        );
        assert_eq!(pairs, listed(mappings(), rule));
    }

    #[test]
    fn an_unknown_pack_requirement_section_or_rule_stops_the_start() {
        assert!(loaded().is_ok());
        let slice_with = |base: &Value, edit: fn(&mut Value)| {
            let mut file = base.clone();
            edit(&mut file);
            file.to_string()
        };
        let base = single_rule_slice(None);
        let access_analyzer = single_rule_slice(Some("aws-access-analyzer-enabled"));

        let unknown_code = refused(&slice_with(&base, |file| {
            file["rules"][0]["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push("CC99.9".into());
        }));
        assert!(unknown_code.contains("CC99.9"), "{unknown_code}");
        // A section groups requirements: a test cannot support one.
        assert!(
            refused(&slice_with(&base, |file| {
                file["rules"][0]["mappings"][0]["requirements"][0] = "A.5".into();
            }))
            .contains("A.5")
        );
        let unknown_pack = refused(&slice_with(&base, |file| {
            file["rules"][0]["mappings"][0]["edition"] = "1999".into();
        }));
        assert!(unknown_pack.contains("/1999"), "{unknown_pack}");
        let unknown_rule = refused(&slice_with(&base, |file| {
            file["rules"][0]["rule"] = "planned.rule".into();
        }));
        assert!(unknown_rule.contains("planned.rule"), "{unknown_rule}");
        let twice = refused(&slice_with(&base, |file| {
            let first = file["rules"][0].clone();
            file["rules"].as_array_mut().unwrap().push(first);
        }));
        assert!(twice.contains("twice"), "{twice}");
        let repeated = refused(&slice_with(&base, |file| {
            let code = file["rules"][0]["mappings"][0]["requirements"][0].clone();
            file["rules"][0]["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push(code);
        }));
        assert!(repeated.contains("twice"), "{repeated}");
        // The same pack listed twice for one test, even with other codes.
        let repeated_pack = refused(&slice_with(&access_analyzer, |file| {
            file["rules"][0]["mappings"].as_array_mut().unwrap().push(
                json!({"framework": "iso-iec-27001", "edition": "2022", "requirements": ["A.8.2"]}),
            );
        }));
        assert!(
            repeated_pack.contains("repeated or empty"),
            "{repeated_pack}"
        );
        let empty = refused(&slice_with(&base, |file| {
            file["rules"][0]["mappings"][0]["requirements"] = json!([]);
        }));
        assert!(empty.contains("repeated or empty"), "{empty}");
        for (field, value) in [("file", ""), ("test", ""), ("file", "  "), ("test", " \t")] {
            let mut file = base.clone();
            file["rules"][0]["source"][field] = value.into();
            let missing = refused(&file.to_string());
            assert!(
                missing.contains("research source"),
                "{field} {value:?}: {missing}"
            );
        }
        for review in ["", "   "] {
            let mut file = base.clone();
            file["rules"][0]["review"] = review.into();
            let unreviewed = refused(&file.to_string());
            assert!(
                unreviewed.contains("review note"),
                "{review:?}: {unreviewed}"
            );
        }
        assert!(
            refused(&slice_with(&base, |file| {
                file["rules"][0].as_object_mut().unwrap().remove("review");
            }))
            .contains("malformed")
        );
        let format = refused(&slice_with(&base, |file| file["formatVersion"] = 2.into()));
        assert!(format.contains("unsupported format version"), "{format}");
        let version = refused(&slice_with(&base, |file| file["version"] = 0.into()));
        assert!(version.contains("version must be positive"), "{version}");
        assert!(parse("{}", SHIPPED).is_err());
        assert!(
            crate::test_catalog::ensure_direct_valid(
                SHIPPED,
                &slice_with(&base, |file| {
                    file["rules"][0]["mappings"][0]["edition"] = "1999".into();
                })
            )
            .is_err()
        );
        assert!(crate::test_catalog::ensure_direct_valid(SHIPPED, &base.to_string()).is_ok());
    }

    #[test]
    fn a_rule_the_file_does_not_list_supports_nothing() {
        let rule = "github.change-approval";
        assert!(!mappings().of(rule).is_empty());
        let without = single_rule_slice(Some("email-domain-spf-record-published")).to_string();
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
            ("azure-vm-os-version-and-eol", &["ISM-1501"]),
            ("azure-vm-os-release-currency", &["ISM-1407"]),
            ("azure-backup-coverage-and-jobs", &["ISM-1511"]),
            ("azure-backup-restore-jobs", &["ISM-1515"]),
            ("azure-backup-vault-immutability-lock", &["ISM-1708"]),
            ("azure-backup-vault-security-and-resilience", &["ISM-1811"]),
            ("azure-unsupported-online-service-runtimes", &["ISM-1905"]),
            ("azure-defender-alerts-timely-triage", &["ISM-1228"]),
            (
                "azure-event-log-immutability-and-access-protection",
                &["ISM-1815"],
            ),
            (
                "azure-monitor-server-log-collection-and-alerts",
                &["ISM-1906", "ISM-1907"],
            ),
            (
                "microsoft-entra-id-backup-role-assignment-controls",
                &[
                    "ISM-1705", "ISM-1706", "ISM-1707", "ISM-1812", "ISM-1813", "ISM-1814",
                ],
            ),
            (
                "microsoft-entra-id-device-os-version-inventory",
                &["ISM-1501"],
            ),
            (
                "microsoft-entra-id-device-os-release-currency",
                &["ISM-1407"],
            ),
            ("microsoft-entra-id-m365-backup-policies", &["ISM-1511"]),
            (
                "microsoft-entra-id-m365-backup-restore-sessions",
                &["ISM-1515"],
            ),
            ("microsoft-entra-id-risk-detections-triaged", &["ISM-1228"]),
            (
                "google-workspace.chrome-browser-policies",
                &["ISM-1412", "ISM-1485", "ISM-1486", "ISM-1585"],
            ),
            ("google-workspace.chromeos-mobile-os-eol", &["ISM-1501"]),
            (
                "google-workspace.chromeos-mobile-os-release-currency",
                &["ISM-1407"],
            ),
            (
                "google-workspace.chrome-browser-version-extensions",
                &["ISM-1704"],
            ),
            (
                "google-workspace.alert-center-alerts-triaged",
                &["ISM-1228"],
            ),
        ];
        for &(rule, ism_codes) in expected {
            let actual: BTreeSet<&str> = mappings()
                .of(rule)
                .iter()
                .filter(|supported| supported.framework == "au-essential-eight")
                .map(|supported| supported.identifier)
                .collect();
            let want: BTreeSet<&str> = ism_codes.iter().copied().collect();
            assert_eq!(actual, want, "{rule}");
        }
        assert_eq!(
            direct_codes("azure-defender-alerts-timely-triage"),
            codes(&[("au-essential-eight", "ISM-1228")])
        );
        assert!(
            !direct_codes("azure-defender-alerts-timely-triage")
                .contains(&("aicpa-soc2-security".to_owned(), "CC7.3".to_owned()))
        );

        // Excluded manual/non-automatable ISM controls and still-manual E8-CC cross-cutting
        // controls (ISM-0123, ISM-0140) must not be directly mapped by any shipped test. The
        // eight automated E8-CC controls (ISM-0109, ISM-1228, ISM-1807, ISM-1808, ISM-1815,
        // ISM-1819, ISM-1906, ISM-1907) are directly mapped by the AWS, Azure, CrowdStrike
        // Falcon, Entra ID, Google Workspace, and Microsoft Defender for Endpoint checks.
        let pack = catalogue::find("au-essential-eight", "2023-11-ism-2026.09.4").unwrap();
        let automated_e8_cc: BTreeSet<&str> = [
            "ISM-0109", "ISM-1228", "ISM-1807", "ISM-1808", "ISM-1815", "ISM-1819", "ISM-1906",
            "ISM-1907",
        ]
        .into_iter()
        .collect();
        let mut forbidden: BTreeSet<&str> =
            ["ISM-1810", "ISM-1582", "ISM-1676", "ISM-1890", "ISM-1703"]
                .into_iter()
                .collect();
        for requirement in &pack.file.requirements {
            if requirement.parent.as_deref() == Some("E8-CC")
                && !automated_e8_cc.contains(requirement.identifier.as_str())
            {
                forbidden.insert(requirement.identifier.as_str());
            }
        }
        for unmapped in ["ISM-0123", "ISM-0140"] {
            assert!(
                forbidden.contains(unmapped),
                "{unmapped} must remain in forbidden E8-CC codes"
            );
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
        assert_eq!(e8_covered.len(), 51, "{e8_covered:?}");

        // Keep requirements.json strictly ordered by rule identifier so each connector's entries
        // remain within its own block for clean merges.
        let file = shipped_file();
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
            ("aws-ssm-os-version-and-eol", &["ISM-1501"]),
            ("aws-ssm-os-release-currency", &["ISM-1407"]),
            ("aws-backup-plan-coverage-and-jobs", &["ISM-1511"]),
            ("aws-backup-restore-testing", &["ISM-1515"]),
            ("aws-backup-vault-lock-immutability", &["ISM-1708"]),
            ("aws-backup-vault-security-and-resilience", &["ISM-1811"]),
            ("aws-cloudwatch-app-control-event-logging", &["ISM-1660"]),
            ("aws-s3-object-lock-compliance", &["ISM-1708"]),
            ("aws-unsupported-online-service-runtimes", &["ISM-1905"]),
            ("aws-cloudtrail-log-protection", &["ISM-1815"]),
            ("aws-cloudwatch-log-group-protection", &["ISM-1815"]),
            (
                "aws-cloudwatch-server-log-forwarding-and-alerts",
                &["ISM-1906", "ISM-1907"],
            ),
            (
                "aws-guardduty-runtime-and-server-coverage",
                &["ISM-1906", "ISM-1907"],
            ),
            ("aws-security-findings-timely-triage", &["ISM-1228"]),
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
            ("google-cloud.vm-os-version-and-eol", &["ISM-1501"]),
            ("google-cloud.vm-os-release-currency", &["ISM-1407"]),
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
            ("google-cloud.scc-threat-findings-triaged", &["ISM-1228"]),
            (
                "google-cloud.logging-sinks-and-alerts",
                &["ISM-1906", "ISM-1907"],
            ),
            (
                "google-cloud.logging-bucket-and-sink-immutability",
                &["ISM-1815"],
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
        assert_eq!(aws_gcp_e8.len(), 35, "{aws_gcp_e8:?}");

        assert_eq!(
            direct_codes("aws-security-findings-timely-triage"),
            codes(&[("au-essential-eight", "ISM-1228")])
        );
        assert!(
            !direct_codes("aws-security-findings-timely-triage")
                .contains(&("aicpa-soc2-security".to_owned(), "CC7.3".to_owned()))
        );
        assert_eq!(
            direct_codes("google-cloud.scc-threat-findings-triaged"),
            codes(&[("au-essential-eight", "ISM-1228")])
        );
        for log_protection_rule in [
            "aws-cloudtrail-log-protection",
            "aws-cloudwatch-log-group-protection",
            "google-cloud.logging-bucket-and-sink-immutability",
        ] {
            assert_eq!(
                codes_in(log_protection_rule, "aicpa-soc2-security"),
                BTreeSet::from(["CC6.1".to_owned()]),
                "{log_protection_rule}"
            );
            assert_eq!(
                codes_in(log_protection_rule, "eu-nis2"),
                BTreeSet::from(["CIR-11.3.2".to_owned()]),
                "{log_protection_rule}"
            );
        }

        // GCP OS Config inventory does not expose Windows Optional Features like PowerShell 2.0.
        assert!(
            !direct_codes("google-cloud.osconfig-windows-inventory")
                .contains(&(E8.to_owned(), "ISM-1621".to_owned()))
        );

        // Total tested Essential Eight requirements across AWS, Google Cloud, Azure, Entra ID,
        // Google Workspace, CrowdStrike Falcon, Microsoft Defender for Endpoint (E8-CC), and
        // existing MFA checks reaches 51.
        let tested_e8: BTreeSet<String> = SHIPPED
            .iter()
            .flat_map(|rule| mappings().of(rule.rule.id))
            .filter(|supported| supported.framework == E8)
            .map(|supported| supported.identifier.to_owned())
            .collect();
        assert_eq!(tested_e8.len(), 51, "{tested_e8:?}");

        // Manual-only and out-of-scope controls (ISM-1810, ISM-1582, ISM-1676, ISM-1890,
        // ISM-1703, and still-manual E8-CC controls ISM-0123, ISM-0140) remain unmapped.
        for excluded in [
            "ISM-1810", "ISM-1582", "ISM-1676", "ISM-1890", "ISM-1703", "ISM-0123", "ISM-0140",
        ] {
            assert!(!tested_e8.contains(excluded), "{excluded} must stay manual");
        }
    }

    #[test]
    fn aws_and_google_cloud_entries_stay_sorted_within_their_connector_blocks() {
        let file = shipped_file();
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

    #[test]
    fn us_packs_carry_only_reviewed_direct_mappings() {
        // Direct test mappings for the ten US packs are added only after test-by-test review;
        // starter controls that name shipped tests do not make those tests count directly for
        // the US packs.
        let us_packs = [
            "nist-csf",
            "nist-sp-800-53",
            "nist-sp-800-171",
            "cmmc",
            "fedramp",
            "nist-ai-rmf",
            "hipaa-security-rule",
            "ccpa-cpra",
            "nydfs-500",
            "ftc-safeguards",
        ];
        for framework in us_packs {
            assert!(
                SHIPPED.iter().any(|rule| inherited(rule)
                    .iter()
                    .any(|(mapped_to, _)| mapped_to == framework)),
                "{framework}: no starter control of a test maps to it"
            );
        }
        let expected_knowbe4_us = [
            ("nist-csf", "PR.AT-01"),
            ("nist-sp-800-53", "AT-2"),
            ("nist-sp-800-171", "03.02.01"),
            ("cmmc", "AT.L2-3.2.1"),
            ("hipaa-security-rule", "164.308(a)(5)(i)"),
        ];
        let expected_knowbe4_set = codes(&expected_knowbe4_us);
        for rule in SHIPPED {
            let mapped: BTreeSet<(String, String)> = direct_codes(rule.rule.id)
                .into_iter()
                .filter(|(framework, _)| us_packs.contains(&framework.as_str()))
                .collect();
            if rule.rule.id == "knowbe4-training-completion" {
                assert_eq!(mapped, expected_knowbe4_set, "{}", rule.rule.id);
            } else {
                assert!(mapped.is_empty(), "{}: {mapped:?}", rule.rule.id);
            }
        }
        for (framework, code) in expected_knowbe4_us {
            assert_eq!(
                rules_with(framework, code),
                rule_set(&["knowbe4-training-completion"]),
                "{framework} {code}"
            );
        }
        let mapped_us_packs: BTreeSet<&str> = expected_knowbe4_us
            .iter()
            .map(|(framework, _)| *framework)
            .collect();
        for unmapped in [
            "fedramp",
            "nist-ai-rmf",
            "ccpa-cpra",
            "nydfs-500",
            "ftc-safeguards",
        ] {
            assert!(
                us_packs.contains(&unmapped),
                "{unmapped} missing from us_packs"
            );
            assert!(
                !mapped_us_packs.contains(unmapped),
                "{unmapped} must stay unmapped across shipped tests"
            );
        }
    }

    #[test]
    fn ian_526_essential_eight_cross_cutting_candidates_stay_unmapped_with_documented_review_notes()
    {
        let file = shipped_file();
        let review_of = |rule_id: &str| -> &str {
            file.rules
                .iter()
                .find(|entry| entry.rule == rule_id)
                .unwrap_or_else(|| panic!("missing rule {rule_id} in requirements.json"))
                .review
                .as_str()
        };

        for rule in [
            "aws-guardduty-enabled",
            "azure-defender-plans-enabled",
            "google-cloud.scc-threat-detection-enabled",
        ] {
            assert!(
                find(SHIPPED, rule).is_some(),
                "{rule} is missing from SHIPPED"
            );
            let mapped = codes_in(rule, "au-essential-eight");
            assert!(
                mapped.is_empty(),
                "{rule} must have no au-essential-eight mappings: {mapped:?}"
            );
            let review = review_of(rule);
            for code in ["ISM-1906", "ISM-1907"] {
                assert!(
                    review.contains(code),
                    "{rule} review note must cite {code}: {review}"
                );
            }
        }

        let expected_vuln_e8: BTreeSet<String> = ["ISM-1698", "ISM-1700", "ISM-1701", "ISM-1702"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        for rule in [
            "aws-inspector-scanning-coverage",
            "azure-defender-vulnerability-scanning-coverage",
            "google-cloud.vulnerability-scanning-cadence",
        ] {
            assert!(
                find(SHIPPED, rule).is_some(),
                "{rule} is missing from SHIPPED"
            );
            let mapped = codes_in(rule, "au-essential-eight");
            assert_eq!(mapped, expected_vuln_e8, "{rule}");
            for rejected in ["ISM-1807", "ISM-1808"] {
                assert!(
                    !mapped.contains(rejected),
                    "{rule} must not map {rejected}: {mapped:?}"
                );
            }
            let review = review_of(rule);
            for code in ["ISM-1807", "ISM-1808"] {
                assert!(
                    review.contains(code),
                    "{rule} review note must cite {code}: {review}"
                );
            }
        }
    }

    #[test]
    fn crowdstrike_falcon_essential_eight_checks_have_strict_direct_mappings() {
        assert_eq!(
            direct_codes("crowdstrike-falcon-alerts-triaged"),
            codes(&[("au-essential-eight", "ISM-1228")])
        );
        assert!(
            !direct_codes("crowdstrike-falcon-alerts-triaged")
                .contains(&("aicpa-soc2-security".to_owned(), "CC7.3".to_owned()))
        );

        assert_eq!(
            direct_codes("crowdstrike-falcon-discover-asset-discovery"),
            codes(&[("au-essential-eight", "ISM-1807")])
        );
        for omitted in [("iso-iec-27001", "A.5.9"), ("eu-nis2", "CIR-12.4.1")] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                !direct_codes("crowdstrike-falcon-discover-asset-discovery").contains(&pair),
                "crowdstrike-falcon-discover-asset-discovery must not map {pair:?}"
            );
        }

        assert!(
            mappings()
                .of("crowdstrike-falcon-edr-telemetry-coverage")
                .is_empty()
        );
        assert!(direct_codes("crowdstrike-falcon-edr-telemetry-coverage").is_empty());
        for omitted in ["ISM-0109", "ISM-1906", "ISM-1907"] {
            let pair = ("au-essential-eight".to_owned(), omitted.to_owned());
            assert!(
                !direct_codes("crowdstrike-falcon-edr-telemetry-coverage").contains(&pair),
                "crowdstrike-falcon-edr-telemetry-coverage must not map {pair:?}"
            );
        }

        assert!(
            mappings()
                .of("crowdstrike-falcon-sensor-uninstall-protection")
                .is_empty()
        );
        assert!(direct_codes("crowdstrike-falcon-sensor-uninstall-protection").is_empty());
        for omitted in [
            ("au-essential-eight", "ISM-1815"),
            ("aicpa-soc2-security", "CC6.8"),
            ("iso-iec-27001", "A.8.7"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                !direct_codes("crowdstrike-falcon-sensor-uninstall-protection").contains(&pair),
                "crowdstrike-falcon-sensor-uninstall-protection must not map {pair:?}"
            );
        }

        assert_eq!(
            direct_codes("crowdstrike-falcon-spotlight-scanner-active"),
            codes(&[
                ("aicpa-soc2-security", "CC7.1"),
                ("iso-iec-27001", "A.8.8"),
                ("au-essential-eight", "ISM-1808"),
                ("eu-nis2", "CIR-6.10.1"),
                ("eu-dora", "RTS-1774-ART-10"),
                ("eu-dora", "RTS-1774-ART-34"),
            ])
        );
    }

    #[test]
    fn knowbe4_training_completion_maps_strictly_direct_training_requirements() {
        let rule = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "knowbe4-training-completion")
            .expect("knowbe4-training-completion missing from SHIPPED");
        assert_eq!(
            direct_codes(rule.rule.id),
            codes(&[
                ("aicpa-soc2-security", "CC1.4"),
                ("iso-iec-27001", "A.6.3"),
                ("tr-big-rehberi", "3.5.2.1"),
                ("eu-nis2", "ART-21(2)(g)"),
                ("nist-csf", "PR.AT-01"),
                ("nist-sp-800-53", "AT-2"),
                ("nist-sp-800-171", "03.02.01"),
                ("cmmc", "AT.L2-3.2.1"),
                ("hipaa-security-rule", "164.308(a)(5)(i)"),
            ])
        );
        for omitted in [
            ("aicpa-soc2-security", "CC2.2"),
            ("iso-iec-27001", "7"),
            ("eu-gdpr", "ART-39"),
            ("eu-nis2", "ART-20(2)"),
            ("eu-nis2", "CIR-8.1"),
            ("eu-nis2", "CIR-8.2"),
            ("nist-sp-800-53", "AT-4"),
            ("fedramp", "KSI-CED-RAT"),
            ("ccpa-cpra", "CCR-7100"),
            ("nydfs-500", "500.14(a)(3)"),
            ("ftc-safeguards", "314.4(e)(1)"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                inherited(rule).contains(&pair),
                "expected awareness-training starter control to inherit {pair:?}"
            );
            assert!(
                !direct_codes(rule.rule.id).contains(&pair),
                "knowbe4-training-completion must not inherit {pair:?}"
            );
        }
        for excluded_us in [
            ("nist-csf", "PR.AT-02"),
            ("nist-sp-800-53", "AT-3"),
            ("nist-sp-800-171", "03.02.02"),
            ("cmmc", "AT.L2-3.2.2"),
            ("cmmc", "AT.L2-3.2.3"),
            ("hipaa-security-rule", "164.308(a)(5)(ii)(A)"),
        ] {
            let pair = (excluded_us.0.to_owned(), excluded_us.1.to_owned());
            assert!(
                !direct_codes(rule.rule.id).contains(&pair),
                "knowbe4-training-completion must not map role-based or topic-specific {pair:?}"
            );
        }
    }

    #[test]
    fn m365_checks_carry_their_direct_gdpr_uk_gdpr_kvkk_and_nis2_mappings() {
        assert_eq!(
            direct_codes("microsoft-entra-id-m365-sharepoint-external-sharing"),
            codes(&[
                ("aicpa-soc2-security", "CC6.1"),
                ("aicpa-soc2-security", "CC6.7"),
                ("iso-iec-27001", "A.8.3"),
                ("iso-iec-27001", "A.8.12"),
                ("eu-gdpr", "ART-32"),
                ("tr-kvkk", "MADDE-12-1"),
                ("eu-nis2", "CIR-11.2.2"),
                ("eu-dora", "RTS-1774-ART-11"),
                ("eu-dora", "RTS-1774-ART-21"),
                ("eu-dora", "RTS-1774-ART-33"),
                ("eu-dora", "RTS-1774-ART-35"),
                ("uk-gdpr", "ART-32"),
            ])
        );
        assert_eq!(
            direct_codes("microsoft-entra-id-m365-audit-log-activity"),
            codes(&[
                ("iso-iec-27001", "A.8.15"),
                ("eu-gdpr", "ART-32"),
                ("tr-kvkk", "MADDE-12-1"),
                ("eu-nis2", "CIR-3.2.1"),
                ("eu-dora", "RTS-1774-ART-12"),
                ("eu-dora", "RTS-1774-ART-34"),
                ("uk-gdpr", "ART-32"),
            ])
        );
        assert_eq!(
            direct_codes("microsoft-entra-id-m365-secure-score-controls"),
            codes(&[
                ("aicpa-soc2-security", "CC7.1"),
                ("iso-iec-27001", "A.8.9"),
                ("eu-gdpr", "ART-32"),
                ("eu-nis2", "CIR-6.3.1"),
                ("uk-gdpr", "ART-32"),
            ])
        );
        assert!(
            mappings()
                .of("microsoft-entra-id-m365-security-alerts-triage")
                .is_empty()
        );

        let alerts_triage = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "microsoft-entra-id-m365-security-alerts-triage")
            .expect("microsoft-entra-id-m365-security-alerts-triage missing from SHIPPED");
        for omitted in [
            ("aicpa-soc2-security", "CC7.3"),
            ("au-essential-eight", "ISM-1228"),
            ("eu-gdpr", "ART-32"),
            ("uk-gdpr", "ART-32"),
            ("tr-kvkk", "MADDE-12-1"),
            ("eu-nis2", "CIR-3.2.1"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                inherited(alerts_triage).contains(&pair),
                "expected logging-and-monitoring starter control to inherit {pair:?}"
            );
            assert!(
                !direct_codes(alerts_triage.rule.id).contains(&pair),
                "microsoft-entra-id-m365-security-alerts-triage must not inherit {pair:?}"
            );
        }

        let secure_score = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "microsoft-entra-id-m365-secure-score-controls")
            .expect("microsoft-entra-id-m365-secure-score-controls missing from SHIPPED");
        for omitted in [("tr-kvkk", "MADDE-12-1"), ("eu-nis2", "CIR-3.2.1")] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                inherited(secure_score).contains(&pair),
                "expected logging-and-monitoring starter control to inherit {pair:?}"
            );
            assert!(
                !direct_codes(secure_score.rule.id).contains(&pair),
                "microsoft-entra-id-m365-secure-score-controls must not inherit {pair:?}"
            );
        }
        let madde_12_3 = ("tr-kvkk".to_owned(), "MADDE-12-3".to_owned());
        assert!(
            !direct_codes(secure_score.rule.id).contains(&madde_12_3),
            "microsoft-entra-id-m365-secure-score-controls must not carry tr-kvkk MADDE-12-3"
        );
    }

    #[test]
    fn snyk_rules_map_strictly_direct_vulnerability_management_requirements() {
        let expected = codes(&[
            ("aicpa-soc2-security", "CC7.1"),
            ("iso-iec-27001", "A.8.8"),
            ("eu-nis2", "CIR-6.10.1"),
            ("eu-dora", "RTS-1774-ART-10"),
            ("eu-dora", "RTS-1774-ART-34"),
        ]);
        for rule_id in [
            "snyk.critical-high-within-sla",
            "snyk.repositories-monitored",
        ] {
            assert!(
                find(SHIPPED, rule_id).is_some(),
                "{rule_id} missing from SHIPPED"
            );
            assert_eq!(direct_codes(rule_id), expected, "{rule_id}");
            for omitted in [
                ("eu-gdpr", "ART-32"),
                ("uk-gdpr", "ART-32"),
                ("tr-kvkk", "MADDE-12-1"),
                ("eu-dora", "RTS-1774-ART-16"),
            ] {
                let pair = (omitted.0.to_owned(), omitted.1.to_owned());
                assert!(
                    !direct_codes(rule_id).contains(&pair),
                    "{rule_id} must not carry {pair:?}"
                );
            }
        }
    }

    #[test]
    fn tenable_vm_and_qualys_vmdr_rules_map_strictly_direct_vulnerability_management_requirements()
    {
        let expected = codes(&[
            ("aicpa-soc2-security", "CC7.1"),
            ("iso-iec-27001", "A.8.8"),
            ("eu-nis2", "CIR-6.10.1"),
            ("eu-dora", "RTS-1774-ART-10"),
            ("eu-dora", "RTS-1774-ART-34"),
        ]);
        for rule_id in [
            "tenable-vm.assets-scanned",
            "tenable-vm.critical-high-within-sla",
            "qualys-vmdr.hosts-scanned",
            "qualys-vmdr.critical-high-within-sla",
        ] {
            assert!(
                find(SHIPPED, rule_id).is_some(),
                "{rule_id} missing from SHIPPED"
            );
            assert_eq!(direct_codes(rule_id), expected, "{rule_id}");
            for omitted in [
                ("eu-gdpr", "ART-32"),
                ("uk-gdpr", "ART-32"),
                ("tr-kvkk", "MADDE-12-1"),
                ("eu-dora", "RTS-1774-ART-16"),
            ] {
                let pair = (omitted.0.to_owned(), omitted.1.to_owned());
                assert!(
                    !direct_codes(rule_id).contains(&pair),
                    "{rule_id} must not carry {pair:?}"
                );
            }
        }
    }

    #[test]
    fn people_joins_rules_map_strictly_direct_screening_and_training_requirements() {
        let bg = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "people-joins-background-check-before-start")
            .expect("people-joins-background-check-before-start missing from SHIPPED");
        assert_eq!(
            direct_codes(bg.rule.id),
            codes(&[
                ("aicpa-soc2-security", "CC1.4"),
                ("iso-iec-27001", "A.6.1"),
                ("tr-big-rehberi", "3.5.1.1"),
                ("eu-nis2", "CIR-10.2.1"),
            ])
        );
        for omitted in [
            ("eu-nis2", "CIR-10.1.2"),
            ("eu-nis2", "CIR-10.2.2"),
            ("eu-nis2", "CIR-10.2.3"),
            ("eu-dora", "RTS-1774-ART-19"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                inherited(bg).contains(&pair),
                "expected background-checks starter control to inherit {pair:?}"
            );
            assert!(
                !direct_codes(bg.rule.id).contains(&pair),
                "people-joins-background-check-before-start must not inherit {pair:?}"
            );
        }

        for rule_id in [
            "people-joins-training-completed-on-hire",
            "people-joins-training-completed-annually",
        ] {
            let rule = SHIPPED
                .iter()
                .find(|entry| entry.rule.id == rule_id)
                .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED"));
            assert_eq!(
                direct_codes(rule.rule.id),
                codes(&[
                    ("aicpa-soc2-security", "CC1.4"),
                    ("iso-iec-27001", "A.6.3"),
                    ("tr-big-rehberi", "3.5.2.1"),
                ]),
                "{rule_id}"
            );
            for omitted in [
                ("aicpa-soc2-security", "CC2.2"),
                ("iso-iec-27001", "7"),
                ("eu-gdpr", "ART-39"),
            ] {
                let pair = (omitted.0.to_owned(), omitted.1.to_owned());
                assert!(
                    inherited(rule).contains(&pair),
                    "expected awareness-training starter control to inherit {pair:?}"
                );
                assert!(
                    !direct_codes(rule.rule.id).contains(&pair),
                    "{rule_id} must not inherit {pair:?}"
                );
            }
        }
    }

    #[test]
    fn entra_risk_detections_and_intune_tamper_protection_carry_only_direct_mappings() {
        // Entra ID Protection risk-detection triage directly evidences Essential Eight ISM-1228
        // only; it does not directly map SOC 2 CC7.3 (inherited through starter controls) because
        // confirmedCompromised detections pass without verifying remediation action.
        assert_eq!(
            direct_codes("microsoft-entra-id-risk-detections-triaged"),
            codes(&[("au-essential-eight", "ISM-1228")])
        );
        let risk_detections = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "microsoft-entra-id-risk-detections-triaged")
            .expect("microsoft-entra-id-risk-detections-triaged missing from SHIPPED");
        let cc7_3 = ("aicpa-soc2-security".to_owned(), "CC7.3".to_owned());
        assert!(
            inherited(risk_detections).contains(&cc7_3),
            "expected starter controls to inherit SOC 2 CC7.3"
        );
        assert!(
            !direct_codes(risk_detections.rule.id).contains(&cc7_3),
            "microsoft-entra-id-risk-detections-triaged must not directly map SOC 2 CC7.3"
        );

        // Intune Defender Tamper Protection locks local Defender Antivirus settings only and
        // verifies no Windows Event Log protection, SIEM/archive immutability, or vulnerability
        // monitoring, so it carries no direct framework mappings (retaining starter-control links
        // in library.json).
        assert!(
            mappings()
                .of("microsoft-intune.defender-tamper-protection")
                .is_empty()
        );
        let tamper = SHIPPED
            .iter()
            .find(|rule| rule.rule.id == "microsoft-intune.defender-tamper-protection")
            .expect("microsoft-intune.defender-tamper-protection missing from SHIPPED");
        for omitted in [
            ("au-essential-eight", "ISM-1815"),
            ("iso-iec-27001", "A.8.15"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                inherited(tamper).contains(&pair),
                "expected logging-and-monitoring starter control to inherit {pair:?}"
            );
        }
    }

    #[test]
    fn jira_and_linear_access_request_and_change_rules_map_strictly_separate_requirements() {
        let access_expected = codes(&[
            ("aicpa-soc2-security", "CC6.2"),
            ("iso-iec-27001", "A.5.18"),
            ("eu-nis2", "CIR-11.2.2"),
            ("eu-dora", "RTS-1774-ART-21"),
            ("eu-dora", "RTS-1774-ART-33"),
        ]);
        let change_expected = codes(&[
            ("aicpa-soc2-security", "CC8.1"),
            ("iso-iec-27001", "A.5.3"),
            ("iso-iec-27001", "A.8.32"),
            ("eu-nis2", "CIR-1.2.5"),
            ("eu-nis2", "CIR-6.4.1"),
            ("eu-dora", "RTS-1774-ART-17"),
            ("eu-dora", "RTS-1774-ART-38"),
        ]);

        for rule_id in [
            "jira.access-request-approvals",
            "linear.access-request-approvals",
        ] {
            let rule = SHIPPED
                .iter()
                .find(|entry| entry.rule.id == rule_id)
                .unwrap_or_else(|| panic!("{rule_id} missing from SHIPPED"));
            let mapped = direct_codes(rule.rule.id);
            assert_eq!(mapped, access_expected, "{rule_id}");
            for change_code in &change_expected {
                assert!(
                    !mapped.contains(change_code),
                    "{rule_id} must not map change requirement {change_code:?}"
                );
            }
            for excluded in [
                ("aicpa-soc2-security", "CC6.3"),
                ("iso-iec-27001", "A.5.16"),
                ("eu-gdpr", "ART-32"),
                ("uk-gdpr", "ART-32"),
            ] {
                let pair = (excluded.0.to_owned(), excluded.1.to_owned());
                assert!(
                    !mapped.contains(&pair),
                    "{rule_id} must not map excluded requirement {pair:?}"
                );
            }
        }

        for rule_id in [
            "jira.change-and-access-approvals",
            "linear.change-and-access-approvals",
        ] {
            let mapped = direct_codes(rule_id);
            assert_eq!(mapped, change_expected, "{rule_id}");
            for access_code in &access_expected {
                assert!(
                    !mapped.contains(access_code),
                    "{rule_id} must not map access requirement {access_code:?}"
                );
            }
        }
    }

    #[test]
    fn google_cloud_ian_218_critical_tests_match_aws_counterparts_and_document_exceptions() {
        let file = shipped_file();
        let review_of = |rule_id: &str| -> &str {
            file.rules
                .iter()
                .find(|entry| entry.rule == rule_id)
                .unwrap_or_else(|| panic!("missing rule {rule_id} in requirements.json"))
                .review
                .as_str()
        };

        for (gcp_rule, peer_rule) in [
            (
                "google-cloud.run-no-public-invoker",
                "aws-lambda-function-url-auth",
            ),
            (
                "google-cloud.functions-no-public-invoker",
                "aws-lambda-function-url-auth",
            ),
            (
                "google-cloud.bq-dataset-not-public",
                "aws-s3-account-public-access-block",
            ),
            (
                "google-cloud.bq-dataset-not-public",
                "google-cloud.bucket-not-public",
            ),
            ("google-cloud.kms-key-not-public", "aws-kms-keys-not-public"),
            (
                "google-cloud.audit-logs-data-access",
                "aws-cloudtrail-all-regions",
            ),
            (
                "google-cloud.fw-no-public-all-ports",
                "aws-ec2-no-admin-ports-open",
            ),
            (
                "google-cloud.fw-no-public-all-ports",
                "google-cloud.fw-no-public-ssh",
            ),
            (
                "google-cloud.iam-sa-no-admin-roles",
                "aws-iam-no-full-admin-custom-policies",
            ),
            (
                "google-cloud.iam-sa-no-admin-roles",
                "google-cloud.iam-basic-roles-not-used",
            ),
        ] {
            assert!(
                find(SHIPPED, gcp_rule).is_some(),
                "{gcp_rule} is missing from SHIPPED"
            );
            assert!(
                find(SHIPPED, peer_rule).is_some(),
                "{peer_rule} is missing from SHIPPED"
            );
            assert_eq!(
                direct_codes(gcp_rule),
                direct_codes(peer_rule),
                "{gcp_rule} must match peer {peer_rule}"
            );
        }

        // Cloud Run and HTTP Cloud Functions inspect internet-facing HTTP ingress boundaries in
        // addition to IAM invocation policies, so they differ from resource-policy-only
        // aws-lambda-not-public solely by SOC 2 CC6.6 and document that difference in review.
        assert!(
            find(SHIPPED, "aws-lambda-not-public").is_some(),
            "aws-lambda-not-public is missing from SHIPPED"
        );
        let lambda_not_public = direct_codes("aws-lambda-not-public");
        let cc6_6 = codes(&[("aicpa-soc2-security", "CC6.6")]);
        for gcp_rule in [
            "google-cloud.run-no-public-invoker",
            "google-cloud.functions-no-public-invoker",
        ] {
            let gcp_codes = direct_codes(gcp_rule);
            let only_in_gcp: BTreeSet<_> =
                gcp_codes.difference(&lambda_not_public).cloned().collect();
            let only_in_aws: Vec<_> = lambda_not_public.difference(&gcp_codes).cloned().collect();
            assert_eq!(
                only_in_gcp, cc6_6,
                "{gcp_rule} must differ from aws-lambda-not-public only by CC6.6"
            );
            assert!(
                only_in_aws.is_empty(),
                "{gcp_rule} is missing aws-lambda-not-public mappings: {only_in_aws:?}"
            );
            let review = review_of(gcp_rule);
            for term in ["CC6.6", "aws-lambda-not-public"] {
                assert!(
                    review.contains(term),
                    "{gcp_rule} review note must cite {term}: {review}"
                );
            }
        }

        // Cloud SQL automated backups verifies instance backup configuration rather than completed
        // backup runs or incident recovery, matching heroku-postgres-production-tier-rollback-capable
        // and documenting why SOC 2 CC7.5 and Essential Eight ISM-1511 stay omitted.
        let sql_backups = "google-cloud.sql-automated-backups";
        let sql_peer = "heroku-postgres-production-tier-rollback-capable";
        assert!(
            find(SHIPPED, sql_backups).is_some(),
            "{sql_backups} is missing from SHIPPED"
        );
        assert!(
            find(SHIPPED, sql_peer).is_some(),
            "{sql_peer} is missing from SHIPPED"
        );
        let sql_codes = direct_codes(sql_backups);
        assert_eq!(
            sql_codes,
            direct_codes(sql_peer),
            "{sql_backups} must match {sql_peer}"
        );
        for omitted in [
            ("aicpa-soc2-security", "CC7.5"),
            ("au-essential-eight", "ISM-1511"),
        ] {
            let pair = (omitted.0.to_owned(), omitted.1.to_owned());
            assert!(
                !sql_codes.contains(&pair),
                "{sql_backups} must omit {pair:?}"
            );
        }
        let sql_review = review_of(sql_backups);
        for code in ["CC7.5", "ISM-1511"] {
            assert!(
                sql_review.contains(code),
                "{sql_backups} review note must cite {code}: {sql_review}"
            );
        }
    }

    #[test]
    fn alert_triage_checks_omit_soc2_cc7_3_consistently_with_documented_review_notes() {
        let cc7_3_rules = rules_with("aicpa-soc2-security", "CC7.3");
        assert!(
            cc7_3_rules.is_empty(),
            "shipped alert-triage tests must not directly map SOC 2 CC7.3: {cc7_3_rules:?}"
        );

        let file = shipped_file();
        assert!(
            file.note.contains("CC7.3"),
            "requirements.json top-level note must document the SOC 2 CC7.3 rule: {}",
            file.note
        );
        let review_of = |rule_id: &str| -> &str {
            file.rules
                .iter()
                .find(|entry| entry.rule == rule_id)
                .unwrap_or_else(|| panic!("missing rule {rule_id} in requirements.json"))
                .review
                .as_str()
        };

        let ism_1228_rules = rules_with("au-essential-eight", "ISM-1228");
        assert!(
            !ism_1228_rules.is_empty(),
            "expected at least one shipped Essential Eight ISM-1228 alert-triage rule"
        );
        for required in [
            "google-workspace.alert-center-alerts-triaged",
            "azure-defender-alerts-timely-triage",
        ] {
            assert!(
                ism_1228_rules.contains(required),
                "{required} must carry au-essential-eight ISM-1228"
            );
        }
        let reference_triage = "azure-defender-alerts-timely-triage";
        let reference_codes = direct_codes(reference_triage);
        for &rule in &ism_1228_rules {
            if rule != reference_triage {
                assert_eq!(
                    direct_codes(rule),
                    reference_codes,
                    "{rule} must carry the same direct mappings as peer {reference_triage}"
                );
            }
            let review = review_of(rule);
            assert!(
                review.contains("CC7.3"),
                "{rule} review note must cite CC7.3: {review}"
            );
        }

        let m365_triage = "microsoft-entra-id-m365-security-alerts-triage";
        assert!(
            find(SHIPPED, m365_triage).is_some(),
            "{m365_triage} is missing from SHIPPED"
        );
        assert!(
            !ism_1228_rules.contains(m365_triage),
            "{m365_triage} must omit au-essential-eight ISM-1228"
        );
        let m365_review = review_of(m365_triage);
        for code in ["CC7.3", "ISM-1228"] {
            assert!(
                m365_review.contains(code),
                "{m365_triage} review note must cite {code}: {m365_review}"
            );
        }

        let atlas_alerts = "mongodb-atlas-security-alerts-configured-and-addressed";
        assert!(
            find(SHIPPED, atlas_alerts).is_some(),
            "{atlas_alerts} is missing from SHIPPED"
        );
        let cc7_2 = ("aicpa-soc2-security".to_owned(), "CC7.2".to_owned());
        assert!(
            direct_codes(atlas_alerts).contains(&cc7_2),
            "{atlas_alerts} must retain SOC 2 CC7.2 for enabled alert configurations"
        );
        let atlas_review = review_of(atlas_alerts);
        assert!(
            atlas_review.contains("CC7.3"),
            "{atlas_alerts} review note must cite CC7.3: {atlas_review}"
        );
    }

    #[test]
    fn ian_212_aws_remaining_critical_tests_have_calibrated_direct_mappings() {
        let new_rules = [
            "aws-s3-buckets-not-public",
            "aws-autoscaling-launchconfig-no-public-ip",
            "aws-bedrockagentcore-runtime-vpc",
            "aws-bedrockagentcore-gateway-authorizer",
            "aws-bedrockagentcore-browser-vpc",
            "aws-bedrockagentcore-code-interpreter-private",
            "aws-codebuild-no-plaintext-aws-credentials",
            "aws-dms-replication-instance-not-public",
            "aws-emr-primary-node-no-public-ip",
            "aws-emr-block-public-access",
            "aws-opensearch-in-vpc",
            "aws-msk-not-public",
            "aws-sagemaker-notebook-no-direct-internet",
        ];
        for rule in new_rules {
            assert!(
                find(SHIPPED, rule).is_some(),
                "{rule} is missing from SHIPPED"
            );
            assert!(
                !direct_codes(rule).is_empty(),
                "{rule} must carry calibrated direct mappings"
            );
        }
        assert_eq!(
            direct_codes("aws-s3-buckets-not-public"),
            direct_codes("aws-s3-account-public-access-block")
        );
        assert_eq!(
            direct_codes("aws-bedrockagentcore-gateway-authorizer"),
            direct_codes("aws-lambda-function-url-auth")
        );
        assert_eq!(
            direct_codes("aws-opensearch-in-vpc"),
            direct_codes("aws-redshift-not-public")
        );
        for network_rule in [
            "aws-autoscaling-launchconfig-no-public-ip",
            "aws-bedrockagentcore-runtime-vpc",
            "aws-bedrockagentcore-browser-vpc",
            "aws-bedrockagentcore-code-interpreter-private",
            "aws-emr-primary-node-no-public-ip",
            "aws-emr-block-public-access",
            "aws-sagemaker-notebook-no-direct-internet",
        ] {
            assert_eq!(
                direct_codes(network_rule),
                direct_codes("aws-ec2-no-admin-ports-open"),
                "{network_rule} must match network-boundary peer aws-ec2-no-admin-ports-open"
            );
        }
        assert!(
            direct_codes("aws-codebuild-no-plaintext-aws-credentials")
                .contains(&("iso-iec-27001".to_owned(), "A.5.17".to_owned()))
        );
        assert!(
            direct_codes("aws-codebuild-no-plaintext-aws-credentials")
                .contains(&("tr-big-rehberi".to_owned(), "3.2.1.4".to_owned()))
        );
        for data_exposure in [
            "aws-dms-replication-instance-not-public",
            "aws-msk-not-public",
        ] {
            let mapped = direct_codes(data_exposure);
            assert!(mapped.contains(&("eu-gdpr".to_owned(), "ART-32".to_owned())));
            assert!(mapped.contains(&("uk-gdpr".to_owned(), "ART-32".to_owned())));
            assert!(mapped.contains(&("tr-kvkk".to_owned(), "MADDE-12-1".to_owned())));
        }
    }

    #[test]
    fn ian_503_azure_devops_auditing_streams_maps_only_what_it_proves() {
        let rule = "azure-devops-auditing-and-stream-protection";
        assert!(
            find(SHIPPED, rule).is_some(),
            "{rule} is missing from SHIPPED"
        );
        assert_eq!(
            direct_codes(rule),
            codes(&[("au-essential-eight", "ISM-1815")]),
            "{rule} must directly map only ISM-1815 (partial: active export before 90-day expiry)"
        );
        let file = deserialize(SHIPPED_FILE).unwrap();
        let review = file
            .rules
            .iter()
            .find(|entry| entry.rule == rule)
            .unwrap_or_else(|| panic!("missing rule {rule} in requirements.json"))
            .review
            .as_str();
        assert!(
            review.contains("ISM-1815") && review.contains("90-day"),
            "{rule} review note must document ISM-1815 partial coverage and 90-day expiry: {review}"
        );
    }
}
