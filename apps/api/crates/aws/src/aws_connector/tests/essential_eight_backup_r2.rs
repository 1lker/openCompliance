//! Regression tests (r2) for AWS Backup Essential Eight review fixes:
//! - 281-1: vault resource policy Allow inspection, Deny Resource/NotResource validation,
//!   and vault-policy admin Deny enforcement under Compliance Vault Lock
//! - 281-2: per-selection resource coverage, trailing-* / wildcard ARN patterns, and real
//!   AWS Backup tag/condition selection shape (`resources: ["*"]`, `uses_tags_or_conditions: true`)
//! - 281-9: `backup:ListRecoveryPointsByBackupVault` excluded from backup read/restore actions
//! - 281-14: AVAILABLE air-gapped vault state, zero-rule plans under resilience, and
//!   cross-account AirGapped copy destination reporting InsufficientEvidence
//! - 281-15: newest restore job per protected resource type decides within interval

use chrono::{Duration as ChronoDuration, TimeZone, Utc};

use super::{
    ACCOUNT, Authorization, BackupJob, BackupPlan, BackupSelection, BackupVaultDetails,
    CoverageState, EU, Outcome, ProtectedResource, RestoreJob, US, essential_eight::healthy_params,
    healthy, inline, managed, page, principal, rules, settled, settled_with,
};
use crate::aws_connector::{
    essential_eight_constants::BackupResilienceMode,
    source::{BackupPlanRule, RecoveryPoint},
};

const VAULT: &str = "Default";
const AIRGAP_VAULT: &str = "airgap-vault";
const BACKUP_PLAN_ID: &str = "plan-e8-primary";
const BACKUP_SELECTION_ID: &str = "sel-e8-all";
const PROTECTED_EBS_ARN: &str = "arn:aws:ec2:us-east-1:111122223333:volume/vol-0123456789abcdef0";
const PROTECTED_RDS_ARN: &str = "arn:aws:rds:us-east-1:111122223333:db:prod-orders";
const KMS_KEY_ARN: &str =
    "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-1234567890ab";

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

// ---------------------------------------------------------------------------
// 281-1 (P1): aws-backup-vault-access-controls
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_vault_access_controls_rejects_unapproved_vault_policy_allows() {
    // (1a) Vault policy Allow granting backup:StartRestoreJob to an external AWS account must fail.
    let mut external_account = healthy();
    external_account.backup_vault_access_policy.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"backup:StartRestoreJob","Resource":"*"}]}"#
                .to_owned(),
        )),
    );
    assert_eq!(
        settled(&external_account, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // (1b) Vault policy Allow granting backup:StartRestoreJob to an unapproved same-account role
    // whose IAM identity policy has no backup:* actions must fail.
    let mut same_account_role = healthy();
    same_account_role.backup_vault_access_policy.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(Some(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:role/deploy"}},"Action":"backup:StartRestoreJob","Resource":"*"}}]}}"#
        ))),
    );
    assert_eq!(
        settled(&same_account_role, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // (1c) Vault policy Allow with Principal "*" narrowed only to an organization ID still
    // grants access outside the approved backup-admin set and must fail.
    let mut org_wide_allow = healthy();
    org_wide_allow.backup_vault_access_policy.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"backup:StartRestoreJob","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}]}"#
                .to_owned(),
        )),
    );
    assert_eq!(
        settled(&org_wide_allow, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // Wildcard aws:PrincipalArn condition on Allow cannot be proven -> InsufficientEvidence.
    let mut wildcard_cond = healthy();
    wildcard_cond.backup_vault_access_policy.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(Some(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"backup:StartRestoreJob","Resource":"*","Condition":{{"ArnLike":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:role/backup-*"}}}}}}]}}"#
        ))),
    );
    assert_eq!(
        settled(&wildcard_cond, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Explicitly allowing only the approved backup administrator still passes.
    let mut approved_allow = healthy();
    approved_allow.backup_vault_access_policy.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(Some(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:user/priya"}},"Action":"backup:StartRestoreJob","Resource":"*"}}]}}"#
        ))),
    );
    assert_eq!(
        settled(&approved_allow, rules::BACKUP_VAULT_ACCESS_CONTROLS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn backup_vault_access_controls_requires_deny_resource_to_cover_vault_and_recovery_points() {
    let backup_all_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"backup:*","Resource":"*"}]}"#;
    let with_unapproved_developer = || {
        let mut fake = healthy();
        if let Some(Ok(p)) = fake.authorization.get_mut(&None) {
            p.items.push(Authorization::Role(principal(
                "developer",
                &[],
                vec![inline("backup-access", backup_all_policy)],
            )));
        }
        fake
    };

    // (2a) Narrow unrelated Resource ("recovery-point:dummy") must NOT satisfy Deny checks.
    let mut narrow_dummy = with_unapproved_developer();
    for region in [EU, US] {
        narrow_dummy.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":"backup:*","Resource":"arn:aws:backup:{region}:{ACCOUNT}:recovery-point:dummy","Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
            ))),
        );
    }
    assert_eq!(
        settled(&narrow_dummy, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // (2b) NotResource exclusion on a Deny statement must NOT satisfy Deny checks.
    let mut not_resource = with_unapproved_developer();
    for region in [EU, US] {
        not_resource.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":"backup:*","NotResource":"arn:aws:backup:{region}:{ACCOUNT}:recovery-point:excluded","Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
            ))),
        );
    }
    assert_eq!(
        settled(&not_resource, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // (2c) Deny scoped only to the vault ARN (omitting recovery points) must NOT satisfy Deny.
    let mut vault_only = with_unapproved_developer();
    for region in [EU, US] {
        vault_only.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":"backup:*","Resource":"arn:aws:backup:{region}:{ACCOUNT}:backup-vault:{VAULT}","Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
            ))),
        );
    }
    assert_eq!(
        settled(&vault_only, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // Explicit Deny covering both the vault ARN and all recovery points passes.
    let mut vault_and_rp = with_unapproved_developer();
    for region in [EU, US] {
        vault_and_rp.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":"backup:*","Resource":["arn:aws:backup:{region}:{ACCOUNT}:backup-vault:{VAULT}","arn:aws:backup:{region}:{ACCOUNT}:recovery-point:*"],"Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
            ))),
        );
    }
    assert_eq!(
        settled(&vault_and_rp, rules::BACKUP_VAULT_ACCESS_CONTROLS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn backup_vault_access_controls_requires_vault_policy_admin_deny_even_with_compliance_lock() {
    // healthy() vaults already have expired Compliance-mode Vault Lock and no vault policy.
    // A non-approved role holding PutBackupVaultAccessPolicy / DeleteBackupVaultAccessPolicy can
    // still rewrite the vault policy despite Vault Lock and must fail unless explicitly denied.
    let mut fake = healthy();
    let policy_admin_only = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["backup:PutBackupVaultAccessPolicy","backup:DeleteBackupVaultAccessPolicy"],"Resource":"*"}]}"#;
    if let Some(Ok(p)) = fake.authorization.get_mut(&None) {
        p.items.push(Authorization::Role(principal(
            "policy-editor",
            &[],
            vec![inline("vault-policy-admin", policy_admin_only)],
        )));
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await.0,
        Outcome::Failed
    );

    // Denying only PutBackupVaultAccessPolicy while leaving DeleteBackupVaultAccessPolicy open
    // must still fail.
    let deny_put_only = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":"backup:PutBackupVaultAccessPolicy","Resource":"*","Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
    );
    for region in [EU, US] {
        fake.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(deny_put_only.clone())),
        );
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await.0,
        Outcome::Failed
    );

    // Denying PutBackupVaultAccessPolicy and DeleteBackupVaultAccessPolicy on an unrelated vault
    // ARN must still fail.
    for region in [EU, US] {
        fake.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":["backup:PutBackupVaultAccessPolicy","backup:DeleteBackupVaultAccessPolicy"],"Resource":"arn:aws:backup:{region}:{ACCOUNT}:backup-vault:other-vault","Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
            ))),
        );
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await.0,
        Outcome::Failed
    );

    // Denying PutBackupVaultAccessPolicy and DeleteBackupVaultAccessPolicy on this vault for
    // non-approved principals on the Compliance-locked vault passes.
    let deny_policy_admin = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":["backup:PutBackupVaultAccessPolicy","backup:DeleteBackupVaultAccessPolicy"],"Resource":"*","Condition":{{"ArnNotEquals":{{"aws:PrincipalArn":"arn:aws:iam::{ACCOUNT}:user/priya"}}}}}}]}}"#
    );
    for region in [EU, US] {
        fake.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(deny_policy_admin.clone())),
        );
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

// ---------------------------------------------------------------------------
// 281-2 (P1): aws-backup-plan-coverage-and-jobs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_plan_coverage_does_not_treat_star_with_tags_or_conditions_as_full_coverage() {
    let now = fixed_now();
    let mut fake = healthy();
    // Real AWS Backup tag/condition selection shape: Resources is ["*"] alongside
    // ListOfTags / Conditions (uses_tags_or_conditions == true).
    fake.backup_selections.insert(
        (
            US.to_owned(),
            BACKUP_PLAN_ID.to_owned(),
            BACKUP_SELECTION_ID.to_owned(),
        ),
        Ok(BackupSelection {
            id: BACKUP_SELECTION_ID.to_owned(),
            resources: vec!["*".to_owned()],
            not_resources: Vec::new(),
            uses_tags_or_conditions: true,
        }),
    );
    fake.protected_resources.insert(
        (US.to_owned(), None),
        page(vec![ProtectedResource {
            arn: PROTECTED_RDS_ARN.to_owned(),
            resource_type: Some("RDS".to_owned()),
            last_backup_time: Some(now - ChronoDuration::hours(4)),
        }]),
    );
    fake.backup_jobs.insert(
        (US.to_owned(), None),
        page(vec![BackupJob {
            resource_arn: PROTECTED_RDS_ARN.to_owned(),
            state: Some("COMPLETED".to_owned()),
            completion_date: Some(now - ChronoDuration::hours(4)),
            creation_date: Some(now - ChronoDuration::hours(5)),
        }]),
    );
    assert_eq!(
        settled(&fake, rules::BACKUP_PLAN_COVERAGE_AND_JOBS).await.0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn backup_plan_coverage_evaluates_per_selection_wildcards_and_not_resources() {
    // Trailing-* prefix ARN in NotResources must exclude matching protected resources.
    let mut prefix_excluded = healthy();
    prefix_excluded.backup_selections.insert(
        (
            US.to_owned(),
            BACKUP_PLAN_ID.to_owned(),
            BACKUP_SELECTION_ID.to_owned(),
        ),
        Ok(BackupSelection {
            id: BACKUP_SELECTION_ID.to_owned(),
            resources: vec!["*".to_owned()],
            not_resources: vec!["arn:aws:ec2:us-east-1:111122223333:volume/vol-01234*".to_owned()],
            uses_tags_or_conditions: false,
        }),
    );
    assert_eq!(
        settled(&prefix_excluded, rules::BACKUP_PLAN_COVERAGE_AND_JOBS)
            .await
            .0,
        Outcome::Failed
    );

    // Wildcard resource-type ARN pattern in Resources covers matching protected resources.
    let mut wildcard_covered = healthy();
    wildcard_covered.backup_selections.insert(
        (
            US.to_owned(),
            BACKUP_PLAN_ID.to_owned(),
            BACKUP_SELECTION_ID.to_owned(),
        ),
        Ok(BackupSelection {
            id: BACKUP_SELECTION_ID.to_owned(),
            resources: vec!["arn:aws:ec2:*:*:volume/*".to_owned()],
            not_resources: Vec::new(),
            uses_tags_or_conditions: false,
        }),
    );
    assert_eq!(
        settled(&wildcard_covered, rules::BACKUP_PLAN_COVERAGE_AND_JOBS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Per-selection evaluation: NotResources on selection 1 does not negate explicit coverage
    // by selection 2.
    let mut two_selections = healthy();
    two_selections.backup_selection_ids.insert(
        (US.to_owned(), BACKUP_PLAN_ID.to_owned(), None),
        page(vec!["sel-exclude".to_owned(), "sel-include".to_owned()]),
    );
    two_selections.backup_selections.insert(
        (
            US.to_owned(),
            BACKUP_PLAN_ID.to_owned(),
            "sel-exclude".to_owned(),
        ),
        Ok(BackupSelection {
            id: "sel-exclude".to_owned(),
            resources: vec!["*".to_owned()],
            not_resources: vec![PROTECTED_EBS_ARN.to_owned()],
            uses_tags_or_conditions: false,
        }),
    );
    two_selections.backup_selections.insert(
        (
            US.to_owned(),
            BACKUP_PLAN_ID.to_owned(),
            "sel-include".to_owned(),
        ),
        Ok(BackupSelection {
            id: "sel-include".to_owned(),
            resources: vec!["arn:aws:ec2:us-east-1:111122223333:volume/vol-01234*".to_owned()],
            not_resources: Vec::new(),
            uses_tags_or_conditions: false,
        }),
    );
    assert_eq!(
        settled(&two_selections, rules::BACKUP_PLAN_COVERAGE_AND_JOBS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

// ---------------------------------------------------------------------------
// 281-9 (P1, Decision 3): SecurityAudit metadata listing must not be flagged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_vault_access_controls_does_not_flag_security_audit_list_recovery_points() {
    let mut fake = healthy();
    let security_audit_arn = "arn:aws:iam::aws:policy/SecurityAudit";
    let security_audit_doc = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["backup:ListBackupVaults","backup:ListRecoveryPointsByBackupVault","s3:GetAccountPublicAccessBlock"],"Resource":"*"}]}"#;
    let restore_read_doc = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["backup:ListRestoreJobs"],"Resource":"*"}]}"#;
    if let Some(Ok(p)) = fake.authorization.get_mut(&None) {
        p.items.push(managed(
            security_audit_arn,
            "SecurityAudit",
            1,
            security_audit_doc,
        ));
        p.items.push(Authorization::Role(principal(
            "OpenComplianceReadOnly",
            &[security_audit_arn],
            vec![inline(
                "OpenComplianceBackupRestoreReadOnly",
                restore_read_doc,
            )],
        )));
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

// ---------------------------------------------------------------------------
// 281-14 (P2): aws-backup-vault-security-and-resilience edge cases
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_vault_security_and_resilience_requires_available_air_gapped_vault() {
    let mut air_gapped_params = healthy_params();
    air_gapped_params.backup_resilience_mode = Some(BackupResilienceMode::AirGapped);

    let build_with_us_state = |us_state: &str| {
        let mut fake = healthy();
        for (region, state) in [(EU, "AVAILABLE"), (US, us_state)] {
            fake.backup_vaults.insert(
                (region.to_owned(), None),
                page(vec![VAULT.to_owned(), AIRGAP_VAULT.to_owned()]),
            );
            fake.recovery_points.insert(
                (region.to_owned(), AIRGAP_VAULT.to_owned(), None),
                page(vec![RecoveryPoint {
                    id: "rp-enc".to_owned(),
                    resource_type: Some("EBS".to_owned()),
                    encrypted: true,
                }]),
            );
            fake.backup_vault_details.insert(
                (region.to_owned(), AIRGAP_VAULT.to_owned()),
                Ok(BackupVaultDetails {
                    name: AIRGAP_VAULT.to_owned(),
                    vault_type: Some("LOGICALLY_AIR_GAPPED_BACKUP_VAULT".to_owned()),
                    vault_state: Some(state.to_owned()),
                    locked: None,
                    lock_date: None,
                    min_retention_days: Some(30),
                    encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
                    encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
                }),
            );
            fake.backup_plans.insert(
                (region.to_owned(), BACKUP_PLAN_ID.to_owned()),
                Ok(BackupPlan {
                    id: BACKUP_PLAN_ID.to_owned(),
                    name: "airgap-target-plan".to_owned(),
                    rules: vec![BackupPlanRule {
                        name: "direct-to-airgap".to_owned(),
                        target_vault: AIRGAP_VAULT.to_owned(),
                        delete_after_days: Some(90),
                        copy_destinations: Vec::new(),
                    }],
                }),
            );
        }
        fake
    };

    for bad_state in ["FAILED", "CREATING"] {
        let fake = build_with_us_state(bad_state);
        assert_eq!(
            settled_with(
                &fake,
                rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
                &air_gapped_params
            )
            .await
            .0,
            Outcome::Failed,
            "air-gapped vault in state {bad_state} must not pass AirGapped resilience"
        );
    }

    let available = build_with_us_state("AVAILABLE");
    assert_eq!(
        settled_with(
            &available,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &air_gapped_params
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn backup_vault_security_and_resilience_fails_plan_with_zero_rules() {
    let mut fake = healthy();
    fake.backup_plans.insert(
        (US.to_owned(), BACKUP_PLAN_ID.to_owned()),
        Ok(BackupPlan {
            id: BACKUP_PLAN_ID.to_owned(),
            name: "empty-rules-plan".to_owned(),
            rules: Vec::new(),
        }),
    );
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE)
            .await
            .0,
        Outcome::Failed
    );
}

#[tokio::test]
async fn backup_vault_security_and_resilience_marks_cross_account_air_gapped_copy_insufficient() {
    let mut air_gapped_params = healthy_params();
    air_gapped_params.backup_resilience_mode = Some(BackupResilienceMode::AirGapped);

    let mut fake = healthy();
    for region in [EU, US] {
        fake.backup_plans.insert(
            (region.to_owned(), BACKUP_PLAN_ID.to_owned()),
            Ok(BackupPlan {
                id: BACKUP_PLAN_ID.to_owned(),
                name: "cross-account-airgap-plan".to_owned(),
                rules: vec![BackupPlanRule {
                    name: "copy-to-backup-account".to_owned(),
                    target_vault: VAULT.to_owned(),
                    delete_after_days: Some(90),
                    copy_destinations: vec![format!(
                        "arn:aws:backup:{region}:999988887777:backup-vault:dr-airgap"
                    )],
                }],
            }),
        );
    }
    assert_eq!(
        settled_with(
            &fake,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &air_gapped_params
        )
        .await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
}

// ---------------------------------------------------------------------------
// 281-15 (P2, Decision 7): newest restore job per resource type decides
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_restore_testing_uses_newest_restore_job_per_resource_type() {
    let now = fixed_now();

    // Newer COMPLETED+SUCCESSFUL restore supersedes an older FAILED validation within interval.
    let mut superseded_failed = healthy();
    superseded_failed.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![
            RestoreJob {
                id: "restore-older-failed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("FAILED".to_owned()),
                creation_date: Some(now - ChronoDuration::days(10)),
                completion_date: Some(now - ChronoDuration::days(10) + ChronoDuration::minutes(15)),
            },
            RestoreJob {
                id: "restore-newer-passed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("SUCCESSFUL".to_owned()),
                creation_date: Some(now - ChronoDuration::days(2)),
                completion_date: Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(20)),
            },
        ]),
    );
    assert_eq!(
        settled(&superseded_failed, rules::BACKUP_RESTORE_TESTING).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Newer COMPLETED+SUCCESSFUL restore supersedes an older TIMED_OUT validation within interval.
    let mut superseded_timed_out = healthy();
    superseded_timed_out.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![
            RestoreJob {
                id: "restore-older-timeout".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("TIMED_OUT".to_owned()),
                creation_date: Some(now - ChronoDuration::days(12)),
                completion_date: Some(now - ChronoDuration::days(12) + ChronoDuration::minutes(60)),
            },
            RestoreJob {
                id: "restore-newer-passed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("SUCCESSFUL".to_owned()),
                creation_date: Some(now - ChronoDuration::days(1)),
                completion_date: Some(now - ChronoDuration::days(1) + ChronoDuration::minutes(15)),
            },
        ]),
    );
    assert_eq!(
        settled(&superseded_timed_out, rules::BACKUP_RESTORE_TESTING).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Newer FAILED validation supersedes an older passing restore -> Failed.
    let mut newer_failed = healthy();
    newer_failed.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![
            RestoreJob {
                id: "restore-older-passed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("SUCCESSFUL".to_owned()),
                creation_date: Some(now - ChronoDuration::days(10)),
                completion_date: Some(now - ChronoDuration::days(10) + ChronoDuration::minutes(15)),
            },
            RestoreJob {
                id: "restore-newer-failed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("FAILED".to_owned()),
                creation_date: Some(now - ChronoDuration::days(2)),
                completion_date: Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(10)),
            },
        ]),
    );
    assert_eq!(
        settled(&newer_failed, rules::BACKUP_RESTORE_TESTING)
            .await
            .0,
        Outcome::Failed
    );

    // Newer job with status FAILED (no validation_status) supersedes older pass -> Failed.
    let mut newer_status_failed = healthy();
    newer_status_failed.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![
            RestoreJob {
                id: "restore-older-passed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("SUCCESSFUL".to_owned()),
                creation_date: Some(now - ChronoDuration::days(10)),
                completion_date: Some(now - ChronoDuration::days(10) + ChronoDuration::minutes(15)),
            },
            RestoreJob {
                id: "restore-newer-status-failed".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("FAILED".to_owned()),
                validation_status: None,
                creation_date: Some(now - ChronoDuration::days(2)),
                completion_date: Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(5)),
            },
        ]),
    );
    assert_eq!(
        settled(&newer_status_failed, rules::BACKUP_RESTORE_TESTING)
            .await
            .0,
        Outcome::Failed
    );

    // Independent per-resource-type evaluation: EBS superseded pass does not mask RDS failure.
    let mut multi_type = healthy();
    multi_type.protected_resources.insert(
        (US.to_owned(), None),
        page(vec![
            ProtectedResource {
                arn: PROTECTED_EBS_ARN.to_owned(),
                resource_type: Some("EBS".to_owned()),
                last_backup_time: Some(now - ChronoDuration::days(1)),
            },
            ProtectedResource {
                arn: PROTECTED_RDS_ARN.to_owned(),
                resource_type: Some("RDS".to_owned()),
                last_backup_time: Some(now - ChronoDuration::days(1)),
            },
        ]),
    );
    multi_type.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![
            RestoreJob {
                id: "ebs-old-fail".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("FAILED".to_owned()),
                creation_date: Some(now - ChronoDuration::days(9)),
                completion_date: Some(now - ChronoDuration::days(9) + ChronoDuration::minutes(10)),
            },
            RestoreJob {
                id: "ebs-new-pass".to_owned(),
                resource_type: Some("EBS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("SUCCESSFUL".to_owned()),
                creation_date: Some(now - ChronoDuration::days(2)),
                completion_date: Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(15)),
            },
            RestoreJob {
                id: "rds-only-fail".to_owned(),
                resource_type: Some("RDS".to_owned()),
                status: Some("COMPLETED".to_owned()),
                validation_status: Some("FAILED".to_owned()),
                creation_date: Some(now - ChronoDuration::days(3)),
                completion_date: Some(now - ChronoDuration::days(3) + ChronoDuration::minutes(20)),
            },
        ]),
    );
    assert_eq!(
        settled(&multi_type, rules::BACKUP_RESTORE_TESTING).await.0,
        Outcome::Failed
    );
    if let Some(Ok(p)) = multi_type.restore_jobs.get_mut(&(US.to_owned(), None)) {
        p.items.push(RestoreJob {
            id: "rds-new-pass".to_owned(),
            resource_type: Some("RDS".to_owned()),
            status: Some("COMPLETED".to_owned()),
            validation_status: Some("SUCCESSFUL".to_owned()),
            creation_date: Some(now - ChronoDuration::days(1)),
            completion_date: Some(now - ChronoDuration::days(1) + ChronoDuration::minutes(20)),
        });
    }
    assert_eq!(
        settled(&multi_type, rules::BACKUP_RESTORE_TESTING).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}
