//! Comprehensive fixture, fail-closed, stress-export, secret-hygiene, and offline judged replay
//! tests for the three AWS IAM Identity Center rules:
//! - `aws-identity-center-privileged-access-approved@1`
//! - `aws-identity-center-leavers-deactivated@1`
//! - `aws-identity-center-session-duration@1`

use std::collections::BTreeMap;

use chrono::{NaiveDate, TimeZone, Utc};
use sha2::{Digest as _, Sha256};

use super::{
    ACCOUNT, ADMINISTRATOR_ACCESS, CallError, CoverageReason, CoverageState, EU, EVERYTHING, Fake,
    IdentityCenterAssignment, IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup,
    IdentityCenterGroupMembership, IdentityCenterInstance, IdentityCenterInstanceStatus,
    IdentityCenterManagedPolicy, IdentityCenterPermissionSet, IdentityCenterPrincipalType,
    IdentityCenterUser, IdentityCenterUserStatus, Outcome, Page, PasswordStandard, READ_ONLY,
    RuleIdentity, US, collect, details, healthy, lease, page, regions, replayed, rules,
};
use crate::{
    aws_connector::{
        identity_center_settings::{
            APPROVED_ADMIN_PRINCIPALS, IDENTITY_CENTER_JUDGES, IDENTITY_CENTER_PARAMETER_INPUTS,
            IDENTITY_CENTER_PARAMETERS, IdentityCenterSettings, JudgedIdentityCenterLeavers,
            JudgedPrivilegedAccess, JudgedSessionDuration, LEAVER_GRACE_DAYS,
            MAX_SESSION_DURATION_HOURS,
        },
        run_health,
    },
    connector_contract::{CheckResult, Provider, health::HealthState, portable},
    hr_roster::{self, Person, Recorded, Roster, Status},
};

const INSTANCE_ARN: &str = "arn:aws:sso:::instance/ssoins-7223000000000001";
const IDENTITY_STORE_ID: &str = "d-9067000001";
const ADMIN_PS_ARN: &str =
    "arn:aws:sso:::permissionSet/ssoins-7223000000000001/ps-admin00000000001";
const READONLY_PS_ARN: &str =
    "arn:aws:sso:::permissionSet/ssoins-7223000000000001/ps-readonly0000002";
const READONLY_POLICY_ARN: &str = "arn:aws:iam::aws:policy/ReadOnlyAccess";

const PRIYA_ID: &str = "u-priya-0001";
const SAM_ID: &str = "u-sam-0002";
const CLEO_ID: &str = "u-cleo-0003";
const ROGUE_ID: &str = "u-rogue-0099";
const ADMINS_GROUP_ID: &str = "g-admins-0001";

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn day(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

fn person(id: &str, status: Status, end_date: Option<NaiveDate>, email: Option<&str>) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "ACTIVE",
            Status::NotStarted => "ACCEPTED",
            Status::Leaver => "TERMINATED",
            Status::Other => "OTHER",
        }
        .to_owned(),
        start_date: Some(day(2024, 1, 15)),
        end_date,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: None,
    }
}

fn roster_with(people: Vec<Person>, complete: bool) -> hr_roster::Latest {
    hr_roster::Latest::One(Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 0).unwrap(),
            complete,
            people,
        },
    })
}

fn idc_user(
    user_id: &str,
    user_name: Option<&str>,
    display_name: Option<&str>,
    emails: &[&str],
    status: IdentityCenterUserStatus,
) -> IdentityCenterUser {
    IdentityCenterUser {
        user_id: user_id.to_owned(),
        user_name: user_name.map(str::to_owned),
        display_name: display_name.map(str::to_owned),
        emails: emails.iter().map(|s| (*s).to_owned()).collect(),
        status,
    }
}

fn active_instance() -> IdentityCenterInstance {
    IdentityCenterInstance {
        arn: INSTANCE_ARN.to_owned(),
        identity_store_id: IDENTITY_STORE_ID.to_owned(),
        name: Some("Northwind Org Identity Center".to_owned()),
        status: IdentityCenterInstanceStatus::Active,
    }
}

pub(super) fn healthy_settings() -> IdentityCenterSettings {
    IdentityCenterSettings::defaults()
        .with_approved_admin_principals(&["priya@northwind.example", "sam@northwind.example"])
        .with_leaver_grace_days(2)
        .with_max_session_duration_hours(4)
}

pub(super) fn healthy_roster() -> hr_roster::Latest {
    roster_with(
        vec![
            person("p1", Status::Active, None, Some("priya@northwind.example")),
            person("p2", Status::Active, None, Some("sam@northwind.example")),
            person(
                "p3",
                Status::Leaver,
                Some(day(2026, 11, 30)),
                Some("cleo@northwind.example"),
            ),
            person(
                "p4",
                Status::Leaver,
                Some(day(2026, 11, 25)),
                Some("dana@northwind.example"),
            ),
        ],
        true,
    )
}

pub(super) fn healthy_account(fake: &mut Fake) {
    fake.sso_instances.insert((EU.to_owned(), None), page(Vec::new()));
    fake.sso_instances
        .insert((US.to_owned(), None), page(vec![active_instance()]));

    fake.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        page(vec![ADMIN_PS_ARN.to_owned(), READONLY_PS_ARN.to_owned()]),
    );
    fake.sso_permission_set.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
        Ok(IdentityCenterPermissionSet {
            arn: ADMIN_PS_ARN.to_owned(),
            name: Some("AdministratorAccess".to_owned()),
            session_duration: Some("PT4H".to_owned()),
        }),
    );
    fake.sso_managed_policies.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterManagedPolicy {
            arn: ADMINISTRATOR_ACCESS.to_owned(),
            name: Some("AdministratorAccess".to_owned()),
        }]),
    );
    fake.sso_inline_policy.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
        Ok(None),
    );
    fake.sso_customer_managed_policy_refs.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    fake.sso_provisioned_accounts.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![ACCOUNT.to_owned()]),
    );
    fake.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![
            IdentityCenterAssignment {
                account_id: ACCOUNT.to_owned(),
                permission_set_arn: ADMIN_PS_ARN.to_owned(),
                principal_id: PRIYA_ID.to_owned(),
                principal_type: IdentityCenterPrincipalType::User,
            },
            IdentityCenterAssignment {
                account_id: ACCOUNT.to_owned(),
                permission_set_arn: ADMIN_PS_ARN.to_owned(),
                principal_id: ADMINS_GROUP_ID.to_owned(),
                principal_type: IdentityCenterPrincipalType::Group,
            },
        ]),
    );

    fake.sso_permission_set.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
        ),
        Ok(IdentityCenterPermissionSet {
            arn: READONLY_PS_ARN.to_owned(),
            name: Some("ReadOnlyAccess".to_owned()),
            session_duration: Some("PT2H".to_owned()),
        }),
    );
    fake.sso_managed_policies.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterManagedPolicy {
            arn: READONLY_POLICY_ARN.to_owned(),
            name: Some("ReadOnlyAccess".to_owned()),
        }]),
    );
    fake.sso_inline_policy.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
        ),
        Ok(Some(READ_ONLY.to_owned())),
    );
    fake.sso_customer_managed_policy_refs.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(Vec::new()),
    );

    fake.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                SAM_ID,
                Some("sam@northwind.example"),
                Some("Sam Ortiz"),
                &["sam@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Disabled,
            ),
        ]),
    );
    fake.identity_store_groups.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![IdentityCenterGroup {
            group_id: ADMINS_GROUP_ID.to_owned(),
            display_name: Some("Platform Admins".to_owned()),
        }]),
    );
    fake.identity_store_group_memberships.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            ADMINS_GROUP_ID.to_owned(),
            None,
        ),
        page(vec![IdentityCenterGroupMembership {
            user_id: SAM_ID.to_owned(),
            membership_id: Some("m-0001".to_owned()),
        }]),
    );
}

pub(super) fn failing_account(fake: &mut Fake) {
    // 1. Add an unapproved user directly assigned to AdministratorAccess.
    fake.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![
            IdentityCenterAssignment {
                account_id: ACCOUNT.to_owned(),
                permission_set_arn: ADMIN_PS_ARN.to_owned(),
                principal_id: PRIYA_ID.to_owned(),
                principal_type: IdentityCenterPrincipalType::User,
            },
            IdentityCenterAssignment {
                account_id: ACCOUNT.to_owned(),
                permission_set_arn: ADMIN_PS_ARN.to_owned(),
                principal_id: ROGUE_ID.to_owned(),
                principal_type: IdentityCenterPrincipalType::User,
            },
        ]),
    );
    // 2. Make leaver Cleo still ENABLED past grace (end 2026-11-30 + 2d < 2026-12-06).
    fake.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                SAM_ID,
                Some("sam@northwind.example"),
                Some("Sam Ortiz"),
                &["sam@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                ROGUE_ID,
                Some("rogue"),
                Some("Rogue Admin"),
                &["rogue@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    // 3. Exceed max_session_duration_hours (PT12H > 4h).
    fake.sso_permission_set.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
        Ok(IdentityCenterPermissionSet {
            arn: ADMIN_PS_ARN.to_owned(),
            name: Some("AdministratorAccess".to_owned()),
            session_duration: Some("PT12H".to_owned()),
        }),
    );
}

pub(super) fn denied_account(fake: &mut Fake) {
    for region in regions() {
        fake.sso_instances
            .insert((region, None), Err(CallError::Denied));
    }
}

async fn run_rule(
    fake: &Fake,
    rule: RuleIdentity,
    settings: &IdentityCenterSettings,
    roster: &hr_roster::Latest,
) -> (collect::Evaluation, CheckResult) {
    let region_list = regions();
    let (evaluations, finished_at) = collect::run_all(
        fake,
        &region_list,
        &PasswordStandard::default(),
        &super::essential_eight::healthy_settings(),
        settings,
        roster,
        fake.now_utc,
        lease(),
    )
    .await;
    let eval = evaluations
        .into_iter()
        .find(|(id, _)| id.id == rule.id)
        .expect("rule evaluated")
        .1;
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        rule,
        eval.clone(),
        fake.now_utc,
        finished_at,
    );
    (eval, check)
}

fn verify_export(check: &CheckResult) -> std::io::Result<portable::Verification> {
    let bundle = portable::export("northwind", check).expect("portable export");
    let bytes = serde_json::to_vec(&bundle).expect("bundle JSON");
    assert!(
        bytes.len() <= portable::MAX_BYTES,
        "{}: export {} bytes exceeds portable::MAX_BYTES ({})",
        check.collection().rule.id,
        bytes.len(),
        portable::MAX_BYTES
    );
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    let judges: Vec<_> = rules::JUDGES
        .into_iter()
        .chain(rules::IDENTITY_CENTER_JUDGES)
        .collect();
    portable::verify_judged(&bytes[..], &digest, rules::ALL, &judges)
}

fn assert_replays(check: &CheckResult, expected: Outcome) {
    assert!(
        portable::fits("northwind", check),
        "{} must fit within portable::MAX_BYTES",
        check.collection().rule.id
    );
    assert_eq!(check.outcome(), expected, "{}", check.collection().rule.id);
    let verified = verify_export(check).expect("portable::verify_judged succeeds");
    assert_eq!(
        verified.outcome,
        expected,
        "replayed outcome mismatch for {}",
        check.collection().rule.id
    );
}

#[test]
fn identity_center_catalog_and_settings_exports_are_complete() {
    assert_eq!(IDENTITY_CENTER_PARAMETERS.len(), 3);
    assert_eq!(IDENTITY_CENTER_PARAMETER_INPUTS.len(), 2);
    assert_eq!(IDENTITY_CENTER_JUDGES.len(), 3);
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        assert!(rules::ALL.iter().any(|r| r.id == rule.id), "{}", rule.id);
        assert!(
            rule.permissions.contains(&"ec2:DescribeRegions"),
            "{} must be regional",
            rule.id
        );
    }
}

// ---------------------------------------------------------------------------
// Rule 1: aws-identity-center-privileged-access-approved@1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn privileged_access_healthy_direct_and_group_members_pass_and_replay() {
    let fake = healthy();
    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
}

#[tokio::test]
async fn privileged_access_unapproved_direct_user_and_group_member_fail() {
    // 1. Unapproved direct user.
    let mut direct_fail = healthy();
    failing_account(&mut direct_fail);
    let (eval, check) = run_rule(
        &direct_fail,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);
    assert!(details(&eval).contains("Rogue Admin"), "{}", details(&eval));

    // 2. Unapproved group member (only priya approved; sam is in Platform Admins group).
    let fake = healthy();
    let only_priya = IdentityCenterSettings::defaults()
        .with_approved_admin_principals(&["priya@northwind.example"]);
    let (eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &only_priya,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);
    assert!(details(&eval).contains("Platform Admins"), "{}", details(&eval));
}

#[tokio::test]
async fn privileged_access_state_none_and_unset_behave_strictly() {
    let mut no_admins = healthy();
    no_admins.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(Vec::new()),
    );

    // State::None with 0 admins -> Passed.
    let none_settings = IdentityCenterSettings::defaults().with_no_approved_admin_principals();
    let (_eval, check) = run_rule(
        &no_admins,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &none_settings,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // State::None with >= 1 admin -> Failed.
    let (_eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &none_settings,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // State::Unset even with 0 admins -> InsufficientEvidence + SettingNotSet + blocking_settings.
    let unset = IdentityCenterSettings::defaults();
    let (_eval, check) = run_rule(
        &no_admins,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &unset,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), [APPROVED_ADMIN_PRINCIPALS.key]);
}

#[tokio::test]
async fn privileged_access_username_with_space_filters_invalid_token_and_passes_via_email() {
    let mut fake = healthy();
    fake.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                PRIYA_ID,
                // Contains whitespace -> rejected by valid_identity_center_principal.
                Some("Priya Nair"),
                Some("Priya Nair"),
                &["Priya@Northwind.Example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                SAM_ID,
                Some("Sam Ortiz"),
                Some("Sam Ortiz"),
                &["sam@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
}

#[tokio::test]
async fn privileged_access_inline_full_admin_malformed_inline_and_cm_policy_refs() {
    // 1. Inline `*/*` policy with an unapproved principal -> Failed.
    let mut inline_admin = healthy();
    inline_admin.sso_managed_policies.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    inline_admin.sso_inline_policy.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
        ),
        Ok(Some(EVERYTHING.to_owned())),
    );
    inline_admin.sso_provisioned_accounts.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![ACCOUNT.to_owned()]),
    );
    inline_admin.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: READONLY_PS_ARN.to_owned(),
            principal_id: CLEO_ID.to_owned(),
            principal_type: IdentityCenterPrincipalType::User,
        }]),
    );
    let (_eval, check) = run_rule(
        &inline_admin,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 2. Malformed inline policy JSON -> InsufficientEvidence.
    let mut malformed = healthy();
    malformed.sso_inline_policy.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
        ),
        Ok(Some("{not-json".to_owned())),
    );
    let (_eval, check) = run_rule(
        &malformed,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 3. Assigned customer-managed policy ref -> InsufficientEvidence; unassigned -> Passed.
    let mut cm_ref = healthy();
    cm_ref.sso_customer_managed_policy_refs.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterCustomerManagedPolicyRef {
            name: "CustomPowerUser".to_owned(),
            path: "/".to_owned(),
        }]),
    );
    cm_ref.sso_provisioned_accounts.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![ACCOUNT.to_owned()]),
    );
    cm_ref.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: READONLY_PS_ARN.to_owned(),
            principal_id: PRIYA_ID.to_owned(),
            principal_type: IdentityCenterPrincipalType::User,
        }]),
    );
    let (_eval, check) = run_rule(
        &cm_ref,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    cm_ref.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    let (_eval, check) = run_rule(
        &cm_ref,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
}

#[tokio::test]
async fn privileged_access_unresolved_principals_list_groups_denied_and_missing_group_fallback() {
    // 1. Unresolved user ID -> InsufficientEvidence.
    let mut missing_user = healthy();
    missing_user.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: ADMIN_PS_ARN.to_owned(),
            principal_id: "u-ghost-9999".to_owned(),
            principal_type: IdentityCenterPrincipalType::User,
        }]),
    );
    let (_eval, check) = run_rule(
        &missing_user,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 2. Unknown principal type -> InsufficientEvidence.
    let mut unknown_type = healthy();
    unknown_type.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: ADMIN_PS_ARN.to_owned(),
            principal_id: "sp-1234".to_owned(),
            principal_type: IdentityCenterPrincipalType::Unknown("SERVICE_PRINCIPAL".to_owned()),
        }]),
    );
    let (_eval, check) = run_rule(
        &unknown_type,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 3. ListGroups denied -> InsufficientEvidence with MissingPermission.
    let mut groups_denied = healthy();
    groups_denied.identity_store_groups.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Err(CallError::Denied),
    );
    let (eval, check) = run_rule(
        &groups_denied,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(details(&eval).contains("Identity Store ListGroups"));

    // 4. ListGroups succeeds without the group ID while ListGroupMemberships succeeds -> fallback
    //    to GroupId and evaluate members cleanly.
    let mut missing_group_meta = healthy();
    missing_group_meta
        .identity_store_groups
        .insert((US.to_owned(), IDENTITY_STORE_ID.to_owned(), None), page(Vec::new()));
    let (eval, check) = run_rule(
        &missing_group_meta,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    assert!(details(&eval).contains(ADMINS_GROUP_ID), "{}", details(&eval));
}

#[tokio::test]
async fn privileged_access_partial_page_throttled_zero_instances_replicated_and_multi_region_failure()
 {
    // 1. Throttled on second page -> InsufficientEvidence naming call and Region.
    let mut partial = healthy();
    partial.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        Ok(Page {
            items: vec![ADMIN_PS_ARN.to_owned()],
            next: Some("page-2".to_owned()),
        }),
    );
    partial.sso_permission_sets.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            Some("page-2".to_owned()),
        ),
        Err(CallError::Throttled),
    );
    let (eval, check) = run_rule(
        &partial,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::RateLimit)
    );
    assert!(details(&eval).contains("SSO Admin ListPermissionSets"));

    // 2. Zero active instances across all Regions -> InsufficientEvidence, Complete coverage,
    //    connector health stays Verified.
    let mut no_idc = healthy();
    no_idc
        .sso_instances
        .insert((US.to_owned(), None), page(Vec::new()));
    let (all_evals, _) = collect::run_all(
        &no_idc,
        &regions(),
        &PasswordStandard::default(),
        &super::essential_eight::healthy_settings(),
        &healthy_settings(),
        &healthy_roster(),
        no_idc.now_utc,
        lease(),
    )
    .await;
    assert_eq!(run_health(None, &all_evals).state, HealthState::Verified);
    let (_eval, check) = run_rule(
        &no_idc,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    // 3. Failure in Region A (US) + gap in Region B (EU) -> Failed with Partial coverage.
    let mut fail_plus_gap = healthy();
    failing_account(&mut fail_plus_gap);
    fail_plus_gap
        .sso_instances
        .insert((EU.to_owned(), None), Err(CallError::Denied));
    let (_eval, check) = run_rule(
        &fail_plus_gap,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);

    // 4. Multi-Region replicated instance deduplication: same instance_arn in EU and US.
    let mut replicated = healthy();
    replicated
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![active_instance()]));
    // Move the instance data to EU (sorted first) so US skips re-reading the duplicate ARN!
    for (key, value) in replicated.sso_permission_sets.clone() {
        if key.0 == US {
            replicated
                .sso_permission_sets
                .insert((EU.to_owned(), key.1, key.2), value);
        }
    }
    for (key, value) in replicated.sso_permission_set.clone() {
        if key.0 == US {
            replicated
                .sso_permission_set
                .insert((EU.to_owned(), key.1, key.2), value);
        }
    }
    for (key, value) in replicated.sso_managed_policies.clone() {
        if key.0 == US {
            replicated
                .sso_managed_policies
                .insert((EU.to_owned(), key.1, key.2, key.3), value);
        }
    }
    for (key, value) in replicated.sso_inline_policy.clone() {
        if key.0 == US {
            replicated
                .sso_inline_policy
                .insert((EU.to_owned(), key.1, key.2), value);
        }
    }
    for (key, value) in replicated.sso_customer_managed_policy_refs.clone() {
        if key.0 == US {
            replicated
                .sso_customer_managed_policy_refs
                .insert((EU.to_owned(), key.1, key.2, key.3), value);
        }
    }
    for (key, value) in replicated.sso_provisioned_accounts.clone() {
        if key.0 == US {
            replicated
                .sso_provisioned_accounts
                .insert((EU.to_owned(), key.1, key.2, key.3), value);
        }
    }
    for (key, value) in replicated.sso_account_assignments.clone() {
        if key.0 == US {
            replicated
                .sso_account_assignments
                .insert((EU.to_owned(), key.1, key.2, key.3, key.4), value);
        }
    }
    for (key, value) in replicated.identity_store_users.clone() {
        if key.0 == US {
            replicated
                .identity_store_users
                .insert((EU.to_owned(), key.1, key.2), value);
        }
    }
    for (key, value) in replicated.identity_store_groups.clone() {
        if key.0 == US {
            replicated
                .identity_store_groups
                .insert((EU.to_owned(), key.1, key.2), value);
        }
    }
    for (key, value) in replicated.identity_store_group_memberships.clone() {
        if key.0 == US {
            replicated
                .identity_store_group_memberships
                .insert((EU.to_owned(), key.1, key.2, key.3), value);
        }
    }
    // Remove US sub-calls to prove US did NOT re-read the replicated instance.
    replicated
        .sso_permission_sets
        .remove(&(US.to_owned(), INSTANCE_ARN.to_owned(), None));
    replicated
        .identity_store_users
        .remove(&(US.to_owned(), IDENTITY_STORE_ID.to_owned(), None));
    let (eval, check) = run_rule(
        &replicated,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    assert!(details(&eval).contains("already inspected in another Region"));
}

#[tokio::test]
async fn privileged_access_multi_page_pagination_reads_all_pages() {
    let mut fake = healthy();
    fake.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        Ok(Page {
            items: vec![READONLY_PS_ARN.to_owned()],
            next: Some("ps-p2".to_owned()),
        }),
    );
    fake.sso_permission_sets.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            Some("ps-p2".to_owned()),
        ),
        page(vec![ADMIN_PS_ARN.to_owned()]),
    );
    fake.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Ok(Page {
            items: vec![idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            )],
            next: Some("u-p2".to_owned()),
        }),
    );
    fake.identity_store_users.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            Some("u-p2".to_owned()),
        ),
        page(vec![
            idc_user(
                SAM_ID,
                Some("sam"),
                Some("Sam Ortiz"),
                &["sam@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Disabled,
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
}

#[tokio::test]
async fn privileged_access_500_and_2000_principal_stress_tests_fit_64kib_and_replay() {
    // 1. 500 approved principals -> fits without omitting any principal (`omitted == 0`, Passed).
    let mut fake_500 = healthy();
    let mut users_500 = Vec::with_capacity(500);
    let mut assignments_500 = Vec::with_capacity(500);
    let mut approved_500 = Vec::with_capacity(500);
    for i in 0..500usize {
        let uid = format!("u-{i:04}");
        let email = format!("admin{i:04}@northwind.example");
        users_500.push(idc_user(
            &uid,
            None,
            Some(&format!("Admin {i:04}")),
            &[&email],
            IdentityCenterUserStatus::Enabled,
        ));
        assignments_500.push(IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: ADMIN_PS_ARN.to_owned(),
            principal_id: uid,
            principal_type: IdentityCenterPrincipalType::User,
        });
        approved_500.push(email);
    }
    fake_500
        .identity_store_users
        .insert((US.to_owned(), IDENTITY_STORE_ID.to_owned(), None), page(users_500));
    fake_500.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(assignments_500),
    );
    let approved_refs: Vec<&str> = approved_500.iter().map(String::as_str).collect();
    let settings_500 =
        IdentityCenterSettings::defaults().with_approved_admin_principals(&approved_refs);
    let (_eval, check_500) = run_rule(
        &fake_500,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &settings_500,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check_500, Outcome::Passed);
    let record_500 = serde_json::to_value(&check_500).unwrap();
    let judged_500: JudgedPrivilegedAccess =
        serde_json::from_value(record_500["judged"].clone()).unwrap();
    assert_eq!(judged_500.admin_principals.len(), 500);
    assert_eq!(judged_500.omitted_admin_principals, 0);

    // 2. 2,000 principals with 1 unapproved -> compacts `admin_principals` to <= 64 KiB, keeps
    //    unapproved witness at index 0, stays Outcome::Failed, and replays cleanly!
    let mut fake_2000 = healthy();
    let mut users_2000 = Vec::with_capacity(2000);
    let mut assignments_2000 = Vec::with_capacity(2000);
    for i in 0..2000usize {
        let uid = format!("u-big-{i:04}");
        let uname = format!("user{i:04}");
        let email = format!("user{i:04}@northwind.example");
        users_2000.push(idc_user(
            &uid,
            Some(&uname),
            Some(&format!("Big Admin {i:04}")),
            &[&email],
            IdentityCenterUserStatus::Enabled,
        ));
        assignments_2000.push(IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: ADMIN_PS_ARN.to_owned(),
            principal_id: uid,
            principal_type: IdentityCenterPrincipalType::User,
        });
    }
    fake_2000.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(users_2000),
    );
    fake_2000.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(assignments_2000),
    );
    let settings_none = IdentityCenterSettings::defaults().with_no_approved_admin_principals();
    let (_eval, check_2000_fail) = run_rule(
        &fake_2000,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &settings_none,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check_2000_fail, Outcome::Failed);
    let record_2000_fail = serde_json::to_value(&check_2000_fail).unwrap();
    let judged_2000_fail: JudgedPrivilegedAccess =
        serde_json::from_value(record_2000_fail["judged"].clone()).unwrap();
    assert!(judged_2000_fail.omitted_admin_principals > 0);
    assert_eq!(
        judged_2000_fail.admin_principals.len() + judged_2000_fail.omitted_admin_principals,
        2000
    );

    // 3. 2,000 ALL-approved principals (all share an approved alias token so settings stay small,
    //    while 2,000 unique user IDs exceed 64 KiB in `judged`) -> compacts `admin_principals`,
    //    fails closed to InsufficientEvidence, fits <= 64 KiB, and replays cleanly!
    let mut fake_2000_approved = healthy();
    let mut users_2000_ok = Vec::with_capacity(2000);
    let mut assignments_2000_ok = Vec::with_capacity(2000);
    for i in 0..2000usize {
        let uid = format!("u-ok-{i:04}");
        let email = format!("ok{i:04}@northwind.example");
        users_2000_ok.push(idc_user(
            &uid,
            Some("shared-breakglass-alias"),
            Some(&format!("Approved Admin {i:04}")),
            &[&email],
            IdentityCenterUserStatus::Enabled,
        ));
        assignments_2000_ok.push(IdentityCenterAssignment {
            account_id: ACCOUNT.to_owned(),
            permission_set_arn: ADMIN_PS_ARN.to_owned(),
            principal_id: uid,
            principal_type: IdentityCenterPrincipalType::User,
        });
    }
    fake_2000_approved.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(users_2000_ok),
    );
    fake_2000_approved.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(assignments_2000_ok),
    );
    let settings_shared = IdentityCenterSettings::defaults()
        .with_approved_admin_principals(&["shared-breakglass-alias"]);
    let (_eval, check_2000_ok) = run_rule(
        &fake_2000_approved,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &settings_shared,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check_2000_ok, Outcome::InsufficientEvidence);
    let record_2000_ok = serde_json::to_value(&check_2000_ok).unwrap();
    let judged_2000_ok: JudgedPrivilegedAccess =
        serde_json::from_value(record_2000_ok["judged"].clone()).unwrap();
    assert!(judged_2000_ok.omitted_admin_principals > 0);
    assert_eq!(
        judged_2000_ok.admin_principals.len() + judged_2000_ok.omitted_admin_principals,
        2000
    );
}

// ---------------------------------------------------------------------------
// Rule 2: aws-identity-center-leavers-deactivated@1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn leavers_healthy_failing_within_grace_and_unset_grace_cases() {
    // 1. Healthy: disabled + absent leavers -> Passed.
    let (_eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 2. Failing: active leaver past grace -> Failed.
    let mut active_fail = healthy();
    failing_account(&mut active_fail);
    let (_eval, check) = run_rule(
        &active_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 3. Active leaver within grace (only leaver -> NotApplicable; alongside disabled -> Passed).
    let within_grace_only = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 12, 5)), // + 2d = 2026-12-07 >= 2026-12-06
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &active_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &within_grace_only,
    )
    .await;
    assert_replays(&check, Outcome::NotApplicable);

    let within_grace_plus_absent = roster_with(
        vec![
            person(
                "p3",
                Status::Leaver,
                Some(day(2026, 12, 5)),
                Some("cleo@northwind.example"),
            ),
            person(
                "p4",
                Status::Leaver,
                Some(day(2026, 11, 20)),
                Some("dana@northwind.example"),
            ),
        ],
        true,
    );
    let (_eval, check) = run_rule(
        &active_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &within_grace_plus_absent,
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 4. Active leaver past end_date with grace unset -> InsufficientEvidence + SettingNotSet.
    let unset = IdentityCenterSettings::defaults();
    let (_eval, check) = run_rule(
        &active_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &unset,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), [LEAVER_GRACE_DAYS.key]);

    // 5. Leaver whose end_date is in the future with grace unset -> NotApplicable (not blocked).
    let future_leaver = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 12, 15)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &active_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &unset,
        &future_leaver,
    )
    .await;
    assert_replays(&check, Outcome::NotApplicable);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
}

#[tokio::test]
async fn leavers_roster_states_empty_directory_and_emailless_service_account() {
    let fake = healthy();

    // 1. Missing HR roster -> InsufficientEvidence, Complete coverage.
    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &hr_roster::Latest::None,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    // 2. Incomplete HR roster -> InsufficientEvidence.
    let incomplete = roster_with(Vec::new(), false);
    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &incomplete,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 3. Multiple conflicting active HR rosters -> InsufficientEvidence.
    let multiple = hr_roster::Latest::Multiple(vec![Provider::Bamboohr, Provider::Rippling]);
    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &multiple,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 4. Zero leavers WITH an email-less Enabled service account -> NotApplicable!
    let mut with_service_acct = healthy();
    with_service_acct.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                "u-breakglass-svc",
                Some("breakglass-svc"),
                Some("Breakglass Service"),
                &[],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    let zero_leavers = roster_with(
        vec![person(
            "p1",
            Status::Active,
            None,
            Some("priya@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &with_service_acct,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &zero_leavers,
    )
    .await;
    assert_replays(&check, Outcome::NotApplicable);

    // 5. Empty Identity Store directory -> InsufficientEvidence.
    let mut empty_dir = healthy();
    empty_dir.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(Vec::new()),
    );
    let (_eval, check) = run_rule(
        &empty_dir,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn leavers_three_valued_unknown_user_status_and_multi_region_dedup() {
    // 1. UserStatus::Unknown matching an HR leaver -> InsufficientEvidence (NOT NoAccount and NOT
    //    ActiveAfterGrace!).
    let mut unknown_match = healthy();
    unknown_match.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Unknown(None),
            ),
        ]),
    );
    let (eval, check) = run_rule(
        &unknown_match,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(details(&eval).contains(CLEO_ID), "{}", details(&eval));

    // 2. Email-less UserStatus::Unknown user when an HR leaver resolves to NoAccount ->
    //    InsufficientEvidence (`unreadable_users = true`).
    let mut emailless_unknown = healthy();
    emailless_unknown.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Disabled,
            ),
            idc_user(
                "u-opaque-01",
                Some("opaque-svc"),
                None,
                &[],
                IdentityCenterUserStatus::Unknown(Some("PENDING".to_owned())),
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &emailless_unknown,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(), // dana@northwind.example has NoAccount!
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert!(judged.unreadable_users);

    // 3. UserStatus::Unknown colliding with an Enabled leaver past grace -> Failed stands!
    let mut collision_fail = healthy();
    collision_fail.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                "u-cleo-dup-unknown",
                Some("cleo2"),
                Some("Cleo Duplicate"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Unknown(None),
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &collision_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 4. Duplicate email across two known Enabled/Disabled accounts -> Ambiguous ->
    //    InsufficientEvidence.
    let mut ambiguous = healthy();
    ambiguous.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                CLEO_ID,
                Some("cleo"),
                Some("Cleo Park"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Disabled,
            ),
            idc_user(
                "u-cleo-second",
                Some("cleo-alt"),
                Some("Cleo Alt"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Disabled,
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &ambiguous,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 5. Multi-Region replicated IdentityStoreId (two different instance ARNs sharing the same
    //    IdentityStoreId) deduplicates globally and does NOT cause false Ambiguous!
    let mut shared_store = healthy();
    let eu_instance = IdentityCenterInstance {
        arn: "arn:aws:sso:::instance/ssoins-7223000000000002".to_owned(),
        identity_store_id: IDENTITY_STORE_ID.to_owned(),
        name: Some("EU Shared Store".to_owned()),
        status: IdentityCenterInstanceStatus::Active,
    };
    shared_store
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![eu_instance]));
    shared_store.sso_permission_sets.insert(
        (
            EU.to_owned(),
            "arn:aws:sso:::instance/ssoins-7223000000000002".to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    shared_store.identity_store_users.insert(
        (EU.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        shared_store
            .identity_store_users
            .get(&(US.to_owned(), IDENTITY_STORE_ID.to_owned(), None))
            .unwrap()
            .clone(),
    );
    let (_eval, check) = run_rule(
        &shared_store,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 6. Denied ListUsers -> InsufficientEvidence with MissingPermission.
    let mut list_denied = healthy();
    list_denied.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Err(CallError::Denied),
    );
    let (_eval, check) = run_rule(
        &list_denied,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[tokio::test]
async fn leavers_500_leaver_stress_test_fits_64kib_and_replays() {
    let mut people = Vec::with_capacity(500);
    for i in 0..500usize {
        people.push(person(
            &format!("leaver-{i:04}"),
            Status::Leaver,
            Some(day(2026, 11, 1)),
            Some(&format!("leaver{i:04}@northwind.example")),
        ));
    }
    let big_roster = roster_with(people, true);
    let (_eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &big_roster,
    )
    .await;
    assert_replays(&check, Outcome::Passed);
}

// ---------------------------------------------------------------------------
// Rule 3: aws-identity-center-session-duration@1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn session_duration_pass_fail_boundaries_unparseable_empty_and_unset() {
    // 1. Healthy (PT4H, PT2H <= 4h) -> Passed.
    let (_eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 2. PT1H30M > 1 hour -> Failed.
    let mut over_1h = healthy();
    over_1h.sso_permission_set.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
        Ok(IdentityCenterPermissionSet {
            arn: ADMIN_PS_ARN.to_owned(),
            name: Some("AdministratorAccess".to_owned()),
            session_duration: Some("PT1H30M".to_owned()),
        }),
    );
    let max_1h = IdentityCenterSettings::defaults().with_max_session_duration_hours(1);
    let (_eval, check) = run_rule(
        &over_1h,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &max_1h,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 3. Missing SessionDuration (`None`) -> InsufficientEvidence (never assumes AWS 1h default).
    let mut missing_duration = healthy();
    missing_duration.sso_permission_set.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
        Ok(IdentityCenterPermissionSet {
            arn: ADMIN_PS_ARN.to_owned(),
            name: Some("AdministratorAccess".to_owned()),
            session_duration: None,
        }),
    );
    let (_eval, check) = run_rule(
        &missing_duration,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 4. Unparseable SessionDuration (`P1D`, `PT0S`) -> InsufficientEvidence.
    for bad_dur in ["P1D", "PT0S", "PT1.5H", "invalid"] {
        let mut bad = healthy();
        bad.sso_permission_set.insert(
            (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
            Ok(IdentityCenterPermissionSet {
                arn: ADMIN_PS_ARN.to_owned(),
                name: Some("AdministratorAccess".to_owned()),
                session_duration: Some(bad_dur.to_owned()),
            }),
        );
        let (_eval, check) = run_rule(
            &bad,
            rules::IDENTITY_CENTER_SESSION_DURATION,
            &healthy_settings(),
            &healthy_roster(),
        )
        .await;
        assert_replays(&check, Outcome::InsufficientEvidence);
    }

    // 5. Zero permission sets -> InsufficientEvidence, Complete coverage.
    let mut zero_ps = healthy();
    zero_ps.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        page(Vec::new()),
    );
    let (_eval, check) = run_rule(
        &zero_ps,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    // 6. Unset max_session_duration_hours -> InsufficientEvidence + SettingNotSet.
    let unset = IdentityCenterSettings::defaults();
    let (_eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &unset,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), [MAX_SESSION_DURATION_HOURS.key]);
}

#[tokio::test]
async fn session_duration_gaps_region_failure_over_gap_account_instance_and_create_failed() {
    // 1. Denied DescribePermissionSet -> InsufficientEvidence.
    let mut desc_denied = healthy();
    desc_denied.sso_permission_set.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), ADMIN_PS_ARN.to_owned()),
        Err(CallError::Denied),
    );
    let (_eval, check) = run_rule(
        &desc_denied,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 2. Failure in Region A (US: PT12H > 4h) + gap in Region B (EU: ListInstances Denied) ->
    //    Failed with Partial coverage (proves judge checks Failed BEFORE read_incomplete!).
    let mut fail_plus_gap = healthy();
    failing_account(&mut fail_plus_gap);
    fail_plus_gap
        .sso_instances
        .insert((EU.to_owned(), None), Err(CallError::Denied));
    let (_eval, check) = run_rule(
        &fail_plus_gap,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);

    // 3. Account Instance returning ValidationException (CallError::Unavailable) on
    //    ListPermissionSets -> InsufficientEvidence.
    let mut account_instance = healthy();
    account_instance.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        Err(CallError::Unavailable),
    );
    let (_eval, check) = run_rule(
        &account_instance,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 4. CREATE_FAILED instance status -> InsufficientEvidence.
    let mut create_failed = healthy();
    create_failed.sso_instances.insert(
        (US.to_owned(), None),
        page(vec![IdentityCenterInstance {
            arn: INSTANCE_ARN.to_owned(),
            identity_store_id: IDENTITY_STORE_ID.to_owned(),
            name: Some("Broken Instance".to_owned()),
            status: IdentityCenterInstanceStatus::CreateFailed,
        }]),
    );
    let (_eval, check) = run_rule(
        &create_failed,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 5. 500 permission sets -> fits <= 64 KiB and replays cleanly!
    let mut fake_500 = healthy();
    let mut arns = Vec::with_capacity(500);
    for i in 0..500usize {
        let arn = format!("arn:aws:sso:::permissionSet/ssoins-7223000000000001/ps-{i:016}");
        fake_500.sso_permission_set.insert(
            (US.to_owned(), INSTANCE_ARN.to_owned(), arn.clone()),
            Ok(IdentityCenterPermissionSet {
                arn: arn.clone(),
                name: Some(format!("PermissionSet-{i:04}")),
                session_duration: Some("PT4H".to_owned()),
            }),
        );
        fake_500.sso_managed_policies.insert(
            (US.to_owned(), INSTANCE_ARN.to_owned(), arn.clone(), None),
            page(Vec::new()),
        );
        fake_500.sso_inline_policy.insert(
            (US.to_owned(), INSTANCE_ARN.to_owned(), arn.clone()),
            Ok(None),
        );
        fake_500.sso_customer_managed_policy_refs.insert(
            (US.to_owned(), INSTANCE_ARN.to_owned(), arn.clone(), None),
            page(Vec::new()),
        );
        arns.push(arn);
    }
    fake_500
        .sso_permission_sets
        .insert((US.to_owned(), INSTANCE_ARN.to_owned(), None), page(arns));
    let (_eval, check_500) = run_rule(
        &fake_500,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check_500, Outcome::Passed);
}

// ---------------------------------------------------------------------------
// Offline tamper rejection & secret hygiene across all 3 rules
// ---------------------------------------------------------------------------

#[tokio::test]
async fn identity_center_judges_reject_tampered_outcomes_and_forged_judged_payloads() {
    let fake = healthy();
    let now = fixed_now();

    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (_eval, check) = run_rule(&fake, rule, &healthy_settings(), &healthy_roster()).await;
        let record = serde_json::to_value(&check).unwrap();
        assert_eq!(
            replayed(record.clone(), rule.check_prefix)
                .unwrap()
                .outcome,
            Outcome::Passed
        );

        // Tampered outcome is rejected.
        let mut tampered = record.clone();
        tampered["outcome"] = serde_json::json!("failed");
        assert!(
            replayed(tampered, rule.check_prefix).is_err(),
            "{}: tampered outcome must fail replay",
            rule.id
        );

        // Stripped judged payload is rejected.
        let mut stripped = record.clone();
        stripped.as_object_mut().unwrap().remove("judged");
        assert!(
            replayed(stripped, rule.check_prefix).is_err(),
            "{}: missing judged payload must fail replay",
            rule.id
        );

        // Forged unknown field in judged is rejected (`deny_unknown_fields`).
        let mut extra_field = record.clone();
        extra_field["judged"]["forged"] = serde_json::json!(true);
        assert!(
            replayed(extra_field, rule.check_prefix).is_err(),
            "{}: unknown judged field must fail replay",
            rule.id
        );
    }

    // Inconsistent JudgedSessionDuration forged to Passed is rejected.
    let (_eval, sess_check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    let mut forged_sess = serde_json::to_value(&sess_check).unwrap();
    forged_sess["judged"] = serde_json::to_value(JudgedSessionDuration {
        has_active_instance: true,
        read_incomplete: false,
        unproven: false,
        permission_set_count: 1,
        max_duration_secs: None,
    })
    .unwrap();
    assert!(
        replayed(
            forged_sess,
            rules::IDENTITY_CENTER_SESSION_DURATION.check_prefix
        )
        .is_err()
    );

    // `not_read` produces valid replayable InsufficientEvidence bundles for all 3 rules.
    for (rule, eval) in collect::not_read(
        CallError::Denied,
        "STS AssumeRole",
        &super::essential_eight::healthy_settings(),
        &healthy_settings(),
    ) {
        if ![
            rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
            rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED.id,
            rules::IDENTITY_CENTER_SESSION_DURATION.id,
        ]
        .contains(&rule.id)
        {
            continue;
        }
        let check = collect::recorded("northwind", ACCOUNT, &[], rule, eval, now, now);
        assert_replays(&check, Outcome::InsufficientEvidence);
        let mut tampered = serde_json::to_value(&check).unwrap();
        tampered["outcome"] = serde_json::json!("passed");
        assert!(replayed(tampered, rule.check_prefix).is_err());
    }
}

#[tokio::test]
async fn identity_center_secret_hygiene_keeps_secrets_and_raw_emails_out_of_privileged_judged() {
    let mut fake = healthy();
    failing_account(&mut fake);

    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (_eval, check) = run_rule(&fake, rule, &healthy_settings(), &healthy_roster()).await;
        let bundle = portable::export("northwind", &check).unwrap();
        let serialized = serde_json::to_string(&bundle).unwrap();
        for forbidden in [
            "AKIA",
            "ASIA",
            "aws_secret_access_key",
            "x-amz-security-token",
            "OPEN_COMPLIANCE_AWS_EXTERNAL_ID",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "{}: exported bundle must not contain {forbidden}",
                rule.id
            );
        }
        if rule.id == rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id {
            let judged_json = serde_json::to_string(&bundle.record["judged"]).unwrap();
            for email in [
                "priya@northwind.example",
                "sam@northwind.example",
                "rogue@northwind.example",
                "@northwind.example",
            ] {
                assert!(
                    !judged_json.contains(email),
                    "JudgedPrivilegedAccess must hash principal tokens and never store raw email {email}: {judged_json}"
                );
            }
            // Confirm `judged` holds only 16-hex digests, never raw user names or emails.
            let parsed: JudgedPrivilegedAccess =
                serde_json::from_value(bundle.record["judged"].clone()).unwrap();
            assert!(!parsed.admin_principals.is_empty());
            for tokens in &parsed.admin_principals {
                assert!(!tokens.is_empty());
                for digest in tokens {
                    assert_eq!(digest.len(), 16);
                    assert!(
                        digest
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    );
                }
            }
        }
    }
}

#[test]
fn judged_leavers_empty_map_round_trips_cleanly() {
    let payload = JudgedIdentityCenterLeavers {
        has_active_instance: true,
        read_incomplete: false,
        roster_ready: true,
        users_listed: 3,
        unreadable_users: false,
        passed: 2,
        undecided: 0,
        still_active: BTreeMap::new(),
    };
    let json = serde_json::to_value(&payload).unwrap();
    assert!(json.get("stillActive").is_none());
    let round_trip: JudgedIdentityCenterLeavers = serde_json::from_value(json).unwrap();
    assert_eq!(round_trip, payload);
}
