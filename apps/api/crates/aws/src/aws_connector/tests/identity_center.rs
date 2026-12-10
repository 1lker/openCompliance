//! Comprehensive fixture, fail-closed, stress-export, secret-hygiene, and offline judged replay
//! tests for the three AWS IAM Identity Center rules:
//! - `aws-identity-center-privileged-access-approved@1`
//! - `aws-identity-center-leavers-deactivated@1`
//! - `aws-identity-center-session-duration@1`

use std::collections::BTreeMap;

use chrono::{Days, NaiveDate, TimeZone, Utc};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use super::{
    ACCOUNT, ADMINISTRATOR_ACCESS, CallError, CoverageReason, CoverageState, EU, EVERYTHING, Fake,
    IdentityCenterAssignment, IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup,
    IdentityCenterGroupMembership, IdentityCenterInstance, IdentityCenterInstanceDetails,
    IdentityCenterInstanceRegion, IdentityCenterInstanceStatus, IdentityCenterManagedPolicy,
    IdentityCenterPermissionSet, IdentityCenterPrincipalType, IdentityCenterUser,
    IdentityCenterUserStatus, Outcome, Page, PasswordStandard, READ_ONLY, RuleIdentity, US,
    collect, details, healthy, lease, page, regions, replayed, rules,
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
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn roster_with(people: Vec<Person>, complete: bool) -> hr_roster::Latest {
    hr_roster::Latest::One(Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 0).unwrap(),
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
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
        primary_region: Some(US.to_owned()),
        regions: vec![IdentityCenterInstanceRegion {
            region_name: US.to_owned(),
            is_primary_region: true,
            status: Some("ACTIVE".to_owned()),
        }],
    }
}

fn active_instance_details(
    arn: &str,
    identity_store_id: &str,
    primary_region: Option<&str>,
    permission_sets_enabled: Option<bool>,
) -> IdentityCenterInstanceDetails {
    IdentityCenterInstanceDetails {
        arn: arn.to_owned(),
        identity_store_id: identity_store_id.to_owned(),
        status: IdentityCenterInstanceStatus::Active,
        permission_sets_enabled,
        primary_region: primary_region.map(str::to_owned),
        regions: Vec::new(),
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
    fake.sso_instances
        .insert((EU.to_owned(), None), page(Vec::new()));
    fake.sso_instances
        .insert((US.to_owned(), None), page(vec![active_instance()]));
    fake.sso_describe_instance.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned()),
        Ok(active_instance_details(
            INSTANCE_ARN,
            IDENTITY_STORE_ID,
            Some(US),
            Some(true),
        )),
    );

    fake.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        page(vec![ADMIN_PS_ARN.to_owned(), READONLY_PS_ARN.to_owned()]),
    );
    fake.sso_permission_set.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
        ),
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
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
        ),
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
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
        ),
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
    assert!(
        details(&eval).contains("Platform Admins"),
        "{}",
        details(&eval)
    );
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
    missing_group_meta.identity_store_groups.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(Vec::new()),
    );
    let (eval, check) = run_rule(
        &missing_group_meta,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    assert!(
        details(&eval).contains(ADMINS_GROUP_ID),
        "{}",
        details(&eval)
    );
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
    //    connector health stays Verified, and offline replay holds across ALL THREE rules
    //    (including Rule 2 with a 0-leaver roster, which must NOT return NotApplicable).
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
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (_eval, check) = run_rule(&no_idc, rule, &healthy_settings(), &healthy_roster()).await;
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "{}",
            rule.id
        );
    }
    let zero_leaver_roster = roster_with(
        vec![person(
            "p1",
            Status::Active,
            None,
            Some("priya@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &no_idc,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &zero_leaver_roster,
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

    // 4. Multi-Region replicated instance deduplication: same instance_arn in EU (alphabetically
    //    first, secondary replica) and US (PrimaryRegion). Reads must route to US only and skip EU.
    let mut replicated = healthy();
    let mut replica = active_instance();
    replica.regions.push(IdentityCenterInstanceRegion {
        region_name: EU.to_owned(),
        is_primary_region: false,
        status: Some("ACTIVE".to_owned()),
    });
    replicated
        .sso_instances
        .insert((US.to_owned(), None), page(vec![replica.clone()]));
    replicated
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![replica]));
    // Inject errors in EU to prove the secondary replica Region is never queried for permission
    // sets or Identity Store users.
    replicated.sso_permission_sets.insert(
        (EU.to_owned(), INSTANCE_ARN.to_owned(), None),
        Err(CallError::Unavailable),
    );
    replicated.identity_store_users.insert(
        (EU.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Err(CallError::Unavailable),
    );
    let (eval, check) = run_rule(
        &replicated,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    assert!(details(&eval).contains("was inspected in its primary Region."));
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
    fake_500.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(users_500),
    );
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
        primary_region: Some(EU.to_owned()),
        regions: Vec::new(),
    };
    shared_store
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![eu_instance]));
    shared_store.sso_describe_instance.insert(
        (
            EU.to_owned(),
            "arn:aws:sso:::instance/ssoins-7223000000000002".to_owned(),
        ),
        Ok(active_instance_details(
            "arn:aws:sso:::instance/ssoins-7223000000000002",
            IDENTITY_STORE_ID,
            Some(EU),
            Some(true),
        )),
    );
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
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
        ),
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
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
        ),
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
            (
                US.to_owned(),
                INSTANCE_ARN.to_owned(),
                ADMIN_PS_ARN.to_owned(),
            ),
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
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
        ),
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
            primary_region: Some(US.to_owned()),
            regions: Vec::new(),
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
            replayed(record.clone(), rule.check_prefix).unwrap().outcome,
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
async fn identity_center_privileged_judged_hashes_principals_and_excludes_raw_emails() {
    let mut fake = healthy();
    failing_account(&mut fake);

    let (_eval, check) = run_rule(
        &fake,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    let bundle = portable::export("northwind", &check).unwrap();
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

// ---------------------------------------------------------------------------
// Gate 2 regression tests: compaction floor, CM-policy & shared-store
// observations, boundary matrices, pagination loops, and deadline expiry
// ---------------------------------------------------------------------------

#[tokio::test]
async fn privileged_access_2000_compaction_preserves_gap_and_failure_and_handles_unset() {
    let build_2000 = || {
        let mut fake = healthy();
        let mut users = Vec::with_capacity(2000);
        let mut assignments = Vec::with_capacity(2000);
        for i in 0..2000usize {
            let uid = format!("u-big-{i:04}");
            let uname = format!("user{i:04}");
            let email = format!("user{i:04}@northwind.example");
            users.push(idc_user(
                &uid,
                Some(&uname),
                Some(&format!("Big Admin {i:04}")),
                &[&email],
                IdentityCenterUserStatus::Enabled,
            ));
            assignments.push(IdentityCenterAssignment {
                account_id: ACCOUNT.to_owned(),
                permission_set_arn: ADMIN_PS_ARN.to_owned(),
                principal_id: uid,
                principal_type: IdentityCenterPrincipalType::User,
            });
        }
        fake.identity_store_users.insert(
            (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
            page(users),
        );
        fake.sso_account_assignments.insert(
            (
                US.to_owned(),
                INSTANCE_ARN.to_owned(),
                ACCOUNT.to_owned(),
                ADMIN_PS_ARN.to_owned(),
                None,
            ),
            page(assignments),
        );
        fake
    };

    // 1. 2,000 unapproved principals + regional Gap: compacts cleanly <= 64 KiB, replays to
    //    Failed, AND retains both the failed API call name and an unapproved failure witness.
    let mut fake_gap = build_2000();
    fake_gap.sso_customer_managed_policy_refs.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        Err(CallError::Denied),
    );
    let settings_none = IdentityCenterSettings::defaults().with_no_approved_admin_principals();
    let (_eval, check_gap) = run_rule(
        &fake_gap,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &settings_none,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check_gap, Outcome::Failed);
    let rec_gap = serde_json::to_value(&check_gap).unwrap();
    let judged_gap: JudgedPrivilegedAccess =
        serde_json::from_value(rec_gap["judged"].clone()).unwrap();
    assert!(judged_gap.omitted_admin_principals > 0);
    assert_eq!(
        judged_gap.admin_principals.len() + judged_gap.omitted_admin_principals,
        2000
    );
    let obs_text: String = check_gap
        .observations()
        .iter()
        .map(|obs| obs.detail.as_str())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        obs_text.contains("SSO Admin ListCustomerManagedPolicyReferencesInPermissionSet"),
        "compaction must preserve regional Gap call name in observations: {obs_text}"
    );
    assert!(
        obs_text.contains("holds unapproved administrator access"),
        "compaction must preserve at least one unapproved failure witness: {obs_text}"
    );

    // 2. 2,000 principals with `approved_admin_principals = State::Unset`: compacts cleanly,
    //    preserves SettingNotSet + blocking_settings, and replays to InsufficientEvidence.
    let fake_unset = build_2000();
    let unset = IdentityCenterSettings::defaults();
    let (_eval, check_unset) = run_rule(
        &fake_unset,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &unset,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check_unset, Outcome::InsufficientEvidence);
    assert_eq!(
        check_unset.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        check_unset.blocking_settings(),
        [APPROVED_ADMIN_PRINCIPALS.key]
    );
    let rec_unset = serde_json::to_value(&check_unset).unwrap();
    let judged_unset: JudgedPrivilegedAccess =
        serde_json::from_value(rec_unset["judged"].clone()).unwrap();
    assert!(judged_unset.omitted_admin_principals > 0);
    assert_eq!(
        judged_unset.admin_principals.len() + judged_unset.omitted_admin_principals,
        2000
    );
}

#[tokio::test]
async fn privileged_access_cm_policy_assignment_gap_does_not_claim_zero_assignments() {
    let mut fake = healthy();
    fake.sso_customer_managed_policy_refs.insert(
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
    fake.sso_provisioned_accounts.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(vec![ACCOUNT.to_owned()]),
    );
    fake.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        Err(CallError::Denied),
    );
    let (eval, check) = run_rule(
        &fake,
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
    let text = details(&eval);
    assert!(text.contains("SSO Admin ListAccountAssignments"), "{text}");
    assert!(
        !text.contains("has no account assignments"),
        "failed ListAccountAssignments must not emit contradictory zero-assignment claim: {text}"
    );
}

#[tokio::test]
async fn privileged_access_group_dedup_cm_precedence_non_active_and_url_encoded_inline() {
    // 1. 0-member group holding AdministratorAccess -> Passed.
    let mut empty_group = healthy();
    empty_group.identity_store_group_memberships.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            ADMINS_GROUP_ID.to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    let (_eval, check) = run_rule(
        &empty_group,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 2. Direct + group assignment to the same user -> deduplicated to 1 principal with both
    //    assignment provenances recorded.
    let mut direct_and_group = healthy();
    direct_and_group.identity_store_group_memberships.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            ADMINS_GROUP_ID.to_owned(),
            None,
        ),
        page(vec![IdentityCenterGroupMembership {
            user_id: PRIYA_ID.to_owned(),
            membership_id: Some("m-priya-dup".to_owned()),
        }]),
    );
    let (eval, check) = run_rule(
        &direct_and_group,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedPrivilegedAccess = serde_json::from_value(rec["judged"].clone()).unwrap();
    assert_eq!(judged.admin_principals.len(), 1);
    let text = details(&eval);
    assert!(
        text.contains("AdministratorAccess on account 111122223333;"),
        "{text}"
    );
    assert!(text.contains("(via group Platform Admins)"), "{text}");

    // 3. Permission set with BOTH AdministratorAccess AND customer-managed policy references ->
    //    FullAdmin takes precedence (Passed when all approved; Failed when unapproved).
    let mut admin_plus_cm = healthy();
    admin_plus_cm.sso_customer_managed_policy_refs.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        page(vec![IdentityCenterCustomerManagedPolicyRef {
            name: "ExtraBoundary".to_owned(),
            path: "/".to_owned(),
        }]),
    );
    let (_eval, check) = run_rule(
        &admin_plus_cm,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    let only_priya = IdentityCenterSettings::defaults()
        .with_approved_admin_principals(&["priya@northwind.example"]);
    let (_eval, check) = run_rule(
        &admin_plus_cm,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &only_priya,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 4. `identitystore:ListGroupMemberships` denied -> InsufficientEvidence + MissingPermission.
    let mut memberships_denied = healthy();
    memberships_denied.identity_store_group_memberships.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            ADMINS_GROUP_ID.to_owned(),
            None,
        ),
        Err(CallError::Denied),
    );
    let (eval, check) = run_rule(
        &memberships_denied,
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
    assert!(details(&eval).contains("Identity Store ListGroupMemberships"));

    // 5. Unresolved group member UserId -> InsufficientEvidence.
    let mut ghost_member = healthy();
    ghost_member.identity_store_group_memberships.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            ADMINS_GROUP_ID.to_owned(),
            None,
        ),
        page(vec![IdentityCenterGroupMembership {
            user_id: "u-ghost-member".to_owned(),
            membership_id: Some("m-ghost".to_owned()),
        }]),
    );
    let (eval, check) = run_rule(
        &ghost_member,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(
        details(&eval).contains("u-ghost-member"),
        "{}",
        details(&eval)
    );

    // 6. FullAdmin `ListAccountsForProvisionedPermissionSet` failure -> InsufficientEvidence + Gap.
    let mut prov_denied = healthy();
    prov_denied.sso_provisioned_accounts.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        Err(CallError::Denied),
    );
    let (eval, check) = run_rule(
        &prov_denied,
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
    assert!(details(&eval).contains("SSO Admin ListAccountsForProvisionedPermissionSet"));

    // 7. Same-Region CREATE_IN_PROGRESS + ACTIVE (and cross-Region DELETE_IN_PROGRESS + ACTIVE):
    //    InsufficientEvidence when healthy, Failed when ACTIVE has an unapproved admin.
    let creating = IdentityCenterInstance {
        arn: "arn:aws:sso:::instance/ssoins-7223000000000099".to_owned(),
        identity_store_id: "d-9067000099".to_owned(),
        name: Some("Pending Instance".to_owned()),
        status: IdentityCenterInstanceStatus::CreateInProgress,
        primary_region: Some(US.to_owned()),
        regions: Vec::new(),
    };
    let mut same_region_mixed = healthy();
    same_region_mixed.sso_instances.insert(
        (US.to_owned(), None),
        page(vec![creating, active_instance()]),
    );
    let (_eval, check) = run_rule(
        &same_region_mixed,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    let (_eval, check) = run_rule(
        &same_region_mixed,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &only_priya,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    let deleting = IdentityCenterInstance {
        arn: "arn:aws:sso:::instance/ssoins-7223000000000088".to_owned(),
        identity_store_id: "d-9067000088".to_owned(),
        name: Some("Deleting EU Instance".to_owned()),
        status: IdentityCenterInstanceStatus::DeleteInProgress,
        primary_region: Some(EU.to_owned()),
        regions: Vec::new(),
    };
    let mut cross_region_mixed = healthy();
    cross_region_mixed
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![deleting]));
    let (_eval, check) = run_rule(
        &cross_region_mixed,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    let (_eval, check) = run_rule(
        &cross_region_mixed,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &only_priya,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 8. URL-encoded InlinePolicy fails closed to InsufficientEvidence.
    let mut url_encoded = healthy();
    url_encoded.sso_inline_policy.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            READONLY_PS_ARN.to_owned(),
        ),
        Ok(Some("%7B%22Version%22%3A%222012-10-17%22%7D".to_owned())),
    );
    let (_eval, check) = run_rule(
        &url_encoded,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn privileged_access_judged_rejects_malformed_hex_and_inconsistent_omitted_tampering() {
    let (_eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    let base = serde_json::to_value(&check).unwrap();
    let prefix = rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.check_prefix;

    for bad_judged in [
        // Uppercase hex digest
        serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: false,
            unproven: false,
            admin_principals: vec![vec!["0123456789ABCDEF".to_owned()]],
            omitted_admin_principals: 0,
        })
        .unwrap(),
        // Short (15-char) hex digest
        serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: false,
            unproven: false,
            admin_principals: vec![vec!["0123456789abcde".to_owned()]],
            omitted_admin_principals: 0,
        })
        .unwrap(),
        // Long (17-char) hex digest
        serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: false,
            unproven: false,
            admin_principals: vec![vec!["0123456789abcdef0".to_owned()]],
            omitted_admin_principals: 0,
        })
        .unwrap(),
        // omitted > 0 with !has_active_instance
        serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: false,
            read_incomplete: false,
            unproven: false,
            admin_principals: Vec::new(),
            omitted_admin_principals: 1,
        })
        .unwrap(),
        // len + omitted overflows usize
        serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: true,
            read_incomplete: false,
            unproven: false,
            admin_principals: vec![vec!["0123456789abcdef".to_owned()]],
            omitted_admin_principals: usize::MAX,
        })
        .unwrap(),
    ] {
        let mut tampered = base.clone();
        tampered["judged"] = bad_judged.clone();
        assert!(
            replayed(tampered, prefix).is_err(),
            "tampered JudgedPrivilegedAccess must fail replay: {bad_judged}"
        );
    }
}

#[tokio::test]
async fn leavers_shared_store_same_region_and_failed_first_read_observations() {
    // 1. Two active instances in the SAME Region sharing `IDENTITY_STORE_ID` report accurately.
    let second_us_arn = "arn:aws:sso:::instance/ssoins-7223000000000002";
    let second_us = IdentityCenterInstance {
        arn: second_us_arn.to_owned(),
        identity_store_id: IDENTITY_STORE_ID.to_owned(),
        name: Some("Second US Instance".to_owned()),
        status: IdentityCenterInstanceStatus::Active,
        primary_region: Some(US.to_owned()),
        regions: Vec::new(),
    };
    let mut same_region = healthy();
    same_region.sso_instances.insert(
        (US.to_owned(), None),
        page(vec![active_instance(), second_us]),
    );
    same_region.sso_describe_instance.insert(
        (US.to_owned(), second_us_arn.to_owned()),
        Ok(active_instance_details(
            second_us_arn,
            IDENTITY_STORE_ID,
            Some(US),
            Some(true),
        )),
    );
    same_region.sso_permission_sets.insert(
        (US.to_owned(), second_us_arn.to_owned(), None),
        page(Vec::new()),
    );
    let (eval, check) = run_rule(
        &same_region,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    let text = details(&eval);
    assert!(
        text.contains("on another instance in this Region"),
        "expected same-Region shared-store wording: {text}"
    );
    assert!(!text.contains("in another Region"), "{text}");

    // 2. Shared `IDENTITY_STORE_ID` across EU and US when EU's `ListUsers` fails: US must NOT
    //    falsely report "was already read".
    let eu_arn = "arn:aws:sso:::instance/ssoins-7223000000000003";
    let eu_inst = IdentityCenterInstance {
        arn: eu_arn.to_owned(),
        identity_store_id: IDENTITY_STORE_ID.to_owned(),
        name: Some("EU Shared Store".to_owned()),
        status: IdentityCenterInstanceStatus::Active,
        primary_region: Some(EU.to_owned()),
        regions: Vec::new(),
    };
    let mut failed_first = healthy();
    failed_first
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![eu_inst]));
    failed_first.sso_describe_instance.insert(
        (EU.to_owned(), eu_arn.to_owned()),
        Ok(active_instance_details(
            eu_arn,
            IDENTITY_STORE_ID,
            Some(EU),
            Some(true),
        )),
    );
    failed_first
        .sso_permission_sets
        .insert((EU.to_owned(), eu_arn.to_owned(), None), page(Vec::new()));
    failed_first.identity_store_users.insert(
        (EU.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Err(CallError::Denied),
    );
    let (eval, check) = run_rule(
        &failed_first,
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
    let text = details(&eval);
    assert!(
        !text.contains("was already read"),
        "failed first ListUsers must not say already read: {text}"
    );
    assert!(
        text.contains("could not be read in eu-west-1"),
        "expected accurate failed-origin wording: {text}"
    );
}

#[tokio::test]
async fn leavers_email_matching_unknown_variants_day_boundaries_and_500_still_active() {
    // 1. UserName-only `@` matching + case/whitespace normalization + different UserName vs Emails.
    let mut username_match = healthy();
    username_match.identity_store_users.insert(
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
                Some("  CLEO@Northwind.Example  "),
                Some("Cleo Park"),
                &[],
                IdentityCenterUserStatus::Disabled,
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &username_match,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    let mut multi_addr = healthy();
    multi_addr.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![idc_user(
            CLEO_ID,
            Some("cleo-login@northwind.example"),
            Some("Cleo Park"),
            &["  CLEO@NORTHWIND.EXAMPLE  ", "cleo.alias@northwind.example"],
            IdentityCenterUserStatus::Enabled,
        )]),
    );
    let alt_login_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 11, 20)),
            Some("cleo-login@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &multi_addr,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &alt_login_roster,
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 2. Non-matching UserStatus::Unknown user does NOT block Passed.
    let mut non_matching_unknown = healthy();
    non_matching_unknown.identity_store_users.insert(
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
                "u-bystander",
                Some("bystander"),
                Some("Bystander"),
                &["bystander@northwind.example"],
                IdentityCenterUserStatus::Unknown(Some("PENDING".to_owned())),
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &non_matching_unknown,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 3. Email-less UserStatus::Unknown user when ALL HR leavers matched Disabled accounts ->
    //    Passed (`unreadable_users == false`).
    let mut emailless_all_disabled = healthy();
    emailless_all_disabled.identity_store_users.insert(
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
                "u-opaque-svc",
                Some("opaque-svc"),
                None,
                &[],
                IdentityCenterUserStatus::Unknown(None),
            ),
        ]),
    );
    let cleo_only_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 11, 30)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &emailless_all_disabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &cleo_only_roster,
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert!(!judged.unreadable_users);

    // 4. UserStatus::Unknown colliding with a Disabled account on the same leaver email ->
    //    InsufficientEvidence (`undecided == 1`).
    let mut disabled_plus_unknown = healthy();
    disabled_plus_unknown.identity_store_users.insert(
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
                "u-cleo-unknown",
                Some("cleo2"),
                Some("Cleo Unknown"),
                &["cleo@northwind.example"],
                IdentityCenterUserStatus::Unknown(None),
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &disabled_plus_unknown,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &cleo_only_roster,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert_eq!(judged.undecided, 1);

    // 5. Exact day-boundary matrix around `fixed_now = 2026-12-06` and `NaiveDate::MAX` / `u16::MAX`.
    let mut cleo_enabled = healthy();
    failing_account(&mut cleo_enabled);
    let grace_0 = IdentityCenterSettings::defaults().with_leaver_grace_days(0);
    let grace_unset = IdentityCenterSettings::defaults();
    let grace_max = IdentityCenterSettings::defaults().with_leaver_grace_days(u16::MAX);

    let today_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 12, 6)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let yesterday_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 12, 5)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let max_date_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(NaiveDate::MAX),
            Some("cleo@northwind.example"),
        )],
        true,
    );

    let (_eval, check) = run_rule(
        &cleo_enabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &grace_0,
        &today_roster,
    )
    .await;
    assert_replays(&check, Outcome::NotApplicable);

    let (_eval, check) = run_rule(
        &cleo_enabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &grace_0,
        &yesterday_roster,
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    let (_eval, check) = run_rule(
        &cleo_enabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &grace_unset,
        &today_roster,
    )
    .await;
    assert_replays(&check, Outcome::NotApplicable);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    let (_eval, check) = run_rule(
        &cleo_enabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &grace_unset,
        &yesterday_roster,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );

    let (_eval, check) = run_rule(
        &cleo_enabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &grace_max,
        &max_date_roster,
    )
    .await;
    assert_replays(&check, Outcome::NotApplicable);

    // 6. 500 still-active leavers across 500 distinct past end dates -> fits <= 64 KiB & replays.
    let mut fake_500_active = healthy();
    let mut users_500 = Vec::with_capacity(500);
    let mut people_500 = Vec::with_capacity(500);
    let base_day = day(2025, 1, 1);
    for i in 0..500u64 {
        let email = format!("active-leaver-{i:04}@northwind.example");
        let end_date = base_day.checked_add_days(Days::new(i)).unwrap();
        users_500.push(idc_user(
            &format!("u-al-{i:04}"),
            Some(&format!("al{i:04}")),
            Some(&format!("Active Leaver {i:04}")),
            &[&email],
            IdentityCenterUserStatus::Enabled,
        ));
        people_500.push(person(
            &format!("p-al-{i:04}"),
            Status::Leaver,
            Some(end_date),
            Some(&email),
        ));
    }
    fake_500_active.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(users_500),
    );
    let active_500_roster = roster_with(people_500, true);
    let (_eval, check_500_active) = run_rule(
        &fake_500_active,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &active_500_roster,
    )
    .await;
    assert_replays(&check_500_active, Outcome::Failed);
    let rec_500 = serde_json::to_value(&check_500_active).unwrap();
    let judged_500: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec_500["judged"].clone()).unwrap();
    assert_eq!(judged_500.still_active.len(), 500);
}

#[tokio::test]
async fn session_duration_edge_cases_pagination_loop_and_deadline_expiry() {
    let set_durations = |admin_dur: &str, readonly_dur: &str| {
        let mut fake = healthy();
        fake.sso_permission_set.insert(
            (
                US.to_owned(),
                INSTANCE_ARN.to_owned(),
                ADMIN_PS_ARN.to_owned(),
            ),
            Ok(IdentityCenterPermissionSet {
                arn: ADMIN_PS_ARN.to_owned(),
                name: Some("AdministratorAccess".to_owned()),
                session_duration: Some(admin_dur.to_owned()),
            }),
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
                session_duration: Some(readonly_dur.to_owned()),
            }),
        );
        fake
    };

    let max_1h = IdentityCenterSettings::defaults().with_max_session_duration_hours(1);
    let max_12h = IdentityCenterSettings::defaults().with_max_session_duration_hours(12);

    // 1. PT1H0M1S (3,601s) vs 1h (3,600s) -> Failed.
    let (_eval, check) = run_rule(
        &set_durations("PT1H0M1S", "PT1H"),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &max_1h,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 2. PT0H1M (60s) and PT1H vs 1h -> Passed.
    let (_eval, check) = run_rule(
        &set_durations("PT0H1M", "PT1H"),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &max_1h,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 3. PT12H0M0S vs 12h -> Passed.
    let (_eval, check) = run_rule(
        &set_durations("PT12H0M0S", "PT4H"),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &max_12h,
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);

    // 4. PT00H (zero total) -> rejected (InsufficientEvidence).
    let (_eval, check) = run_rule(
        &set_durations("PT00H", "PT1H"),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 5. u64::MAX seconds (`PT18446744073709551615S`) -> Failed (no overflow panic);
    //    checked-mul overflow (`PT18446744073709551615H`) and u64 parse overflow
    //    (`PT18446744073709551616S`) -> rejected (InsufficientEvidence).
    let (_eval, check) = run_rule(
        &set_durations("PT18446744073709551615S", "PT1H"),
        rules::IDENTITY_CENTER_SESSION_DURATION,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    for overflow in ["PT18446744073709551615H", "PT18446744073709551616S"] {
        let (_eval, check) = run_rule(
            &set_durations(overflow, "PT1H"),
            rules::IDENTITY_CENTER_SESSION_DURATION,
            &healthy_settings(),
            &healthy_roster(),
        )
        .await;
        assert_replays(&check, Outcome::InsufficientEvidence);
    }

    // 6. Repeating NextToken pagination loop -> InsufficientEvidence + SourceUnavailable + replay.
    let mut ps_loop = healthy();
    ps_loop.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        Ok(Page {
            items: vec![ADMIN_PS_ARN.to_owned()],
            next: Some("loop-tok".to_owned()),
        }),
    );
    ps_loop.sso_permission_sets.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            Some("loop-tok".to_owned()),
        ),
        Ok(Page {
            items: vec![READONLY_PS_ARN.to_owned()],
            next: Some("loop-tok".to_owned()),
        }),
    );
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (_eval, check) = run_rule(&ps_loop, rule, &healthy_settings(), &healthy_roster()).await;
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SourceUnavailable)
        );
    }

    let mut users_loop = healthy();
    users_loop.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Ok(Page {
            items: vec![idc_user(
                PRIYA_ID,
                Some("priya"),
                Some("Priya Nair"),
                &["priya@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            )],
            next: Some("u-loop".to_owned()),
        }),
    );
    users_loop.identity_store_users.insert(
        (
            US.to_owned(),
            IDENTITY_STORE_ID.to_owned(),
            Some("u-loop".to_owned()),
        ),
        Ok(Page {
            items: Vec::new(),
            next: Some("u-loop".to_owned()),
        }),
    );
    let (_eval, check) = run_rule(
        &users_loop,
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
            .contains(&CoverageReason::SourceUnavailable)
    );

    // 7. Elapsed deadline (`by(deadline, ...)`) fails closed across all 3 rules and replays.
    let fake = healthy();
    let region_list = regions();
    let (evaluations, finished_at) = collect::run_all(
        &fake,
        &region_list,
        &PasswordStandard::default(),
        &super::essential_eight::healthy_settings(),
        &healthy_settings(),
        &healthy_roster(),
        fake.now_utc,
        Instant::now(),
    )
    .await;
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let eval = evaluations
            .iter()
            .find(|(id, _)| id.id == rule.id)
            .expect("rule evaluated")
            .1
            .clone();
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &region_list,
            rule,
            eval,
            fake.now_utc,
            finished_at,
        );
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SourceUnavailable)
        );
    }

    // 8. Mid-read timeout (`CallError::Unavailable`) during account assignments / user listing ->
    //    Partial coverage, SourceUnavailable, InsufficientEvidence, and replays cleanly.
    let mut mid_timeout = healthy();
    mid_timeout.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            ADMIN_PS_ARN.to_owned(),
            None,
        ),
        Err(CallError::Unavailable),
    );
    mid_timeout.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        Err(CallError::Unavailable),
    );
    for (rule, expected_call) in [
        (
            rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
            "SSO Admin ListAccountAssignments",
        ),
        (
            rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
            "Identity Store ListUsers",
        ),
    ] {
        let (eval, check) =
            run_rule(&mid_timeout, rule, &healthy_settings(), &healthy_roster()).await;
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SourceUnavailable)
        );
        assert!(details(&eval).contains(expected_call), "{}", details(&eval));
    }
}

#[tokio::test]
async fn multi_region_primary_region_routes_reads_to_primary_and_fails_closed_when_unselected() {
    // 1. Multi-Region Organization Instance with PrimaryRegion = us-east-1 replicated in
    //    eu-west-1 (which sorts alphabetically BEFORE us-east-1).
    //    AWS rejects permission-set reads in additional Regions (eu-west-1 returns Unavailable).
    //    Collection MUST inspect us-east-1 (PrimaryRegion), deduplicate eu-west-1 as a replica,
    //    pass all 3 rules with Complete coverage, and keep connector health Verified.
    let replicated = IdentityCenterInstance {
        arn: INSTANCE_ARN.to_owned(),
        identity_store_id: IDENTITY_STORE_ID.to_owned(),
        name: Some("Northwind Org Identity Center".to_owned()),
        status: IdentityCenterInstanceStatus::Active,
        primary_region: Some(US.to_owned()),
        regions: vec![
            IdentityCenterInstanceRegion {
                region_name: US.to_owned(),
                is_primary_region: true,
                status: Some("ACTIVE".to_owned()),
            },
            IdentityCenterInstanceRegion {
                region_name: EU.to_owned(),
                is_primary_region: false,
                status: Some("ACTIVE".to_owned()),
            },
        ],
    };
    let mut multi = healthy();
    multi
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![replicated.clone()]));
    multi
        .sso_instances
        .insert((US.to_owned(), None), page(vec![replicated.clone()]));
    // Simulate AWS rejecting ListPermissionSets in the replicated Region (eu-west-1).
    multi.sso_permission_sets.insert(
        (EU.to_owned(), INSTANCE_ARN.to_owned(), None),
        Err(CallError::Unavailable),
    );
    multi.sso_describe_instance.insert(
        (EU.to_owned(), INSTANCE_ARN.to_owned()),
        Ok(active_instance_details(
            INSTANCE_ARN,
            IDENTITY_STORE_ID,
            Some(US),
            Some(true),
        )),
    );

    let (all_evals, _) = collect::run_all(
        &multi,
        &regions(),
        &PasswordStandard::default(),
        &super::essential_eight::healthy_settings(),
        &healthy_settings(),
        &healthy_roster(),
        multi.now_utc,
        lease(),
    )
    .await;
    assert_eq!(run_health(None, &all_evals).state, HealthState::Verified);
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (_eval, check) = run_rule(&multi, rule, &healthy_settings(), &healthy_roster()).await;
        assert_replays(&check, Outcome::Passed);
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "{}",
            rule.id
        );
    }

    // 2. PrimaryRegion (us-east-1) is NOT in the selected Regions ([eu-west-1]):
    //    All 3 rules MUST fail closed with an explicit gap naming us-east-1 and Partial coverage.
    let eu_only = vec![EU.to_owned()];
    let (eu_evals, finished_at) = collect::run_all(
        &multi,
        &eu_only,
        &PasswordStandard::default(),
        &super::essential_eight::healthy_settings(),
        &healthy_settings(),
        &healthy_roster(),
        multi.now_utc,
        lease(),
    )
    .await;
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let eval = eu_evals
            .iter()
            .find(|(id, _)| id.id == rule.id)
            .expect("rule evaluated")
            .1
            .clone();
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &eu_only,
            rule,
            eval.clone(),
            multi.now_utc,
            finished_at,
        );
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "{}",
            rule.id
        );
        assert!(
            details(&eval).contains(US),
            "{}: gap must name unselected primary Region {US}: {}",
            rule.id,
            details(&eval)
        );
    }

    // 3. Secondary Region in Regions[] has non-ACTIVE status ("ADDING"): fails closed to
    //    InsufficientEvidence instead of passing silently.
    let adding_eu = IdentityCenterInstance {
        regions: vec![
            IdentityCenterInstanceRegion {
                region_name: US.to_owned(),
                is_primary_region: true,
                status: Some("ACTIVE".to_owned()),
            },
            IdentityCenterInstanceRegion {
                region_name: EU.to_owned(),
                is_primary_region: false,
                status: Some("ADDING".to_owned()),
            },
        ],
        ..replicated
    };
    let mut adding_fake = multi;
    adding_fake
        .sso_instances
        .insert((EU.to_owned(), None), page(vec![adding_eu]));
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (eval, check) =
            run_rule(&adding_fake, rule, &healthy_settings(), &healthy_roster()).await;
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert!(
            details(&eval).contains("ADDING"),
            "{}: non-ACTIVE Region status must be reported: {}",
            rule.id,
            details(&eval)
        );
    }
}

#[tokio::test]
async fn leavers_emailless_enabled_users_and_missing_roster_fields_never_pass() {
    // 1. Email-less ENABLED user (`cpark`, `emails: []`) alongside a NoAccount leaver:
    //    MUST settle as InsufficientEvidence (never Passed!), name the unmatchable active count,
    //    set `unreadable_users = true`, and replay offline to InsufficientEvidence.
    let mut emailless_enabled = healthy();
    emailless_enabled.identity_store_users.insert(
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
                "u-cpark-noemail",
                Some("cpark"),
                Some("Cleo Park"),
                &[],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    let (eval, check) = run_rule(
        &emailless_enabled,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    let text = details(&eval);
    assert!(
        text.contains("1 enabled AWS Identity Store user has no email address"),
        "observation must name exact unmatchable enabled user count: {text}"
    );
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert!(judged.unreadable_users);

    // 2. Email-less ENABLED user even when the only leaver matched a Disabled account:
    //    an email-less ENABLED user must NEVER produce Outcome::Passed.
    let mut emailless_with_disabled_leaver = healthy();
    emailless_with_disabled_leaver.identity_store_users.insert(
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
                "u-cpark-alt",
                Some("cpark-admin"),
                Some("Cleo Alt"),
                &[],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    let cleo_only_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            Some(day(2026, 11, 30)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let (_eval, check) = run_rule(
        &emailless_with_disabled_leaver,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &cleo_only_roster,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);

    // 3. 100% email-less directory (zero matchable email identifiers across all listed users):
    //    MUST settle as InsufficientEvidence and replay identically.
    let mut all_emailless = healthy();
    all_emailless.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![
            idc_user(
                "u-1",
                Some("jdoe"),
                Some("Jane Doe"),
                &[],
                IdentityCenterUserStatus::Enabled,
            ),
            idc_user(
                "u-2",
                Some("cpark"),
                Some("Cleo Park"),
                &[],
                IdentityCenterUserStatus::Disabled,
            ),
        ]),
    );
    let (eval, check) = run_rule(
        &all_emailless,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(
        details(&eval).contains("None of the 2 AWS Identity Store users reported an email address"),
        "{}",
        details(&eval)
    );

    // 4. Email-less ENABLED user PLUS another leaver proven ActiveAfterGrace:
    //    Failed precedence MUST stand over InsufficientEvidence in live run and offline replay.
    let mut emailless_plus_failed = healthy();
    emailless_plus_failed.identity_store_users.insert(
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
                "u-emailless-svc",
                Some("svc-ops"),
                None,
                &[],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    let (_eval, check) = run_rule(
        &emailless_plus_failed,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Failed);

    // 5. Standing::NoEndDate (enabled leaver with no end_date in HR roster) ->
    //    InsufficientEvidence (`undecided == 1`) + replay.
    let mut active_cleo = healthy();
    active_cleo.identity_store_users.insert(
        (US.to_owned(), IDENTITY_STORE_ID.to_owned(), None),
        page(vec![idc_user(
            CLEO_ID,
            Some("cleo"),
            Some("Cleo Park"),
            &["cleo@northwind.example"],
            IdentityCenterUserStatus::Enabled,
        )]),
    );
    let no_end_date_roster = roster_with(
        vec![person(
            "p3",
            Status::Leaver,
            None,
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let (eval, check) = run_rule(
        &active_cleo,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &no_end_date_roster,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(details(&eval).contains("no end date"), "{}", details(&eval));
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert_eq!(judged.undecided, 1);

    // 6. Standing::NoWorkEmail (HR leaver with no work_email) ->
    //    InsufficientEvidence (`undecided == 1`) + replay.
    let no_email_roster = roster_with(
        vec![person("p5", Status::Leaver, Some(day(2026, 11, 20)), None)],
        true,
    );
    let (eval, check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &no_email_roster,
    )
    .await;
    assert_replays(&check, Outcome::InsufficientEvidence);
    assert!(
        details(&eval).contains("no work email"),
        "{}",
        details(&eval)
    );
    let rec = serde_json::to_value(&check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert_eq!(judged.undecided, 1);
}

#[tokio::test]
async fn account_instance_keeps_connector_healthy_and_rules_1_and_3_insufficient() {
    // Account Instance reports PermissionSetsEnabled = false from sso:DescribeInstance.
    // Calling ListPermissionSets would fail with ValidationException (Unavailable).
    // Collection MUST NOT call ListPermissionSets: Rules 1 & 3 settle as InsufficientEvidence
    // with Complete coverage (never Passed), overall connector health stays Verified, and Rule 2
    // still evaluates Identity Store users cleanly.
    let mut acct = healthy();
    acct.sso_describe_instance.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned()),
        Ok(active_instance_details(
            INSTANCE_ARN,
            IDENTITY_STORE_ID,
            Some(US),
            Some(false),
        )),
    );
    acct.sso_permission_sets.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned(), None),
        Err(CallError::Unavailable),
    );

    let (all_evals, _) = collect::run_all(
        &acct,
        &regions(),
        &PasswordStandard::default(),
        &super::essential_eight::healthy_settings(),
        &healthy_settings(),
        &healthy_roster(),
        acct.now_utc,
        lease(),
    )
    .await;
    assert_eq!(
        run_health(None, &all_evals).state,
        HealthState::Verified,
        "Account Instance must not degrade overall AWS connector health"
    );

    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (eval, check) = run_rule(&acct, rule, &healthy_settings(), &healthy_roster()).await;
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "{} must keep Complete coverage on Account Instance",
            rule.id
        );
        assert!(
            details(&eval).contains("account instance"),
            "{}: {}",
            rule.id,
            details(&eval)
        );
    }

    // Rule 2 still reads Identity Store users and settles cleanly on an Account Instance.
    let (_eval, check) = run_rule(
        &acct,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    assert_replays(&check, Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    // Denied DescribeInstance still fails closed with MissingPermission gap on Rules 1 & 3.
    let mut describe_denied = healthy();
    describe_denied.sso_describe_instance.insert(
        (US.to_owned(), INSTANCE_ARN.to_owned()),
        Err(CallError::Denied),
    );
    for rule in [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ] {
        let (eval, check) = run_rule(
            &describe_denied,
            rule,
            &healthy_settings(),
            &healthy_roster(),
        )
        .await;
        assert_replays(&check, Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );
        assert!(
            details(&eval).contains("SSO Admin DescribeInstance"),
            "{}",
            details(&eval)
        );
    }
}

#[tokio::test]
async fn leavers_multi_hr_composed_roster_provenance_conflicts_and_replay() {
    let as_of_bhr = Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 0).unwrap();
    let as_of_deel = Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap();
    let make_roster = |as_of, complete, people| Roster {
        as_of,
        complete,
        people,
        sources: Vec::new(),
        conflicts: Vec::new(),
    };

    // 1. Two active HR sources (BambooHR + Deel): disjoint leavers + active-overrides-leaver
    //    combine with per-person source provenance -> Passed + offline replay.
    let composed_clean = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            make_roster(
                as_of_bhr,
                true,
                vec![
                    person("b-1", Status::Active, None, Some("priya@northwind.example")),
                    person("b-sam", Status::Active, None, Some("sam@northwind.example")),
                    person(
                        "b-cleo",
                        Status::Leaver,
                        Some(day(2026, 11, 30)),
                        Some("cleo@northwind.example"),
                    ),
                ],
            ),
        ),
        (
            Provider::Deel,
            true,
            make_roster(
                as_of_deel,
                true,
                vec![
                    person(
                        "d-sam",
                        Status::Leaver,
                        Some(day(2026, 10, 1)),
                        Some("sam@northwind.example"),
                    ),
                    person(
                        "d-dana",
                        Status::Leaver,
                        Some(day(2026, 11, 25)),
                        Some("dana@northwind.example"),
                    ),
                ],
            ),
        ),
    ]);
    let (_eval, clean_check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &composed_clean,
    )
    .await;
    assert_replays(&clean_check, Outcome::Passed);
    let roster_obs = clean_check
        .observations()
        .iter()
        .find(|obs| obs.key == "roster")
        .expect("missing roster observation");
    assert!(
        roster_obs.detail.contains("BambooHR and Deel"),
        "{roster_obs:?}"
    );
    let leavers_obs = clean_check
        .observations()
        .iter()
        .find(|obs| obs.key == "leavers")
        .expect("missing leavers observation");
    assert!(
        leavers_obs
            .detail
            .contains("cleo@northwind.example (BambooHR)"),
        "{leavers_obs:?}"
    );
    assert!(
        leavers_obs.detail.contains("dana@northwind.example (Deel)"),
        "{leavers_obs:?}"
    );
    assert!(
        !leavers_obs.detail.contains("sam@northwind.example"),
        "active-overrides-leaver must not flag Sam as a leaver: {leavers_obs:?}"
    );

    // 2. Multi-HR zero-leaver roster names both HR sources in `summary-nobody-left`.
    let multi_nobody_left = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            make_roster(
                as_of_bhr,
                true,
                vec![person(
                    "b-1",
                    Status::Active,
                    None,
                    Some("priya@northwind.example"),
                )],
            ),
        ),
        (
            Provider::Deel,
            true,
            make_roster(
                as_of_deel,
                true,
                vec![person(
                    "d-1",
                    Status::Active,
                    None,
                    Some("sam@northwind.example"),
                )],
            ),
        ),
    ]);
    let (_eval, nobody_check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &multi_nobody_left,
    )
    .await;
    assert_replays(&nobody_check, Outcome::NotApplicable);
    let nobody_obs = nobody_check
        .observations()
        .iter()
        .find(|obs| obs.key == "summary-nobody-left")
        .expect("missing summary-nobody-left");
    assert!(
        nobody_obs.detail.contains("BambooHR and Deel"),
        "{nobody_obs:?}"
    );

    // 3. Incomplete second HR source fails closed naming the incomplete HR source.
    let incomplete_multi = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            make_roster(
                as_of_bhr,
                true,
                vec![person(
                    "b-cleo",
                    Status::Leaver,
                    Some(day(2026, 11, 30)),
                    Some("cleo@northwind.example"),
                )],
            ),
        ),
        (
            Provider::Deel,
            false,
            make_roster(as_of_deel, false, Vec::new()),
        ),
    ]);
    let (_eval, inc_check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &incomplete_multi,
    )
    .await;
    assert_replays(&inc_check, Outcome::InsufficientEvidence);
    let gap_obs = inc_check
        .observations()
        .iter()
        .find(|obs| obs.key == "evidence-gap-roster")
        .expect("missing evidence-gap-roster");
    assert!(
        gap_obs.detail.contains("BambooHR and Deel") && gap_obs.detail.contains("Deel"),
        "{gap_obs:?}"
    );

    // 4. Conflicting person alongside passing leaver prevents false Pass -> InsufficientEvidence
    //    with `hr-roster-conflict-0` and offline replay parity; alongside failing leaver preserves
    //    Failed while still reporting the conflict.
    let conflict_with_leaver = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            make_roster(
                as_of_bhr,
                true,
                vec![
                    person(
                        "b-cleo",
                        Status::Leaver,
                        Some(day(2026, 11, 30)),
                        Some("cleo@northwind.example"),
                    ),
                    person(
                        "b-conf",
                        Status::Active,
                        None,
                        Some("conflict@northwind.example"),
                    ),
                ],
            ),
        ),
        (
            Provider::Deel,
            true,
            make_roster(
                as_of_deel,
                true,
                vec![person(
                    "d-conf",
                    Status::NotStarted,
                    None,
                    Some("conflict@northwind.example"),
                )],
            ),
        ),
    ]);
    let (_eval, conf_pass_check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &conflict_with_leaver,
    )
    .await;
    assert_replays(&conf_pass_check, Outcome::InsufficientEvidence);
    let conflict_obs = conf_pass_check
        .observations()
        .iter()
        .find(|obs| obs.key == "hr-roster-conflict-0")
        .expect("missing hr-roster-conflict-0");
    assert_eq!(conflict_obs.label, "Conflicting HR record");
    assert!(
        conflict_obs.detail.contains("conflict@northwind.example"),
        "{conflict_obs:?}"
    );
    let rec = serde_json::to_value(&conf_pass_check).unwrap();
    let judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(rec["judged"].clone()).unwrap();
    assert_eq!(judged.passed, 1);
    assert_eq!(judged.undecided, 1);

    let mut active_fail = healthy();
    failing_account(&mut active_fail);
    let (_eval, conf_fail_check) = run_rule(
        &active_fail,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &conflict_with_leaver,
    )
    .await;
    assert_replays(&conf_fail_check, Outcome::Failed);
    assert!(
        conf_fail_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );

    // 5. All-conflicting composed roster (`people.is_empty() && !conflicts.is_empty()`) reports
    //    HR conflicts with InsufficientEvidence rather than NotApplicable / `summary-nobody-left`.
    let all_conflicting = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            make_roster(
                as_of_bhr,
                true,
                vec![person(
                    "b-conf",
                    Status::Active,
                    None,
                    Some("conflict@northwind.example"),
                )],
            ),
        ),
        (
            Provider::Deel,
            true,
            make_roster(
                as_of_deel,
                true,
                vec![person(
                    "d-conf",
                    Status::NotStarted,
                    None,
                    Some("conflict@northwind.example"),
                )],
            ),
        ),
    ]);
    let (_eval, all_conf_check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &all_conflicting,
    )
    .await;
    assert_replays(&all_conf_check, Outcome::InsufficientEvidence);
    assert!(
        all_conf_check
            .observations()
            .iter()
            .all(|obs| obs.key != "summary-nobody-left"),
        "all-conflicting roster must not emit summary-nobody-left"
    );
    assert!(
        all_conf_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );
    let all_conf_rec = serde_json::to_value(&all_conf_check).unwrap();
    let all_conf_judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(all_conf_rec["judged"].clone()).unwrap();
    assert_eq!(all_conf_judged.passed, 0);
    assert_eq!(all_conf_judged.undecided, 1);
    assert!(!all_conf_judged.unreadable_users);

    // 6. Many HR conflicts overflow cleanly via `unlisted-conflicts` within 64 KiB & replay.
    let mut bhr_many = Vec::with_capacity(250);
    let mut deel_many = Vec::with_capacity(250);
    for i in 0..250usize {
        let email = format!("conf{i:03}@northwind.example");
        bhr_many.push(person(
            &format!("b-{i:03}"),
            Status::Active,
            None,
            Some(&email),
        ));
        deel_many.push(person(
            &format!("d-{i:03}"),
            Status::NotStarted,
            None,
            Some(&email),
        ));
    }
    let many_conflicts = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            make_roster(as_of_bhr, true, bhr_many),
        ),
        (
            Provider::Deel,
            true,
            make_roster(as_of_deel, true, deel_many),
        ),
    ]);
    let (_eval, many_check) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &many_conflicts,
    )
    .await;
    assert_replays(&many_check, Outcome::InsufficientEvidence);
    assert!(
        many_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );
    assert!(
        many_check
            .observations()
            .iter()
            .any(|obs| obs.key == "unlisted-conflicts")
    );
    let many_rec = serde_json::to_value(&many_check).unwrap();
    let many_judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(many_rec["judged"].clone()).unwrap();
    assert_eq!(many_judged.undecided, 250);

    // 7. Active aliased Identity Store user shared between a past-grace Leaver in `roster.people`
    //    and a conflicting HR person in `roster.conflicts` -> InsufficientEvidence (NEVER Failed).
    let mut aliased_fake = healthy();
    aliased_fake.identity_store_users.insert(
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
                Some("Cleo Aliased"),
                &["cleo@northwind.example", "conflict@northwind.example"],
                IdentityCenterUserStatus::Enabled,
            ),
        ]),
    );
    let (_eval, aliased_check) = run_rule(
        &aliased_fake,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &conflict_with_leaver,
    )
    .await;
    assert_replays(&aliased_check, Outcome::InsufficientEvidence);
    let aliased_rec = serde_json::to_value(&aliased_check).unwrap();
    let aliased_judged: JudgedIdentityCenterLeavers =
        serde_json::from_value(aliased_rec["judged"].clone()).unwrap();
    assert_eq!(aliased_judged.undecided, 2);
    assert!(aliased_judged.still_active.is_empty());
}

#[tokio::test]
async fn leavers_single_hr_byte_for_byte_origin_main_parity() {
    use crate::connector_contract::{Collection, CollectionRun, Coverage, Observation, Target};

    const LEAVERS_SOURCE: &str = "AWS IAM Identity Center (sso-admin and identitystore)";
    let now = fixed_now();
    let expected_description = format!(
        "{} for AWS account {ACCOUNT} in 2 Regions.",
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED.title
    );

    let build_expected =
        |outcome: Outcome, observations: Vec<Observation>, judged: JudgedIdentityCenterLeavers| {
            CheckResult::new(
                Collection {
                    rule: rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
                    target: Target {
                        id: ACCOUNT.to_owned(),
                        name: format!("AWS account {ACCOUNT}"),
                    },
                    run: CollectionRun {
                        requested_scope: regions(),
                        window_from: None,
                        as_of: now,
                        collector_version: "aws-collector@1",
                        started_at: now,
                        finished_at: now,
                    },
                    coverage: Coverage::complete(),
                },
                outcome,
                observations,
                expected_description.clone(),
            )
            .with_settings(healthy_settings().leavers)
            .with_judged(serde_json::to_value(judged).unwrap())
        };

    // 1. Single-HR complete passing roster (`roster.sources.is_empty()`): exact origin/main JSON,
    //    no ` (Rippling)` suffix on leaver labels, and pinned SHA-256 check_id parity.
    let (_eval, pass_actual) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    let pass_expected = build_expected(
        Outcome::Passed,
        vec![
            Observation {
                key: format!("region-{EU}"),
                label: format!("AWS IAM Identity Center in {EU}"),
                detail: "No AWS IAM Identity Center instance exists in this Region.".to_owned(),
                source: format!("{LEAVERS_SOURCE}, {EU}"),
                observed_at: now,
            },
            Observation {
                key: format!("region-{US}"),
                label: format!("AWS IAM Identity Center in {US}"),
                detail: format!(
                    "Instance Northwind Org Identity Center (Identity Store {IDENTITY_STORE_ID}): listed 3 workforce users."
                ),
                source: format!("{LEAVERS_SOURCE}, {US}"),
                observed_at: now,
            },
            Observation {
                key: "roster".to_owned(),
                label: "People roster".to_owned(),
                detail: "Read from Rippling on 6 Dec 2026, 11:00 UTC: 4 people, 2 of them recorded as having left.".to_owned(),
                source: "Rippling people roster".to_owned(),
                observed_at: now,
            },
            Observation {
                key: "leavers".to_owned(),
                label: "Leavers checked against AWS Identity Store".to_owned(),
                detail: format!(
                    "dana@northwind.example: no AWS Identity Store account matches this work email. \
                     cleo@northwind.example: AWS Identity Store user {CLEO_ID} is disabled."
                ),
                source: LEAVERS_SOURCE.to_owned(),
                observed_at: now,
            },
        ],
        JudgedIdentityCenterLeavers {
            has_active_instance: true,
            read_incomplete: false,
            roster_ready: true,
            users_listed: 3,
            unreadable_users: false,
            passed: 2,
            undecided: 0,
            still_active: BTreeMap::new(),
        },
    );
    assert_eq!(pass_actual.description(), pass_expected.description());
    let actual_pass_bundle = portable::export("northwind", &pass_actual).unwrap();
    let expected_pass_bundle = portable::export("northwind", &pass_expected).unwrap();
    assert_eq!(actual_pass_bundle.record, expected_pass_bundle.record);
    assert_eq!(actual_pass_bundle.check_id, expected_pass_bundle.check_id);
    assert_replays(&pass_actual, Outcome::Passed);

    // 2. Single-HR complete failing roster: active leaver past grace uses bare email label.
    let mut failing_fake = healthy();
    failing_account(&mut failing_fake);
    let (_eval, fail_actual) = run_rule(
        &failing_fake,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &healthy_roster(),
    )
    .await;
    let fail_expected = build_expected(
        Outcome::Failed,
        vec![
            Observation {
                key: format!("region-{EU}"),
                label: format!("AWS IAM Identity Center in {EU}"),
                detail: "No AWS IAM Identity Center instance exists in this Region.".to_owned(),
                source: format!("{LEAVERS_SOURCE}, {EU}"),
                observed_at: now,
            },
            Observation {
                key: format!("region-{US}"),
                label: format!("AWS IAM Identity Center in {US}"),
                detail: format!(
                    "Instance Northwind Org Identity Center (Identity Store {IDENTITY_STORE_ID}): listed 4 workforce users."
                ),
                source: format!("{LEAVERS_SOURCE}, {US}"),
                observed_at: now,
            },
            Observation {
                key: "roster".to_owned(),
                label: "People roster".to_owned(),
                detail: "Read from Rippling on 6 Dec 2026, 11:00 UTC: 4 people, 2 of them recorded as having left.".to_owned(),
                source: "Rippling people roster".to_owned(),
                observed_at: now,
            },
            Observation {
                key: "leavers".to_owned(),
                label: "Leavers checked against AWS Identity Store".to_owned(),
                detail: format!(
                    "cleo@northwind.example: AWS Identity Store user {CLEO_ID} is still enabled past end date 30 Nov 2026 and the configured grace period. \
                     dana@northwind.example: no AWS Identity Store account matches this work email."
                ),
                source: LEAVERS_SOURCE.to_owned(),
                observed_at: now,
            },
        ],
        JudgedIdentityCenterLeavers {
            has_active_instance: true,
            read_incomplete: false,
            roster_ready: true,
            users_listed: 4,
            unreadable_users: false,
            passed: 1,
            undecided: 0,
            still_active: BTreeMap::from([(day(2026, 11, 30), 1)]),
        },
    );
    assert_eq!(fail_actual.description(), fail_expected.description());
    let actual_fail_bundle = portable::export("northwind", &fail_actual).unwrap();
    let expected_fail_bundle = portable::export("northwind", &fail_expected).unwrap();
    assert_eq!(actual_fail_bundle.record, expected_fail_bundle.record);
    assert_eq!(actual_fail_bundle.check_id, expected_fail_bundle.check_id);
    assert_replays(&fail_actual, Outcome::Failed);

    // 3. Single-HR incomplete roster (`complete = false`, `sources.is_empty()`): exact origin/main
    //    incomplete-roster observations, JSON shape, and SHA-256 check_id parity.
    let incomplete_roster = roster_with(Vec::new(), false);
    let (_eval, inc_actual) = run_rule(
        &healthy(),
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        &healthy_settings(),
        &incomplete_roster,
    )
    .await;
    let inc_expected = build_expected(
        Outcome::InsufficientEvidence,
        vec![
            Observation {
                key: format!("region-{EU}"),
                label: format!("AWS IAM Identity Center in {EU}"),
                detail: "No AWS IAM Identity Center instance exists in this Region.".to_owned(),
                source: format!("{LEAVERS_SOURCE}, {EU}"),
                observed_at: now,
            },
            Observation {
                key: format!("region-{US}"),
                label: format!("AWS IAM Identity Center in {US}"),
                detail: format!(
                    "Instance Northwind Org Identity Center (Identity Store {IDENTITY_STORE_ID}): listed 3 workforce users."
                ),
                source: format!("{LEAVERS_SOURCE}, {US}"),
                observed_at: now,
            },
            Observation {
                key: "roster".to_owned(),
                label: "People roster".to_owned(),
                detail: "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.".to_owned(),
                source: "Rippling people roster".to_owned(),
                observed_at: now,
            },
            Observation {
                key: "evidence-gap-roster".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: "The latest people roster, read from Rippling on 6 Dec 2026, 11:00 UTC, was not read in full, so it lists nobody. Run Rippling again once it can read the whole roster, and run this check again.".to_owned(),
                source: "Open Compliance people roster".to_owned(),
                observed_at: now,
            },
        ],
        JudgedIdentityCenterLeavers {
            has_active_instance: true,
            read_incomplete: false,
            roster_ready: false,
            users_listed: 3,
            unreadable_users: false,
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::new(),
        },
    );
    assert_eq!(inc_actual.description(), inc_expected.description());
    let actual_inc_bundle = portable::export("northwind", &inc_actual).unwrap();
    let expected_inc_bundle = portable::export("northwind", &inc_expected).unwrap();
    assert_eq!(actual_inc_bundle.record, expected_inc_bundle.record);
    assert_eq!(actual_inc_bundle.check_id, expected_inc_bundle.check_id);
    assert_replays(&inc_actual, Outcome::InsufficientEvidence);
}
