//! Comprehensive fixture, fail-closed, stress-export, secret-hygiene, and offline judged replay
//! tests for the three AWS IAM Identity Center rules:
//! - `aws-identity-center-privileged-access-approved@3`
//! - `aws-identity-center-leavers-deactivated@1`
//! - `aws-identity-center-session-duration@1`

use std::collections::HashMap;

use chrono::{NaiveDate, TimeZone, Utc};

use super::{
    ACCOUNT, ADMINISTRATOR_ACCESS, EU, Fake, IdentityCenterAssignment, IdentityCenterGroup,
    IdentityCenterGroupMembership, IdentityCenterInstance, IdentityCenterInstanceDetails,
    IdentityCenterInstanceRegion, IdentityCenterInstanceStatus, IdentityCenterManagedPolicy,
    IdentityCenterPermissionSet, IdentityCenterPrincipalType, IdentityCenterUser,
    IdentityCenterUserStatus, READ_ONLY, US, authorization, managed, page,
};
use crate::{
    aws_connector::identity_center_settings::IdentityCenterSettings,
    connector_contract::Provider,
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
const ADMINS_GROUP_ID: &str = "g-admins-0001";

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
        owner_account_id: None,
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

/// Who may hold a permission set whose inline policy cannot be judged, and whether the test on
/// administrators still passes.
pub(super) const UNJUDGED_HOLDERS: [(Option<&str>, bool); 4] = [
    (None, true),
    (Some(PRIYA_ID), true),
    (Some(CLEO_ID), false),
    // The directory does not list this one.
    (Some("u-unknown-0009"), false),
];

/// Gives `holder` a permission set whose inline policy cannot be judged.
pub(super) fn hold_unjudged_permission_set(fake: &mut Fake, holder: Option<&str>) {
    let policy = r#"{"Statement":{"Effect":"Allow","NotAction":"ec2:*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}}"#;
    let [region, instance, set] = [US, INSTANCE_ARN, READONLY_PS_ARN].map(str::to_owned);
    fake.sso_inline_policy.insert(
        (region.clone(), instance.clone(), set.clone()),
        Ok(Some(policy.to_owned())),
    );
    fake.sso_provisioned_accounts.insert(
        (region, instance, set, None),
        page(vec![ACCOUNT.to_owned()]),
    );
    let assignments = holder.map(|user| IdentityCenterAssignment {
        account_id: ACCOUNT.to_owned(),
        permission_set_arn: READONLY_PS_ARN.to_owned(),
        principal_id: user.to_owned(),
        principal_type: IdentityCenterPrincipalType::User,
    });
    fake.sso_account_assignments.insert(
        (
            US.to_owned(),
            INSTANCE_ARN.to_owned(),
            ACCOUNT.to_owned(),
            READONLY_PS_ARN.to_owned(),
            None,
        ),
        page(assignments.into_iter().collect()),
    );
}

/// Gives somebody who is no approved administrator a permission set with these AWS managed
/// policies. The account lists the last one when `listed` names the actions it allows.
pub(super) fn hold_managed_policies(fake: &mut Fake, policies: &[&str], listed: Option<&str>) {
    hold_unjudged_permission_set(fake, Some(CLEO_ID));
    let [region, instance, set] = [US, INSTANCE_ARN, READONLY_PS_ARN].map(str::to_owned);
    fake.sso_inline_policy
        .insert((region.clone(), instance.clone(), set.clone()), Ok(None));
    let arn = |name: &str| format!("arn:aws:iam::aws:policy/{name}");
    let attached = policies.iter().map(|name| IdentityCenterManagedPolicy {
        arn: arn(name),
        name: Some((*name).to_owned()),
    });
    fake.sso_managed_policies
        .insert((region, instance, set, None), page(attached.collect()));
    if let (Some(actions), Some(name)) = (listed, policies.last()) {
        let document = format!(
            r#"{{"Version":"2012-10-17","Statement":{{"Effect":"Allow","Action":"{actions}","Resource":"*"}}}}"#
        );
        let mut items = authorization();
        items.push(managed(&arn(name), name, 1, &document));
        fake.authorization = HashMap::from([(None, page(items))]);
    }
}

// ---------------------------------------------------------------------------
// Rule 1: aws-identity-center-privileged-access-approved@3
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Rule 2: aws-identity-center-leavers-deactivated@1
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Rule 3: aws-identity-center-session-duration@1
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Offline tamper rejection & secret hygiene across all 3 rules
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Gate 2 regression tests: compaction floor, CM-policy & shared-store
// observations, boundary matrices, pagination loops, and deadline expiry
// ---------------------------------------------------------------------------
