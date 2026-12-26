//! Shared AWS IAM Identity Center (`sso-admin` and `identitystore`) collection and pure
//! evaluation for the three Identity Center access-governance rules:
//! - `aws-identity-center-privileged-access-approved@3`
//! - `aws-identity-center-leavers-deactivated@1`
//! - `aws-identity-center-session-duration@1`

use super::Failure;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use tokio::time::Instant;

use super::{
    Evaluation, Fact, Gap, RegionVerdict, Sentence, Weight, all_pages, by, fact,
    iam::{self, AdminRights, Authorizations, HeldPolicy},
    none_listed, regional,
};
use crate::{
    aws_connector::{
        identity_center_constants::{
            IDENTITY_CENTER_MAX_SESSION_HOURS, IDENTITY_CENTER_MIN_SESSION_HOURS, SECONDS_PER_HOUR,
            format_duration_secs, parse_iso8601_duration_secs,
        },
        identity_center_settings::{
            APPROVED_ADMIN_PRINCIPALS, IdentityCenterAbsence, JudgedIdentityCenterLeavers,
            JudgedPrivilegedAccess, JudgedSessionDuration, LEAVER_GRACE_DAYS,
            MAX_SESSION_DURATION_HOURS, normalize_principal_token, principal_token_digest,
        },
        source::{
            CallError, IdentityCenterAssignment, IdentityCenterCustomerManagedPolicyRef,
            IdentityCenterGroup, IdentityCenterGroupMembership, IdentityCenterInstance,
            IdentityCenterInstanceStatus, IdentityCenterManagedPolicy, IdentityCenterPermissionSet,
            IdentityCenterPrincipalType, IdentityCenterUser, IdentityCenterUserStatus,
            Organization, OrganizationStatus, Source,
        },
    },
    connector_contract::{
        Observation, Outcome, Provider, RuleIdentity,
        leavers::{self, Standing},
        portable,
    },
    hr_roster::{self, MatchKey, Person, PersonConflict},
    test_settings::{self, Settings},
};

const LIST_INSTANCES_CALL: &str = "SSO Admin ListInstances";
const DESCRIBE_INSTANCE_CALL: &str = "SSO Admin DescribeInstance";
const LIST_PERMISSION_SETS_CALL: &str = "SSO Admin ListPermissionSets";
const DESCRIBE_PERMISSION_SET_CALL: &str = "SSO Admin DescribePermissionSet";
const LIST_MANAGED_POLICIES_CALL: &str = "SSO Admin ListManagedPoliciesInPermissionSet";
const GET_INLINE_POLICY_CALL: &str = "SSO Admin GetInlinePolicyForPermissionSet";
const LIST_CM_REFS_CALL: &str = "SSO Admin ListCustomerManagedPolicyReferencesInPermissionSet";
const LIST_PROVISIONED_ACCOUNTS_CALL: &str = "SSO Admin ListAccountsForProvisionedPermissionSet";
const LIST_ACCOUNT_ASSIGNMENTS_CALL: &str = "SSO Admin ListAccountAssignments";
const LIST_USERS_CALL: &str = "Identity Store ListUsers";
const LIST_GROUPS_CALL: &str = "Identity Store ListGroups";
const LIST_GROUP_MEMBERSHIPS_CALL: &str = "Identity Store ListGroupMemberships";

/// Regional evidence for an empty instance listing.
const NO_VISIBLE_INSTANCE: &str = "No IAM Identity Center instance is visible in this Region.";
/// Account summary when absence of permission sets could not be established.
const UNPROVEN_ACCESS: &str = "No IAM Identity Center instance is visible in the selected Regions. The available evidence cannot rule out organization access. Connect the management account or a delegated administrator, and check that its Identity Center was read in full, to assess the organization instance.";
const PRIVILEGED_SOURCE: &str = "AWS IAM Identity Center (sso-admin and identitystore)";
const LEAVERS_SOURCE: &str = "AWS IAM Identity Center (sso-admin and identitystore)";
const SESSION_SOURCE: &str = "AWS IAM Identity Center (sso-admin)";

/// What the AWS managed policies say that allow everything, all but a few things or all of IAM. The
/// account's own list leaves out a managed policy that nobody in the account has.
/// https://docs.aws.amazon.com/aws-managed-policy/latest/reference/policy-list.html
const KNOWN_POLICIES: [(&str, &str); 5] = [
    (
        ":iam::aws:policy/PowerUserAccess",
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"}}"#,
    ),
    (
        ":iam::aws:policy/AIDevOpsAgentActionsPolicy",
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":["account:*","cognito-identity:*","iam:*","identitystore:*","organizations:*","ram:*","rolesanywhere:*","sso:*","sts:*"],"Resource":"*"}}"#,
    ),
    (
        ":iam::aws:policy/IAMFullAccess",
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:*","Resource":"*"}}"#,
    ),
    (
        ":iam::aws:policy/AWSMcpServiceActionsFullAccess",
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:IsMcpServiceAction":"true"}}}}"#,
    ),
    (
        ":iam::aws:policy/AWSCODAPermissionsBoundary",
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":["iam:CreateRole","iam:CreateUser","iam:DeleteRolePermissionsBoundary","iam:PutRolePermissionsBoundary","sts:AssumeRoot"],"Resource":"*"}}"#,
    ),
];
/// Stands for any other managed policy that the account's list leaves out: it may open IAM, which
/// matters only beside a policy that allows all but a few things.
const MAY_OPEN_IAM: &str = r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:*","Resource":"*","Condition":{"Null":{"unread":"true"}}}}"#;

/// Snapshot of AWS IAM Identity Center reads across every selected Region, collected once per run
/// and evaluated purely by all three Identity Center rules.
#[derive(Clone, Debug)]
pub(crate) struct IdentityCenterReads {
    pub(crate) regions: Vec<RegionRead>,
    pub(crate) absence: Option<IdentityCenterAbsence>,
    pub(crate) organization: Option<OrganizationView>,
}

/// What one account's reads say about its organization's Identity Center instance, by the
/// organization's ID. [`settle_members`] compares it across the accounts of one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OrganizationView {
    /// A member account that AWS lists no instance for, in the selected Regions or any other.
    NotVisible(String),
    /// The organization's instance and everything the three tests judge of it was read.
    ReadInFull(String),
}

#[derive(Clone, Debug)]
pub(crate) struct RegionRead {
    pub(crate) region: String,
    pub(crate) instances_list: Result<Vec<InstanceRead>, CallError>,
    pub(crate) replicated_instances: Vec<String>,
    pub(crate) non_active_instances: Vec<(String, IdentityCenterInstanceStatus)>,
    /// Active instances observed in this replicated Region whose authoritative `PrimaryRegion` is
    /// outside the selected Regions (or missing from its primary Region's listing).
    pub(crate) primary_region_unselected: Vec<(String, String)>,
}

/// Result of inspecting permission sets on one active IAM Identity Center instance.
#[derive(Clone, Debug)]
pub(crate) enum PermissionSetsRead {
    /// Permission sets are supported and were queried in the instance's primary Region.
    Listed(Result<Vec<PermissionSetRead>, CallError>),
    /// `sso:DescribeInstance` reported `PermissionSetsEnabled == false` (Account Instance);
    /// permission sets are not supported, so Rules 1 and 3 record `insufficient_evidence` without
    /// degrading AWS connector health.
    NotEnabled,
    /// `sso:DescribeInstance` failed, so permission-set support could not be verified.
    DescribeError(CallError),
}

#[derive(Clone, Debug)]
pub(crate) struct InstanceRead {
    pub(crate) instance: IdentityCenterInstance,
    pub(crate) permission_sets: PermissionSetsRead,
    /// Populated on the first active instance referencing `identity_store_id` globally.
    pub(crate) users: Option<Result<Vec<IdentityCenterUser>, CallError>>,
    /// Populated once per unique `identity_store_id` when a privileged permission set has a
    /// `GROUP` assignment.
    pub(crate) groups: Option<Result<Vec<IdentityCenterGroup>, CallError>>,
    /// Memberships read for each referenced `GroupId` on this instance's store.
    pub(crate) group_memberships:
        BTreeMap<String, Result<Vec<IdentityCenterGroupMembership>, CallError>>,
}

#[derive(Clone, Debug)]
pub(crate) struct PermissionSetRead {
    pub(crate) arn: String,
    pub(crate) described: Result<IdentityCenterPermissionSet, CallError>,
    pub(crate) managed_policies: Result<Vec<IdentityCenterManagedPolicy>, CallError>,
    pub(crate) inline_policy: Result<Option<String>, CallError>,
    pub(crate) customer_managed_refs:
        Result<Vec<IdentityCenterCustomerManagedPolicyRef>, CallError>,
    /// What the managed policies and the inline policy give together.
    pub(crate) rights: AdminRights,
    /// Populated for full-admin permission sets and permission sets referencing customer-managed
    /// policies.
    pub(crate) provisioned_accounts: Option<Result<Vec<String>, CallError>>,
    pub(crate) assignments: BTreeMap<String, Result<Vec<IdentityCenterAssignment>, CallError>>,
}

fn instance_label(instance: &IdentityCenterInstance) -> String {
    if let Some(name) = instance.name.as_deref().map(str::trim)
        && !name.is_empty()
    {
        return name.to_owned();
    }
    instance
        .arn
        .rsplit('/')
        .next()
        .unwrap_or(&instance.arn)
        .to_owned()
}

fn permission_set_label(ps: &PermissionSetRead) -> String {
    if let Ok(described) = &ps.described
        && let Some(name) = described.name.as_deref().map(str::trim)
        && !name.is_empty()
    {
        return name.to_owned();
    }
    ps.arn.rsplit('/').next().unwrap_or(&ps.arn).to_owned()
}

fn format_instance_status(status: &IdentityCenterInstanceStatus) -> &str {
    match status {
        IdentityCenterInstanceStatus::Active => "ACTIVE",
        IdentityCenterInstanceStatus::CreateInProgress => "CREATE_IN_PROGRESS",
        IdentityCenterInstanceStatus::CreateFailed => "CREATE_FAILED",
        IdentityCenterInstanceStatus::DeleteInProgress => "DELETE_IN_PROGRESS",
        IdentityCenterInstanceStatus::Other(raw) => raw.as_str(),
    }
}

fn user_display_label(user: &IdentityCenterUser) -> String {
    if let Some(name) = user.display_name.as_deref().map(str::trim)
        && !name.is_empty()
    {
        return format!("{name} ({})", user.user_id);
    }
    if let Some(name) = user.user_name.as_deref().map(str::trim)
        && !name.is_empty()
    {
        return format!("{name} ({})", user.user_id);
    }
    user.user_id.clone()
}

fn user_principal_digests(user: &IdentityCenterUser) -> Vec<String> {
    let mut digests = BTreeSet::new();
    let candidates = std::iter::once(user.user_id.as_str())
        .chain(user.user_name.as_deref())
        .chain(user.emails.iter().map(String::as_str));
    for raw in candidates {
        if let Some(norm) = normalize_principal_token(raw) {
            digests.insert(principal_token_digest(&norm));
        }
    }
    digests.into_iter().collect()
}

fn normalized_user_emails(user: &IdentityCenterUser) -> Vec<String> {
    let mut emails = BTreeSet::new();
    for email in &user.emails {
        let norm = leavers::normalize_email(email);
        if !norm.is_empty() {
            emails.insert(norm);
        }
    }
    if let Some(user_name) = user.user_name.as_deref()
        && user_name.contains('@')
    {
        let norm = leavers::normalize_email(user_name);
        if !norm.is_empty() {
            emails.insert(norm);
        }
    }
    emails.into_iter().collect()
}

fn observation_to_fact(obs: Observation) -> Fact {
    fact(obs.key, obs.label, obs.detail, obs.source)
}

fn sentences_fact(
    key: impl Into<String>,
    label: impl Into<String>,
    source: impl Into<String>,
    sentences: Vec<Sentence>,
) -> Fact {
    let detail = sentences
        .iter()
        .map(|sentence| sentence.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Fact {
        key: key.into(),
        label: label.into(),
        detail,
        source: source.into(),
        sentences,
    }
}

fn region_replication_non_active_status(
    instance: &IdentityCenterInstance,
    region: &str,
) -> Option<String> {
    instance
        .regions
        .iter()
        .find(|entry| entry.region_name == region)
        .and_then(|entry| entry.status.as_deref())
        .filter(|status| *status != "ACTIVE")
        .map(str::to_owned)
}

fn instance_primary_region<'a>(
    instance: &'a IdentityCenterInstance,
    current_region: &'a str,
) -> &'a str {
    instance
        .primary_region
        .as_deref()
        .or_else(|| {
            instance
                .regions
                .iter()
                .find(|entry| entry.is_primary_region)
                .map(|entry| entry.region_name.as_str())
        })
        .unwrap_or(current_region)
}

/// Reads AWS IAM Identity Center instances, permission sets, assignments, and Identity Store
/// directories across `regions` in two passes: first discovering instances in every selected
/// Region so multi-Region permission-set and assignment reads always execute against each
/// instance's authoritative `PrimaryRegion`, then deduplicating secondary replicas against that
/// primary Region and failing closed when `PrimaryRegion` is outside the selected Regions.
pub(crate) async fn read<S: Source>(
    source: &S,
    regions: &[String],
    authorizations: Option<&Authorizations>,
    deadline: Instant,
) -> IdentityCenterReads {
    let mut sorted_regions: Vec<String> = regions.to_vec();
    sorted_regions.sort();
    sorted_regions.dedup();

    // Pass 1: discover instances across all selected Regions before choosing primary owners.
    let mut listed_by_region: Vec<(String, Result<Vec<IdentityCenterInstance>, CallError>)> =
        Vec::with_capacity(sorted_regions.len());
    let mut primary_present: BTreeSet<String> = BTreeSet::new();
    let mut failed_regions: BTreeSet<String> = BTreeSet::new();
    let selected_set: BTreeSet<String> = sorted_regions.iter().cloned().collect();

    for region in &sorted_regions {
        let listed = by(
            deadline,
            all_pages(|token| source.sso_instances(region, token)),
        )
        .await;
        match listed {
            Ok(mut instances) => {
                instances.sort_by(|a, b| a.arn.cmp(&b.arn));
                for instance in &instances {
                    if instance.status == IdentityCenterInstanceStatus::Active
                        && region_replication_non_active_status(instance, region).is_none()
                        && instance_primary_region(instance, region) == region.as_str()
                    {
                        primary_present.insert(instance.arn.clone());
                    }
                }
                listed_by_region.push((region.clone(), Ok(instances)));
            }
            Err(error) => {
                failed_regions.insert(region.clone());
                listed_by_region.push((region.clone(), Err(error)));
            }
        }
    }

    // A delegated administrator can see an instance owned by the management account.
    // Only complete, empty listings across all selected Regions establish absence.
    let none_visible = !listed_by_region.is_empty()
        && listed_by_region
            .iter()
            .all(|(_, listed)| listed.as_ref().is_ok_and(Vec::is_empty));
    let membership = by(deadline, source.organization_status()).await;
    let absence = if none_visible {
        match membership.as_ref().map(|answer| answer.status) {
            Ok(OrganizationStatus::Standalone) => Some(IdentityCenterAbsence::Standalone),
            Ok(OrganizationStatus::Member)
                if matches!(
                    by(deadline, source.has_identity_center_roles()).await,
                    Ok(false)
                ) =>
            {
                Some(IdentityCenterAbsence::MemberWithoutRoles)
            }
            _ => None,
        }
    } else {
        None
    };

    let mut seen_instances = BTreeSet::new();
    let mut seen_user_stores = BTreeSet::new();
    let mut seen_group_stores = BTreeSet::new();
    let mut seen_group_memberships: BTreeSet<(String, String)> = BTreeSet::new();
    let mut region_reads = Vec::with_capacity(listed_by_region.len());

    // Pass 2: inspect each active instance in its PrimaryRegion only, deduplicating secondary
    // replicas against the primary Region and skipping ListPermissionSets on Account Instances.
    for (region, listed) in listed_by_region {
        let instances = match listed {
            Ok(instances) => instances,
            Err(error) => {
                region_reads.push(RegionRead {
                    region,
                    instances_list: Err(error),
                    replicated_instances: Vec::new(),
                    non_active_instances: Vec::new(),
                    primary_region_unselected: Vec::new(),
                });
                continue;
            }
        };

        let mut active_reads = Vec::new();
        let mut replicated_instances = Vec::new();
        let mut non_active_instances = Vec::new();
        let mut primary_region_unselected = Vec::new();

        for instance in instances {
            if instance.status != IdentityCenterInstanceStatus::Active {
                non_active_instances.push((instance_label(&instance), instance.status));
                continue;
            }
            if let Some(region_status) = region_replication_non_active_status(&instance, &region) {
                non_active_instances.push((
                    instance_label(&instance),
                    IdentityCenterInstanceStatus::Other(region_status),
                ));
                continue;
            }

            let primary_region = instance_primary_region(&instance, &region);
            if primary_region != region.as_str() {
                if selected_set.contains(primary_region) {
                    if primary_present.contains(&instance.arn)
                        || failed_regions.contains(primary_region)
                    {
                        replicated_instances.push(instance_label(&instance));
                    } else {
                        primary_region_unselected
                            .push((instance_label(&instance), primary_region.to_owned()));
                    }
                } else {
                    primary_region_unselected
                        .push((instance_label(&instance), primary_region.to_owned()));
                }
                continue;
            }

            if !seen_instances.insert(instance.arn.clone()) {
                replicated_instances.push(instance_label(&instance));
                continue;
            }

            let mut referenced_group_ids = BTreeSet::new();
            let described_instance = by(
                deadline,
                source.sso_describe_instance(&region, &instance.arn),
            )
            .await;

            let permission_sets = match described_instance {
                Err(error) => PermissionSetsRead::DescribeError(error),
                Ok(details) => {
                    if let Some(desc_primary) = details.primary_region.as_deref()
                        && desc_primary != region.as_str()
                    {
                        seen_instances.remove(&instance.arn);
                        if selected_set.contains(desc_primary)
                            && (primary_present.contains(&instance.arn)
                                || failed_regions.contains(desc_primary))
                        {
                            replicated_instances.push(instance_label(&instance));
                        } else {
                            primary_region_unselected
                                .push((instance_label(&instance), desc_primary.to_owned()));
                        }
                        continue;
                    }
                    if details.permission_sets_enabled == Some(false) {
                        PermissionSetsRead::NotEnabled
                    } else {
                        let listed_sets = match by(
                            deadline,
                            all_pages(|token| {
                                source.sso_permission_sets(&region, &instance.arn, token)
                            }),
                        )
                        .await
                        {
                            Err(error) => Err(error),
                            Ok(mut arns) => {
                                arns.sort();
                                arns.dedup();
                                let mut ps_reads = Vec::with_capacity(arns.len());
                                for ps_arn in arns {
                                    let described = by(
                                        deadline,
                                        source.sso_permission_set(&region, &instance.arn, &ps_arn),
                                    )
                                    .await;
                                    let managed_policies = by(
                                        deadline,
                                        all_pages(|token| {
                                            source.sso_managed_policies(
                                                &region,
                                                &instance.arn,
                                                &ps_arn,
                                                token,
                                            )
                                        }),
                                    )
                                    .await;
                                    let inline_policy = by(
                                        deadline,
                                        source.sso_inline_policy(&region, &instance.arn, &ps_arn),
                                    )
                                    .await;
                                    let customer_managed_refs = by(
                                        deadline,
                                        all_pages(|token| {
                                            source.sso_customer_managed_policy_refs(
                                                &region,
                                                &instance.arn,
                                                &ps_arn,
                                                token,
                                            )
                                        }),
                                    )
                                    .await;

                                    let rights = admin_rights(
                                        managed_policies.as_deref().unwrap_or_default(),
                                        inline_policy.as_ref().ok().and_then(Option::as_deref),
                                        authorizations,
                                    );
                                    // Also one that cannot be judged.
                                    let may_be_admin =
                                        !rights.through.is_empty() || !rights.unread.is_empty();
                                    let has_cm_refs = customer_managed_refs
                                        .as_ref()
                                        .is_ok_and(|refs| !refs.is_empty());

                                    let mut provisioned_accounts = None;
                                    let mut assignments = BTreeMap::new();
                                    if may_be_admin || has_cm_refs {
                                        let prov = by(
                                            deadline,
                                            all_pages(|token| {
                                                source.sso_provisioned_accounts(
                                                    &region,
                                                    &instance.arn,
                                                    &ps_arn,
                                                    token,
                                                )
                                            }),
                                        )
                                        .await;
                                        if let Ok(mut accounts) = prov {
                                            accounts.sort();
                                            accounts.dedup();
                                            for account_id in &accounts {
                                                let listed_assignments = by(
                                                    deadline,
                                                    all_pages(|token| {
                                                        source.sso_account_assignments(
                                                            &region,
                                                            &instance.arn,
                                                            account_id,
                                                            &ps_arn,
                                                            token,
                                                        )
                                                    }),
                                                )
                                                .await;
                                                if may_be_admin
                                                    && let Ok(items) = &listed_assignments
                                                {
                                                    for assignment in items {
                                                        if assignment.principal_type
                                                            == IdentityCenterPrincipalType::Group
                                                        {
                                                            referenced_group_ids.insert(
                                                                assignment.principal_id.clone(),
                                                            );
                                                        }
                                                    }
                                                }
                                                assignments
                                                    .insert(account_id.clone(), listed_assignments);
                                            }
                                            provisioned_accounts = Some(Ok(accounts));
                                        } else {
                                            provisioned_accounts = Some(prov);
                                        }
                                    }

                                    ps_reads.push(PermissionSetRead {
                                        arn: ps_arn,
                                        described,
                                        managed_policies,
                                        inline_policy,
                                        customer_managed_refs,
                                        rights,
                                        provisioned_accounts,
                                        assignments,
                                    });
                                }
                                Ok(ps_reads)
                            }
                        };
                        PermissionSetsRead::Listed(listed_sets)
                    }
                }
            };

            let users = if seen_user_stores.insert(instance.identity_store_id.clone()) {
                Some(
                    by(
                        deadline,
                        all_pages(|token| {
                            source.identity_store_users(&region, &instance.identity_store_id, token)
                        }),
                    )
                    .await,
                )
            } else {
                None
            };

            let groups = if !referenced_group_ids.is_empty()
                && seen_group_stores.insert(instance.identity_store_id.clone())
            {
                Some(
                    by(
                        deadline,
                        all_pages(|token| {
                            source.identity_store_groups(
                                &region,
                                &instance.identity_store_id,
                                token,
                            )
                        }),
                    )
                    .await,
                )
            } else {
                None
            };

            let mut group_memberships = BTreeMap::new();
            for group_id in referenced_group_ids {
                if seen_group_memberships
                    .insert((instance.identity_store_id.clone(), group_id.clone()))
                {
                    let members = by(
                        deadline,
                        all_pages(|token| {
                            source.identity_store_group_memberships(
                                &region,
                                &instance.identity_store_id,
                                &group_id,
                                token,
                            )
                        }),
                    )
                    .await;
                    group_memberships.insert(group_id, members);
                }
            }

            active_reads.push(InstanceRead {
                instance,
                permission_sets,
                users,
                groups,
                group_memberships,
            });
        }

        region_reads.push(RegionRead {
            region,
            instances_list: Ok(active_reads),
            replicated_instances,
            non_active_instances,
            primary_region_unselected,
        });
    }

    // An instance of the member account's own is visible only to it, also in a Region that is not
    // selected, so every Region has to answer that there is none.
    let none_in_any_region = none_visible
        && matches!(
            &membership,
            Ok(answer) if answer.status == OrganizationStatus::Member
        )
        && match sorted_regions.first() {
            Some(region) => by(deadline, source.sso_instances_all_regions(region))
                .await
                .is_ok_and(|instances| instances.is_empty()),
            None => false,
        };
    let organization = membership.ok().and_then(|answer| {
        let organization = answer.organization?;
        if none_visible {
            none_in_any_region.then_some(OrganizationView::NotVisible(organization.id))
        } else {
            organization_read_in_full(&region_reads, &organization)
                .then_some(OrganizationView::ReadInFull(organization.id))
        }
    });
    IdentityCenterReads {
        regions: region_reads,
        absence,
        organization,
    }
}

/// Whether the reads hold the organization's own instance, the one its management account owns,
/// with no Region, permission set, assignment, user or group left unread.
fn organization_read_in_full(regions: &[RegionRead], organization: &Organization) -> bool {
    let every_region_read = regions.iter().all(|region| {
        region.instances_list.is_ok()
            && region.non_active_instances.is_empty()
            && region.primary_region_unselected.is_empty()
    });
    every_region_read
        && regions
            .iter()
            .filter_map(|region| region.instances_list.as_ref().ok())
            .flatten()
            .filter(|read| {
                read.instance.owner_account_id.as_deref()
                    == Some(organization.management_account.as_str())
            })
            .any(InstanceRead::in_full)
}

impl InstanceRead {
    fn in_full(&self) -> bool {
        let PermissionSetsRead::Listed(Ok(permission_sets)) = &self.permission_sets else {
            return false;
        };
        permission_sets.iter().all(PermissionSetRead::in_full)
            && matches!(self.users, Some(Ok(_)))
            && self.groups.as_ref().is_none_or(Result::is_ok)
            && self.group_memberships.values().all(Result::is_ok)
    }
}

impl PermissionSetRead {
    fn in_full(&self) -> bool {
        self.described.is_ok()
            && self.managed_policies.is_ok()
            && self.inline_policy.is_ok()
            && self.customer_managed_refs.is_ok()
            && self.provisioned_accounts.as_ref().is_none_or(Result::is_ok)
            && self.assignments.values().all(Result::is_ok)
    }
}

/// Settles the member accounts of one run that see no instance of their own: the three tests do
/// not apply to such an account once another account of the run read its organization's instance in
/// full, because that instance holds the access to every member account. Both accounts are of one
/// organization only when AWS gave both the same organization ID. `accounts` are the evaluations
/// of the accounts still connected.
pub(crate) fn settle_members<'a>(
    accounts: impl IntoIterator<Item = &'a mut Vec<(RuleIdentity, Evaluation)>>,
) {
    let mut evaluations: Vec<&mut Evaluation> = accounts
        .into_iter()
        .flatten()
        .map(|(_, evaluation)| evaluation)
        .filter(|evaluation| evaluation.organization.is_some())
        .collect();
    let read: BTreeSet<String> = evaluations
        .iter()
        .filter_map(|evaluation| match &evaluation.organization {
            Some(OrganizationView::ReadInFull(id)) => Some(id.clone()),
            _ => None,
        })
        .collect();
    for evaluation in &mut evaluations {
        let covered = matches!(
            &evaluation.organization,
            Some(OrganizationView::NotVisible(id)) if read.contains(id)
        );
        if covered
            && evaluation.outcome == Outcome::InsufficientEvidence
            && let Some(settings) = evaluation.settings.clone()
        {
            **evaluation =
                absence_evaluation(&settings, IdentityCenterAbsence::OrganizationReadElsewhere);
        }
    }
}

// ---------------------------------------------------------------------------
// Rule 1: aws-identity-center-privileged-access-approved@3
// ---------------------------------------------------------------------------

/// Weighs the policies of one permission set together. What an AWS managed policy says is read from
/// the account's own list of policies, as far as it holds the policy.
fn admin_rights(
    managed: &[IdentityCenterManagedPolicy],
    inline: Option<&str>,
    authorizations: Option<&Authorizations>,
) -> AdminRights {
    let managed = managed.iter().map(|policy| {
        let listed = authorizations.and_then(|read| read.policy_document(&policy.arn));
        let known = || {
            let mut known = KNOWN_POLICIES.iter();
            known.find(|(arn, _)| policy.arn.ends_with(arn))
        };
        HeldPolicy {
            name: iam::policy_name(&policy.arn, None),
            administrator: policy.arn.ends_with(iam::ADMINISTRATOR_ACCESS),
            document: listed
                .or_else(|| known().map(|(_, document)| *document))
                .or(Some(MAY_OPEN_IAM)),
        }
    });
    let inline = inline.map(|document| HeldPolicy {
        name: "inline policy".to_owned(),
        administrator: false,
        document: Some(document),
    });
    AdminRights::of(&managed.chain(inline).collect::<Vec<_>>())
}

type GroupMembershipLookup<'a> =
    BTreeMap<(&'a str, &'a str), &'a Result<Vec<IdentityCenterGroupMembership>, CallError>>;

fn identity_user(key: &str, user_id: &str) -> super::FailingResource {
    super::FailingResource::new(
        format!("identity-store-user/{}", principal_token_digest(key)),
        user_id,
    )
}

struct AdminHolder {
    resource: super::FailingResource,
    label: String,
    digests: Vec<String>,
    assignments: BTreeSet<String>,
}

impl AdminHolder {
    fn is_approved(&self, approved: &BTreeSet<String>) -> bool {
        self.digests.iter().any(|digest| approved.contains(digest))
    }
}

fn absence_evaluation(settings: &Settings, absence: IdentityCenterAbsence) -> Evaluation {
    let (reason, source) = match absence {
        IdentityCenterAbsence::Standalone => (
            "AWS Organizations confirmed this account is standalone. No IAM Identity Center instance was found in any selected Region.",
            "AWS IAM Identity Center ListInstances and AWS Organizations DescribeOrganization",
        ),
        IdentityCenterAbsence::MemberWithoutRoles => (
            "This account is in an AWS Organization but no IAM Identity Center permission set is provisioned in it. Access through IAM users is assessed separately.",
            "AWS IAM Identity Center ListInstances, AWS Organizations DescribeOrganization and IAM ListRoles",
        ),
        IdentityCenterAbsence::OrganizationReadElsewhere => (
            "This account is a member of an AWS Organization and lists no IAM Identity Center instance in any Region. The same run read the organization's instance in full through another connected account, whose result judges the access to this account. Access through IAM users is assessed separately.",
            "AWS IAM Identity Center ListInstances and AWS Organizations DescribeOrganization",
        ),
    };
    Evaluation::account(
        Outcome::NotApplicable,
        vec![fact(
            "identity-center-summary",
            "AWS IAM Identity Center",
            reason,
            source,
        )],
    )
    .with_judging(settings.clone(), absence.receipt())
}

/// Evaluates `aws-identity-center-privileged-access-approved@3` purely from collected reads and
/// workspace settings.
pub(crate) fn privileged_access_approved(
    reads: &IdentityCenterReads,
    settings: &Settings,
) -> Evaluation {
    if let Some(absence) = reads.absence {
        return absence_evaluation(settings, absence);
    }
    if reads.regions.is_empty() {
        let judged = serde_json::to_value(JudgedPrivilegedAccess {
            has_active_instance: false,
            read_incomplete: false,
            unproven: false,
            admin_principals: Vec::new(),
            omitted_admin_principals: 0,
        })
        .expect("JudgedPrivilegedAccess serializes");
        return Evaluation::account(
            Outcome::InsufficientEvidence,
            vec![fact(
                "identity-center-regions",
                "AWS IAM Identity Center",
                "No AWS Region was selected to check.",
                PRIVILEGED_SOURCE,
            )],
        )
        .with_judging(settings.clone(), judged);
    }

    // Build global directory lookups across all active instances.
    let mut users_by_store: BTreeMap<(&str, &str), &IdentityCenterUser> = BTreeMap::new();
    let mut user_store_failed: BTreeSet<&str> = BTreeSet::new();
    let mut groups_by_store: BTreeMap<(&str, &str), &IdentityCenterGroup> = BTreeMap::new();
    let mut memberships_by_store_group: GroupMembershipLookup<'_> = BTreeMap::new();

    for region_read in &reads.regions {
        let Ok(instances) = &region_read.instances_list else {
            continue;
        };
        for inst in instances {
            let store_id = inst.instance.identity_store_id.as_str();
            match &inst.users {
                Some(Ok(users)) => {
                    for user in users {
                        users_by_store
                            .entry((store_id, user.user_id.as_str()))
                            .or_insert(user);
                    }
                }
                Some(Err(_)) => {
                    user_store_failed.insert(store_id);
                }
                None => {}
            }
            if let Some(Ok(groups)) = &inst.groups {
                for group in groups {
                    groups_by_store
                        .entry((store_id, group.group_id.as_str()))
                        .or_insert(group);
                }
            }
            for (group_id, members) in &inst.group_memberships {
                memberships_by_store_group
                    .entry((store_id, group_id.as_str()))
                    .or_insert(members);
            }
        }
    }

    let approved_setting: Option<BTreeSet<String>> = settings
        .names(APPROVED_ADMIN_PRINCIPALS.key)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| normalize_principal_token(entry))
                .map(|norm| principal_token_digest(&norm))
                .collect()
        });

    let mut has_active_instance = false;
    let mut has_permission_sets_instance = false;
    let mut read_incomplete = false;
    let mut unproven = false;
    let mut non_active_count = 0usize;
    let mut holders: BTreeMap<(String, String), AdminHolder> = BTreeMap::new();
    let mut verdicts: Vec<(String, RegionVerdict)> = Vec::with_capacity(reads.regions.len());

    for region_read in &reads.regions {
        let instances = match &region_read.instances_list {
            Err(error) => {
                read_incomplete = true;
                verdicts.push((
                    region_read.region.clone(),
                    RegionVerdict::Unread(*error, LIST_INSTANCES_CALL.to_owned()),
                ));
                continue;
            }
            Ok(instances) => instances,
        };

        let mut region_unproven = Vec::new();
        let mut region_gaps = Vec::new();
        let mut region_info = Vec::new();

        for (label, status) in &region_read.non_active_instances {
            non_active_count += 1;
            unproven = true;
            region_unproven.push(format!(
                "IAM Identity Center instance {label} has non-active status {}.",
                format_instance_status(status)
            ));
        }
        for (label, primary_region) in &region_read.primary_region_unselected {
            read_incomplete = true;
            region_gaps.push(Gap::unreadable_for(
                LIST_INSTANCES_CALL,
                format!(
                    "IAM Identity Center instance {label} has primary Region {primary_region}, which is outside the selected Regions; add {primary_region} to read permission sets and account assignments."
                ),
            ));
        }
        for replicated in &region_read.replicated_instances {
            region_info.push(format!(
                "IAM Identity Center instance {replicated} was inspected in its primary Region."
            ));
        }

        for inst in instances {
            has_active_instance = true;
            let inst_label = instance_label(&inst.instance);
            let store_id = inst.instance.identity_store_id.as_str();

            if let Some(Err(error)) = &inst.users {
                read_incomplete = true;
                region_gaps.push(Gap::call_for(LIST_USERS_CALL, store_id, *error));
            }
            if let Some(Err(error)) = &inst.groups {
                read_incomplete = true;
                region_gaps.push(Gap::call_for(LIST_GROUPS_CALL, store_id, *error));
            }
            for (group_id, res) in &inst.group_memberships {
                if let Err(error) = res {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(LIST_GROUP_MEMBERSHIPS_CALL, group_id, *error));
                }
            }

            let permission_sets = match &inst.permission_sets {
                PermissionSetsRead::NotEnabled => {
                    unproven = true;
                    region_unproven.push(format!(
                        "IAM Identity Center instance {inst_label} does not have permission sets enabled (account instance)."
                    ));
                    continue;
                }
                PermissionSetsRead::DescribeError(error) => {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(DESCRIBE_INSTANCE_CALL, &inst_label, *error));
                    continue;
                }
                PermissionSetsRead::Listed(Err(error)) => {
                    has_permission_sets_instance = true;
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(
                        LIST_PERMISSION_SETS_CALL,
                        &inst_label,
                        *error,
                    ));
                    continue;
                }
                PermissionSetsRead::Listed(Ok(permission_sets)) => {
                    has_permission_sets_instance = true;
                    permission_sets
                }
            };

            let mut admin_ps_count = 0usize;
            for ps in permission_sets {
                let ps_label = permission_set_label(ps);
                if let Err(error) = &ps.described {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(
                        DESCRIBE_PERMISSION_SET_CALL,
                        &ps_label,
                        *error,
                    ));
                }
                if let Err(error) = &ps.managed_policies {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(LIST_MANAGED_POLICIES_CALL, &ps_label, *error));
                }
                if let Err(error) = &ps.inline_policy {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(GET_INLINE_POLICY_CALL, &ps_label, *error));
                }
                if let Err(error) = &ps.customer_managed_refs {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(LIST_CM_REFS_CALL, &ps_label, *error));
                }

                let is_full_admin = !ps.rights.through.is_empty();
                let has_cm_refs = ps
                    .customer_managed_refs
                    .as_ref()
                    .is_ok_and(|refs| !refs.is_empty());

                let unjudged = !is_full_admin && !ps.rights.unread.is_empty();
                // Who holds a permission set that cannot be judged, and whether that is known.
                let mut unjudged_holders = BTreeMap::new();
                let mut unjudged_unproven = false;

                if is_full_admin || unjudged {
                    if is_full_admin {
                        admin_ps_count += 1;
                        region_info.push(format!(
                            "Permission set {ps_label} gives administrator access through {}.",
                            ps.rights.through.join(", ")
                        ));
                    }
                    match &ps.provisioned_accounts {
                        None => {
                            unproven = true;
                            region_unproven.push(format!(
                                "Provisioned accounts for permission set {ps_label} were not collected."
                            ));
                        }
                        Some(Err(error)) => {
                            read_incomplete = true;
                            region_gaps.push(Gap::call_for(
                                LIST_PROVISIONED_ACCOUNTS_CALL,
                                &ps_label,
                                *error,
                            ));
                        }
                        Some(Ok(account_ids)) => {
                            for account_id in account_ids {
                                match ps.assignments.get(account_id) {
                                    None => {
                                        read_incomplete = true;
                                        region_gaps.push(Gap::unreadable_for(
                                            LIST_ACCOUNT_ASSIGNMENTS_CALL,
                                            format!(
                                                "{LIST_ACCOUNT_ASSIGNMENTS_CALL} for {ps_label} in account {account_id} was missing."
                                            ),
                                        ));
                                    }
                                    Some(Err(error)) => {
                                        read_incomplete = true;
                                        region_gaps.push(Gap::call_for(
                                            LIST_ACCOUNT_ASSIGNMENTS_CALL,
                                            &format!("{ps_label} in account {account_id}"),
                                            *error,
                                        ));
                                    }
                                    Some(Ok(assignments)) => {
                                        let mut unresolved = Vec::new();
                                        let (holders, unproven, sentences) = if unjudged {
                                            (
                                                &mut unjudged_holders,
                                                &mut unjudged_unproven,
                                                &mut unresolved,
                                            )
                                        } else {
                                            (&mut holders, &mut unproven, &mut region_unproven)
                                        };
                                        for assignment in assignments {
                                            record_admin_assignment(
                                                assignment,
                                                store_id,
                                                &ps_label,
                                                account_id,
                                                &users_by_store,
                                                &user_store_failed,
                                                &groups_by_store,
                                                &memberships_by_store_group,
                                                holders,
                                                unproven,
                                                sentences,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if unjudged {
                    let approved = |holder: &AdminHolder| {
                        approved_setting
                            .as_ref()
                            .is_some_and(|approved| holder.is_approved(approved))
                    };
                    let unapproved = unjudged_holders
                        .values()
                        .filter(|holder| !approved(holder))
                        .count();
                    let policy = format!(
                        "Whether permission set {ps_label} gives administrator access cannot be judged from {}",
                        ps.rights.unread.join(" and ")
                    );
                    if unapproved > 0 {
                        unproven = true;
                        region_unproven.push(format!(
                            "{policy}, and {} no approved administrator.",
                            if unapproved == 1 {
                                "1 person who holds it is".to_owned()
                            } else {
                                format!("{unapproved} people who hold it are")
                            }
                        ));
                    }
                    if unjudged_unproven {
                        unproven = true;
                        region_unproven.push(format!(
                            "{policy}, and not everyone who holds it could be resolved."
                        ));
                    } else if unapproved == 0 && !read_incomplete {
                        region_info.push(format!(
                            "{policy}, but {}.",
                            if unjudged_holders.is_empty() {
                                "nobody was found who holds it"
                            } else {
                                "only approved administrators hold it"
                            }
                        ));
                    }
                }
                if !is_full_admin && has_cm_refs {
                    let cm_names: Vec<String> = ps
                        .customer_managed_refs
                        .as_ref()
                        .map(|refs| {
                            refs.iter()
                                .map(|r| {
                                    if r.path == "/" || r.path.is_empty() {
                                        r.name.clone()
                                    } else {
                                        format!("{}{}", r.path, r.name)
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    match &ps.provisioned_accounts {
                        None => {
                            unproven = true;
                            region_unproven.push(format!(
                                    "Permission set {ps_label} references customer-managed IAM policies ({}) whose account assignments were not read.",
                                    cm_names.join(", ")
                                ));
                        }
                        Some(Err(error)) => {
                            read_incomplete = true;
                            region_gaps.push(Gap::call_for(
                                LIST_PROVISIONED_ACCOUNTS_CALL,
                                &ps_label,
                                *error,
                            ));
                        }
                        Some(Ok(account_ids)) => {
                            let mut assigned_accounts = 0usize;
                            let mut assignment_gap = false;
                            for account_id in account_ids {
                                match ps.assignments.get(account_id) {
                                    None => {
                                        read_incomplete = true;
                                        assignment_gap = true;
                                        region_gaps.push(Gap::unreadable_for(
                                                LIST_ACCOUNT_ASSIGNMENTS_CALL,
                                                format!(
                                                    "{LIST_ACCOUNT_ASSIGNMENTS_CALL} for {ps_label} in account {account_id} was missing."
                                                ),
                                            ));
                                    }
                                    Some(Err(error)) => {
                                        read_incomplete = true;
                                        assignment_gap = true;
                                        region_gaps.push(Gap::call_for(
                                            LIST_ACCOUNT_ASSIGNMENTS_CALL,
                                            &format!("{ps_label} in account {account_id}"),
                                            *error,
                                        ));
                                    }
                                    Some(Ok(assignments)) => {
                                        if !assignments.is_empty() {
                                            assigned_accounts += 1;
                                        }
                                    }
                                }
                            }
                            if assigned_accounts > 0 {
                                unproven = true;
                                region_unproven.push(format!(
                                        "Permission set {ps_label} is assigned in {assigned_accounts} account{} and references customer-managed IAM polic{} ({}) that cannot be inspected across member accounts.",
                                        if assigned_accounts == 1 { "" } else { "s" },
                                        if cm_names.len() == 1 { "y" } else { "ies" },
                                        cm_names.join(", ")
                                    ));
                            } else if !assignment_gap {
                                region_info.push(format!(
                                        "Permission set {ps_label} references customer-managed policies ({}) but has no account assignments.",
                                        cm_names.join(", ")
                                    ));
                            }
                        }
                    }
                }
            }

            region_info.push(format!(
                "Instance {inst_label}: inspected {} permission set{} ({admin_ps_count} administrator).",
                permission_sets.len(),
                if permission_sets.len() == 1 { "" } else { "s" }
            ));
        }

        let verdict =
            if region_unproven.is_empty() && region_gaps.is_empty() && region_info.is_empty() {
                RegionVerdict::Pass(NO_VISIBLE_INSTANCE.to_owned())
            } else {
                RegionVerdict::Detailed {
                    failures: Vec::new(),
                    unproven: region_unproven,
                    read: true,
                    gaps: region_gaps,
                    info: region_info,
                }
            };
        verdicts.push((region_read.region.clone(), verdict));
    }

    let mut evaluation = regional("AWS IAM Identity Center", PRIVILEGED_SOURCE, verdicts);

    let mut principal_sentences: Vec<Sentence> = Vec::new();
    let admin_principals: Vec<Vec<String>>;
    let has_unapproved: bool;

    match &approved_setting {
        None => {
            has_unapproved = false;
            let mut all_holders: Vec<&AdminHolder> = holders.values().collect();
            all_holders.sort_by(|a, b| a.digests.cmp(&b.digests));
            admin_principals = all_holders.iter().map(|h| h.digests.clone()).collect();
            for holder in all_holders {
                let via: Vec<&str> = holder.assignments.iter().map(String::as_str).collect();
                principal_sentences.push(Sentence {
                    weight: Weight::Info,
                    resource: None,
                    call: None,
                    text: format!(
                        "{} holds administrator access via {}.",
                        holder.label,
                        via.join("; ")
                    ),
                });
            }
            evaluation.facts.push(fact(
                "missing-approved-admins",
                "Approved administrator principals",
                test_settings::missing_setting_detail(&APPROVED_ADMIN_PRINCIPALS),
                PRIVILEGED_SOURCE,
            ));
        }
        Some(approved_digests) => {
            let mut unapproved_holders: Vec<&AdminHolder> = Vec::new();
            let mut approved_holders: Vec<&AdminHolder> = Vec::new();
            for holder in holders.values() {
                if holder.is_approved(approved_digests) {
                    approved_holders.push(holder);
                } else {
                    unapproved_holders.push(holder);
                }
            }
            unapproved_holders.sort_by(|a, b| a.digests.cmp(&b.digests));
            approved_holders.sort_by(|a, b| a.digests.cmp(&b.digests));
            has_unapproved = !unapproved_holders.is_empty();
            admin_principals = unapproved_holders
                .iter()
                .chain(approved_holders.iter())
                .map(|h| h.digests.clone())
                .collect();

            for holder in &unapproved_holders {
                let via: Vec<&str> = holder.assignments.iter().map(String::as_str).collect();
                principal_sentences.push(Sentence {
                    weight: Weight::Failure,
                    resource: Some(holder.resource.clone()),
                    call: None,
                    text: format!(
                        "{} holds unapproved administrator access via {}.",
                        holder.label,
                        via.join("; ")
                    ),
                });
            }
            for holder in &approved_holders {
                let via: Vec<&str> = holder.assignments.iter().map(String::as_str).collect();
                principal_sentences.push(Sentence {
                    weight: Weight::Info,
                    resource: None,
                    call: None,
                    text: format!(
                        "{} holds approved administrator access via {}.",
                        holder.label,
                        via.join("; ")
                    ),
                });
            }
        }
    }

    if !principal_sentences.is_empty() {
        evaluation.facts.push(sentences_fact(
            "privileged-principals",
            "Administrator permission set holders",
            PRIVILEGED_SOURCE,
            principal_sentences,
        ));
    } else if has_active_instance && !read_incomplete && !unproven {
        evaluation.facts.push(fact(
            "privileged-principals",
            "Administrator permission set holders",
            "No workforce principal holds an administrator permission set across the active instances.",
            PRIVILEGED_SOURCE,
        ));
    }

    if !has_active_instance && !read_incomplete && non_active_count == 0 {
        evaluation.facts.push(fact(
            "identity-center-summary",
            "AWS IAM Identity Center",
            UNPROVEN_ACCESS,
            PRIVILEGED_SOURCE,
        ));
    }

    evaluation.outcome = if approved_setting.is_none() {
        Outcome::InsufficientEvidence
    } else if has_unapproved {
        Outcome::Failed
    } else if !has_active_instance || read_incomplete || unproven {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    evaluation.resources_from_facts(!read_incomplete && !unproven);
    if approved_setting.is_none() && has_permission_sets_instance && !read_incomplete {
        evaluation = evaluation.setting_not_set(true, [APPROVED_ADMIN_PRINCIPALS.key]);
    }

    let judged = serde_json::to_value(JudgedPrivilegedAccess {
        has_active_instance,
        read_incomplete,
        unproven,
        admin_principals,
        omitted_admin_principals: 0,
    })
    .expect("JudgedPrivilegedAccess serializes");
    evaluation.with_judging(settings.clone(), judged)
}

#[allow(clippy::too_many_arguments)]
fn record_admin_assignment(
    assignment: &IdentityCenterAssignment,
    store_id: &str,
    ps_label: &str,
    account_id: &str,
    users_by_store: &BTreeMap<(&str, &str), &IdentityCenterUser>,
    user_store_failed: &BTreeSet<&str>,
    groups_by_store: &BTreeMap<(&str, &str), &IdentityCenterGroup>,
    memberships_by_store_group: &GroupMembershipLookup<'_>,
    holders: &mut BTreeMap<(String, String), AdminHolder>,
    unproven: &mut bool,
    region_unproven: &mut Vec<String>,
) {
    match &assignment.principal_type {
        IdentityCenterPrincipalType::User => {
            if let Some(user) = users_by_store.get(&(store_id, assignment.principal_id.as_str())) {
                let digests = user_principal_digests(user);
                if digests.is_empty() {
                    *unproven = true;
                    region_unproven.push(format!(
                        "Administrator permission set {ps_label} on account {account_id} is assigned to a user with no valid identifier token."
                    ));
                } else {
                    let holder = holders
                        .entry((store_id.to_owned(), user.user_id.clone()))
                        .or_insert_with(|| AdminHolder {
                            resource: identity_user(
                                &format!("{store_id}:{}", user.user_id),
                                &user.user_id,
                            ),
                            label: user_display_label(user),
                            digests,
                            assignments: BTreeSet::new(),
                        });
                    holder
                        .assignments
                        .insert(format!("{ps_label} on account {account_id}"));
                }
            } else if !user_store_failed.contains(store_id) {
                *unproven = true;
                region_unproven.push(format!(
                    "Administrator permission set {ps_label} on account {account_id} is assigned to unresolved Identity Store user {}.",
                    assignment.principal_id
                ));
            }
        }
        IdentityCenterPrincipalType::Group => {
            let group_label = groups_by_store
                .get(&(store_id, assignment.principal_id.as_str()))
                .and_then(|group| group.display_name.as_deref())
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or(&assignment.principal_id);
            match memberships_by_store_group.get(&(store_id, assignment.principal_id.as_str())) {
                Some(Ok(members)) => {
                    for member in members {
                        if let Some(user) = users_by_store.get(&(store_id, member.user_id.as_str()))
                        {
                            let digests = user_principal_digests(user);
                            if digests.is_empty() {
                                *unproven = true;
                                region_unproven.push(format!(
                                    "Group {group_label} holding administrator permission set {ps_label} on account {account_id} contains a user with no valid identifier token."
                                ));
                            } else {
                                let holder = holders
                                    .entry((store_id.to_owned(), user.user_id.clone()))
                                    .or_insert_with(|| AdminHolder {
                                        resource: identity_user(
                                            &format!("{store_id}:{}", user.user_id),
                                            &user.user_id,
                                        ),
                                        label: user_display_label(user),
                                        digests,
                                        assignments: BTreeSet::new(),
                                    });
                                holder.assignments.insert(format!(
                                    "{ps_label} on account {account_id} (via group {group_label})"
                                ));
                            }
                        } else if !user_store_failed.contains(store_id) {
                            *unproven = true;
                            region_unproven.push(format!(
                                "Group {group_label} holding administrator permission set {ps_label} on account {account_id} contains unresolved Identity Store user {}.",
                                member.user_id
                            ));
                        }
                    }
                }
                Some(Err(_)) => {}
                None => {
                    *unproven = true;
                    region_unproven.push(format!(
                        "Memberships for group {group_label} holding administrator permission set {ps_label} on account {account_id} could not be resolved."
                    ));
                }
            }
        }
        IdentityCenterPrincipalType::Unknown(kind) => {
            *unproven = true;
            region_unproven.push(format!(
                "Administrator permission set {ps_label} on account {account_id} is assigned to undocumented principal type {kind} ({}).",
                assignment.principal_id
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Rule 2: aws-identity-center-leavers-deactivated@1
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DisabledUser;

struct IdentityStoreAccount {
    key: String,
    user_id: String,
    emails: Vec<String>,
    disabled: bool,
}

impl leavers::Account for IdentityStoreAccount {
    type Inactive = DisabledUser;

    fn id(&self) -> &str {
        &self.key
    }

    fn emails(&self) -> impl Iterator<Item = &str> {
        self.emails.iter().map(String::as_str)
    }

    fn inactive(&self) -> Option<Self::Inactive> {
        self.disabled.then_some(DisabledUser)
    }
}

fn person_label(person: &Person, fallback_provider: Provider, is_multi_hr: bool) -> String {
    let base = if let Some(email) = person
        .work_email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        email.to_owned()
    } else {
        format!("person {}", person.id)
    };
    if is_multi_hr {
        let source = person.source_label(fallback_provider);
        format!("{base} ({source})")
    } else {
        base
    }
}

/// Reserves space inside `portable::MAX_BYTES` for the portable export envelope, settings,
/// metadata, and essential Region/leaver sentences when appending HR conflict observations.
const CONFLICT_EXPORT_RESERVE_BYTES: usize = 12 * 1024;

fn serialized_observation_bytes(obs: &Observation) -> usize {
    // `+ 1` accounts for the JSON array comma separating observations.
    serde_json::to_vec(obs).map_or(0, |bytes| bytes.len() + 1)
}

fn push_conflict_facts(
    facts: &mut Vec<Fact>,
    conflicts: &[PersonConflict],
    finished_at: DateTime<Utc>,
    judged_bytes: usize,
) {
    if conflicts.is_empty() {
        return;
    }
    let fixed_fact_bytes: usize = facts
        .iter()
        .map(|item| {
            let detail = if item.sentences.is_empty() {
                item.detail.clone()
            } else {
                none_listed(item.sentences.len())
            };
            serialized_observation_bytes(&Observation {
                key: item.key.clone(),
                label: item.label.clone(),
                detail,
                source: item.source.clone(),
                observed_at: finished_at,
            })
        })
        .sum();
    let budget = portable::MAX_BYTES
        .saturating_sub(CONFLICT_EXPORT_RESERVE_BYTES)
        .saturating_sub(judged_bytes)
        .saturating_sub(fixed_fact_bytes);

    let all_obs = hr_roster::conflict_observations(conflicts, finished_at);
    let total = all_obs.len();
    let total_bytes: usize = all_obs.iter().map(serialized_observation_bytes).sum();
    if total_bytes <= budget {
        facts.extend(all_obs.into_iter().map(observation_to_fact));
        return;
    }

    let unlisted_reserve =
        serialized_observation_bytes(&leavers::unlisted_conflicts_fact(total, finished_at));
    let usable = budget.saturating_sub(unlisted_reserve);
    let mut used = 0usize;
    let mut kept = 0usize;
    for obs in all_obs {
        let size = serialized_observation_bytes(&obs);
        if used.saturating_add(size) > usable {
            break;
        }
        used = used.saturating_add(size);
        kept += 1;
        facts.push(observation_to_fact(obs));
    }
    let omitted = total.saturating_sub(kept);
    if omitted > 0 {
        facts.push(observation_to_fact(leavers::unlisted_conflicts_fact(
            omitted,
            finished_at,
        )));
    }
}

/// Evaluates `aws-identity-center-leavers-deactivated@1` purely from collected Identity Center
/// reads, the workspace's latest HR people roster, settings, and `finished_at`.
pub(crate) fn leavers_deactivated(
    reads: &IdentityCenterReads,
    hr_roster: &hr_roster::Latest,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    if let Some(absence) = reads.absence {
        return absence_evaluation(settings, absence);
    }
    if reads.regions.is_empty() {
        let judged = serde_json::to_value(JudgedIdentityCenterLeavers {
            has_active_instance: false,
            read_incomplete: false,
            roster_ready: false,
            users_listed: 0,
            unreadable_users: false,
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::new(),
        })
        .expect("JudgedIdentityCenterLeavers serializes");
        return Evaluation::account(
            Outcome::InsufficientEvidence,
            vec![fact(
                "identity-center-regions",
                "AWS IAM Identity Center",
                "No AWS Region was selected to check.",
                LEAVERS_SOURCE,
            )],
        )
        .with_judging(settings.clone(), judged);
    }

    let mut has_active_instance = false;
    let mut read_incomplete = false;
    let mut non_active_count = 0usize;
    let mut dedup_users: BTreeMap<(String, String), &IdentityCenterUser> = BTreeMap::new();
    let mut user_store_origin: BTreeMap<&str, (&str, bool)> = BTreeMap::new();
    let mut verdicts: Vec<(String, RegionVerdict)> = Vec::with_capacity(reads.regions.len());

    for region_read in &reads.regions {
        let instances = match &region_read.instances_list {
            Err(error) => {
                read_incomplete = true;
                verdicts.push((
                    region_read.region.clone(),
                    RegionVerdict::Unread(*error, LIST_INSTANCES_CALL.to_owned()),
                ));
                continue;
            }
            Ok(instances) => instances,
        };

        let mut region_unproven = Vec::new();
        let mut region_gaps = Vec::new();
        let mut region_info = Vec::new();

        for (label, status) in &region_read.non_active_instances {
            non_active_count += 1;
            region_unproven.push(format!(
                "IAM Identity Center instance {label} has non-active status {}.",
                format_instance_status(status)
            ));
        }
        for (label, primary_region) in &region_read.primary_region_unselected {
            read_incomplete = true;
            region_gaps.push(Gap::unreadable_for(
                LIST_INSTANCES_CALL,
                format!(
                    "IAM Identity Center instance {label} has primary Region {primary_region}, which is outside the selected Regions; add {primary_region} to read Identity Center in full."
                ),
            ));
        }
        for replicated in &region_read.replicated_instances {
            region_info.push(format!(
                "IAM Identity Center instance {replicated} was inspected in its primary Region."
            ));
        }

        for inst in instances {
            has_active_instance = true;
            let inst_label = instance_label(&inst.instance);
            let store_id = &inst.instance.identity_store_id;
            match &inst.users {
                Some(Ok(users)) => {
                    user_store_origin
                        .entry(store_id.as_str())
                        .or_insert((region_read.region.as_str(), true));
                    for user in users {
                        dedup_users
                            .entry((store_id.clone(), user.user_id.clone()))
                            .or_insert(user);
                    }
                    region_info.push(format!(
                        "Instance {inst_label} (Identity Store {store_id}): listed {} workforce user{}.",
                        users.len(),
                        if users.len() == 1 { "" } else { "s" }
                    ));
                }
                Some(Err(error)) => {
                    read_incomplete = true;
                    user_store_origin
                        .entry(store_id.as_str())
                        .or_insert((region_read.region.as_str(), false));
                    region_gaps.push(Gap::call_for(LIST_USERS_CALL, store_id, *error));
                }
                None => match user_store_origin.get(store_id.as_str()) {
                    Some((origin_region, true)) if *origin_region == region_read.region => {
                        region_info.push(format!(
                            "Instance {inst_label}: Identity Store {store_id} was already read on another instance in this Region."
                        ));
                    }
                    Some((origin_region, true)) => {
                        region_info.push(format!(
                            "Instance {inst_label}: Identity Store {store_id} was already read in {origin_region}."
                        ));
                    }
                    Some((origin_region, false)) if *origin_region == region_read.region => {
                        region_info.push(format!(
                            "Instance {inst_label}: Identity Store {store_id} could not be read on an earlier instance in this Region."
                        ));
                    }
                    Some((origin_region, false)) => {
                        region_info.push(format!(
                            "Instance {inst_label}: Identity Store {store_id} could not be read in {origin_region}."
                        ));
                    }
                    None => {
                        region_info.push(format!(
                            "Instance {inst_label}: Identity Store {store_id} was not read."
                        ));
                    }
                },
            }
        }

        let verdict =
            if region_unproven.is_empty() && region_gaps.is_empty() && region_info.is_empty() {
                RegionVerdict::Pass(NO_VISIBLE_INSTANCE.to_owned())
            } else {
                RegionVerdict::Detailed {
                    failures: Vec::new(),
                    unproven: region_unproven,
                    read: true,
                    gaps: region_gaps,
                    info: region_info,
                }
            };
        verdicts.push((region_read.region.clone(), verdict));
    }

    if has_active_instance && non_active_count > 0 {
        read_incomplete = true;
    }

    let mut evaluation = regional("AWS IAM Identity Center", LEAVERS_SOURCE, verdicts);

    let mut known_accounts: Vec<IdentityStoreAccount> = Vec::new();
    let mut unknown_by_email: BTreeMap<String, Vec<&IdentityCenterUser>> = BTreeMap::new();
    let mut emailless_enabled_count = 0usize;
    let mut emailless_unknown_count = 0usize;
    let mut any_email = false;
    let users_listed = dedup_users.len();

    for ((store_id, user_id), user) in dedup_users {
        let emails = normalized_user_emails(user);
        if !emails.is_empty() {
            any_email = true;
        }
        match &user.status {
            IdentityCenterUserStatus::Enabled => {
                if emails.is_empty() {
                    emailless_enabled_count += 1;
                }
                known_accounts.push(IdentityStoreAccount {
                    key: format!("{store_id}:{user_id}"),
                    user_id,
                    emails,
                    disabled: false,
                });
            }
            IdentityCenterUserStatus::Disabled => {
                known_accounts.push(IdentityStoreAccount {
                    key: format!("{store_id}:{user_id}"),
                    user_id,
                    emails,
                    disabled: true,
                });
            }
            IdentityCenterUserStatus::Unknown(_) => {
                if emails.is_empty() {
                    emailless_unknown_count += 1;
                } else {
                    for email in emails {
                        unknown_by_email.entry(email).or_default().push(user);
                    }
                }
            }
        }
    }

    // Record HR people roster facts and determine whether the roster is ready.
    let complete_roster = match hr_roster {
        hr_roster::Latest::None | hr_roster::Latest::Multiple(_) => {
            evaluation
                .facts
                .push(observation_to_fact(leavers::missing_roster_gap(
                    hr_roster,
                    finished_at,
                )));
            None
        }
        hr_roster::Latest::One(recorded) => {
            evaluation
                .facts
                .push(observation_to_fact(leavers::roster_fact(
                    recorded,
                    finished_at,
                )));
            if recorded.roster.complete {
                Some(recorded)
            } else {
                evaluation
                    .facts
                    .push(observation_to_fact(leavers::missing_roster_gap(
                        hr_roster,
                        finished_at,
                    )));
                None
            }
        }
    };
    let roster_ready = complete_roster.is_some();

    if !has_active_instance && !read_incomplete && non_active_count == 0 {
        evaluation.facts.push(fact(
            "identity-center-summary",
            "AWS IAM Identity Center",
            UNPROVEN_ACCESS,
            LEAVERS_SOURCE,
        ));
    } else if has_active_instance && users_listed == 0 && !read_incomplete {
        evaluation.facts.push(fact(
            "identity-center-empty-directory",
            "AWS Identity Store directory",
            "AWS Identity Store returned zero workforce users across the active IAM Identity Center instances, so leaver deactivation could not be proven.",
            LEAVERS_SOURCE,
        ));
    }

    let Some(recorded) = complete_roster.filter(|_| has_active_instance && users_listed > 0) else {
        evaluation.outcome = Outcome::InsufficientEvidence;
        if !roster_ready {
            evaluation.coverage = evaluation
                .coverage
                .and(false, leavers::missing_roster_reason(hr_roster));
        }
        let judged = serde_json::to_value(JudgedIdentityCenterLeavers {
            has_active_instance,
            read_incomplete,
            roster_ready,
            users_listed,
            unreadable_users: false,
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::new(),
        })
        .expect("JudgedIdentityCenterLeavers serializes");
        return evaluation.with_judging(settings.clone(), judged);
    };

    let grace = leavers::grace_days(settings);
    let today = finished_at.date_naive();
    let baseline = leavers::evaluate_with_conflicts(
        &known_accounts,
        &recorded.roster.people,
        &recorded.roster.conflicts,
        grace,
        today,
    );
    let conflict_count = recorded.roster.conflicts.len();

    if baseline.leavers.is_empty() && conflict_count == 0 {
        evaluation
            .facts
            .push(observation_to_fact(leavers::nobody_left_fact(
                &recorded.source_label(),
                finished_at,
            )));
        evaluation.outcome = if read_incomplete {
            Outcome::InsufficientEvidence
        } else {
            Outcome::NotApplicable
        };
        let judged = serde_json::to_value(JudgedIdentityCenterLeavers {
            has_active_instance,
            read_incomplete,
            roster_ready: true,
            users_listed,
            unreadable_users: false,
            passed: 0,
            undecided: 0,
            still_active: BTreeMap::new(),
        })
        .expect("JudgedIdentityCenterLeavers serializes");
        return evaluation.with_judging(settings.clone(), judged);
    }

    let mut passed = 0usize;
    let mut undecided = conflict_count;
    let mut still_active: BTreeMap<NaiveDate, usize> = BTreeMap::new();
    let mut any_no_account = false;
    let mut any_failed = false;
    let mut any_grace_not_set = false;
    let mut failure_sentences: Vec<Sentence> = Vec::new();
    let mut unproven_text: Vec<String> = Vec::new();
    let mut info_text: Vec<String> = Vec::new();

    let is_multi_hr = !recorded.roster.sources.is_empty();
    for leaver in &baseline.leavers {
        let label = person_label(leaver.person, recorded.provider, is_multi_hr);
        let work_key = leaver.person.key(MatchKey::WorkEmail);
        let unknown_matches: &[&IdentityCenterUser] = work_key
            .as_deref()
            .and_then(|key| unknown_by_email.get(key).map(Vec::as_slice))
            .unwrap_or(&[]);

        if leaver.standing == Standing::ActiveAfterGrace {
            any_failed = true;
            if let Some(end) = leaver.person.end_date {
                *still_active.entry(end).or_default() += 1;
            }
            let account_id = leaver
                .account
                .map(|acc| acc.user_id.as_str())
                .unwrap_or("unknown");
            let end_text = leaver
                .person
                .end_date
                .map(leavers::day)
                .unwrap_or_else(|| "unknown date".to_owned());
            let mut sentence = format!(
                "{label}: AWS Identity Store user {account_id} is still enabled past end date {end_text} and the configured grace period."
            );
            if !unknown_matches.is_empty() {
                let ids: Vec<&str> = unknown_matches.iter().map(|u| u.user_id.as_str()).collect();
                sentence.push_str(&format!(
                    " Additional Identity Store user(s) {} with an omitted or unrecognized account status also matched this email.",
                    ids.join(", ")
                ));
            }
            failure_sentences.push(Sentence {
                weight: Weight::Failure,
                resource: leaver
                    .account
                    .filter(|_| unknown_matches.is_empty())
                    .map(|account| identity_user(&account.key, &account.user_id)),
                call: None,
                text: sentence,
            });
            continue;
        }

        if !unknown_matches.is_empty() {
            undecided += 1;
            let ids: Vec<&str> = unknown_matches.iter().map(|u| u.user_id.as_str()).collect();
            let mut sentence = format!(
                "{label}: matched AWS Identity Store user(s) {} whose account status was omitted or unrecognized, so account deactivation could not be proven.",
                ids.join(", ")
            );
            if let Some(known) = leaver.account {
                sentence.push_str(&format!(
                    " Email also matched Identity Store user {}.",
                    known.user_id
                ));
            }
            unproven_text.push(sentence);
            continue;
        }

        match leaver.standing {
            Standing::NoAccount => {
                passed += 1;
                any_no_account = true;
                info_text.push(format!(
                    "{label}: no AWS Identity Store account matches this work email."
                ));
            }
            Standing::Inactive(_) => {
                passed += 1;
                let account_id = leaver
                    .account
                    .map(|acc| acc.user_id.as_str())
                    .unwrap_or("unknown");
                info_text.push(format!(
                    "{label}: AWS Identity Store user {account_id} is disabled."
                ));
            }
            Standing::NotDue => {
                if let Some(end) = leaver.person.end_date {
                    *still_active.entry(end).or_default() += 1;
                }
                let account_id = leaver
                    .account
                    .map(|acc| acc.user_id.as_str())
                    .unwrap_or("unknown");
                let end_text = leaver
                    .person
                    .end_date
                    .map(leavers::day)
                    .unwrap_or_else(|| "unknown date".to_owned());
                info_text.push(format!(
                    "{label}: AWS Identity Store user {account_id} is enabled, and end date {end_text} is not past the grace period yet."
                ));
            }
            Standing::GraceNotSet => {
                any_grace_not_set = true;
                if let Some(end) = leaver.person.end_date {
                    *still_active.entry(end).or_default() += 1;
                }
                let account_id = leaver
                    .account
                    .map(|acc| acc.user_id.as_str())
                    .unwrap_or("unknown");
                let end_text = leaver
                    .person
                    .end_date
                    .map(leavers::day)
                    .unwrap_or_else(|| "unknown date".to_owned());
                unproven_text.push(format!(
                    "{label}: AWS Identity Store user {account_id} is still enabled past end date {end_text}, and {} is not set.",
                    LEAVER_GRACE_DAYS.label
                ));
            }
            Standing::NoEndDate => {
                undecided += 1;
                let account_id = leaver
                    .account
                    .map(|acc| acc.user_id.as_str())
                    .unwrap_or("unknown");
                unproven_text.push(format!(
                    "{label}: AWS Identity Store user {account_id} is still enabled, and the HR roster records no end date."
                ));
            }
            Standing::NoWorkEmail => {
                undecided += 1;
                unproven_text.push(format!(
                    "{label}: no work email is recorded on the HR roster, so no AWS Identity Store account can be matched."
                ));
            }
            Standing::Ambiguous => {
                undecided += 1;
                unproven_text.push(format!(
                    "{label}: work email matched multiple AWS Identity Store accounts or is shared across multiple roster entries."
                ));
            }
            Standing::ActiveAfterGrace => {}
        }
    }

    let emailless_unknown_blocks = any_no_account && emailless_unknown_count > 0;
    let unreadable_users = !baseline.leavers.is_empty()
        && (!any_email || emailless_enabled_count > 0 || emailless_unknown_blocks);
    if unreadable_users {
        let message = if !any_email {
            format!(
                "None of the {users_listed} AWS Identity Store user{} reported an email address, so leavers could not be matched by work email.",
                if users_listed == 1 { "" } else { "s" }
            )
        } else if emailless_enabled_count > 0 && emailless_unknown_blocks {
            format!(
                "{emailless_enabled_count} enabled and {emailless_unknown_count} unknown-status AWS Identity Store users have no email address, so leaver deactivation could not be proven."
            )
        } else if emailless_enabled_count > 0 {
            format!(
                "{emailless_enabled_count} enabled AWS Identity Store user{} {} no email address, so leaver deactivation could not be proven.",
                if emailless_enabled_count == 1 {
                    ""
                } else {
                    "s"
                },
                if emailless_enabled_count == 1 {
                    "has"
                } else {
                    "have"
                }
            )
        } else {
            format!(
                "{emailless_unknown_count} AWS Identity Store user{} without an email address reported an omitted or unrecognized account status, so leavers with no matched account could not be proven deactivated.",
                if emailless_unknown_count == 1 {
                    ""
                } else {
                    "s"
                }
            )
        };
        unproven_text.push(message);
    }

    let sentences: Vec<Sentence> = failure_sentences
        .into_iter()
        .chain(unproven_text.into_iter().map(|text| Sentence {
            weight: Weight::Unproven,
            resource: None,
            call: None,
            text,
        }))
        .chain(info_text.into_iter().map(|text| Sentence {
            weight: Weight::Info,
            resource: None,
            call: None,
            text,
        }))
        .collect();

    if !sentences.is_empty() {
        evaluation.facts.push(sentences_fact(
            "leavers",
            "Leavers checked against AWS Identity Store",
            LEAVERS_SOURCE,
            sentences,
        ));
    }

    evaluation.outcome = if any_failed {
        Outcome::Failed
    } else if read_incomplete || unreadable_users || undecided > 0 || any_grace_not_set {
        Outcome::InsufficientEvidence
    } else if passed > 0 {
        Outcome::Passed
    } else {
        Outcome::NotApplicable
    };

    evaluation.resources_from_facts(
        !read_incomplete && !unreadable_users && undecided == 0 && !any_grace_not_set,
    );
    if evaluation.outcome == Outcome::InsufficientEvidence && any_grace_not_set {
        evaluation.facts.push(fact(
            "missing-leaver-grace-days",
            "Leaver grace days",
            test_settings::missing_setting_detail(&LEAVER_GRACE_DAYS),
            LEAVERS_SOURCE,
        ));
        evaluation = evaluation.setting_not_set(true, [LEAVER_GRACE_DAYS.key]);
    }

    let judged = serde_json::to_value(JudgedIdentityCenterLeavers {
        has_active_instance,
        read_incomplete,
        roster_ready: true,
        users_listed,
        unreadable_users,
        passed,
        undecided,
        still_active,
    })
    .expect("JudgedIdentityCenterLeavers serializes");
    let judged_bytes = serde_json::to_vec(&judged).map_or(0, |bytes| bytes.len());
    push_conflict_facts(
        &mut evaluation.facts,
        &recorded.roster.conflicts,
        finished_at,
        judged_bytes,
    );
    evaluation.with_judging(settings.clone(), judged)
}

// ---------------------------------------------------------------------------
// Rule 3: aws-identity-center-session-duration@1
// ---------------------------------------------------------------------------

/// Evaluates `aws-identity-center-session-duration@1` purely from collected reads and workspace
/// settings.
pub(crate) fn session_duration(reads: &IdentityCenterReads, settings: &Settings) -> Evaluation {
    if let Some(absence) = reads.absence {
        return absence_evaluation(settings, absence);
    }
    if reads.regions.is_empty() {
        let judged = serde_json::to_value(JudgedSessionDuration {
            has_active_instance: false,
            read_incomplete: false,
            unproven: false,
            permission_set_count: 0,
            max_duration_secs: None,
        })
        .expect("JudgedSessionDuration serializes");
        return Evaluation::account(
            Outcome::InsufficientEvidence,
            vec![fact(
                "identity-center-regions",
                "AWS IAM Identity Center",
                "No AWS Region was selected to check.",
                SESSION_SOURCE,
            )],
        )
        .with_judging(settings.clone(), judged);
    }

    let max_hours = test_settings::parse_hours_setting(settings, MAX_SESSION_DURATION_HOURS.key)
        .filter(|h| {
            (IDENTITY_CENTER_MIN_SESSION_HOURS..=IDENTITY_CENTER_MAX_SESSION_HOURS).contains(h)
        });
    let limit_secs = max_hours.and_then(|hours| u64::from(hours).checked_mul(SECONDS_PER_HOUR));

    let mut has_active_instance = false;
    let mut read_incomplete = false;
    let mut unproven = false;
    let mut non_active_count = 0usize;
    let mut permission_set_count = 0usize;
    let mut max_duration_secs: Option<u64> = None;
    let mut any_failed = false;
    let mut verdicts: Vec<(String, RegionVerdict)> = Vec::with_capacity(reads.regions.len());

    for region_read in &reads.regions {
        let instances = match &region_read.instances_list {
            Err(error) => {
                read_incomplete = true;
                verdicts.push((
                    region_read.region.clone(),
                    RegionVerdict::Unread(*error, LIST_INSTANCES_CALL.to_owned()),
                ));
                continue;
            }
            Ok(instances) => instances,
        };

        let mut region_failures = Vec::new();
        let mut region_unproven = Vec::new();
        let mut region_gaps = Vec::new();
        let mut region_info = Vec::new();

        for (label, status) in &region_read.non_active_instances {
            non_active_count += 1;
            unproven = true;
            region_unproven.push(format!(
                "IAM Identity Center instance {label} has non-active status {}.",
                format_instance_status(status)
            ));
        }
        for (label, primary_region) in &region_read.primary_region_unselected {
            read_incomplete = true;
            region_gaps.push(Gap::unreadable_for(
                LIST_INSTANCES_CALL,
                format!(
                    "IAM Identity Center instance {label} has primary Region {primary_region}, which is outside the selected Regions; add {primary_region} to read permission sets."
                ),
            ));
        }
        for replicated in &region_read.replicated_instances {
            region_info.push(format!(
                "IAM Identity Center instance {replicated} was inspected in its primary Region."
            ));
        }

        for inst in instances {
            has_active_instance = true;
            let inst_label = instance_label(&inst.instance);
            let permission_sets = match &inst.permission_sets {
                PermissionSetsRead::NotEnabled => {
                    unproven = true;
                    region_unproven.push(format!(
                        "IAM Identity Center instance {inst_label} does not have permission sets enabled (account instance)."
                    ));
                    continue;
                }
                PermissionSetsRead::DescribeError(error) => {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(DESCRIBE_INSTANCE_CALL, &inst_label, *error));
                    continue;
                }
                PermissionSetsRead::Listed(Err(error)) => {
                    read_incomplete = true;
                    region_gaps.push(Gap::call_for(
                        LIST_PERMISSION_SETS_CALL,
                        &inst_label,
                        *error,
                    ));
                    continue;
                }
                PermissionSetsRead::Listed(Ok(permission_sets)) => permission_sets,
            };

            if permission_sets.is_empty() {
                region_info.push(format!(
                    "Instance {inst_label} has no permission sets to inspect."
                ));
            }

            for ps in permission_sets {
                permission_set_count += 1;
                let ps_label = permission_set_label(ps);
                let described = match &ps.described {
                    Err(error) => {
                        read_incomplete = true;
                        region_gaps.push(Gap::call_for(
                            DESCRIBE_PERMISSION_SET_CALL,
                            &ps_label,
                            *error,
                        ));
                        continue;
                    }
                    Ok(described) => described,
                };
                match described.session_duration.as_deref() {
                    None => {
                        unproven = true;
                        region_unproven.push(format!(
                            "Permission set {ps_label} omitted its session duration."
                        ));
                    }
                    Some(raw) => match parse_iso8601_duration_secs(raw) {
                        None => {
                            unproven = true;
                            region_unproven.push(format!(
                                "Permission set {ps_label} reported an unreadable session duration ({raw})."
                            ));
                        }
                        Some(secs) => {
                            max_duration_secs =
                                Some(max_duration_secs.map_or(secs, |cur| cur.max(secs)));
                            if let (Some(hours), Some(limit)) = (max_hours, limit_secs) {
                                if secs > limit {
                                    any_failed = true;
                                    region_failures.push(Failure::of(format!("permission-set/{}", ps.arn), &ps_label, format!(
                                        "Permission set {ps_label} allows {} ({raw}), exceeding the maximum of {hours} hour{}.",
                                        format_duration_secs(secs),
                                        if hours == 1 { "" } else { "s" }
                                    )));
                                } else {
                                    region_info.push(format!(
                                        "Permission set {ps_label} enforces {} ({raw}).",
                                        format_duration_secs(secs)
                                    ));
                                }
                            } else {
                                region_info.push(format!(
                                    "Permission set {ps_label} reports {} ({raw}).",
                                    format_duration_secs(secs)
                                ));
                            }
                        }
                    },
                }
            }
        }

        let verdict = if region_failures.is_empty()
            && region_unproven.is_empty()
            && region_gaps.is_empty()
            && region_info.is_empty()
        {
            RegionVerdict::Pass(NO_VISIBLE_INSTANCE.to_owned())
        } else {
            RegionVerdict::Detailed {
                failures: region_failures,
                unproven: region_unproven,
                read: true,
                gaps: region_gaps,
                info: region_info,
            }
        };
        verdicts.push((region_read.region.clone(), verdict));
    }

    let mut evaluation = regional("AWS IAM Identity Center", SESSION_SOURCE, verdicts);

    if limit_secs.is_none() {
        evaluation.facts.push(fact(
            "missing-max-session-duration",
            "Maximum session duration (hours)",
            test_settings::missing_setting_detail(&MAX_SESSION_DURATION_HOURS),
            SESSION_SOURCE,
        ));
    }

    if !has_active_instance && !read_incomplete && non_active_count == 0 {
        evaluation.facts.push(fact(
            "identity-center-summary",
            "AWS IAM Identity Center",
            UNPROVEN_ACCESS,
            SESSION_SOURCE,
        ));
    } else if has_active_instance && permission_set_count == 0 && !read_incomplete && !unproven {
        evaluation.facts.push(fact(
            "identity-center-empty-permission-sets",
            "AWS IAM Identity Center permission sets",
            "No permission sets exist in the active AWS IAM Identity Center instances.",
            SESSION_SOURCE,
        ));
    }

    evaluation.outcome = if limit_secs.is_none() {
        Outcome::InsufficientEvidence
    } else if any_failed {
        Outcome::Failed
    } else if !has_active_instance || read_incomplete || permission_set_count == 0 || unproven {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    evaluation.resources_from_facts(!read_incomplete && !unproven);
    if limit_secs.is_none() && has_active_instance && !read_incomplete && permission_set_count > 0 {
        evaluation = evaluation.setting_not_set(true, [MAX_SESSION_DURATION_HOURS.key]);
    }

    let judged = serde_json::to_value(JudgedSessionDuration {
        has_active_instance,
        read_incomplete,
        unproven,
        permission_set_count,
        max_duration_secs,
    })
    .expect("JudgedSessionDuration serializes");
    evaluation.with_judging(settings.clone(), judged)
}
