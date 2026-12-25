//! Live AWS SigV4 JSON 1.1 reads and permission probes for AWS IAM Identity Center (`sso-admin`)
//! and AWS Identity Store (`identitystore`).
//!
//! Endpoint, target, and schema contracts follow the official AWS API References:
//! - `sso-admin`: <https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_Operations.html>
//! - `identitystore`: <https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_Operations.html>

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use url::Url;

use super::{
    ProbeTargetCache, Session,
    sigv4::{self, AwsHttpError, JsonPost},
};
use crate::aws_connector::{
    collect::policy_match::aws_partition,
    source::{
        AccountOrganization, CallError, IdentityCenterAssignment,
        IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup, IdentityCenterGroupMembership,
        IdentityCenterInstance, IdentityCenterInstanceDetails, IdentityCenterInstanceRegion,
        IdentityCenterInstanceStatus, IdentityCenterManagedPolicy, IdentityCenterPermissionSet,
        IdentityCenterPrincipalType, IdentityCenterUser, IdentityCenterUserStatus, Organization,
        OrganizationStatus, Page,
    },
};

/// AWS Organizations SigV4 signing name.
const ORGANIZATIONS_SERVICE: &str = "organizations";
/// AWS Organizations JSON operation for the caller's organization.
const DESCRIBE_ORGANIZATION_TARGET: &str = "AWSOrganizationsV20161128.DescribeOrganization";
/// The only service error proving the caller belongs to no organization.
pub(super) const NOT_IN_USE: &str = "AWSOrganizationsNotInUseException";
/// Global signing Regions per partition (https://docs.aws.amazon.com/general/latest/gr/ao.html).
const ORGANIZATIONS_REGIONS: &[(&str, &str)] = &[
    ("aws", "us-east-1"),
    ("aws-us-gov", "us-gov-west-1"),
    ("aws-cn", "cn-northwest-1"),
];

/// AWS JSON 1.1 content type shared by Identity Center, Identity Store and Organizations.
const AMZ_JSON_1_1: &str = "application/x-amz-json-1.1";
/// SigV4 signing service name for IAM Identity Center (`sso-admin`).
const SSO_ADMIN_SERVICE: &str = "sso";
/// SigV4 signing service name for Identity Store (`identitystore`).
const IDENTITY_STORE_SERVICE: &str = "identitystore";
/// AWS JSON 1.1 `X-Amz-Target` prefix for `sso-admin`.
const SSO_ADMIN_TARGET_PREFIX: &str = "SWBExternalService";
/// AWS JSON 1.1 `X-Amz-Target` prefix for `identitystore`.
const IDENTITY_STORE_TARGET_PREFIX: &str = "AWSIdentityStore";
/// Maximum page size documented for `sso-admin` list operations (range `1..=100`).
const SSO_ADMIN_PAGE: u32 = 100;
/// Maximum page size documented for `identitystore` list operations (range `1..=100`).
const IDENTITY_STORE_PAGE: u32 = 100;
/// Smallest valid page size used by bounded permission probes.
const IDENTITY_CENTER_PROBE_PAGE: u32 = 1;
/// Syntactically valid Identity Store ID (`^d-[0-9a-f]{10}$`) used only when no live Identity
/// Center instance is returned in the probed Region.
const PROBE_IDENTITY_STORE_ID: &str = "d-0000000000";
/// Syntactically valid UUID group ID used by the `identitystore:ListGroupMemberships` probe.
const PROBE_GROUP_ID: &str = "00000000-0000-0000-0000-000000000000";

/// Harmless read probe for each of the 12 AWS IAM Identity Center and Identity Store actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityCenterProbe {
    ListInstances,
    DescribeInstance,
    ListPermissionSets,
    DescribePermissionSet,
    ListManagedPoliciesInPermissionSet,
    GetInlinePolicyForPermissionSet,
    ListCustomerManagedPolicyReferencesInPermissionSet,
    ListAccountsForProvisionedPermissionSet,
    ListAccountAssignments,
    ListUsers,
    ListGroups,
    ListGroupMemberships,
}

impl IdentityCenterProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "sso:ListInstances" => Self::ListInstances,
            "sso:DescribeInstance" => Self::DescribeInstance,
            "sso:ListPermissionSets" => Self::ListPermissionSets,
            "sso:DescribePermissionSet" => Self::DescribePermissionSet,
            "sso:ListManagedPoliciesInPermissionSet" => Self::ListManagedPoliciesInPermissionSet,
            "sso:GetInlinePolicyForPermissionSet" => Self::GetInlinePolicyForPermissionSet,
            "sso:ListCustomerManagedPolicyReferencesInPermissionSet" => {
                Self::ListCustomerManagedPolicyReferencesInPermissionSet
            }
            "sso:ListAccountsForProvisionedPermissionSet" => {
                Self::ListAccountsForProvisionedPermissionSet
            }
            "sso:ListAccountAssignments" => Self::ListAccountAssignments,
            "identitystore:ListUsers" => Self::ListUsers,
            "identitystore:ListGroups" => Self::ListGroups,
            "identitystore:ListGroupMemberships" => Self::ListGroupMemberships,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Service {
    SsoAdmin,
    IdentityStore,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbeTarget {
    /// Authoritative Region to target: the live instance's `PrimaryRegion` (falling back to the
    /// discovery Region when omitted) or the discovery Region for fallback placeholders.
    pub(super) region: String,
    pub(super) instance_arn: String,
    pub(super) permission_set_arn: String,
    pub(super) identity_store_id: String,
}

fn sso_admin_url(region: &str) -> Result<Url, CallError> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://sso.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn identity_store_url(region: &str) -> Result<Url, CallError> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://identitystore.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn sso_admin_target(action: &str) -> String {
    format!("{SSO_ADMIN_TARGET_PREFIX}.{action}")
}

fn identity_store_target(action: &str) -> String {
    format!("{IDENTITY_STORE_TARGET_PREFIX}.{action}")
}

fn probe_instance_arn(region: &str) -> String {
    format!(
        "arn:{}:sso:::instance/ssoins-0000000000000000",
        aws_partition(region)
    )
}

fn probe_permission_set_arn(region: &str) -> String {
    format!(
        "arn:{}:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000",
        aws_partition(region)
    )
}

fn probe_permission_set_arn_for_instance(region: &str, instance_arn: &str) -> String {
    match instance_arn
        .split_once(":sso:::instance/")
        .filter(|(prefix, id)| {
            prefix
                .strip_prefix("arn:")
                .is_some_and(|partition| !partition.is_empty() && !partition.contains(':'))
                && !id.is_empty()
                && !id.contains('/')
        }) {
        Some((prefix, instance_id)) => {
            format!("{prefix}:sso:::permissionSet/{instance_id}/ps-0000000000000000")
        }
        None => probe_permission_set_arn(region),
    }
}

fn fallback_probe_target(region: &str) -> ProbeTarget {
    ProbeTarget {
        region: region.to_owned(),
        instance_arn: probe_instance_arn(region),
        permission_set_arn: probe_permission_set_arn(region),
        identity_store_id: PROBE_IDENTITY_STORE_ID.to_owned(),
    }
}

pub(super) fn probe_target_from_instance(
    fallback_region: &str,
    instance: &IdentityCenterInstance,
) -> ProbeTarget {
    let target_region = instance
        .primary_region
        .as_deref()
        .unwrap_or(fallback_region);
    ProbeTarget {
        region: target_region.to_owned(),
        instance_arn: instance.arn.clone(),
        permission_set_arn: probe_permission_set_arn_for_instance(target_region, &instance.arn),
        identity_store_id: instance.identity_store_id.clone(),
    }
}

pub(super) fn probe_target_for_region(
    region: &str,
    instance_arn: &str,
    identity_store_id: &str,
) -> ProbeTarget {
    ProbeTarget {
        region: region.to_owned(),
        instance_arn: instance_arn.to_owned(),
        permission_set_arn: probe_permission_set_arn_for_instance(region, instance_arn),
        identity_store_id: identity_store_id.to_owned(),
    }
}

fn pick_live_instance(instances: &[IdentityCenterInstance]) -> Option<&IdentityCenterInstance> {
    instances
        .iter()
        .find(|instance| instance.status == IdentityCenterInstanceStatus::Active)
}

fn resolve_probe_target_payload() -> Value {
    json!({
        "MaxResults": SSO_ADMIN_PAGE,
        "RegionScope": "ALL_REGIONS",
    })
}

fn probe_service_action(probe: IdentityCenterProbe) -> (Service, &'static str) {
    match probe {
        IdentityCenterProbe::ListInstances => (Service::SsoAdmin, "ListInstances"),
        IdentityCenterProbe::DescribeInstance => (Service::SsoAdmin, "DescribeInstance"),
        IdentityCenterProbe::ListPermissionSets => (Service::SsoAdmin, "ListPermissionSets"),
        IdentityCenterProbe::DescribePermissionSet => (Service::SsoAdmin, "DescribePermissionSet"),
        IdentityCenterProbe::ListManagedPoliciesInPermissionSet => {
            (Service::SsoAdmin, "ListManagedPoliciesInPermissionSet")
        }
        IdentityCenterProbe::GetInlinePolicyForPermissionSet => {
            (Service::SsoAdmin, "GetInlinePolicyForPermissionSet")
        }
        IdentityCenterProbe::ListCustomerManagedPolicyReferencesInPermissionSet => (
            Service::SsoAdmin,
            "ListCustomerManagedPolicyReferencesInPermissionSet",
        ),
        IdentityCenterProbe::ListAccountsForProvisionedPermissionSet => {
            (Service::SsoAdmin, "ListAccountsForProvisionedPermissionSet")
        }
        IdentityCenterProbe::ListAccountAssignments => {
            (Service::SsoAdmin, "ListAccountAssignments")
        }
        IdentityCenterProbe::ListUsers => (Service::IdentityStore, "ListUsers"),
        IdentityCenterProbe::ListGroups => (Service::IdentityStore, "ListGroups"),
        IdentityCenterProbe::ListGroupMemberships => {
            (Service::IdentityStore, "ListGroupMemberships")
        }
    }
}

fn probe_payload(probe: IdentityCenterProbe, target: &ProbeTarget, account_id: &str) -> Value {
    match probe {
        IdentityCenterProbe::ListInstances => json!({
            "MaxResults": IDENTITY_CENTER_PROBE_PAGE,
            "RegionScope": "ALL_REGIONS",
        }),
        IdentityCenterProbe::DescribeInstance => json!({
            "InstanceArn": target.instance_arn,
        }),
        IdentityCenterProbe::ListPermissionSets => json!({
            "InstanceArn": target.instance_arn,
            "MaxResults": IDENTITY_CENTER_PROBE_PAGE,
        }),
        IdentityCenterProbe::DescribePermissionSet
        | IdentityCenterProbe::GetInlinePolicyForPermissionSet => json!({
            "InstanceArn": target.instance_arn,
            "PermissionSetArn": target.permission_set_arn,
        }),
        IdentityCenterProbe::ListManagedPoliciesInPermissionSet
        | IdentityCenterProbe::ListCustomerManagedPolicyReferencesInPermissionSet
        | IdentityCenterProbe::ListAccountsForProvisionedPermissionSet => json!({
            "InstanceArn": target.instance_arn,
            "PermissionSetArn": target.permission_set_arn,
            "MaxResults": IDENTITY_CENTER_PROBE_PAGE,
        }),
        IdentityCenterProbe::ListAccountAssignments => json!({
            "InstanceArn": target.instance_arn,
            "AccountId": account_id,
            "PermissionSetArn": target.permission_set_arn,
            "MaxResults": IDENTITY_CENTER_PROBE_PAGE,
        }),
        IdentityCenterProbe::ListUsers | IdentityCenterProbe::ListGroups => json!({
            "IdentityStoreId": target.identity_store_id,
            "MaxResults": IDENTITY_CENTER_PROBE_PAGE,
        }),
        IdentityCenterProbe::ListGroupMemberships => json!({
            "IdentityStoreId": target.identity_store_id,
            "GroupId": PROBE_GROUP_ID,
            "MaxResults": IDENTITY_CENTER_PROBE_PAGE,
        }),
    }
}

fn classify_list_instances_probe(answer: Result<Value, AwsHttpError>) -> Result<(), CallError> {
    match answer {
        Ok(_) => Ok(()),
        Err(err) => Err(err.classify()),
    }
}

fn classify_parameterized_probe(answer: Result<Value, AwsHttpError>) -> Result<(), CallError> {
    match answer {
        Ok(_) => Ok(()),
        Err(err) => match err.classify() {
            CallError::Unavailable
                if (400..500).contains(&err.status)
                    && err.code.as_deref() == Some("ResourceNotFoundException") =>
            {
                Ok(())
            }
            other => Err(other),
        },
    }
}

/// https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html
pub(super) async fn organization_status(
    session: &Session,
) -> Result<AccountOrganization, CallError> {
    classify_organization(
        &session.account,
        post_organizations(session, DESCRIBE_ORGANIZATION_TARGET, &json!({})).await,
    )
}

/// Calls one AWS Organizations operation at the service's one endpoint of the partition.
pub(super) async fn post_organizations(
    session: &Session,
    target: &str,
    payload: &Value,
) -> Result<Value, AwsHttpError> {
    let unreachable = || AwsHttpError {
        status: 0,
        code: None,
    };
    let partition = aws_partition(session.home_region());
    let &(_, region) = ORGANIZATIONS_REGIONS
        .iter()
        .find(|(name, _)| *name == partition)
        .ok_or_else(unreachable)?;
    let url = Url::parse(&format!(
        "https://{ORGANIZATIONS_SERVICE}.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| unreachable())?;
    let request = JsonPost {
        url: &url,
        region,
        service: ORGANIZATIONS_SERVICE,
        content_type: AMZ_JSON_1_1,
        amz_target: Some(target),
    };
    sigv4::post_json_with_retry(session, &request, payload).await
}

fn classify_organization(
    account: &str,
    answer: Result<Value, AwsHttpError>,
) -> Result<AccountOrganization, CallError> {
    match answer {
        Ok(body) => {
            let management = body
                .pointer("/Organization/MasterAccountId")
                .and_then(Value::as_str)
                .filter(|id| crate::aws_connector::account_id_shape(id))
                .ok_or(CallError::Unavailable)?;
            let id = body
                .pointer("/Organization/Id")
                .and_then(Value::as_str)
                .filter(|id| organization_id_shape(id));
            Ok(AccountOrganization {
                status: if management == account {
                    OrganizationStatus::Management
                } else {
                    OrganizationStatus::Member
                },
                organization: id.map(|id| Organization {
                    id: id.to_owned(),
                    management_account: management.to_owned(),
                }),
            })
        }
        Err(error)
            if error.status == reqwest::StatusCode::BAD_REQUEST.as_u16()
                && error.code.as_deref() == Some(NOT_IN_USE) =>
        {
            Ok(AccountOrganization {
                status: OrganizationStatus::Standalone,
                organization: None,
            })
        }
        Err(error) => Err(error.classify()),
    }
}

/// Whether `id` is an organization ID: `o-` and 10 to 32 lowercase letters or digits
/// (<https://docs.aws.amazon.com/organizations/latest/APIReference/API_Organization.html>).
fn organization_id_shape(id: &str) -> bool {
    id.strip_prefix("o-").is_some_and(|rest| {
        (10..=32).contains(&rest.len())
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

fn unavailable_http_error() -> AwsHttpError {
    AwsHttpError {
        status: 0,
        code: None,
    }
}

async fn post_sso_admin(
    session: &Session,
    region: &str,
    action: &str,
    payload: &Value,
) -> Result<Value, AwsHttpError> {
    let url = sso_admin_url(region).map_err(|_| unavailable_http_error())?;
    let creds = session
        .signing_credentials()
        .await
        .map_err(|_| unavailable_http_error())?;
    let target = sso_admin_target(action);
    let request = JsonPost {
        url: &url,
        region,
        service: SSO_ADMIN_SERVICE,
        content_type: AMZ_JSON_1_1,
        amz_target: Some(&target),
    };
    sigv4::post_json(session.http(), &request, payload, &creds).await
}

async fn post_identity_store(
    session: &Session,
    region: &str,
    action: &str,
    payload: &Value,
) -> Result<Value, AwsHttpError> {
    let url = identity_store_url(region).map_err(|_| unavailable_http_error())?;
    let creds = session
        .signing_credentials()
        .await
        .map_err(|_| unavailable_http_error())?;
    let target = identity_store_target(action);
    let request = JsonPost {
        url: &url,
        region,
        service: IDENTITY_STORE_SERVICE,
        content_type: AMZ_JSON_1_1,
        amz_target: Some(&target),
    };
    sigv4::post_json(session.http(), &request, payload, &creds).await
}

fn require_object(body: &Value) -> Result<&Map<String, Value>, CallError> {
    body.as_object().ok_or(CallError::Unavailable)
}

fn require_non_empty_string(obj: &Map<String, Value>, key: &str) -> Result<String, CallError> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        _ => Err(CallError::Unavailable),
    }
}

fn optional_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok((!s.trim().is_empty()).then(|| s.clone())),
        _ => Err(CallError::Unavailable),
    }
}

fn optional_array<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items.as_slice()),
        _ => Err(CallError::Unavailable),
    }
}

fn require_array<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], CallError> {
    match obj.get(key) {
        Some(Value::Array(items)) => Ok(items.as_slice()),
        _ => Err(CallError::Unavailable),
    }
}

fn parse_next_token(obj: &Map<String, Value>) -> Result<Option<String>, CallError> {
    optional_string(obj, "NextToken")
}

fn parse_string_list(list: &[Value]) -> Result<Vec<String>, CallError> {
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        match entry {
            Value::String(s) if !s.trim().is_empty() => items.push(s.clone()),
            _ => return Err(CallError::Unavailable),
        }
    }
    Ok(items)
}

fn parse_user_status(value: Option<&Value>) -> Result<IdentityCenterUserStatus, CallError> {
    match value {
        None | Some(Value::Null) => Ok(IdentityCenterUserStatus::Unknown(None)),
        Some(Value::String(raw)) => match raw.as_str() {
            "ENABLED" => Ok(IdentityCenterUserStatus::Enabled),
            "DISABLED" => Ok(IdentityCenterUserStatus::Disabled),
            _ if raw.trim().is_empty() => Ok(IdentityCenterUserStatus::Unknown(None)),
            _ => Ok(IdentityCenterUserStatus::Unknown(Some(raw.clone()))),
        },
        _ => Err(CallError::Unavailable),
    }
}

fn optional_bool(obj: &Map<String, Value>, key: &str) -> Result<Option<bool>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        _ => Err(CallError::Unavailable),
    }
}

fn parse_instance_status(raw_status: String) -> IdentityCenterInstanceStatus {
    match raw_status.as_str() {
        "ACTIVE" => IdentityCenterInstanceStatus::Active,
        "CREATE_IN_PROGRESS" => IdentityCenterInstanceStatus::CreateInProgress,
        "CREATE_FAILED" => IdentityCenterInstanceStatus::CreateFailed,
        "DELETE_IN_PROGRESS" => IdentityCenterInstanceStatus::DeleteInProgress,
        _ => IdentityCenterInstanceStatus::Other(raw_status),
    }
}

fn parse_instance_regions(
    obj: &Map<String, Value>,
) -> Result<Vec<IdentityCenterInstanceRegion>, CallError> {
    let list = optional_array(obj, "Regions")?;
    let mut regions = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let region_name = require_non_empty_string(entry, "RegionName")?;
        if !sigv4::is_valid_aws_region(&region_name) {
            return Err(CallError::Unavailable);
        }
        let is_primary_region = optional_bool(entry, "IsPrimaryRegion")?.unwrap_or(false);
        let status = optional_string(entry, "Status")?;
        regions.push(IdentityCenterInstanceRegion {
            region_name,
            is_primary_region,
            status,
        });
    }
    Ok(regions)
}

fn resolve_primary_region(
    obj: &Map<String, Value>,
    regions: &[IdentityCenterInstanceRegion],
) -> Result<Option<String>, CallError> {
    if let Some(primary) = optional_string(obj, "PrimaryRegion")? {
        if !sigv4::is_valid_aws_region(&primary) {
            return Err(CallError::Unavailable);
        }
        return Ok(Some(primary));
    }
    Ok(regions
        .iter()
        .find(|entry| entry.is_primary_region)
        .map(|entry| entry.region_name.clone()))
}

fn parse_instances_page(body: &Value) -> Result<Page<IdentityCenterInstance>, CallError> {
    let obj = require_object(body)?;
    let list = require_array(obj, "Instances")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let arn = require_non_empty_string(entry, "InstanceArn")?;
        let identity_store_id = require_non_empty_string(entry, "IdentityStoreId")?;
        let owner_account_id = optional_string(entry, "OwnerAccountId")?;
        let name = optional_string(entry, "Name")?;
        let status = parse_instance_status(require_non_empty_string(entry, "Status")?);
        let regions = parse_instance_regions(entry)?;
        let primary_region = resolve_primary_region(entry, &regions)?;
        items.push(IdentityCenterInstance {
            arn,
            owner_account_id,
            identity_store_id,
            name,
            status,
            primary_region,
            regions,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

fn parse_describe_instance(body: &Value) -> Result<IdentityCenterInstanceDetails, CallError> {
    let obj = require_object(body)?;
    let arn = require_non_empty_string(obj, "InstanceArn")?;
    let identity_store_id = require_non_empty_string(obj, "IdentityStoreId")?;
    let status = parse_instance_status(require_non_empty_string(obj, "Status")?);
    let permission_sets_enabled = optional_bool(obj, "PermissionSetsEnabled")?;
    let regions = parse_instance_regions(obj)?;
    let primary_region = resolve_primary_region(obj, &regions)?;
    Ok(IdentityCenterInstanceDetails {
        arn,
        identity_store_id,
        status,
        permission_sets_enabled,
        primary_region,
        regions,
    })
}

fn parse_permission_sets_page(body: &Value) -> Result<Page<String>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "PermissionSets")?;
    Ok(Page {
        items: parse_string_list(list)?,
        next: parse_next_token(obj)?,
    })
}

fn parse_permission_set(body: &Value) -> Result<IdentityCenterPermissionSet, CallError> {
    let obj = require_object(body)?;
    let ps = obj
        .get("PermissionSet")
        .and_then(Value::as_object)
        .ok_or(CallError::Unavailable)?;
    Ok(IdentityCenterPermissionSet {
        arn: require_non_empty_string(ps, "PermissionSetArn")?,
        name: optional_string(ps, "Name")?,
        session_duration: optional_string(ps, "SessionDuration")?,
    })
}

fn parse_managed_policies_page(
    body: &Value,
) -> Result<Page<IdentityCenterManagedPolicy>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "AttachedManagedPolicies")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        items.push(IdentityCenterManagedPolicy {
            arn: require_non_empty_string(entry, "Arn")?,
            name: optional_string(entry, "Name")?,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

fn parse_inline_policy(body: &Value) -> Result<Option<String>, CallError> {
    let obj = require_object(body)?;
    optional_string(obj, "InlinePolicy")
}

fn parse_customer_managed_policy_refs_page(
    body: &Value,
) -> Result<Page<IdentityCenterCustomerManagedPolicyRef>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "CustomerManagedPolicyReferences")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let name = require_non_empty_string(entry, "Name")?;
        let path = optional_string(entry, "Path")?.unwrap_or_else(|| "/".to_owned());
        items.push(IdentityCenterCustomerManagedPolicyRef { name, path });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

fn parse_provisioned_accounts_page(body: &Value) -> Result<Page<String>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "AccountIds")?;
    Ok(Page {
        items: parse_string_list(list)?,
        next: parse_next_token(obj)?,
    })
}

fn parse_account_assignments_page(
    body: &Value,
) -> Result<Page<IdentityCenterAssignment>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "AccountAssignments")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let account_id = require_non_empty_string(entry, "AccountId")?;
        let permission_set_arn = require_non_empty_string(entry, "PermissionSetArn")?;
        let principal_id = require_non_empty_string(entry, "PrincipalId")?;
        let raw_type = require_non_empty_string(entry, "PrincipalType")?;
        let principal_type = match raw_type.as_str() {
            "USER" => IdentityCenterPrincipalType::User,
            "GROUP" => IdentityCenterPrincipalType::Group,
            _ => IdentityCenterPrincipalType::Unknown(raw_type),
        };
        items.push(IdentityCenterAssignment {
            account_id,
            permission_set_arn,
            principal_id,
            principal_type,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

fn parse_users_page(body: &Value) -> Result<Page<IdentityCenterUser>, CallError> {
    let obj = require_object(body)?;
    let list = require_array(obj, "Users")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let user_id = require_non_empty_string(entry, "UserId")?;
        let user_name = optional_string(entry, "UserName")?;
        let display_name = optional_string(entry, "DisplayName")?;
        let emails_arr = optional_array(entry, "Emails")?;
        let mut emails = Vec::with_capacity(emails_arr.len());
        for email_entry in emails_arr {
            let email_obj = require_object(email_entry)?;
            if let Some(value) = optional_string(email_obj, "Value")? {
                emails.push(value);
            }
        }
        let status = parse_user_status(entry.get("UserStatus"))?;
        items.push(IdentityCenterUser {
            user_id,
            user_name,
            display_name,
            emails,
            status,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

fn parse_groups_page(body: &Value) -> Result<Page<IdentityCenterGroup>, CallError> {
    let obj = require_object(body)?;
    let list = require_array(obj, "Groups")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        items.push(IdentityCenterGroup {
            group_id: require_non_empty_string(entry, "GroupId")?,
            display_name: optional_string(entry, "DisplayName")?,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

fn parse_group_memberships_page(
    body: &Value,
) -> Result<Page<IdentityCenterGroupMembership>, CallError> {
    let obj = require_object(body)?;
    let list = require_array(obj, "GroupMemberships")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let member_id = entry
            .get("MemberId")
            .and_then(Value::as_object)
            .ok_or(CallError::Unavailable)?;
        items.push(IdentityCenterGroupMembership {
            user_id: require_non_empty_string(member_id, "UserId")?,
            membership_id: optional_string(entry, "MembershipId")?,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
    })
}

pub(super) async fn sso_instances(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterInstance>, CallError> {
    let mut payload = json!({ "MaxResults": SSO_ADMIN_PAGE });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_sso_admin(session, region, "ListInstances", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_instances_page(&body)
}

/// Lists IAM Identity Center instances across all Regions (`RegionScope: "ALL_REGIONS"`),
/// reading every page to completion and failing closed on repeating `NextToken`.
pub(super) async fn sso_instances_all_regions(
    session: &Session,
    region: &str,
) -> Result<Vec<IdentityCenterInstance>, CallError> {
    let mut items = Vec::new();
    let mut seen_tokens = BTreeSet::new();
    let mut token: Option<String> = None;
    loop {
        let mut payload = resolve_probe_target_payload();
        if let Some(next) = token.take() {
            payload["NextToken"] = Value::String(next);
        }
        let body = post_sso_admin(session, region, "ListInstances", &payload)
            .await
            .map_err(|err| err.classify())?;
        let page = parse_instances_page(&body)?;
        items.extend(page.items);
        match page.next {
            None => return Ok(items),
            Some(next) if seen_tokens.insert(next.clone()) => token = Some(next),
            Some(_) => return Err(CallError::Unavailable),
        }
    }
}

pub(super) async fn sso_describe_instance(
    session: &Session,
    region: &str,
    instance_arn: &str,
) -> Result<IdentityCenterInstanceDetails, CallError> {
    let payload = json!({ "InstanceArn": instance_arn });
    let body = post_sso_admin(session, region, "DescribeInstance", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_describe_instance(&body)
}

pub(super) async fn sso_permission_sets(
    session: &Session,
    region: &str,
    instance_arn: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let mut payload = json!({
        "InstanceArn": instance_arn,
        "MaxResults": SSO_ADMIN_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_sso_admin(session, region, "ListPermissionSets", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_permission_sets_page(&body)
}

pub(super) async fn sso_permission_set(
    session: &Session,
    region: &str,
    instance_arn: &str,
    permission_set_arn: &str,
) -> Result<IdentityCenterPermissionSet, CallError> {
    let payload = json!({
        "InstanceArn": instance_arn,
        "PermissionSetArn": permission_set_arn,
    });
    let body = post_sso_admin(session, region, "DescribePermissionSet", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_permission_set(&body)
}

pub(super) async fn sso_managed_policies(
    session: &Session,
    region: &str,
    instance_arn: &str,
    permission_set_arn: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterManagedPolicy>, CallError> {
    let mut payload = json!({
        "InstanceArn": instance_arn,
        "PermissionSetArn": permission_set_arn,
        "MaxResults": SSO_ADMIN_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_sso_admin(
        session,
        region,
        "ListManagedPoliciesInPermissionSet",
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_managed_policies_page(&body)
}

pub(super) async fn sso_inline_policy(
    session: &Session,
    region: &str,
    instance_arn: &str,
    permission_set_arn: &str,
) -> Result<Option<String>, CallError> {
    let payload = json!({
        "InstanceArn": instance_arn,
        "PermissionSetArn": permission_set_arn,
    });
    let body = post_sso_admin(session, region, "GetInlinePolicyForPermissionSet", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_inline_policy(&body)
}

pub(super) async fn sso_customer_managed_policy_refs(
    session: &Session,
    region: &str,
    instance_arn: &str,
    permission_set_arn: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterCustomerManagedPolicyRef>, CallError> {
    let mut payload = json!({
        "InstanceArn": instance_arn,
        "PermissionSetArn": permission_set_arn,
        "MaxResults": SSO_ADMIN_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_sso_admin(
        session,
        region,
        "ListCustomerManagedPolicyReferencesInPermissionSet",
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_customer_managed_policy_refs_page(&body)
}

pub(super) async fn sso_provisioned_accounts(
    session: &Session,
    region: &str,
    instance_arn: &str,
    permission_set_arn: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let mut payload = json!({
        "InstanceArn": instance_arn,
        "PermissionSetArn": permission_set_arn,
        "MaxResults": SSO_ADMIN_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_sso_admin(
        session,
        region,
        "ListAccountsForProvisionedPermissionSet",
        &payload,
    )
    .await
    .map_err(|err| err.classify())?;
    parse_provisioned_accounts_page(&body)
}

pub(super) async fn sso_account_assignments(
    session: &Session,
    region: &str,
    instance_arn: &str,
    account_id: &str,
    permission_set_arn: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterAssignment>, CallError> {
    let mut payload = json!({
        "InstanceArn": instance_arn,
        "AccountId": account_id,
        "PermissionSetArn": permission_set_arn,
        "MaxResults": SSO_ADMIN_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_sso_admin(session, region, "ListAccountAssignments", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_account_assignments_page(&body)
}

pub(super) async fn identity_store_users(
    session: &Session,
    region: &str,
    identity_store_id: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterUser>, CallError> {
    let mut payload = json!({
        "IdentityStoreId": identity_store_id,
        "MaxResults": IDENTITY_STORE_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_identity_store(session, region, "ListUsers", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_users_page(&body)
}

pub(super) async fn identity_store_groups(
    session: &Session,
    region: &str,
    identity_store_id: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterGroup>, CallError> {
    let mut payload = json!({
        "IdentityStoreId": identity_store_id,
        "MaxResults": IDENTITY_STORE_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_identity_store(session, region, "ListGroups", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_groups_page(&body)
}

pub(super) async fn identity_store_group_memberships(
    session: &Session,
    region: &str,
    identity_store_id: &str,
    group_id: &str,
    token: Option<String>,
) -> Result<Page<IdentityCenterGroupMembership>, CallError> {
    let mut payload = json!({
        "IdentityStoreId": identity_store_id,
        "GroupId": group_id,
        "MaxResults": IDENTITY_STORE_PAGE,
    });
    if let Some(next) = token {
        payload["NextToken"] = Value::String(next);
    }
    let body = post_identity_store(session, region, "ListGroupMemberships", &payload)
        .await
        .map_err(|err| err.classify())?;
    parse_group_memberships_page(&body)
}

async fn resolve_probe_target_with<F, Fut>(
    cache: &ProbeTargetCache,
    region: &str,
    list_instances: F,
) -> Result<ProbeTarget, CallError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<IdentityCenterInstance>, CallError>>,
{
    if let Some(cached) = cache.get(region) {
        return Ok(cached);
    }
    // Fail closed without poisoning the cache if `ListInstances` fails transiently or is denied.
    let instances = list_instances().await?;
    let target = match pick_live_instance(&instances) {
        Some(instance) => probe_target_from_instance(region, instance),
        None => fallback_probe_target(region),
    };
    cache.insert(region, target.clone());
    Ok(target)
}

async fn resolve_probe_target(session: &Session, region: &str) -> Result<ProbeTarget, CallError> {
    resolve_probe_target_with(session.identity_center_probe_cache(), region, || {
        sso_instances_all_regions(session, region)
    })
    .await
}

/// Probes one IAM Identity Center or Identity Store permission against an explicit [`ProbeTarget`],
/// targeting `target.region` (the instance's `PrimaryRegion`).
pub(super) async fn probe_for_target(
    session: &Session,
    probe: IdentityCenterProbe,
    target: &ProbeTarget,
) -> Result<(), CallError> {
    if !sigv4::is_valid_aws_region(&target.region) {
        return Err(CallError::Unavailable);
    }
    let (service, action) = probe_service_action(probe);
    let payload = probe_payload(probe, target, session.account());
    let answer = match service {
        Service::SsoAdmin => post_sso_admin(session, &target.region, action, &payload).await,
        Service::IdentityStore => {
            post_identity_store(session, &target.region, action, &payload).await
        }
    };
    if probe == IdentityCenterProbe::ListInstances {
        classify_list_instances_probe(answer)
    } else {
        classify_parameterized_probe(answer)
    }
}

/// Probes one IAM Identity Center or Identity Store permission with a harmless, bounded read.
pub(super) async fn probe(
    session: &Session,
    probe: IdentityCenterProbe,
    region: &str,
) -> Result<(), CallError> {
    if !sigv4::is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    if probe == IdentityCenterProbe::ListInstances {
        let target = fallback_probe_target(region);
        return probe_for_target(session, probe, &target).await;
    }
    let target = resolve_probe_target(session, region).await?;
    probe_for_target(session, probe, &target).await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AMZ_JSON_1_1, SSO_ADMIN_SERVICE, sso_admin_target};
    use crate::aws_connector::source::CallError;

    #[tokio::test]
    async fn sigv4_http_errors_keep_credentials_tokens_and_external_id_out_of_errors_and_exports() {
        use std::sync::{Arc, Mutex};

        use axum::{
            Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::post,
        };
        use chrono::TimeZone as _;
        use tokio::net::TcpListener;

        use super::super::sigv4::{JsonPost, SigningCredentials, http_client, post_json};
        use crate::{
            aws_connector::{
                collect::{self, identity_center as collect_idc},
                identity_center_settings::IdentityCenterSettings,
                rules,
            },
            connector_contract::portable,
            hr_roster,
        };

        const ACCESS_KEY: &str = "ASIATESTSYNTHETICKEY1";
        const SECRET_KEY: &str = "SYNTHETIC-SECRET-ACCESS-KEY-DO-NOT-LEAK";
        const SESSION_TOKEN: &str = "IQoJb3JpZ2luX2VjECSYNTHETICTOKEN";
        const EXTERNAL_ID: &str = "SYNTHETIC-EXTERNAL-ID-9999";

        #[derive(Clone, Default)]
        struct Capture {
            headers: Arc<Mutex<Vec<(String, String)>>>,
        }

        async fn echo_error(
            State(capture): State<Capture>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            let mut recorded = capture.headers.lock().unwrap();
            for name in ["authorization", "x-amz-security-token", "x-amz-target"] {
                if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
                    recorded.push((name.to_owned(), val.to_owned()));
                }
            }
            let body = json!({
                "__type": "com.amazonaws.sso#AccessDeniedException",
                "message": format!(
                    "User with {ACCESS_KEY} / {SECRET_KEY} / {SESSION_TOKEN} / {EXTERNAL_ID} is not authorized"
                ),
            })
            .to_string();
            (
                StatusCode::FORBIDDEN,
                [(
                    "x-amzn-errortype",
                    format!("AccessDeniedException:http://leaked/{SECRET_KEY}/{EXTERNAL_ID}"),
                )],
                body,
            )
        }

        async fn echo_500() -> impl IntoResponse {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("internal failure {ACCESS_KEY} {SECRET_KEY} {SESSION_TOKEN} {EXTERNAL_ID}"),
            )
        }

        let capture = Capture::default();
        let app = Router::new()
            .route("/denied", post(echo_error))
            .route("/server-error", post(echo_500))
            .with_state(capture.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = http_client().unwrap();
        let creds = SigningCredentials {
            access_key_id: ACCESS_KEY.to_owned(),
            secret_access_key: SECRET_KEY.to_owned(),
            session_token: Some(SESSION_TOKEN.to_owned()),
        };
        let target = sso_admin_target("ListInstances");

        let denied_url = url::Url::parse(&format!("http://{addr}/denied")).unwrap();
        let denied_err = post_json(
            &client,
            &JsonPost {
                url: &denied_url,
                region: "us-east-1",
                service: SSO_ADMIN_SERVICE,
                content_type: AMZ_JSON_1_1,
                amz_target: Some(&target),
            },
            &json!({ "MaxResults": 100 }),
            &creds,
        )
        .await
        .expect_err("HTTP 403 must return AwsHttpError");

        // Prove the live SigV4 request actually carried synthetic credentials on the wire.
        let seen = capture.headers.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|(k, v)| k == "authorization" && v.contains(ACCESS_KEY)),
            "request must be signed with synthetic access key: {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|(k, v)| k == "x-amz-security-token" && v == SESSION_TOKEN),
            "request must carry synthetic session token: {seen:?}"
        );
        assert_eq!(denied_err.status, 403);
        assert_eq!(denied_err.code.as_deref(), Some("AccessDeniedException"));
        assert_eq!(denied_err.classify(), CallError::Denied);

        let err_500_url = url::Url::parse(&format!("http://{addr}/server-error")).unwrap();
        let err_500 = post_json(
            &client,
            &JsonPost {
                url: &err_500_url,
                region: "us-east-1",
                service: SSO_ADMIN_SERVICE,
                content_type: AMZ_JSON_1_1,
                amz_target: Some(&target),
            },
            &json!({ "MaxResults": 100 }),
            &creds,
        )
        .await
        .expect_err("HTTP 500 must return AwsHttpError");
        assert_eq!(err_500.classify(), CallError::Unavailable);
        server.abort();

        let standalone = super::AwsHttpError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: Some(super::NOT_IN_USE.to_owned()),
        };
        use super::OrganizationStatus;
        const MEMBER: &str = "111122223333";
        const MANAGEMENT: &str = "444455556666";
        const ORGANIZATION: &str = "o-exampleorg1";
        // Both accounts of one organization read the same ID; without one, nothing is shared.
        for (id, named) in [(ORGANIZATION, true), ("exampleorg", false)] {
            let answer = serde_json::json!({
                "Organization": {"Id": id, "MasterAccountId": MANAGEMENT}
            });
            for (account, status) in [
                (MEMBER, OrganizationStatus::Member),
                (MANAGEMENT, OrganizationStatus::Management),
            ] {
                assert_eq!(
                    super::classify_organization(account, Ok(answer.clone())),
                    Ok(super::AccountOrganization {
                        status,
                        organization: named.then(|| super::Organization {
                            id: ORGANIZATION.to_owned(),
                            management_account: MANAGEMENT.to_owned(),
                        }),
                    })
                );
            }
        }
        assert!(super::classify_organization(MEMBER, Ok(serde_json::json!({}))).is_err());
        super::super::organizations::check_accounts_page();
        assert_eq!(
            super::classify_organization(MEMBER, Err(standalone)).map(|answer| answer.status),
            Ok(OrganizationStatus::Standalone)
        );
        assert!(super::classify_organization(MEMBER, Err(denied_err.clone())).is_err());
        assert!(super::classify_organization(MEMBER, Err(err_500.clone())).is_err());
        crate::aws_connector::tests::check_identity_center_absence(super::parse_instances_page)
            .await;

        // Feed the classified live errors into all 3 Identity Center evaluators + portable export.
        let now = chrono::Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let reads = collect_idc::IdentityCenterReads {
            absence: None,
            organization: None,
            regions: vec![
                collect_idc::RegionRead {
                    region: "eu-west-1".to_owned(),
                    instances_list: Err(denied_err.classify()),
                    replicated_instances: Vec::new(),
                    non_active_instances: Vec::new(),
                    primary_region_unselected: Vec::new(),
                },
                collect_idc::RegionRead {
                    region: "us-east-1".to_owned(),
                    instances_list: Err(err_500.classify()),
                    replicated_instances: Vec::new(),
                    non_active_instances: Vec::new(),
                    primary_region_unselected: Vec::new(),
                },
            ],
        };
        let settings = IdentityCenterSettings::defaults();
        let evals = [
            (
                rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
                collect_idc::privileged_access_approved(&reads, &settings.privileged_access),
            ),
            (
                rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
                collect_idc::leavers_deactivated(
                    &reads,
                    &hr_roster::Latest::None,
                    &settings.leavers,
                    now,
                ),
            ),
            (
                rules::IDENTITY_CENTER_SESSION_DURATION,
                collect_idc::session_duration(&reads, &settings.session_duration),
            ),
        ];
        let mut surfaces = vec![format!("{denied_err:?}"), format!("{err_500:?}")];
        for (rule, eval) in evals {
            let check = collect::recorded(
                "northwind",
                "111122223333",
                &["eu-west-1".to_owned(), "us-east-1".to_owned()],
                rule,
                eval,
                now,
                now,
            );
            let bundle = portable::export("northwind", &check).unwrap();
            surfaces.push(serde_json::to_string(&bundle).unwrap());
        }
        for (surface_index, surface) in surfaces.iter().enumerate() {
            for (name, secret) in [
                ("access key", ACCESS_KEY),
                ("secret key", SECRET_KEY),
                ("session token", SESSION_TOKEN),
                ("external ID", EXTERNAL_ID),
            ] {
                // The message names the secret and the surface, never their text: a failure
                // must not print the secret it caught.
                assert!(
                    !surface.contains(secret),
                    "the {name} leaked into error or exported bundle number {surface_index}"
                );
            }
        }
    }
}
