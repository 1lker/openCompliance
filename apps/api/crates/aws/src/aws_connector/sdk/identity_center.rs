//! Live AWS SigV4 JSON 1.1 reads and permission probes for AWS IAM Identity Center (`sso-admin`)
//! and AWS Identity Store (`identitystore`).
//!
//! Endpoint, target, and schema contracts follow the official AWS API References:
//! - `sso-admin`: <https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_Operations.html>
//! - `identitystore`: <https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_Operations.html>

use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Session,
    sigv4::{self, AwsHttpError, JsonPost},
};
use crate::aws_connector::source::{
    CallError, IdentityCenterAssignment, IdentityCenterCustomerManagedPolicyRef,
    IdentityCenterGroup, IdentityCenterGroupMembership, IdentityCenterInstance,
    IdentityCenterInstanceStatus, IdentityCenterManagedPolicy, IdentityCenterPermissionSet,
    IdentityCenterPrincipalType, IdentityCenterUser, IdentityCenterUserStatus, Page,
};

/// AWS JSON 1.1 content type required by both `sso-admin` and `identitystore`.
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

/// Harmless read probe for each of the 11 AWS IAM Identity Center and Identity Store actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityCenterProbe {
    ListInstances,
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
    pub(super) instance_arn: String,
    pub(super) permission_set_arn: String,
    pub(super) identity_store_id: String,
}

fn is_valid_aws_region(region: &str) -> bool {
    let bytes = region.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && region.contains('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// AWS partition identifier for a Region, matching every partition in `sigv4::dns_suffix`.
fn aws_partition(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("eu-isoe-") {
        "aws-iso-e"
    } else if region.starts_with("us-isof-") {
        "aws-iso-f"
    } else {
        "aws"
    }
}

fn sso_admin_url(region: &str) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://sso.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn identity_store_url(region: &str) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) {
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
        instance_arn: probe_instance_arn(region),
        permission_set_arn: probe_permission_set_arn(region),
        identity_store_id: PROBE_IDENTITY_STORE_ID.to_owned(),
    }
}

fn probe_target_from_instance(region: &str, instance: &IdentityCenterInstance) -> ProbeTarget {
    ProbeTarget {
        instance_arn: instance.arn.clone(),
        permission_set_arn: probe_permission_set_arn_for_instance(region, &instance.arn),
        identity_store_id: instance.identity_store_id.clone(),
    }
}

fn pick_live_instance(instances: &[IdentityCenterInstance]) -> Option<&IdentityCenterInstance> {
    instances
        .iter()
        .find(|instance| instance.status == IdentityCenterInstanceStatus::Active)
}

fn resolve_probe_target_payload() -> Value {
    json!({ "MaxResults": SSO_ADMIN_PAGE })
}

fn probe_service_action(probe: IdentityCenterProbe) -> (Service, &'static str) {
    match probe {
        IdentityCenterProbe::ListInstances => (Service::SsoAdmin, "ListInstances"),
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
        IdentityCenterProbe::ListInstances => {
            json!({ "MaxResults": IDENTITY_CENTER_PROBE_PAGE })
        }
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

fn parse_instances_page(body: &Value) -> Result<Page<IdentityCenterInstance>, CallError> {
    let obj = require_object(body)?;
    let list = optional_array(obj, "Instances")?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let entry = require_object(entry)?;
        let arn = require_non_empty_string(entry, "InstanceArn")?;
        let identity_store_id = require_non_empty_string(entry, "IdentityStoreId")?;
        let name = optional_string(entry, "Name")?;
        let raw_status = require_non_empty_string(entry, "Status")?;
        let status = match raw_status.as_str() {
            "ACTIVE" => IdentityCenterInstanceStatus::Active,
            "CREATE_IN_PROGRESS" => IdentityCenterInstanceStatus::CreateInProgress,
            "CREATE_FAILED" => IdentityCenterInstanceStatus::CreateFailed,
            "DELETE_IN_PROGRESS" => IdentityCenterInstanceStatus::DeleteInProgress,
            _ => IdentityCenterInstanceStatus::Other(raw_status),
        };
        items.push(IdentityCenterInstance {
            arn,
            identity_store_id,
            name,
            status,
        });
    }
    Ok(Page {
        items,
        next: parse_next_token(obj)?,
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

async fn resolve_probe_target(session: &Session, region: &str) -> ProbeTarget {
    if let Some(cached) = session.cached_identity_center_probe_target(region) {
        return cached;
    }
    let payload = resolve_probe_target_payload();
    let live = post_sso_admin(session, region, "ListInstances", &payload)
        .await
        .ok()
        .and_then(|body| parse_instances_page(&body).ok());
    let target = match live
        .as_ref()
        .and_then(|page| pick_live_instance(&page.items))
    {
        Some(instance) => probe_target_from_instance(region, instance),
        None => fallback_probe_target(region),
    };
    session.cache_identity_center_probe_target(region, target.clone());
    target
}

/// Probes one IAM Identity Center or Identity Store permission with a harmless, bounded read.
pub(super) async fn probe(
    session: &Session,
    probe: IdentityCenterProbe,
    region: &str,
) -> Result<(), CallError> {
    if !is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    let (service, action) = probe_service_action(probe);
    if probe == IdentityCenterProbe::ListInstances {
        let payload = json!({ "MaxResults": IDENTITY_CENTER_PROBE_PAGE });
        let answer = post_sso_admin(session, region, action, &payload).await;
        return classify_list_instances_probe(answer);
    }
    let target = resolve_probe_target(session, region).await;
    let payload = probe_payload(probe, &target, session.account());
    let answer = match service {
        Service::SsoAdmin => post_sso_admin(session, region, action, &payload).await,
        Service::IdentityStore => post_identity_store(session, region, action, &payload).await,
    };
    classify_parameterized_probe(answer)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        AMZ_JSON_1_1, AwsHttpError, IDENTITY_CENTER_PROBE_PAGE, IDENTITY_STORE_PAGE,
        IDENTITY_STORE_SERVICE, IdentityCenterProbe, PROBE_GROUP_ID, PROBE_IDENTITY_STORE_ID,
        SSO_ADMIN_PAGE, SSO_ADMIN_SERVICE, Service, aws_partition, classify_list_instances_probe,
        classify_parameterized_probe, fallback_probe_target, identity_store_target,
        identity_store_url, parse_account_assignments_page,
        parse_customer_managed_policy_refs_page, parse_group_memberships_page, parse_groups_page,
        parse_inline_policy, parse_instances_page, parse_managed_policies_page,
        parse_permission_set, parse_permission_sets_page, parse_provisioned_accounts_page,
        parse_users_page, pick_live_instance, probe_instance_arn, probe_payload,
        probe_permission_set_arn, probe_permission_set_arn_for_instance, probe_service_action,
        probe_target_from_instance, resolve_probe_target_payload, sso_admin_target, sso_admin_url,
    };
    use crate::aws_connector::source::{
        CallError, IdentityCenterAssignment, IdentityCenterCustomerManagedPolicyRef,
        IdentityCenterGroup, IdentityCenterGroupMembership, IdentityCenterInstance,
        IdentityCenterInstanceStatus, IdentityCenterManagedPolicy, IdentityCenterPermissionSet,
        IdentityCenterPrincipalType, IdentityCenterUser, IdentityCenterUserStatus, Page,
    };

    #[test]
    fn endpoints_partitions_and_targets_cover_all_seven_aws_partitions() {
        assert_eq!(AMZ_JSON_1_1, "application/x-amz-json-1.1");
        assert_eq!(SSO_ADMIN_SERVICE, "sso");
        assert_eq!(IDENTITY_STORE_SERVICE, "identitystore");
        assert_eq!(SSO_ADMIN_PAGE, 100);
        assert_eq!(IDENTITY_STORE_PAGE, 100);
        assert_eq!(IDENTITY_CENTER_PROBE_PAGE, 1);

        let partitions = [
            (
                "us-east-1",
                "aws",
                "https://sso.us-east-1.amazonaws.com/",
                "https://identitystore.us-east-1.amazonaws.com/",
            ),
            (
                "us-gov-west-1",
                "aws-us-gov",
                "https://sso.us-gov-west-1.amazonaws.com/",
                "https://identitystore.us-gov-west-1.amazonaws.com/",
            ),
            (
                "cn-north-1",
                "aws-cn",
                "https://sso.cn-north-1.amazonaws.com.cn/",
                "https://identitystore.cn-north-1.amazonaws.com.cn/",
            ),
            (
                "us-iso-east-1",
                "aws-iso",
                "https://sso.us-iso-east-1.c2s.ic.gov/",
                "https://identitystore.us-iso-east-1.c2s.ic.gov/",
            ),
            (
                "us-isob-east-1",
                "aws-iso-b",
                "https://sso.us-isob-east-1.sc2s.sgov.gov/",
                "https://identitystore.us-isob-east-1.sc2s.sgov.gov/",
            ),
            (
                "eu-isoe-west-1",
                "aws-iso-e",
                "https://sso.eu-isoe-west-1.cloud.adc-e.uk/",
                "https://identitystore.eu-isoe-west-1.cloud.adc-e.uk/",
            ),
            (
                "us-isof-south-1",
                "aws-iso-f",
                "https://sso.us-isof-south-1.csp.hci.ic.gov/",
                "https://identitystore.us-isof-south-1.csp.hci.ic.gov/",
            ),
        ];

        for (region, partition, sso_url, idstore_url) in partitions {
            assert_eq!(aws_partition(region), partition, "{region}");
            assert_eq!(sso_admin_url(region).unwrap().as_str(), sso_url, "{region}");
            assert_eq!(
                identity_store_url(region).unwrap().as_str(),
                idstore_url,
                "{region}"
            );
            assert_eq!(
                probe_instance_arn(region),
                format!("arn:{partition}:sso:::instance/ssoins-0000000000000000")
            );
            assert_eq!(
                probe_permission_set_arn(region),
                format!(
                    "arn:{partition}:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000"
                )
            );
        }

        for invalid in [
            "",
            "US-EAST-1",
            "singlelabel",
            "evil.example.test#",
            "us-east-1@evil.test",
            "us-east-1/extra",
            "-us-east-1",
            "us-east-1-",
        ] {
            assert_eq!(
                sso_admin_url(invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
            assert_eq!(
                identity_store_url(invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        let actions = [
            (
                "sso:ListInstances",
                IdentityCenterProbe::ListInstances,
                Service::SsoAdmin,
                "SWBExternalService.ListInstances",
            ),
            (
                "sso:ListPermissionSets",
                IdentityCenterProbe::ListPermissionSets,
                Service::SsoAdmin,
                "SWBExternalService.ListPermissionSets",
            ),
            (
                "sso:DescribePermissionSet",
                IdentityCenterProbe::DescribePermissionSet,
                Service::SsoAdmin,
                "SWBExternalService.DescribePermissionSet",
            ),
            (
                "sso:ListManagedPoliciesInPermissionSet",
                IdentityCenterProbe::ListManagedPoliciesInPermissionSet,
                Service::SsoAdmin,
                "SWBExternalService.ListManagedPoliciesInPermissionSet",
            ),
            (
                "sso:GetInlinePolicyForPermissionSet",
                IdentityCenterProbe::GetInlinePolicyForPermissionSet,
                Service::SsoAdmin,
                "SWBExternalService.GetInlinePolicyForPermissionSet",
            ),
            (
                "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
                IdentityCenterProbe::ListCustomerManagedPolicyReferencesInPermissionSet,
                Service::SsoAdmin,
                "SWBExternalService.ListCustomerManagedPolicyReferencesInPermissionSet",
            ),
            (
                "sso:ListAccountsForProvisionedPermissionSet",
                IdentityCenterProbe::ListAccountsForProvisionedPermissionSet,
                Service::SsoAdmin,
                "SWBExternalService.ListAccountsForProvisionedPermissionSet",
            ),
            (
                "sso:ListAccountAssignments",
                IdentityCenterProbe::ListAccountAssignments,
                Service::SsoAdmin,
                "SWBExternalService.ListAccountAssignments",
            ),
            (
                "identitystore:ListUsers",
                IdentityCenterProbe::ListUsers,
                Service::IdentityStore,
                "AWSIdentityStore.ListUsers",
            ),
            (
                "identitystore:ListGroups",
                IdentityCenterProbe::ListGroups,
                Service::IdentityStore,
                "AWSIdentityStore.ListGroups",
            ),
            (
                "identitystore:ListGroupMemberships",
                IdentityCenterProbe::ListGroupMemberships,
                Service::IdentityStore,
                "AWSIdentityStore.ListGroupMemberships",
            ),
        ];

        for (iam_action, expected_probe, expected_service, expected_target) in actions {
            let probe = IdentityCenterProbe::of(iam_action).unwrap();
            assert_eq!(probe, expected_probe, "{iam_action}");
            let (service, op) = probe_service_action(probe);
            assert_eq!(service, expected_service, "{iam_action}");
            let target = match service {
                Service::SsoAdmin => sso_admin_target(op),
                Service::IdentityStore => identity_store_target(op),
            };
            assert_eq!(target, expected_target, "{iam_action}");
        }

        for unknown in [
            "sso:CreatePermissionSet",
            "sso:DeleteAccountAssignment",
            "identitystore:CreateUser",
            "iam:ListUsers",
        ] {
            assert_eq!(IdentityCenterProbe::of(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn probe_targets_prefer_active_live_instance_and_build_bounded_payloads() {
        let creating = IdentityCenterInstance {
            arn: "arn:aws:sso:::instance/ssoins-1111111111111111".to_owned(),
            identity_store_id: "d-1111111111".to_owned(),
            name: Some("Pending".to_owned()),
            status: IdentityCenterInstanceStatus::CreateInProgress,
        };
        let failed = IdentityCenterInstance {
            arn: "arn:aws:sso:::instance/ssoins-2222222222222222".to_owned(),
            identity_store_id: "d-2222222222".to_owned(),
            name: Some("Failed".to_owned()),
            status: IdentityCenterInstanceStatus::CreateFailed,
        };
        let deleting = IdentityCenterInstance {
            arn: "arn:aws:sso:::instance/ssoins-3333333333333333".to_owned(),
            identity_store_id: "d-3333333333".to_owned(),
            name: Some("Deleting".to_owned()),
            status: IdentityCenterInstanceStatus::DeleteInProgress,
        };
        let active = IdentityCenterInstance {
            arn: "arn:aws:sso:::instance/ssoins-1234567890abcdef".to_owned(),
            identity_store_id: "d-1234567890".to_owned(),
            name: Some("Primary".to_owned()),
            status: IdentityCenterInstanceStatus::Active,
        };

        assert_eq!(pick_live_instance(&[]), None);
        assert_eq!(pick_live_instance(std::slice::from_ref(&creating)), None);
        assert_eq!(pick_live_instance(std::slice::from_ref(&failed)), None);
        assert_eq!(pick_live_instance(std::slice::from_ref(&deleting)), None);
        assert_eq!(
            pick_live_instance(&[failed, deleting]),
            None,
            "non-active instances must fall back to synthetic placeholders"
        );
        assert_eq!(
            pick_live_instance(&[creating, active.clone()]),
            Some(&active)
        );
        assert_eq!(
            resolve_probe_target_payload(),
            json!({ "MaxResults": SSO_ADMIN_PAGE }),
            "target resolution lists up to SSO_ADMIN_PAGE so non-active items cannot mask an active instance"
        );

        let live_target = probe_target_from_instance("us-east-1", &active);
        assert_eq!(
            live_target.instance_arn,
            "arn:aws:sso:::instance/ssoins-1234567890abcdef"
        );
        assert_eq!(
            live_target.permission_set_arn,
            "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-0000000000000000"
        );
        assert_eq!(live_target.identity_store_id, "d-1234567890");

        // Non-standard or non-`arn:` prefixes safely fall back to the partition-aware placeholder.
        for malformed in [
            "unexpected-arn",
            "bad:sso:::instance/ssoins-1234567890abcdef",
            "arn::sso:::instance/ssoins-1234567890abcdef",
            "arn:aws:extra:sso:::instance/ssoins-1234567890abcdef",
            "arn:aws-us-gov:sso:::instance/",
            "arn:aws-us-gov:sso:::instance/a/b",
        ] {
            assert_eq!(
                probe_permission_set_arn_for_instance("us-gov-west-1", malformed),
                "arn:aws-us-gov:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000",
                "{malformed}"
            );
        }

        let fallback = fallback_probe_target("eu-isoe-west-1");
        assert_eq!(
            fallback.instance_arn,
            "arn:aws-iso-e:sso:::instance/ssoins-0000000000000000"
        );
        assert_eq!(
            fallback.permission_set_arn,
            "arn:aws-iso-e:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000"
        );
        assert_eq!(fallback.identity_store_id, PROBE_IDENTITY_STORE_ID);

        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListInstances,
                &live_target,
                "111122223333"
            ),
            json!({ "MaxResults": 1 })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListPermissionSets,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::DescribePermissionSet,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "PermissionSetArn": live_target.permission_set_arn,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListManagedPoliciesInPermissionSet,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "PermissionSetArn": live_target.permission_set_arn,
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::GetInlinePolicyForPermissionSet,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "PermissionSetArn": live_target.permission_set_arn,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListCustomerManagedPolicyReferencesInPermissionSet,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "PermissionSetArn": live_target.permission_set_arn,
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListAccountsForProvisionedPermissionSet,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "PermissionSetArn": live_target.permission_set_arn,
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListAccountAssignments,
                &live_target,
                "111122223333"
            ),
            json!({
                "InstanceArn": live_target.instance_arn,
                "AccountId": "111122223333",
                "PermissionSetArn": live_target.permission_set_arn,
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(IdentityCenterProbe::ListUsers, &live_target, "111122223333"),
            json!({
                "IdentityStoreId": "d-1234567890",
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListGroups,
                &live_target,
                "111122223333"
            ),
            json!({
                "IdentityStoreId": "d-1234567890",
                "MaxResults": 1,
            })
        );
        assert_eq!(
            probe_payload(
                IdentityCenterProbe::ListGroupMemberships,
                &live_target,
                "111122223333"
            ),
            json!({
                "IdentityStoreId": "d-1234567890",
                "GroupId": PROBE_GROUP_ID,
                "MaxResults": 1,
            })
        );
    }

    #[test]
    fn probe_classification_grants_only_on_200_or_parameterized_resource_not_found() {
        assert_eq!(classify_list_instances_probe(Ok(json!({}))), Ok(()));
        assert_eq!(classify_parameterized_probe(Ok(json!({}))), Ok(()));

        for status in [400, 404] {
            let not_found = AwsHttpError {
                status,
                code: Some("ResourceNotFoundException".to_owned()),
            };
            assert_eq!(
                classify_list_instances_probe(Err(not_found.clone())),
                Err(CallError::Unavailable),
                "ListInstances must never grant on ResourceNotFoundException ({status})"
            );
            assert_eq!(
                classify_parameterized_probe(Err(not_found)),
                Ok(()),
                "parameterized probe grants on 4xx ResourceNotFoundException ({status})"
            );
        }

        // HTTP 5xx must never grant even if a misbehaving proxy echoed ResourceNotFoundException.
        assert_eq!(
            classify_parameterized_probe(Err(AwsHttpError {
                status: 500,
                code: Some("ResourceNotFoundException".to_owned()),
            })),
            Err(CallError::Unavailable)
        );

        for (status, code, expected) in [
            (400, Some("ValidationException"), CallError::Unavailable),
            (403, Some("AccessDeniedException"), CallError::Denied),
            (403, Some("AccessDenied"), CallError::Denied),
            (403, Some("UnrecognizedClientException"), CallError::Denied),
            (403, Some("ExpiredTokenException"), CallError::Unavailable),
            (403, Some("ExpiredToken"), CallError::Unavailable),
            (
                403,
                Some("InvalidSignatureException"),
                CallError::Unavailable,
            ),
            (400, Some("ThrottlingException"), CallError::Throttled),
            (429, Some("ThrottlingException"), CallError::Throttled),
            (429, None, CallError::Throttled),
            (500, Some("InternalServerException"), CallError::Unavailable),
            (500, None, CallError::Unavailable),
            (400, Some("UnknownFutureError"), CallError::Unavailable),
            (400, None, CallError::Unavailable),
        ] {
            let err = AwsHttpError {
                status,
                code: code.map(str::to_owned),
            };
            assert_eq!(
                classify_list_instances_probe(Err(err.clone())),
                Err(expected),
                "ListInstances ({status}, {code:?})"
            );
            assert_eq!(
                classify_parameterized_probe(Err(err)),
                Err(expected),
                "parameterized ({status}, {code:?})"
            );
        }
    }

    #[test]
    fn parse_instances_page_decodes_all_statuses_and_fails_closed() {
        let page = parse_instances_page(&json!({
            "Instances": [
                {
                    "InstanceArn": "arn:aws:sso:::instance/ssoins-1000000000000001",
                    "IdentityStoreId": "d-1000000001",
                    "Name": "OrgInstance",
                    "Status": "ACTIVE"
                },
                {
                    "InstanceArn": "arn:aws:sso:::instance/ssoins-1000000000000002",
                    "IdentityStoreId": "d-1000000002",
                    "Status": "CREATE_IN_PROGRESS"
                },
                {
                    "InstanceArn": "arn:aws:sso:::instance/ssoins-1000000000000003",
                    "IdentityStoreId": "d-1000000003",
                    "Status": "CREATE_FAILED"
                },
                {
                    "InstanceArn": "arn:aws:sso:::instance/ssoins-1000000000000004",
                    "IdentityStoreId": "d-1000000004",
                    "Status": "DELETE_IN_PROGRESS"
                },
                {
                    "InstanceArn": "arn:aws:sso:::instance/ssoins-1000000000000005",
                    "IdentityStoreId": "d-1000000005",
                    "Status": "SUSPENDED"
                }
            ],
            "NextToken": "inst-page-2"
        }))
        .unwrap();

        assert_eq!(
            page,
            Page {
                items: vec![
                    IdentityCenterInstance {
                        arn: "arn:aws:sso:::instance/ssoins-1000000000000001".to_owned(),
                        identity_store_id: "d-1000000001".to_owned(),
                        name: Some("OrgInstance".to_owned()),
                        status: IdentityCenterInstanceStatus::Active,
                    },
                    IdentityCenterInstance {
                        arn: "arn:aws:sso:::instance/ssoins-1000000000000002".to_owned(),
                        identity_store_id: "d-1000000002".to_owned(),
                        name: None,
                        status: IdentityCenterInstanceStatus::CreateInProgress,
                    },
                    IdentityCenterInstance {
                        arn: "arn:aws:sso:::instance/ssoins-1000000000000003".to_owned(),
                        identity_store_id: "d-1000000003".to_owned(),
                        name: None,
                        status: IdentityCenterInstanceStatus::CreateFailed,
                    },
                    IdentityCenterInstance {
                        arn: "arn:aws:sso:::instance/ssoins-1000000000000004".to_owned(),
                        identity_store_id: "d-1000000004".to_owned(),
                        name: None,
                        status: IdentityCenterInstanceStatus::DeleteInProgress,
                    },
                    IdentityCenterInstance {
                        arn: "arn:aws:sso:::instance/ssoins-1000000000000005".to_owned(),
                        identity_store_id: "d-1000000005".to_owned(),
                        name: None,
                        status: IdentityCenterInstanceStatus::Other("SUSPENDED".to_owned()),
                    },
                ],
                next: Some("inst-page-2".to_owned()),
            }
        );

        assert_eq!(
            parse_instances_page(&json!({ "Instances": [], "NextToken": "   " })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        assert_eq!(
            parse_instances_page(&json!({})),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );

        for invalid in [
            json!([]),
            json!("not-an-object"),
            json!({ "Instances": "bad" }),
            json!({ "Instances": [], "NextToken": 42 }),
            json!({ "Instances": ["not-an-object"] }),
            json!({ "Instances": [{ "IdentityStoreId": "d-1000000001", "Status": "ACTIVE" }] }),
            json!({ "Instances": [{ "InstanceArn": "", "IdentityStoreId": "d-1000000001", "Status": "ACTIVE" }] }),
            json!({ "Instances": [{ "InstanceArn": "arn:aws:sso:::instance/ssoins-1", "Status": "ACTIVE" }] }),
            json!({ "Instances": [{ "InstanceArn": "arn:aws:sso:::instance/ssoins-1", "IdentityStoreId": "d-1000000001" }] }),
            json!({ "Instances": [{ "InstanceArn": "arn:aws:sso:::instance/ssoins-1", "IdentityStoreId": "d-1000000001", "Status": "   " }] }),
            json!({ "Instances": [{ "InstanceArn": "arn:aws:sso:::instance/ssoins-1", "IdentityStoreId": "d-1000000001", "Status": "ACTIVE", "Name": 123 }] }),
        ] {
            assert_eq!(
                parse_instances_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }
    }

    #[test]
    fn parse_permission_sets_and_describe_permission_set_fail_closed() {
        let ps_arn = "arn:aws:sso:::permissionSet/ssoins-1000000000000001/ps-0000000000000001";
        assert_eq!(
            parse_permission_sets_page(&json!({
                "PermissionSets": [ps_arn],
                "NextToken": "ps-page-2"
            })),
            Ok(Page {
                items: vec![ps_arn.to_owned()],
                next: Some("ps-page-2".to_owned()),
            })
        );
        assert_eq!(
            parse_permission_sets_page(&json!({ "PermissionSets": [], "NextToken": "" })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        assert_eq!(
            parse_permission_sets_page(&json!({})),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!(null),
            json!({ "PermissionSets": "not-an-array" }),
            json!({ "PermissionSets": [""] }),
            json!({ "PermissionSets": [123] }),
            json!({ "PermissionSets": [], "NextToken": true }),
        ] {
            assert_eq!(
                parse_permission_sets_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        assert_eq!(
            parse_permission_set(&json!({
                "PermissionSet": {
                    "PermissionSetArn": ps_arn,
                    "Name": "AdministratorAccess",
                    "SessionDuration": "PT4H"
                }
            })),
            Ok(IdentityCenterPermissionSet {
                arn: ps_arn.to_owned(),
                name: Some("AdministratorAccess".to_owned()),
                session_duration: Some("PT4H".to_owned()),
            })
        );
        assert_eq!(
            parse_permission_set(&json!({
                "PermissionSet": {
                    "PermissionSetArn": ps_arn,
                    "SessionDuration": ""
                }
            })),
            Ok(IdentityCenterPermissionSet {
                arn: ps_arn.to_owned(),
                name: None,
                session_duration: None,
            })
        );
        for invalid in [
            json!({}),
            json!({ "PermissionSet": null }),
            json!({ "PermissionSet": "bad" }),
            json!({ "PermissionSet": { "Name": "ReadOnly" } }),
            json!({ "PermissionSet": { "PermissionSetArn": "  " } }),
            json!({ "PermissionSet": { "PermissionSetArn": ps_arn, "Name": 7 } }),
            json!({ "PermissionSet": { "PermissionSetArn": ps_arn, "SessionDuration": 3600 } }),
        ] {
            assert_eq!(
                parse_permission_set(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }
    }

    #[test]
    fn parse_managed_inline_and_customer_managed_policies_fail_closed() {
        assert_eq!(
            parse_managed_policies_page(&json!({
                "AttachedManagedPolicies": [
                    { "Arn": "arn:aws:iam::aws:policy/AdministratorAccess", "Name": "AdministratorAccess" },
                    { "Arn": "arn:aws:iam::aws:policy/ReadOnlyAccess" }
                ],
                "NextToken": "mp-2"
            })),
            Ok(Page {
                items: vec![
                    IdentityCenterManagedPolicy {
                        arn: "arn:aws:iam::aws:policy/AdministratorAccess".to_owned(),
                        name: Some("AdministratorAccess".to_owned()),
                    },
                    IdentityCenterManagedPolicy {
                        arn: "arn:aws:iam::aws:policy/ReadOnlyAccess".to_owned(),
                        name: None,
                    },
                ],
                next: Some("mp-2".to_owned()),
            })
        );
        assert_eq!(
            parse_managed_policies_page(&json!({
                "AttachedManagedPolicies": [],
                "NextToken": " "
            })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!([]),
            json!({ "AttachedManagedPolicies": {} }),
            json!({ "AttachedManagedPolicies": [{ "Name": "NoArn" }] }),
            json!({ "AttachedManagedPolicies": [{ "Arn": "" }] }),
            json!({ "AttachedManagedPolicies": [{ "Arn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "Name": false }] }),
            json!({ "AttachedManagedPolicies": [], "NextToken": 9 }),
        ] {
            assert_eq!(
                parse_managed_policies_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        assert_eq!(parse_inline_policy(&json!({})), Ok(None));
        assert_eq!(
            parse_inline_policy(&json!({ "InlinePolicy": "" })),
            Ok(None)
        );
        assert_eq!(
            parse_inline_policy(&json!({ "InlinePolicy": "   " })),
            Ok(None)
        );
        assert_eq!(
            parse_inline_policy(&json!({ "InlinePolicy": null })),
            Ok(None)
        );
        let doc = r#"{"Version":"2012-10-17","Statement":[]}"#;
        assert_eq!(
            parse_inline_policy(&json!({ "InlinePolicy": doc })),
            Ok(Some(doc.to_owned()))
        );
        for invalid in [
            json!("str"),
            json!({ "InlinePolicy": 123 }),
            json!({ "InlinePolicy": {} }),
        ] {
            assert_eq!(
                parse_inline_policy(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        assert_eq!(
            parse_customer_managed_policy_refs_page(&json!({
                "CustomerManagedPolicyReferences": [
                    { "Name": "PlatformAdmin", "Path": "/security/" },
                    { "Name": "DefaultPathPolicy" },
                    { "Name": "EmptyPathPolicy", "Path": "" }
                ],
                "NextToken": "cm-2"
            })),
            Ok(Page {
                items: vec![
                    IdentityCenterCustomerManagedPolicyRef {
                        name: "PlatformAdmin".to_owned(),
                        path: "/security/".to_owned(),
                    },
                    IdentityCenterCustomerManagedPolicyRef {
                        name: "DefaultPathPolicy".to_owned(),
                        path: "/".to_owned(),
                    },
                    IdentityCenterCustomerManagedPolicyRef {
                        name: "EmptyPathPolicy".to_owned(),
                        path: "/".to_owned(),
                    },
                ],
                next: Some("cm-2".to_owned()),
            })
        );
        assert_eq!(
            parse_customer_managed_policy_refs_page(&json!({})),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!({ "CustomerManagedPolicyReferences": "bad" }),
            json!({ "CustomerManagedPolicyReferences": [{ "Path": "/" }] }),
            json!({ "CustomerManagedPolicyReferences": [{ "Name": "   " }] }),
            json!({ "CustomerManagedPolicyReferences": [{ "Name": "Valid", "Path": 99 }] }),
            json!({ "CustomerManagedPolicyReferences": [], "NextToken": [] }),
        ] {
            assert_eq!(
                parse_customer_managed_policy_refs_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }
    }

    #[test]
    fn parse_provisioned_accounts_and_account_assignments_fail_closed() {
        assert_eq!(
            parse_provisioned_accounts_page(&json!({
                "AccountIds": ["111122223333", "444455556666"],
                "NextToken": "acct-2"
            })),
            Ok(Page {
                items: vec!["111122223333".to_owned(), "444455556666".to_owned()],
                next: Some("acct-2".to_owned()),
            })
        );
        assert_eq!(
            parse_provisioned_accounts_page(&json!({ "AccountIds": [], "NextToken": "" })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!(42),
            json!({ "AccountIds": "111122223333" }),
            json!({ "AccountIds": [""] }),
            json!({ "AccountIds": [123] }),
            json!({ "AccountIds": [], "NextToken": {} }),
        ] {
            assert_eq!(
                parse_provisioned_accounts_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        let ps_arn = "arn:aws:sso:::permissionSet/ssoins-1000000000000001/ps-0000000000000001";
        assert_eq!(
            parse_account_assignments_page(&json!({
                "AccountAssignments": [
                    {
                        "AccountId": "111122223333",
                        "PermissionSetArn": ps_arn,
                        "PrincipalId": "user-001",
                        "PrincipalType": "USER"
                    },
                    {
                        "AccountId": "111122223333",
                        "PermissionSetArn": ps_arn,
                        "PrincipalId": "group-001",
                        "PrincipalType": "GROUP"
                    },
                    {
                        "AccountId": "111122223333",
                        "PermissionSetArn": ps_arn,
                        "PrincipalId": "svc-001",
                        "PrincipalType": "SERVICE"
                    }
                ],
                "NextToken": "assign-2"
            })),
            Ok(Page {
                items: vec![
                    IdentityCenterAssignment {
                        account_id: "111122223333".to_owned(),
                        permission_set_arn: ps_arn.to_owned(),
                        principal_id: "user-001".to_owned(),
                        principal_type: IdentityCenterPrincipalType::User,
                    },
                    IdentityCenterAssignment {
                        account_id: "111122223333".to_owned(),
                        permission_set_arn: ps_arn.to_owned(),
                        principal_id: "group-001".to_owned(),
                        principal_type: IdentityCenterPrincipalType::Group,
                    },
                    IdentityCenterAssignment {
                        account_id: "111122223333".to_owned(),
                        permission_set_arn: ps_arn.to_owned(),
                        principal_id: "svc-001".to_owned(),
                        principal_type: IdentityCenterPrincipalType::Unknown("SERVICE".to_owned()),
                    },
                ],
                next: Some("assign-2".to_owned()),
            })
        );
        assert_eq!(
            parse_account_assignments_page(&json!({})),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!({ "AccountAssignments": "bad" }),
            json!({ "AccountAssignments": [{ "PermissionSetArn": ps_arn, "PrincipalId": "u", "PrincipalType": "USER" }] }),
            json!({ "AccountAssignments": [{ "AccountId": "111122223333", "PrincipalId": "u", "PrincipalType": "USER" }] }),
            json!({ "AccountAssignments": [{ "AccountId": "111122223333", "PermissionSetArn": ps_arn, "PrincipalType": "USER" }] }),
            json!({ "AccountAssignments": [{ "AccountId": "111122223333", "PermissionSetArn": ps_arn, "PrincipalId": "u" }] }),
            json!({ "AccountAssignments": [{ "AccountId": "111122223333", "PermissionSetArn": ps_arn, "PrincipalId": "u", "PrincipalType": "" }] }),
            json!({ "AccountAssignments": [], "NextToken": 123 }),
        ] {
            assert_eq!(
                parse_account_assignments_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }
    }

    #[test]
    fn parse_identity_store_users_groups_and_memberships_preserve_unknown_status_and_fail_closed() {
        let users = parse_users_page(&json!({
            "Users": [
                {
                    "UserId": "user-001",
                    "UserName": "alex.chen",
                    "DisplayName": "Alex Chen",
                    "Emails": [
                        { "Value": "alex@example.test", "Primary": true },
                        { "Value": "" },
                        { "Type": "work" }
                    ],
                    "UserStatus": "ENABLED"
                },
                {
                    "UserId": "user-002",
                    "UserName": "Jane Doe",
                    "Emails": [{ "Value": "jane@example.test" }],
                    "UserStatus": "DISABLED"
                },
                {
                    "UserId": "user-003",
                    "Emails": [{ "Value": "missing-status@example.test" }]
                },
                {
                    "UserId": "user-004",
                    "UserStatus": null
                },
                {
                    "UserId": "user-005",
                    "UserStatus": "   "
                },
                {
                    "UserId": "user-006",
                    "UserStatus": "LOCKED"
                }
            ],
            "NextToken": "users-page-2"
        }))
        .unwrap();

        assert_eq!(
            users,
            Page {
                items: vec![
                    IdentityCenterUser {
                        user_id: "user-001".to_owned(),
                        user_name: Some("alex.chen".to_owned()),
                        display_name: Some("Alex Chen".to_owned()),
                        emails: vec!["alex@example.test".to_owned()],
                        status: IdentityCenterUserStatus::Enabled,
                    },
                    IdentityCenterUser {
                        user_id: "user-002".to_owned(),
                        user_name: Some("Jane Doe".to_owned()),
                        display_name: None,
                        emails: vec!["jane@example.test".to_owned()],
                        status: IdentityCenterUserStatus::Disabled,
                    },
                    IdentityCenterUser {
                        user_id: "user-003".to_owned(),
                        user_name: None,
                        display_name: None,
                        emails: vec!["missing-status@example.test".to_owned()],
                        status: IdentityCenterUserStatus::Unknown(None),
                    },
                    IdentityCenterUser {
                        user_id: "user-004".to_owned(),
                        user_name: None,
                        display_name: None,
                        emails: Vec::new(),
                        status: IdentityCenterUserStatus::Unknown(None),
                    },
                    IdentityCenterUser {
                        user_id: "user-005".to_owned(),
                        user_name: None,
                        display_name: None,
                        emails: Vec::new(),
                        status: IdentityCenterUserStatus::Unknown(None),
                    },
                    IdentityCenterUser {
                        user_id: "user-006".to_owned(),
                        user_name: None,
                        display_name: None,
                        emails: Vec::new(),
                        status: IdentityCenterUserStatus::Unknown(Some("LOCKED".to_owned())),
                    },
                ],
                next: Some("users-page-2".to_owned()),
            }
        );

        assert_eq!(
            parse_users_page(&json!({ "Users": [], "NextToken": "  " })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!({}),
            json!({ "Users": null }),
            json!({ "Users": "bad" }),
            json!({ "Users": [{}] }),
            json!({ "Users": [{ "UserId": "" }] }),
            json!({ "Users": [{ "UserId": "u1", "UserStatus": true }] }),
            json!({ "Users": [{ "UserId": "u1", "UserName": 123 }] }),
            json!({ "Users": [{ "UserId": "u1", "DisplayName": [] }] }),
            json!({ "Users": [{ "UserId": "u1", "Emails": "alex@example.test" }] }),
            json!({ "Users": [{ "UserId": "u1", "Emails": ["alex@example.test"] }] }),
            json!({ "Users": [{ "UserId": "u1", "Emails": [{ "Value": 42 }] }] }),
            json!({ "Users": [], "NextToken": 5 }),
        ] {
            assert_eq!(
                parse_users_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        assert_eq!(
            parse_groups_page(&json!({
                "Groups": [
                    { "GroupId": "grp-001", "DisplayName": "Platform Admins" },
                    { "GroupId": "grp-002" }
                ],
                "NextToken": "grp-2"
            })),
            Ok(Page {
                items: vec![
                    IdentityCenterGroup {
                        group_id: "grp-001".to_owned(),
                        display_name: Some("Platform Admins".to_owned()),
                    },
                    IdentityCenterGroup {
                        group_id: "grp-002".to_owned(),
                        display_name: None,
                    },
                ],
                next: Some("grp-2".to_owned()),
            })
        );
        assert_eq!(
            parse_groups_page(&json!({ "Groups": [], "NextToken": "" })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!({}),
            json!({ "Groups": null }),
            json!({ "Groups": "bad" }),
            json!({ "Groups": [{ "DisplayName": "NoId" }] }),
            json!({ "Groups": [{ "GroupId": "  " }] }),
            json!({ "Groups": [{ "GroupId": "grp-1", "DisplayName": 42 }] }),
            json!({ "Groups": [], "NextToken": false }),
        ] {
            assert_eq!(
                parse_groups_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }

        assert_eq!(
            parse_group_memberships_page(&json!({
                "GroupMemberships": [
                    {
                        "GroupId": "grp-001",
                        "IdentityStoreId": "d-1000000001",
                        "MemberId": { "UserId": "user-001" },
                        "MembershipId": "mem-001"
                    },
                    {
                        "MemberId": { "UserId": "user-002" }
                    }
                ],
                "NextToken": "mem-2"
            })),
            Ok(Page {
                items: vec![
                    IdentityCenterGroupMembership {
                        user_id: "user-001".to_owned(),
                        membership_id: Some("mem-001".to_owned()),
                    },
                    IdentityCenterGroupMembership {
                        user_id: "user-002".to_owned(),
                        membership_id: None,
                    },
                ],
                next: Some("mem-2".to_owned()),
            })
        );
        assert_eq!(
            parse_group_memberships_page(&json!({ "GroupMemberships": [], "NextToken": " " })),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            json!({}),
            json!({ "GroupMemberships": null }),
            json!({ "GroupMemberships": "bad" }),
            json!({ "GroupMemberships": [{}] }),
            json!({ "GroupMemberships": [{ "MemberId": "user-001" }] }),
            json!({ "GroupMemberships": [{ "MemberId": {} }] }),
            json!({ "GroupMemberships": [{ "MemberId": { "UserId": "" } }] }),
            json!({ "GroupMemberships": [{ "MemberId": { "UserId": "u1" }, "MembershipId": 7 }] }),
            json!({ "GroupMemberships": [], "NextToken": 12 }),
        ] {
            assert_eq!(
                parse_group_memberships_page(&invalid),
                Err(CallError::Unavailable),
                "{invalid}"
            );
        }
    }

    #[test]
    fn sigv4_signs_sso_admin_and_identity_store_json_1_1_requests() {
        use chrono::{TimeZone, Utc};

        use super::sigv4::{SignInput, SigningCredentials, sign_headers};

        let creds = SigningCredentials {
            access_key_id: "TESTACCESSKEY".to_owned(),
            secret_access_key: "test-secret-key-for-unit-test".to_owned(),
            session_token: Some("test-session-token".to_owned()),
        };
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();

        let sso_url = sso_admin_url("us-gov-west-1").unwrap();
        let sso_target = sso_admin_target("ListInstances");
        let sso_headers = sign_headers(
            &SignInput {
                method: "POST",
                url: &sso_url,
                region: "us-gov-west-1",
                service: SSO_ADMIN_SERVICE,
                body: br#"{"MaxResults":100}"#,
                extra_headers: &[
                    ("content-type", AMZ_JSON_1_1),
                    ("x-amz-target", &sso_target),
                ],
            },
            &creds,
            now,
        )
        .unwrap();
        assert_eq!(
            sso_headers["x-amz-target"].to_str().unwrap(),
            "SWBExternalService.ListInstances"
        );
        assert_eq!(
            sso_headers["content-type"].to_str().unwrap(),
            "application/x-amz-json-1.1"
        );
        let sso_auth = sso_headers["authorization"].to_str().unwrap();
        assert!(
            sso_auth.starts_with(
                "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261209/us-gov-west-1/sso/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature="
            ),
            "{sso_auth}"
        );

        let idstore_url = identity_store_url("eu-isoe-west-1").unwrap();
        let idstore_target = identity_store_target("ListUsers");
        let idstore_headers = sign_headers(
            &SignInput {
                method: "POST",
                url: &idstore_url,
                region: "eu-isoe-west-1",
                service: IDENTITY_STORE_SERVICE,
                body: br#"{"IdentityStoreId":"d-0000000000","MaxResults":100}"#,
                extra_headers: &[
                    ("content-type", AMZ_JSON_1_1),
                    ("x-amz-target", &idstore_target),
                ],
            },
            &creds,
            now,
        )
        .unwrap();
        assert_eq!(
            idstore_headers["x-amz-target"].to_str().unwrap(),
            "AWSIdentityStore.ListUsers"
        );
        let idstore_auth = idstore_headers["authorization"].to_str().unwrap();
        assert!(
            idstore_auth.starts_with(
                "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261209/eu-isoe-west-1/identitystore/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature="
            ),
            "{idstore_auth}"
        );
    }
}
