//! A synthetic Google: the OAuth token and revocation endpoints and the Directory API reads
//! collection uses, served from memory on a loopback port.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use open_compliance_google_workspace::SCOPES;
use serde_json::{Value, json};
use tokio::net::TcpListener;

pub(super) const CUSTOMER: &str = "C01abc";
/// Every refresh token the synthetic Google issues starts with this.
pub(super) const REFRESH: &str = "1//fixture-refresh-secret-value";
const SUPER_ADMIN_ROLE: &str = "91";
const DELEGATED_ROLE: &str = "92";
const ADMIN_GROUP: &str = "admins-group";

#[derive(Clone)]
pub(super) struct User {
    pub(super) enrolled: bool,
    pub(super) enforced: bool,
    pub(super) suspended: bool,
    pub(super) archived: bool,
    pub(super) org_unit: &'static str,
    /// The addresses an administrator gave the account besides its primary email.
    pub(super) aliases: &'static [&'static str],
}

impl Default for User {
    fn default() -> Self {
        Self {
            enrolled: true,
            enforced: true,
            suspended: false,
            archived: false,
            org_unit: "/",
            aliases: &[],
        }
    }
}

#[derive(Default)]
pub(super) struct Directory {
    /// Users the super admin role is assigned to directly.
    pub(super) direct: Vec<String>,
    /// Users who hold a delegated role directly.
    pub(super) delegated: Vec<String>,
    /// Users who are super admins through the administrators group.
    pub(super) group: Vec<String>,
    pub(super) users: BTreeMap<String, User>,
    /// The refresh token Google still honours; `None` once revoked.
    pub(super) valid_refresh: Option<String>,
    /// The scopes the next consent grants.
    pub(super) consent_scopes: Vec<String>,
    pub(super) revoked: Vec<String>,
    pub(super) requests: Vec<String>,
    pub(super) consents: usize,
    /// The status the user list answers with instead of its users.
    pub(super) list_refusal: Option<StatusCode>,
    /// The enforcement policies the Policy API lists.
    pub(super) policies: Vec<Value>,
    /// The status the Policy API answers with instead of its policies, such as 403 for an
    /// administrator who is not a super administrator.
    pub(super) policy_refusal: Option<StatusCode>,
    /// System-defined security alert policies (`rule.system_defined_alerts`).
    pub(super) system_alert_policies: Vec<Value>,
    /// Status returned instead of system-defined security alert policies (falls back to
    /// `policy_refusal` when `None`).
    pub(super) system_alert_refusal: Option<StatusCode>,
    /// When true, `rule.system_defined_alerts` returns a page with `nextPageToken` whose
    /// continuation repeats the same token, simulating truncated pagination.
    pub(super) system_alert_truncate_next_page: bool,
    /// Organizational units returned by `orgunits.list`.
    pub(super) org_units: Vec<Value>,
    /// Resolved Chrome policies returned by `customers.policies.resolve`, keyed by `orgUnitId`.
    pub(super) chrome_policies: BTreeMap<String, Vec<Value>>,
    /// Status returned instead of Chrome policies.
    pub(super) chrome_policy_refusal: Option<StatusCode>,
    /// ChromeOS devices returned by `chromeosdevices.list`.
    pub(super) chromeos_devices: Vec<Value>,
    /// Status returned instead of ChromeOS devices.
    pub(super) chromeos_refusal: Option<StatusCode>,
    /// Mobile devices returned by `mobiledevices.list`.
    pub(super) mobile_devices: Vec<Value>,
    /// Status returned instead of mobile devices.
    pub(super) mobile_refusal: Option<StatusCode>,
    /// Chrome browser version counts returned by `reports:countChromeVersions`.
    pub(super) chrome_versions: Vec<Value>,
    /// Installed Chrome apps/extensions returned by `reports:countInstalledApps`.
    pub(super) installed_apps: Vec<Value>,
    /// The apps of the sign-in approvals the Reports API lists, one page each.
    pub(super) approved_apps: Vec<String>,
    /// Status returned instead of the sign-in approvals.
    pub(super) approved_apps_refusal: Option<StatusCode>,
    /// Status returned instead of Chrome Management reports.
    pub(super) chrome_reports_refusal: Option<StatusCode>,
}

pub(super) type Shared = Arc<Mutex<Directory>>;

impl Directory {
    pub(super) fn add_admin(&mut self, id: &str, user: User) {
        self.direct.push(id.to_owned());
        self.users.insert(id.to_owned(), user);
    }
}

pub(super) fn all_scopes() -> Vec<String> {
    SCOPES.iter().map(|scope| (*scope).to_owned()).collect()
}

/// Serves the synthetic Google and returns its base URL.
pub(super) async fn serve(directory: Shared) -> String {
    let app = Router::new()
        .route("/token", post(token))
        .route("/revoke", post(revoke))
        .route("/admin/directory/v1/customer/{customer}/roles", get(roles))
        .route(
            "/admin/directory/v1/customer/{customer}/roleassignments",
            get(assignments),
        )
        .route("/admin/directory/v1/groups/{group}/members", get(members))
        .route("/v1/policies", get(list_policies))
        .route(
            "/admin/directory/v1/customer/{customer}/orgunits",
            get(list_org_units),
        )
        .route(
            "/v1/customers/{customer}/policies:resolve",
            post(resolve_chrome_policies),
        )
        .route(
            "/admin/directory/v1/customer/{customer}/devices/chromeos",
            get(list_chromeos_devices),
        )
        .route(
            "/admin/directory/v1/customer/{customer}/devices/mobile",
            get(list_mobile_devices),
        )
        .route(
            "/v1/customers/{customer}/reports:countChromeVersions",
            get(count_chrome_versions),
        )
        .route(
            "/v1/customers/{customer}/reports:countInstalledApps",
            get(count_installed_apps),
        )
        .route(
            "/admin/reports/v1/activity/users/all/applications/token",
            get(list_approved_apps),
        )
        .route("/admin/directory/v1/users", get(list_users))
        .route("/admin/directory/v1/users/{id}", get(user))
        .with_state(directory);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, app).into_future());
    base
}

async fn token(
    State(directory): State<Shared>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    assert_eq!(form["client_secret"], "fixture-client-secret");
    match form["grant_type"].as_str() {
        "authorization_code" => {
            directory.consents += 1;
            let refresh = format!("{REFRESH}-{}", directory.consents);
            directory.valid_refresh = Some(refresh.clone());
            Json(json!({
                "access_token": "fixture-access",
                "token_type": "Bearer",
                "expires_in": 3599,
                "refresh_token": refresh,
                "scope": directory.consent_scopes.join(" "),
            }))
            .into_response()
        }
        "refresh_token"
            if directory.valid_refresh.as_deref() == Some(form["refresh_token"].as_str()) =>
        {
            Json(json!({
                "access_token": "fixture-access",
                "token_type": "Bearer",
                "expires_in": 3599,
                "scope": directory.consent_scopes.join(" "),
            }))
            .into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response(),
    }
}

async fn revoke(
    State(directory): State<Shared>,
    Form(form): Form<HashMap<String, String>>,
) -> StatusCode {
    let mut directory = directory.lock().unwrap();
    directory.revoked.push(form["token"].clone());
    if directory.valid_refresh.as_deref() == Some(form["token"].as_str()) {
        directory.valid_refresh = None;
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    }
}

fn authorized(directory: &Directory, customer: Option<&str>) -> bool {
    customer.is_none_or(|customer| customer == CUSTOMER) && directory.valid_refresh.is_some()
}

async fn roles(State(directory): State<Shared>, Path(customer): Path<String>) -> Response {
    let directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"items": [
        {"roleId": SUPER_ADMIN_ROLE, "isSuperAdminRole": true},
        {"roleId": DELEGATED_ROLE, "isSuperAdminRole": false}
    ]}))
    .into_response()
}

/// Direct and delegated assignments on a first page, then an empty page that still carries a
/// token, then the rest.
async fn assignments(
    State(directory): State<Shared>,
    Path(customer): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut all: Vec<Value> = directory
        .direct
        .iter()
        .map(|id| json!({"roleId": SUPER_ADMIN_ROLE, "assignedTo": id, "assigneeType": "user"}))
        .collect();
    all.extend(
        directory
            .delegated
            .iter()
            .map(|id| json!({"roleId": DELEGATED_ROLE, "assignedTo": id, "assigneeType": "user"})),
    );
    if !directory.group.is_empty() {
        all.push(
            json!({"roleId": SUPER_ADMIN_ROLE, "assignedTo": ADMIN_GROUP, "assigneeType": "group"}),
        );
    }
    let half = all.len() / 2;
    let page = query.get("pageToken").cloned();
    directory.requests.push(format!(
        "assignments:{}",
        page.as_deref().unwrap_or("first")
    ));
    match page.as_deref() {
        None => Json(json!({"items": all[..half], "nextPageToken": "empty-page"})).into_response(),
        Some("empty-page") => {
            Json(json!({"items": [], "nextPageToken": "second-page"})).into_response()
        }
        Some("second-page") => Json(json!({"items": all[half..]})).into_response(),
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn members(State(directory): State<Shared>, Path(group): Path<String>) -> Response {
    let directory = directory.lock().unwrap();
    if !authorized(&directory, None) || group != ADMIN_GROUP {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(json!({"members": directory
        .group
        .iter()
        .map(|id| json!({"id": id, "type": "USER"}))
        .collect::<Vec<_>>()}))
    .into_response()
}

/// One enforcement policy of the unit `org_unit`, with the start time `enforced_from` when it has
/// one, shaped as Google returns it: a unit's policy names no group.
pub(super) fn policy(org_unit: &str, enforced_from: Option<&str>) -> Value {
    let mut value = json!({});
    if let Some(from) = enforced_from {
        value["enforcedFrom"] = json!(from);
    }
    json!({
        "name": format!("policies/{org_unit}"),
        "customer": format!("customers/{CUSTOMER}"),
        "type": "ADMIN",
        "setting": {"type": "settings/security.two_step_verification_enforcement", "value": value},
        "policyQuery": {
            "query": format!("entity.org_units.exists(org_unit, org_unit.org_unit_id == orgUnitId('{org_unit}'))"),
            "orgUnit": format!("orgUnits/{org_unit}"),
            "group": "",
            "sortOrder": 1.0
        }
    })
}

/// One `rule.system_defined_alerts` policy shaped as Cloud Identity Policy API returns it.
pub(super) fn system_alert_policy(
    name: &str,
    display_name: &str,
    state: &str,
    alert_center_status: &str,
    severity: Option<&str>,
    recipients: Option<&[&str]>,
) -> Value {
    let mut config = json!({ "status": alert_center_status });
    if let Some(sev) = severity {
        config["severity"] = json!(sev);
    }
    let mut alert_center_action = json!({ "alertCenterConfig": config });
    if let Some(list) = recipients {
        alert_center_action["recipients"] = json!(list);
    }
    json!({
        "name": format!("policies/{name}"),
        "customer": format!("customers/{CUSTOMER}"),
        "type": "SYSTEM",
        "setting": {
            "type": "settings/rule.system_defined_alerts",
            "value": {
                "display_name": display_name,
                "description": format!("Alerts for {display_name}"),
                "state": state,
                "action": {
                    "alertCenterAction": alert_center_action
                }
            }
        }
    })
}

/// The policies over pages of two, with an empty page that still carries a token before the last.
async fn list_policies(
    State(directory): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, None) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let page = query.get("pageToken").cloned();
    let filter = query.get("filter").map(String::as_str).unwrap_or_default();
    assert!(
        filter.contains(&format!("customers/{CUSTOMER}")),
        "{filter}"
    );
    if filter.contains(r"rule\\.system_defined_alerts") {
        directory.requests.push(format!(
            "system-alerts:{}",
            page.as_deref().unwrap_or("first")
        ));
        if let Some(refusal) = directory.system_alert_refusal.or(directory.policy_refusal) {
            return if refusal == StatusCode::TOO_MANY_REQUESTS {
                StatusCode::TOO_MANY_REQUESTS.into_response()
            } else {
                (
                    refusal,
                    Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
                )
                    .into_response()
            };
        }
        if directory.system_alert_truncate_next_page {
            return Json(json!({
                "policies": directory.system_alert_policies,
                "nextPageToken": "truncated-page"
            }))
            .into_response();
        }
        let start: usize = match page.as_deref() {
            None => 0,
            Some("empty") => return Json(json!({"nextPageToken": "from-2"})).into_response(),
            Some(token) => match token.strip_prefix("from-").and_then(|n| n.parse().ok()) {
                Some(start) => start,
                None => return StatusCode::BAD_REQUEST.into_response(),
            },
        };
        let all = &directory.system_alert_policies;
        let end = (start + 2).min(all.len());
        let slice = &all[start.min(end)..end];
        return if end < all.len() {
            let next = if start == 0 {
                "empty".to_owned()
            } else {
                format!("from-{end}")
            };
            Json(json!({"policies": slice, "nextPageToken": next})).into_response()
        } else {
            Json(json!({"policies": slice})).into_response()
        };
    }
    directory
        .requests
        .push(format!("policies:{}", page.as_deref().unwrap_or("first")));
    if let Some(refusal) = directory.policy_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    assert!(
        filter.contains(r"security\\.two_step_verification_enforcement"),
        "{filter}"
    );
    let start: usize = match page.as_deref() {
        None => 0,
        Some("empty") => return Json(json!({"nextPageToken": "from-2"})).into_response(),
        Some(token) => match token.strip_prefix("from-").and_then(|n| n.parse().ok()) {
            Some(start) => start,
            None => return StatusCode::BAD_REQUEST.into_response(),
        },
    };
    let all = &directory.policies;
    let end = (start + 2).min(all.len());
    let slice = &all[start.min(end)..end];
    if end < all.len() {
        let next = if start == 0 {
            "empty".to_owned()
        } else {
            format!("from-{end}")
        };
        Json(json!({"policies": slice, "nextPageToken": next})).into_response()
    } else {
        Json(json!({"policies": slice})).into_response()
    }
}

fn user_resource(directory: &Directory, id: &str, user: &User) -> Value {
    let super_admin = directory.direct.iter().any(|admin| admin == id)
        || directory.group.iter().any(|admin| admin == id);
    json!({
        "id": id,
        "customerId": CUSTOMER,
        "isAdmin": super_admin,
        "isDelegatedAdmin": directory.delegated.iter().any(|admin| admin == id),
        "suspended": user.suspended,
        "archived": user.archived,
        "isEnrolledIn2Sv": user.enrolled,
        "isEnforcedIn2Sv": user.enforced,
        "primaryEmail": format!("admin-{id}@northwind.example"),
        "aliases": user.aliases,
        "name": { "fullName": format!("Administrator {id}") },
        "orgUnitPath": user.org_unit,
        "lastLoginTime": "2026-12-01T09:30:00.000Z",
    })
}

/// `resource` with only the fields a partial response asks for, as Google returns it: `fields`
/// such as `users(id,name/fullName),nextPageToken` keeps `id` and `name`. Without `fields`, every
/// field.
fn requested_fields(mut resource: Value, fields: Option<&String>) -> Value {
    let Some(inner) = fields
        .and_then(|fields| fields.strip_prefix("users("))
        .and_then(|rest| rest.split_once(')'))
        .map(|(inner, _)| inner)
    else {
        return resource;
    };
    let wanted: Vec<&str> = inner
        .split(',')
        .map(|field| field.split('/').next().unwrap_or(field))
        .collect();
    if let Some(object) = resource.as_object_mut() {
        object.retain(|key, _| wanted.contains(&key.as_str()));
    }
    resource
}

/// Every user over pages of ten, with an empty page that still carries a token before the last.
async fn list_users(
    State(directory): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, None) || query.get("customer").map(String::as_str) != Some(CUSTOMER)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let page = query.get("pageToken").cloned();
    directory
        .requests
        .push(format!("users:{}", page.as_deref().unwrap_or("first")));
    if let Some(refusal) = directory.list_refusal {
        return refusal.into_response();
    }
    let start: usize = match page.as_deref() {
        None => 0,
        Some("empty") => return Json(json!({"nextPageToken": "from-10"})).into_response(),
        Some(token) => match token.strip_prefix("from-").and_then(|n| n.parse().ok()) {
            Some(start) => start,
            None => return StatusCode::BAD_REQUEST.into_response(),
        },
    };
    let total = directory.users.len();
    let start = start.min(total);
    let end = (start + 10).min(total);
    let slice: Vec<Value> = directory
        .users
        .iter()
        .skip(start)
        .take(end - start)
        .map(|(id, user)| {
            requested_fields(user_resource(&directory, id, user), query.get("fields"))
        })
        .collect();
    if end < total {
        let next = if start == 0 {
            "empty".to_owned()
        } else {
            format!("from-{end}")
        };
        Json(json!({"users": slice, "nextPageToken": next})).into_response()
    } else {
        Json(json!({"users": slice})).into_response()
    }
}

async fn user(State(directory): State<Shared>, Path(id): Path<String>) -> Response {
    let directory = directory.lock().unwrap();
    if !authorized(&directory, None) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(user) = directory.users.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resource = user_resource(&directory, &id, user);
    // A single account read asks for no organizational unit, sign-in time, aliases or delegated role.
    resource.as_object_mut().unwrap().remove("orgUnitPath");
    resource.as_object_mut().unwrap().remove("lastLoginTime");
    resource.as_object_mut().unwrap().remove("aliases");
    resource.as_object_mut().unwrap().remove("isDelegatedAdmin");
    Json(resource).into_response()
}

async fn list_org_units(State(directory): State<Shared>, Path(customer): Path<String>) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    directory.requests.push("orgunits".to_owned());
    if let Some(refusal) = directory.chrome_policy_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    Json(json!({"organizationUnits": directory.org_units})).into_response()
}

fn matches_policy_schema_filter(filter: &str, schema: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    if let Some(prefix) = filter.strip_suffix('*') {
        schema
            .strip_prefix(prefix)
            .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains('.'))
    } else {
        schema == filter
    }
}

async fn resolve_chrome_policies(
    State(directory): State<Shared>,
    Path(customer): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let target = body["policyTargetKey"]["targetResource"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let filter = body["policySchemaFilter"].as_str().unwrap_or_default();
    directory
        .requests
        .push(format!("chrome_policies:{target}:{filter}"));
    if let Some(refusal) = directory.chrome_policy_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    let ou_id = target.strip_prefix("orgunits/").unwrap_or(&target);
    let policies: Vec<Value> = directory
        .chrome_policies
        .get(ou_id)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| {
            let schema = entry["value"]["policySchema"].as_str().unwrap_or_default();
            matches_policy_schema_filter(filter, schema)
        })
        .collect();
    Json(json!({"resolvedPolicies": policies})).into_response()
}

async fn list_chromeos_devices(
    State(directory): State<Shared>,
    Path(customer): Path<String>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    directory.requests.push("devices:chromeos".to_owned());
    if let Some(refusal) = directory.chromeos_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    Json(json!({"chromeosdevices": directory.chromeos_devices})).into_response()
}

async fn list_mobile_devices(
    State(directory): State<Shared>,
    Path(customer): Path<String>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    directory.requests.push("devices:mobile".to_owned());
    if let Some(refusal) = directory.mobile_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    Json(json!({"mobiledevices": directory.mobile_devices})).into_response()
}

/// The person every synthetic approval names, who must never be asked for, stored or logged.
pub(super) const APPROVED_BY: &str = "robin.approver@northwind.example";

/// One approval a page. The actor is sent even though it is not asked for, so a test proves that it
/// is dropped.
async fn list_approved_apps(
    State(directory): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, None) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    directory.requests.push("approved_apps".to_owned());
    assert_eq!(query["eventName"], "authorize");
    assert_eq!(
        query["fields"],
        "nextPageToken,items(events(name,parameters(name,value)))"
    );
    if let Some(refusal) = directory.approved_apps_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    let index: usize = query
        .get("pageToken")
        .map_or(0, |token| token.parse().unwrap());
    let mut page = json!({"items": [{
        "actor": {"email": APPROVED_BY},
        "events": [{"name": "authorize", "parameters": [
            {"name": "app_name", "value": directory.approved_apps[index]},
            {"name": "scope", "multiValue": ["openid"]}
        ]}]
    }]});
    if index + 1 < directory.approved_apps.len() {
        page["nextPageToken"] = json!((index + 1).to_string());
    }
    Json(page).into_response()
}

async fn count_chrome_versions(
    State(directory): State<Shared>,
    Path(customer): Path<String>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    directory.requests.push("chrome:versions".to_owned());
    if let Some(refusal) = directory.chrome_reports_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    Json(json!({"browserVersions": directory.chrome_versions})).into_response()
}

async fn count_installed_apps(
    State(directory): State<Shared>,
    Path(customer): Path<String>,
) -> Response {
    let mut directory = directory.lock().unwrap();
    if !authorized(&directory, Some(&customer)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    directory.requests.push("chrome:apps".to_owned());
    if let Some(refusal) = directory.chrome_reports_refusal {
        return (
            refusal,
            Json(json!({"error": {"status": "PERMISSION_DENIED"}})),
        )
            .into_response();
    }
    Json(json!({"installedApps": directory.installed_apps})).into_response()
}
