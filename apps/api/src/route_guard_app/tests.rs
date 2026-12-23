use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fs,
    path::{Path, PathBuf},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use utoipa::OpenApi;

use crate::route_guard::{Declared, RefusalAnswer, Requirement, WRONG_ROLE, with_parameters};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset, UNCHANGED_INTERNAL_MEMBER},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

fn state(pool: PgPool) -> AppState {
    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    // The approval example's routes exist only in its mode; declare and walk them too.
    access.approval_example = true;
    access.multi_workspace = true;
    access.signup_open = true;
    AppState {
        pool,
        evidence_store: None,
        access,
        oidc: None,
        github: None,
    }
}

fn declared(state: &AppState) -> Vec<Declared> {
    crate::api_routes(&state.access).declared().to_vec()
}

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:9/unused")
        .unwrap()
}

/// The path with each parameter's name dropped: the router and the contract may name the same
/// parameter differently (`{draft_id}` and `{draftId}`).
fn unnamed_parameters(path: &str) -> String {
    with_parameters(path, "{}")
}

fn route_contract_parity_failures(
    registered: &[Declared],
    documented: &[crate::openapi::DocumentedRoute],
    assembled: &utoipa::openapi::OpenApi,
) -> Vec<String> {
    let mut failures = Vec::new();

    let mut registered_by_key: BTreeMap<(String, String), &Declared> = BTreeMap::new();
    for route in registered {
        let key = (
            route.method.to_string(),
            unnamed_parameters(&format!("/api{}", route.path)),
        );
        match registered_by_key.entry(key) {
            Entry::Occupied(existing) => failures.push(format!(
                "duplicate registered route {} {} (handlers: `{}` and `{}`)",
                existing.key().0,
                existing.key().1,
                existing.get().handler,
                route.handler
            )),
            Entry::Vacant(slot) => {
                slot.insert(route);
            }
        }
    }

    let mut documented_by_key: BTreeMap<(String, String), &crate::openapi::DocumentedRoute> =
        BTreeMap::new();
    let mut documented_by_handler: BTreeMap<&'static str, &crate::openapi::DocumentedRoute> =
        BTreeMap::new();
    for route in documented {
        let key = (route.method.clone(), unnamed_parameters(&route.path));
        match documented_by_key.entry(key) {
            Entry::Occupied(existing) => {
                let first = existing.get();
                failures.push(format!(
                    "duplicate OpenAPI route {} {}: {}:{} ({}) and {}:{} ({})",
                    existing.key().0,
                    existing.key().1,
                    first.spec,
                    first.entry,
                    first.handler,
                    route.spec,
                    route.entry,
                    route.handler
                ));
            }
            Entry::Vacant(slot) => {
                slot.insert(route);
            }
        }
        match documented_by_handler.entry(route.handler) {
            Entry::Occupied(existing) => {
                let first = existing.get();
                failures.push(format!(
                    "duplicate OpenAPI handler `{}`: {}:{} ({} {}) and {}:{} ({} {})",
                    route.handler,
                    first.spec,
                    first.entry,
                    first.method,
                    first.path,
                    route.spec,
                    route.entry,
                    route.method,
                    route.path
                ));
            }
            Entry::Vacant(slot) => {
                slot.insert(route);
            }
        }
    }

    let mut assembled_keys = BTreeSet::new();
    for (path, item) in &assembled.paths.paths {
        for (method, operation) in [
            ("GET", &item.get),
            ("POST", &item.post),
            ("PUT", &item.put),
            ("DELETE", &item.delete),
            ("PATCH", &item.patch),
        ] {
            if operation.is_some() {
                assembled_keys.insert((method.to_owned(), unnamed_parameters(path)));
            }
        }
    }
    let documented_keys: BTreeSet<(String, String)> = documented_by_key.keys().cloned().collect();
    for (method, path) in assembled_keys.difference(&documented_keys) {
        failures.push(format!(
            "assembled OpenAPI route {method} {path} is missing from documented_routes()"
        ));
    }
    for (method, path) in documented_keys.difference(&assembled_keys) {
        failures.push(format!(
            "documented_routes() entry {method} {path} is missing from assembled Api::openapi()"
        ));
    }

    for (key, reg) in &registered_by_key {
        match documented_by_key.get(key) {
            None => failures.push(format!(
                "registered route {} {} ({}) is not in the OpenAPI contract",
                key.0, key.1, reg.handler
            )),
            Some(doc) if reg.handler != doc.handler => failures.push(format!(
                "handler mismatch on {} {}: registered `{}` but OpenAPI ({}:{}) documents `{}`",
                key.0, key.1, reg.handler, doc.spec, doc.entry, doc.handler
            )),
            Some(_) => {}
        }
    }
    for (key, doc) in &documented_by_key {
        if !registered_by_key.contains_key(key) {
            failures.push(format!(
                "OpenAPI route {} {} ({}:{}, handler `{}`) is not registered",
                key.0, key.1, doc.spec, doc.entry, doc.handler
            ));
        }
    }

    failures
}

#[tokio::test]
async fn every_registered_route_is_in_the_contract_and_every_contract_route_is_registered() {
    let registered = declared(&state(lazy_pool()));
    for (method, path) in [
        ("GET", "/v1/webhooks"),
        ("POST", "/v1/webhooks"),
        ("PUT", "/v1/webhooks/{id}"),
        ("DELETE", "/v1/webhooks/{id}"),
    ] {
        assert!(registered.iter().any(|route| route.path == path
            && route.method == method
            && matches!(
                route.requirement,
                Requirement::Token(open_compliance_core::api_tokens::Scope::ManageWebhooks)
            )));
    }
    let documented = crate::openapi::documented_routes();
    let assembled = crate::Api::openapi();
    let failures = route_contract_parity_failures(&registered, &documented, &assembled);
    assert!(
        failures.is_empty(),
        "route/OpenAPI contract parity failed:\n{}",
        failures.join("\n")
    );

    let response = crate::app(state(lazy_pool()), Path::new("unused"))
        .oneshot(
            Request::get("/api/v1/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=86400"
    );
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let published: Value = serde_json::from_slice(&body).unwrap();
    assert!(published.get("servers").is_none());
    assert!(
        published["components"]["schemas"]
            .get("ApiLimits")
            .is_none()
    );
    assert_eq!(
        published["components"]["securitySchemes"]["apiToken"]["scheme"],
        "bearer"
    );
    let expected: BTreeMap<_, _> = registered
        .iter()
        .filter_map(|route| match route.requirement {
            Requirement::Token(scope) => Some((
                (
                    route.method.as_str().to_lowercase(),
                    unnamed_parameters(&format!("/api{}", route.path)),
                ),
                scope.as_str(),
            )),
            _ => None,
        })
        .collect();
    let mut actual = BTreeMap::new();
    let mut operations = Vec::new();
    for (path, item) in published["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            assert_eq!(op["security"], json!([{"apiToken": []}]));
            let scope = op["x-required-scope"].as_str().unwrap();
            let id = op["operationId"].as_str().unwrap();
            operations.push(format!("{method} {path} {id} {scope}"));
            actual.insert((method.clone(), unnamed_parameters(path)), scope);
        }
    }
    assert_eq!(actual, expected);
    // Router parity alone cannot catch a rename or removal on both sides.
    operations.sort();
    assert_eq!(
        operations.join("\n"),
        include_str!("v1-operations.txt").trim_end()
    );
}

#[test]
fn route_contract_parity_catches_duplicates_and_mismatched_handlers() {
    use utoipa::openapi::{
        OpenApiBuilder, PathsBuilder,
        path::{HttpMethod, OperationBuilder, PathItemBuilder},
    };

    fn reg(method: Method, path: &str, handler: &'static str) -> Declared {
        Declared {
            method,
            path: path.to_owned(),
            handler,
            requirement: Requirement::Members(crate::route_guard::ANY_MEMBER),
            refusal_answer: RefusalAnswer::Json,
            require_active_collection: false,
        }
    }
    fn doc(
        spec: &'static str,
        entry: &'static str,
        handler: &'static str,
        method: &str,
        path: &str,
    ) -> crate::openapi::DocumentedRoute {
        crate::openapi::DocumentedRoute {
            spec,
            entry,
            handler,
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }
    fn assembled(ops: Vec<(&str, HttpMethod)>) -> utoipa::openapi::OpenApi {
        let mut paths = PathsBuilder::new();
        for (path, method) in ops {
            paths = paths.path(
                path,
                PathItemBuilder::new()
                    .operation(method, OperationBuilder::new().build())
                    .build(),
            );
        }
        OpenApiBuilder::new().paths(paths.build()).build()
    }
    fn has_failure(failures: &[String], needles: &[&str]) -> bool {
        failures
            .iter()
            .any(|msg| needles.iter().all(|needle| msg.contains(needle)))
    }

    let valid_reg = vec![
        reg(Method::GET, "/a", "crate::a::get_a"),
        reg(Method::GET, "/b", "crate::b::get_b"),
    ];
    let valid_doc = vec![
        doc("audit", "a::get_a", "crate::a::get_a", "GET", "/api/a"),
        doc(
            "remediation",
            "b::get_b",
            "crate::b::get_b",
            "GET",
            "/api/b",
        ),
    ];
    let valid_assembled = assembled(vec![
        ("/api/a", HttpMethod::Get),
        ("/api/b", HttpMethod::Get),
    ]);
    assert!(
        route_contract_parity_failures(&valid_reg, &valid_doc, &valid_assembled).is_empty(),
        "valid synthetic contract should pass"
    );

    // Duplicate registered route with the same (method, unnamed_path).
    let dup_reg = vec![
        reg(Method::GET, "/x/{id}", "crate::x::get_item_detail"),
        reg(
            Method::GET,
            "/x/{other_id}",
            "crate::x::get_item_detail_dup",
        ),
    ];
    let dup_reg_doc = vec![doc(
        "audit",
        "x::get_item_detail",
        "crate::x::get_item_detail",
        "GET",
        "/api/x/{id}",
    )];
    let dup_reg_assembled = assembled(vec![("/api/x/{id}", HttpMethod::Get)]);
    let failures = route_contract_parity_failures(&dup_reg, &dup_reg_doc, &dup_reg_assembled);
    assert!(
        has_failure(&failures, &["duplicate registered route GET /api/x/{}"]),
        "expected duplicate registered route failure, got: {failures:?}"
    );

    // (a) Duplicate route/handler listed across two sub-specs ("audit" and "remediation").
    let mut dup_across = valid_doc.clone();
    dup_across.push(doc(
        "remediation",
        "a::get_a",
        "crate::a::get_a",
        "GET",
        "/api/a",
    ));
    let failures = route_contract_parity_failures(&valid_reg, &dup_across, &valid_assembled);
    assert!(
        has_failure(
            &failures,
            &[
                "duplicate OpenAPI route GET /api/a",
                "audit:",
                "remediation:",
            ],
        ),
        "expected cross-spec duplicate route failure, got: {failures:?}"
    );
    assert!(
        has_failure(&failures, &["duplicate OpenAPI handler `crate::a::get_a`"]),
        "expected cross-spec duplicate handler failure, got: {failures:?}"
    );

    // (b) Duplicate (method, path) listed twice within the same spec under different handlers.
    let mut dup_within = valid_doc.clone();
    dup_within.push(doc(
        "audit",
        "a::get_a_alt",
        "crate::a::get_a_alt",
        "GET",
        "/api/a",
    ));
    let failures = route_contract_parity_failures(&valid_reg, &dup_within, &valid_assembled);
    assert!(
        has_failure(
            &failures,
            &[
                "duplicate OpenAPI route GET /api/a",
                "crate::a::get_a",
                "crate::a::get_a_alt",
            ],
        ),
        "expected same-spec duplicate route failure, got: {failures:?}"
    );

    // (c) Swapped handlers across two same-method routes (GET /a <-> GET /b).
    let swapped_reg = vec![
        reg(Method::GET, "/a", "crate::b::get_b"),
        reg(Method::GET, "/b", "crate::a::get_a"),
    ];
    let failures = route_contract_parity_failures(&swapped_reg, &valid_doc, &valid_assembled);
    assert!(
        has_failure(
            &failures,
            &[
                "handler mismatch on GET /api/a",
                "crate::b::get_b",
                "crate::a::get_a",
            ],
        ),
        "expected swapped handler failure on /api/a, got: {failures:?}"
    );
    assert!(
        has_failure(
            &failures,
            &[
                "handler mismatch on GET /api/b",
                "crate::a::get_a",
                "crate::b::get_b",
            ],
        ),
        "expected swapped handler failure on /api/b, got: {failures:?}"
    );

    // (d) Mismatched HTTP method on a handler (POST registered vs PUT documented).
    let method_reg = vec![reg(Method::POST, "/items", "crate::items::save")];
    let method_doc = vec![doc(
        "controls",
        "items::save",
        "crate::items::save",
        "PUT",
        "/api/items",
    )];
    let method_assembled = assembled(vec![("/api/items", HttpMethod::Put)]);
    let failures = route_contract_parity_failures(&method_reg, &method_doc, &method_assembled);
    assert!(
        has_failure(
            &failures,
            &[
                "registered route POST /api/items",
                "not in the OpenAPI contract",
            ],
        ),
        "expected undocumented POST failure, got: {failures:?}"
    );
    assert!(
        has_failure(
            &failures,
            &["OpenAPI route PUT /api/items", "is not registered"],
        ),
        "expected unregistered PUT failure, got: {failures:?}"
    );

    // (e) Assembled OpenAPI document contains a path missing from documented_routes().
    let extra_assembled = assembled(vec![
        ("/api/a", HttpMethod::Get),
        ("/api/b", HttpMethod::Get),
        ("/api/c", HttpMethod::Post),
    ]);
    let failures = route_contract_parity_failures(&valid_reg, &valid_doc, &extra_assembled);
    assert!(
        has_failure(
            &failures,
            &[
                "assembled OpenAPI route POST /api/c",
                "missing from documented_routes()",
            ],
        ),
        "expected assembled parity failure, got: {failures:?}"
    );
}

#[tokio::test]
async fn every_route_states_a_requirement_and_public_routes_say_why() {
    let routes = declared(&state(lazy_pool()));
    let mut seen = BTreeSet::new();
    for route in &routes {
        assert!(
            seen.insert((route.method.clone(), route.path.clone())),
            "{} {} is registered twice",
            route.method,
            route.path
        );
        match route.requirement {
            Requirement::Public(reason) => assert!(
                !reason.trim().is_empty(),
                "{} {} is public without a reason",
                route.method,
                route.path
            ),
            Requirement::Platform(_) => assert!(route.path.starts_with("/platform/v1/")),
            Requirement::Token(_) => assert!(
                route.path.starts_with("/v1/"),
                "{} {} takes an API token outside /api/v1",
                route.method,
                route.path
            ),
            requirement => {
                assert!(
                    !route.path.starts_with("/v1/"),
                    "{} {} takes a session inside /api/v1, where only API tokens are read",
                    route.method,
                    route.path
                );
                let admits = requirement.admits().unwrap();
                assert!(
                    !admits.is_empty(),
                    "{} {} admits nobody",
                    route.method,
                    route.path
                );
                assert!(
                    !admits.external.contains(&Role::Operator),
                    "{} {} admits internal members by role instead of by capability",
                    route.method,
                    route.path
                );
            }
        }
    }
}

#[tokio::test]
async fn every_operation_in_the_contract_names_the_capability_its_route_requires() {
    let routes = declared(&state(lazy_pool()));
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let mut failures = Vec::new();
    for (path, item) in contract["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let Some(route) = routes.iter().find(|route| {
                route.method.as_str().eq_ignore_ascii_case(method)
                    && unnamed_parameters(&format!("/api{}", route.path))
                        == unnamed_parameters(path)
            }) else {
                failures.push(format!(
                    "{method} {path}: documented but not a declared route"
                ));
                continue;
            };
            let named = operation[crate::route_guard::CAPABILITY_EXTENSION].as_str();
            if let Some(scope) = named.and_then(|s| s.strip_prefix("api_token:write_")) {
                assert!(path.starts_with(&format!("/api/v1/{scope}")));
            }
            match path.as_str() {
                "/api/v1/frameworks" => assert_eq!(named, Some("api_token:read_records")),
                "/api/v1/frameworks/{id}" => assert_eq!(named, Some("api_token:manage_frameworks")),
                _ => {}
            }
            if named.is_some_and(|s| {
                s.starts_with("api_token:write_") || s == "api_token:manage_frameworks"
            }) {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["in"] == "header"
                            && p["name"] == "Idempotency-Key"
                            && p["required"] == true),
                    "{method} {path}"
                );
            }
            if named != Some(route.requirement.capability_label().as_str()) || named == Some("") {
                failures.push(format!("{method} {path}: {named:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
async fn every_collecting_route_documents_collection_paused_refusal_in_the_contract() {
    let routes = declared(&state(lazy_pool()));
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let collecting: Vec<&Declared> = routes
        .iter()
        .filter(|route| route.require_active_collection)
        .collect();
    assert!(
        !collecting.is_empty(),
        "expected collecting routes to be declared"
    );

    // Every collecting route that previously lacked 409 or missed post_collecting must be present.
    for (method, path) in [
        ("POST", "/connectors/github/schedule"),
        ("POST", "/checks/{id}/drafts"),
        ("POST", "/connectors/github/app-manifest/conversions"),
        ("POST", "/connectors/google-cloud/verify"),
        ("POST", "/connectors/inventory/{provider}/disconnect"),
        ("POST", "/connectors/slack/run"),
        ("POST", "/connectors/google-workspace/complete"),
        ("POST", "/connectors/slack/complete"),
        ("PUT", "/program/people-source"),
        ("POST", "/program/people-source/read"),
        ("POST", "/vendors/{id}/public-signals/domains"),
        ("POST", "/vendors/{id}/public-signals/read"),
    ] {
        assert!(
            collecting.iter().any(|route| {
                route.method.as_str() == method
                    && unnamed_parameters(&route.path) == unnamed_parameters(path)
            }),
            "expected {method} {path} to be declared as collecting"
        );
    }

    let mut failures = Vec::new();
    for route in collecting {
        let target_path = unnamed_parameters(&format!("/api{}", route.path));
        let method_key = route.method.as_str().to_ascii_lowercase();
        let operation = contract["paths"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(path, _)| unnamed_parameters(path) == target_path)
            .and_then(|(_, item)| item.get(&method_key));
        let Some(operation) = operation else {
            failures.push(format!(
                "{} {}: missing in OpenAPI",
                route.method, route.path
            ));
            continue;
        };
        let expected_status = match route.refusal_answer {
            RefusalAnswer::Json => "409",
            RefusalAnswer::Page => "303",
        };
        let description = operation["responses"][expected_status]["description"]
            .as_str()
            .unwrap_or("");
        if !description.contains(crate::installation_identity::COLLECTION_PAUSED_ERROR) {
            failures.push(format!(
                "{} {}: response {expected_status} description does not mention collection_paused ({description:?})",
                route.method, route.path
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_route_that_admits_nobody_names_no_capability_and_is_refused() {
    let nobody = Requirement::Members(crate::route_guard::Admits::external(&[]));
    assert!(nobody.admits().unwrap().is_empty());
    assert_eq!(nobody.capability_label(), "");
    // No capability to hold admits nobody either, however the declaration spells it.
    let holding_none = crate::route_guard::Admits {
        internal: crate::route_guard::Internal::HoldingAny(&[]),
        external: &[],
    };
    assert!(holding_none.is_empty());
    assert_eq!(Requirement::Members(holding_none).capability_label(), "");
    let holding_all_none = crate::route_guard::Admits {
        internal: crate::route_guard::Internal::HoldingAll(&[]),
        external: &[],
    };
    assert!(holding_all_none.is_empty());
    assert_eq!(
        Requirement::Members(holding_all_none).capability_label(),
        ""
    );
    let admin_and_own = crate::route_guard::ADMINISTER_AND_OWN_CONTROLS;
    assert!(!admin_and_own.is_empty());
    assert_eq!(
        Requirement::Members(admin_and_own).capability_label(),
        "workspace_administration:workspace & contribution:own_controls"
    );
    let pure_admin = access::Member::new("w", "a", Role::Operator, &[Preset::Administrator]);
    let admin_owner = access::Member::new(
        "w",
        "ao",
        Role::Operator,
        &[Preset::Administrator, Preset::ControlOwner],
    );
    let admin_contributor = access::Member::new(
        "w",
        "ac",
        Role::Operator,
        &[Preset::Administrator, Preset::Contributor],
    );
    assert!(!admin_and_own.admits(&pure_admin));
    assert!(!admin_and_own.admits(&admin_contributor));
    assert!(admin_and_own.admits(&admin_owner));
    assert!(crate::route_guard::ADMINISTER_AND_ASSIGNED_WORK.admits(&admin_contributor));
    assert!(!crate::route_guard::ADMINISTER_AND_ASSIGNED_WORK.admits(&pure_admin));
    let internal_by_role = crate::route_guard::Admits::external(&[Role::Operator]);
    let operator = access::Member::new("w", "m", Role::Operator, &UNCHANGED_INTERNAL_MEMBER);
    assert!(
        !internal_by_role.admits(&operator),
        "an internal member is admitted by role"
    );
}

/// A path parameter no route accepts as an ID.
const MALFORMED_ID: &str = "x";

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, role: Role) -> String {
    let member = format!("{role:?}").to_lowercase();
    sign_in_as(pool, app, workspace, &member, role, &[]).await
}

/// Signs in a member of `workspace`; an internal member holds `presets`, or the presets of an
/// internal member added without any when it is empty.
pub(crate) async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// Every kind of member the route matrix signs in: each preset alone, the presets every internal
/// member held before presets existed, and each external role.
fn every_kind_of_member(workspace: &str) -> Vec<access::Member> {
    let mut members: Vec<access::Member> = PRESETS
        .iter()
        .map(|preset| {
            access::Member::new(
                workspace,
                &format!("{preset:?}").to_lowercase(),
                Role::Operator,
                &[*preset],
            )
        })
        .collect();
    members.push(access::Member::new(
        workspace,
        "unchanged-operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    ));
    members.push(access::Member::new(
        workspace,
        "custom-approver",
        Role::Operator,
        &[Preset::Contributor],
    ));
    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        members.push(access::Member::new(
            workspace,
            &format!("{role:?}").to_lowercase(),
            role,
            &[],
        ));
    }
    members
}

async fn call(app: &Router, route: &Declared, cookie: Option<&str>) -> Answer {
    // Revocation takes no body. Token 1 can back the matrix's own embedded sessions.
    let parameter = if route.path == "/api-tokens/{token_id}/revoke" {
        "9223372036854775806"
    } else {
        "1"
    };
    call_with(app, route, cookie, parameter).await
}

/// What a route answered: the status, its JSON body (null when it has none) and, for a redirect,
/// where it sent the browser.
struct Answer {
    raw: axum::body::Bytes,
    status: StatusCode,
    body: Value,
    location: Option<String>,
}

/// The ends of the screen addresses a page route's refusals redirect to, by what the guard decided.
const SESSION_ENDED: &str = "session_ended";
const ROLE_NOT_ALLOWED: &str = "role_not_allowed";
const ORIGIN_REFUSED: &str = "origin_refused";

impl Answer {
    /// A redirect to a screen address that names `reason`.
    fn redirected_for(&self, reason: &str) -> bool {
        self.status == StatusCode::SEE_OTHER
            && self
                .location
                .as_deref()
                .is_some_and(|location| location.ends_with(reason))
    }
}

/// Calls the route with every path parameter set to `parameter`.
async fn call_with(
    app: &Router,
    route: &Declared,
    cookie: Option<&str>,
    parameter: &str,
) -> Answer {
    let mut request = Request::builder()
        .method(route.method.clone())
        .uri(format!("/api{}", with_parameters(&route.path, parameter)))
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    // A body no handler accepts, so an admitted call stops at validation and changes nothing.
    let body = if route.method == Method::GET {
        Body::empty()
    } else {
        request = request.header(header::CONTENT_TYPE, "application/json");
        Body::from("{")
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    Answer {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        raw: bytes,
        location,
    }
}

/// The guard's refusals of a role: the shared one, and the one a route that records refused
/// attempts answers with.
fn refused_for_role(status: StatusCode, body: &Value) -> bool {
    status == WRONG_ROLE
        && matches!(
            body["error"].as_str(),
            Some("role_not_allowed" | "document_access_denied")
        )
}

/// The guard refused the call for the role: with the role's refusal, or, on a route a browser
/// submits as a page, by sending the browser back to the screen with that reason.
fn refused(route: &Declared, answer: &Answer) -> bool {
    match route.refusal_answer {
        RefusalAnswer::Json => refused_for_role(answer.status, &answer.body),
        RefusalAnswer::Page => answer.redirected_for(ROLE_NOT_ALLOWED),
    }
}

/// The guard turned the call away for any reason it decides: the role's refusal, a session that
/// ended, or a request that did not come from the application's own page.
fn turned_away(route: &Declared, answer: &Answer) -> bool {
    answer.status == StatusCode::UNAUTHORIZED
        || refused(route, answer)
        || (route.refusal_answer == RefusalAnswer::Page
            && [SESSION_ENDED, ORIGIN_REFUSED]
                .iter()
                .any(|reason| answer.redirected_for(reason)))
}

async fn matrix_sessions(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
) -> Vec<(access::Member, String)> {
    let mut sessions = Vec::new();
    for member in every_kind_of_member(workspace) {
        let cookie = sign_in_as(
            pool,
            app,
            workspace,
            &member.member_id,
            member.role,
            &member.presets,
        )
        .await;
        let member = if member.member_id == "custom-approver" {
            sqlx::query(
                "WITH created AS (
                    INSERT INTO workspace_custom_roles (workspace_id, name, grants)
                    VALUES ($1, 'Decisions', $2) RETURNING id
                 )
                 UPDATE workspace_members SET custom_role_id = (SELECT id FROM created)
                 WHERE workspace_id=$1 AND member_id='custom-approver'",
            )
            .bind(workspace)
            .bind(json!([{"capability":"approval","reach":"workspace"}]))
            .execute(pool)
            .await
            .unwrap();
            let held = sqlx::query_as::<_, access::Member>(
                "SELECT * FROM effective_workspace_members WHERE workspace_id=$1 AND member_id='custom-approver'",
            ).bind(workspace).fetch_one(pool).await.unwrap();
            assert!(crate::route_guard::APPROVE.admits(&held));
            held
        } else {
            member
        };
        sessions.push((member, cookie));
    }

    // Exercise both the administrator and any-member rules through real session lookup.
    let origin = "https://matrix.example.org";
    sqlx::query("UPDATE workspaces SET frame_origins=ARRAY[$2::text] WHERE id=$1")
        .bind(workspace)
        .bind(origin)
        .execute(pool)
        .await
        .unwrap();
    let token = open_compliance_core::api_tokens::mint().unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens(workspace_id,public_id,secret_digest,name,scopes,created_by_member_id,expires_at,request_id)
         VALUES($1,$2,$3,'Matrix',ARRAY['embed_sign_in'],'unchanged-operator',now()+interval '1 hour','matrix') RETURNING id")
        .bind(workspace).bind(token.public_id).bind(token.secret_digest).fetch_one(pool).await.unwrap();
    for target in ["unchanged-operator", "tester"] {
        let mut embedded = sessions
            .iter()
            .find(|(m, _)| m.member_id == target)
            .unwrap()
            .0
            .clone();
        embedded.embedded_origin = Some(origin.to_owned());
        let value = access::random_token().unwrap();
        sqlx::query("INSERT INTO sessions(digest,workspace_id,member_id,embedded_origin,embedded_token_id,embedded_grantor)
            VALUES($1,$2,$3,$4,$5,'unchanged-operator')")
            .bind(access::digest_token(&value).unwrap().as_slice()).bind(workspace).bind(target).bind(origin).bind(id)
            .execute(pool).await.unwrap();
        sessions.push((embedded, format!("__Host-oc_embed={value}")));
    }
    sessions
}

// Name the vendor after the random workspace ID so a leak in any list, detail or export
// response is observable even when both companies have exactly the same member IDs.
async fn matrix_vendor(pool: &PgPool, workspace: &str) -> String {
    sqlx::query_scalar(
        "WITH created AS (
            INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
            VALUES ($1, 'unchanged-operator', 'matrix-create') RETURNING id
         )
         INSERT INTO vendor_revisions
             (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
              data_shared, processing_role, country, status, next_review_on,
              approved_by_member_id, approved_on, revised_by_member_id, request_id, request_digest)
         SELECT $1, id, 1, 'in_use', $1, 'Hosting', 'unchanged-operator', 'none', 'none',
                'Ireland', 'in_use', DATE '2099-01-01', 'unchanged-operator', DATE '2026-01-01',
                'unchanged-operator', 'matrix-revision', decode(repeat('00', 32), 'hex')
         FROM created RETURNING vendor_id::text",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_route_answers_every_role_by_its_declared_requirement() {
    let pool = capture_pool().await;
    let mut state = state(pool.clone());
    state.access.multi_workspace = true;
    let routes = declared(&state);
    let app = crate::app(state, Path::new("unused"));
    let left = access::random_token().unwrap();
    let right = access::random_token().unwrap();
    let mut sessions = matrix_sessions(&pool, &app, &left).await;
    sessions.extend(matrix_sessions(&pool, &app, &right).await);
    let left_vendor = matrix_vendor(&pool, &left).await;
    let right_vendor = matrix_vendor(&pool, &right).await;
    let detail = routes
        .iter()
        .find(|route| route.path == "/vendors/{id}" && route.method == Method::GET)
        .unwrap();
    for (member, cookie) in &sessions {
        if member.member_id != "unchanged-operator" {
            continue;
        }
        let (own, foreign) = if member.workspace_id == left {
            (&left_vendor, &right_vendor)
        } else {
            (&right_vendor, &left_vendor)
        };
        let visible = call_with(&app, detail, Some(cookie), own).await;
        assert_eq!(visible.status, StatusCode::OK, "{}", visible.body);
        assert!(visible.body.to_string().contains(&member.workspace_id));
        let other = call_with(&app, detail, Some(cookie), foreign).await;
        let missing = call_with(&app, detail, Some(cookie), "9223372036854775806").await;
        assert_eq!(other.status, StatusCode::NOT_FOUND);
        assert_eq!((other.status, other.raw), (missing.status, missing.raw));
    }

    use futures_util::StreamExt;

    let failures: Vec<String> = futures_util::stream::iter(&routes)
        .map(|route| {
            let app = &app;
            let sessions = &sessions;
            let (left, right) = (&left, &right);
            async move {
                let mut route_failures = Vec::new();
                if let Requirement::Token(_) = route.requirement {
                    // A token route reads only an API token: no session, of any member, opens it.
                    for (who, cookie) in
                        std::iter::once(("nobody", None)).chain(sessions.iter().map(
                            |(member, cookie)| (member.member_id.as_str(), Some(cookie.as_str())),
                        ))
                    {
                        let answer = call(app, route, cookie).await;
                        if answer.status != StatusCode::UNAUTHORIZED
                            || answer.body["error"] != "api_token_required"
                        {
                            route_failures.push(format!(
                                "{} {}: answered {} {} to {who} without an API token",
                                route.method, route.path, answer.status, answer.body
                            ));
                        }
                    }
                    return route_failures;
                }
                let Some(admits) = route.requirement.admits() else {
                    return route_failures;
                };
                let answer = call(app, route, None).await;
                let without_session = match route.refusal_answer {
                    RefusalAnswer::Json => answer.status == StatusCode::UNAUTHORIZED,
                    RefusalAnswer::Page => answer.redirected_for(SESSION_ENDED),
                };
                if !without_session {
                    route_failures.push(format!(
                        "{} {}: answered {} to {:?} without a session",
                        route.method, route.path, answer.status, answer.location
                    ));
                }
                for (member, cookie) in sessions {
                    let who = &member.member_id;
                    let answer = call(app, route, Some(cookie)).await;
                    let foreign = if &member.workspace_id == left {
                        right
                    } else {
                        left
                    };
                    if String::from_utf8_lossy(&answer.raw).contains(foreign)
                        || answer
                            .location
                            .as_ref()
                            .is_some_and(|url| url.contains(foreign))
                    {
                        route_failures.push(format!(
                            "{} {}: returned the other workspace to {who}",
                            route.method, route.path
                        ));
                    }
                    if member.embedded_origin.is_some()
                        && matches!(route.requirement, Requirement::DirectMembers(_))
                    {
                        match route.refusal_answer {
                            RefusalAnswer::Json => {
                                assert_eq!(
                                    answer.status, WRONG_ROLE,
                                    "{} {} embedded {who}",
                                    route.method, route.path
                                );
                                assert_eq!(answer.body["error"], ROLE_NOT_ALLOWED);
                            }
                            RefusalAnswer::Page => assert!(
                                answer.redirected_for(ROLE_NOT_ALLOWED),
                                "{} {} embedded {who}",
                                route.method,
                                route.path
                            ),
                        }
                    } else if admits.admits(member) {
                        if turned_away(route, &answer) {
                            route_failures.push(format!(
                                "{} {}: refused the admitted member {who} with {} {:?}",
                                route.method, route.path, answer.status, answer.location
                            ));
                        }
                    } else if !refused(route, &answer) {
                        route_failures.push(format!(
                            "{} {}: answered {} {} {:?} to {who}, whom it does not admit",
                            route.method, route.path, answer.status, answer.body, answer.location
                        ));
                    } else if route.path.contains('{') {
                        // The member is refused before any input is read, so a malformed ID changes nothing.
                        let answer = call_with(app, route, Some(cookie), MALFORMED_ID).await;
                        if !refused(route, &answer) {
                            route_failures.push(format!(
                                "{} {}: answered {} {} {:?} to {who} with a malformed ID",
                                route.method,
                                route.path,
                                answer.status,
                                answer.body,
                                answer.location
                            ));
                        }
                    }
                }
                route_failures
            }
        })
        .buffer_unordered(8)
        .collect::<Vec<Vec<String>>>()
        .await
        .into_iter()
        .flatten()
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    saml::check_saml_routes().await;
    Box::pin(platform::exercise(&pool)).await;
    // Isolate the installation-wide mail budget and approval queue from concurrent tests.
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    open_compliance_core::scratch_database::ScratchDatabase::run_scratch_pool(
        &url,
        "signup_matrix",
        5,
        |scratch| async move {
            let db = scratch.pool();
            open_compliance_migrations::MIGRATOR.run(db).await.unwrap();
            Box::pin(signup::exercise(db)).await;
            // Fault injection on the audit tables requires an isolated database.
            Box::pin(platform::exports(&scratch)).await;
        },
    )
    .await;
}

async fn capture_pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_check_review_scope_gives_a_role_it_does_not_expect_only_what_is_shared() {
    let pool = capture_pool().await;
    let workspace = access::random_token().unwrap();
    crate::members::codes::issue_code(&pool, &workspace, "tester", Role::Tester, None)
        .await
        .unwrap();
    // A check of the workspace that no review grant shares with anyone.
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'unshared','Unshared check','Synthetic','fixture/evidence','2026-01-10','failed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let tester = access::Member::new(&workspace, "tester", Role::Tester, &[]);
    let mut connection = pool.acquire().await.unwrap();
    // What a check-review route declared for testers would let them read.
    let reached = crate::check_review::require_check(
        &mut connection,
        &tester,
        "unshared",
        crate::check_review::CheckLock::None,
    )
    .await;
    assert!(
        reached.is_err(),
        "a tester reached a check that no grant shares with them"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_vendor_register_refuses_a_role_it_does_not_expect() {
    let pool = capture_pool().await;
    let state = state(pool.clone());
    let workspace = access::random_token().unwrap();
    let app = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in(&pool, &app, &workspace, Role::Tester).await;
    // The vendor register, declared for every member.
    let widened = crate::route_guard::ApiRoutes::new()
        .route(
            "/vendors",
            crate::route_guard::get(
                Requirement::Members(crate::route_guard::ANY_MEMBER),
                crate::vendors::list,
            ),
        )
        .into_app(state, Path::new("unused"));
    let route = Declared {
        method: Method::GET,
        path: "/vendors".to_owned(),
        handler: "",
        requirement: Requirement::Members(crate::route_guard::ANY_MEMBER),
        refusal_answer: RefusalAnswer::Json,
        require_active_collection: false,
    };
    let answer = call(&widened, &route, Some(&cookie)).await;
    assert!(
        refused_for_role(answer.status, &answer.body),
        "a tester read the vendor register: {} {}",
        answer.status,
        answer.body
    );
}

/// Collects `file` and, through its `mod` declarations, the files of the modules it declares;
/// `directory` holds those files. A module declared under `#[cfg(test)]` is test code, whatever
/// its file is called, and is left out with everything it declares.
fn production_files(file: &Path, directory: &Path, files: &mut Vec<PathBuf>) {
    let source = fs::read_to_string(file).unwrap();
    let mut test_only = false;
    for line in source.lines().map(str::trim) {
        if line.starts_with("#[") {
            test_only |= line == "#[cfg(test)]";
            continue;
        }
        if line.starts_with("//") {
            continue;
        }
        if let Some(name) = without_visibility(line)
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'))
            && !test_only
        {
            let child = [
                directory.join(format!("{name}.rs")),
                directory.join(name).join("mod.rs"),
            ]
            .into_iter()
            .find(|path| path.exists())
            .unwrap_or_else(|| panic!("{} declares `mod {name};` with no file", file.display()));
            production_files(&child, &directory.join(name), files);
        }
        test_only = false;
    }
    files.push(file.to_owned());
}

fn crate_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for crate_root in ["main.rs", "lib.rs"] {
        if root.join(crate_root).exists() {
            production_files(&root.join(crate_root), root, &mut files);
        }
    }
    files
}

fn without_visibility(line: &str) -> &str {
    ["pub(crate) ", "pub(super) ", "pub "]
        .iter()
        .find_map(|visibility| line.strip_prefix(visibility))
        .unwrap_or(line)
}

/// The code lines of a production file with their numbers, leaving out comments and the
/// `#[cfg(test)]` modules written inline.
fn code_lines(source: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut code = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim();
        let opens_test_module = line == "#[cfg(test)]"
            && lines.get(index + 1).is_some_and(|next| {
                let next = without_visibility(next.trim());
                next.starts_with("mod ") && next.ends_with('{')
            });
        if opens_test_module {
            let mut depth = 0_i64;
            for next in &lines[index + 1..] {
                index += 1;
                depth += next.matches('{').count() as i64 - next.matches('}').count() as i64;
                if depth <= 0 {
                    break;
                }
            }
        } else if !line.is_empty() && !line.starts_with("//") {
            code.push((index + 1, line));
        }
        index += 1;
    }
    code
}

/// The lines that compare a member's role: `x.role == …`, `… != x.role`, `matches!(x.role, …)`,
/// `match x.role {` or `….contains(&x.role)`, also when the expression spans several lines.
fn role_comparisons(code: &[(usize, &str)]) -> Vec<usize> {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    // The code as one string without whitespace, except one space between two words, so
    // `match member.role` stays apart; `line_of[i]` is the line of byte `i`.
    let mut compact = String::new();
    let mut line_of = Vec::new();
    for &(number, line) in code {
        let mut pending_space = true;
        for character in line.chars() {
            if character.is_whitespace() {
                pending_space = true;
                continue;
            }
            if pending_space
                && compact.as_bytes().last().is_some_and(|&last| word(last))
                && character.is_ascii()
                && word(character as u8)
            {
                compact.push(' ');
            }
            pending_space = false;
            compact.push(character);
            line_of.resize(compact.len(), number);
        }
    }
    let bytes = compact.as_bytes();
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = compact[from..].find(".role") {
        let start = from + offset;
        let end = start + ".role".len();
        from = end;
        if bytes
            .get(end)
            .is_some_and(|&next| word(next) || next == b'(')
        {
            continue;
        }
        let after = &compact[end..];
        let mut expression = start;
        while expression > 0 && (word(bytes[expression - 1]) || bytes[expression - 1] == b'.') {
            expression -= 1;
        }
        let before = &compact[..expression];
        if after.starts_with("==")
            || after.starts_with("!=")
            || before.ends_with("==")
            || before.ends_with("!=")
            || before.ends_with("matches!(")
            || (before.ends_with("match ") && after.starts_with('{'))
            || before.ends_with("contains(&")
            || before.ends_with("contains(")
        {
            found.push(line_of[start]);
        }
    }
    found
}

/// Session lookups only the guard makes.
const SESSION_LOOKUPS: [&str; 3] = ["session_member(", "session_holder(", "access::member("];

/// Every way to put a route or a service on a router, which outside `route_guard.rs` would skip
/// the route's declaration.
const ROUTE_BUILDERS: [&str; 7] = [
    "routing::",
    "Router::",
    "route_service(",
    "nest_service(",
    "fallback_service(",
    ".nest(",
    ".fallback(",
];

fn lines_with(code: &[(usize, &str)], tokens: &[&str]) -> Vec<usize> {
    code.iter()
        .filter(|(_, line)| tokens.iter().any(|token| line.contains(token)))
        .map(|(number, _)| *number)
        .collect()
}

/// The lines that add a route outside `route_guard.rs`.
fn undeclared_routes(code: &[(usize, &str)]) -> Vec<usize> {
    lines_with(code, &ROUTE_BUILDERS)
}

/// The lines that check access the guard's way without being the guard.
fn own_access_checks(code: &[(usize, &str)]) -> Vec<usize> {
    let mut found = lines_with(code, &SESSION_LOOKUPS);
    found.extend(role_comparisons(code));
    found
}

/// The lines of a production file that do what only the guard may.
fn guard_bypasses(source: &str) -> BTreeSet<usize> {
    let code = code_lines(source);
    undeclared_routes(&code)
        .into_iter()
        .chain(own_access_checks(&code))
        .collect()
}

/// A module file of each crate of the API, relative to `apps/api`. The walk must find every one,
/// and every crate in `crates/` must have one here, so a crate the walk misses fails the check.
const KNOWN_FILES: [&str; 65] = [
    "src/route_guard_app.rs",
    "crates/audit/src/vendors.rs",
    "crates/aws/src/aws_connector.rs",
    "crates/azure-devops/src/azure_devops/routes.rs",
    "crates/azure/src/azure.rs",
    "crates/bitbucket/src/bitbucket/routes.rs",
    "crates/cloudflare/src/cloudflare.rs",
    "crates/connectors/src/checks.rs",
    "crates/controls/src/control_register.rs",
    "crates/core/src/access.rs",
    "crates/crowdstrike-falcon/src/crowdstrike_falcon.rs",
    "crates/datadog/src/datadog.rs",
    "crates/digitalocean/src/digitalocean_connector.rs",
    "crates/email-domain/src/email_domain.rs",
    "crates/entra/src/entra.rs",
    "crates/github-client/src/github_transport.rs",
    "crates/github/src/github_routes.rs",
    "crates/gitlab/src/gitlab/routes.rs",
    "crates/google-cloud/src/google_cloud.rs",
    "crates/google-workspace/src/google_workspace.rs",
    "crates/google/src/google_routes.rs",
    "crates/hr/src/rippling.rs",
    "crates/identity/src/members.rs",
    "crates/intune/src/intune.rs",
    "crates/jamf-pro/src/jamf_pro.rs",
    "crates/jira/src/jira.rs",
    "crates/jumpcloud/src/jumpcloud_connector.rs",
    "crates/kandji/src/kandji.rs",
    "crates/fleet/src/fleet.rs",
    "crates/personio/src/personio.rs",
    "crates/auth0/src/auth0.rs",
    "crates/tailscale/src/tailscale.rs",
    "crates/sentinelone/src/sentinelone.rs",
    "crates/oci/src/oci.rs",
    "crates/anthropic/src/anthropic.rs",
    "crates/openai/src/openai.rs",
    "crates/clerk/src/clerk.rs",
    "crates/doppler/src/doppler.rs",
    "crates/kubernetes/src/kubernetes.rs",
    "crates/sentry/src/sentry.rs",
    "crates/posthog/src/posthog.rs",
    "crates/notion/src/notion.rs",
    "crates/confluence/src/confluence.rs",
    "crates/zendesk/src/zendesk.rs",
    "crates/knowbe4/src/knowbe4.rs",
    "crates/linear/src/linear.rs",
    "crates/microsoft-defender-endpoint/src/microsoft_defender_endpoint.rs",
    "crates/migrations/src/lib.rs",
    "crates/mongodb-atlas/src/mongodb_atlas_connector.rs",
    "crates/netlify/src/netlify.rs",
    "crates/okta/src/okta_connector.rs",
    "crates/onepassword/src/onepassword.rs",
    "crates/pagerduty/src/pagerduty_connector.rs",
    "crates/parsers/src/prowler_imports/parser.rs",
    "crates/qualys-vmdr/src/qualys_vmdr.rs",
    "crates/remediation/src/remediation_tasks.rs",
    "crates/render/src/render_connector.rs",
    "crates/slack/src/slack_connector.rs",
    "crates/snowflake/src/snowflake.rs",
    "crates/snyk/src/snyk.rs",
    "crates/sophos-central/src/sophos_central.rs",
    "crates/supabase/src/supabase.rs",
    "crates/tenable-vm/src/tenable_vm.rs",
    "crates/vercel/src/vercel.rs",
    "crates/views/src/test_catalog_routes.rs",
];

fn api_production_files(root: &Path) -> Vec<PathBuf> {
    let mut files = crate_files(&root.join("src"));
    for entry in root.join("crates").read_dir().unwrap() {
        let crate_root = entry.unwrap().path();
        let name = crate_root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            KNOWN_FILES
                .iter()
                .any(|file| file.starts_with(&format!("crates/{name}/"))),
            "name a module file of crates/{name} in KNOWN_FILES"
        );
        files.extend(crate_files(&crate_root.join("src")));
    }
    for module in KNOWN_FILES {
        assert!(
            files.contains(&root.join(module)),
            "the module walk missed {module}"
        );
    }
    files
}

#[test]
fn handlers_hold_no_role_comparison_no_session_lookup_and_no_undeclared_route() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = api_production_files(root);
    // Only the guard builds the router. The guard, and the example's role switch, whose roster
    // pairs members with roles, also read roles and sessions.
    let router = "crates/core/src/route_guard.rs";
    let access_exempt = [
        "crates/core/src/access.rs",
        router,
        "crates/identity/src/members/example_roster.rs",
    ];
    let mut found = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let source = fs::read_to_string(&file).unwrap();
        let code = code_lines(&source);
        let mut bypasses = BTreeSet::new();
        if relative != router {
            bypasses.extend(undeclared_routes(&code));
        }
        if !access_exempt.contains(&relative.as_str()) {
            bypasses.extend(own_access_checks(&code));
        }
        let lines: Vec<&str> = source.lines().collect();
        for number in bypasses {
            found.push(format!("{relative}:{number}: {}", lines[number - 1].trim()));
        }
    }
    assert!(
        found.is_empty(),
        "register routes through route_guard and authorize through access::guard instead:\n{}",
        found.join("\n")
    );
}

fn compares_a_role(source: &str) -> bool {
    !role_comparisons(&code_lines(source)).is_empty()
}

#[test]
fn the_role_comparison_check_finds_comparisons_and_ignores_role_values() {
    assert!(compares_a_role("if member.role != Role::Operator {"));
    assert!(compares_a_role(".bind(member.role == Role::Operator)"));
    assert!(compares_a_role("if Role::Tester == member.role {"));
    assert!(compares_a_role(
        "if !matches!(member.role, Role::Operator | Role::Reviewer) {"
    ));
    assert!(compares_a_role("let reader = match member.role {"));
    assert!(compares_a_role(
        "if !matches!(\n    member.role,\n    Role::Operator | Role::Reviewer\n) {"
    ));
    assert!(compares_a_role(
        "if ![Role::Operator, Role::Reviewer].contains(&member.role) {"
    ));
    assert!(compares_a_role(
        "let allowed = ADMITTED\n    .contains(\n        &member\n            .role,\n    );"
    ));
    assert!(!compares_a_role(
        "people::as_seen_by(member.role, &mut rows);"
    ));
    assert!(!compares_a_role(".bind(input.role)"));
    assert!(!compares_a_role("if member.is_operator() {"));
    assert!(!compares_a_role("let roles = member.roles;"));
    assert!(!compares_a_role(
        "#[cfg(test)]\nmod tests {\n    assert!(member.role == Role::Operator);\n}"
    ));
}

#[test]
fn the_route_check_finds_every_way_to_add_a_route() {
    // A route on a nested router, mounted with `route_service` and `Handler::with_state`.
    let nested = "use axum::handler::Handler as _;
let nested: Router<AppState> = Router::new().nest(
    \"/extra\",
    Router::new().route_service(\"/members\", members.with_state(state.clone())),
);
let api = api.merge(nested);";
    assert_eq!(guard_bypasses(nested), BTreeSet::from([2, 4]), "{nested}");
    for line in [
        "let api = api.route(\"/extra\", axum::routing::get(members));",
        "let extra = axum::Router::<AppState>::new();",
        "let extra = MethodRouter::new().get(members);",
        "router.route_service(\"/extra\", service)",
        "router.nest_service(\"/files\", ServeDir::new(directory))",
        "router.fallback_service(service)",
        "router.nest(\"/extra\", extra)",
        "router.fallback(members)",
    ] {
        assert_eq!(guard_bypasses(line), BTreeSet::from([1]), "{line}");
    }
    assert!(
        guard_bypasses("#[cfg(test)]\nmod tests {\n    let app = Router::new();\n}").is_empty()
    );
    assert!(guard_bypasses("// Router::new() is built in route_guard.rs").is_empty());
}

#[test]
fn test_code_is_found_by_its_module_declaration_not_its_file_name() {
    let root = std::env::temp_dir().join(format!(
        "route-guard-modules-{}",
        access::random_token().unwrap()
    ));
    fs::create_dir_all(root.join("connector")).unwrap();
    for (file, source) in [
        (
            "main.rs",
            "mod connector;\nmod connector_tests;\n#[cfg(test)]\nmod tests;\n",
        ),
        ("connector.rs", "#[cfg(test)]\nmod fixtures;\nmod checks;\n"),
        ("connector/checks.rs", ""),
        ("connector/fixtures.rs", ""),
        ("connector_tests.rs", ""),
        ("tests.rs", "mod nested;\n"),
    ] {
        fs::write(root.join(file), source).unwrap();
    }
    let found: BTreeSet<PathBuf> = crate_files(&root)
        .into_iter()
        .map(|file| file.strip_prefix(&root).unwrap().to_owned())
        .collect();
    fs::remove_dir_all(&root).unwrap();
    assert_eq!(
        found,
        BTreeSet::from(
            [
                "main.rs",
                "connector.rs",
                "connector/checks.rs",
                "connector_tests.rs"
            ]
            .map(PathBuf::from)
        )
    );
}

/// Every route that serves callers without a session, with the reason it needs none. A new public
/// route fails `public_routes_are_the_reviewed_list` until it is added here, where its reason is
/// reviewed.
const PUBLIC_ROUTES: &[(&str, &str)] = &[
    // Directory-only recipients present a one-use proof to read and accept one policy revision.
    ("POST", "/public/policy-acknowledgements/read"),
    ("POST", "/public/policy-acknowledgements/accept"),
    // Browser proof precedes the session and never carries the backend credential.
    ("GET", "/embed/start"),
    ("POST", "/embed/finish"),
    // Integrators need the static token contract before obtaining a token.
    ("GET", "/v1/openapi.json"),
    // The provider signs the raw delivery. Only explicitly mapped members can perform writes.
    ("POST", "/task-sync/{provider}"),
    // Embedded visitors read the notice and submit choices or observed names only.
    ("GET", "/cookie-banner/{site}"),
    ("POST", "/cookie-banner/{site}"),
    // An AI assistant reads where to sign in before it holds a token.
    ("GET", "/oauth/protected-resource"),
    // An AI assistant reads how to sign in before it holds a token.
    ("GET", "/oauth/authorization-server"),
    // An AI assistant registers itself before any member allows it.
    ("POST", "/oauth/register"),
    // An AI assistant trades a code or a refresh token; each proves itself.
    ("POST", "/oauth/token"),
    // Readiness probes run before anyone signs in.
    ("GET", "/health"),
    // Process liveness probes run before anyone signs in.
    ("GET", "/health/live"),
    // Readiness probes run before anyone signs in.
    ("GET", "/health/ready"),
    // Opt-in Prometheus metrics; returns 404 unless enabled on the public listener with a token file.
    ("GET", "/metrics"),
    // Google returns the browser here; the next step checks the session again.
    ("GET", "/connectors/google-workspace/callback"),
    // The sign-in page lists the sign-in methods before a session exists.
    ("GET", "/authentication"),
    // Single sign-on starts before a session exists.
    ("POST", "/oidc/start"),
    // The SP publishes metadata, starts sign-in and consumes signed assertions without a session.
    ("GET", "/saml/{workspace}/metadata"),
    ("POST", "/saml/start"),
    ("POST", "/saml/{workspace}/acs"),
    // The identity provider returns the browser here to finish sign-in.
    ("GET", "/oidc/callback"),
    // Says whether the deployment still needs its first administrator.
    ("GET", "/setup"),
    // A visitor checks the registration policy before a membership exists.
    ("GET", "/signup"),
    // A visitor requests a confirmation email before a workspace exists.
    ("POST", "/signup"),
    // A single-use email challenge establishes mailbox control without a session.
    ("POST", "/signup/confirm"),
    // Creates the first administrator with the one-time code of the setup link the server printed.
    ("POST", "/setup"),
    // Says whether the browser has a session, and why it ended.
    ("GET", "/session"),
    // Signs in with an access code.
    ("POST", "/session"),
    // Signs out, also when the session has already ended.
    ("DELETE", "/session"),
    // The sign-in page asks whether to offer a password form; it answers one flag.
    ("GET", "/sign-in"),
    // The first step of a password sign-in: an email and a password, before any session.
    ("POST", "/sign-in/password"),
    // The second step, for the browser the first step gave its cookie to; it opens the session.
    ("POST", "/sign-in/code"),
    // A passkey sign-in: the challenge for the device, before any session.
    ("POST", "/sign-in/passkey"),
    // The device's answer, for the browser the challenge gave its cookie to; it opens the session.
    ("POST", "/sign-in/passkey/finish"),
    // Asks for a password reset link by email; the answer is the same for every address.
    ("POST", "/sign-in/reset"),
    // A reset link with the member's second step sets a new password and opens the session.
    ("POST", "/sign-in/reset/password"),
    // Starts a sign-in at a provider a workspace connected; the answer is the provider's address.
    ("POST", "/sign-in/provider"),
    // The provider sends the browser back here; only the browser that started it opens a session.
    ("GET", "/sign-in/provider/callback"),
    // Sign-in checks for the synthetic roster before a session exists.
    ("GET", "/example/roster"),
    // The approval example switches between its synthetic members, only in example mode.
    ("POST", "/example/session"),
    // Slack returns the browser here after an install, as a cross-site navigation that carries
    // no session cookie; the page posts to /connectors/slack/complete, which checks the session.
    ("GET", "/connectors/slack/callback"),
    // Serves published Trust Center documents and, when enabled, the read-only subprocessor list
    // to anonymous visitors without a session.
    ("GET", "/public/trust-center/{slug}"),
    // Public embeds read only the published document list, without credentials.
    ("GET", "/public/trust-center/{slug}/entries"),
    // Serves a published Trust Center document attachment to anonymous visitors while published.
    ("GET", "/public/trust-center/{slug}/documents/{id}/download"),
    // Serves the favicon an operator set for the public Trust Center page, or the icon made from
    // the workspace's logo, only while that page is public.
    ("GET", "/public/trust-center/{slug}/favicon"),
    // Serves the picture link previews show for the public Trust Center page, made from the
    // workspace's logo, only while that page is public.
    ("GET", "/public/trust-center/{slug}/share-image"),
    // Visitors can ask for a confirmation email without joining a workspace.
    ("POST", "/public/trust-center/{slug}/subscriptions"),
    // The single-use email token proves ownership of the address.
    ("POST", "/public/trust-center/{slug}/subscriptions/confirm"),
    // An emailed update token removes only its own subscription.
    (
        "POST",
        "/public/trust-center/{slug}/subscriptions/unsubscribe",
    ),
    // Visitors can submit questions to an opted-in public page without reading answers.
    ("POST", "/public/trust-center/{slug}/questionnaires"),
    // Visitors can file a privacy request but cannot read the register.
    ("POST", "/public/trust-center/{slug}/privacy-requests"),
    // Serves the workspace's logo for the header of its public Trust Center page, only while that
    // page is public; a workspace that switched its Trust Center off serves no logo.
    ("GET", "/public/trust-center/{slug}/logo"),
    // A visitor asks for documents published on request; the request opens nothing until an
    // operator approves it, and the per-workspace hourly and waiting limits bound it.
    ("POST", "/public/trust-center/{slug}/access-requests"),
    // The unguessable token of an approved access link, stored only as a digest, is the credential.
    ("GET", "/public/trust-center/{slug}/access/{token}"),
    // The holder of an approved access link accepts the confidentiality terms.
    ("POST", "/public/trust-center/{slug}/access/{token}/accept"),
    // The holder of an approved access link downloads a granted version after accepting the terms.
    (
        "GET",
        "/public/trust-center/{slug}/access/{token}/documents/{id}/download",
    ),
    // The holder of an approved access link downloads their own record of accepting the terms.
    (
        "GET",
        "/public/trust-center/{slug}/access/{token}/nda-record",
    ),
    // An email's unsubscribe link says what it turns off; its signed token names the member and
    // the kind of email, and opening it changes nothing.
    ("GET", "/notifications/unsubscribe"),
    // An email's unsubscribe link (or the mail app's one-click unsubscribe) turns that kind of
    // email off for the member its signed token names; nothing else.
    ("POST", "/notifications/unsubscribe"),
];

type MethodAndPath = (String, String);

/// The public routes that are not in [`PUBLIC_ROUTES`], and the listed ones that are not public.
fn unreviewed_public_routes(
    routes: &[Declared],
) -> (BTreeSet<MethodAndPath>, BTreeSet<MethodAndPath>) {
    let public: BTreeSet<MethodAndPath> = routes
        .iter()
        .filter(|route| matches!(route.requirement, Requirement::Public(_)))
        .map(|route| (route.method.to_string(), route.path.clone()))
        .collect();
    let reviewed: BTreeSet<MethodAndPath> = PUBLIC_ROUTES
        .iter()
        .map(|(method, path)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    (
        public.difference(&reviewed).cloned().collect(),
        reviewed.difference(&public).cloned().collect(),
    )
}

#[tokio::test]
async fn public_routes_are_the_reviewed_list() {
    let (unlisted, not_public) = unreviewed_public_routes(&declared(&state(lazy_pool())));
    assert!(
        unlisted.is_empty() && not_public.is_empty(),
        "public but not in PUBLIC_ROUTES: {unlisted:?}; in PUBLIC_ROUTES but not public: {not_public:?}"
    );
}

#[tokio::test]
async fn a_new_public_route_is_refused_until_it_is_reviewed() {
    let mut routes = declared(&state(lazy_pool()));
    routes.push(Declared {
        method: Method::GET,
        path: "/members/export".to_owned(),
        handler: "",
        requirement: Requirement::Public("a reason no one reviewed"),
        refusal_answer: RefusalAnswer::Json,
        require_active_collection: false,
    });
    let (unlisted, not_public) = unreviewed_public_routes(&routes);
    assert_eq!(
        unlisted,
        BTreeSet::from([("GET".to_owned(), "/members/export".to_owned())])
    );
    assert!(not_public.is_empty());
}

/// The two routes a browser submits as a page to finish a connector's sign-in at the provider,
/// each with its screen and the reasons the guard's refusals give it.
struct Completion {
    path: &'static str,
    screen: &'static str,
    session_ended: &'static str,
    role_not_allowed: &'static str,
    origin_refused: &'static str,
}

const COMPLETIONS: [Completion; 2] = [
    Completion {
        path: "/api/connectors/slack/complete",
        screen: "/slack?slackError=",
        session_ended: "slack_session_ended",
        role_not_allowed: "slack_role_not_allowed",
        origin_refused: "slack_origin_refused",
    },
    Completion {
        path: "/api/connectors/google-workspace/complete",
        screen: "/google-workspace?consentError=",
        session_ended: "google_session_ended",
        role_not_allowed: "google_role_not_allowed",
        origin_refused: "google_origin_refused",
    },
];

/// Submits the page the provider's callback renders: the state and the code, as a form.
async fn complete(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, Option<String>) {
    let mut request =
        Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(Body::from("state=fixture&code=fixture"))
                .unwrap(),
        )
        .await
        .unwrap();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().unwrap().to_owned());
    (response.status(), location)
}

/// Everything the completion could have recorded for the workspace.
async fn recorded_by_completion(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM access_events WHERE workspace_id = $1)
              + (SELECT count(*) FROM slack_connections WHERE workspace_id = $1)
              + (SELECT count(*) FROM slack_install_states WHERE workspace_id = $1)
              + (SELECT count(*) FROM slack_runs WHERE workspace_id = $1)
              + (SELECT count(*) FROM google_directory_runs WHERE workspace_id = $1)
              + (SELECT count(*) FROM google_workspace_grants WHERE workspace_id = $1)",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_refused_connector_completion_lands_on_the_connector_screen_and_records_nothing() {
    let pool = capture_pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, Role::Operator).await;
    let tester = sign_in(&pool, &app, &workspace, Role::Tester).await;
    let before = recorded_by_completion(&pool, &workspace).await;

    for route in &COMPLETIONS {
        let reason = |reason: &str| Some(format!("{}{reason}", route.screen));
        // No session.
        assert_eq!(
            complete(&app, route.path, None, Some(ORIGIN)).await,
            (StatusCode::SEE_OTHER, reason(route.session_ended)),
            "{} without a session",
            route.path
        );
        // A role that may not connect.
        assert_eq!(
            complete(&app, route.path, Some(&tester), Some(ORIGIN)).await,
            (StatusCode::SEE_OTHER, reason(route.role_not_allowed)),
            "{} as a tester",
            route.path
        );
        // A request without the application's origin, even from an operator.
        assert_eq!(
            complete(&app, route.path, Some(&operator), None).await,
            (StatusCode::SEE_OTHER, reason(route.origin_refused)),
            "{} without an origin",
            route.path
        );
        assert_eq!(
            recorded_by_completion(&pool, &workspace).await,
            before,
            "{} recorded something for a refused request",
            route.path
        );
        // The guard's rules did not loosen or tighten: an operator with the origin reaches the
        // handler, which has no connector configured here and answers for itself.
        let (_, location) = complete(&app, route.path, Some(&operator), Some(ORIGIN)).await;
        let guard_reasons = [
            route.session_ended,
            route.role_not_allowed,
            route.origin_refused,
        ];
        assert!(
            location.is_none_or(|location| guard_reasons
                .iter()
                .all(|reason| !location.ends_with(reason))),
            "{} refused an operator with the origin",
            route.path
        );
    }
}

#[derive(Debug, Eq, PartialEq)]
struct SchemaDecl {
    schema_name: String,
    rust_type: String,
    line: usize,
}

struct RustScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> RustScanner<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        if byte == b'\n' {
            self.line += 1;
        }
        Some(byte)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
                self.bump();
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'/') {
                while let Some(byte) = self.bump() {
                    if byte == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                self.bump();
                self.bump();
                let mut depth = 1_usize;
                while depth > 0 {
                    if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                        self.bump();
                        self.bump();
                        depth += 1;
                    } else if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') {
                        self.bump();
                        self.bump();
                        depth -= 1;
                    } else if self.bump().is_none() {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn try_read_raw_string(&mut self) -> Option<String> {
        let prefix = match (self.peek(), self.peek_at(1)) {
            (Some(b'r'), _) => 1,
            (Some(b'b' | b'c'), Some(b'r')) => 2,
            _ => return None,
        };
        let mut hashes = 0_usize;
        while self.peek_at(prefix + hashes) == Some(b'#') {
            hashes += 1;
        }
        if self.peek_at(prefix + hashes) != Some(b'"') {
            return None;
        }
        for _ in 0..=(prefix + hashes) {
            self.bump();
        }
        let start = self.pos;
        while let Some(byte) = self.bump() {
            if byte == b'"' && (0..hashes).all(|i| self.peek_at(i) == Some(b'#')) {
                let end = self.pos - 1;
                for _ in 0..hashes {
                    self.bump();
                }
                return Some(String::from_utf8_lossy(&self.bytes[start..end]).into_owned());
            }
        }
        Some(String::from_utf8_lossy(&self.bytes[start..]).into_owned())
    }

    fn try_read_quoted_string(&mut self) -> Option<String> {
        let prefix = match (self.peek(), self.peek_at(1)) {
            (Some(b'"'), _) => 0,
            (Some(b'b' | b'c'), Some(b'"')) => 1,
            _ => return None,
        };
        for _ in 0..=prefix {
            self.bump();
        }
        let start = self.pos;
        while let Some(byte) = self.bump() {
            if byte == b'\\' {
                self.bump();
            } else if byte == b'"' {
                let end = self.pos - 1;
                return Some(String::from_utf8_lossy(&self.bytes[start..end]).into_owned());
            }
        }
        Some(String::from_utf8_lossy(&self.bytes[start..]).into_owned())
    }

    fn try_skip_char_literal(&mut self) -> bool {
        let prefix = match (self.peek(), self.peek_at(1)) {
            (Some(b'\''), _) => 0,
            (Some(b'b'), Some(b'\'')) => 1,
            _ => return false,
        };
        let after_quote = self.pos + prefix + 1;
        let Some(&first) = self.bytes.get(after_quote) else {
            return false;
        };
        if first == b'\\' {
            let Some(&esc) = self.bytes.get(after_quote + 1) else {
                return false;
            };
            let close = if esc == b'u' && self.bytes.get(after_quote + 2) == Some(&b'{') {
                let mut cursor = after_quote + 3;
                let mut has_hex = false;
                while let Some(&byte) = self.bytes.get(cursor) {
                    if byte.is_ascii_hexdigit() {
                        has_hex = true;
                        cursor += 1;
                    } else if byte == b'_' {
                        cursor += 1;
                    } else {
                        break;
                    }
                }
                if has_hex
                    && self.bytes.get(cursor) == Some(&b'}')
                    && self.bytes.get(cursor + 1) == Some(&b'\'')
                {
                    Some(cursor + 1)
                } else {
                    None
                }
            } else if esc == b'x' {
                if self
                    .bytes
                    .get(after_quote + 2)
                    .is_some_and(u8::is_ascii_hexdigit)
                    && self
                        .bytes
                        .get(after_quote + 3)
                        .is_some_and(u8::is_ascii_hexdigit)
                    && self.bytes.get(after_quote + 4) == Some(&b'\'')
                {
                    Some(after_quote + 4)
                } else {
                    None
                }
            } else if matches!(esc, b'\'' | b'"' | b'\\' | b'n' | b'r' | b't' | b'0')
                && self.bytes.get(after_quote + 2) == Some(&b'\'')
            {
                Some(after_quote + 2)
            } else {
                None
            };
            if let Some(close) = close {
                while self.pos <= close {
                    self.bump();
                }
                return true;
            }
            return false;
        }
        if first == b'\'' || first == b'\n' {
            return false;
        }
        let Ok(rest) = std::str::from_utf8(&self.bytes[after_quote..]) else {
            return false;
        };
        let Some(ch) = rest.chars().next() else {
            return false;
        };
        let close = after_quote + ch.len_utf8();
        if self.bytes.get(close) == Some(&b'\'') {
            while self.pos <= close {
                self.bump();
            }
            return true;
        }
        false
    }

    fn read_ident(&mut self) -> Option<(String, usize)> {
        let start_line = self.line;
        let start = self.pos;
        if self.peek() == Some(b'r')
            && self.peek_at(1) == Some(b'#')
            && self
                .peek_at(2)
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            self.bump();
            self.bump();
        }
        if !self
            .peek()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            return None;
        }
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.bump();
        }
        let text = String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned();
        Some((text, start_line))
    }

    fn read_balanced(&mut self, open: u8, close: u8) -> Option<String> {
        if self.peek() != Some(open) {
            return None;
        }
        self.bump();
        let start = self.pos;
        let mut depth = 1_usize;
        while depth > 0 {
            self.skip_ws_and_comments();
            if self.try_read_raw_string().is_some()
                || self.try_read_quoted_string().is_some()
                || self.try_skip_char_literal()
            {
                continue;
            }
            let Some(byte) = self.peek() else {
                break;
            };
            if byte == open {
                depth += 1;
                self.bump();
            } else if byte == close {
                depth -= 1;
                let end = self.pos;
                self.bump();
                if depth == 0 {
                    return Some(String::from_utf8_lossy(&self.bytes[start..end]).into_owned());
                }
            } else {
                self.bump();
            }
        }
        Some(String::from_utf8_lossy(&self.bytes[start..]).into_owned())
    }

    fn skip_angle_brackets(&mut self) {
        if self.peek() != Some(b'<') {
            return;
        }
        self.bump();
        let mut depth = 1_usize;
        while depth > 0 {
            self.skip_ws_and_comments();
            if self.try_read_raw_string().is_some()
                || self.try_read_quoted_string().is_some()
                || self.try_skip_char_literal()
            {
                continue;
            }
            let Some(byte) = self.peek() else {
                break;
            };
            if byte == b'-' && self.peek_at(1) == Some(b'>') {
                self.bump();
                self.bump();
            } else if byte == b'<' {
                depth += 1;
                self.bump();
            } else if byte == b'>' {
                depth -= 1;
                self.bump();
            } else {
                self.bump();
            }
        }
    }

    fn skip_item_after_cfg_test(&mut self) {
        loop {
            self.skip_ws_and_comments();
            if self.try_read_raw_string().is_some()
                || self.try_read_quoted_string().is_some()
                || self.try_skip_char_literal()
            {
                continue;
            }
            match self.peek() {
                None => break,
                Some(b'{') => {
                    let _ = self.read_balanced(b'{', b'}');
                    break;
                }
                Some(b';') => {
                    self.bump();
                    break;
                }
                Some(_) => {
                    self.bump();
                }
            }
        }
    }
}

fn attr_call_args(attr: &str, name: &str) -> Option<String> {
    let mut scanner = RustScanner::new(attr);
    scanner.skip_ws_and_comments();
    let (ident, _) = scanner.read_ident()?;
    if ident != name {
        return None;
    }
    scanner.skip_ws_and_comments();
    scanner.read_balanced(b'(', b')')
}

fn attrs_has_cfg_test(attrs: &[String]) -> bool {
    attrs.iter().any(|attr| {
        let Some(args) = attr_call_args(attr, "cfg") else {
            return false;
        };
        let mut scanner = RustScanner::new(&args);
        loop {
            scanner.skip_ws_and_comments();
            if scanner.try_read_raw_string().is_some()
                || scanner.try_read_quoted_string().is_some()
                || scanner.try_skip_char_literal()
            {
                continue;
            }
            if let Some((ident, _)) = scanner.read_ident() {
                if ident == "not" {
                    scanner.skip_ws_and_comments();
                    if scanner.peek() == Some(b'(') {
                        let _ = scanner.read_balanced(b'(', b')');
                    }
                    continue;
                }
                if ident == "test" {
                    return true;
                }
                continue;
            }
            if scanner.bump().is_none() {
                break;
            }
        }
        false
    })
}

fn attrs_derive_to_schema(attrs: &[String]) -> bool {
    attrs.iter().any(|attr| {
        let Some(args) = attr_call_args(attr, "derive") else {
            return false;
        };
        split_top_level_commas(&args).iter().any(|entry| {
            let mut scanner = RustScanner::new(entry);
            let mut segments = Vec::new();
            loop {
                scanner.skip_ws_and_comments();
                if let Some((ident, _)) = scanner.read_ident() {
                    segments.push(ident);
                } else if scanner.bump().is_none() {
                    break;
                }
            }
            segments.last().map(String::as_str) == Some("ToSchema")
        })
    })
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut scanner = RustScanner::new(input);
    let mut start = 0;
    let mut depth = 0_usize;
    loop {
        scanner.skip_ws_and_comments();
        if scanner.try_read_raw_string().is_some()
            || scanner.try_read_quoted_string().is_some()
            || scanner.try_skip_char_literal()
        {
            continue;
        }
        let Some(byte) = scanner.peek() else {
            break;
        };
        match byte {
            b'(' | b'[' | b'{' => {
                depth += 1;
                scanner.bump();
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                scanner.bump();
            }
            b',' if depth == 0 => {
                parts.push(input[start..scanner.pos].to_owned());
                scanner.bump();
                start = scanner.pos;
            }
            _ => {
                scanner.bump();
            }
        }
    }
    parts.push(input[start..].to_owned());
    parts
}

fn attrs_schema_as(attrs: &[String]) -> Option<String> {
    for attr in attrs {
        let Some(args) = attr_call_args(attr, "schema") else {
            continue;
        };
        for part in split_top_level_commas(&args) {
            let mut scanner = RustScanner::new(&part);
            scanner.skip_ws_and_comments();
            let Some((key, _)) = scanner.read_ident() else {
                continue;
            };
            if key != "as" {
                continue;
            }
            scanner.skip_ws_and_comments();
            if scanner.peek() != Some(b'=') {
                continue;
            }
            scanner.bump();
            let mut segments = Vec::new();
            loop {
                scanner.skip_ws_and_comments();
                if scanner.peek() == Some(b'<') {
                    scanner.skip_angle_brackets();
                } else if let Some((ident, _)) = scanner.read_ident() {
                    segments.push(ident);
                } else if scanner.bump().is_none() {
                    break;
                }
            }
            if !segments.is_empty() {
                return Some(segments.join("."));
            }
        }
    }
    None
}

fn explicit_impl_schema_name(body: &str) -> Option<String> {
    let mut scanner = RustScanner::new(body);
    loop {
        scanner.skip_ws_and_comments();
        if scanner.try_read_raw_string().is_some()
            || scanner.try_read_quoted_string().is_some()
            || scanner.try_skip_char_literal()
        {
            continue;
        }
        if let Some((ident, _)) = scanner.read_ident() {
            if ident == "fn" {
                scanner.skip_ws_and_comments();
                if let Some((fn_name, _)) = scanner.read_ident()
                    && fn_name == "name"
                {
                    loop {
                        scanner.skip_ws_and_comments();
                        if scanner.try_read_raw_string().is_some()
                            || scanner.try_read_quoted_string().is_some()
                            || scanner.try_skip_char_literal()
                        {
                            continue;
                        }
                        let byte = scanner.peek()?;
                        if byte == b'{' {
                            let fn_body = scanner.read_balanced(b'{', b'}')?;
                            let mut fn_scanner = RustScanner::new(&fn_body);
                            loop {
                                fn_scanner.skip_ws_and_comments();
                                if let Some(lit) = fn_scanner
                                    .try_read_raw_string()
                                    .or_else(|| fn_scanner.try_read_quoted_string())
                                {
                                    return Some(lit);
                                }
                                if fn_scanner.try_skip_char_literal() {
                                    continue;
                                }
                                if fn_scanner.bump().is_none() {
                                    break;
                                }
                            }
                            return None;
                        }
                        if byte == b';' {
                            return None;
                        }
                        scanner.bump();
                    }
                }
            }
            continue;
        }
        if scanner.bump().is_none() {
            break;
        }
    }
    None
}

fn parse_impl_to_schema(scanner: &mut RustScanner<'_>, line: usize) -> Option<SchemaDecl> {
    scanner.skip_ws_and_comments();
    if scanner.peek() == Some(b'<') {
        scanner.skip_angle_brackets();
    }
    let mut before_for = Vec::new();
    let mut after_for = Vec::new();
    let mut seen_for = false;
    let mut in_where = false;
    loop {
        scanner.skip_ws_and_comments();
        if scanner.try_read_raw_string().is_some()
            || scanner.try_read_quoted_string().is_some()
            || scanner.try_skip_char_literal()
        {
            continue;
        }
        let byte = scanner.peek()?;
        if byte == b'{' || byte == b';' {
            break;
        }
        if byte == b'<' {
            scanner.skip_angle_brackets();
            continue;
        }
        if let Some((ident, _)) = scanner.read_ident() {
            if ident == "for" && !seen_for {
                seen_for = true;
            } else if ident == "where" {
                in_where = true;
            } else if !in_where {
                if seen_for {
                    after_for.push(ident);
                } else {
                    before_for.push(ident);
                }
            }
            continue;
        }
        scanner.bump();
    }
    if !seen_for || before_for.last().map(String::as_str) != Some("ToSchema") {
        return None;
    }
    let rust_type = after_for.last()?.clone();
    let body = if scanner.peek() == Some(b'{') {
        scanner.read_balanced(b'{', b'}').unwrap_or_default()
    } else {
        String::new()
    };
    let schema_name = explicit_impl_schema_name(&body).unwrap_or_else(|| rust_type.clone());
    Some(SchemaDecl {
        schema_name,
        rust_type,
        line,
    })
}

fn schema_declarations(source: &str) -> Vec<SchemaDecl> {
    let mut scanner = RustScanner::new(source);
    let mut pending_attrs = Vec::new();
    let mut decls = Vec::new();
    loop {
        scanner.skip_ws_and_comments();
        if scanner.try_read_raw_string().is_some()
            || scanner.try_read_quoted_string().is_some()
            || scanner.try_skip_char_literal()
        {
            pending_attrs.clear();
            continue;
        }
        let Some(byte) = scanner.peek() else {
            break;
        };
        if byte == b'#' {
            scanner.bump();
            scanner.skip_ws_and_comments();
            if scanner.peek() == Some(b'!') {
                scanner.bump();
                scanner.skip_ws_and_comments();
                if scanner.peek() == Some(b'[') {
                    let _ = scanner.read_balanced(b'[', b']');
                }
                continue;
            }
            if scanner.peek() == Some(b'[') {
                if let Some(attr) = scanner.read_balanced(b'[', b']') {
                    pending_attrs.push(attr);
                }
                continue;
            }
            pending_attrs.clear();
            continue;
        }
        if let Some((mut ident, mut ident_line)) = scanner.read_ident() {
            if attrs_has_cfg_test(&pending_attrs) {
                pending_attrs.clear();
                scanner.skip_item_after_cfg_test();
                continue;
            }
            if ident == "pub" {
                scanner.skip_ws_and_comments();
                if scanner.peek() == Some(b'(') {
                    let _ = scanner.read_balanced(b'(', b')');
                }
                scanner.skip_ws_and_comments();
                if let Some((next, next_line)) = scanner.read_ident() {
                    ident = next;
                    ident_line = next_line;
                } else {
                    pending_attrs.clear();
                    continue;
                }
            }
            if ident == "struct" || ident == "enum" {
                scanner.skip_ws_and_comments();
                if let Some((rust_type, type_line)) = scanner.read_ident()
                    && attrs_derive_to_schema(&pending_attrs)
                {
                    let schema_name =
                        attrs_schema_as(&pending_attrs).unwrap_or_else(|| rust_type.clone());
                    decls.push(SchemaDecl {
                        schema_name,
                        rust_type,
                        line: type_line,
                    });
                }
                pending_attrs.clear();
                continue;
            }
            if ident == "impl" {
                pending_attrs.clear();
                if let Some(decl) = parse_impl_to_schema(&mut scanner, ident_line) {
                    decls.push(decl);
                }
                continue;
            }
            pending_attrs.clear();
            continue;
        }
        pending_attrs.clear();
        scanner.bump();
    }
    decls
}

/// Types where a manual `impl ToSchema` deliberately delegates to a private view struct in the
/// same file so both Rust types represent one OpenAPI schema.
const DELEGATED_OPENAPI_SCHEMAS: [(&str, [&str; 2]); 1] = [(
    "Member",
    [
        "crates/core/src/access.rs:Member",
        "crates/core/src/access.rs:MemberView",
    ],
)];

/// Pre-existing OpenAPI schema-name collisions already on `main` outside this change. Any new
/// collision fails the test, and fixing either one here must drop its stale entry.
const PREEXISTING_SCHEMA_NAME_COLLISIONS: [(&str, [&str; 2]); 2] = [
    (
        "HistoryKind",
        [
            "crates/github/src/github_remediation_store.rs:HistoryKind",
            "crates/remediation/src/remediation_tasks/store.rs:HistoryKind",
        ],
    ),
    (
        "ReviewState",
        [
            "crates/audit/src/vendors.rs:ReviewState",
            "crates/controls/src/control_register.rs:ReviewState",
        ],
    ),
];

type SchemaOwners = BTreeMap<String, Vec<(String, String, usize)>>;

fn schema_name_collisions(
    owners: &SchemaOwners,
    allowed: &BTreeMap<&str, BTreeSet<&str>>,
) -> (Vec<String>, Vec<String>) {
    let mut collisions = Vec::new();
    for (schema_name, decls) in owners {
        if decls.len() <= 1 {
            continue;
        }
        let found: BTreeSet<String> = decls
            .iter()
            .map(|(file, rust_type, _)| format!("{file}:{rust_type}"))
            .collect();
        let matches_allowed = allowed.get(schema_name.as_str()).is_some_and(|expected| {
            decls.len() == expected.len()
                && found.len() == expected.len()
                && found.iter().all(|item| expected.contains(item.as_str()))
        });
        if !matches_allowed {
            let locations: Vec<String> = decls
                .iter()
                .map(|(file, rust_type, line)| format!("{file}:{line} ({rust_type})"))
                .collect();
            collisions.push(format!("{schema_name}: {}", locations.join(", ")));
        }
    }

    let mut stale = Vec::new();
    for (schema_name, expected) in allowed {
        let count = owners.get(*schema_name).map_or(0, Vec::len);
        if count != expected.len() {
            stale.push(format!(
                "{schema_name}: expected {} declarations, found {count}",
                expected.len()
            ));
        }
    }

    (collisions, stale)
}

#[test]
fn every_openapi_schema_name_belongs_to_one_type() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut owners = SchemaOwners::new();
    for file in api_production_files(root) {
        let relative = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let source = fs::read_to_string(&file).unwrap();
        for decl in schema_declarations(&source) {
            owners.entry(decl.schema_name).or_default().push((
                relative.clone(),
                decl.rust_type,
                decl.line,
            ));
        }
    }

    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let published = contract["components"]["schemas"].as_object().unwrap();
    let unrecognized: Vec<&String> = published
        .keys()
        .filter(|name| !owners.contains_key(*name))
        .collect();
    assert!(
        unrecognized.is_empty(),
        "OpenAPI contract published schema names not recognized by the ToSchema walker: \
         {unrecognized:?}"
    );

    let allowed: BTreeMap<&str, BTreeSet<&str>> = DELEGATED_OPENAPI_SCHEMAS
        .into_iter()
        .chain(PREEXISTING_SCHEMA_NAME_COLLISIONS)
        .map(|(name, pair)| (name, BTreeSet::from(pair)))
        .collect();

    let (collisions, stale) = schema_name_collisions(&owners, &allowed);
    assert!(
        collisions.is_empty() && stale.is_empty(),
        "OpenAPI schema name collisions found:\n{}\nStale allowlist entries:\n{}",
        collisions.join("\n"),
        stale.join("\n")
    );
}

#[test]
fn the_openapi_schema_name_check_finds_collisions_and_respects_schema_as() {
    let file_a = r##"
        // #[derive(ToSchema)]
        // pub struct CommentedOut;

        fn quotes(ch: char) -> bool {
            matches!(ch, '\'' | '"') || matches!(b'\'', b'\x27')
        }

        #[derive(Serialize, /* OpenAPI */ ToSchema)]
        pub enum ImportSource { Json, Csv }

        #[derive(Clone, Debug, Deserialize, utoipa::ToSchema)]
        #[schema(pattern = "[a-z]", /* alias */ as = VulnerabilityImportSource)]
        pub(crate) enum ScopedImportSource { ScannerImport }

        #[derive(
            Clone,
            Serialize,
            ToSchema, // trailing comment
        )]
        #[schema(as = nested::CollidingName<String>)]
        struct Aliased;

        #[cfg(not(any(test, feature = "bench")))]
        #[derive(ToSchema)]
        struct ProductionOnly {
            r#struct: String,
        }

        impl<T: Fn() -> i32> utoipa::ToSchema for CustomStatement<T> {
            fn name() /* comment { */ -> std::borrow::Cow<'static, str> {
                std::borrow::Cow::Borrowed(r#"CustomCoverageStatement"#)
            }
        }

        #[cfg(test)]
        #[derive(ToSchema)]
        struct TestOnlySchema;

        #[cfg(test)]
        mod tests {
            #[derive(ToSchema)]
            pub enum ImportSource { IgnoredInTests }
        }
    "##;
    let found: Vec<(String, String)> = schema_declarations(file_a)
        .into_iter()
        .map(|decl| (decl.schema_name, decl.rust_type))
        .collect();
    assert_eq!(
        found,
        vec![
            ("ImportSource".to_owned(), "ImportSource".to_owned()),
            (
                "VulnerabilityImportSource".to_owned(),
                "ScopedImportSource".to_owned()
            ),
            ("nested.CollidingName".to_owned(), "Aliased".to_owned()),
            ("ProductionOnly".to_owned(), "ProductionOnly".to_owned()),
            (
                "CustomCoverageStatement".to_owned(),
                "CustomStatement".to_owned()
            ),
        ]
    );

    let file_b = r#"
        #[derive(ToSchema)]
        pub enum ImportSource { ScannerImport }

        #[derive(ToSchema)]
        #[schema(as = ProductionOnly)]
        pub struct RenamedCollision;

        impl ToSchema for ManualCollision {
            fn name() -> std::borrow::Cow<'static, str> {
                std::borrow::Cow::Borrowed("CustomCoverageStatement")
            }
        }
    "#;
    let mut owners = SchemaOwners::new();
    for (file, source) in [("a.rs", file_a), ("b.rs", file_b)] {
        for decl in schema_declarations(source) {
            owners.entry(decl.schema_name).or_default().push((
                file.to_owned(),
                decl.rust_type,
                decl.line,
            ));
        }
    }

    // Without allowlist, all three kinds of collision (same name, #[schema(as = ...)], impl name)
    // are reported.
    let (collisions, stale) = schema_name_collisions(&owners, &BTreeMap::new());
    assert_eq!(collisions.len(), 3, "{collisions:?}");
    assert!(collisions.iter().any(|c| c.starts_with("ImportSource:")));
    assert!(collisions.iter().any(|c| c.starts_with("ProductionOnly:")));
    assert!(
        collisions
            .iter()
            .any(|c| c.starts_with("CustomCoverageStatement:"))
    );
    assert!(stale.is_empty());

    // Exact allowlist clears only that pair; a stale entry fails, and a 3rd colliding declaration
    // still fails even for an allowlisted name.
    let allowed = BTreeMap::from([
        (
            "ImportSource",
            BTreeSet::from(["a.rs:ImportSource", "b.rs:ImportSource"]),
        ),
        (
            "FixedCollision",
            BTreeSet::from(["a.rs:FixedCollision", "b.rs:FixedCollision"]),
        ),
    ]);
    let (collisions, stale) = schema_name_collisions(&owners, &allowed);
    assert_eq!(collisions.len(), 2, "{collisions:?}");
    assert!(!collisions.iter().any(|c| c.starts_with("ImportSource:")));
    assert_eq!(stale.len(), 1, "{stale:?}");
    assert!(stale[0].starts_with("FixedCollision:"));

    owners.get_mut("ImportSource").unwrap().push((
        "a.rs".to_owned(),
        "ImportSource".to_owned(),
        99,
    ));
    let (collisions, stale) = schema_name_collisions(&owners, &allowed);
    assert!(
        collisions.iter().any(|c| c.starts_with("ImportSource:")),
        "duplicate declaration in same file must still fail collision check: {collisions:?}"
    );
    assert!(stale.iter().any(|s| s.starts_with("ImportSource:")));
}

#[test]
fn openapi_schema_shapes_keep_import_source_import_pack_and_vulnerability_import_source_distinct() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let schemas = contract["components"]["schemas"].as_object().unwrap();

    let import_source = schemas
        .get("ImportSource")
        .expect("ImportSource schema must exist");
    let variants = import_source["oneOf"]
        .as_array()
        .expect("ImportSource must remain the framework-pack oneOf union");
    assert_eq!(
        variants.len(),
        3,
        "ImportSource must have JSON, CSV and publisher-file arms"
    );
    let json_arm = variants
        .iter()
        .find(|variant| variant["properties"]["format"]["enum"] == json!(["json"]))
        .expect("ImportSource must include the json variant");
    assert_eq!(json_arm["required"], json!(["content", "format"]));
    let csv_arm = variants
        .iter()
        .find(|variant| variant["properties"]["format"]["enum"] == json!(["csv"]))
        .expect("ImportSource must include the csv variant");
    assert_eq!(
        csv_arm["required"],
        json!([
            "content",
            "framework",
            "name",
            "edition",
            "sourceNote",
            "licenceNote",
            "format"
        ])
    );

    let publisher_arm = variants
        .iter()
        .find(|variant| variant["properties"]["format"]["enum"] == json!(["publisher"]))
        .expect("ImportSource must include the publisher variant");
    assert_eq!(
        publisher_arm["required"],
        json!(["publisher", "content", "format"])
    );

    let import_pack = schemas
        .get("ImportPack")
        .expect("ImportPack schema must exist");
    assert_eq!(
        import_pack["allOf"],
        json!([
            { "$ref": "#/components/schemas/WriteBinding" },
            { "$ref": "#/components/schemas/ImportSource" }
        ])
    );

    let vuln_source = schemas
        .get("VulnerabilityImportSource")
        .expect("VulnerabilityImportSource schema must exist");
    assert_eq!(vuln_source["type"], json!("string"));
    assert_eq!(
        vuln_source["enum"],
        json!(["scanner_import", "penetration_test"])
    );

    for schema_name in [
        "PreviewVulnerabilityImport",
        "ApplyVulnerabilityImport",
        "VulnerabilityImportPreview",
        "VulnerabilityImportResult",
    ] {
        let schema = schemas
            .get(schema_name)
            .unwrap_or_else(|| panic!("{schema_name} schema must exist"));
        assert_eq!(
            schema["properties"]["source"]["$ref"],
            json!("#/components/schemas/VulnerabilityImportSource"),
            "{schema_name}.source must reference VulnerabilityImportSource"
        );
    }
}

mod platform;
mod saml;
mod signup;
