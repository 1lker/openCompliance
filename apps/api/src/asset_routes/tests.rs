use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, Utc};
use open_compliance_connectors::{
    asset_inventory::{self, Kind, Observed, Source},
    connector_contract::Provider,
};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, export_csv, import_csv, outcomes, sign_in},
};

const ASSETS: &str = "/api/assets";
const RISKS: &str = "/api/program/risks";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

/// Changes an asset on the version it has now, unless `body` names another.
async fn put(app: &Router, path: &str, cookie: &str, mut body: Value) -> (StatusCode, Value) {
    if body.get("expectedChangedAt").is_none() {
        let (_, read) = call(app, path, Some(cookie), None).await;
        body["expectedChangedAt"] = read["asset"]["changedAt"].clone();
    }
    put_as(app, path, cookie, body).await
}

async fn put_as(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sync(pool: &PgPool, workspace: &str, repositories: &[(&str, &str)]) {
    let listing: Vec<Observed> = repositories
        .iter()
        .map(|(id, name)| Observed {
            provider_id: (*id).into(),
            name: (*name).into(),
            details: Map::new(),
        })
        .collect();
    let mut tx = pool.begin().await.unwrap();
    asset_inventory::reconcile(
        &mut tx,
        workspace,
        Source {
            provider: Provider::Github,
            source: "77",
            kind: Kind::Repository,
        },
        Utc::now(),
        Some(&listing),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn names(list: &Value) -> Vec<&str> {
    list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn members_decide_owner_scope_and_review_and_only_program_roles_read_assets() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "omar", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "rae", Role::Reviewer).await;
    let participant = sign_in(&pool, &app, &workspace, "sam", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "fay", Role::Operator).await;

    sync(
        &pool,
        &workspace,
        &[("1", "northwind/api"), ("2", "northwind/web")],
    )
    .await;
    let (status, list) = call(&app, ASSETS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(names(&list), vec!["northwind/api", "northwind/web"]);
    assert_eq!(list["counts"]["repositories"], 2);
    assert_eq!(list["counts"]["unowned"], 2);
    assert_eq!(list["counts"]["unscoped"], 2);
    assert_eq!(list["syncs"][0]["complete"], true);
    let api = list["assets"][0]["id"].as_str().unwrap().to_owned();
    assert!(list["assets"][0]["owner"].is_null());

    // Reviewers and participants are refused; another workspace's asset reads as missing.
    for cookie in [&reviewer, &participant] {
        let (status, body) = call(&app, ASSETS, Some(cookie), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    let (status, missing) = call(&app, &format!("{ASSETS}/999999999"), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, foreign_read) = call(&app, &format!("{ASSETS}/{api}"), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_read, missing);

    // Assigning an owner and classification tags to a repository is recorded in its history;
    // the scope entry is for the manual system below.
    let (status, scope) = call(
        &app,
        "/api/program/scope",
        Some(&operator),
        Some(
            json!({"workspaceId": workspace, "memberId": "priya", "requestId": "scope-1",
            "kind": "system", "name": "Checkout", "description": "Synthetic checkout system"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope}");
    let scope_id = scope["entry"]["id"].as_str().unwrap().to_owned();
    let (status, updated) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"ownerMemberId": "omar", "classification": ["Production", "production"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["asset"]["owner"]["id"], "omar");
    // An older version than the saved one, or none, is refused, so nobody's change is written over.
    let before = updated["asset"]["firstSeenAt"].clone();
    for (version, answer) in [
        (before, (StatusCode::CONFLICT, "revision_changed")),
        (
            Value::Null,
            (StatusCode::BAD_REQUEST, "expected_changed_at_required"),
        ),
    ] {
        let (status, refused) = put(
            &app,
            &format!("{ASSETS}/{api}"),
            &operator,
            json!({"classification": [], "expectedChangedAt": version}),
        )
        .await;
        assert_eq!((status, refused["error"].as_str().unwrap()), answer);
    }
    assert_eq!(updated["asset"]["classification"], json!(["production"]));
    let events: Vec<&str> = updated["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert!(events.contains(&"owner_assigned"), "{events:?}");
    assert!(events.contains(&"classified"), "{events:?}");
    assert_eq!(events.last(), Some(&"appeared"));
    let owner_event = updated["history"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["event"] == "owner_assigned")
        .unwrap();
    assert_eq!(owner_event["member"]["id"], "priya");

    // An owner outside the workspace, or a description on a provider asset, is refused.
    let (status, _) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"ownerMemberId": "fay", "classification": []}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = put(
        &app,
        &format!("{ASSETS}/{api}"),
        &operator,
        json!({"classification": [], "description": "Not for a repository"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A manual system past its review date is listed as due, and a retry records it once.
    let yesterday = Utc::now().date_naive() - Days::new(1);
    let manual = json!({"requestId": "system-1", "name": "Payroll spreadsheet",
        "description": "Kept by finance", "classification": ["confidential"],
        "reviewDueOn": yesterday.to_string()});
    let (status, recorded) = call(&app, ASSETS, Some(&operator), Some(manual.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    let (status, again) = call(&app, ASSETS, Some(&operator), Some(manual)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(recorded["asset"]["id"], again["asset"]["id"]);
    assert_eq!(recorded["asset"]["kind"], "system");

    // A scope entry assigned to a manual system is recorded in its history.
    let system = recorded["asset"]["id"].as_str().unwrap().to_owned();
    let (status, scoped) = put(
        &app,
        &format!("{ASSETS}/{system}"),
        &operator,
        json!({"scopeEntryId": scope_id, "classification": ["confidential"],
            "description": "Kept by finance", "reviewDueOn": yesterday.to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scoped}");
    assert_eq!(scoped["asset"]["scopeEntry"]["name"], "Checkout");
    assert_eq!(scoped["history"][0]["event"], "scope_assigned", "{scoped}");
    let (status, due) = call(
        &app,
        &format!("{ASSETS}?attention=review_due"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{due}");
    assert_eq!(names(&due), vec!["Payroll spreadsheet"]);
    assert_eq!(due["counts"]["reviewDue"], 1);
    assert_eq!(due["assets"][0]["reviewOverdue"], true);

    // A retired asset stays retired when a sync lists it again.
    let web = list["assets"][1]["id"].as_str().unwrap().to_owned();
    let (status, retired) = call(
        &app,
        &format!("{ASSETS}/{web}/retire"),
        Some(&operator),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    assert_eq!(retired["asset"]["state"], "retired");
    assert_eq!(retired["asset"]["reviewOverdue"], false);
    sync(
        &pool,
        &workspace,
        &[("1", "northwind/api"), ("2", "northwind/web")],
    )
    .await;
    let (_, after) = call(&app, &format!("{ASSETS}/{web}"), Some(&operator), None).await;
    assert_eq!(after["asset"]["state"], "retired");
    let (status, refused) = put(
        &app,
        &format!("{ASSETS}/{web}"),
        &operator,
        json!({"classification": []}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");

    // Activity names the asset each event is about.
    let (status, activity) = call(&app, "/api/workspace/activity", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let named: Vec<(&str, &str, &str)> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"].as_str().unwrap().starts_with("asset_"))
        .map(|event| {
            let record = &event["programRecord"];
            (
                event["kind"].as_str().unwrap(),
                record["id"].as_str().unwrap(),
                record["displayName"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            ("asset_retired", web.as_str(), "northwind/web"),
            ("asset_updated", system.as_str(), "Payroll spreadsheet"),
            ("asset_recorded", system.as_str(), "Payroll spreadsheet"),
            ("asset_updated", api.as_str(), "northwind/api"),
        ]
    );

    let mut tx = pool.begin().await.unwrap();
    let source = Source {
        provider: Provider::Aws,
        source: "210987654321/eu-central-1/S3",
        kind: Kind::System,
    };
    let now = Utc::now();
    let mut bucket = Observed {
        provider_id: "arn:aws:s3:::example-archive".into(),
        name: "example-archive".into(),
        details: Map::from_iter([
            ("service".into(), json!("S3")),
            ("region".into(), json!("eu-central-1")),
        ]),
    };
    for days in [0, 1] {
        bucket
            .details
            .insert("ownerTag".into(), json!(format!("team-{days}")));
        bucket
            .details
            .insert("tags".into(), json!([format!("Project=example-{days}")]));
        asset_inventory::reconcile(
            &mut tx,
            &workspace,
            source,
            now + Days::new(days),
            Some(std::slice::from_ref(&bucket)),
        )
        .await
        .unwrap();
    }
    // A tag-only refresh updates the record without leaving an empty history event.
    // A later change to a visible detail still records both stripped snapshots.
    bucket
        .details
        .insert("resourceId".into(), json!("example-archive"));
    asset_inventory::reconcile(
        &mut tx,
        &workspace,
        source,
        now + Days::new(2),
        Some(std::slice::from_ref(&bucket)),
    )
    .await
    .unwrap();
    for (days, listing) in [(3, None), (4, Some(&[][..])), (40, Some(&[][..]))] {
        asset_inventory::reconcile(&mut tx, &workspace, source, now + Days::new(days), listing)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let path = format!("{ASSETS}?source=aws");
    let (_, aws) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(names(&aws), vec!["example-archive"]);
    assert_eq!(aws["assets"][0]["state"], "not_seen");
    assert!(aws["assets"][0]["details"].get("tags").is_none());
    let id = aws["assets"][0]["id"].as_str().unwrap();
    let cloud_system = id.to_owned();
    let (_, detail) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(
        detail["asset"]["details"]["tags"],
        json!(["Project=example-1"])
    );
    assert!(!detail["history"].to_string().contains("Project=example-"));
    assert_eq!(detail["history"].as_array().unwrap().len(), 3);
    let change = &detail["history"][1];
    assert_eq!(change["event"], "changed");
    assert_eq!(
        change["before"]["details"],
        json!({"service": "S3", "region": "eu-central-1"})
    );
    assert_eq!(
        change["after"]["details"],
        json!({"service": "S3", "region": "eu-central-1", "resourceId": "example-archive"})
    );
    let (_, other) = call(&app, &path, Some(&foreign), None).await;
    assert_eq!(other["matching"], 0);
    let (status, hidden) = call(&app, &format!("{ASSETS}/{id}"), Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(hidden, missing);

    // Only an approver of the workspace leaves a resource out of the tests, with a reason. What its
    // source lists again after it was gone, or as another resource, is tested again.
    let tests = format!("{ASSETS}/{id}/tests");
    let leave = json!({"tested": false, "reason": "A trial bucket."});
    let decide = |path: String, cookie: String, body: Value| {
        let app = app.clone();
        async move { put_as(&app, &path, &cookie, body).await }
    };
    let (status, _) = decide(tests.clone(), reviewer.clone(), leave.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, hidden) = decide(tests.clone(), foreign.clone(), leave.clone()).await;
    assert_eq!((status, &hidden), (StatusCode::NOT_FOUND, &missing));
    let repository = decide(
        format!("{ASSETS}/{api}/tests"),
        operator.clone(),
        leave.clone(),
    );
    assert_eq!(repository.await.0, StatusCode::CONFLICT);
    let gone = decide(tests.clone(), operator.clone(), leave.clone()).await;
    assert_eq!(gone.0, StatusCode::CONFLICT, "{}", gone.1);
    // What AWS lists on a later day: the bucket with this resource ID, or nothing.
    let listed_on = |days: u64, resource: Option<&'static str>| {
        let (pool, workspace, mut bucket) = (pool.clone(), workspace.clone(), bucket.clone());
        async move {
            let rows: Vec<Observed> = resource
                .map(|id| {
                    bucket.details.insert("resourceId".into(), json!(id));
                    bucket
                })
                .into_iter()
                .collect();
            let mut connection = pool.acquire().await.unwrap();
            let at = now + Days::new(days);
            asset_inventory::reconcile(&mut connection, &workspace, source, at, Some(&rows))
                .await
                .unwrap();
        }
    };
    listed_on(41, Some("example-archive")).await;
    let (status, _) = decide(tests.clone(), operator.clone(), json!({"tested": false})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, left_out) = decide(tests.clone(), operator.clone(), leave.clone()).await;
    assert_eq!(status, StatusCode::OK, "{left_out}");
    let decision = &left_out["tests"]["leftOut"];
    assert_eq!(decision["reason"], "A trial bucket.");
    assert_eq!(decision["decidedBy"]["id"], "priya");
    let (_, tested) = decide(tests.clone(), operator.clone(), json!({"tested": true})).await;
    assert_eq!(tested["tests"]["leftOut"], Value::Null);
    assert!(tested["history"].to_string().contains("tested_again"));
    decide(tests.clone(), operator.clone(), leave.clone()).await;
    listed_on(42, Some("example-archive")).await;
    let (_, same) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(same["tests"]["leftOut"]["reason"], "A trial bucket.");
    listed_on(43, Some("another-archive")).await;
    let (_, replaced) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(replaced["tests"]["leftOut"], Value::Null);
    decide(tests.clone(), operator.clone(), leave).await;
    listed_on(44, None).await;
    listed_on(45, Some("another-archive")).await;
    let (_, returned) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(returned["tests"]["leftOut"], Value::Null);

    // The filters and the file read one workspace, and find a system by its cloud account and type.
    let place = "?account=210987654321&region=eu-central-1&type=storage";
    let (_, stored) = call(&app, &format!("{ASSETS}{place}"), Some(&operator), None).await;
    assert_eq!(names(&stored), vec!["example-archive"]);
    assert_eq!(
        stored["facets"]["types"],
        json!([{"source": "aws", "type": "storage", "count": 1}])
    );
    let file = export_csv(&app, &format!("{ASSETS}/export{place}"), &operator).await;
    assert_eq!(file.lines().count(), 2, "{file}");
    assert!(file.contains("example-archive"), "{file}");
    assert_eq!(
        export_csv(&app, &format!("{ASSETS}/export"), &foreign)
            .await
            .lines()
            .count(),
        1
    );

    // A batch changes nothing when one of its assets is missing or another workspace's. It skips
    // what a single change would refuse, and a retry gets the first answer.
    let batch = |field: &str, value: &str, request: &str, ids: &[&str]| {
        json!({"workspaceId": workspace, "memberId": "priya", "requestId": request,
            "assetIds": ids, field: value})
    };
    let owners = format!("{ASSETS}/reassign-owner");
    let mut taken = batch("ownerMemberId", "fay", "taken", &[id]);
    taken["workspaceId"] = json!(foreign_workspace);
    taken["memberId"] = json!("fay");
    let (status, refused) = call(&app, &owners, Some(&foreign), Some(taken)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(refused, missing);
    let partly = batch("ownerMemberId", "omar", "partly", &[id, "999999999"]);
    let (status, _) = call(&app, &owners, Some(&operator), Some(partly)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, untouched) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(untouched, returned);
    let owned = batch("ownerMemberId", "omar", "owners", &[&api, &web, id]);
    let (status, first) = call(&app, &owners, Some(&operator), Some(owned.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["updated"], json!([{"id": id}]));
    assert_eq!(
        first["skipped"],
        json!([{"id": api, "reason": "unchanged"}, {"id": web, "reason": "retired"}])
    );
    let (status, again) = call(&app, &owners, Some(&operator), Some(owned)).await;
    assert_eq!((status, &again), (StatusCode::OK, &first));
    let scopes = batch(
        "scopeEntryId",
        &scope_id,
        "scopes",
        &[&api, &web, &system, id],
    );
    let scope_path = format!("{ASSETS}/assign-scope");
    let (status, placed) = call(&app, &scope_path, Some(&operator), Some(scopes)).await;
    assert_eq!(status, StatusCode::CREATED, "{placed}");
    assert_eq!(placed["updated"], json!([{"id": id}]));
    assert_eq!(
        placed["skipped"],
        json!([{"id": api, "reason": "decided_on_github"}, {"id": web, "reason": "retired"},
            {"id": system, "reason": "unchanged"}])
    );
    let (_, decided) = call(&app, &format!("{ASSETS}/{id}"), Some(&operator), None).await;
    assert_eq!(decided["asset"]["owner"]["id"], "omar");
    assert_eq!(decided["asset"]["scopeEntry"]["id"], scope_id);
    let events = |detail: &Value| {
        let history = detail["history"].as_array().unwrap().iter();
        let mut events: Vec<String> = history.map(|entry| entry["event"].to_string()).collect();
        events.sort();
        events
    };
    let mut expected = events(&returned);
    expected.extend([
        json!("owner_assigned").to_string(),
        json!("scope_assigned").to_string(),
    ]);
    expected.sort();
    assert_eq!(events(&decided), expected);

    // An imported file adds the systems that are missing, names what is wrong with a row by its
    // line, and leaves what is recorded, retired or listed by a connector as it is.
    let file = json!({"workspaceId": workspace, "memberId": "priya", "defaultReviewDueOn": "2027-06-01",
        "csv": "name,owner,scope,tags,next_review_on\n\
            Ledger,omar,checkout,\"Production, internal\",\n\
            payroll  SPREADSHEET,,,,\n\
            northwind/web,,,,\n\
            Badge printer,rae,Nowhere,,31/12/2026\n\
            ledger,,,,\n"});
    let preview = import_csv(&app, &format!("{ASSETS}/import"), &operator, &file, 1).await;
    assert_eq!(
        outcomes(&preview),
        ["new", "existing", "existing", "problem", "problem"]
    );
    assert_eq!(preview["rows"][1]["existing"]["id"], system);
    let wrong = &preview["rows"][3];
    assert_eq!(wrong["line"], 5);
    assert_eq!(wrong["problems"][0]["code"], "unknown");
    assert_eq!(wrong["problems"][1]["code"], "invalid_date");
    assert_eq!(preview["rows"][4]["problems"][0]["line"], 2);
    let (_, ledger) = call(&app, &format!("{ASSETS}?q=ledger"), Some(&operator), None).await;
    assert_eq!(names(&ledger), vec!["Ledger"]);
    assert_eq!(ledger["assets"][0]["owner"]["id"], "omar");
    assert_eq!(ledger["assets"][0]["scopeEntry"]["name"], "Checkout");
    let (_, kept) = call(&app, &format!("{ASSETS}/{system}"), Some(&operator), None).await;
    assert_eq!(kept, scoped);

    // A risk and an asset are linked from either side, by program management alone. The link tells nobody
    // else about the asset or the risk, and another workspace's records read as missing ones.
    let risk = |workspace: &str, member: &str, request: &str, title: &str| {
        json!({"workspaceId": workspace, "memberId": member, "requestId": request, "title": title,
            "riskStatement": "Synthetic statement.", "ownerMemberId": member})
    };
    let (_, lost) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(risk(&workspace, "priya", "risk-1", "Payroll data is lost")),
    )
    .await;
    let lost = lost["risk"]["id"].as_str().unwrap().to_owned();
    let (_, other) = call(
        &app,
        RISKS,
        Some(&foreign),
        Some(risk(&foreign_workspace, "fay", "risk-1", "Foreign risk")),
    )
    .await;
    let other = other["risk"]["id"].as_str().unwrap().to_owned();
    let of_risk = format!("{RISKS}/{lost}/assets");
    let of_asset = format!("{ASSETS}/{system}/risks");
    let assets = |ids: &[&str]| Some(json!({ "assetIds": ids }));
    let risks = |ids: &[&str]| Some(json!({ "riskIds": ids }));
    for cookie in [&reviewer, &participant] {
        for path in [&of_risk, &of_asset] {
            let (status, _) = call(&app, path, Some(cookie), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        let (status, _) = call(&app, &of_risk, Some(cookie), assets(&[&system])).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let hidden = (StatusCode::NOT_FOUND, missing.clone());
    for (path, cookie, body) in [
        (&of_risk, &foreign, None),
        (&of_asset, &foreign, None),
        (&of_risk, &foreign, assets(&[&system])),
        (&of_asset, &foreign, risks(&[&other])),
        (
            &format!("{RISKS}/{other}/assets"),
            &foreign,
            assets(&[&system]),
        ),
        (&of_asset, &operator, risks(&[&lost, &other])),
        (&of_risk, &operator, assets(&[&system, "999999999"])),
    ] {
        assert_eq!(call(&app, path, Some(cookie), body).await, hidden, "{path}");
    }
    let (status, retired) = call(&app, &of_risk, Some(&operator), assets(&[&system, &web])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{retired}");
    let (_, none) = call(&app, &of_risk, Some(&operator), None).await;
    assert_eq!(none["links"], json!([]), "a refused request links nothing");

    let (status, linked) = call(
        &app,
        &of_risk,
        Some(&operator),
        assets(&[&system, &api, &cloud_system]),
    )
    .await;
    assert_eq!((status, &linked["changed"]), (StatusCode::OK, &json!(3)));
    let (status, again) = call(&app, &of_asset, Some(&operator), risks(&[&lost])).await;
    assert_eq!((status, &again["changed"]), (StatusCode::OK, &json!(0)));
    let (_, listed) = call(&app, &of_risk, Some(&operator), None).await;
    let link = |asset: &str| {
        let links = listed["links"].as_array().unwrap();
        links.iter().find(|link| link["assetId"] == asset).unwrap()
    };
    assert_eq!(link(&system)["name"], "Payroll spreadsheet");
    assert_eq!(link(&system)["linkedBy"]["id"], "priya");
    assert_eq!(link(&cloud_system)["region"], "eu-central-1");
    assert_eq!(link(&cloud_system)["account"], "210987654321");
    for private in [
        "description",
        "details",
        "classification",
        "owner",
        "ownerTag",
        "tags",
    ] {
        for asset in [&system, &cloud_system] {
            assert!(link(asset).get(private).is_none(), "{private}");
        }
    }
    let (_, listed) = call(&app, &of_asset, Some(&operator), None).await;
    assert_eq!(listed["links"][0]["title"], "Payroll data is lost");
    let (_, register) = call(&app, &format!("{RISKS}/{lost}"), Some(&operator), None).await;
    assert!(!register.to_string().contains("Payroll spreadsheet"));

    // An administrator who does not manage the program reads the asset, not the risk.
    let admin = sign_in(&pool, &app, &workspace, "ada", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['administrator']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'ada'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let record = format!("{ASSETS}/{system}");
    let (status, seen) = call(&app, &record, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["history"][0]["event"], "risk_linked");
    assert!(!seen.to_string().contains("Payroll data is lost"));
    for path in [&of_risk, &of_asset] {
        let (status, _) = call(&app, path, Some(&admin), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    let unlink = |asset: &str, cookie: &str| {
        let request = Request::delete(format!("{of_risk}/{asset}"))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap().status() }
    };
    assert_eq!(unlink(&system, &foreign).await, StatusCode::NOT_FOUND);
    assert_eq!(unlink(&system, &admin).await, StatusCode::FORBIDDEN);
    assert_eq!(unlink(&system, &operator).await, StatusCode::OK);
    let (_, ended) = call(&app, &record, Some(&operator), None).await;
    assert_eq!(ended["history"][0]["event"], "risk_unlinked");
    assert_eq!(ended["history"][0]["risk"]["title"], "Payroll data is lost");
    let (_, told) = call(
        &app,
        &format!("{RISKS}/{lost}/revisions"),
        Some(&operator),
        None,
    )
    .await;
    let told = told["assetLinks"].as_array().unwrap();
    assert_eq!(told.len(), 4, "every link and the one that ended");
    assert_eq!(told[0]["linked"], false);
    assert_eq!(told[0]["name"], "Payroll spreadsheet");
    let (_, left) = call(&app, &of_risk, Some(&operator), None).await;
    assert_eq!(left["links"].as_array().unwrap().len(), 2);

    // A closed risk keeps the links it was closed with.
    let (status, closed) = call(
        &app,
        &format!("{RISKS}/{lost}/close"),
        Some(&operator),
        Some(
            json!({"workspaceId": workspace, "memberId": "priya", "requestId": "close-1",
            "expectedRevision": 1, "reason": "Synthetic reason."}),
        ),
    )
    .await;
    assert!(status.is_success(), "{closed}");
    let (status, refused) = call(&app, &of_risk, Some(&operator), assets(&[&system])).await;
    assert_eq!(
        (status, &refused["error"]),
        (StatusCode::CONFLICT, &json!("risk_closed"))
    );
    assert_eq!(unlink(&api, &operator).await, StatusCode::CONFLICT);
}
