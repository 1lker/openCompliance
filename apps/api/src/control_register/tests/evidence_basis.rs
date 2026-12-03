use std::{borrow::Cow, collections::BTreeSet};

use super::*;
use crate::control_register::{
    PAGE_SIZE,
    starter_controls::library::{self, LibraryEntry},
};

const ADOPTIONS: &str = "/api/starter-controls/adoptions";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
const ISO: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";
const PACKS: [(&str, &str); 2] = [("aicpa-soc2-security", "2017"), ("iso-iec-27001", "2022")];
const AUTOMATED: &str = "automated_rule";
const GITHUB_RULE: &str = "github.change-approval@1";
const GOOGLE_RULE: &str = "google-workspace.selected-super-admin-2sv@1";
const CATEGORIES: [&str; 4] = [AUTOMATED, "recurring_manual_evidence", "policy", "record"];

async fn setup() -> (PgPool, Router) {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    (pool, app)
}

fn definition(workspace: &str, request: &str, title: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": request, "title": title,
        "objective": "Keep the evidence this control needs.", "scope": "Production systems",
        "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2027-03-01"
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

/// Every control of the register, following the page cursor; the number of pages read is
/// returned with them.
async fn register(app: &Router, cookie: &str, category: Option<&str>) -> (Vec<Value>, usize) {
    let mut controls = Vec::new();
    let mut before: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut query = Vec::new();
        if let Some(category) = category {
            query.push(format!("evidenceCategory={category}"));
        }
        if let Some(before) = &before {
            query.push(format!("before={before}"));
        }
        let path = if query.is_empty() {
            CONTROLS.to_owned()
        } else {
            format!("{CONTROLS}?{}", query.join("&"))
        };
        let (status, page) = call(app, &path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        pages += 1;
        controls.extend(page["controls"].as_array().unwrap().iter().cloned());
        match page["nextBefore"].as_str() {
            Some(next) => before = Some(next.to_owned()),
            None => return (controls, pages),
        }
    }
}

fn titles(controls: &[Value]) -> BTreeSet<String> {
    controls
        .iter()
        .map(|control| control["title"].as_str().unwrap().to_owned())
        .collect()
}

async fn activate(app: &Router, cookie: &str, workspace: &str, pack: &str) {
    let (status, body) = call(
        app,
        &format!("{pack}/activation"),
        Some(cookie),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("activate-{}", pack.len()),"active":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Library entries that map to either pack.
fn offered() -> Vec<&'static LibraryEntry> {
    library::shipped()
        .ok()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| {
            PACKS
                .iter()
                .any(|(framework, edition)| !entry.codes(framework, edition).is_empty())
        })
        .collect()
}

fn titles_with(entries: &[&LibraryEntry], category: &str) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|entry| json!(entry.evidence_type) == category)
        .map(|entry| entry.title.clone())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopted_starter_controls_keep_their_category_and_rule_and_the_register_filters_by_category()
 {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    activate(&app, &operator, &workspace, ISO).await;
    let entries = offered();
    let adoption = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-all",
        "libraryVersion": library::shipped().ok().unwrap().version,
        "packs": PACKS.iter().map(|(framework, edition)| json!({"framework": framework, "edition": edition})).collect::<Vec<_>>(),
        "entryIds": entries.iter().map(|entry| entry.id.as_str()).collect::<Vec<_>>(),
        "ownerMemberId": "operator"
    });
    let (status, adopted) = call(&app, ADOPTIONS, Some(&operator), Some(adoption)).await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let (status, written) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(definition(
            &workspace,
            "by-hand",
            "Visitor log review",
            json!({}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{written}");
    assert_eq!(written["control"]["evidenceCategory"], Value::Null);
    assert_eq!(written["control"]["automatedRule"], Value::Null);

    // Acceptance 1: every adopted control carries its library entry's category and rule.
    let (controls, _) = register(&app, &operator, None).await;
    assert_eq!(controls.len(), entries.len() + 1);
    for entry in &entries {
        let control = controls
            .iter()
            .find(|control| control["title"] == entry.title.as_str())
            .unwrap();
        assert_eq!(control["evidenceCategory"], json!(entry.evidence_type));
        assert_eq!(control["automatedRule"], json!(entry.automated_rule));
        assert_eq!(control["revision"], 1);
    }
    let two_step = controls
        .iter()
        .find(|control| control["title"] == "Two-step verification for administrators")
        .unwrap();
    assert_eq!(two_step["evidenceCategory"], AUTOMATED);
    assert_eq!(two_step["automatedRule"], GOOGLE_RULE);
    let approval = controls
        .iter()
        .find(|control| control["title"] == "Independent approval of production changes")
        .unwrap();
    assert_eq!(approval["automatedRule"], GITHUB_RULE);

    // Acceptance 4: a filter returns exactly the matching controls, across pages.
    for category in CATEGORIES {
        let expected = titles_with(&entries, category);
        let (matching, pages) = register(&app, &operator, Some(category)).await;
        assert_eq!(titles(&matching), expected, "{category}");
        assert_eq!(matching.len(), expected.len(), "{category}");
        assert_eq!(
            pages,
            expected.len().div_ceil(PAGE_SIZE).max(1),
            "{category}"
        );
    }
    let (uncategorised, _) = register(&app, &operator, Some("no_category")).await;
    assert_eq!(
        titles(&uncategorised),
        BTreeSet::from(["Visitor log review".to_owned()])
    );
    assert!(controls.len() > PAGE_SIZE);
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}?evidenceCategory=other"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Another workspace and a reviewer read none of it.
    assert_eq!(register(&app, &foreign, None).await.0, Vec::<Value>::new());
    assert_eq!(
        register(&app, &foreign, Some(AUTOMATED)).await.0,
        Vec::<Value>::new()
    );
    assert_eq!(call(&app, CONTROLS, Some(&reviewer), None).await, hidden);
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}?evidenceCategory={AUTOMATED}"),
            Some(&reviewer),
            None
        )
        .await,
        hidden
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn editing_the_category_records_a_revision_and_earlier_revisions_keep_their_value() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(definition(
            &workspace,
            "created",
            "Access reviews",
            json!({"evidenceCategory": "policy"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let revisions = format!("{CONTROLS}/{id}/revisions");
    let revise = |request: &str, expected: i32, extra: Value| {
        let mut body = definition(&workspace, request, "Access reviews", extra);
        body["expectedRevision"] = json!(expected);
        body
    };

    // Acceptance 3: a new category is a new revision; the first keeps its value.
    let (status, second) = call(
        &app,
        &revisions,
        Some(&operator),
        Some(revise(
            "to-recurring",
            1,
            json!({"evidenceCategory": "recurring_manual_evidence"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["control"]["revision"], 2);
    assert_eq!(
        second["control"]["evidenceCategory"],
        "recurring_manual_evidence"
    );
    let (status, third) = call(
        &app,
        &revisions,
        Some(&operator),
        Some(revise(
            "to-automated",
            2,
            json!({"evidenceCategory": AUTOMATED, "automatedRule": GITHUB_RULE}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{third}");
    let (_, history) = call(&app, &revisions, Some(&operator), None).await;
    let history: Vec<(i64, Value, Value)> = history["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|revision| {
            (
                revision["revision"].as_i64().unwrap(),
                revision["evidenceCategory"].clone(),
                revision["automatedRule"].clone(),
            )
        })
        .collect();
    assert_eq!(
        history,
        vec![
            (3, json!(AUTOMATED), json!(GITHUB_RULE)),
            (2, json!("recurring_manual_evidence"), Value::Null),
            (1, json!("policy"), Value::Null),
        ]
    );
    // The register and the filter read the current revision only.
    let (current, _) = register(&app, &operator, None).await;
    assert_eq!(current[0]["evidenceCategory"], AUTOMATED);
    assert_eq!(register(&app, &operator, Some("policy")).await.0.len(), 0);
    assert_eq!(
        register(&app, &operator, Some("recurring_manual_evidence"))
            .await
            .0
            .len(),
        0
    );
    assert_eq!(register(&app, &operator, Some(AUTOMATED)).await.0.len(), 1);

    // A rule must be one this release knows and belongs only to the automated category.
    for (request, extra, error) in [
        (
            "unknown-rule",
            json!({"evidenceCategory": AUTOMATED, "automatedRule": "github.change-approval@9"}),
            "automated_rule_unknown",
        ),
        (
            "unknown-rule-without-category",
            json!({"automatedRule": "github.retired-branch-protection@1"}),
            "automated_rule_unknown",
        ),
        (
            "missing-rule",
            json!({"evidenceCategory": AUTOMATED}),
            "automated_rule_required",
        ),
        (
            "rule-on-policy",
            json!({"evidenceCategory": "policy", "automatedRule": GITHUB_RULE}),
            "invalid_request",
        ),
        (
            "unknown-category",
            json!({"evidenceCategory": "spreadsheet"}),
            "invalid_request",
        ),
    ] {
        assert_eq!(
            call(
                &app,
                &revisions,
                Some(&operator),
                Some(revise(request, 3, extra))
            )
            .await,
            (StatusCode::BAD_REQUEST, json!({"error": error})),
            "{request}"
        );
    }
    let (_, unchanged) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(unchanged["revisions"].as_array().unwrap().len(), 3);

    // Clearing the category is a revision too, and the control then has none.
    let (status, cleared) = call(
        &app,
        &revisions,
        Some(&operator),
        Some(revise("cleared", 3, json!({}))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cleared}");
    assert_eq!(cleared["control"]["evidenceCategory"], Value::Null);
    assert_eq!(cleared["control"]["automatedRule"], Value::Null);
    assert_eq!(
        register(&app, &operator, Some("no_category")).await.0.len(),
        1
    );
    let (_, history) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(history["revisions"][1]["automatedRule"], GITHUB_RULE);

    // Only operators of this workspace change a category; everyone else sees nothing.
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for (cookie, member) in [
        (&reviewer, "reviewer"),
        (&tester, "tester"),
        (&participant, "participant"),
    ] {
        let mut body = revise("denied", 4, json!({"evidenceCategory": "record"}));
        body["memberId"] = json!(member);
        assert_eq!(
            call(&app, &revisions, Some(cookie), Some(body)).await,
            hidden,
            "{member}"
        );
        assert_eq!(
            call(&app, &revisions, Some(cookie), None).await,
            hidden,
            "{member}"
        );
    }
    let mut foreign_body = revise("foreign", 4, json!({"evidenceCategory": "record"}));
    foreign_body["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &revisions, Some(&foreign), Some(foreign_body)).await,
        hidden
    );
    let (_, after) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(after["revisions"].as_array().unwrap().len(), 4);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_revision_keeps_its_own_category_and_its_own_evidence_schedule() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(definition(
            &workspace,
            "created",
            "Quarterly access review",
            json!({
                "evidenceCategory": "recurring_manual_evidence",
                "evidenceCadence": "periodic_manual", "evidenceInterval": "quarterly",
                "evidenceGraceDays": 10
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let revisions = format!("{CONTROLS}/{id}/revisions");
    for (request, expected, extra) in [
        (
            "to-policy",
            1,
            json!({"evidenceCategory": "policy", "evidenceCadence": "one_time_design"}),
        ),
        (
            "to-automated",
            2,
            json!({
                "evidenceCategory": AUTOMATED, "automatedRule": GITHUB_RULE,
                "evidenceCadence": "continuous_automated"
            }),
        ),
    ] {
        let mut body = definition(&workspace, request, "Quarterly access review", extra);
        body["expectedRevision"] = json!(expected);
        let (status, revised) = call(&app, &revisions, Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
    }
    let (_, history) = call(&app, &revisions, Some(&operator), None).await;
    let history: Vec<(i64, Value, Value, Value, Value, Value)> = history["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|revision| {
            (
                revision["revision"].as_i64().unwrap(),
                revision["evidenceCategory"].clone(),
                revision["automatedRule"].clone(),
                revision["evidenceCadence"].clone(),
                revision["evidenceInterval"].clone(),
                revision["evidenceGraceDays"].clone(),
            )
        })
        .collect();
    assert_eq!(
        history,
        vec![
            (
                3,
                json!(AUTOMATED),
                json!(GITHUB_RULE),
                json!("continuous_automated"),
                Value::Null,
                Value::Null
            ),
            (
                2,
                json!("policy"),
                Value::Null,
                json!("one_time_design"),
                Value::Null,
                Value::Null
            ),
            (
                1,
                json!("recurring_manual_evidence"),
                Value::Null,
                json!("periodic_manual"),
                json!("quarterly"),
                json!(10)
            ),
        ]
    );
    // The register reads the current revision of both, and filters on the category alone.
    let (current, _) = register(&app, &operator, None).await;
    assert_eq!(current[0]["evidenceCadence"], "continuous_automated");
    assert_eq!(register(&app, &operator, Some(AUTOMATED)).await.0.len(), 1);
    assert_eq!(
        register(&app, &operator, Some("recurring_manual_evidence"))
            .await
            .0
            .len(),
        0
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn controls_adopted_before_the_change_take_category_and_rule_from_their_snapshot() {
    let base = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    let name: String = format!(
        "oc_evidence_basis_{}",
        access::random_token().unwrap().to_lowercase()
    )
    .chars()
    .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
    .take(48)
    .collect();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    let options = base.connect_options().as_ref().clone().database(&name);
    let pool = PgPool::connect_with(options).await.unwrap();
    let full = sqlx::migrate!();
    let mut earlier = sqlx::migrate!();
    earlier.migrations = Cow::Owned(
        full.migrations
            .iter()
            .filter(|migration| migration.version < 74)
            .cloned()
            .collect(),
    );
    earlier.run(&pool).await.unwrap();
    let snapshot = |evidence_type: &str, rule: Option<&str>| {
        let mut entry = json!({
            "id": "snapshot", "title": "Snapshot", "objective": "Objective", "scope": "Scope",
            "evidenceType": evidence_type, "reviewInterval": "yearly", "mappings": []
        });
        if let Some(rule) = rule {
            entry["automatedRule"] = json!(rule);
        }
        entry.to_string()
    };
    // Four controls from before the change: two adopted from the starter library (one already
    // revised), one imported and one written by hand.
    sqlx::raw_sql(&format!(
        "INSERT INTO workspaces (id) VALUES ('legacy');
         INSERT INTO program_controls
             (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,created_by_member_id,request_id)
         VALUES ('legacy','Adopted automated','o','s','operator','applicable','2027-03-01','operator','c1'),
                ('legacy','Adopted record','o','s','operator','applicable','2027-03-01','operator','c2'),
                ('legacy','Imported','o','s','operator','applicable','2027-03-01','operator','c3'),
                ('legacy','Written by hand','o','s','operator','applicable','2027-03-01','operator','c4');
         INSERT INTO control_adoptions
             (workspace_id,source,library_version,owner_member_id,request_digest,recorded_by_member_id,request_id)
         VALUES ('legacy','starter_library',1,'operator',repeat('a',64),'operator','a1'),
                ('legacy','import',NULL,'operator',repeat('b',64),'operator','a2');
         INSERT INTO control_adoption_entries (workspace_id,adoption_id,position,library_entry_id,library_entry,control_id)
         SELECT 'legacy',adoption.id,0,'entry-automated','{automated}'::jsonb,control.id
         FROM control_adoptions adoption, program_controls control
         WHERE adoption.workspace_id='legacy' AND adoption.request_id='a1' AND control.request_id='c1';
         INSERT INTO control_adoption_entries (workspace_id,adoption_id,position,library_entry_id,library_entry,control_id)
         SELECT 'legacy',adoption.id,1,'entry-record','{record}'::jsonb,control.id
         FROM control_adoptions adoption, program_controls control
         WHERE adoption.workspace_id='legacy' AND adoption.request_id='a1' AND control.request_id='c2';
         INSERT INTO control_adoption_entries (workspace_id,adoption_id,position,control_id)
         SELECT 'legacy',adoption.id,0,control.id
         FROM control_adoptions adoption, program_controls control
         WHERE adoption.workspace_id='legacy' AND adoption.request_id='a2' AND control.request_id='c3';
         INSERT INTO program_control_revisions (workspace_id,control_id,revision,definition,revised_by_member_id,request_id)
         SELECT 'legacy',id,2,jsonb_build_object('title','Adopted automated, edited','objective','o','scope','s',
                'ownerMemberId','operator','applicability','applicable','nextReviewOn','2027-04-01',
                'evidenceCadence','periodic_manual','evidenceInterval','quarterly'),'operator','r1'
         FROM program_controls WHERE workspace_id='legacy' AND request_id='c1';",
        automated = snapshot(AUTOMATED, Some(GOOGLE_RULE)),
        record = snapshot("record", None),
    ))
    .execute(&pool)
    .await
    .unwrap();
    full.run(&pool).await.unwrap();

    // Acceptance 2: the original definition and the later revision both say how the control is
    // evidenced, with no manual step; controls without a snapshot have none.
    let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT title, evidence_category, automated_rule FROM program_controls
         WHERE workspace_id='legacy' ORDER BY title",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (
                "Adopted automated".into(),
                Some(AUTOMATED.into()),
                Some(GOOGLE_RULE.into())
            ),
            ("Adopted record".into(), Some("record".into()), None),
            ("Imported".into(), None, None),
            ("Written by hand".into(), None, None),
        ]
    );
    let revised: (Value,) = sqlx::query_as(
        "SELECT definition FROM program_control_revisions WHERE workspace_id='legacy'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revised.0["evidenceCategory"], AUTOMATED);
    assert_eq!(revised.0["automatedRule"], GOOGLE_RULE);
    assert_eq!(revised.0["title"], "Adopted automated, edited");
    // The schedule the revision already carried is untouched.
    assert_eq!(revised.0["evidenceCadence"], "periodic_manual");
    assert_eq!(revised.0["evidenceInterval"], "quarterly");
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, "legacy", "operator", Role::Operator).await;
    let (shown, _) = register(&app, &operator, None).await;
    let shown: Vec<(String, Value, Value, Value)> = shown
        .iter()
        .map(|control| {
            (
                control["title"].as_str().unwrap().to_owned(),
                control["evidenceCategory"].clone(),
                control["automatedRule"].clone(),
                control["evidenceCadence"].clone(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        vec![
            ("Written by hand".into(), Value::Null, Value::Null, Value::Null),
            ("Imported".into(), Value::Null, Value::Null, Value::Null),
            ("Adopted record".into(), json!("record"), Value::Null, Value::Null),
            (
                "Adopted automated, edited".into(),
                json!(AUTOMATED),
                json!(GOOGLE_RULE),
                json!("periodic_manual")
            ),
        ]
    );
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
}
