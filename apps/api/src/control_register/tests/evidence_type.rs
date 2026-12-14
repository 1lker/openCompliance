use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;
use crate::control_register::{
    PAGE_SIZE,
    evidence_schedule::job,
    starter_controls::library::{self, EvidenceType, LibraryEntry},
};

const ADOPTIONS: &str = "/api/starter-controls/adoptions";
const IMPORTS: &str = "/api/starter-controls/imports";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
const ISO: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";
const PACKS: [(&str, &str); 2] = [("aicpa-soc2-security", "2017"), ("iso-iec-27001", "2022")];
const AUTOMATED: &str = "continuous_automated";
const GITHUB_RULE: &str = "github.change-approval@1";
const GOOGLE_RULE: &str = "google-workspace.selected-super-admin-2sv@2";
const TYPES: [&str; 5] = [
    AUTOMATED,
    "periodic_manual",
    "event_driven",
    "policy",
    "one_time_design",
];

fn app(pool: &PgPool) -> Router {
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

async fn setup() -> (PgPool, Router) {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let app = app(&pool);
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
async fn register(app: &Router, cookie: &str, evidence: Option<&str>) -> (Vec<Value>, usize) {
    let mut controls = Vec::new();
    let mut before: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut query = Vec::new();
        if let Some(evidence) = evidence {
            query.push(format!("evidenceCadence={evidence}"));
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

/// The stored evidence type each library word becomes, written out so a change to the mapping
/// fails here.
fn mapped(evidence_type: EvidenceType) -> &'static str {
    match evidence_type {
        EvidenceType::AutomatedRule => AUTOMATED,
        EvidenceType::RecurringManualEvidence => "periodic_manual",
        EvidenceType::Policy => "policy",
        EvidenceType::Record => "event_driven",
    }
}

fn titles_with(entries: &[&LibraryEntry], evidence: &str) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|entry| mapped(entry.evidence_type) == evidence)
        .map(|entry| entry.title.clone())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopted_starter_controls_get_their_evidence_type_and_the_register_filters_by_it() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    activate(&app, &operator, &workspace, ISO).await;
    let entries = offered();
    // The library offers each entry with the evidence its control will get.
    let (status, library) = call(&app, "/api/starter-controls", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{library}");
    let offers = library["entries"].as_array().unwrap();
    assert!(!offers.is_empty());
    for offer in offers {
        let entry = library::shipped()
            .ok()
            .unwrap()
            .entry(offer["id"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            offer["evidence"]["evidenceCadence"],
            mapped(entry.evidence_type)
        );
    }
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
    assert_eq!(written["control"]["evidenceCadence"], Value::Null);
    assert_eq!(written["control"]["automatedRule"], Value::Null);

    // Every adopted control carries the type its library entry maps to, recurring evidence
    // is collected every review interval, and the automated controls name their test.
    let (controls, _) = register(&app, &operator, None).await;
    assert_eq!(controls.len(), entries.len() + 1);
    for entry in &entries {
        let control = controls
            .iter()
            .find(|control| control["title"] == entry.title.as_str())
            .unwrap();
        assert_eq!(
            control["evidenceCadence"],
            mapped(entry.evidence_type),
            "{}",
            entry.title
        );
        let recurring = entry.evidence_type == EvidenceType::RecurringManualEvidence;
        let interval = if recurring {
            json!(entry.review_interval)
        } else {
            Value::Null
        };
        assert_eq!(control["evidenceInterval"], interval, "{}", entry.title);
        assert_eq!(control["evidenceGraceDays"], Value::Null);
        assert_eq!(control["evidenceAssigneeMemberId"], Value::Null);
        assert_eq!(control["automatedRule"], json!(entry.automated_rule));
        assert_eq!(control["revision"], 1);
    }
    let two_step = controls
        .iter()
        .find(|control| control["title"] == "Two-step verification for administrators")
        .unwrap();
    assert_eq!(two_step["evidenceCadence"], AUTOMATED);
    assert_eq!(two_step["automatedRule"], GOOGLE_RULE);
    let approval = controls
        .iter()
        .find(|control| control["title"] == "Independent approval of production changes")
        .unwrap();
    assert_eq!(approval["automatedRule"], GITHUB_RULE);

    // Once a period has begun since they were added, the scheduler asks once for the current
    // period of every recurring control and of no other type.
    let recurring = titles_with(&entries, "periodic_manual");
    assert!(!recurring.is_empty());
    sqlx::query(
        "UPDATE program_controls SET created_at=statement_timestamp()-interval '1 year'
         WHERE workspace_id=$1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let asked = job::run_for(&pool, None, Some(&workspace)).await.unwrap();
    assert_eq!(asked, recurring.len() as u64);
    let requested: Vec<String> = sqlx::query_scalar(
        "SELECT c.title FROM control_evidence_request_periods period
         JOIN program_controls c ON (c.workspace_id, c.id) = (period.workspace_id, period.control_id)
         WHERE period.workspace_id = $1
           AND daterange(period.period_start, period.period_end, '[]') @> (statement_timestamp() AT TIME ZONE 'UTC')::date",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(requested.into_iter().collect::<BTreeSet<_>>(), recurring);

    // A filter returns exactly the matching controls of the current definition, across pages.
    for evidence in TYPES {
        let expected = titles_with(&entries, evidence);
        let (matching, pages) = register(&app, &operator, Some(evidence)).await;
        assert_eq!(titles(&matching), expected, "{evidence}");
        assert_eq!(matching.len(), expected.len(), "{evidence}");
        assert_eq!(
            pages,
            expected.len().div_ceil(PAGE_SIZE).max(1),
            "{evidence}"
        );
    }
    let (not_set, _) = register(&app, &operator, Some("not_set")).await;
    assert_eq!(
        titles(&not_set),
        BTreeSet::from(["Visitor log review".to_owned()])
    );
    assert!(controls.len() > PAGE_SIZE);
    for refused in ["record", "automated_rule", "other"] {
        assert_eq!(
            call(
                &app,
                &format!("{CONTROLS}?evidenceCadence={refused}"),
                Some(&operator),
                None
            )
            .await
            .0,
            StatusCode::BAD_REQUEST,
            "{refused}"
        );
    }

    // Another workspace reads none of it, and a reviewer is refused.
    assert_eq!(register(&app, &foreign, None).await.0, Vec::<Value>::new());
    assert_eq!(
        register(&app, &foreign, Some(AUTOMATED)).await.0,
        Vec::<Value>::new()
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, CONTROLS, Some(&reviewer), None).await,
        wrong_role
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}?evidenceCadence={AUTOMATED}"),
            Some(&reviewer),
            None
        )
        .await,
        wrong_role
    );
}

/// Each requested period of the workspace by its control's title: the period's first day and
/// the request's due date.
async fn requested_periods(
    pool: &PgPool,
    workspace: &str,
) -> BTreeMap<String, (NaiveDate, NaiveDate)> {
    let rows: Vec<(String, NaiveDate, NaiveDate)> = sqlx::query_as(
        "SELECT c.title,period.period_start,request.due_on
         FROM control_evidence_request_periods period
         JOIN control_evidence_requests request
           ON (request.workspace_id,request.control_id,request.id)
            =(period.workspace_id,period.control_id,period.evidence_request_id)
         JOIN program_controls c ON (c.workspace_id,c.id)=(period.workspace_id,period.control_id)
         WHERE period.workspace_id=$1",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(title, start, due)| (title, (start, due)))
        .collect()
}

/// A day that is not the first of its month, quarter, half year or year, so no schedule's
/// period begins on it and the tests that run the job for it give the same answer every day.
fn mid_period_day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 5, 19).unwrap()
}

/// Dates every control of the workspace to noon UTC on `day`.
async fn date_controls(pool: &PgPool, workspace: &str, day: NaiveDate) {
    sqlx::query(
        "UPDATE program_controls SET created_at=($2::date+time '12:00') AT TIME ZONE 'UTC'
         WHERE workspace_id=$1",
    )
    .bind(workspace)
    .bind(day)
    .execute(pool)
    .await
    .unwrap();
}

/// The day after today on the database clock: when a request the job opens is due.
async fn database_tomorrow(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date+1")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Gives the workspace's control `title` a quarterly periodic schedule by a second revision made
/// at noon UTC on `day`.
async fn schedule_quarterly_on(
    app: &Router,
    pool: &PgPool,
    cookie: &str,
    workspace: &str,
    title: &str,
    day: NaiveDate,
) {
    let (controls, _) = register(app, cookie, None).await;
    let id = controls
        .iter()
        .find(|control| control["title"] == title)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let mut revision = definition(
        workspace,
        "to-quarterly",
        title,
        json!({"evidenceCadence": "periodic_manual", "evidenceInterval": "quarterly"}),
    );
    revision["expectedRevision"] = json!(1);
    let (status, revised) = call(
        app,
        &format!("{CONTROLS}/{id}/revisions"),
        Some(cookie),
        Some(revision),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    sqlx::query(
        "UPDATE program_control_revisions SET revised_at=($4::date+time '12:00') AT TIME ZONE 'UTC'
         WHERE workspace_id=$1 AND control_id=$2 AND revision=$3",
    )
    .bind(workspace)
    .bind(id)
    .bind(2_i32)
    .bind(day)
    .execute(pool)
    .await
    .unwrap();
}

/// Activates SOC 2 and adopts all of its starter controls; returns the adopted entries.
async fn adopt_soc2(app: &Router, cookie: &str, workspace: &str) -> Vec<&'static LibraryEntry> {
    activate(app, cookie, workspace, SOC2).await;
    let (framework, edition) = PACKS[0];
    let entries: Vec<&LibraryEntry> = offered()
        .into_iter()
        .filter(|entry| !entry.codes(framework, edition).is_empty())
        .collect();
    let adoption = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-soc2",
        "libraryVersion": library::shipped().ok().unwrap().version,
        "packs": [{"framework": framework, "edition": edition}],
        "entryIds": entries.iter().map(|entry| entry.id.as_str()).collect::<Vec<_>>(),
        "ownerMemberId": "operator"
    });
    let (status, adopted) = call(app, ADOPTIONS, Some(cookie), Some(adoption)).await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    entries
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn starter_controls_are_first_asked_for_the_period_that_begins_after_they_were_added() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let entries = adopt_soc2(&app, &operator, &workspace).await;
    let recurring = titles_with(&entries, "periodic_manual");
    assert!(recurring.len() > 1, "{recurring:?}");
    // A control written by hand the same day.
    let by_hand = "Hand-written quarterly check";
    let (status, written) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(definition(
            &workspace,
            "by-hand",
            by_hand,
            json!({"evidenceCadence": "periodic_manual", "evidenceInterval": "quarterly"}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{written}");
    // Every control was added in the middle of its period, and the job runs that same day.
    let day = mid_period_day();
    date_controls(&pool, &workspace, day).await;
    let tomorrow = database_tomorrow(&pool).await;
    let (controls, _) = register(&app, &operator, None).await;
    let mut under_way = BTreeMap::new();
    for title in &recurring {
        let control = controls
            .iter()
            .find(|control| control["title"] == title.as_str())
            .unwrap();
        let start: NaiveDate = sqlx::query_scalar("SELECT lower(control_evidence_period($1,$2))")
            .bind(control["evidenceInterval"].as_str().unwrap())
            .bind(day)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(start < day, "{title}");
        under_way.insert(
            title.clone(),
            (control["id"].as_str().unwrap().to_owned(), start),
        );
    }
    // One starter control was added on the first day of its period under way.
    let on_first_day = recurring.iter().next().unwrap();
    sqlx::query(
        "UPDATE program_controls SET created_at=$3::timestamp AT TIME ZONE 'UTC'
         WHERE workspace_id=$1 AND title=$2",
    )
    .bind(&workspace)
    .bind(on_first_day)
    .bind(under_way[on_first_day].1)
    .execute(&pool)
    .await
    .unwrap();

    // The period under way is asked for only where it began on the day its control was added;
    // the control written by hand is asked for its quarter as before.
    let asked = job::run_for(&pool, Some(day), Some(&workspace))
        .await
        .unwrap();
    let requested = requested_periods(&pool, &workspace).await;
    let expected = BTreeSet::from([on_first_day.clone(), by_hand.to_owned()]);
    assert_eq!(requested.keys().cloned().collect::<BTreeSet<_>>(), expected);
    assert_eq!(asked, expected.len() as u64);
    assert_eq!(requested[by_hand].1, tomorrow);
    assert_eq!(
        requested[on_first_day],
        (under_way[on_first_day].1, tomorrow)
    );
    // Every other starter control keeps its period under way on its schedule, with no request,
    // and reads as never evidenced.
    let (controls, _) = register(&app, &operator, None).await;
    for (title, (id, start)) in &under_way {
        if expected.contains(title) {
            continue;
        }
        let (status, periods) = call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-periods?from={start}&to={day}"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{periods}");
        let period = &periods["periods"][0];
        assert_eq!(period["start"], json!(start), "{title}: {periods}");
        assert!(
            ["open", "gap"].contains(&period["state"].as_str().unwrap()),
            "{title}: {periods}"
        );
        assert_eq!(period["request"], Value::Null, "{title}: {periods}");
        let row = controls
            .iter()
            .find(|control| control["id"] == id.as_str())
            .unwrap();
        assert_eq!(
            row["freshness"]["state"], "never_provided",
            "{title}: {row}"
        );
    }

    // Once a period has begun after they were added, every starter control is asked for it once,
    // due as every period's request is.
    sqlx::query(
        "UPDATE program_controls c
         SET created_at=(lower(control_evidence_period(c.evidence_interval,$2))-1)::timestamp
                        AT TIME ZONE 'UTC'
         WHERE c.workspace_id=$1
           AND EXISTS (SELECT 1 FROM control_adoption_entries adopted
                       WHERE (adopted.workspace_id,adopted.control_id)=(c.workspace_id,c.id))
           AND c.evidence_interval IS NOT NULL",
    )
    .bind(&workspace)
    .bind(day)
    .execute(&pool)
    .await
    .unwrap();
    let later = job::run_for(&pool, Some(day), Some(&workspace))
        .await
        .unwrap();
    assert_eq!(later as usize, recurring.len() + 1 - expected.len());
    let requested = requested_periods(&pool, &workspace).await;
    assert_eq!(requested.len(), recurring.len() + 1);
    for (title, (_, start)) in &under_way {
        assert_eq!(requested[title], (*start, tomorrow), "{title}");
    }
    assert_eq!(
        job::run_for(&pool, Some(day), Some(&workspace))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_schedule_a_person_sets_on_a_starter_control_is_asked_for_the_period_it_was_set_in() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let entries = adopt_soc2(&app, &operator, &workspace).await;
    let recurring = titles_with(&entries, "periodic_manual");
    assert!(!recurring.is_empty());
    // A starter control whose library type is a policy, which a person then gives a quarterly
    // schedule in the middle of the quarter it was added in.
    let policy = titles_with(&entries, "policy")
        .into_iter()
        .next()
        .expect("SOC 2 offers a policy control");
    let day = mid_period_day();
    schedule_quarterly_on(&app, &pool, &operator, &workspace, &policy, day).await;
    date_controls(&pool, &workspace, day).await;

    // Its quarter is asked for, as a schedule chosen later than the adoption always is; the
    // starter controls whose schedule came with the adoption still wait for their next period.
    let asked = job::run_for(&pool, Some(day), Some(&workspace))
        .await
        .unwrap();
    let quarter: NaiveDate = sqlx::query_scalar("SELECT lower(control_evidence_period($1,$2))")
        .bind("quarterly")
        .bind(day)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        requested_periods(&pool, &workspace).await,
        BTreeMap::from([(policy, (quarter, database_tomorrow(&pool).await))])
    );
    assert_eq!(asked, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_schedule_a_person_sets_on_an_imported_control_is_asked_for_the_period_it_was_set_in() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    // An imported control is created without an evidence schedule.
    let title = "Imported backup rota";
    let (status, imported) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(
            json!({"workspaceId": workspace, "memberId": "operator", "requestId": "import-rota",
            "ownerMemberId": "operator", "format": "json",
            "content": json!({"formatVersion": 1, "controls": [
                {"title": title, "objective": "Back up production data", "scope": "Production",
                 "reviewInterval": "quarterly"}
            ]}).to_string()}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let created_with: Option<String> = sqlx::query_scalar(
        "SELECT evidence_cadence FROM program_controls WHERE workspace_id=$1 AND title=$2",
    )
    .bind(&workspace)
    .bind(title)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(created_with, None);
    // A person gives it a quarterly schedule in the middle of the quarter it was imported in.
    let day = mid_period_day();
    schedule_quarterly_on(&app, &pool, &operator, &workspace, title, day).await;
    date_controls(&pool, &workspace, day).await;

    let asked = job::run_for(&pool, Some(day), Some(&workspace))
        .await
        .unwrap();
    let quarter: NaiveDate = sqlx::query_scalar("SELECT lower(control_evidence_period($1,$2))")
        .bind("quarterly")
        .bind(day)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        requested_periods(&pool, &workspace).await,
        BTreeMap::from([(title.to_owned(), (quarter, database_tomorrow(&pool).await))])
    );
    assert_eq!(asked, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_revision_keeps_its_own_evidence_type_schedule_and_test() {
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
            "Quarterly access review",
            json!({
                "evidenceCadence": "periodic_manual", "evidenceInterval": "quarterly",
                "evidenceGraceDays": 10
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let revisions = format!("{CONTROLS}/{id}/revisions");
    let revise = |request: &str, expected: i32, extra: Value| {
        let mut body = definition(&workspace, request, "Quarterly access review", extra);
        body["expectedRevision"] = json!(expected);
        body
    };
    for (request, expected, extra) in [
        ("to-policy", 1, json!({"evidenceCadence": "policy"})),
        (
            "to-automated",
            2,
            json!({"evidenceCadence": AUTOMATED, "automatedRule": GITHUB_RULE}),
        ),
    ] {
        let (status, revised) = call(
            &app,
            &revisions,
            Some(&operator),
            Some(revise(request, expected, extra)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
    }
    let history = |history: Value| -> Vec<(i64, Value, Value, Value, Value)> {
        history["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|revision| {
                (
                    revision["revision"].as_i64().unwrap(),
                    revision["evidenceCadence"].clone(),
                    revision["evidenceInterval"].clone(),
                    revision["evidenceGraceDays"].clone(),
                    revision["automatedRule"].clone(),
                )
            })
            .collect()
    };
    let (_, recorded) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(
        history(recorded),
        vec![
            (
                3,
                json!(AUTOMATED),
                Value::Null,
                Value::Null,
                json!(GITHUB_RULE)
            ),
            (2, json!("policy"), Value::Null, Value::Null, Value::Null),
            (
                1,
                json!("periodic_manual"),
                json!("quarterly"),
                json!(10),
                Value::Null
            ),
        ]
    );
    // The register and the filter read the current revision only.
    let (current, _) = register(&app, &operator, None).await;
    assert_eq!(current[0]["evidenceCadence"], AUTOMATED);
    assert_eq!(current[0]["automatedRule"], GITHUB_RULE);
    for (evidence, count) in [
        (AUTOMATED, 1),
        ("policy", 0),
        ("periodic_manual", 0),
        ("not_set", 0),
    ] {
        assert_eq!(
            register(&app, &operator, Some(evidence)).await.0.len(),
            count,
            "{evidence}"
        );
    }

    // A test must be one this release knows and belongs only to the automated type; any other
    // field sent with a type that does not use it is refused.
    for (request, extra, error) in [
        (
            "unknown-rule",
            json!({"evidenceCadence": AUTOMATED, "automatedRule": "github.change-approval@9"}),
            "automated_rule_unknown",
        ),
        (
            "unknown-rule-without-type",
            json!({"automatedRule": "github.retired-branch-protection@1"}),
            "automated_rule_unknown",
        ),
        (
            "rule-on-policy",
            json!({"evidenceCadence": "policy", "automatedRule": GITHUB_RULE}),
            "invalid_request",
        ),
        (
            "rule-on-recurring",
            json!({"evidenceCadence": "periodic_manual", "evidenceInterval": "monthly", "automatedRule": GITHUB_RULE}),
            "invalid_request",
        ),
        (
            "interval-on-record",
            json!({"evidenceCadence": "event_driven", "evidenceInterval": "monthly"}),
            "invalid_request",
        ),
        (
            "unknown-type",
            json!({"evidenceCadence": "automated_rule"}),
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

    // An automated control need not name a test; clearing the type is a revision too.
    let (status, untested) = call(
        &app,
        &revisions,
        Some(&operator),
        Some(revise(
            "automated-untested",
            3,
            json!({"evidenceCadence": AUTOMATED}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{untested}");
    assert_eq!(untested["control"]["automatedRule"], Value::Null);
    let (status, cleared) = call(
        &app,
        &revisions,
        Some(&operator),
        Some(revise("cleared", 4, json!({}))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cleared}");
    assert_eq!(cleared["control"]["evidenceCadence"], Value::Null);
    assert_eq!(register(&app, &operator, Some("not_set")).await.0.len(), 1);
    let (_, recorded) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(recorded["revisions"][2]["automatedRule"], GITHUB_RULE);

    // Only operators of this workspace change the type; every other role is refused.
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, member) in [
        (&reviewer, "reviewer"),
        (&tester, "tester"),
        (&participant, "participant"),
    ] {
        let mut body = revise("denied", 5, json!({"evidenceCadence": "event_driven"}));
        body["memberId"] = json!(member);
        assert_eq!(
            call(&app, &revisions, Some(cookie), Some(body)).await,
            wrong_role,
            "{member}"
        );
        assert_eq!(
            call(&app, &revisions, Some(cookie), None).await,
            wrong_role,
            "{member}"
        );
    }
    let mut foreign_body = revise("foreign", 5, json!({"evidenceCadence": "event_driven"}));
    foreign_body["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &revisions, Some(&foreign), Some(foreign_body)).await,
        hidden
    );
    let (_, after) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(after["revisions"].as_array().unwrap().len(), 5);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn controls_adopted_before_the_change_take_their_type_from_the_snapshot_without_gaps() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_evidence_type", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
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
                "evidenceType": evidence_type, "reviewInterval": "quarterly", "mappings": []
            });
            if let Some(rule) = rule {
                entry["automatedRule"] = json!(rule);
            }
            entry
        };
        // Controls from before the change, adopted on 15 January 2025: five that nobody typed
        // (one recurring control revised in June 2025, the other evidenced this quarter), two an
        // operator typed under the evidence schedule, one imported and two written by hand.
        sqlx::raw_sql(
            "INSERT INTO workspaces (id) VALUES ('legacy');
             INSERT INTO program_controls
                 (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
                  created_by_member_id,request_id,created_at,evidence_cadence,evidence_interval)
             VALUES ('legacy','Adopted automated','o','s','operator','applicable','2027-03-01','operator','c1','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Adopted recurring','o','s','operator','applicable','2027-03-01','operator','c2','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Adopted policy','o','s','operator','applicable','2027-03-01','operator','c3','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Adopted record','o','s','operator','applicable','2027-03-01','operator','c4','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Adopted, made automated','o','s','operator','applicable','2027-03-01','operator','c5','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Adopted, made design','o','s','operator','applicable','2027-03-01','operator','c6','2025-01-15 09:00Z','one_time_design',NULL),
                    ('legacy','Imported','o','s','operator','applicable','2027-03-01','operator','c7','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Written by hand','o','s','operator','applicable','2027-03-01','operator','c8','2025-01-15 09:00Z',NULL,NULL),
                    ('legacy','Written monthly, then cleared','o','s','operator','applicable','2027-03-01','operator','c9','2025-01-15 09:00Z','periodic_manual','monthly'),
                    ('legacy','Adopted recurring, evidenced','o','s','operator','applicable','2027-03-01','operator','c10','2025-01-15 09:00Z',NULL,NULL);
             INSERT INTO control_adoptions
                 (workspace_id,source,library_version,owner_member_id,request_digest,recorded_by_member_id,request_id)
             VALUES ('legacy','starter_library',1,'operator',repeat('a',64),'operator','a1'),
                    ('legacy','import',NULL,'operator',repeat('b',64),'operator','a2');",
        )
        .execute(&pool)
        .await
        .unwrap();
        for (position, (control, entry)) in [
            ("c1", snapshot("automated_rule", Some(GOOGLE_RULE))),
            ("c2", snapshot("recurring_manual_evidence", None)),
            ("c3", snapshot("policy", None)),
            ("c4", snapshot("record", None)),
            ("c5", snapshot("automated_rule", Some(GITHUB_RULE))),
            ("c6", snapshot("recurring_manual_evidence", None)),
            ("c10", snapshot("recurring_manual_evidence", None)),
        ]
        .into_iter()
        .enumerate()
        {
            sqlx::query(
                "INSERT INTO control_adoption_entries
                     (workspace_id,adoption_id,position,library_entry_id,library_entry,control_id)
                 SELECT 'legacy',adoption.id,$1,'entry-' || $2,$3,control.id
                 FROM control_adoptions adoption, program_controls control
                 WHERE adoption.request_id='a1' AND control.request_id=$2",
            )
            .bind(position as i32)
            .bind(control)
            .bind(entry)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::raw_sql(
            "INSERT INTO control_adoption_entries (workspace_id,adoption_id,position,control_id)
             SELECT 'legacy',adoption.id,0,control.id
             FROM control_adoptions adoption, program_controls control
             WHERE adoption.request_id='a2' AND control.request_id='c7';
             INSERT INTO program_control_revisions
                 (workspace_id,control_id,revision,definition,revised_by_member_id,request_id,revised_at)
             SELECT 'legacy',id,2,jsonb_build_object('title',title || ', edited','objective','o','scope','s',
                    'ownerMemberId','operator','applicability','applicable','nextReviewOn','2027-04-01',
                    'evidenceCadence',revised.cadence,'evidenceInterval',NULL,
                    'evidenceGraceDays',NULL,'evidenceAssigneeMemberId',NULL),
                    'operator','r-' || request_id,'2025-06-01 09:00Z'
             FROM program_controls
             JOIN (VALUES ('c2',NULL),('c5','continuous_automated'),('c9',NULL)) revised(request,cadence)
               ON revised.request=program_controls.request_id
             WHERE workspace_id='legacy';
             -- Evidence recorded before the change: the evidenced control's on the first day of the
             -- quarter under way, the revised one's on the last day of the quarter before it.
             INSERT INTO control_manual_evidence
                 (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                  evidence_on,submitted_by_member_id,request_id)
             SELECT 'legacy',control.id,1,'Access review','access-review','sha256:' || repeat('b',64),
                    lower(quarter.range) - CASE control.request_id WHEN 'c2' THEN 1 ELSE 0 END,
                    'operator','e-' || control.request_id
             FROM program_controls control,
                  control_evidence_period('quarterly',(statement_timestamp() AT TIME ZONE 'UTC')::date) quarter(range)
             WHERE control.workspace_id='legacy' AND control.request_id IN ('c2','c10');",
        )
        .execute(&pool)
        .await
        .unwrap();
        full.run(&pool).await.unwrap();

        // Each definition says how the control is evidenced, with no manual step: the original
        // definition in the columns and every later revision.
        type Definition = (String, Value, Value, Value);
        let definitions: Vec<Definition> = sqlx::query_as(
            "SELECT request_id || '@1',
                    COALESCE(to_jsonb(evidence_cadence), 'null'),
                    COALESCE(to_jsonb(evidence_interval), 'null'),
                    COALESCE(to_jsonb(automated_rule), 'null')
             FROM program_controls
             WHERE workspace_id = 'legacy'
             UNION ALL
             SELECT c.request_id || '@' || r.revision,
                    COALESCE(r.definition->'evidenceCadence', 'null'),
                    COALESCE(r.definition->'evidenceInterval', 'null'),
                    COALESCE(r.definition->'automatedRule', 'null')
             FROM program_control_revisions r
             JOIN program_controls c ON (c.workspace_id, c.id) = (r.workspace_id, r.control_id)
             WHERE r.workspace_id = 'legacy'
             ORDER BY 1",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let null = || Value::Null;
        let row = |key: &str, cadence: Value, interval: Value, rule: Value| -> Definition {
            (key.to_owned(), cadence, interval, rule)
        };
        assert_eq!(
            definitions,
            vec![
                row(
                    "c10@1",
                    json!("periodic_manual"),
                    json!("quarterly"),
                    null()
                ),
                row("c1@1", json!(AUTOMATED), null(), json!(GOOGLE_RULE)),
                row("c2@1", json!("periodic_manual"), json!("quarterly"), null()),
                row("c2@2", json!("periodic_manual"), json!("quarterly"), null()),
                row("c3@1", json!("policy"), null(), null()),
                row("c4@1", json!("event_driven"), null(), null()),
                // An operator chose the automated type on a later revision: only that one names
                // the test.
                row("c5@1", null(), null(), null()),
                row("c5@2", json!(AUTOMATED), null(), json!(GITHUB_RULE)),
                // An operator's own type is kept.
                row("c6@1", json!("one_time_design"), null(), null()),
                row("c7@1", null(), null(), null()),
                row("c8@1", null(), null(), null()),
                // A schedule an operator cleared stays cleared.
                row("c9@1", json!("periodic_manual"), json!("monthly"), null()),
                row("c9@2", null(), null(), null()),
            ]
        );
        let app = app(&pool);
        let operator = sign_in(&pool, &app, "legacy", "operator", Role::Operator).await;
        let (controls, _) = register(&app, &operator, None).await;
        let shown: Vec<(String, Value, Value)> = controls
            .iter()
            .map(|control| {
                (
                    control["title"].as_str().unwrap().to_owned(),
                    control["evidenceCadence"].clone(),
                    control["automatedRule"].clone(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            vec![
                (
                    "Adopted recurring, evidenced".into(),
                    json!("periodic_manual"),
                    null()
                ),
                (
                    "Written monthly, then cleared, edited".into(),
                    null(),
                    null()
                ),
                ("Written by hand".into(), null(), null()),
                ("Imported".into(), null(), null()),
                (
                    "Adopted, made design".into(),
                    json!("one_time_design"),
                    null()
                ),
                (
                    "Adopted, made automated, edited".into(),
                    json!(AUTOMATED),
                    json!(GITHUB_RULE)
                ),
                ("Adopted record".into(), json!("event_driven"), null()),
                ("Adopted policy".into(), json!("policy"), null()),
                (
                    "Adopted recurring, edited".into(),
                    json!("periodic_manual"),
                    null()
                ),
                (
                    "Adopted automated".into(),
                    json!(AUTOMATED),
                    json!(GOOGLE_RULE)
                ),
            ]
        );

        // The recurring control was adopted almost two years ago but got its schedule today: its
        // first period is the quarter under way, with no gaps before it, and it is asked once.
        let recurring_id = controls
            .iter()
            .find(|control| control["title"] == "Adopted recurring, edited")
            .and_then(|control| control["id"].as_str())
            .unwrap();
        let (current_start, current_end): (NaiveDate, NaiveDate) = sqlx::query_as(
            "SELECT lower(range), upper(range) - 1
             FROM control_evidence_period('quarterly', (statement_timestamp() AT TIME ZONE 'UTC')::date) range",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (status, periods) = call(
            &app,
            &format!("{CONTROLS}/{recurring_id}/evidence-periods"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{periods}");
        assert_eq!(
            periods["periods"],
            json!([{
                "start": current_start, "end": current_end, "state": "open", "revision": 2,
                "evidenceCount": 0, "otherRevisionEvidence": [], "request": null
            }])
        );
        // The first run asks only for the period no evidence counts for yet, and the request is not
        // due on the day it is made. The control evidenced this quarter is not asked again.
        assert_eq!(job::run_for(&pool, None, Some("legacy")).await.unwrap(), 1);
        let (_, periods) = call(
            &app,
            &format!("{CONTROLS}/{recurring_id}/evidence-periods"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(periods["periods"].as_array().unwrap().len(), 1);
        assert_eq!(periods["periods"][0]["state"], "open");
        let today: NaiveDate =
            sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
                .fetch_one(&pool)
                .await
                .unwrap();
        let request = &periods["periods"][0]["request"];
        assert_eq!(
            request["dueOn"],
            json!(today.succ_opt().unwrap()),
            "{request}"
        );
        assert_eq!(request["overdue"], false);
        let evidenced_id = controls
            .iter()
            .find(|control| control["title"] == "Adopted recurring, evidenced")
            .and_then(|control| control["id"].as_str())
            .unwrap();
        let (_, periods) = call(
            &app,
            &format!("{CONTROLS}/{evidenced_id}/evidence-periods"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(
            periods["periods"],
            json!([{
                "start": current_start, "end": current_end, "state": "covered", "revision": 1,
                "evidenceCount": 1, "otherRevisionEvidence": [], "request": null
            }])
        );
        assert_eq!(job::run_for(&pool, None, Some("legacy")).await.unwrap(), 0);
        // The operator-set monthly schedule from before the change keeps its own history.
        let monthly: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM control_evidence_schedule_periods('legacy',
                 (SELECT id FROM program_controls WHERE request_id = 'c9'),
                 (statement_timestamp() AT TIME ZONE 'UTC')::date)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(monthly, 6);
    })
    .await;
}
