use std::collections::BTreeSet;

use chrono::DateTime;

use super::*;
use crate::control_register::PAGE_SIZE;

/// Title, planned time and actual time of the five sort fixture changes, oldest first. A change
/// is dated by its actual time, else its planned time, else the time it was recorded, which for
/// "Delta MDM policy" is the moment the test runs.
const FIXTURE: [(&str, Option<&str>, Option<&str>); 5] = [
    ("gamma DNS rotation", Some("2024-03-01T10:00:00Z"), None),
    (
        "Alpha IAM tighten",
        Some("2024-01-01T10:00:00Z"),
        Some("2024-06-01T10:00:00Z"),
    ),
    ("Delta MDM policy", None, None),
    ("beta SSO policy", Some("2024-02-01T10:00:00Z"), None),
    (
        "Echo TLS renewal",
        Some("2024-05-01T10:00:00Z"),
        Some("2023-12-01T10:00:00Z"),
    ),
];

struct Register {
    pool: PgPool,
    app: Router,
    workspace: String,
    alice: String,
}

async fn register() -> Register {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    Register {
        pool,
        app,
        workspace,
        alice,
    }
}

/// Records a change and, when given, sets the time it was actually made. Returns its ID.
async fn record(
    r: &Register,
    request: &str,
    title: &str,
    planned_at: Option<&str>,
    actual_at: Option<&str>,
) -> i64 {
    let mut payload = json!({
        "requestId": request,
        "title": title,
        "category": "cloud-console-and-iam",
        "changeType": "standard",
    });
    if let Some(planned_at) = planned_at {
        payload["plannedAt"] = json!(planned_at);
    }
    let created = send(
        &r.app,
        Method::POST,
        CHANGES,
        Auth::Session(&r.alice),
        Some(payload),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id: i64 = created.body["change"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    if let Some(actual_at) = actual_at {
        sqlx::query("UPDATE change_records SET actual_at = $3 WHERE workspace_id = $1 AND id = $2")
            .bind(&r.workspace)
            .bind(id)
            .bind(actual_at.parse::<DateTime<Utc>>().unwrap())
            .execute(&r.pool)
            .await
            .unwrap();
    }
    id
}

/// Records the five fixture changes and returns their IDs, oldest first.
async fn seed_changes(r: &Register) -> Vec<i64> {
    let mut ids = Vec::new();
    for (index, (title, planned_at, actual_at)) in FIXTURE.into_iter().enumerate() {
        ids.push(record(r, &format!("sort-{index}"), title, planned_at, actual_at).await);
    }
    ids
}

/// Thirty more changes planned at the same time, named `Zz fixture 01` to `Zz fixture 30`.
async fn seed_fixture_changes(r: &Register) {
    sqlx::query(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, planned_at)
         SELECT $1, 'Zz fixture ' || lpad(n::text, 2, '0'),
                'cloud-console-and-iam'::change_record_category,
                'standard'::change_record_type, 'draft'::change_record_state, 'alice',
                TIMESTAMPTZ '2024-04-01 10:00:00+00'
         FROM generate_series(1, 30) n",
    )
    .bind(&r.workspace)
    .execute(&r.pool)
    .await
    .unwrap();
}

async fn list(r: &Register, query: &str) -> Answer {
    send(
        &r.app,
        Method::GET,
        &format!("{CHANGES}?{query}"),
        Auth::Session(&r.alice),
        None,
    )
    .await
}

async fn list_ok(r: &Register, query: &str) -> Value {
    let answer = list(r, query).await;
    assert_eq!(answer.status, StatusCode::OK, "{query}: {}", answer.text);
    answer.body
}

/// ID and title of each change of the page, in order.
fn rows(page: &Value) -> Vec<(i64, String)> {
    page["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| {
            (
                change["id"].as_str().unwrap().parse().unwrap(),
                change["title"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn titles(page: &Value) -> Vec<String> {
    rows(page).into_iter().map(|(_, title)| title).collect()
}

/// Signs in `member` under `role` in the register's workspace and returns the session cookie.
async fn sign_in(r: &Register, member: &str, role: Role) -> String {
    sign_in_member(&r.pool, &r.app, &r.workspace, member, member, role, &[]).await
}

async fn list_as(r: &Register, cookie: &str, query: &str) -> Value {
    let answer = send(
        &r.app,
        Method::GET,
        &format!("{CHANGES}?{query}"),
        Auth::Session(cookie),
        None,
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{query}: {}", answer.text);
    answer.body
}

/// Thirty-one more changes requested by `member`, planned at the same time and named
/// `Mine fixture 01` to `Mine fixture 31`, so that they fill a page and spill one onto the next.
async fn seed_requested_changes(r: &Register, member: &str) {
    sqlx::query(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, planned_at)
         SELECT $1, 'Mine fixture ' || lpad(n::text, 2, '0'),
                'cloud-console-and-iam'::change_record_category,
                'standard'::change_record_type, 'draft'::change_record_state, $2,
                TIMESTAMPTZ '2024-04-01 10:00:00+00'
         FROM generate_series(1, 31) n",
    )
    .bind(&r.workspace)
    .bind(member)
    .execute(&r.pool)
    .await
    .unwrap();
}

/// Both pages of the 31 changes `cookie` may see under `sort`: the total and the last page are
/// counted from what the member may see, not from the whole register.
async fn both_pages_as(
    r: &Register,
    cookie: &str,
    sort: &str,
) -> (Vec<(i64, String)>, Vec<(i64, String)>) {
    let page1 = list_as(r, cookie, &format!("sort={sort}&page=1")).await;
    assert_eq!(page1["total"], 31, "{sort}");
    assert_eq!(page1["hasMore"], true, "{sort}");
    assert!(page1["nextAfter"].is_null(), "{sort}");
    let page2 = list_as(r, cookie, &format!("sort={sort}&page=2")).await;
    assert_eq!(page2["total"], 31, "{sort}");
    assert_eq!(page2["hasMore"], false, "{sort}");
    let (first, second) = (rows(&page1), rows(&page2));
    assert_eq!(first.len(), PAGE_SIZE, "{sort}");
    assert_eq!(second.len(), 1, "{sort}");
    let distinct: BTreeSet<i64> = first.iter().chain(&second).map(|(id, _)| *id).collect();
    assert_eq!(distinct.len(), 31, "{sort}: a change repeats or is missing");
    assert!(
        first
            .iter()
            .chain(&second)
            .all(|(_, title)| title.starts_with("Mine fixture")),
        "{sort}: a change nobody asked this member to see is on a page"
    );
    let page3 = list_as(r, cookie, &format!("sort={sort}&page=3")).await;
    assert!(rows(&page3).is_empty(), "{sort}");
    assert_eq!(page3["total"], 31, "{sort}");
    (first, second)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_register_pages_a_participant_through_their_own_changes_only_in_every_order() {
    let r = register().await;
    seed_changes(&r).await;
    seed_fixture_changes(&r).await;
    let sam = sign_in(&r, "sam", Role::Participant).await;
    seed_requested_changes(&r, "sam").await;

    // The 35 changes of the operator never reach the participant, in the total or on a page.
    let (first, second) = both_pages_as(&r, &sam, "title_asc").await;
    assert_eq!(
        first
            .into_iter()
            .map(|(_, title)| title)
            .collect::<Vec<_>>(),
        (1..=30)
            .map(|number| format!("Mine fixture {number:02}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(second[0].1, "Mine fixture 31");

    let (first, second) = both_pages_as(&r, &sam, "title_desc").await;
    assert_eq!(first[0].1, "Mine fixture 31");
    assert_eq!(second[0].1, "Mine fixture 01");

    // Every date is the same, so both date orders fall back to newest first across the page boundary.
    for sort in ["date_asc", "date_desc"] {
        let (first, second) = both_pages_as(&r, &sam, sort).await;
        let ids: Vec<i64> = first.iter().chain(&second).map(|(id, _)| *id).collect();
        assert!(
            ids.windows(2).all(|pair| pair[0] > pair[1]),
            "{sort}: changes of one date are not newest first: {ids:?}"
        );
    }

    // The operator still sees all 66 changes on the same sorted pages.
    let all = list_ok(&r, "sort=title_asc&page=1").await;
    assert_eq!(all["total"], 66);

    // A page past the end, and the cursor of the newest order, stay inside what the participant may see.
    let newest = list_as(&r, &sam, "").await;
    assert_eq!(newest["total"], 31);
    assert_eq!(rows(&newest).len(), PAGE_SIZE);
    let cursor = newest["nextAfter"].as_str().unwrap();
    let rest = list_as(&r, &sam, &format!("after={cursor}")).await;
    assert_eq!(rows(&rest).len(), 1);
    assert!(titles(&rest)[0].starts_with("Mine fixture"));
    assert!(rest["nextAfter"].is_null());
}
