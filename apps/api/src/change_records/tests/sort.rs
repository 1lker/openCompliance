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

fn strings(titles: &[&str]) -> Vec<String> {
    titles.iter().map(|title| (*title).to_owned()).collect()
}

/// `Zz fixture NN` for each of the numbers, in the given order.
fn zz(numbers: impl IntoIterator<Item = usize>) -> Vec<String> {
    numbers
        .into_iter()
        .map(|number| format!("Zz fixture {number:02}"))
        .collect()
}

/// Both pages of the 35 changes under `sort`: page 1 is full and another follows, page 2 holds
/// the other five and is the last, neither hands out a cursor, no change repeats and page 3 is
/// empty.
async fn both_pages(r: &Register, sort: &str) -> (Vec<(i64, String)>, Vec<(i64, String)>) {
    let page1 = list_ok(r, &format!("sort={sort}&page=1")).await;
    assert_eq!(page1["total"], 35, "{sort}");
    assert_eq!(page1["hasMore"], true, "{sort}");
    assert!(page1["nextAfter"].is_null(), "{sort}");
    let page2 = list_ok(r, &format!("sort={sort}&page=2")).await;
    assert_eq!(page2["total"], 35, "{sort}");
    assert_eq!(page2["hasMore"], false, "{sort}");
    assert!(page2["nextAfter"].is_null(), "{sort}");
    let (first, second) = (rows(&page1), rows(&page2));
    assert_eq!(first.len(), PAGE_SIZE, "{sort}");
    assert_eq!(second.len(), 5, "{sort}");
    let distinct: BTreeSet<i64> = first.iter().chain(&second).map(|(id, _)| *id).collect();
    assert_eq!(distinct.len(), 35, "{sort}: a change repeats or is missing");
    let page3 = list_ok(r, &format!("sort={sort}&page=3")).await;
    assert!(rows(&page3).is_empty(), "{sort}");
    assert_eq!(page3["hasMore"], false, "{sort}");
    (first, second)
}

/// Checks that the 30 fixture changes, which share their date, form one run of `Zz fixture`
/// rows between `head` leading and `tail` trailing changes, newest first inside the run, with
/// the page boundary inside it.
fn assert_tied_run_by_id(
    first: &[(i64, String)],
    second: &[(i64, String)],
    head: usize,
    tail: usize,
) {
    let all: Vec<&(i64, String)> = first.iter().chain(second).collect();
    let run = &all[head..all.len() - tail];
    assert_eq!(run.len(), 30);
    assert!(
        run.iter().all(|(_, title)| title.starts_with("Zz fixture")),
        "{run:?}"
    );
    assert!(
        run.windows(2).all(|pair| pair[0].0 > pair[1].0),
        "changes of one date are not newest first: {run:?}"
    );
    assert!(head < first.len() && first.len() < head + 30);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_register_sorts_by_title_and_by_the_date_of_the_change() {
    let r = register().await;
    let ids = seed_changes(&r).await;

    // Another workspace's change never joins this workspace's sorted pages.
    let foreign = register().await;
    record(
        &foreign,
        "sort-foreign",
        "AAA Foreign",
        Some("2000-01-01T00:00:00Z"),
        None,
    )
    .await;

    // The default order is newest first, whether or not `sort` says so.
    let newest = strings(&[
        "Echo TLS renewal",
        "beta SSO policy",
        "Delta MDM policy",
        "Alpha IAM tighten",
        "gamma DNS rotation",
    ]);
    let default = list_ok(&r, "").await;
    assert_eq!(titles(&default), newest);

    // Title order ignores case. The date of a change is its actual time, else its planned time,
    // else its recording time: Echo and Alpha were made at other times than planned and Delta
    // was never planned, so it is dated by its recording, long after the others.
    let orders = [
        ("newest", newest),
        (
            "title_asc",
            strings(&[
                "Alpha IAM tighten",
                "beta SSO policy",
                "Delta MDM policy",
                "Echo TLS renewal",
                "gamma DNS rotation",
            ]),
        ),
        (
            "title_desc",
            strings(&[
                "gamma DNS rotation",
                "Echo TLS renewal",
                "Delta MDM policy",
                "beta SSO policy",
                "Alpha IAM tighten",
            ]),
        ),
        (
            "date_asc",
            strings(&[
                "Echo TLS renewal",
                "beta SSO policy",
                "gamma DNS rotation",
                "Alpha IAM tighten",
                "Delta MDM policy",
            ]),
        ),
        (
            "date_desc",
            strings(&[
                "Delta MDM policy",
                "Alpha IAM tighten",
                "gamma DNS rotation",
                "beta SSO policy",
                "Echo TLS renewal",
            ]),
        ),
    ];
    for (sort, expected) in orders {
        let page = list_ok(&r, &format!("sort={sort}")).await;
        assert_eq!(titles(&page), expected, "{sort}");
        assert_eq!(page["total"], 5, "{sort}");
        assert_eq!(page["hasMore"], false, "{sort}");
        assert!(page["nextAfter"].is_null(), "{sort}");
    }

    // The cursor still pages the newest order, with an explicit newest sort too.
    let cursor = ids[4];
    for query in [
        format!("after={cursor}"),
        format!("after={cursor}&sort=newest"),
    ] {
        let page = list_ok(&r, &query).await;
        assert_eq!(
            titles(&page),
            strings(&[
                "beta SSO policy",
                "Delta MDM policy",
                "Alpha IAM tighten",
                "gamma DNS rotation"
            ]),
            "{query}"
        );
        assert_eq!(page["hasMore"], false, "{query}");
    }

    // Pages are numbered from 1 in every order; a page past the end is empty.
    let page = list_ok(&r, "sort=title_asc&page=1").await;
    assert_eq!(titles(&page).len(), 5);
    assert_eq!(page["hasMore"], false);
    let page = list_ok(&r, "sort=title_asc&page=2").await;
    assert!(titles(&page).is_empty());
    assert_eq!(page["hasMore"], false);
    assert!(page["nextAfter"].is_null());

    // A cursor belongs to the newest order and never combines with a page; bad sorts and pages
    // are refused.
    for bad in [
        "sort=unknown".to_owned(),
        "sort=titleAsc".to_owned(),
        "page=0".to_owned(),
        "page=01".to_owned(),
        "page=abc".to_owned(),
        "page=999999999999999999".to_owned(),
        format!("after={cursor}&sort=title_asc"),
        format!("after={cursor}&sort=date_desc"),
        format!("after={cursor}&sort=needs_action"),
        format!("after={cursor}&page=1"),
        format!("after={cursor}&sort=newest&page=2"),
    ] {
        let answer = list(&r, &bad).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{bad}: {}",
            answer.text
        );
        assert_eq!(answer.error(), "invalid_request", "{bad}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_register_lists_changes_awaiting_approval_first_then_open_then_closed_by_planned_date()
 {
    let r = register().await;
    let ids = seed_changes(&r).await;
    // Oldest first: gamma (planned March), Alpha (January), Delta (not planned), beta (February),
    // Echo (May).
    for (id, state) in ids.iter().zip([
        "closed",
        "draft",
        "awaiting_approval",
        "awaiting_approval",
        "approved",
    ]) {
        sqlx::query(
            "UPDATE change_records SET state = $3::change_record_state
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&r.workspace)
        .bind(id)
        .bind(state)
        .execute(&r.pool)
        .await
        .unwrap();
    }

    // Awaiting approval by planned date with the unplanned change last, then the other open
    // changes by planned date, then the closed one.
    let page = list_ok(&r, "sort=needs_action").await;
    assert_eq!(
        titles(&page),
        strings(&[
            "beta SSO policy",
            "Delta MDM policy",
            "Alpha IAM tighten",
            "Echo TLS renewal",
            "gamma DNS rotation",
        ])
    );
    assert_eq!(page["total"], 5);
    assert_eq!(page["hasMore"], false);
    assert!(page["nextAfter"].is_null());

    // The order pages by page number; a page past the end is empty.
    let page = list_ok(&r, "sort=needs_action&page=2").await;
    assert!(titles(&page).is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_register_pages_across_the_page_boundary_in_every_order_without_repeats_or_gaps() {
    let r = register().await;
    seed_changes(&r).await;
    seed_fixture_changes(&r).await;
    assert_eq!(PAGE_SIZE, 30);

    // Title orders: the page boundary falls between two fixture titles.
    let (first, second) = both_pages(&r, "title_asc").await;
    let mut expected_first = strings(&[
        "Alpha IAM tighten",
        "beta SSO policy",
        "Delta MDM policy",
        "Echo TLS renewal",
        "gamma DNS rotation",
    ]);
    expected_first.extend(zz(1..=25));
    assert_eq!(
        first.into_iter().map(|(_, t)| t).collect::<Vec<_>>(),
        expected_first
    );
    assert_eq!(
        second.into_iter().map(|(_, t)| t).collect::<Vec<_>>(),
        zz(26..=30)
    );

    let (first, second) = both_pages(&r, "title_desc").await;
    assert_eq!(
        first.into_iter().map(|(_, t)| t).collect::<Vec<_>>(),
        zz((1..=30).rev())
    );
    assert_eq!(
        second.into_iter().map(|(_, t)| t).collect::<Vec<_>>(),
        strings(&[
            "gamma DNS rotation",
            "Echo TLS renewal",
            "Delta MDM policy",
            "beta SSO policy",
            "Alpha IAM tighten",
        ])
    );

    // Date orders: the 30 fixture changes share one date, so the page boundary falls inside a
    // run of ties, which are newest first.
    let (first, second) = both_pages(&r, "date_asc").await;
    assert_tied_run_by_id(&first, &second, 3, 2);
    let leading: Vec<&str> = first[..3].iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(
        leading,
        ["Echo TLS renewal", "beta SSO policy", "gamma DNS rotation"]
    );
    let trailing: Vec<&str> = second[3..].iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(trailing, ["Alpha IAM tighten", "Delta MDM policy"]);

    let (first, second) = both_pages(&r, "date_desc").await;
    assert_tied_run_by_id(&first, &second, 2, 3);
    let leading: Vec<&str> = first[..2].iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(leading, ["Delta MDM policy", "Alpha IAM tighten"]);
    let trailing: Vec<&str> = second[2..].iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(
        trailing,
        ["gamma DNS rotation", "beta SSO policy", "Echo TLS renewal"]
    );

    // The newest order pages by cursor and by number alike and hands out the cursor only while
    // another page follows.
    let page1 = list_ok(&r, "").await;
    let first = rows(&page1);
    assert_eq!(first.len(), PAGE_SIZE);
    assert!(
        first
            .iter()
            .all(|(_, title)| title.starts_with("Zz fixture"))
    );
    assert!(first.windows(2).all(|pair| pair[0].0 > pair[1].0));
    assert_eq!(page1["hasMore"], true);
    let cursor = page1["nextAfter"].as_str().unwrap();
    let rest = strings(&[
        "Echo TLS renewal",
        "beta SSO policy",
        "Delta MDM policy",
        "Alpha IAM tighten",
        "gamma DNS rotation",
    ]);
    let page2 = list_ok(&r, &format!("after={cursor}")).await;
    assert_eq!(titles(&page2), rest);
    assert_eq!(page2["hasMore"], false);
    assert!(page2["nextAfter"].is_null());
    let by_number = list_ok(&r, "page=2").await;
    assert_eq!(titles(&by_number), rest);
    assert_eq!(by_number["hasMore"], false);
    assert!(by_number["nextAfter"].is_null());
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_register_pages_a_reviewer_through_the_sampled_changes_only_in_every_order() {
    let r = register().await;
    seed_changes(&r).await;
    seed_fixture_changes(&r).await;
    let auditor = sign_in(&r, "auditor", Role::Reviewer).await;

    // Sample every change but three into an open, released engagement of the reviewer: 32 of 35.
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, 'eng-sort-sample', 'SOC 2 Change Sample', DATE '2026-01-01', DATE '2026-12-31',
                 'auditor', 'alice', 'eng-sort-req', decode(repeat('22', 32), 'hex'),
                 statement_timestamp(), 'alice')",
    )
    .bind(&r.workspace)
    .execute(&r.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, 'eng-sort-sample', 'auditor', true, 'alice')",
    )
    .bind(&r.workspace)
    .execute(&r.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         SELECT workspace_id, 'eng-sort-sample', id
         FROM change_records
         WHERE workspace_id = $1
           AND title NOT IN ('Delta MDM policy', 'Echo TLS renewal', 'gamma DNS rotation')",
    )
    .bind(&r.workspace)
    .execute(&r.pool)
    .await
    .unwrap();

    for (sort, first_titles, second_titles) in [
        (
            "title_asc",
            [
                strings(&["Alpha IAM tighten", "beta SSO policy"]),
                zz(1..=28),
            ]
            .concat(),
            zz(29..=30),
        ),
        (
            "title_desc",
            zz((1..=30).rev()),
            strings(&["beta SSO policy", "Alpha IAM tighten"]),
        ),
    ] {
        let page1 = list_as(&r, &auditor, &format!("sort={sort}&page=1")).await;
        assert_eq!(page1["total"], 32, "{sort}");
        assert_eq!(page1["hasMore"], true, "{sort}");
        assert_eq!(titles(&page1), first_titles, "{sort}");
        let page2 = list_as(&r, &auditor, &format!("sort={sort}&page=2")).await;
        assert_eq!(page2["total"], 32, "{sort}");
        assert_eq!(page2["hasMore"], false, "{sort}");
        assert_eq!(titles(&page2), second_titles, "{sort}");
        assert!(page1["nextAfter"].is_null() && page2["nextAfter"].is_null());
    }

    // Both date orders hold each of the 32 sampled changes once and never the three others.
    for sort in ["date_asc", "date_desc"] {
        let page1 = list_as(&r, &auditor, &format!("sort={sort}&page=1")).await;
        let page2 = list_as(&r, &auditor, &format!("sort={sort}&page=2")).await;
        assert_eq!(page1["total"], 32, "{sort}");
        let shown: Vec<String> = titles(&page1).into_iter().chain(titles(&page2)).collect();
        assert_eq!(shown.len(), 32, "{sort}");
        for hidden in ["Delta MDM policy", "Echo TLS renewal", "gamma DNS rotation"] {
            assert!(
                !shown.iter().any(|title| title == hidden),
                "{sort}: {hidden}"
            );
        }
        assert_eq!(shown.iter().collect::<BTreeSet<_>>().len(), 32, "{sort}");
    }

    // The operator's page 2 of the same order still holds what the reviewer's does not.
    let operator = list_ok(&r, "sort=title_asc&page=2").await;
    assert_eq!(operator["total"], 35);
    assert_eq!(titles(&operator), zz(26..=30));
}

/// Records a draft change of `title` straight in the table and returns its ID.
async fn insert_titled(r: &Register, title: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, planned_at)
         VALUES ($1, $2, 'cloud-console-and-iam'::change_record_category,
                 'standard'::change_record_type, 'draft'::change_record_state, 'alice',
                 TIMESTAMPTZ '2024-04-01 10:00:00+00')
         RETURNING id",
    )
    .bind(&r.workspace)
    .bind(title)
    .fetch_one(&r.pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn change_register_puts_changes_of_one_title_newest_first_in_both_title_orders_across_the_page_boundary()
 {
    let r = register().await;
    sqlx::query(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, planned_at)
         SELECT $1, 'Pg ' || lpad(n::text, 2, '0'),
                'cloud-console-and-iam'::change_record_category,
                'standard'::change_record_type, 'draft'::change_record_state, 'alice',
                TIMESTAMPTZ '2024-04-01 10:00:00+00'
         FROM generate_series(1, 29) n",
    )
    .bind(&r.workspace)
    .execute(&r.pool)
    .await
    .unwrap();
    // Three changes share a title, which sorts after the 29 others, so the page boundary falls
    // between the newest of them and the other two. Their order is the order of their IDs, newest
    // first, as it is for any changes that tie.
    let oldest = insert_titled(&r, "Twin change").await;
    let middle = insert_titled(&r, "Twin change").await;
    let newest = insert_titled(&r, "Twin change").await;
    assert!(oldest < middle && middle < newest);

    let page1 = list_ok(&r, "sort=title_asc&page=1").await;
    let page2 = list_ok(&r, "sort=title_asc&page=2").await;
    assert_eq!(page1["total"], 32);
    assert_eq!(page1["hasMore"], true);
    assert_eq!(page2["hasMore"], false);
    let first = rows(&page1);
    assert_eq!(first.len(), PAGE_SIZE);
    assert_eq!(first.last().unwrap(), &(newest, "Twin change".to_owned()));
    assert_eq!(
        rows(&page2),
        [
            (middle, "Twin change".to_owned()),
            (oldest, "Twin change".to_owned())
        ]
    );
    assert_eq!(
        titles(&page1)[..29],
        (1..=29)
            .map(|number| format!("Pg {number:02}"))
            .collect::<Vec<_>>()
    );

    // Z to A turns the titles around and keeps the changes of one title newest first.
    let page1 = list_ok(&r, "sort=title_desc&page=1").await;
    let page2 = list_ok(&r, "sort=title_desc&page=2").await;
    let first = rows(&page1);
    assert_eq!(first.len(), PAGE_SIZE);
    assert_eq!(
        first[..3],
        [
            (newest, "Twin change".to_owned()),
            (middle, "Twin change".to_owned()),
            (oldest, "Twin change".to_owned())
        ]
    );
    assert_eq!(titles(&page1)[3], "Pg 29");
    assert_eq!(titles(&page2), strings(&["Pg 02", "Pg 01"]));
    assert_eq!(page2["hasMore"], false);

    // Reading the pages again gives the same rows: the order of a tie does not move between reads.
    for sort in ["title_asc", "title_desc"] {
        let again = rows(&list_ok(&r, &format!("sort={sort}&page=1")).await);
        let before = rows(&list_ok(&r, &format!("sort={sort}&page=1")).await);
        assert_eq!(again, before, "{sort}");
    }
}
