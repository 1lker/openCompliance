use std::collections::BTreeSet;

use super::*;
use crate::control_register::PAGE_SIZE;

const VULNERABILITIES: &str = "/api/vulnerabilities";

/// Days to fix a critical, high, medium and low finding under the workspace policy of the sort
/// tests, which set the due date of a finding to its day of discovery plus these.
const CRITICAL_DAYS: u64 = 10;
const HIGH_DAYS: u64 = 20;
const MEDIUM_DAYS: u64 = 40;
const LOW_DAYS: u64 = 80;

struct Register {
    pool: PgPool,
    app: Router,
    workspace: String,
    op: String,
}

/// A workspace with its own deadline policy, so the due dates the tests expect do not depend on
/// the defaults.
async fn register() -> Register {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let workspace = access::random_token().unwrap();
    let op = sign_in(
        &app,
        &pool,
        &workspace,
        "op-a",
        "Priya Shah",
        Role::Operator,
    )
    .await;
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/vulnerabilities/policy",
        &op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "sort-policy",
            "criticalDays": CRITICAL_DAYS,
            "highDays": HIGH_DAYS,
            "mediumDays": MEDIUM_DAYS,
            "lowDays": LOW_DAYS,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Register {
        pool,
        app,
        workspace,
        op,
    }
}

/// Records a finding made `found_at` and checks the due date the policy gives it.
async fn record(
    r: &Register,
    request: &str,
    title: &str,
    severity: &str,
    found_at: NaiveDate,
    days: u64,
) -> String {
    let (status, created) = call(
        &r.app,
        Method::POST,
        VULNERABILITIES,
        &r.op,
        Some(json!({
            "workspaceId": r.workspace,
            "memberId": "op-a",
            "requestId": request,
            "source": "manual",
            "title": title,
            "severity": severity,
            "foundAt": found_at.to_string(),
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let due = found_at.checked_add_days(Days::new(days)).unwrap();
    assert_eq!(created["vulnerability"]["dueDate"], due.to_string());
    created["vulnerability"]["id"].as_str().unwrap().to_owned()
}

fn date(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

/// Records six findings, oldest first, and returns their IDs. Their due dates, earliest first,
/// are Delta (25 Jan), Charlie (13 Mar), Bravo (20 Mar), Foxtrot (23 Mar), Echo (11 Apr) and
/// Alpha (20 May); two are critical, one high, one medium and two low.
async fn seed_findings(r: &Register) -> Vec<String> {
    let mut ids = Vec::new();
    for (title, severity, found_at, days) in [
        ("Alpha low", "low", date(2026, 3, 1), LOW_DAYS),
        (
            "Bravo critical",
            "critical",
            date(2026, 3, 10),
            CRITICAL_DAYS,
        ),
        ("Charlie medium", "medium", date(2026, 2, 1), MEDIUM_DAYS),
        ("Delta high", "high", date(2026, 1, 5), HIGH_DAYS),
        ("Echo critical", "critical", date(2026, 4, 1), CRITICAL_DAYS),
        ("Foxtrot low", "low", date(2026, 1, 2), LOW_DAYS),
    ] {
        let request = format!("sort-{}", ids.len());
        ids.push(record(r, &request, title, severity, found_at, days).await);
    }
    ids
}

/// Thirty more low findings made on one day, `Paged finding 01` to `Paged finding 30`, so
/// they share one due date, 6 May.
async fn seed_paged_findings(r: &Register) {
    let mut csv = String::from("external_key,title,severity,found_at\n");
    for number in 1..=30 {
        csv.push_str(&format!(
            "pg-{number:02},Paged finding {number:02},low,2026-02-15\n"
        ));
    }
    let (status, imported) = call(
        &r.app,
        Method::POST,
        "/api/vulnerabilities/import/apply",
        &r.op,
        Some(json!({
            "workspaceId": r.workspace,
            "memberId": "op-a",
            "requestId": "sort-import",
            "source": "scanner_import",
            "scannerName": "sort-scan",
            "scanComplete": false,
            "csv": csv,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let due: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT due_date::text FROM vulnerabilities
         WHERE workspace_id = $1 AND title LIKE 'Paged finding %'",
    )
    .bind(&r.workspace)
    .fetch_all(&r.pool)
    .await
    .unwrap();
    assert_eq!(
        due,
        [date(2026, 2, 15)
            .checked_add_days(Days::new(LOW_DAYS))
            .unwrap()
            .to_string()]
    );
}

async fn list(r: &Register, query: &str) -> (StatusCode, Value) {
    call(
        &r.app,
        Method::GET,
        &format!("{VULNERABILITIES}?{query}"),
        &r.op,
        None,
    )
    .await
}

async fn list_ok(r: &Register, query: &str) -> Value {
    let (status, page) = list(r, query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {page}");
    page
}

/// ID and title of each finding of the page, in order.
fn rows(page: &Value) -> Vec<(i64, String)> {
    page["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["id"].as_str().unwrap().parse().unwrap(),
                finding["title"].as_str().unwrap().to_owned(),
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

/// Both pages of the 36 findings under `sort`: page 1 is full and another follows, page 2 holds
/// the other six and is the last, neither hands out a cursor, no finding repeats and page 3 is
/// empty.
async fn both_pages(r: &Register, sort: &str) -> (Vec<(i64, String)>, Vec<(i64, String)>) {
    let page1 = list_ok(r, &format!("sort={sort}&page=1")).await;
    assert_eq!(page1["hasMore"], true, "{sort}");
    assert!(page1["nextBefore"].is_null(), "{sort}");
    let page2 = list_ok(r, &format!("sort={sort}&page=2")).await;
    assert_eq!(page2["hasMore"], false, "{sort}");
    assert!(page2["nextBefore"].is_null(), "{sort}");
    let (first, second) = (rows(&page1), rows(&page2));
    assert_eq!(first.len(), PAGE_SIZE, "{sort}");
    assert_eq!(second.len(), 6, "{sort}");
    let distinct: BTreeSet<i64> = first.iter().chain(&second).map(|(id, _)| *id).collect();
    assert_eq!(
        distinct.len(),
        36,
        "{sort}: a finding repeats or is missing"
    );
    let page3 = list_ok(r, &format!("sort={sort}&page=3")).await;
    assert!(rows(&page3).is_empty(), "{sort}");
    assert_eq!(page3["hasMore"], false, "{sort}");
    (first, second)
}

/// Checks that the pages hold the six fixture findings `head` before and `tail` after the run
/// of 30 `Paged finding` rows, which share their due date and severity and so come newest
/// first, and that the page boundary does not fall before the run starts or after it ends.
fn assert_run_between(
    first: &[(i64, String)],
    second: &[(i64, String)],
    head: &[&str],
    tail: &[&str],
    sort: &str,
) {
    let all: Vec<&(i64, String)> = first.iter().chain(second).collect();
    assert_eq!(all.len(), head.len() + 30 + tail.len(), "{sort}");
    let leading: Vec<&str> = all[..head.len()].iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(leading, head, "{sort}");
    let trailing: Vec<&str> = all[all.len() - tail.len()..]
        .iter()
        .map(|(_, t)| t.as_str())
        .collect();
    assert_eq!(trailing, tail, "{sort}");
    let run = &all[head.len()..all.len() - tail.len()];
    assert!(
        run.iter()
            .all(|(_, title)| title.starts_with("Paged finding")),
        "{sort}: {run:?}"
    );
    assert!(
        run.windows(2).all(|pair| pair[0].0 > pair[1].0),
        "{sort}: findings that tie are not newest first: {run:?}"
    );
    assert!(
        (head.len()..=head.len() + 30).contains(&first.len()),
        "{sort}: the page boundary is outside the run"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vulnerability_register_sorts_by_severity_and_due_date() {
    let r = register().await;
    let ids = seed_findings(&r).await;

    // Another workspace's finding never joins this workspace's sorted pages.
    let foreign = register().await;
    record(
        &foreign,
        "sort-foreign",
        "Foreign critical",
        "critical",
        date(2020, 1, 1),
        CRITICAL_DAYS,
    )
    .await;

    // The default order is newest first, whether or not `sort` says so. Findings of one severity
    // come newest first, and so do findings due on one day.
    let newest = strings(&[
        "Foxtrot low",
        "Echo critical",
        "Delta high",
        "Charlie medium",
        "Bravo critical",
        "Alpha low",
    ]);
    let default = list_ok(&r, "").await;
    assert_eq!(titles(&default), newest);
    let orders = [
        ("newest", newest),
        (
            "severity_desc",
            strings(&[
                "Echo critical",
                "Bravo critical",
                "Delta high",
                "Charlie medium",
                "Foxtrot low",
                "Alpha low",
            ]),
        ),
        (
            "severity_asc",
            strings(&[
                "Foxtrot low",
                "Alpha low",
                "Charlie medium",
                "Delta high",
                "Echo critical",
                "Bravo critical",
            ]),
        ),
        (
            "due_asc",
            strings(&[
                "Delta high",
                "Charlie medium",
                "Bravo critical",
                "Foxtrot low",
                "Echo critical",
                "Alpha low",
            ]),
        ),
        (
            "due_desc",
            strings(&[
                "Alpha low",
                "Echo critical",
                "Foxtrot low",
                "Bravo critical",
                "Charlie medium",
                "Delta high",
            ]),
        ),
        // Findings of one severity come earliest due first, so the older critical finding
        // comes before the newer one that falls due later.
        (
            "urgency",
            strings(&[
                "Bravo critical",
                "Echo critical",
                "Delta high",
                "Charlie medium",
                "Foxtrot low",
                "Alpha low",
            ]),
        ),
    ];
    for (sort, expected) in orders {
        let page = list_ok(&r, &format!("sort={sort}")).await;
        assert_eq!(titles(&page), expected, "{sort}");
        assert_eq!(page["hasMore"], false, "{sort}");
        assert!(page["nextBefore"].is_null(), "{sort}");
    }

    // The cursor still pages the newest order, with an explicit newest sort too.
    let cursor = &ids[4];
    for query in [
        format!("before={cursor}"),
        format!("before={cursor}&sort=newest"),
    ] {
        let page = list_ok(&r, &query).await;
        assert_eq!(
            titles(&page),
            strings(&[
                "Delta high",
                "Charlie medium",
                "Bravo critical",
                "Alpha low"
            ]),
            "{query}"
        );
        assert_eq!(page["hasMore"], false, "{query}");
    }

    // Pages are numbered from 1 in every order; a page past the end is empty.
    let page = list_ok(&r, "sort=due_asc&page=1").await;
    assert_eq!(titles(&page).len(), 6);
    assert_eq!(page["hasMore"], false);
    let page = list_ok(&r, "sort=due_asc&page=2").await;
    assert!(titles(&page).is_empty());
    assert_eq!(page["hasMore"], false);
    assert!(page["nextBefore"].is_null());

    // A cursor belongs to the newest order and never combines with a page; bad sorts and pages
    // are refused.
    for bad in [
        "sort=unknown".to_owned(),
        "sort=dueAsc".to_owned(),
        "page=0".to_owned(),
        "page=01".to_owned(),
        "page=abc".to_owned(),
        "page=999999999999999999".to_owned(),
        format!("before={cursor}&sort=severity_desc"),
        format!("before={cursor}&sort=due_asc"),
        format!("before={cursor}&sort=urgency"),
        format!("before={cursor}&page=1"),
        format!("before={cursor}&sort=newest&page=2"),
    ] {
        assert_eq!(
            list(&r, &bad).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vulnerability_register_pages_across_the_page_boundary_in_every_order_without_repeats_or_gaps()
 {
    let r = register().await;
    seed_findings(&r).await;
    seed_paged_findings(&r).await;
    assert_eq!(PAGE_SIZE, 30);

    // The 30 paged findings are low and due on one day, so each order puts them in one run
    // between the six fixture findings, and the page boundary falls inside the run for all
    // orders but `severity_asc`, which starts with the run.
    let orders: [(&str, &[&str], &[&str]); 5] = [
        (
            "severity_desc",
            &[
                "Echo critical",
                "Bravo critical",
                "Delta high",
                "Charlie medium",
            ],
            &["Foxtrot low", "Alpha low"],
        ),
        (
            "severity_asc",
            &[],
            &[
                "Foxtrot low",
                "Alpha low",
                "Charlie medium",
                "Delta high",
                "Echo critical",
                "Bravo critical",
            ],
        ),
        (
            "due_asc",
            &[
                "Delta high",
                "Charlie medium",
                "Bravo critical",
                "Foxtrot low",
                "Echo critical",
            ],
            &["Alpha low"],
        ),
        (
            "due_desc",
            &["Alpha low"],
            &[
                "Echo critical",
                "Foxtrot low",
                "Bravo critical",
                "Charlie medium",
                "Delta high",
            ],
        ),
        (
            "urgency",
            &[
                "Bravo critical",
                "Echo critical",
                "Delta high",
                "Charlie medium",
                "Foxtrot low",
            ],
            &["Alpha low"],
        ),
    ];
    for (sort, head, tail) in orders {
        let (first, second) = both_pages(&r, sort).await;
        assert_run_between(&first, &second, head, tail, sort);
    }

    // The newest order pages by cursor and by number alike and hands out the cursor only while
    // another page follows.
    let page1 = list_ok(&r, "").await;
    let first = rows(&page1);
    assert_eq!(first.len(), PAGE_SIZE);
    assert!(
        first
            .iter()
            .all(|(_, title)| title.starts_with("Paged finding"))
    );
    assert!(first.windows(2).all(|pair| pair[0].0 > pair[1].0));
    assert_eq!(page1["hasMore"], true);
    let cursor = page1["nextBefore"].as_str().unwrap();
    let rest = strings(&[
        "Foxtrot low",
        "Echo critical",
        "Delta high",
        "Charlie medium",
        "Bravo critical",
        "Alpha low",
    ]);
    let page2 = list_ok(&r, &format!("before={cursor}")).await;
    assert_eq!(titles(&page2), rest);
    assert_eq!(page2["hasMore"], false);
    assert!(page2["nextBefore"].is_null());
    let by_number = list_ok(&r, "page=2").await;
    assert_eq!(titles(&by_number), rest);
    assert_eq!(by_number["hasMore"], false);
    assert!(by_number["nextBefore"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vulnerability_register_pages_a_reviewer_through_the_selected_findings_only_in_every_order()
{
    let r = register().await;
    seed_findings(&r).await;
    seed_paged_findings(&r).await;
    let auditor = sign_in(
        &r.app,
        &r.pool,
        &r.workspace,
        "rev-1",
        "Daniel Okafor",
        Role::Reviewer,
    )
    .await;

    // An open, released engagement of the reviewer selects 32 of the 36 findings: the 30 paged
    // ones, Delta high and Echo critical.
    let engagement = "eng-vuln-sort-1";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, created_by_member_id,
              released_at, released_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 'SOC 2 Vulnerability Sort', DATE '2026-01-01', DATE '2026-12-31',
                 'op-a', statement_timestamp(), 'op-a', 'eng-sort-req', $3)",
    )
    .bind(&r.workspace)
    .bind(engagement)
    .bind([1u8; 32].as_slice())
    .execute(&r.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'rev-1', true, 'op-a')",
    )
    .bind(&r.workspace)
    .bind(engagement)
    .execute(&r.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vulnerability_reviewer_selections
             (workspace_id, vulnerability_id, engagement_id, selected_by_member_id)
         SELECT workspace_id, id, $2, 'op-a' FROM vulnerabilities
         WHERE workspace_id = $1
           AND title NOT IN ('Alpha low', 'Bravo critical', 'Charlie medium', 'Foxtrot low')",
    )
    .bind(&r.workspace)
    .bind(engagement)
    .execute(&r.pool)
    .await
    .unwrap();

    let orders: [(&str, &[&str], &[&str]); 5] = [
        ("severity_desc", &["Echo critical", "Delta high"], &[]),
        ("severity_asc", &[], &["Delta high", "Echo critical"]),
        ("due_asc", &["Delta high", "Echo critical"], &[]),
        ("due_desc", &[], &["Echo critical", "Delta high"]),
        ("urgency", &["Echo critical", "Delta high"], &[]),
    ];
    for (sort, head, tail) in orders {
        let mut pages = Vec::new();
        for number in 1..=3 {
            let (status, page) = call(
                &r.app,
                Method::GET,
                &format!("{VULNERABILITIES}?sort={sort}&page={number}"),
                &auditor,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{sort} page {number}: {page}");
            pages.push(page);
        }
        let (first, second) = (rows(&pages[0]), rows(&pages[1]));
        assert_eq!(first.len(), PAGE_SIZE, "{sort}");
        assert_eq!(second.len(), 2, "{sort}");
        assert_eq!(pages[0]["hasMore"], true, "{sort}");
        assert_eq!(pages[1]["hasMore"], false, "{sort}");
        assert!(pages[0]["nextBefore"].is_null(), "{sort}");
        assert!(pages[1]["nextBefore"].is_null(), "{sort}");
        assert!(rows(&pages[2]).is_empty(), "{sort}");
        let distinct: BTreeSet<i64> = first.iter().chain(&second).map(|(id, _)| *id).collect();
        assert_eq!(
            distinct.len(),
            32,
            "{sort}: a finding repeats or is missing"
        );
        assert_run_between(&first, &second, head, tail, sort);
    }

    // The operator's register is not narrowed by the engagement.
    let all = list_ok(&r, "sort=severity_desc&page=2").await;
    assert_eq!(rows(&all).len(), 6);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vulnerability_register_urgency_order_lists_the_earliest_deadlines_first() {
    let r = register().await;

    // Forty critical findings, recorded in the order of their deadlines (the first recorded is
    // due first), all long past due, then a low finding with the earliest deadline of all.
    for number in 1..=40u64 {
        let found_at = date(2020, 1, 1)
            .checked_add_days(Days::new(number))
            .unwrap();
        record(
            &r,
            &format!("urgency-{number:02}"),
            &format!("Past due critical {number:02}"),
            "critical",
            found_at,
            CRITICAL_DAYS,
        )
        .await;
    }
    record(
        &r,
        "urgency-low",
        "Past due low earliest",
        "low",
        date(2019, 1, 1),
        LOW_DAYS,
    )
    .await;

    // The severity order ties by newest first, so its first page starts with the finding due
    // last and leaves the earliest deadlines to the next page.
    let by_severity = list_ok(&r, "timeliness=open_past_due&sort=severity_desc").await;
    assert_eq!(titles(&by_severity)[0], "Past due critical 40");

    // The urgency order lists every critical finding by its deadline, earliest first, and then
    // the low one; the page boundary falls after the thirtieth.
    let page1 = list_ok(&r, "timeliness=open_past_due&sort=urgency&page=1").await;
    let page2 = list_ok(&r, "timeliness=open_past_due&sort=urgency&page=2").await;
    assert_eq!(page1["hasMore"], true);
    assert_eq!(page2["hasMore"], false);
    assert!(page1["nextBefore"].is_null());
    assert!(page2["nextBefore"].is_null());
    let first = rows(&page1);
    assert_eq!(first.len(), PAGE_SIZE);
    let expected_first: Vec<String> = (1..=PAGE_SIZE)
        .map(|number| format!("Past due critical {number:02}"))
        .collect();
    assert_eq!(titles(&page1), expected_first);
    assert!(
        first.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "the findings due first were recorded first: {first:?}"
    );
    let mut expected_second: Vec<String> = (PAGE_SIZE + 1..=40)
        .map(|number| format!("Past due critical {number:02}"))
        .collect();
    expected_second.push("Past due low earliest".to_owned());
    assert_eq!(titles(&page2), expected_second);
}
