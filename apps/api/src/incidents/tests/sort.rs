use std::collections::BTreeSet;

use super::*;
use crate::control_register::PAGE_SIZE;

/// Records an incident and returns its ID.
async fn record(
    f: &Fixture,
    request: &str,
    title: &str,
    kind: &str,
    severity: &str,
    aware_at: Option<&str>,
) -> String {
    let mut body = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": request,
        "title": title,
        "description": "Sort fixture incident.",
        "kind": kind,
        "severity": severity,
        "detectedAt": "2026-05-01T08:00:00Z",
        "ownerMemberId": "priya"
    });
    if let Some(aware_at) = aware_at {
        body["awareAt"] = json!(aware_at);
    }
    let (status, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["incident"]["id"].as_str().unwrap().to_owned()
}

/// Updates the breach assessment of the incident, aware since `aware_at`, with `decision`.
async fn decide(f: &Fixture, id: &str, request: &str, aware_at: &str, decision: Value) {
    let mut body = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": request,
        "processingRole": "controller",
        "awareAt": aware_at,
        "dataSubjectsNotificationDecision": "pending"
    });
    body.as_object_mut()
        .unwrap()
        .extend(decision.as_object().unwrap().clone());
    let (status, updated) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{id}/breach"),
        Some(&f.operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
}

/// Records seven incidents, oldest first, and returns their IDs:
/// 1 a low security incident; 2 a medium breach aware since 3 June, notification still due;
/// 3 a high breach aware since 25 May that the authority was notified of in time; 4 a critical
/// breach, both security and personal data, aware since 20 May, notification still due; 5 a
/// critical security incident; 6 a medium breach aware since 1 May that needs no notification;
/// 7 a high breach whose awareness is not recorded yet. The breaches whose 72-hour clock runs
/// are 2 and 4, and the earliest awareness belongs to the breach that needs no notification.
async fn seed_incidents(f: &Fixture) -> Vec<String> {
    let low = record(f, "sort-1", "Low security event", "security", "low", None).await;
    let later = record(
        f,
        "sort-2",
        "Later clock breach",
        "personal_data_breach",
        "medium",
        Some("2026-06-03T10:00:00Z"),
    )
    .await;
    let notified = record(
        f,
        "sort-3",
        "Notified breach",
        "personal_data_breach",
        "high",
        Some("2026-05-25T10:00:00Z"),
    )
    .await;
    decide(
        f,
        &notified,
        "sort-3-notified",
        "2026-05-25T10:00:00Z",
        json!({
            "authorityNotificationDecision": "notify",
            "authorityDecisionReasoning": "Risk to the rights of individuals.",
            "authorityNotifiedAt": "2026-05-26T10:00:00Z",
            "authorityNotificationRef": "DPA-2026-1"
        }),
    )
    .await;
    let earliest = record(
        f,
        "sort-4",
        "Earliest clock breach",
        "both",
        "critical",
        Some("2026-05-20T10:00:00Z"),
    )
    .await;
    let critical = record(
        f,
        "sort-5",
        "Critical security event",
        "security",
        "critical",
        None,
    )
    .await;
    let ruled_out = record(
        f,
        "sort-6",
        "Ruled out breach",
        "personal_data_breach",
        "medium",
        Some("2026-05-01T10:00:00Z"),
    )
    .await;
    decide(
        f,
        &ruled_out,
        "sort-6-ruled-out",
        "2026-05-01T10:00:00Z",
        json!({
            "authorityNotificationDecision": "not_required",
            "authorityDecisionReasoning": "Unlikely to result in a risk to individuals."
        }),
    )
    .await;
    let unaware = record(
        f,
        "sort-7",
        "Unaware breach",
        "personal_data_breach",
        "high",
        None,
    )
    .await;
    vec![low, later, notified, earliest, critical, ruled_out, unaware]
}

/// Thirty more medium security incidents, `Paged incident 01` to `Paged incident 30`, newer
/// than the seven of `seed_incidents`.
async fn seed_paged_incidents(f: &Fixture) {
    for number in 1..=30 {
        record(
            f,
            &format!("sort-paged-{number}"),
            &format!("Paged incident {number:02}"),
            "security",
            "medium",
            None,
        )
        .await;
    }
}

async fn list(f: &Fixture, query: &str) -> (StatusCode, Value) {
    send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}?{query}"),
        Some(&f.operator),
        None,
    )
    .await
}

async fn list_ok(f: &Fixture, query: &str) -> Value {
    let (status, page) = list(f, query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {page}");
    page
}

fn titles(page: &Value) -> Vec<String> {
    page["incidents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|incident| incident["title"].as_str().unwrap().to_owned())
        .collect()
}

fn incident_ids(page: &Value) -> Vec<String> {
    page["incidents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|incident| incident["id"].as_str().unwrap().to_owned())
        .collect()
}

fn strings(titles: &[&str]) -> Vec<String> {
    titles.iter().map(|title| (*title).to_owned()).collect()
}

/// `Paged incident NN` for each of the numbers, in the given order.
fn paged(numbers: impl IntoIterator<Item = usize>) -> Vec<String> {
    numbers
        .into_iter()
        .map(|number| format!("Paged incident {number:02}"))
        .collect()
}

/// Both pages of the 37 incidents under `sort`: page 1 is full and another follows, page 2
/// holds the other seven and is the last, neither hands out a cursor, no incident repeats and
/// page 3 is empty.
async fn both_pages(f: &Fixture, sort: &str) -> (Vec<String>, Vec<String>) {
    let page1 = list_ok(f, &format!("sort={sort}&page=1")).await;
    assert_eq!(page1["total"], 37, "{sort}");
    assert_eq!(page1["hasMore"], true, "{sort}");
    assert!(page1["nextBefore"].is_null(), "{sort}");
    let page2 = list_ok(f, &format!("sort={sort}&page=2")).await;
    assert_eq!(page2["total"], 37, "{sort}");
    assert_eq!(page2["hasMore"], false, "{sort}");
    assert!(page2["nextBefore"].is_null(), "{sort}");
    let (first, second) = (titles(&page1), titles(&page2));
    assert_eq!(first.len(), PAGE_SIZE, "{sort}");
    assert_eq!(second.len(), 7, "{sort}");
    let distinct: BTreeSet<String> = incident_ids(&page1)
        .into_iter()
        .chain(incident_ids(&page2))
        .collect();
    assert_eq!(
        distinct.len(),
        37,
        "{sort}: an incident repeats or is missing"
    );
    let page3 = list_ok(f, &format!("sort={sort}&page=3")).await;
    assert!(titles(&page3).is_empty(), "{sort}");
    assert_eq!(page3["hasMore"], false, "{sort}");
    (first, second)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn incident_register_sorts_by_severity_and_by_the_running_notification_deadline() {
    let f = fixture().await;
    let ids = seed_incidents(&f).await;

    // Another workspace's incident never joins this workspace's sorted pages.
    let foreign = fixture().await;
    record(
        &foreign,
        "sort-foreign",
        "Foreign breach",
        "personal_data_breach",
        "critical",
        Some("2000-01-01T00:00:00Z"),
    )
    .await;

    // The breach clocks are what the fixture says: the breaches of 2 and 4 are not notified and
    // not ruled out, so their 72 hours still run (or ran out), unlike 3, 6 and 7.
    let page = list_ok(&f, "").await;
    let clock_of = |title: &str| -> String {
        page["incidents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|incident| incident["title"] == title)
            .map(|incident| incident["breach"]["clockState"].as_str().unwrap_or("none"))
            .unwrap()
            .to_owned()
    };
    for running in ["Later clock breach", "Earliest clock breach"] {
        let state = clock_of(running);
        assert!(
            ["pending", "due_soon", "past_deadline"].contains(&state.as_str()),
            "{running}: {state}"
        );
    }
    assert_eq!(clock_of("Notified breach"), "notified_on_time");
    assert_eq!(clock_of("Ruled out breach"), "not_required");
    assert_eq!(clock_of("Unaware breach"), "unstarted");
    assert_eq!(clock_of("Critical security event"), "none");

    // The default order is newest first, whether or not `sort` says so. Severity ties are newest
    // first. `deadline_asc` lists the breaches whose clock runs, earliest awareness first, and
    // then every other incident newest first, however early its awareness was.
    let newest = strings(&[
        "Unaware breach",
        "Ruled out breach",
        "Critical security event",
        "Earliest clock breach",
        "Notified breach",
        "Later clock breach",
        "Low security event",
    ]);
    assert_eq!(titles(&page), newest);
    let orders = [
        ("newest", newest),
        (
            "severity_desc",
            strings(&[
                "Critical security event",
                "Earliest clock breach",
                "Unaware breach",
                "Notified breach",
                "Ruled out breach",
                "Later clock breach",
                "Low security event",
            ]),
        ),
        (
            "severity_asc",
            strings(&[
                "Low security event",
                "Ruled out breach",
                "Later clock breach",
                "Unaware breach",
                "Notified breach",
                "Critical security event",
                "Earliest clock breach",
            ]),
        ),
        (
            "deadline_asc",
            strings(&[
                "Earliest clock breach",
                "Later clock breach",
                "Unaware breach",
                "Ruled out breach",
                "Critical security event",
                "Notified breach",
                "Low security event",
            ]),
        ),
    ];
    for (sort, expected) in orders {
        let page = list_ok(&f, &format!("sort={sort}")).await;
        assert_eq!(titles(&page), expected, "{sort}");
        assert_eq!(page["total"], 7, "{sort}");
        assert_eq!(page["hasMore"], false, "{sort}");
        assert!(page["nextBefore"].is_null(), "{sort}");
    }

    // The cursor still pages the newest order, with an explicit newest sort too.
    let cursor = &ids[3];
    for query in [
        format!("before={cursor}"),
        format!("before={cursor}&sort=newest"),
    ] {
        let page = list_ok(&f, &query).await;
        assert_eq!(
            titles(&page),
            strings(&[
                "Notified breach",
                "Later clock breach",
                "Low security event"
            ]),
            "{query}"
        );
        assert_eq!(page["hasMore"], false, "{query}");
    }

    // Pages are numbered from 1 in every order; a page past the end is empty.
    let page = list_ok(&f, "sort=deadline_asc&page=1").await;
    assert_eq!(titles(&page).len(), 7);
    assert_eq!(page["hasMore"], false);
    let page = list_ok(&f, "sort=deadline_asc&page=2").await;
    assert!(titles(&page).is_empty());
    assert_eq!(page["hasMore"], false);
    assert!(page["nextBefore"].is_null());

    // A cursor belongs to the newest order and never combines with a page; bad sorts and pages
    // are refused.
    for bad in [
        "sort=unknown".to_owned(),
        "sort=deadlineAsc".to_owned(),
        "page=0".to_owned(),
        "page=01".to_owned(),
        "page=abc".to_owned(),
        "page=999999999999999999".to_owned(),
        format!("before={cursor}&sort=severity_desc"),
        format!("before={cursor}&sort=deadline_asc"),
        format!("before={cursor}&page=1"),
        format!("before={cursor}&sort=newest&page=2"),
    ] {
        assert_eq!(
            list(&f, &bad).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn incident_register_pages_across_the_page_boundary_in_every_order_without_repeats_or_gaps() {
    let f = fixture().await;
    seed_incidents(&f).await;
    seed_paged_incidents(&f).await;
    assert_eq!(PAGE_SIZE, 30);

    // Each order puts 30 incidents on page 1 and the other seven on page 2, with the page
    // boundary inside the run of 30 medium, not running incidents, which are newest first.
    let orders = [
        (
            "severity_desc",
            [
                strings(&[
                    "Critical security event",
                    "Earliest clock breach",
                    "Unaware breach",
                    "Notified breach",
                ]),
                paged((5..=30).rev()),
            ]
            .concat(),
            [
                paged((1..=4).rev()),
                strings(&[
                    "Ruled out breach",
                    "Later clock breach",
                    "Low security event",
                ]),
            ]
            .concat(),
        ),
        (
            "severity_asc",
            [strings(&["Low security event"]), paged((2..=30).rev())].concat(),
            [
                paged([1]),
                strings(&[
                    "Ruled out breach",
                    "Later clock breach",
                    "Unaware breach",
                    "Notified breach",
                    "Critical security event",
                    "Earliest clock breach",
                ]),
            ]
            .concat(),
        ),
        (
            "deadline_asc",
            [
                strings(&["Earliest clock breach", "Later clock breach"]),
                paged((3..=30).rev()),
            ]
            .concat(),
            [
                paged((1..=2).rev()),
                strings(&[
                    "Unaware breach",
                    "Ruled out breach",
                    "Critical security event",
                    "Notified breach",
                    "Low security event",
                ]),
            ]
            .concat(),
        ),
    ];
    for (sort, first, second) in orders {
        let (page1, page2) = both_pages(&f, sort).await;
        assert_eq!(page1, first, "{sort} page 1");
        assert_eq!(page2, second, "{sort} page 2");
    }

    // The newest order pages by cursor and by number alike and hands out the cursor only while
    // another page follows.
    let page1 = list_ok(&f, "").await;
    assert_eq!(titles(&page1), paged((1..=30).rev()));
    assert_eq!(page1["hasMore"], true);
    let cursor = page1["nextBefore"].as_str().unwrap();
    let rest = strings(&[
        "Unaware breach",
        "Ruled out breach",
        "Critical security event",
        "Earliest clock breach",
        "Notified breach",
        "Later clock breach",
        "Low security event",
    ]);
    let page2 = list_ok(&f, &format!("before={cursor}")).await;
    assert_eq!(titles(&page2), rest);
    assert_eq!(page2["hasMore"], false);
    assert!(page2["nextBefore"].is_null());
    let by_number = list_ok(&f, "page=2").await;
    assert_eq!(titles(&by_number), rest);
    assert_eq!(by_number["hasMore"], false);
    assert!(by_number["nextBefore"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn incident_register_pages_a_reviewer_through_the_pinned_incidents_only_in_every_order() {
    let f = fixture().await;
    seed_incidents(&f).await;
    seed_paged_incidents(&f).await;
    let auditor = f
        .add_member("alex", "Alex Auditor", Role::Reviewer, &[])
        .await;
    let engagement = f.create_released_engagement("sort-audit", "alex").await;

    // The engagement pins 32 of the 37 incidents: all but five of the seven that the sort fixture
    // records, leaving a critical breach whose clock runs and a critical security event.
    sqlx::query(
        "INSERT INTO audit_engagement_incidents
            (workspace_id, engagement_id, incident_id, pinned_by_member_id)
         SELECT workspace_id, $2, id, 'priya' FROM incidents
         WHERE workspace_id = $1 AND title NOT IN
            ('Low security event', 'Later clock breach', 'Notified breach',
             'Ruled out breach', 'Unaware breach')",
    )
    .bind(&f.workspace)
    .bind(&engagement)
    .execute(&f.pool)
    .await
    .unwrap();

    let as_reviewer = |query: String| {
        let (app, cookie) = (f.app.clone(), auditor.clone());
        async move {
            let (status, page) = send_json(
                &app,
                Method::GET,
                &format!("{INCIDENTS}?{query}"),
                Some(&cookie),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{query}: {page}");
            page
        }
    };

    let orders = [
        (
            "severity_desc",
            [
                strings(&["Critical security event", "Earliest clock breach"]),
                paged((3..=30).rev()),
            ]
            .concat(),
            paged([2, 1]),
        ),
        (
            "severity_asc",
            paged((1..=30).rev()),
            strings(&["Critical security event", "Earliest clock breach"]),
        ),
        (
            "deadline_asc",
            [strings(&["Earliest clock breach"]), paged((2..=30).rev())].concat(),
            [paged([1]), strings(&["Critical security event"])].concat(),
        ),
    ];
    for (sort, first, second) in orders {
        let page1 = as_reviewer(format!("sort={sort}&page=1")).await;
        let page2 = as_reviewer(format!("sort={sort}&page=2")).await;
        let page3 = as_reviewer(format!("sort={sort}&page=3")).await;
        assert_eq!(titles(&page1), first, "{sort} page 1");
        assert_eq!(titles(&page2), second, "{sort} page 2");
        assert!(titles(&page3).is_empty(), "{sort}");
        assert_eq!(page1["total"], 32, "{sort}");
        assert_eq!(page2["total"], 32, "{sort}");
        assert_eq!(page1["hasMore"], true, "{sort}");
        assert_eq!(page2["hasMore"], false, "{sort}");
        assert!(page1["nextBefore"].is_null(), "{sort}");
        let both: BTreeSet<String> = incident_ids(&page1)
            .into_iter()
            .chain(incident_ids(&page2))
            .collect();
        assert_eq!(both.len(), 32, "{sort}: an incident repeats or is missing");
    }

    // The operator's register is not narrowed by the engagement.
    assert_eq!(list_ok(&f, "sort=severity_desc&page=1").await["total"], 37);
}
