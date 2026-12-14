use std::collections::BTreeSet;

use super::*;

/// What the five sort fixture vendors were given on registration.
struct Seeded {
    /// Next review dates of Alpha Cloud, Echo Stats and bravo mail.
    alpha_review: String,
    echo_review: String,
    bravo_review: String,
    /// The ID of the ended vendor, a valid page cursor.
    delta_id: String,
}

/// Registers five vendors in one workspace: Charlie Pay stays proposed, Alpha Cloud and Echo
/// Stats are in use (approved ten and twenty days ago), bravo mail is approved only (thirty days
/// ago) and delta fax was in use and ended. Only the three scheduled vendors have a next review
/// date; the order of their dates is the reverse of the order of their registration.
async fn seed_vendors(fx: &Fixture) -> Seeded {
    let Ok(rule) = tiering::rule() else {
        panic!("tiering rule")
    };
    let review_after = |approved_on: NaiveDate| {
        rule.next_review(Tier::Low, approved_on)
            .map(|day| day.to_string())
            .unwrap()
    };

    let proposed = fx
        .create("sort-charlie", "Charlie Pay", "none", "none")
        .await;
    assert_eq!(proposed["status"], "proposed");

    let alpha_on = fx.today - Days::new(10);
    let alpha = fx.create("sort-alpha", "Alpha Cloud", "none", "none").await;
    let alpha = fx.tier(&alpha, "no", "no").await;
    let alpha = fx.in_use_since(&alpha, alpha_on).await;
    assert_eq!(alpha["status"], "in_use");
    assert_eq!(alpha["nextReviewOn"], review_after(alpha_on));

    let echo_on = fx.today - Days::new(20);
    let echo = fx.create("sort-echo", "Echo Stats", "none", "none").await;
    let echo = fx.tier(&echo, "no", "no").await;
    let echo = fx.in_use_since(&echo, echo_on).await;
    assert_eq!(echo["nextReviewOn"], review_after(echo_on));

    let bravo_on = fx.today - Days::new(30);
    let bravo = fx.create("sort-bravo", "bravo mail", "none", "none").await;
    let bravo = fx.tier(&bravo, "no", "no").await;
    let (status, approved) = fx
        .approve(&bravo, json!({"approvedOn": bravo_on.to_string()}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    assert_eq!(approved["vendor"]["status"], "approved");
    assert_eq!(approved["vendor"]["nextReviewOn"], review_after(bravo_on));

    let delta = fx.create("sort-delta", "delta fax", "none", "none").await;
    let delta = fx.tier(&delta, "no", "no").await;
    let delta = fx.in_use(&delta).await;
    let ended = fx
        .changed(
            &delta,
            "offboarding",
            "sort-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Confirmed"
            }),
        )
        .await;
    assert_eq!(ended["status"], "ended");
    assert!(ended["nextReviewOn"].is_null(), "{ended}");

    Seeded {
        alpha_review: review_after(alpha_on),
        echo_review: review_after(echo_on),
        bravo_review: review_after(bravo_on),
        delta_id: ended["id"].as_str().unwrap().to_owned(),
    }
}

/// Thirty more vendors in use, all with the same far next review date, named `Zz fixture 01` to
/// `Zz fixture 30` in the order of their IDs.
async fn seed_fixture_vendors(fx: &Fixture) {
    sqlx::query(
        "INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
         SELECT $1, 'priya', 'sort-fixture-' || n FROM generate_series(1, 30) n",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vendor_revisions
             (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
              data_shared, processing_role, country, status, next_review_on,
              approved_by_member_id, approved_on, revised_by_member_id, request_id, request_digest)
         SELECT v.workspace_id, v.id, 1, 'in_use',
                'Zz fixture ' || lpad(row_number() OVER (ORDER BY v.id)::text, 2, '0'),
                'Managed hosting', 'priya', 'none', 'none', 'Ireland', 'in_use',
                DATE '2099-01-01', 'priya', DATE '2026-01-01', 'priya',
                v.request_id || '-rev1', decode(repeat('00', 32), 'hex')
         FROM vendors v
         WHERE v.workspace_id = $1 AND v.request_id LIKE 'sort-fixture-%'",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
}

async fn list(fx: &Fixture, query: &str) -> (StatusCode, Value) {
    call(
        &fx.app,
        &format!("{VENDORS}?{query}"),
        Some(&fx.operator),
        None,
    )
    .await
}

async fn list_ok(fx: &Fixture, query: &str) -> Value {
    let (status, page) = list(fx, query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {page}");
    page
}

fn names(page: &Value) -> Vec<String> {
    page["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vendor| vendor["name"].as_str().unwrap().to_owned())
        .collect()
}

fn vendor_ids(page: &Value) -> Vec<String> {
    ids(&page["vendors"])
}

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// `Zz fixture NN` for each of the numbers, in the given order.
fn zz(numbers: impl IntoIterator<Item = usize>) -> Vec<String> {
    numbers
        .into_iter()
        .map(|number| format!("Zz fixture {number:02}"))
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_register_sorts_by_name_and_next_review_with_unscheduled_vendors_last() {
    let fx = fixture(None).await;
    let seeded = seed_vendors(&fx).await;

    // Another workspace's vendor never joins this workspace's sorted pages.
    let foreign = fixture(None).await;
    foreign
        .create("sort-foreign", "AAA Foreign", "none", "none")
        .await;

    // The default order is newest first, whether or not `sort` says so.
    let newest = strings(&[
        "delta fax",
        "bravo mail",
        "Echo Stats",
        "Alpha Cloud",
        "Charlie Pay",
    ]);
    let (status, default) = call(&fx.app, VENDORS, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{default}");
    assert_eq!(names(&default), newest);

    let orders = [
        ("newest", newest),
        (
            "name_asc",
            strings(&[
                "Alpha Cloud",
                "bravo mail",
                "Charlie Pay",
                "delta fax",
                "Echo Stats",
            ]),
        ),
        (
            "name_desc",
            strings(&[
                "Echo Stats",
                "delta fax",
                "Charlie Pay",
                "bravo mail",
                "Alpha Cloud",
            ]),
        ),
        (
            "next_review_asc",
            strings(&[
                "bravo mail",
                "Echo Stats",
                "Alpha Cloud",
                "delta fax",
                "Charlie Pay",
            ]),
        ),
        (
            "next_review_desc",
            strings(&[
                "Alpha Cloud",
                "Echo Stats",
                "bravo mail",
                "delta fax",
                "Charlie Pay",
            ]),
        ),
    ];
    for (sort, expected) in orders {
        let page = list_ok(&fx, &format!("sort={sort}")).await;
        assert_eq!(names(&page), expected, "{sort}");
        assert_eq!(page["total"], 5, "{sort}");
        assert_eq!(page["hasMore"], false, "{sort}");
        assert!(page["nextBefore"].is_null(), "{sort}");
    }

    // Vendors that are not approved or in use, proposed or ended, have no review date and come
    // last in both directions, newest first among themselves.
    for (sort, scheduled) in [
        (
            "next_review_asc",
            [
                &seeded.bravo_review,
                &seeded.echo_review,
                &seeded.alpha_review,
            ],
        ),
        (
            "next_review_desc",
            [
                &seeded.alpha_review,
                &seeded.echo_review,
                &seeded.bravo_review,
            ],
        ),
    ] {
        let page = list_ok(&fx, &format!("sort={sort}")).await;
        let dates: Vec<Option<&str>> = page["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|vendor| vendor["nextReviewOn"].as_str())
            .collect();
        assert_eq!(
            dates,
            vec![
                Some(scheduled[0].as_str()),
                Some(scheduled[1].as_str()),
                Some(scheduled[2].as_str()),
                None,
                None
            ],
            "{sort}"
        );
        let statuses: Vec<&str> = page["vendors"]
            .as_array()
            .unwrap()
            .iter()
            .skip(3)
            .map(|vendor| vendor["status"].as_str().unwrap())
            .collect();
        assert_eq!(statuses, ["ended", "proposed"], "{sort}");
    }

    // The cursor still pages the newest order, with an explicit newest sort too.
    let cursor = &seeded.delta_id;
    for query in [
        format!("before={cursor}"),
        format!("before={cursor}&sort=newest"),
    ] {
        let page = list_ok(&fx, &query).await;
        assert_eq!(
            names(&page),
            strings(&["bravo mail", "Echo Stats", "Alpha Cloud", "Charlie Pay"]),
            "{query}"
        );
        assert_eq!(page["hasMore"], false, "{query}");
    }

    // Pages are numbered from 1 in every order; a page past the end is empty.
    let page = list_ok(&fx, "sort=name_asc&page=1").await;
    assert_eq!(names(&page).len(), 5);
    assert_eq!(page["hasMore"], false);
    let page = list_ok(&fx, "sort=name_asc&page=2").await;
    assert_eq!(names(&page), Vec::<String>::new());
    assert_eq!(page["hasMore"], false);
    assert!(page["nextBefore"].is_null());

    // A cursor belongs to the newest order and never combines with a page; bad sorts and pages
    // are refused.
    for bad in [
        "sort=unknown".to_owned(),
        "sort=nextReviewAsc".to_owned(),
        "page=0".to_owned(),
        "page=01".to_owned(),
        "page=abc".to_owned(),
        "page=999999999999999999".to_owned(),
        format!("before={cursor}&sort=name_asc"),
        format!("before={cursor}&sort=next_review_desc"),
        format!("before={cursor}&page=1"),
        format!("before={cursor}&sort=newest&page=2"),
    ] {
        assert_eq!(
            list(&fx, &bad).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_register_pages_across_the_page_boundary_in_every_order_without_repeats_or_gaps() {
    let fx = fixture(None).await;
    seed_vendors(&fx).await;
    seed_fixture_vendors(&fx).await;
    assert_eq!(PAGE_SIZE, 30);

    // Each order puts 30 vendors on page 1 and the other five on page 2, with the page boundary
    // inside the run of 30 vendors that share a review date.
    let orders = [
        (
            "name_asc",
            [
                strings(&[
                    "Alpha Cloud",
                    "bravo mail",
                    "Charlie Pay",
                    "delta fax",
                    "Echo Stats",
                ]),
                zz(1..=25),
            ]
            .concat(),
            zz(26..=30),
        ),
        (
            "name_desc",
            zz((1..=30).rev()),
            strings(&[
                "Echo Stats",
                "delta fax",
                "Charlie Pay",
                "bravo mail",
                "Alpha Cloud",
            ]),
        ),
        (
            "next_review_asc",
            [
                strings(&["bravo mail", "Echo Stats", "Alpha Cloud"]),
                zz((4..=30).rev()),
            ]
            .concat(),
            [zz((1..=3).rev()), strings(&["delta fax", "Charlie Pay"])].concat(),
        ),
        (
            "next_review_desc",
            zz((1..=30).rev()),
            strings(&[
                "Alpha Cloud",
                "Echo Stats",
                "bravo mail",
                "delta fax",
                "Charlie Pay",
            ]),
        ),
    ];
    for (sort, first, second) in orders {
        let page1 = list_ok(&fx, &format!("sort={sort}&page=1")).await;
        assert_eq!(names(&page1), first, "{sort} page 1");
        assert_eq!(page1["hasMore"], true, "{sort}");
        assert!(page1["nextBefore"].is_null(), "{sort}");
        assert_eq!(page1["total"], 35, "{sort}");

        let page2 = list_ok(&fx, &format!("sort={sort}&page=2")).await;
        assert_eq!(names(&page2), second, "{sort} page 2");
        assert_eq!(page2["hasMore"], false, "{sort}");
        assert!(page2["nextBefore"].is_null(), "{sort}");
        assert_eq!(page2["total"], 35, "{sort}");

        let both: BTreeSet<String> = vendor_ids(&page1)
            .into_iter()
            .chain(vendor_ids(&page2))
            .collect();
        assert_eq!(both.len(), 35, "{sort}: a vendor repeats or is missing");

        let page3 = list_ok(&fx, &format!("sort={sort}&page=3")).await;
        assert_eq!(names(&page3), Vec::<String>::new(), "{sort}");
        assert_eq!(page3["hasMore"], false, "{sort}");
    }

    // The newest order pages by cursor and by number alike and hands out the cursor only while
    // another page follows.
    let first_page = zz((1..=30).rev());
    let rest = strings(&[
        "delta fax",
        "bravo mail",
        "Echo Stats",
        "Alpha Cloud",
        "Charlie Pay",
    ]);
    let page1 = list_ok(&fx, "").await;
    assert_eq!(names(&page1), first_page);
    assert_eq!(page1["hasMore"], true);
    let cursor = page1["nextBefore"].as_str().unwrap();
    let page2 = list_ok(&fx, &format!("before={cursor}")).await;
    assert_eq!(names(&page2), rest);
    assert_eq!(page2["hasMore"], false);
    assert!(page2["nextBefore"].is_null());
    let by_number = list_ok(&fx, "page=2").await;
    assert_eq!(names(&by_number), rest);
    assert_eq!(by_number["hasMore"], false);
    assert!(by_number["nextBefore"].is_null());
}

/// The ID of the vendor named `name` in the fixture's workspace.
async fn vendor_named(fx: &Fixture, name: &str) -> String {
    sqlx::query_scalar::<_, i64>(
        "SELECT vendor_id FROM vendor_current WHERE workspace_id = $1 AND name = $2",
    )
    .bind(&fx.workspace)
    .bind(name)
    .fetch_one(&fx.pool)
    .await
    .unwrap()
    .to_string()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_register_pages_a_reviewer_through_the_selected_vendors_only_in_every_order() {
    let fx = fixture(None).await;
    seed_vendors(&fx).await;
    seed_fixture_vendors(&fx).await;
    let auditor = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let alpha = vendor_named(&fx, "Alpha Cloud").await;

    // An open, released engagement selects 32 of the 35 vendors: all but Charlie Pay, delta fax
    // and Echo Stats.
    let (status, engagement) = fx
        .engagement(
            json!({
                "workspaceId": fx.workspace, "memberId": "priya", "requestId": "sort-audit",
                "title": "2026 SOC 2 audit", "reviewerMemberId": "auditor",
                "periodFrom": "2026-01-01", "periodUntil": "2027-01-01",
                "selections": [], "vendorIds": [alpha]
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    sqlx::query(
        "INSERT INTO audit_engagement_vendors (workspace_id, engagement_id, vendor_id)
         SELECT workspace_id, $2, vendor_id FROM vendor_current
         WHERE workspace_id = $1 AND name NOT IN ('Charlie Pay', 'delta fax', 'Echo Stats')
         ON CONFLICT DO NOTHING",
    )
    .bind(&fx.workspace)
    .bind(engagement["id"].as_str().unwrap())
    .execute(&fx.pool)
    .await
    .unwrap();

    let orders = [
        (
            "name_asc",
            [strings(&["Alpha Cloud", "bravo mail"]), zz(1..=28)].concat(),
            zz(29..=30),
        ),
        (
            "name_desc",
            zz((1..=30).rev()),
            strings(&["bravo mail", "Alpha Cloud"]),
        ),
        (
            "next_review_asc",
            [strings(&["bravo mail", "Alpha Cloud"]), zz((3..=30).rev())].concat(),
            zz((1..=2).rev()),
        ),
        (
            "next_review_desc",
            zz((1..=30).rev()),
            strings(&["Alpha Cloud", "bravo mail"]),
        ),
    ];
    for (sort, first, second) in orders {
        let (status, page1) = call(
            &fx.app,
            &format!("{VENDORS}?sort={sort}&page=1"),
            Some(&auditor),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{sort}: {page1}");
        assert_eq!(names(&page1), first, "{sort} page 1");
        assert_eq!(page1["hasMore"], true, "{sort}");
        assert_eq!(page1["total"], 32, "{sort}");
        let (_, page2) = call(
            &fx.app,
            &format!("{VENDORS}?sort={sort}&page=2"),
            Some(&auditor),
            None,
        )
        .await;
        assert_eq!(names(&page2), second, "{sort} page 2");
        assert_eq!(page2["hasMore"], false, "{sort}");
        assert_eq!(page2["total"], 32, "{sort}");
        let both: BTreeSet<String> = vendor_ids(&page1)
            .into_iter()
            .chain(vendor_ids(&page2))
            .collect();
        assert_eq!(both.len(), 32, "{sort}: a vendor repeats or is missing");
        let (_, page3) = call(
            &fx.app,
            &format!("{VENDORS}?sort={sort}&page=3"),
            Some(&auditor),
            None,
        )
        .await;
        assert_eq!(names(&page3), Vec::<String>::new(), "{sort}");
    }

    // The operator's register is not narrowed by the engagement: all 35 vendors are still on its pages.
    let operator = list_ok(&fx, "sort=name_asc&page=1").await;
    assert_eq!(operator["total"], 35);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_register_puts_vendors_of_one_name_newest_first_in_both_name_orders_across_the_page_boundary()
 {
    let fx = fixture(None).await;
    for number in 1..=29 {
        fx.create(
            &format!("sort-pg-{number}"),
            &format!("Pg {number:02}"),
            "none",
            "none",
        )
        .await;
    }
    // Three vendors share a name, which sorts after the 29 others, so the page boundary falls
    // between the newest of them and the other two. They keep the order of their IDs, newest
    // first, as vendors that tie do in every order.
    let mut twins = Vec::new();
    for number in 1..=3 {
        let twin = fx
            .create(
                &format!("sort-twin-{number}"),
                "Twin vendor",
                "none",
                "none",
            )
            .await;
        twins.push(twin["id"].as_str().unwrap().to_owned());
    }
    let newest_first: Vec<String> = twins.iter().rev().cloned().collect();
    assert!(twins[0].parse::<i64>().unwrap() < twins[2].parse::<i64>().unwrap());

    let page1 = list_ok(&fx, "sort=name_asc&page=1").await;
    let page2 = list_ok(&fx, "sort=name_asc&page=2").await;
    assert_eq!(page1["total"], 32);
    assert_eq!(page1["hasMore"], true);
    assert_eq!(page2["hasMore"], false);
    let first = vendor_ids(&page1);
    assert_eq!(first.len(), PAGE_SIZE);
    assert_eq!(first.last().unwrap(), &newest_first[0]);
    assert_eq!(vendor_ids(&page2), newest_first[1..]);
    assert_eq!(
        names(&page1)[..29],
        (1..=29)
            .map(|number| format!("Pg {number:02}"))
            .collect::<Vec<_>>()
    );

    // Z to A turns the names around and keeps the vendors of one name newest first.
    let page1 = list_ok(&fx, "sort=name_desc&page=1").await;
    let page2 = list_ok(&fx, "sort=name_desc&page=2").await;
    assert_eq!(vendor_ids(&page1)[..3], newest_first);
    assert_eq!(names(&page1)[3], "Pg 29");
    assert_eq!(names(&page2), strings(&["Pg 02", "Pg 01"]));
    assert_eq!(page2["hasMore"], false);
}
