use super::*;
use crate::check_review::exceptions::constants::EXCEPTION_MAX_MONTHS;

impl Fixture {
    /// A time from now by the database clock, as RFC 3339.
    async fn db_time_in(&self, interval: &str) -> String {
        sqlx::query_scalar::<_, DateTime<Utc>>("SELECT statement_timestamp() + $1::interval")
            .bind(interval)
            .fetch_one(&self.pool)
            .await
            .unwrap()
            .to_rfc3339()
    }
}

fn proposal(workspace: &str, request: &str, digest: &str, expires: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
           "evidenceRevisionDigest":digest,"ownerMemberId":"owner",
           "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Vendor fix scheduled.",
           "expiresAt":expires})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_exception_and_its_renewal_run_at_most_twelve_months() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let (_, read) = f
        .call(
            &format!("{route}?evidenceRevisionDigest={digest}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(read["maximumMonths"], EXCEPTION_MAX_MONTHS);
    let latest: DateTime<Utc> = read["latestExpiresAt"].as_str().unwrap().parse().unwrap();
    let twelve_months: DateTime<Utc> = f.db_time_in("12 months").await.parse().unwrap();
    assert!((twelve_months - latest).num_minutes().abs() < 5, "{latest}");

    let beyond = f.db_time_in("12 months 1 day").await;
    let (status, refused) = f
        .call(
            &route,
            &operator,
            Some(proposal(&w, "beyond", &digest, &beyond)),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("expiry_beyond_maximum"))
    );
    let past = f.db_time_in("-1 day").await;
    let (status, refused) = f
        .call(
            &route,
            &operator,
            Some(proposal(&w, "past", &digest, &past)),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_expiry"))
    );
    let limit = f.db_time_in("12 months").await;
    let (status, proposed) = f
        .call(
            &route,
            &operator,
            Some(proposal(&w, "limit", &digest, &limit)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let first = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, _) = f
        .call(
            &format!("{route}/{first}/decision"),
            &approver,
            Some(json!({"workspaceId":w,
            "memberId":"approver","requestId":"approve","evidenceRevisionDigest":digest,
            "decision":"approved","reason":"Accepted for the year."})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Thirteen months later the exception has expired; its renewal counts from its own proposal.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '13 months',
             expires_at = statement_timestamp() - interval '1 month'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(first.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let mut renewal = proposal(
        &w,
        "renew-beyond",
        &digest,
        &f.db_time_in("12 months 1 day").await,
    );
    renewal["renewsExceptionId"] = json!(first);
    let (status, refused) = f.call(&route, &operator, Some(renewal.clone())).await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("expiry_beyond_maximum"))
    );
    renewal["requestId"] = json!("renew");
    renewal["expiresAt"] = json!(f.db_time_in("12 months").await);
    let (status, renewed) = f.call(&route, &operator, Some(renewal)).await;
    assert_eq!(status, StatusCode::CREATED, "{renewed}");
    assert_eq!(renewed["exception"]["renewsExceptionId"], first.as_str());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_exception_stored_with_a_longer_expiry_reads_and_expires_as_before() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let failed = f
        .google_run(
            "C03northwind",
            Utc::now() - Duration::hours(1),
            &[false],
            None,
        )
        .await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let digest = f.digest(&failed, &operator).await;
    let route = format!("/api/checks/{failed}/exceptions");
    let expires = f.db_time_in("30 days").await;
    let (_, proposed) = f
        .call(
            &route,
            &operator,
            Some(proposal(&w, "first", &digest, &expires)),
        )
        .await;
    let id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    f.call(
        &format!("{route}/{id}/decision"),
        &approver,
        Some(json!({"workspaceId":w,
        "memberId":"approver","requestId":"approve","evidenceRevisionDigest":digest,
        "decision":"approved","reason":"Accepted."})),
    )
    .await;
    // Recorded before the limit existed: three years long.
    let stored: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE check_exception_proposals SET expires_at = statement_timestamp() + interval '3 years'
         WHERE workspace_id = $1 AND id = $2 RETURNING expires_at",
    )
    .bind(&w)
    .bind(id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let read_route = format!("{route}?evidenceRevisionDigest={digest}");
    let (status, read) = f.call(&read_route, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["exception"]["state"], "approved");
    let expires_at: DateTime<Utc> = read["exception"]["expiresAt"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(expires_at, stored);
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '4 years',
             expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&w)
    .bind(id.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, read) = f.call(&read_route, &operator, None).await;
    assert_eq!(read["exception"]["state"], "expired");
    let (_, attention) = f.call(ATTENTION, &operator, None).await;
    assert_eq!(attention["groups"]["expiredExceptions"]["total"], 1);
}
