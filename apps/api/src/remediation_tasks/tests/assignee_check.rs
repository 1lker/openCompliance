use super::*;

const CONTRIBUTOR: &str =
    "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
     WHERE workspace_id = $1 AND member_id = $2";

/// The IDs of the exceptions listed under `field` of `body`.
fn listed(body: &Value, field: &str) -> Vec<String> {
    body[field]
        .as_array()
        .unwrap_or_else(|| panic!("{body}"))
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assignee_reads_the_exceptions_and_revisions_of_every_run_their_connector_task_follows()
{
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;
    let approver = f.login(&w, "approver", Role::Operator, None).await;
    let cara = f.login(&w, "cara", Role::Operator, None).await;
    let dan = f.login(&w, "dan", Role::Operator, None).await;
    for member in ["cara", "dan"] {
        sqlx::query(CONTRIBUTOR)
            .bind(&w)
            .bind(member)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    let now = Utc::now();
    let excepted = f
        .google_run(
            "C03northwind",
            now - Duration::hours(10),
            &[true, false],
            None,
        )
        .await;
    let exception = f
        .exception(&excepted, &operator, &approver, Some("approved"), 9)
        .await;
    let covered = f
        .google_run(
            "C03northwind",
            now - Duration::hours(6),
            &[false, false],
            None,
        )
        .await;
    // Cara's task is opened from the later run; it follows every run of the same rule and target.
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "assign", &covered, "cara", &due_in(7))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let excepted_digest = f.digest(&excepted, &cara).await;
    let covered_digest = f.digest(&covered, &cara).await;
    let reads = [
        format!("/api/checks/{covered}/exceptions?evidenceRevisionDigest={covered_digest}"),
        format!("/api/checks/{excepted}/exceptions?evidenceRevisionDigest={excepted_digest}"),
        format!("/api/checks/{covered}/exceptions/earlier"),
        format!("/api/checks/{excepted}/exceptions/{exception}/covered-runs"),
        format!("/api/checks/{excepted}/review/revisions/{excepted_digest}"),
    ];

    // The later run reads the exception that covers it and the earlier exception it may renew;
    // the earlier run reads its own exception, the runs it covered and its retained revision.
    let mut answers = Vec::new();
    for path in &reads {
        let (status, body) = f.call(path, &cara, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        answers.push(body);
    }
    assert_eq!(
        answers[0]["coveredBy"]["exceptionId"],
        exception.as_str(),
        "{}",
        answers[0]
    );
    assert_eq!(listed(&answers[0], "earlier"), [exception.as_str()]);
    assert_eq!(
        answers[1]["exception"]["id"],
        exception.as_str(),
        "{}",
        answers[1]
    );
    assert_eq!(listed(&answers[2], "earlier"), [exception.as_str()]);
    assert_eq!(
        answers[3]["runs"][0]["checkId"],
        covered.as_str(),
        "{}",
        answers[3]
    );

    // A contributor whose tasks name neither run reads each as not found.
    for path in &reads {
        let (status, body) = f.call(path, &dan, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }

    // A later complete passing run closes the task, and the runs close to Cara with it.
    f.google_run(
        "C03northwind",
        now - Duration::hours(1),
        &[true, true],
        None,
    )
    .await;
    for path in &reads {
        let (status, body) = f.call(path, &cara, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
}
