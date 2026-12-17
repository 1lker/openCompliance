use super::*;
use crate::control_register::applicability_statements::export::exported_header;

const STATEMENTS: &str = "/api/program/applicability-statements";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audit_statement_is_explicitly_granted_retained_and_exported() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "reviewer", Role::Reviewer, None).await;
    let unassigned = sign_in(&app, &pool, &workspace, "unassigned", Role::Reviewer, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let mut definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"first-control",
        "title":"Earlier approval procedure","objective":"Review releases.","scope":"Initial product scope",
        "ownerMemberId":"operator","applicability":"excluded","applicabilityRationale":"Product was outside scope.",
        "nextReviewOn":"2027-03-01"});
    let (status, control) = call(&app, "/api/controls", &operator, Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let mut foreign_definition = definition.clone();
    foreign_definition["workspaceId"] = json!(foreign_workspace);
    let (status, beta_control) =
        call(&app, "/api/controls", &foreign, Some(foreign_definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{beta_control}");
    let fixture_ids=sqlx::query_scalar::<_,i64>(
        "INSERT INTO program_controls (workspace_id,title,objective,scope,owner_member_id,applicability,
             next_review_on,created_by_member_id,request_id)
         SELECT $1,'Scope fixture ' || n,'Check readiness','Synthetic scope','operator','applicable',
                '2027-03-01','operator','audit-statement-fixture-' || n FROM generate_series(1,250) n RETURNING id",
    ).bind(&workspace).fetch_all(&pool).await.unwrap();
    let seed_citation = "INSERT INTO control_framework_references
        (workspace_id,control_id,control_revision,framework,edition,reference_code,mapped_by_member_id)
        VALUES ($1,$2,1,'iso27001','2022',$3,'operator') RETURNING id::text";
    let pinned: String = sqlx::query_scalar(seed_citation)
        .bind(&workspace)
        .bind(control_id.parse::<i64>().unwrap())
        .bind("A.5.1")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(seed_citation)
        .bind(&foreign_workspace)
        .bind(
            beta_control["control"]["id"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .unwrap(),
        )
        .bind("FOREIGN")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(seed_citation)
        .bind(&workspace)
        .bind(fixture_ids[92])
        .bind("UNSELECTED")
        .execute(&pool)
        .await
        .unwrap();
    let entries: Vec<_> = std::iter::once(json!({"controlId":control_id,"controlRevision":1,
        "rationale":"Excluded scope documented.","implementationStatus":"in_progress"}))
    .chain(
        fixture_ids
            .iter()
            .take(92)
            .map(|id| json!({"controlId":id.to_string(),"controlRevision":1})),
    )
    .collect();
    let draft = json!({"workspaceId":workspace,"memberId":"operator","requestId":"saved-statement",
        "title":"Retained statement","entries":entries});
    let (status, saved) = call(&app, STATEMENTS, &operator, Some(draft)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let statement = &saved["statement"];
    let statement_id = statement["id"].as_str().unwrap();
    assert_eq!(statement["entryCount"], 93);
    let (status,beta_statement)=call(&app,STATEMENTS,&foreign,Some(json!({
        "workspaceId":foreign_workspace,"memberId":"operator","requestId":"saved-statement","title":"Foreign statement",
        "entries":[{"controlId":beta_control["control"]["id"],"controlRevision":1}]
    }))).await;
    assert_eq!(status, StatusCode::CREATED, "{beta_statement}");

    let engagement_input = json!({"workspaceId":workspace,"memberId":"operator","requestId":"config-engagement",
        "title":"Design scope review","reviewerMemberId":"reviewer","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-02-01",
        "selections":[],"applicabilityStatementId":statement_id});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let mut foreign_selection = engagement_input.clone();
    foreign_selection["requestId"] = json!("foreign-selection");
    foreign_selection["applicabilityStatementId"] = beta_statement["statement"]["id"].clone();
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(foreign_selection)).await,
        hidden
    );
    let (status, engagement) =
        call(&app, ENGAGEMENTS, &operator, Some(engagement_input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let id = engagement["id"].as_str().unwrap();
    let root = format!("{ENGAGEMENTS}/{id}");
    let read = format!("{root}/applicability-statement");
    let handoff = format!("{root}/export");
    let reviewer_binding = json!({"workspaceId":workspace,"memberId":"reviewer"});
    let operator_binding = json!({"workspaceId":workspace,"memberId":"operator"});
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(engagement_input.clone())).await,
        (StatusCode::OK, engagement.clone())
    );
    let mut changed = engagement_input.clone();
    changed["applicabilityStatementId"] = beta_statement["statement"]["id"].clone();
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    release(&app, &operator, &engagement).await;
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(
            &app,
            &format!("{STATEMENTS}/{statement_id}"),
            &reviewer,
            None
        )
        .await,
        wrong_role
    );
    for (denied, refused) in [
        (&unassigned, &hidden),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &read, denied, None).await, *refused);
    }
    // The dated plan of another workspace's engagement reads like a missing one.
    assert_eq!(
        call(&app, &format!("{root}/phases"), &foreign, None).await,
        hidden
    );
    let phase_path = format!("{root}/phases");
    let (_, plan) = call(&app, &phase_path, &operator, None).await;
    let mut dates: Vec<_> = plan["phases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| json!({"kind":p["kind"],"startsOn":p["startsOn"],"endsOn":p["endsOn"]}))
        .collect();
    // Legacy plans have the same visible baseline before their first save.
    sqlx::query(
        "DELETE FROM audit_engagement_phases WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&workspace)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    dates[0]["startsOn"] = json!("2025-12-01");
    dates[1]["endsOn"] = json!("2026-01-30");
    let payload = json!({"workspaceId":workspace,"memberId":"operator","phases":dates});
    for _ in 0..2 {
        let request = Request::put(&phase_path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &operator)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::OK
        );
    }
    for suffix in [
        "?kind=audit_phase_dates_changed",
        "/export?format=json&kind=audit_phase_dates_changed",
    ] {
        let path = format!("/api/workspace/activity{suffix}");
        let (status, log) = call(&app, &path, &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{log}");
        let events = log["events"].as_array().unwrap();
        assert_eq!(events.len(), 2, "one per changed phase, none on replay");
        for (index, phase) in dates.iter().take(2).enumerate() {
            let event = events
                .iter()
                .find(|e| e["auditPhaseChange"]["kind"] == phase["kind"])
                .unwrap();
            assert_eq!(event["auditEngagementId"], id);
            assert_eq!(event["auditEngagementTitle"], engagement_input["title"]);
            assert_eq!(event["memberId"], "operator");
            let change = &event["auditPhaseChange"];
            assert_eq!(
                change["previousStartsOn"],
                plan["phases"][index]["startsOn"]
            );
            assert_eq!(change["previousEndsOn"], plan["phases"][index]["endsOn"]);
            assert_eq!(change["startsOn"], phase["startsOn"]);
            assert_eq!(change["endsOn"], phase["endsOn"]);
        }
        let (status, other) = call(&app, &path, &foreign, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(other["events"], json!([]));
    }
    let (_, detail) = call(&app, &root, &reviewer, None).await;
    assert_eq!(
        detail["applicabilityStatement"],
        crate::people::without_status(statement)
    );
    assert_eq!(detail["selections"], json!([]));

    let check_id = capture(&pool, &workspace, 14, Some("2026-01-08T12:00:00Z")).await;
    let selection = check_selection(&app, &operator, &check_id).await;
    let legacy = json!({"workspaceId":workspace,"memberId":"operator","requestId":"legacy",
        "title":"Existing check review","reviewerMemberId":"reviewer","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-02-01",
        "selections":[selection]});
    let (status, legacy_engagement) =
        call(&app, ENGAGEMENTS, &operator, Some(legacy.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{legacy_engagement}");
    let legacy_engagement = release(&app, &operator, &legacy_engagement).await;
    let legacy_root = format!(
        "{ENGAGEMENTS}/{}",
        legacy_engagement["id"].as_str().unwrap()
    );
    let (_, legacy_detail) = call(&app, &legacy_root, &reviewer, None).await;
    assert!(legacy_detail.get("applicabilityStatement").is_none());
    assert!(legacy_detail.get("prowlerEvidence").is_none());
    assert_eq!(
        call(
            &app,
            &format!("{legacy_root}/applicability-statement"),
            &reviewer,
            None
        )
        .await,
        hidden
    );
    let (status, legacy_handoff) = call(
        &app,
        &format!("{legacy_root}/export"),
        &reviewer,
        Some(reviewer_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_handoff}");
    assert!(legacy_handoff.get("applicabilityStatement").is_none());
    assert!(legacy_handoff.get("prowlerEvidence").is_none());
    let mut omitted = legacy;
    omitted["applicabilityStatementId"] = Value::Null;
    omitted["prowlerEvidenceSelections"] = json!([]);
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(omitted)).await,
        (StatusCode::OK, legacy_engagement)
    );

    let mut page_path = read.clone();
    let mut rows = Vec::new();
    for expected in [30, 30, 30, 3] {
        let (status, page) = call(&app, &page_path, &reviewer, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(&page["statement"], statement);
        assert_eq!(page["access"]["memberId"], "reviewer");
        let entries = page["entries"].as_array().unwrap();
        assert_eq!(entries.len(), expected);
        rows.extend(entries.iter().cloned());
        if let Some(before) = page["nextBefore"].as_str() {
            assert_eq!(entries.last().unwrap()["controlId"], before);
            page_path = format!("{read}?before={before}");
        } else {
            assert_eq!(expected, 3);
        }
    }
    assert_eq!(
        rows.last().unwrap()["controlTitle"],
        "Earlier approval procedure"
    );
    let (status, exported) = call(&app, &handoff, &reviewer, Some(reviewer_binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert_eq!(
        exported["applicabilityStatement"],
        json!({"formatVersion":1,"statement":exported_header(statement),"entries":rows})
    );
    assert_eq!(exported["checks"], json!([]));
    assert_eq!(exported["reports"], json!([]));
    let all_citations: Vec<_> = rows
        .iter()
        .flat_map(|row| row["frameworkCitations"].as_array().unwrap())
        .collect();
    assert_eq!(
        all_citations,
        vec![&json!({"id":pinned,"framework":"iso27001","edition":"2022","referenceCode":"A.5.1"})]
    );
    let (_, activity) = call(
        &app,
        "/api/workspace/activity?reads=include",
        &operator,
        None,
    )
    .await;
    let reads: Vec<_> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "audit_applicability_statement_read")
        .collect();
    assert_eq!(reads.len(), 4);
    for read in reads {
        assert_eq!(read["memberId"], "reviewer");
        assert_eq!(read["auditEngagementId"], id);
        assert_eq!(read["applicabilityStatementId"], statement_id);
        for field in [
            "checkId",
            "auditItemId",
            "externalFindingId",
            "controlId",
            "controlRevision",
        ] {
            assert!(read[field].is_null(), "{read}");
        }
        assert!(read.get("statement").is_none());
    }

    sqlx::query(seed_citation)
        .bind(&workspace)
        .bind(control_id.parse::<i64>().unwrap())
        .bind("LATER")
        .execute(&pool)
        .await
        .unwrap();
    definition["requestId"] = json!("control-edit");
    definition["expectedRevision"] = json!(1);
    definition["title"] = json!("Current approval procedure");
    definition["applicability"] = json!("applicable");
    definition["applicabilityRationale"] = Value::Null;
    let (status, edit) = call(
        &app,
        &format!("/api/controls/{control_id}/revisions"),
        &operator,
        Some(definition),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edit}");
    assert_eq!(
        call(&app, &handoff, &reviewer, Some(reviewer_binding.clone())).await,
        (StatusCode::OK, exported.clone())
    );
    sqlx::query("UPDATE sessions SET expires_at=statement_timestamp() - interval '1 second' WHERE workspace_id=$1 AND member_id='reviewer'")
        .bind(&workspace).execute(&pool).await.unwrap();
    assert_eq!(
        call(&app, &read, &reviewer, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let reviewer = sign_in(&app, &pool, &workspace, "reviewer", Role::Reviewer, None).await;
    let (status, revoked) = call(
        &app,
        &format!("{root}/revoke"),
        &operator,
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(call(&app, &read, &reviewer, None).await, hidden);
    assert_eq!(
        call(&app, &handoff, &reviewer, Some(reviewer_binding)).await,
        hidden
    );
    let (status, still_accessible) =
        call(&app, &handoff, &operator, Some(operator_binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{still_accessible}");
    assert_eq!(
        still_accessible["applicabilityStatement"],
        exported["applicabilityStatement"]
    );

    // More than 250 entries remain readable (paged) and exportable while under the 8 MiB budget.
    let statement_id = statement_id.parse::<i64>().unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries (workspace_id,statement_id,control_id,control_revision)
         SELECT $1,$2,id,1 FROM unnest($3::bigint[]) id",
    )
    .bind(&workspace)
    .bind(statement_id)
    .bind(&fixture_ids[92..])
    .execute(&pool)
    .await
    .unwrap();
    let (status, over_250_page) = call(&app, &read, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{over_250_page}");
    assert_eq!(over_250_page["statement"]["entryCount"], 251);
    assert_eq!(over_250_page["entries"].as_array().unwrap().len(), 30);
    let (status, over_250_handoff) =
        call(&app, &handoff, &operator, Some(operator_binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{over_250_handoff}");
    assert_eq!(
        over_250_handoff["applicabilityStatement"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        251
    );

    // Exceeding the 8 MiB serialized budget still allows paged reads while handoff refuses 422.
    let heavy_ids = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_controls (workspace_id,title,objective,scope,owner_member_id,
             applicability,applicability_rationale,next_review_on,created_by_member_id,request_id)
         SELECT $1,'Heavy fixture ' || n,'Check readiness',repeat($2,2000),'operator','excluded',
                repeat($2,2000),'2027-03-01','operator','audit-heavy-fixture-' || n
         FROM generate_series(1,550) n RETURNING id",
    )
    .bind(&workspace)
    .bind("\u{10437}")
    .fetch_all(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries (workspace_id,statement_id,control_id,control_revision)
         SELECT $1,$2,id,1 FROM unnest($3::bigint[]) id",
    )
    .bind(&workspace)
    .bind(statement_id)
    .bind(&heavy_ids)
    .execute(&pool)
    .await
    .unwrap();
    let (status, heavy_page) = call(&app, &read, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{heavy_page}");
    assert_eq!(heavy_page["statement"]["entryCount"], 801);
    assert_eq!(
        call(&app, &handoff, &operator, Some(operator_binding.clone())).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"audit_handoff_too_large"})
        )
    );
    sqlx::query(
        "DELETE FROM applicability_statement_entries WHERE workspace_id=$1 AND statement_id=$2",
    )
    .bind(&workspace)
    .bind(statement_id)
    .execute(&pool)
    .await
    .unwrap();
    let empty = (
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error":"applicability_statement_unavailable"}),
    );
    assert_eq!(call(&app, &read, &operator, None).await, empty);
    assert_eq!(
        call(&app, &handoff, &operator, Some(operator_binding)).await,
        empty
    );
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE kind='audit_applicability_statement_read'),
                count(*) FILTER (WHERE kind='audit_handoff_exported')
         FROM access_events WHERE workspace_id=$1 AND audit_engagement_id=$2",
    )
    .bind(&workspace)
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counts, (6, 4));
}
