use super::*;

const PACK: &str = "/api/framework-packs/custom/readiness-ops/2026";

fn control_body(workspace: &str, request: &str, title: &str) -> Value {
    json!({
        "workspaceId":workspace,"memberId":"operator","requestId":request,
        "title":title,"objective":"Synthetic objective.","scope":"Synthetic scope",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
    })
}

fn requirement<'a>(view: &'a Value, identifier: &str) -> &'a Value {
    view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["identifier"] == identifier)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn readiness_counts_met_requirements_names_what_is_missing_and_leaves_out_excluded_ones() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let csv = "identifier,title,parent\nR1,Evidenced,\nR2,No evidence,\nR3,Excluded later,\n\
               R4,Failed check,\nR5,No control,\nR6,Stale evidence,\n";
    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"readiness-pack","format":"csv",
            "content":csv,"framework":"readiness-ops","name":"Readiness operations","edition":"2026",
            "sourceNote":"Written by the operator","licenceNote":"Internal use"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");

    let mut controls = Vec::new();
    for (requirement, title) in [
        ("R1", "Control A"),
        ("R2", "Control B"),
        ("R3", "Control C"),
        ("R4", "Control D"),
        ("R6", "Control E"),
    ] {
        let (status, created) = call(
            &app,
            "/api/controls",
            Some(&operator),
            Some(control_body(
                &workspace,
                &format!("create-{}", requirement.to_lowercase()),
                title,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["control"]["id"].as_str().unwrap().to_owned();
        let (status, mapped) = call(
            &app,
            &format!("{PACK}/mappings"),
            Some(&operator),
            Some(json!({
                "workspaceId":workspace,"memberId":"operator","requestId":format!("map-{}", requirement.to_lowercase()),
                "requirementIdentifier":requirement,"controlId":id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mapped}");
        controls.push(id.parse::<i64>().unwrap());
    }
    let [a, _b, c, d, e] = controls[..] else {
        unreachable!()
    };

    // A and D hold current evidence, E only evidence that is no longer valid; B has none.
    for (control, request, valid_until) in [
        (a, "evidence-a", None),
        (d, "evidence-d", None),
        (e, "evidence-e", Some(1)),
    ] {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,valid_until,submitted_by_member_id,request_id)
             VALUES ($1,$2,1,'Synthetic record','synthetic-record',$3,
                     (statement_timestamp() AT TIME ZONE 'UTC')::date - 30,
                     (statement_timestamp() AT TIME ZONE 'UTC')::date - $4::integer,'operator',$5)",
        )
        .bind(&workspace)
        .bind(control)
        .bind(format!("sha256:{}", "b".repeat(64)))
        .bind(valid_until)
        .bind(request)
        .execute(&pool)
        .await
        .unwrap();
    }
    // D also carries a pinned check that failed.
    let digest = format!("sha256:{}", "c".repeat(64));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'readiness-failed','Branch protection','Synthetic check','example/repository',
                 '2026-01-01T00:00:00Z','failed','rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         VALUES ($1,'readiness-failed',$2,jsonb_build_object('title','Branch protection','status','failed'))",
    )
    .bind(&workspace)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id,control_id,control_revision,check_id,check_title,result,checked_at,
             evidence_revision_digest,linked_by_member_id)
         VALUES ($1,$2,1,'readiness-failed','Branch protection','failed','2026-01-01T00:00:00Z',$3,'operator')",
    )
    .bind(&workspace)
    .bind(d)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();

    // Every requirement applies: only R1 is met, R6 needs attention for its stale evidence.
    let readiness = format!("{PACK}/readiness");
    let (status, before) = call(&app, &readiness, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(
        before["readiness"]["figure"],
        json!({"met":1,"applicable":6,"percent":16,"needsAttention":1,"notMet":4,"notApplicable":0})
    );

    // Excluding C, as the Statement of Applicability records it, takes R3 out of the denominator.
    let mut excluded = control_body(&workspace, "exclude-c", "Control C");
    excluded["applicability"] = json!("excluded");
    excluded["applicabilityRationale"] = json!("Synthetic rationale: not in scope.");
    excluded["expectedRevision"] = json!(1);
    let (status, revised) = call(
        &app,
        &format!("/api/controls/{c}/revisions"),
        Some(&operator),
        Some(excluded),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let (status, view) = call(&app, &readiness, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let report = &view["readiness"];
    let figure = json!({"met":1,"applicable":5,"percent":20,"needsAttention":1,"notMet":3,"notApplicable":1});
    assert_eq!(report["figure"], figure);
    assert_eq!(view["pack"]["readiness"], figure);

    // Each part reads n of m and lists exactly what it is missing.
    assert_eq!(
        (&report["controls"]["met"], &report["controls"]["total"]),
        (&json!(2), &json!(4))
    );
    let missing: Vec<(&str, &str, &Value)> = report["controls"]["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| {
            (
                gap["title"].as_str().unwrap(),
                gap["freshness"]["state"].as_str().unwrap(),
                &gap["requirements"],
            )
        })
        .collect();
    assert_eq!(
        missing,
        [
            ("Control B", "never_provided", &json!(["R2"])),
            ("Control E", "stale", &json!(["R6"])),
        ]
    );
    assert_eq!(report["controls"]["missing"][0]["owner"]["id"], "operator");
    assert_eq!(
        (&report["checks"]["met"], &report["checks"]["total"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(
        report["checks"]["missing"][0]["checkId"],
        "readiness-failed"
    );
    assert_eq!(report["checks"]["missing"][0]["result"], "failed");
    assert_eq!(
        report["checks"]["missing"][0]["requirements"],
        json!(["R4"])
    );
    assert_eq!(report["policies"], json!({"met":0,"total":0,"missing":[]}));
    assert_eq!(
        report["evidenceDocuments"],
        json!({"met":0,"total":0,"missing":[]})
    );
    assert_eq!(
        report["requirements"],
        json!([
            {"identifier":"R2","title":"No evidence","state":"not_met"},
            {"identifier":"R4","title":"Failed check","state":"not_met"},
            {"identifier":"R5","title":"No control","state":"not_met"},
            {"identifier":"R6","title":"Stale evidence","state":"needs_attention"}
        ])
    );

    // The requirement view and the framework list read the same judgement.
    let (status, gaps) = call(&app, &format!("{PACK}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{gaps}");
    assert_eq!(gaps["pack"]["readiness"], figure);
    assert_eq!(requirement(&gaps, "R1")["readiness"], "met");
    assert_eq!(requirement(&gaps, "R3")["readiness"], "not_applicable");
    let no_evidence = requirement(&gaps, "R2");
    assert_eq!(no_evidence["state"], "mapped");
    assert_eq!(no_evidence["readiness"], "not_met");
    assert_eq!(no_evidence["controls"][0]["owner"]["id"], "operator");
    assert_eq!(
        no_evidence["controls"][0]["evidence"]["freshness"]["state"],
        "never_provided"
    );
    assert_eq!(
        requirement(&gaps, "R4")["controls"][0]["evidence"]["checks"],
        json!({"passed":0,"failed":1,"insufficientEvidence":0})
    );
    let (status, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK);
    let listed = list["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pack| pack["framework"] == "readiness-ops")
        .unwrap();
    assert_eq!(listed["readiness"], figure);
    assert!(
        list["packs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|pack| pack["active"] == false)
            .all(|pack| pack.get("readiness").is_none())
    );

    // Another workspace reads no such pack; an inactive pack has no readiness to read.
    assert_eq!(
        call(&app, &readiness, Some(&foreign), None).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let (_, deactivated) = call(
        &app,
        &format!("{PACK}/activation"),
        Some(&operator),
        Some(activation(&workspace, "deactivate", false)),
    )
    .await;
    assert_eq!(deactivated["pack"]["active"], false, "{deactivated}");
    assert!(deactivated["pack"].get("readiness").is_none());
    assert_eq!(
        call(&app, &readiness, Some(&operator), None).await,
        (StatusCode::CONFLICT, json!({"error":"pack_inactive"}))
    );
}
