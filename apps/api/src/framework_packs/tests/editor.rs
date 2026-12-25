use super::*;

const EDITOR: &str = "/api/framework-packs/editor";
const SOURCE: &str = "/api/framework-packs/editor?framework=sample";
const FIRST: &str = "/api/framework-packs/custom/sample/v1/requirements";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn custom_framework_draft_publication_and_history_are_workspace_scoped() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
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
    let foreign = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"create-control",
            "title":"Inspect sample logs","objective":"Review the sample log.","scope":"Sandbox",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = &created["control"]["id"];
    let mut input = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"draft","revision":0,"publish":false,
        "document":{"framework":"sample","name":"Sample checks","edition":"v1",
            "sourceNote":"Workspace exercise","licenceNote":"Internal use",
            "items":[{"identifier":"A","title":"Logs","section":true,"controlIds":[]},
                     {"identifier":"A.1","title":"Daily check","description":"Read the sample log each day.",
                      "parent":"A","section":false,"controlIds":[control]}]}
    });
    let missing = call(&app, SOURCE, Some(&foreign), None).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let mut cross = input.clone();
    cross["workspaceId"] = json!(other);
    assert_eq!(
        call(&app, EDITOR, Some(&foreign), Some(cross)).await,
        missing
    );
    let mut too_long = input.clone();
    too_long["document"]["items"][0]["title"] = json!("x".repeat(161));
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(too_long)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, saved) = call(&app, EDITOR, Some(&operator), Some(input.clone())).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(call(&app, SOURCE, Some(&foreign), None).await, missing);
    assert_eq!(
        call(&app, FIRST, Some(&operator), None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, draft) = call(&app, SOURCE, Some(&operator), None).await;
    assert_eq!(draft["document"]["items"][1]["controlIds"][0], *control);
    input["publish"] = json!(true);
    input["requestId"] = json!("publish");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(input.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let mut taken = input.clone();
    taken["requestId"] = json!("taken");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(taken)).await.1["error"],
        "framework_id_taken"
    );
    input["revision"] = saved["revision"].clone();
    let mut invalid = input.clone();
    invalid["document"]["items"][0]["controlIds"] = json!([control]);
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(invalid)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, published) = call(&app, EDITOR, Some(&operator), Some(input.clone())).await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(input.clone())).await,
        (StatusCode::OK, published)
    );
    let mut changed = input.clone();
    changed["document"]["name"] = json!("Changed");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(changed)).await.1["error"],
        "request_id_reused"
    );
    let (_, copy) = call(&app, SOURCE, Some(&operator), None).await;
    assert_eq!(copy["baseEdition"], "v1");
    assert_eq!(copy["document"]["items"][1]["controlIds"][0], *control);
    input["revision"] = copy["revision"].clone();
    input["baseEdition"] = json!("v1");
    input["requestId"] = json!("publish-next");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(input.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    input["document"]["edition"] = json!("v2");
    input["document"]["items"][1]["title"] = json!("Weekly check");
    input["document"]["items"][1]["controlIds"] = json!([]);
    let (status, next) = call(&app, EDITOR, Some(&operator), Some(input)).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    let (_, first) = call(&app, FIRST, Some(&operator), None).await;
    assert_eq!(first["superseded"], true);
    assert_eq!(requirement(&first, "A.1")["title"], "Daily check");
    assert_eq!(first["counts"]["mapped"], 1);
    let (_, second) = call(&app, &FIRST.replace("/v1/", "/v2/"), Some(&operator), None).await;
    assert_eq!(second["counts"]["mapped"], 0);
    assert_eq!(requirement(&second, "A.1")["title"], "Weekly check");
    let mappings = "/api/framework-packs/custom/sample/v1/mappings";
    let (status, error) = call(&app, mappings, Some(&operator), Some(json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"late-map","requirementIdentifier":"A.1","controlId":control
    }))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "pack_superseded");
    let unmap = format!("{mappings}/A.1/{}", control.as_str().unwrap());
    assert_eq!(
        delete_call(&app, &unmap, Some(&operator)).await,
        (status, error)
    );
    assert_eq!(delete_call(&app, &unmap, Some(&foreign)).await, missing);
    assert_eq!(first["pack"]["superseded"], true);
    let (_, linked) = call(
        &app,
        &format!(
            "/api/framework-packs/controls/{}/requirements",
            control.as_str().unwrap()
        ),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(linked["requirements"][0]["superseded"], true);

    let mut scratch = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"typo","revision":0,"publish":false,
        "document":{"framework":"sampel","name":"Example","edition":"","sourceNote":"","licenceNote":"","items":[]}
    });
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(scratch.clone()))
            .await
            .0,
        StatusCode::OK
    );
    scratch["requestId"] = json!("discard");
    scratch["discard"] = json!(true);
    scratch["revision"] = json!(1);
    let mut foreign_discard = scratch.clone();
    foreign_discard["workspaceId"] = json!(other);
    assert_eq!(
        call(&app, EDITOR, Some(&foreign), Some(foreign_discard)).await,
        missing
    );
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(scratch)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "/api/framework-packs/editor?framework=sampel",
            Some(&operator),
            None
        )
        .await,
        missing
    );
    let events = sqlx::query_scalar::<_, String>(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind IN
         ('framework_draft_saved', 'framework_draft_discarded', 'framework_edition_published') ORDER BY id",
    )
        .bind(&workspace).fetch_all(&pool).await.unwrap();
    assert_eq!(
        events,
        [
            "framework_draft_saved",
            "framework_edition_published",
            "framework_edition_published",
            "framework_draft_saved",
            "framework_draft_discarded"
        ]
    );
    // Moving from one edition to another. The new edition keeps A.1, rewords A.2, gives the words of A.3 to B.1 and
    // the number A.3 to something else, divides A.6 and drops A.4.
    let edition = |edition: &str, items: Value| {
        let requirements: Vec<Value> = items
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                let mut entry = json!({"identifier":item[0],"title":item[1]});
                if !item[2].is_null() {
                    entry["parent"] = item[2].clone();
                }
                entry
            })
            .collect();
        json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("import-{edition}"),
            "format":"json","content":json!({"formatVersion":1,"framework":"moving","name":"Moving checks",
                "edition":edition,"sourceNote":"Workspace exercise","licenceNote":"Internal use",
                "requirements":requirements}).to_string()})
    };
    let earlier = edition(
        "2024",
        json!([
            ["A", "Logs"],
            ["A.1", "Daily check", "A"],
            ["A.2", "Weekly check", "A"],
            ["A.3", "Yearly check", "A"],
            ["A.4", "Paper copies", "A"],
            ["A.5", "Unused", "A"],
            ["A.6", "Backups", "A"]
        ]),
    );
    let later = edition(
        "2026",
        json!([
            ["A", "Logs"],
            ["A.1", "Daily  check", "A"],
            ["A.2", "Weekly check by two people", "A"],
            ["A.3", "Alerts", "A"],
            ["A.6", "Backups", "A"],
            ["A.6.1", "Restore test", "A.6"],
            ["B", "Reviews"],
            ["B.1", "Yearly check", "B"]
        ]),
    );
    let import = "/api/framework-packs/imports";
    for pack in [earlier, later] {
        let (status, imported) = call(&app, import, Some(&operator), Some(pack)).await;
        assert_eq!(status, StatusCode::CREATED, "{imported}");
    }
    let path =
        |edition: &str, rest: &str| format!("/api/framework-packs/custom/moving/{edition}/{rest}");
    for (index, identifier) in ["A.1", "A.2", "A.3", "A.4"].iter().enumerate() {
        let (status, mapped) = call(
            &app,
            &path("2024", "mappings"),
            Some(&operator),
            Some(json!({
                "workspaceId":workspace,"memberId":"operator","requestId":format!("map-{index}"),
                "requirementIdentifier":identifier,"controlId":control
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mapped}");
    }
    // A control that stayed on a section, as when a release divides a clause it was mapped to.
    sqlx::query(
        "INSERT INTO framework_requirement_mappings
             (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id)
         SELECT r.workspace_id, r.id, $2::text::bigint, 1, 'operator', 'map-section'
         FROM framework_pack_requirements r
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE r.workspace_id = $1 AND p.edition = '2024' AND r.identifier = 'A'",
    )
    .bind(&workspace)
    .bind(control.as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let compare = path("2026", "comparison?from=2024");
    let (status, comparison) = call(&app, &compare, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{comparison}");
    let differences: Vec<Value> = comparison["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            json!([
                row["change"],
                row["earlier"]["identifier"],
                row["later"]["identifier"],
                row["controls"].as_array().unwrap().len()
            ])
        })
        .collect();
    assert_eq!(
        json!(differences),
        json!([
            ["unchanged", "A.1", "A.1", 1],
            ["changed", "A.2", "A.2", 1],
            ["new", null, "A.3", 0],
            ["new", null, "A.6.1", 0],
            ["moved", "A.3", "B.1", 1],
            ["divided", "A", null, 1],
            ["removed", "A.4", null, 1],
            ["removed", "A.5", null, 0],
            ["divided", "A.6", null, 0]
        ])
    );
    assert_eq!(comparison["differences"][0]["controls"][0]["id"], *control);
    assert_eq!(comparison["statedOnTrustCenter"], false);
    let refused = [
        (&foreign, compare.clone(), StatusCode::NOT_FOUND),
        (
            &operator,
            path("2027", "comparison?from=2024"),
            StatusCode::NOT_FOUND,
        ),
        (
            &operator,
            path("2024", "comparison?from=2024"),
            StatusCode::BAD_REQUEST,
        ),
        // The other way round: a workspace moves to an edition it recorded later.
        (
            &operator,
            path("2024", "comparison?from=2026"),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (cookie, target, expected) in refused {
        assert_eq!(
            call(&app, &target, Some(cookie), None).await.0,
            expected,
            "{target}"
        );
    }

    // Before the move somebody took the control off A.1 and A.2 in the later edition.
    sqlx::query(
        "INSERT INTO framework_requirement_mappings
             (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id,
              unmapped_at, unmapped_by_member_id)
         SELECT r.workspace_id, r.id, $2::text::bigint, 1, 'operator', 'removed-' || r.identifier,
                statement_timestamp(), 'operator'
         FROM framework_pack_requirements r
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE r.workspace_id = $1 AND p.edition = '2026' AND r.identifier IN ('A.1', 'A.2')",
    )
    .bind(&workspace)
    .bind(control.as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let target = path("2026", "move");
    let mut moving = json!({"workspaceId":workspace,"memberId":"operator","requestId":"move","from":"2024",
        "placements":[{"earlierIdentifier":"A.2","controlIds":[control],"laterIdentifiers":["A.2"]},
                      {"earlierIdentifier":"A.3","controlIds":[control],"laterIdentifiers":["A.3", "B.1"]},
                      {"earlierIdentifier":"A","controlIds":[control],"laterIdentifiers":["A.6.1"]}]});
    // A.4 has a control and no decision yet.
    let (status, undecided) = call(&app, &target, Some(&operator), Some(moving.clone())).await;
    assert_eq!(
        (status, &undecided["error"]),
        (StatusCode::CONFLICT, &json!("stale_revision"))
    );
    let mut unknown = moving.clone();
    unknown["placements"][0]["laterIdentifiers"] = json!(["B"]);
    assert_eq!(
        call(&app, &target, Some(&operator), Some(unknown)).await.0,
        StatusCode::BAD_REQUEST
    );
    moving["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({"earlierIdentifier":"A.4","controlIds":[control],"laterIdentifiers":[]}));
    let mut elsewhere = moving.clone();
    elsewhere["workspaceId"] = json!(other);
    assert_eq!(
        call(&app, &target, Some(&foreign), Some(elsewhere)).await,
        missing
    );
    // Somebody maps another control to A.4 after the comparison was read: nobody decided about it.
    let (status, second) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"create-second",
            "title":"Keep paper copies","objective":"Keep a copy.","scope":"Sandbox",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second = &second["control"]["id"];
    let (status, mapped) = call(
        &app,
        &path("2024", "mappings"),
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"map-second",
            "requirementIdentifier":"A.4","controlId":second
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");
    let (status, overtaken) = call(&app, &target, Some(&operator), Some(moving.clone())).await;
    assert_eq!(
        (status, &overtaken["error"]),
        (StatusCode::CONFLICT, &json!("stale_revision"))
    );
    // What a team reads about the control: its requirements, the evidence asked for it, and what a new
    // statement of applicability cites.
    let id = second.as_str().unwrap();
    let write = async |path: String, body: Value| {
        let mut body = body;
        body["workspaceId"] = json!(workspace);
        body["memberId"] = json!("operator");
        let (status, answer) = call(&app, &path, Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path} {answer}");
        answer
    };
    write(
        format!("/api/controls/{id}/evidence-items"),
        json!({"requestId":"item","name":"Paper copy log","description":"What was copied.","type":"document",
            "cadence":"when_it_happens","interval":null,"providingRole":"Office","need":"required",
            "requiredWhen":null,"rule":null}),
    )
    .await;
    write(
        format!("/api/controls/{id}/evidence-requests"),
        json!({"requestId":"ask","expectedRevision":1,"assigneeMemberId":"operator",
            "prompt":"Provide the paper copy log.","dueOn":"2027-03-01"}),
    )
    .await;
    let told = async |request: &str| {
        let read = async |path: &str| {
            let (status, page) = call(&app, path, Some(&operator), None).await;
            assert_eq!(status, StatusCode::OK, "{path} {page}");
            page
        };
        let controls = read("/api/controls").await;
        let listed = controls["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == *second)
            .unwrap()
            .clone();
        let register = read("/api/workspace/evidence-requests").await;
        let asked: Vec<&Value> = register["requests"][0]["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| &row["identifier"])
            .collect();
        let documents = read("/api/required-documents").await.to_string();
        let work = read("/api/my-work?kind=setup_evidence").await.to_string();
        let statement = write(
            "/api/program/applicability-statements".to_owned(),
            json!({"requestId":request,"title":"Applicability",
                "entries":[{"controlId":second,"controlRevision":1}]}),
        )
        .await;
        let statement = read(&format!(
            "/api/program/applicability-statements/{}",
            statement["statement"]["id"].as_str().unwrap()
        ))
        .await;
        let cited: Vec<&Value> = statement["entries"][0]["frameworkCitations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|citation| &citation["referenceCode"])
            .collect();
        json!([
            listed["requirementRefs"],
            asked,
            documents.contains("Paper copy log"),
            work.contains("Paper copy log"),
            cited
        ])
    };
    assert_eq!(
        told("statement-before").await,
        json!([["A.4"], ["A.4"], true, true, []])
    );
    moving["placements"][3]["controlIds"] = json!([control, second]);
    let (status, moved) = call(&app, &target, Some(&operator), Some(moving.clone())).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    // A.1 is unchanged, so its control only follows it and stays off; for A.2 somebody chose it.
    assert_eq!(
        (
            &moved["pack"]["edition"],
            &moved["pack"]["active"],
            &moved["pack"]["mappedRequirementCount"]
        ),
        (&json!("2026"), &json!(true), &json!(4))
    );
    assert_eq!(
        call(&app, &target, Some(&operator), Some(moving.clone()))
            .await
            .0,
        StatusCode::OK
    );
    // The same request with another choice is not the move that was made.
    let mut reused = moving.clone();
    reused["placements"][3]["laterIdentifiers"] = json!(["A.3"]);
    assert_eq!(
        call(&app, &target, Some(&operator), Some(reused)).await.1["error"],
        "request_id_reused"
    );
    assert_eq!(
        call(&app, &compare, Some(&operator), None).await.1["error"],
        "pack_superseded"
    );
    moving["requestId"] = json!("move-again");
    assert_eq!(
        call(&app, &target, Some(&operator), Some(moving)).await.1["error"],
        "pack_superseded"
    );
    let (_, later) = call(&app, &path("2026", "requirements"), Some(&operator), None).await;
    assert_eq!(later["earlierEditions"], json!(["2024"]));
    // The earlier edition stays as it was judged, and takes no new mapping.
    let (_, kept) = call(&app, &path("2024", "requirements"), Some(&operator), None).await;
    assert_eq!(
        (&kept["superseded"], &kept["counts"]["mapped"]),
        (&json!(true), &json!(4))
    );

    // A shipped edition that the product no longer ships stays listed, and moves to the one that ships.
    sqlx::query(
        "WITH pack AS (
             INSERT INTO framework_packs (workspace_id, origin, framework, edition, name, source_note, licence_note,
                 content_digest, recorded_by_member_id, request_id)
             VALUES ($1, 'shipped', 'iso-iec-27001', '2013', 'ISO/IEC 27001', 'Source', 'Licence', repeat('0', 64),
                 'operator', 'shipped-2013') RETURNING id),
         requirement AS (
             INSERT INTO framework_pack_requirements (workspace_id, pack_id, position, identifier, title)
             SELECT $1, id, 0, 'A.9.9', 'Paper copies' FROM pack RETURNING id),
         mapped AS (
             INSERT INTO framework_requirement_mappings
                 (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id)
             SELECT $1, id, $2::text::bigint, 1, 'operator', 'map-2013' FROM requirement)
         INSERT INTO framework_pack_activations (workspace_id, pack_id, active, recorded_by_member_id, request_id)
         SELECT $1, id, true, 'operator', 'shipped-2013' FROM pack",
    )
    .bind(&workspace)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    // The move above left the control without a requirement; only the 2013 edition has it now.
    assert_eq!(
        told("statement-between").await,
        json!([["A.9.9"], ["A.9.9"], true, true, ["A.9.9"]])
    );
    sqlx::query(
        "INSERT INTO trust_center_frameworks (workspace_id, pack_id, status)
         SELECT workspace_id, id, 'compliant' FROM framework_packs WHERE workspace_id = $1 AND edition = '2013'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let shipped = "/api/framework-packs/shipped/iso-iec-27001/2022";
    let (_, comparison) = call(
        &app,
        &format!("{shipped}/comparison?from=2013"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(comparison["statedOnTrustCenter"], true, "{comparison}");
    let (status, shipped) = call(
        &app,
        &format!("{shipped}/move"),
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"move-shipped","from":"2013",
            "placements":[{"earlierIdentifier":"A.9.9","controlIds":[second],"laterIdentifiers":[]}]
        })),
    )
    .await;
    assert_eq!(
        (status, &shipped["pack"]["active"]),
        (StatusCode::OK, &json!(true)),
        "{shipped}"
    );
    let (_, list) = call(
        &app,
        "/api/framework-packs?readiness=false",
        Some(&operator),
        None,
    )
    .await;
    let editions: Vec<Value> = list["packs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pack| pack["framework"] == "iso-iec-27001")
        .map(|pack| json!([pack["edition"], pack["superseded"] == true]))
        .collect();
    assert_eq!(json!(editions), json!([["2022", false], ["2013", true]]));
    assert_eq!(
        told("statement-after").await,
        json!([[], [], false, false, []])
    );
    // Setup names every framework once, by the edition in use.
    let (status, checklist) = call(
        &app,
        "/api/workspace/setup-checklist",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist}");
    let named: std::collections::BTreeSet<String> = checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|stage| stage["steps"].as_array().unwrap())
        .flat_map(|step| step["counts"].as_array().unwrap())
        .filter(|count| count["framework"].is_object())
        .map(|count| {
            let framework = &count["framework"];
            format!(
                "{} {}",
                framework["framework"].as_str().unwrap(),
                framework["edition"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        json!(named),
        json!(["iso-iec-27001 2022", "moving 2026", "sample v2"])
    );
    let recorded = sqlx::query_scalar::<_, Value>(
        "SELECT program_record->'displayName' FROM access_events
         WHERE workspace_id = $1 AND kind = 'framework_edition_moved' ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        json!(recorded),
        json!(["Moving checks (2024 → 2026)", "ISO/IEC 27001 (2013 → 2022)"])
    );
}
