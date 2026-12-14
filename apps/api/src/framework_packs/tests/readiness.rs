use open_compliance_core::canonical_json::hex_lower;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use chrono::{DateTime, Days, Months, NaiveDate, Utc};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{
    Layer,
    layer::{Context, SubscriberExt},
};

use super::*;
use crate::{
    capabilities::UNCHANGED_INTERNAL_MEMBER,
    config::DueSoonWindow,
    control_register::starter_controls::library,
    evidence_store::EvidenceStore,
    framework_packs::{
        Origin, catalogue,
        readiness::{FrameworkReadiness, compute_for_pack, of_pack},
    },
};

const PACK: &str = "/api/framework-packs/custom/readiness-ops/2026";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const POLICIES: &str = "/api/program/policies";
const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const WINDOW_DAYS: u16 = 14;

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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    // Every requirement applies: only R1 is met; stale evidence leaves R6 not met.
    let readiness = format!("{PACK}/readiness");
    let (status, before) = call(&app, &readiness, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(
        before["readiness"]["figure"],
        json!({"met":1,"applicable":6,"percent":16,"dueSoon":0,"notMet":5,"notApplicable":0})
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
    let figure =
        json!({"met":1,"applicable":5,"percent":20,"dueSoon":0,"notMet":4,"notApplicable":1});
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
            {"identifier":"R6","title":"Stale evidence","state":"not_met"}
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
        json!({"passed":0,"failed":1,"insufficientEvidence":0,"notReported":0})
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

/// Unwraps a domain result; the failure's status is the panic message.
fn ok<T>(result: Result<T, crate::AppError>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{}", error.status()),
    }
}

/// What [`of_pack`] reads for the pack, on a connection of its own.
async fn readiness_of(
    pool: &PgPool,
    member: &access::Member,
    origin: Origin,
    framework: &str,
    edition: &str,
) -> Option<FrameworkReadiness> {
    let mut connection = pool.acquire().await.unwrap();
    ok(of_pack(
        &mut connection,
        member,
        origin,
        framework,
        edition,
        None,
        None,
    )
    .await)
}

fn when(value: &Value) -> DateTime<Utc> {
    serde_json::from_value(value.clone()).unwrap()
}

struct Fixture {
    _evidence_root: TempDir,
    pool: PgPool,
    app: Router,
    /// The same app with the deployment's due-soon window set.
    windowed: Router,
    workspace: String,
    operator: String,
    approver: String,
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = |evidence_store| AppState {
        pool: pool.clone(),
        evidence_store,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(
        state(Some(
            EvidenceStore::open(root.path().to_path_buf()).unwrap(),
        )),
        Path::new("unused"),
    );
    let windowed = crate::app(state(None), Path::new("unused"))
        .layer(Extension(DueSoonWindow::of(WINDOW_DAYS)));
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    Fixture {
        _evidence_root: root,
        pool,
        app,
        windowed,
        workspace,
        operator,
        approver,
    }
}

impl Fixture {
    fn actor(&self, member: &str, request: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request})
    }

    /// The database's UTC date, which readiness judges freshness on.
    async fn today(&self) -> NaiveDate {
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Imports the custom pack with requirements R1 to R`count`.
    async fn import_pack(&self, count: usize) {
        let mut csv = String::from("identifier,title,parent\n");
        for number in 1..=count {
            csv.push_str(&format!("R{number},Requirement {number},\n"));
        }
        let (status, imported) = call(
            &self.app,
            &format!("{PACKS}/imports"),
            Some(&self.operator),
            Some(json!({
                "workspaceId":self.workspace,"memberId":"operator","requestId":"readiness-pack","format":"csv",
                "content":csv,"framework":"readiness-ops","name":"Readiness operations","edition":"2026",
                "sourceNote":"Written by the operator","licenceNote":"Internal use"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{imported}");
    }

    /// Creates a control and maps it to `requirement`.
    async fn control(&self, title: &str, requirement: &str) -> i64 {
        let slug = requirement.to_lowercase();
        let (status, created) = call(
            &self.app,
            "/api/controls",
            Some(&self.operator),
            Some(control_body(
                &self.workspace,
                &format!("create-{slug}"),
                title,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["control"]["id"].as_str().unwrap().to_owned();
        let (status, mapped) = call(
            &self.app,
            &format!("{PACK}/mappings"),
            Some(&self.operator),
            Some(json!({
                "workspaceId":self.workspace,"memberId":"operator","requestId":format!("map-{slug}"),
                "requirementIdentifier":requirement,"controlId":id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mapped}");
        id.parse().unwrap()
    }

    /// A control record that does not lapse, recorded on `revision`: the control has evidence.
    async fn evidence(&self, control: i64, revision: i32) {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,submitted_by_member_id,request_id)
             VALUES ($1,$2,$3,'Synthetic record','synthetic-record',$4,
                     (statement_timestamp() AT TIME ZONE 'UTC')::date - 30,'operator',$5)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(format!("sha256:{}", "b".repeat(64)))
        .bind(format!("evidence-{control}-{revision}"))
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn read(&self, app: &Router) -> Value {
        let (status, view) = call(
            app,
            &format!("{PACK}/readiness"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        view
    }

    async fn requirement_view(&self, app: &Router) -> Value {
        let (status, view) = call(
            app,
            &format!("{PACK}/requirements"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        view
    }

    /// Records one check result for `control` as the control stood at `revision`; each title is
    /// its own receipt. Returns when it was checked.
    async fn pin(
        &self,
        control: i64,
        revision: i32,
        check: &str,
        title: &str,
        result: &str,
        days_ago: i32,
    ) -> DateTime<Utc> {
        let digest = format!("sha256:{}", hex_lower(Sha256::digest(title.as_bytes())));
        sqlx::query(
            "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
             VALUES ($1,$2,$2,'Synthetic check','example/repository',statement_timestamp(),'passed','rule')
             ON CONFLICT DO NOTHING",
        )
        .bind(&self.workspace)
        .bind(check)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
             VALUES ($1,$2,$3,jsonb_build_object('title',$4::text,'status',$5::text))",
        )
        .bind(&self.workspace)
        .bind(check)
        .bind(&digest)
        .bind(title)
        .bind(result)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query_scalar(
            "INSERT INTO control_evidence_links
                (workspace_id,control_id,control_revision,check_id,check_title,result,checked_at,
                 evidence_revision_digest,linked_by_member_id)
             VALUES ($1,$2,$3,$4,$5,$6::check_status,statement_timestamp() - make_interval(days => $7),$8,'operator')
             RETURNING checked_at",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(check)
        .bind(title)
        .bind(result)
        .bind(days_ago)
        .bind(&digest)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// A new draft policy; returns its ID.
    async fn policy(&self, request: &str, title: &str) -> String {
        let mut body = self.actor("operator", request);
        body["title"] = json!(title);
        body["content"] =
            json!("Changes to production are approved by someone other than the author.");
        let (status, created) = call(&self.app, POLICIES, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["revision"]["policyId"].as_str().unwrap().to_owned()
    }

    /// Approves the policy's first revision, in force from today.
    async fn approve(&self, policy: &str, request: &str) {
        let mut body = self.actor("approver", request);
        body["decision"] = json!("approved");
        body["reason"] = json!("Ready.");
        body["effectiveFrom"] = json!(self.today().await);
        let (status, approved) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/revisions/1/review"),
            Some(&self.approver),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
    }

    /// Links the policy to the control; returns the link's ID.
    async fn link(&self, policy: &str, request: &str, control: i64) -> String {
        let mut body = self.actor("operator", request);
        body["controlIds"] = json!([control.to_string()]);
        let (status, linked) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
        linked["links"][0]["id"].as_str().unwrap().to_owned()
    }

    async fn unlink(&self, policy: &str, link: &str, request: &str) {
        let (status, ended) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls/{link}/unlink"),
            Some(&self.operator),
            Some(self.actor("operator", request)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ended}");
    }

    async fn retire(&self, policy: &str, request: &str) {
        let (status, retired) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/retire"),
            Some(&self.operator),
            Some(self.actor("operator", request)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
    }

    /// Adds an evidence item to the control; returns it.
    async fn item(
        &self,
        control: i64,
        request: &str,
        name: &str,
        need: &str,
        cadence: &str,
        interval: Option<&str>,
    ) -> Value {
        let (status, added) = call(
            &self.app,
            &format!("/api/controls/{control}/evidence-items"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
                "name": name, "description": "Synthetic item.", "type": "record",
                "cadence": cadence, "interval": interval, "providingRole": "Engineering",
                "need": need, "requiredWhen": null, "rule": null,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{added}");
        added["item"].clone()
    }

    /// Revises the item with `change` laid over its current definition.
    async fn revise_item(&self, control: i64, item: &Value, request: &str, change: Value) {
        let mut body = json!({
            "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
            "expectedRevision": item["revision"], "status": item["status"],
            "notApplicableReason": item["notApplicableReason"],
            "name": item["name"], "description": item["description"], "type": item["type"],
            "cadence": item["cadence"], "interval": item["interval"],
            "providingRole": item["providingRole"], "need": item["need"],
            "requiredWhen": item["requiredWhen"], "rule": item["rule"],
        });
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        let (status, revised) = call(
            &self.app,
            &format!(
                "/api/controls/{control}/evidence-items/{}/revisions",
                item["id"].as_str().unwrap()
            ),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
    }

    /// Uploads a document; returns its ID.
    async fn upload(&self, name: &str) -> String {
        let bytes = format!("%PDF-1.7 synthetic {name}").into_bytes();
        let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/documents?workspaceId={}&memberId=operator&requestId=upload-{name}&title={name}\
                     &classification=confidential&ownerMemberId=operator&fileName={name}.pdf&sha256={digest}",
                    self.workspace
                ))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &self.operator)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes))
                .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["document"]["id"].as_str().unwrap().to_owned()
    }

    /// Links a document to the item as evidence for `evidence_on`.
    async fn collect(
        &self,
        control: i64,
        item: &Value,
        request: &str,
        document: &str,
        evidence_on: NaiveDate,
    ) {
        let (status, linked) = call(
            &self.app,
            &format!(
                "/api/controls/{control}/evidence-items/{}/documents",
                item["id"].as_str().unwrap()
            ),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
                "documentId": document, "version": 1, "evidenceOn": evidence_on,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn of_pack_reads_the_route_figure_of_an_active_pack_and_nothing_for_any_other() {
    let f = fixture().await;
    f.import_pack(2).await;
    let control = f.control("Control A", "R1").await;
    f.evidence(control, 1).await;
    let figure =
        json!({"met":1,"applicable":2,"percent":50,"dueSoon":0,"notMet":1,"notApplicable":0});

    let view = f.read(&f.app).await;
    assert_eq!(view["readiness"]["figure"], figure);
    let member = access::Member::new(
        &f.workspace,
        "operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let active = readiness_of(&f.pool, &member, Origin::Custom, "readiness-ops", "2026")
        .await
        .expect("an active pack has a readiness");
    assert_eq!(serde_json::to_value(active.figure()).unwrap(), figure);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert!(when(&view["readiness"]["asOf"]) <= active.as_of());
    assert!(active.as_of() <= now);

    // Another workspace has no such pack, and a shipped pack never recorded here is not active.
    let foreign = access::Member::new(
        &access::random_token().unwrap(),
        "operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    assert!(
        readiness_of(&f.pool, &foreign, Origin::Custom, "readiness-ops", "2026")
            .await
            .is_none()
    );
    assert!(
        readiness_of(&f.pool, &member, Origin::Shipped, "iso-iec-27001", "2022")
            .await
            .is_none()
    );

    // Deactivated, the same pack has no readiness.
    let (status, deactivated) = call(
        &f.app,
        &format!("{PACK}/activation"),
        Some(&f.operator),
        Some(activation(&f.workspace, "deactivate", false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deactivated}");
    assert!(
        readiness_of(&f.pool, &member, Origin::Custom, "readiness-ops", "2026")
            .await
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pinned_check_counts_once_by_its_worst_outcome_and_only_this_revisions_applicable_results()
 {
    let f = fixture().await;
    f.import_pack(3).await;
    let a = f.control("Control A", "R1").await;
    let b = f.control("Control B", "R2").await;
    let c = f.control("Control C", "R3").await;
    // Revising C makes revision 2 its current one.
    let mut revised = control_body(&f.workspace, "revise-c", "Control C");
    revised["scope"] = json!("Synthetic scope, revised");
    revised["expectedRevision"] = json!(1);
    let (status, body) = call(
        &f.app,
        &format!("/api/controls/{c}/revisions"),
        Some(&f.operator),
        Some(revised),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    f.evidence(a, 1).await;
    f.evidence(b, 1).await;
    f.evidence(c, 2).await;

    // X failed twice and then passed, on one revision of A: it reads failed, by the newest failure.
    f.pin(a, 1, "check-x", "Reviews were not required", "failed", 4)
        .await;
    let failed_at = f
        .pin(
            a,
            1,
            "check-x",
            "Reviews are not required on one branch",
            "failed",
            3,
        )
        .await;
    f.pin(a, 1, "check-x", "Reviews are required", "passed", 1)
        .await;
    // Y lacked evidence on B.
    let insufficient_at = f
        .pin(
            b,
            1,
            "check-y",
            "Scan did not finish",
            "insufficient_evidence",
            2,
        )
        .await;
    // On C's current revision Z passed and W does not apply; V failed on revision 1 only.
    f.pin(c, 2, "check-z", "Backups restore", "passed", 2).await;
    f.pin(c, 2, "check-w", "Offboarding runs", "not_applicable", 2)
        .await;
    f.pin(c, 1, "check-v", "Old revision check", "failed", 5)
        .await;

    let view = f.read(&f.app).await;
    let report = &view["readiness"];
    assert_eq!(
        report["figure"],
        json!({"met":1,"applicable":3,"percent":33,"dueSoon":0,"notMet":2,"notApplicable":0})
    );
    assert_eq!(
        (&report["checks"]["met"], &report["checks"]["total"]),
        (&json!(1), &json!(3))
    );
    let missing = report["checks"]["missing"].as_array().unwrap();
    assert_eq!(missing.len(), 2);
    let failed = &missing[0];
    assert_eq!(failed["controlId"], a.to_string());
    assert_eq!(failed["controlTitle"], "Control A");
    assert_eq!(failed["checkId"], "check-x");
    assert_eq!(failed["title"], "Reviews are not required on one branch");
    assert_eq!(failed["result"], "failed");
    assert_eq!(when(&failed["checkedAt"]), failed_at);
    assert_eq!(failed["requirements"], json!(["R1"]));
    let insufficient = &missing[1];
    assert_eq!(insufficient["controlId"], b.to_string());
    assert_eq!(insufficient["checkId"], "check-y");
    assert_eq!(insufficient["result"], "insufficient_evidence");
    assert_eq!(when(&insufficient["checkedAt"]), insufficient_at);
    assert_eq!(insufficient["requirements"], json!(["R2"]));
    assert_eq!(
        report["requirements"],
        json!([
            {"identifier":"R1","title":"Requirement 1","state":"not_met"},
            {"identifier":"R2","title":"Requirement 2","state":"not_met"}
        ])
    );

    // The requirement view counts the same checks, and C stays met with every result it holds.
    let gaps = f.requirement_view(&f.app).await;
    for (identifier, counts) in [
        (
            "R1",
            json!({"passed":0,"failed":1,"insufficientEvidence":0,"notReported":0}),
        ),
        (
            "R2",
            json!({"passed":0,"failed":0,"insufficientEvidence":1,"notReported":0}),
        ),
        (
            "R3",
            json!({"passed":1,"failed":0,"insufficientEvidence":0,"notReported":0}),
        ),
    ] {
        assert_eq!(
            requirement(&gaps, identifier)["controls"][0]["evidence"]["checks"],
            counts,
            "{identifier}"
        );
    }
    assert_eq!(requirement(&gaps, "R3")["readiness"], "met");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_linked_policy_counts_when_in_force_and_a_draft_one_holds_its_requirements_back() {
    let f = fixture().await;
    f.import_pack(4).await;
    let mut controls = Vec::new();
    for (requirement, title) in [
        ("R1", "Control A"),
        ("R2", "Control B"),
        ("R3", "Control C"),
        ("R4", "Control D"),
    ] {
        let id = f.control(title, requirement).await;
        f.evidence(id, 1).await;
        controls.push(id);
    }
    let [a, b, c, d] = controls[..] else {
        unreachable!()
    };

    // A's policy is in force. B's is a draft.
    let in_force = f.policy("policy-a", "Backup policy").await;
    f.approve(&in_force, "approve-a").await;
    f.link(&in_force, "link-a", a).await;
    let draft = f.policy("policy-b", "Vendor policy").await;
    f.link(&draft, "link-b", b).await;
    // C's draft policy was unlinked; D's policy was retired. Neither counts any more.
    let unlinked = f.policy("policy-c", "Retention policy").await;
    let link = f.link(&unlinked, "link-c", c).await;
    f.unlink(&unlinked, &link, "unlink-c").await;
    let retired = f.policy("policy-d", "Encryption policy").await;
    f.approve(&retired, "approve-d").await;
    f.link(&retired, "link-d", d).await;
    f.retire(&retired, "retire-d").await;

    let view = f.read(&f.app).await;
    let report = &view["readiness"];
    assert_eq!(
        (&report["policies"]["met"], &report["policies"]["total"]),
        (&json!(1), &json!(2))
    );
    let missing = report["policies"]["missing"].as_array().unwrap();
    assert_eq!(missing.len(), 1);
    let gap = &missing[0];
    assert_eq!(gap["title"], "Vendor policy");
    assert_eq!(gap["required"], false);
    assert_eq!(gap["state"], "not_in_force");
    assert_eq!(gap["policy"]["policyId"], draft.as_str());
    assert_eq!(gap["policy"]["state"], "draft");
    assert_eq!(
        gap["controls"],
        json!([{"controlId": b.to_string(), "title": "Control B"}])
    );
    assert_eq!(gap["requirements"], json!(["R2"]));
    assert_eq!(
        report["figure"],
        json!({"met":3,"applicable":4,"percent":75,"dueSoon":0,"notMet":1,"notApplicable":0})
    );
    assert_eq!(
        report["requirements"],
        json!([{"identifier":"R2","title":"Requirement 2","state":"not_met"}])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_required_evidence_document_missing_or_stale_holds_its_control_back_and_other_items_do_not_count()
 {
    let f = fixture().await;
    f.import_pack(3).await;
    let a = f.control("Control A", "R1").await;
    let b = f.control("Control B", "R2").await;
    let c = f.control("Control C", "R3").await;
    for control in [a, b, c] {
        f.evidence(control, 1).await;
    }
    let today = f.today().await;

    // A has its required document; its suggested, retired and not applicable items count for nothing.
    let signed = f
        .item(
            a,
            "item-a",
            "Signed policy",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    let document = f.upload("signed-policy").await;
    f.collect(a, &signed, "collect-a", &document, today).await;
    f.item(
        a,
        "item-suggested",
        "Screenshot",
        "suggested",
        "when_it_happens",
        None,
    )
    .await;
    let retired = f
        .item(
            a,
            "item-retired",
            "Old record",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    f.revise_item(a, &retired, "retire-item", json!({"status":"retired"}))
        .await;
    let not_applicable = f
        .item(
            a,
            "item-na",
            "Exempt record",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    f.revise_item(
        a,
        &not_applicable,
        "na-item",
        json!({"status":"not_applicable","notApplicableReason":"Synthetic reason."}),
    )
    .await;
    // B's required document was never collected.
    let uncollected = f
        .item(
            b,
            "item-b",
            "Access export",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    // C's monthly document is three months old.
    let monthly = f
        .item(
            c,
            "item-c",
            "Monthly review",
            "required",
            "periodic",
            Some("monthly"),
        )
        .await;
    let evidence_on = today.checked_sub_months(Months::new(3)).unwrap();
    let due_on = evidence_on.checked_add_months(Months::new(1)).unwrap();
    f.collect(c, &monthly, "collect-c", &document, evidence_on)
        .await;

    let view = f.read(&f.app).await;
    let report = &view["readiness"];
    let documents = &report["evidenceDocuments"];
    assert_eq!(
        (&documents["met"], &documents["total"]),
        (&json!(1), &json!(3))
    );
    assert_eq!(
        documents["missing"],
        json!([
            {"controlId":b.to_string(),"controlTitle":"Control B","itemId":uncollected["id"],
             "name":"Access export","state":"missing","evidenceOn":null,"dueOn":null,
             "requirements":["R2"]},
            {"controlId":c.to_string(),"controlTitle":"Control C","itemId":monthly["id"],
             "name":"Monthly review","state":"stale","evidenceOn":evidence_on,"dueOn":due_on,
             "requirements":["R3"]}
        ])
    );
    // Each control holding an uncollected document is listed, though its evidence is current.
    assert_eq!(
        (&report["controls"]["met"], &report["controls"]["total"]),
        (&json!(1), &json!(3))
    );
    let held: Vec<(&str, &str, i64)> = report["controls"]["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| {
            (
                gap["title"].as_str().unwrap(),
                gap["freshness"]["state"].as_str().unwrap(),
                gap["documentsNotCollected"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        held,
        [("Control B", "current", 1), ("Control C", "current", 1)]
    );
    assert_eq!(
        report["figure"],
        json!({"met":1,"applicable":3,"percent":33,"dueSoon":0,"notMet":2,"notApplicable":0})
    );
    assert_eq!(
        report["requirements"],
        json!([
            {"identifier":"R2","title":"Requirement 2","state":"not_met"},
            {"identifier":"R3","title":"Requirement 3","state":"not_met"}
        ])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_required_document_due_again_within_the_window_counts_as_met_and_reads_due_soon() {
    let f = fixture().await;
    f.import_pack(2).await;
    let soon = f.control("Control A", "R1").await;
    let later = f.control("Control B", "R2").await;
    for control in [soon, later] {
        f.evidence(control, 1).await;
    }
    let today = f.today().await;
    // A's monthly document falls due again in a few days; B's was collected today.
    let evidence_on = today
        .checked_add_days(Days::new(5))
        .unwrap()
        .checked_sub_months(Months::new(1))
        .unwrap();
    let due_on = evidence_on.checked_add_months(Months::new(1)).unwrap();
    assert!(due_on > today && due_on <= today + Days::new(u64::from(WINDOW_DAYS)));
    let document = f.upload("monthly-review").await;
    for (control, request, on) in [(soon, "a", evidence_on), (later, "b", today)] {
        let item = f
            .item(
                control,
                &format!("item-{request}"),
                "Monthly review",
                "required",
                "periodic",
                Some("monthly"),
            )
            .await;
        f.collect(control, &item, &format!("collect-{request}"), &document, on)
            .await;
    }

    let view = f.read(&f.windowed).await;
    let report = &view["readiness"];
    assert_eq!(
        report["figure"],
        json!({"met":2,"applicable":2,"percent":100,"dueSoon":1,"notMet":0,"notApplicable":0})
    );
    assert_eq!(
        report["evidenceDocuments"],
        json!({"met":2,"total":2,"missing":[]})
    );
    assert_eq!(
        (&report["controls"]["met"], &report["controls"]["total"]),
        (&json!(2), &json!(2))
    );
    let gaps = f.requirement_view(&f.windowed).await;
    assert_eq!(requirement(&gaps, "R1")["readiness"], "due_soon");
    assert_eq!(requirement(&gaps, "R2")["readiness"], "met");

    // Without a window the same document is simply current.
    let view = f.read(&f.app).await;
    assert_eq!(
        view["readiness"]["figure"],
        json!({"met":2,"applicable":2,"percent":100,"dueSoon":0,"notMet":0,"notApplicable":0})
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_policies_a_shipped_framework_requires_are_listed_until_adopted_linked_and_in_force() {
    let f = fixture().await;
    let (status, activated) = call(
        &f.app,
        &format!("{PACKS}/shipped/{}/{}/activation", SOC2.0, SOC2.1),
        Some(&f.operator),
        Some(activation(&f.workspace, "activate-soc2", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");
    let path = format!("{PACKS}/shipped/{}/{}/readiness", SOC2.0, SOC2.1);
    let listed = catalogue::required_policies(SOC2.0, SOC2.1);
    assert!(!listed.is_empty());
    let sorted = |mut requirements: Vec<String>| {
        requirements.sort();
        requirements
    };
    let mut expected: Vec<Vec<String>> = listed
        .iter()
        .map(|item| sorted(item.requirements.clone()))
        .collect();
    expected.sort();

    // Nothing is adopted: each required policy is listed with the requirements it answers.
    let (status, view) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let policies = &view["readiness"]["policies"];
    assert_eq!(policies["met"], 0);
    assert_eq!(policies["total"], listed.len());
    let missing = policies["missing"].as_array().unwrap();
    assert_eq!(missing.len(), listed.len());
    for gap in missing {
        assert_eq!(gap["state"], "control_not_adopted", "{gap}");
        assert_eq!(gap["required"], true);
        assert!(gap["policy"].is_null());
        assert_eq!(gap["controls"], json!([]));
        assert!(!gap["title"].as_str().unwrap().is_empty());
    }
    let mut listed_sets: Vec<Vec<String>> = missing
        .iter()
        .map(|gap| {
            sorted(
                gap["requirements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|identifier| identifier.as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect();
    listed_sets.sort();
    assert_eq!(listed_sets, expected);

    // Adopting the starter control that carries one of them names that control.
    let shipped = library::require_valid().unwrap();
    let entry = shipped.entry(&listed[0].starter_control).unwrap();
    let mut adoption = f.actor("operator", "adopt");
    adoption["libraryVersion"] = json!(shipped.version);
    adoption["packs"] = json!([{"framework":SOC2.0,"edition":SOC2.1}]);
    adoption["entryIds"] = json!([entry.id]);
    adoption["ownerMemberId"] = json!("operator");
    let (status, adopted) = call(
        &f.app,
        "/api/starter-controls/adoptions",
        Some(&f.operator),
        Some(adoption),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let carried = |view: &Value| -> Vec<Value> {
        view["readiness"]["policies"]["missing"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|gap| gap["controls"][0]["controlId"] == control.as_str())
            .cloned()
            .collect()
    };
    let (status, view) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let gaps = carried(&view);
    assert_eq!(gaps.len(), 1, "{view}");
    assert_eq!(gaps[0]["state"], "no_policy_linked");
    assert_eq!(gaps[0]["required"], true);
    assert!(gaps[0]["policy"].is_null());
    assert_eq!(
        gaps[0]["controls"],
        json!([{"controlId": control, "title": entry.title}])
    );
    assert_eq!(
        sorted(
            gaps[0]["requirements"]
                .as_array()
                .unwrap()
                .iter()
                .map(|identifier| identifier.as_str().unwrap().to_owned())
                .collect()
        ),
        sorted(listed[0].requirements.clone())
    );
    assert_eq!(view["readiness"]["policies"]["total"], listed.len());
    assert_eq!(
        view["readiness"]["policies"]["missing"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|gap| gap["state"] == "control_not_adopted")
            .count(),
        listed.len() - 1
    );

    // A policy linked to that control that is still a draft is listed as not in force.
    let policy = f.policy("required-policy", "Required policy").await;
    f.link(&policy, "link-required", control.parse().unwrap())
        .await;
    let (_, view) = call(&f.app, &path, Some(&f.operator), None).await;
    let gaps = carried(&view);
    assert_eq!(gaps.len(), 1, "{view}");
    assert_eq!(gaps[0]["state"], "not_in_force");
    assert_eq!(gaps[0]["policy"]["policyId"], policy.as_str());

    // Once it is approved and in force, the required policy counts as met and is no longer listed.
    f.approve(&policy, "approve-required").await;
    let (status, view) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert!(carried(&view).is_empty(), "{view}");
    let policies = &view["readiness"]["policies"];
    assert_eq!(policies["met"], 1);
    assert_eq!(policies["total"], listed.len());
    assert_eq!(
        policies["missing"].as_array().unwrap().len(),
        listed.len() - 1
    );
}

/// The first day of the calendar quarter holding `day`.
fn quarter_start(day: NaiveDate) -> NaiveDate {
    use chrono::Datelike;
    NaiveDate::from_ymd_opt(day.year(), (day.month() - 1) / 3 * 3 + 1, 1).unwrap()
}

impl Fixture {
    /// Records an engagement of this workspace judged against the framework, from `from` to
    /// `until` (its first excluded day); returns its ID.
    async fn engagement(
        &self,
        request: &str,
        from: NaiveDate,
        until: NaiveDate,
        pack: bool,
    ) -> String {
        sqlx::query_scalar(
            "INSERT INTO audit_engagements
                (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
                 request_digest, framework_pack_id)
             VALUES ($1, $2, $3, $4, 'operator', $2, sha256($2::bytea),
                     (SELECT p.id FROM framework_packs p
                      WHERE p.workspace_id = $1 AND p.framework = 'readiness-ops' AND $5))
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(request)
        .bind(from)
        .bind(until)
        .bind(pack)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Moves a column of this workspace's rows to `days` days ago, where `filter` holds.
    async fn backdate(&self, table: &str, column: &str, days: i32, filter: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET {column} = statement_timestamp() - make_interval(days => $2)
             WHERE workspace_id = $1 AND ({filter})"
        )))
        .bind(&self.workspace)
        .bind(days)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn read_period(&self, period: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{PACK}/readiness?period={period}"),
            Some(&self.operator),
            None,
        )
        .await
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_closed_periods_figure_is_judged_on_its_last_day_and_later_records_do_not_change_it() {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(6).await;
    let a = f.control("Control A", "R1").await;
    let b = f.control("Control B", "R2").await;
    let c = f.control("Control C", "R3").await;
    let e = f.control("Control E", "R4").await;
    let g = f.control("Control G", "R6").await;
    for control in [a, b, c, e] {
        f.evidence(control, 1).await;
    }
    // C passed twenty days ago; its failed result arrives today.
    f.pin(c, 1, "check-c", "Check C passed", "passed", 20).await;
    f.backdate(
        "control_evidence_links",
        "linked_at",
        20,
        "result = 'passed'",
    )
    .await;
    f.pin(c, 1, "check-c", "Check C failed", "failed", 0).await;
    // E's policy was linked twenty days ago as a draft and is approved today.
    let policy = f.policy("policy-e", "Access policy").await;
    f.link(&policy, "link-e", e).await;
    for (table, column) in [
        ("program_policies", "created_at"),
        ("program_policy_revisions", "created_at"),
        ("program_policy_control_links", "linked_at"),
    ] {
        f.backdate(table, column, 20, "TRUE").await;
    }
    f.approve(&policy, "approve-e").await;
    // G collects evidence every quarter: the quarter 300 days ago has a record, the quarter
    // 200 days ago none.
    sqlx::query(
        "UPDATE program_controls SET evidence_cadence = 'periodic_manual', evidence_interval = 'quarterly'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(g)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_manual_evidence
            (workspace_id,control_id,control_revision,title,document_reference,document_digest,
             evidence_on,submitted_by_member_id,request_id)
         VALUES ($1,$2,1,'Quarterly record','quarterly-record',$3,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date - 300,'operator','quarterly')",
    )
    .bind(&f.workspace)
    .bind(g)
    .bind(format!("sha256:{}", "d".repeat(64)))
    .execute(&f.pool)
    .await
    .unwrap();
    // Everything before today happened long ago, except B's evidence, recorded today; R5 is
    // mapped today.
    f.backdate("program_controls", "created_at", 400, "TRUE")
        .await;
    f.backdate("framework_requirement_mappings", "mapped_at", 400, "TRUE")
        .await;
    f.backdate(
        "control_manual_evidence",
        "recorded_at",
        20,
        &format!("control_id <> {b}"),
    )
    .await;
    f.control("Control F", "R5").await;
    f.evidence(
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM program_controls WHERE workspace_id = $1 AND title = 'Control F'",
        )
        .bind(&f.workspace)
        .fetch_one(&f.pool)
        .await
        .unwrap(),
        1,
    )
    .await;

    // Today: R1 to R5 met; R3 now holds a failed check, so 4 of 6.
    let now = f.read(&f.app).await;
    assert_eq!(
        now["readiness"]["figure"],
        json!({"met":4,"applicable":6,"percent":66,"dueSoon":0,"notMet":2,"notApplicable":0})
    );
    assert_eq!(now["readiness"]["judgedOn"], json!(today));
    assert_eq!(now["period"], Value::Null);
    assert_eq!(now["evidencePeriods"], json!([]));

    // A closed period ending ten days ago; an open one, one judged against no framework, a
    // revoked one and another workspace's are not periods of this framework.
    let last_day = today - Days::new(10);
    let closed = f
        .engagement(
            "closed",
            today - Days::new(400),
            last_day + Days::new(1),
            true,
        )
        .await;
    let open = f
        .engagement("open", today - Days::new(30), today + Days::new(10), true)
        .await;
    let unbound = f
        .engagement("unbound", today - Days::new(30), last_day, false)
        .await;
    let revoked = f
        .engagement("revoked", today - Days::new(30), last_day, true)
        .await;
    sqlx::query(
        "UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = 'operator'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(&revoked)
    .execute(&f.pool)
    .await
    .unwrap();
    let now = f.read(&f.app).await;
    let periods: Vec<&str> = now["periods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|period| period["engagementId"].as_str().unwrap())
        .collect();
    assert_eq!(periods, [closed.as_str()]);
    assert_eq!(now["periods"][0]["lastDay"], json!(last_day));
    assert_eq!(now["periods"][0]["startsOn"], json!(today - Days::new(400)));
    // Another workspace's engagement.
    let foreign = fixture()
        .await
        .engagement("foreign", today - Days::new(30), last_day, false)
        .await;
    for refused in [&open, &unbound, &revoked, &foreign] {
        assert_eq!(
            f.read_period(refused).await,
            (
                StatusCode::NOT_FOUND,
                json!({"error":"audit_period_unavailable"})
            )
        );
    }
    assert_eq!(
        f.read_period("not%20an%20id").await.0,
        StatusCode::BAD_REQUEST
    );

    // As of its last day: B had no evidence yet, C's check had passed, E's policy was a draft
    // and R5 had no control. Records made after the day do not count.
    let (status, then) = f.read_period(&closed).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    let report = &then["readiness"];
    assert_eq!(report["judgedOn"], json!(last_day));
    assert_eq!(then["period"]["engagementId"], closed);
    assert_eq!(
        report["figure"],
        json!({"met":2,"applicable":6,"percent":33,"dueSoon":0,"notMet":4,"notApplicable":0})
    );
    let unmet: Vec<&str> = report["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(unmet, ["R2", "R4", "R5", "R6"]);
    assert_eq!(
        (&report["checks"]["met"], &report["checks"]["total"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(
        (&report["policies"]["met"], &report["policies"]["total"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(report["policies"]["missing"][0]["policy"]["state"], "draft");
    assert_eq!(
        report["controls"]["missing"][0]["freshness"]["state"],
        "never_provided"
    );
    assert_eq!(report["controls"]["missing"][0]["title"], "Control B");
    // The list's figure is still today's.
    assert_eq!(then["pack"]["readiness"], now["readiness"]["figure"]);

    // Its Type 2 periods: G's quarter with a record is covered, the one without is a gap.
    let g_periods = &then["evidencePeriods"];
    assert_eq!(g_periods.as_array().unwrap().len(), 1, "{g_periods}");
    assert_eq!(g_periods[0]["title"], "Control G");
    let state_of = |day: NaiveDate| {
        g_periods[0]["periods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|period| period["start"] == json!(quarter_start(day)))
            .map(|period| period["state"].clone())
    };
    assert_eq!(state_of(today - Days::new(300)), Some(json!("covered")));
    assert_eq!(state_of(today - Days::new(200)), Some(json!("gap")));

    // Today's figure is unchanged by the period read.
    let again = f.read(&f.app).await;
    for part in ["figure", "requirements", "controls", "checks", "policies"] {
        assert_eq!(again["readiness"][part], now["readiness"][part], "{part}");
    }
}

impl Fixture {
    /// Records revision `revision` of `control` at `at`, laying `change` over its original
    /// definition.
    async fn revise_at(&self, control: i64, revision: i32, at: DateTime<Utc>, change: Value) {
        sqlx::query(
            "INSERT INTO program_control_revisions
                (workspace_id, control_id, revision, definition, revised_by_member_id, request_id,
                 revised_at)
             SELECT c.workspace_id, c.id, $3, jsonb_build_object(
                        'title', c.title, 'objective', c.objective, 'scope', c.scope,
                        'ownerMemberId', c.owner_member_id, 'applicability', c.applicability,
                        'nextReviewOn', c.next_review_on, 'evidenceCadence', c.evidence_cadence,
                        'evidenceInterval', c.evidence_interval) || $4::jsonb,
                    'operator', 'revise-' || c.id || '-' || $3, $5
             FROM program_controls c WHERE c.workspace_id = $1 AND c.id = $2",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(change)
        .bind(at)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// A control record on `revision` that does not lapse, dated `evidence_on` and recorded at
    /// `recorded_at`.
    async fn evidence_at(
        &self,
        control: i64,
        revision: i32,
        evidence_on: NaiveDate,
        recorded_at: DateTime<Utc>,
    ) {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,submitted_by_member_id,request_id,recorded_at)
             VALUES ($1,$2,$3,'Synthetic record','synthetic-record',$4,$5,'operator',$6,$7)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(format!("sha256:{}", "e".repeat(64)))
        .bind(evidence_on)
        .bind(format!("evidence-{control}-{revision}-{evidence_on}"))
        .bind(recorded_at)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Makes `control`'s original definition collect evidence every `interval`.
    async fn recurring(&self, control: i64, interval: &str) {
        sqlx::query(
            "UPDATE program_controls SET evidence_cadence = 'periodic_manual', evidence_interval = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(interval)
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

fn noon(day: NaiveDate) -> DateTime<Utc> {
    day.and_hms_opt(12, 0, 0).unwrap().and_utc()
}

fn periods_of<'a>(view: &'a Value, title: &str) -> Option<&'a Vec<Value>> {
    view["evidencePeriods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|control| control["title"] == title)
        .map(|control| control["periods"].as_array().unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_definitions_and_evidence_recorded_after_a_closed_periods_last_day_change_nothing_in_it()
 {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(3).await;
    let a = f.control("Control A", "R1").await;
    let b = f.control("Control B", "R2").await;
    let c = f.control("Control C", "R3").await;
    f.recurring(b, "quarterly").await;
    f.backdate("program_controls", "created_at", 400, "TRUE")
        .await;
    f.backdate("framework_requirement_mappings", "mapped_at", 400, "TRUE")
        .await;
    // The previous calendar quarter, wholly in the past: the audit period's last day is its
    // eleventh day, and the later records are made on its 21st.
    let quarter = quarter_start(today) - Months::new(3);
    let last_day = quarter + Days::new(10);
    let later = noon(quarter + Days::new(20));
    for control in [a, c] {
        f.evidence_at(
            control,
            1,
            quarter - Days::new(30),
            noon(quarter - Days::new(30)),
        )
        .await;
    }
    // A asked for no recurring evidence on the day, and was made quarterly after it.
    f.revise_at(
        a,
        2,
        later,
        json!({"evidenceCadence":"periodic_manual","evidenceInterval":"quarterly"}),
    )
    .await;
    // B paused its quarterly evidence before the day and resumed it after.
    f.revise_at(
        b,
        2,
        noon(quarter - Days::new(60)),
        json!({"evidenceCadence":"event_driven","evidenceInterval":null}),
    )
    .await;
    f.revise_at(
        b,
        3,
        later,
        json!({"evidenceCadence":"periodic_manual","evidenceInterval":"quarterly"}),
    )
    .await;
    // B's record for a quarter it had no evidence for, recorded after the day.
    let missed = quarter_start(quarter - Days::new(100));
    f.evidence_at(b, 1, missed + Days::new(5), later).await;
    // C was excluded after the day.
    f.revise_at(c, 2, later, json!({"applicability":"excluded"}))
        .await;
    let closed = f
        .engagement(
            "closed",
            quarter - Days::new(200),
            last_day + Days::new(1),
            true,
        )
        .await;

    let now = f.read(&f.app).await;
    assert_eq!(now["readiness"]["figure"]["notApplicable"], json!(1));
    let (status, then) = f.read_period(&closed).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    // C still applied on the day.
    assert_eq!(
        (
            &then["readiness"]["figure"]["applicable"],
            &then["readiness"]["figure"]["notApplicable"]
        ),
        (&json!(3), &json!(0))
    );
    // A had no recurring evidence on the day, so it has no periods in the audit period.
    assert_eq!(periods_of(&then, "Control A"), None, "{then}");
    // B's periods end with the quarter its pause began in: the resumed schedule adds none.
    let b_periods = periods_of(&then, "Control B").expect("B had recurring evidence");
    let starts: Vec<&Value> = b_periods.iter().map(|period| &period["start"]).collect();
    assert!(!starts.contains(&&json!(quarter)), "{starts:?}");
    // The quarter B missed stays a gap: its record came after the day.
    let state = b_periods
        .iter()
        .find(|period| period["start"] == json!(missed))
        .map(|period| &period["state"]);
    assert_eq!(state, Some(&json!("gap")), "{b_periods:?}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_control_whose_schedule_was_filled_in_later_is_not_stale_before_it_existed() {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(1).await;
    let starter = f.control("Starter control", "R1").await;
    // As 0074 fills in a starter control's schedule: quarterly on every definition, with periods
    // from the quarter of the day it was filled in, today.
    f.recurring(starter, "quarterly").await;
    sqlx::query(
        "UPDATE program_controls SET evidence_schedule_since = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(starter)
    .bind(today)
    .execute(&f.pool)
    .await
    .unwrap();
    f.backdate("program_controls", "created_at", 400, "TRUE")
        .await;
    f.backdate("framework_requirement_mappings", "mapped_at", 400, "TRUE")
        .await;
    let quarter = quarter_start(today);
    let last_day = quarter - Days::new(10);
    f.evidence_at(
        starter,
        1,
        quarter - Days::new(30),
        noon(quarter - Days::new(30)),
    )
    .await;
    let closed = f
        .engagement(
            "closed",
            quarter - Days::new(200),
            last_day + Days::new(1),
            true,
        )
        .await;

    let (status, then) = f.read_period(&closed).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    // Before its schedule existed, its record was valid evidence: R1 was met.
    assert_eq!(
        then["readiness"]["figure"],
        json!({"met":1,"applicable":1,"percent":100,"dueSoon":0,"notMet":0,"notApplicable":0})
    );
    assert_eq!(then["readiness"]["controls"]["missing"], json!([]));
    assert_eq!(then["evidencePeriods"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_backfilled_schedule_does_not_apply_before_its_backfill_day_in_the_same_period() {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(1).await;
    let starter = f
        .control("Backfilled quarterly starter control", "R1")
        .await;
    // As 0074 backfills a pre-0074 starter control: periodic_manual/quarterly on the original
    // definition and every revision, with evidence_schedule_since set to the backfill day.
    let quarter = quarter_start(today) - Months::new(3);
    let since = quarter + Days::new(20);
    f.recurring(starter, "quarterly").await;
    f.backdate("program_controls", "created_at", 400, "TRUE")
        .await;
    f.backdate("framework_requirement_mappings", "mapped_at", 400, "TRUE")
        .await;
    f.revise_at(
        starter,
        2,
        noon(quarter - Days::new(60)),
        json!({"evidenceCadence":"periodic_manual","evidenceInterval":"quarterly"}),
    )
    .await;
    sqlx::query(
        "UPDATE program_controls SET evidence_schedule_since = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(starter)
    .bind(since)
    .execute(&f.pool)
    .await
    .unwrap();
    // Valid non-expiring manual evidence on revision 2 from before the quarter began.
    f.evidence_at(
        starter,
        2,
        quarter - Days::new(30),
        noon(quarter - Days::new(30)),
    )
    .await;
    // Closed period ending the day before the backfill, inside the same calendar quarter.
    let before_backfill = f
        .engagement("before-backfill", quarter - Days::new(200), since, true)
        .await;
    // Closed period ending on the backfill day itself, when the schedule does exist.
    let on_backfill = f
        .engagement(
            "on-backfill",
            quarter - Days::new(200),
            since + Days::new(1),
            true,
        )
        .await;

    let (status, before) = f.read_period(&before_backfill).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    // On the day before evidence_schedule_since, the backfilled schedule did not exist yet:
    // the control stays current and leaks no phantom open period.
    assert_eq!(
        before["readiness"]["figure"],
        json!({"met":1,"applicable":1,"percent":100,"dueSoon":0,"notMet":0,"notApplicable":0}),
        "{before}"
    );
    assert_eq!(before["readiness"]["controls"]["missing"], json!([]));
    assert_eq!(before["evidencePeriods"], json!([]));

    // On the backfill day itself, the schedule applies and lists the enclosing quarter as open.
    let (status, on) = f.read_period(&on_backfill).await;
    assert_eq!(status, StatusCode::OK, "{on}");
    assert_eq!(
        on["readiness"]["figure"],
        json!({"met":0,"applicable":1,"percent":0,"dueSoon":0,"notMet":1,"notApplicable":0}),
        "{on}"
    );
    let listed = periods_of(&on, "Backfilled quarterly starter control")
        .expect("backfilled schedule applies from evidence_schedule_since");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["start"], json!(quarter));
    assert_eq!(listed[0]["state"], json!("open"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_this_frameworks_closed_periods_are_listed_latest_first_and_each_other_is_refused() {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(1).await;
    let quarterly = f.control("Quarterly control", "R1").await;
    f.recurring(quarterly, "quarterly").await;
    f.backdate("program_controls", "created_at", 400, "TRUE")
        .await;
    f.backdate("framework_requirement_mappings", "mapped_at", 400, "TRUE")
        .await;
    // A period that ended yesterday is closed; one ending today is not.
    let yesterday = f
        .engagement("yesterday", today - Days::new(90), today, true)
        .await;
    let running = f
        .engagement("running", today - Days::new(90), today + Days::new(1), true)
        .await;
    let earlier = f
        .engagement(
            "earlier",
            today - Days::new(300),
            today - Days::new(100),
            true,
        )
        .await;
    // A point-in-time engagement, judged on its as-of date only.
    let as_of = today - Days::new(50);
    let point: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id, assurance_type, as_of_on)
         SELECT $1, 'Type 1 report', $2, $2 + 1, 'operator', 'point', sha256('point'::bytea), p.id,
                'soc2_type1', $2
         FROM framework_packs p WHERE p.workspace_id = $1 AND p.framework = 'readiness-ops'
         RETURNING id",
    )
    .bind(&f.workspace)
    .bind(as_of)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    // A closed engagement judged against another framework of this workspace.
    let (status, imported) = call(
        &f.app,
        &format!("{PACKS}/imports"),
        Some(&f.operator),
        Some(json!({
            "workspaceId":f.workspace,"memberId":"operator","requestId":"second-pack","format":"csv",
            "content":"identifier,title,parent\nS1,Second requirement,\n","framework":"second-ops",
            "name":"Second operations","edition":"2026","sourceNote":"Written by the operator",
            "licenceNote":"Internal use"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let other_framework: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id)
         SELECT $1, 'Second audit', $2, $3, 'operator', 'second', sha256('second'::bytea), p.id
         FROM framework_packs p WHERE p.workspace_id = $1 AND p.framework = 'second-ops'
         RETURNING id",
    )
    .bind(&f.workspace)
    .bind(today - Days::new(90))
    .bind(today - Days::new(5))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    // A closed engagement of another workspace, judged against its own pack of this framework.
    let other = fixture().await;
    other.import_pack(1).await;
    let foreign = other
        .engagement("foreign", today - Days::new(90), today - Days::new(5), true)
        .await;

    let now = f.read(&f.app).await;
    let listed: Vec<&str> = now["periods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|period| period["engagementId"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        [yesterday.as_str(), point.as_str(), earlier.as_str()]
    );
    assert_eq!(now["periods"][0]["lastDay"], json!(today - Days::new(1)));
    for refused in [
        &running,
        &other_framework,
        &foreign,
        &"no-such-period".to_owned(),
    ] {
        assert_eq!(
            f.read_period(refused).await,
            (
                StatusCode::NOT_FOUND,
                json!({"error":"audit_period_unavailable"})
            ),
            "{refused}"
        );
    }

    // The point-in-time engagement has no first day and no evidence by period, though its
    // control collects evidence every quarter.
    let (status, then) = f.read_period(&point).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    assert_eq!(then["period"]["startsOn"], Value::Null);
    assert_eq!(then["period"]["lastDay"], json!(as_of));
    assert_eq!(then["readiness"]["judgedOn"], json!(as_of));
    assert_eq!(then["evidencePeriods"], json!([]));
    // The operating period that ended yesterday lists the control's quarters.
    let (status, then) = f.read_period(&yesterday).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    assert_eq!(then["readiness"]["judgedOn"], json!(today - Days::new(1)));
    assert!(periods_of(&then, "Quarterly control").is_some(), "{then}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_changes_and_evidence_documents_recorded_after_a_closed_periods_last_day_change_nothing_in_it()
 {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(6).await;
    let retired = f.control("Retired policy control", "R1").await;
    let unlinked = f.control("Unlinked policy control", "R2").await;
    let future = f.control("Future policy control", "R3").await;
    let added = f.control("Item added later", "R4").await;
    let collected = f.control("Document collected later", "R5").await;
    let dropped = f.control("Item retired later", "R6").await;
    for control in [retired, unlinked, future, added, collected, dropped] {
        f.evidence(control, 1).await;
    }
    // Three policies approved and linked twenty days ago, the third in force only from today.
    let mut links = Vec::new();
    for (request, control) in [
        ("retire", retired),
        ("unlink", unlinked),
        ("future", future),
    ] {
        let policy = f.policy(&format!("policy-{request}"), request).await;
        f.approve(&policy, &format!("approve-{request}")).await;
        links.push((
            policy.clone(),
            f.link(&policy, &format!("link-{request}"), control).await,
        ));
    }
    // Two required documents have items from twenty days ago; neither is collected by the day.
    let kept = f
        .item(
            dropped,
            "item-dropped",
            "Signed record",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    let item = f
        .item(
            collected,
            "item-collected",
            "Access export",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    for (table, column) in [
        ("program_controls", "created_at"),
        ("framework_requirement_mappings", "mapped_at"),
        ("control_manual_evidence", "recorded_at"),
        ("program_policies", "created_at"),
        ("program_policy_revisions", "created_at"),
        ("program_policy_submissions", "submitted_at"),
        ("program_policy_reviews", "reviewed_at"),
        ("program_policy_publications", "published_at"),
        ("program_policy_control_links", "linked_at"),
        ("control_evidence_items", "created_at"),
        ("control_evidence_item_revisions", "revised_at"),
    ] {
        f.backdate(table, column, 20, "TRUE").await;
    }
    sqlx::query(
        "UPDATE program_policy_publications SET effective_from = $2 - 20
         WHERE workspace_id = $1 AND policy_id <> $3::bigint",
    )
    .bind(&f.workspace)
    .bind(today)
    .bind(&links[2].0)
    .execute(&f.pool)
    .await
    .unwrap();
    let last_day = today - Days::new(10);
    let closed = f
        .engagement(
            "closed",
            today - Days::new(100),
            last_day + Days::new(1),
            true,
        )
        .await;
    // After the day: one policy is retired and one unlinked, a required item is added to a
    // control that had none, one item's document is collected and the other item is retired.
    f.retire(&links[0].0, "retire-policy").await;
    f.unlink(&links[1].0, &links[1].1, "unlink-policy").await;
    f.item(
        added,
        "item-added",
        "Signed record",
        "required",
        "when_it_happens",
        None,
    )
    .await;
    let document = f.upload("access-export").await;
    f.collect(collected, &item, "collect-later", &document, today)
        .await;
    f.revise_item(dropped, &kept, "retire-later", json!({"status":"retired"}))
        .await;

    let (status, then) = f.read_period(&closed).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    let report = &then["readiness"];
    // On the day the retired and the unlinked policies were in force and linked, and the third
    // was approved but not yet in force.
    assert_eq!(
        (&report["policies"]["met"], &report["policies"]["total"]),
        (&json!(2), &json!(3)),
        "{report}"
    );
    assert_eq!(
        report["policies"]["missing"][0]["policy"]["state"],
        "approved"
    );
    // The item added later did not exist; the document collected later was missing; the item
    // retired later was still required.
    let unmet: Vec<&str> = report["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(unmet, ["R3", "R5", "R6"], "{report}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn starter_adoptions_and_carrier_revisions_after_a_closed_period_change_nothing_in_it() {
    const ISO: (&str, &str) = ("iso-iec-27001", "2022");
    let f = fixture().await;
    let today = f.today().await;
    let (status, activated) = call(
        &f.app,
        &format!("{PACKS}/shipped/{}/{}/activation", ISO.0, ISO.1),
        Some(&f.operator),
        Some(activation(&f.workspace, "activate-iso", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");
    let path = format!("{PACKS}/shipped/{}/{}/readiness", ISO.0, ISO.1);
    let listed = catalogue::required_policies(ISO.0, ISO.1);
    let shipped = library::require_valid().unwrap();
    let earlier_policy = listed
        .iter()
        .find(|item| item.policy == "acceptable-use-policy")
        .unwrap();
    let later_policy = listed
        .iter()
        .find(|item| item.policy == "information-security-policy")
        .unwrap();
    let earlier_entry = shipped.entry(&earlier_policy.starter_control).unwrap();
    let later_entry = shipped.entry(&later_policy.starter_control).unwrap();

    // Adopt one required-when-applicable carrier twenty days ago.
    let mut earlier_adopt = f.actor("operator", "adopt-earlier");
    earlier_adopt["libraryVersion"] = json!(shipped.version);
    earlier_adopt["packs"] = json!([{"framework":ISO.0,"edition":ISO.1}]);
    earlier_adopt["entryIds"] = json!([earlier_entry.id]);
    earlier_adopt["ownerMemberId"] = json!("operator");
    let (status, adopted) = call(
        &f.app,
        "/api/starter-controls/adoptions",
        Some(&f.operator),
        Some(earlier_adopt),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let earlier_id: i64 = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    for (table, column) in [
        ("control_adoptions", "recorded_at"),
        ("program_controls", "created_at"),
        ("framework_requirement_mappings", "mapped_at"),
    ] {
        f.backdate(table, column, 20, "TRUE").await;
    }

    let last_day = today - Days::new(10);
    let closed: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id)
         SELECT $1, 'ISO audit', $2, $3, 'operator', 'iso-closed', sha256('iso-closed'::bytea), p.id
         FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.origin = 'shipped' AND p.framework = $4 AND p.edition = $5
         RETURNING id",
    )
    .bind(&f.workspace)
    .bind(today - Days::new(100))
    .bind(last_day + Days::new(1))
    .bind(ISO.0)
    .bind(ISO.1)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // After the period's last day: adopt another starter carrier and exclude the earlier one.
    let mut later_adopt = f.actor("operator", "adopt-later");
    later_adopt["libraryVersion"] = json!(shipped.version);
    later_adopt["packs"] = json!([{"framework":ISO.0,"edition":ISO.1}]);
    later_adopt["entryIds"] = json!([later_entry.id]);
    later_adopt["ownerMemberId"] = json!("operator");
    let (status, adopted) = call(
        &f.app,
        "/api/starter-controls/adoptions",
        Some(&f.operator),
        Some(later_adopt),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let later_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    f.revise_at(
        earlier_id,
        2,
        noon(today - Days::new(1)),
        json!({"title":"Excluded after period","applicability":"excluded"}),
    )
    .await;

    let find_gap = |view: &Value, title: &str| -> Option<Value> {
        view["readiness"]["policies"]["missing"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gap| gap["title"] == title)
            .cloned()
    };

    // Today: the later starter control is adopted and the earlier one is excluded.
    let (status, now) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{now}");
    assert_eq!(now["readiness"]["policies"]["total"], listed.len() - 1);
    assert!(find_gap(&now, "Acceptable use policy").is_none(), "{now}");
    let later_now = find_gap(&now, "Information security policy").expect("listed today");
    assert_eq!(later_now["state"], "no_policy_linked");
    assert_eq!(
        later_now["controls"],
        json!([{"controlId": later_id, "title": later_entry.title}])
    );

    // As of the closed period's last day: the later adoption did not exist and the earlier
    // carrier was still applicable under its original title.
    let (status, then) = call(
        &f.app,
        &format!("{path}?period={closed}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{then}");
    assert_eq!(then["readiness"]["policies"]["total"], listed.len());
    let later_then = find_gap(&then, "Information security policy").expect("listed on day");
    assert_eq!(later_then["state"], "control_not_adopted", "{later_then}");
    assert_eq!(later_then["controls"], json!([]));
    let earlier_then = find_gap(&then, "Acceptable use policy").expect("still required on day");
    assert_eq!(earlier_then["state"], "no_policy_linked", "{earlier_then}");
    assert_eq!(
        earlier_then["controls"],
        json!([{"controlId": earlier_id.to_string(), "title": earlier_entry.title}])
    );
}

#[derive(Clone, Default)]
struct SqlQueryCounter {
    queries: Arc<Mutex<Vec<String>>>,
}

impl SqlQueryCounter {
    fn snapshot(&self) -> Vec<String> {
        self.queries.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct SqlFieldVisitor {
    statement: Option<String>,
    summary: Option<String>,
}

impl Visit for SqlFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "db.statement" => self.statement = Some(value.to_owned()),
            "summary" => self.summary = Some(value.to_owned()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "db.statement" if self.statement.is_none() => {
                self.statement = Some(format!("{value:?}"));
            }
            "summary" if self.summary.is_none() => {
                self.summary = Some(format!("{value:?}"));
            }
            _ => {}
        }
    }
}

fn is_ignored_sql(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    if trimmed.contains("pg_catalog.") || trimmed.contains("::regtype::oid") {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper == "BEGIN"
        || upper.starts_with("BEGIN ")
        || upper == "COMMIT"
        || upper.starts_with("COMMIT ")
        || upper == "ROLLBACK"
        || upper.starts_with("ROLLBACK ")
        || upper.starts_with("SAVEPOINT ")
        || upper.starts_with("RELEASE SAVEPOINT ")
}

impl<S: Subscriber> Layer<S> for SqlQueryCounter {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "sqlx::query" {
            return;
        }
        let mut visitor = SqlFieldVisitor::default();
        event.record(&mut visitor);
        let statement = visitor
            .statement
            .as_deref()
            .map(str::trim)
            .filter(|sql| !sql.is_empty());
        let summary = visitor
            .summary
            .as_deref()
            .map(str::trim)
            .filter(|sql| !sql.is_empty());
        let Some(sql) = statement.or(summary) else {
            return;
        };
        if !is_ignored_sql(sql) {
            self.queries.lock().unwrap().push(sql.to_owned());
        }
    }
}

fn queries_matching<'a>(queries: &'a [String], needle: &str) -> Vec<&'a str> {
    queries
        .iter()
        .map(String::as_str)
        .filter(|sql| sql.contains(needle))
        .collect()
}

fn ensure_multi_dispatch() {
    // Keep two live scoped dispatchers so tracing-core exits its `has_just_one` fast path;
    // otherwise a concurrent test thread without a subscriber can register sqlx's `event!`
    // callsite for the first time as `Interest::never()` while a scoped counter is active.
    static ANCHOR: OnceLock<[tracing::Dispatch; 2]> = OnceLock::new();
    ANCHOR.get_or_init(|| {
        [
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
        ]
    });
}

async fn call_counting_sql(
    app: &Router,
    path: &str,
    cookie: &str,
) -> (StatusCode, Value, Vec<String>) {
    ensure_multi_dispatch();
    let counter = SqlQueryCounter::default();
    let subscriber = tracing_subscriber::registry().with(counter.clone());
    let (status, body) = call(app, path, Some(cookie), None)
        .with_subscriber(subscriber)
        .await;
    (status, body, counter.snapshot())
}

impl Fixture {
    async fn activate_shipped(&self, framework: &str, edition: &str, request: &str) {
        let (status, activated) = call(
            &self.app,
            &format!("{PACKS}/shipped/{framework}/{edition}/activation"),
            Some(&self.operator),
            Some(activation(&self.workspace, request, true)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{framework}/{edition}: {activated}");
    }

    async fn create_control(&self, request: &str, title: &str) -> i64 {
        let (status, created) = call(
            &self.app,
            "/api/controls",
            Some(&self.operator),
            Some(control_body(&self.workspace, request, title)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{request}: {created}");
        created["control"]["id"].as_str().unwrap().parse().unwrap()
    }

    async fn map_control(&self, pack_path: &str, request: &str, requirement: &str, control: i64) {
        let (status, mapped) = call(
            &self.app,
            &format!("{pack_path}/mappings"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": request,
                "requirementIdentifier": requirement,
                "controlId": control.to_string()
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{request}: {mapped}");
    }

    async fn exclude_control(&self, control: i64, request: &str, title: &str) {
        let mut excluded = control_body(&self.workspace, request, title);
        excluded["applicability"] = json!("excluded");
        excluded["applicabilityRationale"] = json!("Synthetic rationale: not in scope.");
        excluded["expectedRevision"] = json!(1);
        let (status, revised) = call(
            &self.app,
            &format!("/api/controls/{control}/revisions"),
            Some(&self.operator),
            Some(excluded),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{request}: {revised}");
    }

    async fn stale_evidence(&self, control: i64, revision: i32, request: &str) {
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id,control_id,control_revision,title,document_reference,document_digest,
                 evidence_on,valid_until,submitted_by_member_id,request_id)
             VALUES ($1,$2,$3,'Synthetic stale record','synthetic-stale',$4,
                     (statement_timestamp() AT TIME ZONE 'UTC')::date - 30,
                     (statement_timestamp() AT TIME ZONE 'UTC')::date - 1,'operator',$5)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(revision)
        .bind(format!("sha256:{}", "d".repeat(64)))
        .bind(request)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn adopt_starter(&self, request: &str, entry_id: &str, packs: &[(&str, &str)]) -> i64 {
        let shipped = library::require_valid().unwrap();
        let entry = shipped.entry(entry_id).unwrap();
        let mut body = self.actor("operator", request);
        body["libraryVersion"] = json!(shipped.version);
        body["packs"] = json!(
            packs
                .iter()
                .map(|(framework, edition)| json!({"framework": framework, "edition": edition}))
                .collect::<Vec<_>>()
        );
        body["entryIds"] = json!([entry.id]);
        body["ownerMemberId"] = json!("operator");
        let (status, adopted) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{request}: {adopted}");
        adopted["adoption"]["created"][0]["controlId"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pack_list_computes_readiness_for_all_active_packs_in_one_batched_pass() {
    const ISO: (&str, &str) = ("iso-iec-27001", "2022");
    const EU_AI_ACT: (&str, &str) = ("eu-ai-act", "2024-1689-2026-07-27");
    const EU_NIS2: (&str, &str) = ("eu-nis2", "2022-2555-2024-2690");

    ensure_multi_dispatch();
    let f = fixture().await;
    let today = f.today().await;

    // Warm up the pool, then verify a workspace with 0 active packs executes 0 readiness queries.
    let (warm_status, _) = call(&f.app, PACKS, Some(&f.operator), None).await;
    assert_eq!(warm_status, StatusCode::OK);
    let (status_0, list_0, queries_0) = call_counting_sql(&f.app, PACKS, &f.operator).await;
    assert_eq!(status_0, StatusCode::OK, "{list_0}");
    assert!(
        !queries_0.is_empty(),
        "SqlQueryCounter must capture executed SQL statements"
    );
    assert_eq!(
        queries_matching(&queries_0, "FROM program_controls").len(),
        0,
        "0 active packs must not query program_controls: {queries_0:#?}"
    );
    assert_eq!(
        queries_matching(&queries_0, "FROM control_evidence_items").len(),
        0,
        "0 active packs must not query control_evidence_items: {queries_0:#?}"
    );
    assert_eq!(
        queries_matching(&queries_0, "FROM control_adoption_entries").len(),
        0,
        "0 active packs must not query control_adoption_entries: {queries_0:#?}"
    );
    assert_eq!(
        queries_matching(&queries_0, "FROM program_policy_control_links").len(),
        0,
        "0 active packs must not query program_policy_control_links: {queries_0:#?}"
    );
    assert!(
        list_0["packs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|pack| pack.get("readiness").is_none())
    );

    // Activate 1 shipped pack (SOC 2) with an applicable mapped control that exercises every
    // readiness query branch: manual evidence, pinned check, linked policy, and required document.
    f.activate_shipped(SOC2.0, SOC2.1, "activate-soc2").await;
    let soc2_path = format!("{PACKS}/shipped/{}/{}", SOC2.0, SOC2.1);
    let shared_control = f
        .create_control("create-shared", "Shared foundational control")
        .await;
    f.map_control(&soc2_path, "map-soc2-cc1-1", "CC1.1", shared_control)
        .await;
    f.evidence(shared_control, 1).await;
    f.pin(
        shared_control,
        1,
        "batch-check-1",
        "Branch protection enabled",
        "passed",
        1,
    )
    .await;
    let shared_policy = f.policy("policy-shared", "Shared security policy").await;
    f.approve(&shared_policy, "approve-shared").await;
    f.link(&shared_policy, "link-shared", shared_control).await;
    let required_item = f
        .item(
            shared_control,
            "item-shared",
            "Signed control record",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    let document = f.upload("batch-evidence").await;
    f.collect(
        shared_control,
        &required_item,
        "collect-shared",
        &document,
        today,
    )
    .await;

    // Warm up readiness statements on the pool, then measure 1 active pack.
    let (warm_status, _) = call(&f.app, PACKS, Some(&f.operator), None).await;
    assert_eq!(warm_status, StatusCode::OK);
    let (status_1, list_1, queries_1) = call_counting_sql(&f.app, PACKS, &f.operator).await;
    assert_eq!(status_1, StatusCode::OK, "{list_1}");
    assert!(
        !queries_1.is_empty(),
        "SqlQueryCounter must capture executed SQL statements for 1 active pack"
    );

    // Activate 4 more packs (3 shipped + 1 custom) sharing controls across packs plus pack-specific
    // controls, policies, and documents (5 active packs total).
    f.activate_shipped(ISO.0, ISO.1, "activate-iso").await;
    f.activate_shipped(EU_AI_ACT.0, EU_AI_ACT.1, "activate-ai")
        .await;
    f.activate_shipped(EU_NIS2.0, EU_NIS2.1, "activate-nis2")
        .await;
    f.import_pack(3).await;

    let iso_path = format!("{PACKS}/shipped/{}/{}", ISO.0, ISO.1);
    let ai_path = format!("{PACKS}/shipped/{}/{}", EU_AI_ACT.0, EU_AI_ACT.1);
    let nis2_path = format!("{PACKS}/shipped/{}/{}", EU_NIS2.0, EU_NIS2.1);

    let iso_control = f.create_control("create-iso", "ISO access control").await;
    let ai_control = f.create_control("create-ai", "AI monitoring control").await;
    let nis2_control = f.create_control("create-nis2", "NIS2 DNS control").await;
    let custom_control = f
        .create_control("create-custom", "Custom operations control")
        .await;
    for control in [iso_control, ai_control, nis2_control, custom_control] {
        f.evidence(control, 1).await;
    }
    f.map_control(&iso_path, "map-iso-shared", "A.5.1", shared_control)
        .await;
    f.map_control(&iso_path, "map-iso-own", "A.5.15", iso_control)
        .await;
    f.map_control(&ai_path, "map-ai-shared", "ART-4(1)", shared_control)
        .await;
    f.map_control(&ai_path, "map-ai-own", "ART-72(3)", ai_control)
        .await;
    f.map_control(&nis2_path, "map-nis2-shared", "ART-20(1)", shared_control)
        .await;
    f.map_control(&nis2_path, "map-nis2-own", "CIR-ART-5", nis2_control)
        .await;
    f.map_control(PACK, "map-custom-shared", "R1", shared_control)
        .await;
    f.map_control(PACK, "map-custom-own", "R2", custom_control)
        .await;

    // Warm up then measure 5 active packs.
    let (warm_status, _) = call(&f.app, PACKS, Some(&f.operator), None).await;
    assert_eq!(warm_status, StatusCode::OK);
    let (status_5, list_5, queries_5) = call_counting_sql(&f.app, PACKS, &f.operator).await;
    assert_eq!(status_5, StatusCode::OK, "{list_5}");
    assert!(
        !queries_5.is_empty(),
        "SqlQueryCounter must capture executed SQL statements for 5 active packs"
    );

    assert_eq!(
        queries_5.len(),
        queries_1.len(),
        "pack list query count must stay O(1) across 1 vs 5 active packs.\n1 pack ({}):\n{queries_1:#?}\n5 packs ({}):\n{queries_5:#?}",
        queries_1.len(),
        queries_5.len()
    );
    assert_eq!(
        queries_matching(&queries_5, "FROM program_controls").len(),
        1,
        "expected exactly 1 batched program_controls query across 5 active packs: {queries_5:#?}"
    );
    assert_eq!(
        queries_matching(&queries_5, "FROM control_evidence_items").len(),
        2,
        "expected exactly 2 batched control_evidence_items queries (required items + active counts): {queries_5:#?}"
    );
    assert_eq!(
        queries_matching(&queries_5, "FROM control_adoption_entries").len(),
        1,
        "expected exactly 1 batched control_adoption_entries query across 5 active packs: {queries_5:#?}"
    );
    assert_eq!(
        queries_matching(&queries_5, "FROM program_policy_control_links").len(),
        1,
        "expected exactly 1 batched program_policy_control_links query across 5 active packs: {queries_5:#?}"
    );

    let packs_5 = list_5["packs"].as_array().unwrap();
    let active_count = packs_5.iter().filter(|pack| pack["active"] == true).count();
    assert_eq!(active_count, 5);
    assert!(
        packs_5
            .iter()
            .filter(|pack| pack["active"] == true)
            .all(|pack| pack.get("readiness").is_some())
    );
    assert!(
        packs_5
            .iter()
            .filter(|pack| pack["active"] == false)
            .all(|pack| pack.get("readiness").is_none())
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn requirement_page_shares_one_read_between_gap_view_and_readiness() {
    const EU_AI_ACT: (&str, &str) = ("eu-ai-act", "2024-1689-2026-07-27");

    ensure_multi_dispatch();
    let f = fixture().await;
    let today = f.today().await;
    f.activate_shipped(EU_AI_ACT.0, EU_AI_ACT.1, "activate-ai")
        .await;
    let pack_path = format!("{PACKS}/shipped/{}/{}", EU_AI_ACT.0, EU_AI_ACT.1);
    let requirements_path = format!("{pack_path}/requirements");

    // Seed 2 mapped controls: 1 applicable control exercising manual evidence, pinned check,
    // linked policy, and required document; and 1 excluded control with its own linked policy.
    let applicable = f
        .create_control("create-applicable", "Applicable AI control")
        .await;
    f.map_control(&pack_path, "map-art-4-1", "ART-4(1)", applicable)
        .await;
    f.evidence(applicable, 1).await;
    f.pin(
        applicable,
        1,
        "ai-check-pass",
        "AI governance check",
        "passed",
        1,
    )
    .await;
    let applicable_policy = f.policy("policy-applicable", "AI literacy policy").await;
    f.approve(&applicable_policy, "approve-applicable").await;
    f.link(&applicable_policy, "link-applicable", applicable)
        .await;
    let required_doc = f
        .item(
            applicable,
            "item-applicable",
            "Training register",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    let document = f.upload("ai-training-register").await;
    f.collect(
        applicable,
        &required_doc,
        "collect-applicable",
        &document,
        today,
    )
    .await;

    let excluded = f
        .create_control("create-excluded", "Excluded AI control")
        .await;
    f.map_control(&pack_path, "map-art-72-3", "ART-72(3)", excluded)
        .await;
    let excluded_policy = f
        .policy("policy-excluded", "Excluded control draft policy")
        .await;
    f.link(&excluded_policy, "link-excluded", excluded).await;
    f.exclude_control(excluded, "exclude-control", "Excluded AI control")
        .await;

    // Warm up then measure with 2 mapped controls.
    let (warm_status, _) = call(&f.app, &requirements_path, Some(&f.operator), None).await;
    assert_eq!(warm_status, StatusCode::OK);
    let (status_2, view_2, queries_2) =
        call_counting_sql(&f.app, &requirements_path, &f.operator).await;
    assert_eq!(status_2, StatusCode::OK, "{view_2}");

    // Add 6 more mapped controls (8 total), including one that shares the applicable policy on
    // ART-4(1) to verify per-requirement policy deduplication as well.
    let extra_targets = [
        ("extra-1", "Extra AI control 1", "ART-4a(1)"),
        ("extra-2", "Extra AI control 2", "ART-4a(2)"),
        ("extra-3", "Extra AI control 3", "ART-5(1)(a)"),
        ("extra-4", "Extra AI control 4", "ART-6(2)"),
        ("extra-5", "Extra AI control 5", "ART-9(1)"),
        ("extra-6", "Extra AI control 6", "ART-10(1)"),
    ];
    for (idx, (slug, title, req_id)) in extra_targets.iter().enumerate() {
        let control = f.create_control(&format!("create-{slug}"), title).await;
        f.evidence(control, 1).await;
        f.map_control(&pack_path, &format!("map-{slug}"), req_id, control)
            .await;
        if idx == 0 {
            f.map_control(&pack_path, "map-extra-1-shared", "ART-4(1)", control)
                .await;
            f.link(&applicable_policy, "link-extra-1-shared", control)
                .await;
        }
    }

    // Warm up then measure with 8 mapped controls.
    let (warm_status, _) = call(&f.app, &requirements_path, Some(&f.operator), None).await;
    assert_eq!(warm_status, StatusCode::OK);
    let (status_8, view_8, queries_8) =
        call_counting_sql(&f.app, &requirements_path, &f.operator).await;
    assert_eq!(status_8, StatusCode::OK, "{view_8}");

    // 1–5: Assert all query-count invariants FIRST before checking response parity.
    assert!(
        !queries_2.is_empty(),
        "SqlQueryCounter must capture queries for 2 mapped controls"
    );
    assert!(
        !queries_8.is_empty(),
        "SqlQueryCounter must capture queries for 8 mapped controls"
    );
    for (label, queries) in [("2 controls", &queries_2), ("8 controls", &queries_8)] {
        assert_eq!(
            queries_matching(queries, "FROM framework_pack_requirements").len(),
            1,
            "{label}: framework_pack_requirements must be read once and shared with readiness: {queries:#?}"
        );
        assert_eq!(
            queries_matching(queries, "FROM framework_requirement_mappings").len(),
            1,
            "{label}: framework_requirement_mappings must be read once and shared with readiness: {queries:#?}"
        );
        assert_eq!(
            queries_matching(queries, "FROM program_policy_control_links").len(),
            1,
            "{label}: program_policy_control_links must be read once and shared with readiness: {queries:#?}"
        );
        assert_eq!(
            queries_matching(queries, "FROM framework_packs").len(),
            1,
            "{label}: framework_packs must be read once (no duplicate active_pack + bare_summary): {queries:#?}"
        );
    }
    assert_eq!(
        queries_8.len(),
        queries_2.len(),
        "requirement page query count must stay O(1) across 2 vs 8 mapped controls.\n2 controls ({}):\n{queries_2:#?}\n8 controls ({}):\n{queries_8:#?}",
        queries_2.len(),
        queries_8.len()
    );

    // 6: Assert response payload parity, including counts, owner/evidence hydration, readiness,
    // per-requirement policy deduplication, and linked policies on excluded mapped controls.
    let (readiness_status, readiness_view) = call(
        &f.app,
        &format!("{pack_path}/readiness"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(readiness_status, StatusCode::OK, "{readiness_view}");

    let mapped_count = view_8["counts"]["mapped"].as_i64().unwrap();
    let no_control_count = view_8["counts"]["noControl"].as_i64().unwrap();
    assert_eq!(mapped_count, 8);
    assert_eq!(
        view_8["pack"]["requirementCount"],
        json!(mapped_count + no_control_count)
    );
    assert_eq!(
        view_8["pack"]["requirementCount"],
        readiness_view["pack"]["requirementCount"]
    );
    assert_eq!(view_8["pack"]["mappedRequirementCount"], json!(8));
    assert_eq!(
        view_8["pack"]["readiness"],
        readiness_view["readiness"]["figure"]
    );

    let art_4_1 = requirement(&view_8, "ART-4(1)");
    assert_eq!(art_4_1["readiness"], "met");
    assert_eq!(art_4_1["controls"][0]["owner"]["id"], "operator");
    assert_eq!(
        art_4_1["controls"][0]["evidence"]["freshness"]["state"],
        "current"
    );
    assert_eq!(
        art_4_1["controls"][0]["evidence"]["checks"],
        json!({"passed":1,"failed":0,"insufficientEvidence":0,"notReported":0})
    );
    assert_eq!(
        art_4_1["controls"][0]["evidence"]["documentsNotCollected"],
        0
    );
    let art_4_1_policies = art_4_1["policies"].as_array().unwrap();
    assert_eq!(
        art_4_1_policies.len(),
        1,
        "shared policy across two controls on ART-4(1) must appear once: {art_4_1}"
    );
    assert_eq!(art_4_1_policies[0]["policyId"], applicable_policy.as_str());

    let art_72_3 = requirement(&view_8, "ART-72(3)");
    assert_eq!(art_72_3["readiness"], "not_applicable");
    let art_72_3_policies = art_72_3["policies"].as_array().unwrap();
    assert_eq!(
        art_72_3_policies.len(),
        1,
        "excluded mapped control must still surface its linked policy on the requirement page: {art_72_3}"
    );
    assert_eq!(art_72_3_policies[0]["policyId"], excluded_policy.as_str());
    assert_eq!(art_72_3_policies[0]["state"], "draft");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn batched_and_shared_readiness_match_single_pack_figures_across_seeded_packs() {
    const ISO: (&str, &str) = ("iso-iec-27001", "2022");
    const EU_AI_ACT: (&str, &str) = ("eu-ai-act", "2024-1689-2026-07-27");
    const EU_NIS2: (&str, &str) = ("eu-nis2", "2022-2555-2024-2690");

    ensure_multi_dispatch();
    let f = fixture().await;
    let today = f.today().await;

    // Activate 4 shipped packs + 1 custom pack (5 active packs total).
    f.activate_shipped(SOC2.0, SOC2.1, "activate-soc2").await;
    f.activate_shipped(ISO.0, ISO.1, "activate-iso").await;
    f.activate_shipped(EU_AI_ACT.0, EU_AI_ACT.1, "activate-ai")
        .await;
    f.activate_shipped(EU_NIS2.0, EU_NIS2.1, "activate-nis2")
        .await;
    f.import_pack(6).await;

    let soc2_path = format!("{PACKS}/shipped/{}/{}", SOC2.0, SOC2.1);
    let iso_path = format!("{PACKS}/shipped/{}/{}", ISO.0, ISO.1);
    let ai_path = format!("{PACKS}/shipped/{}/{}", EU_AI_ACT.0, EU_AI_ACT.1);
    let nis2_path = format!("{PACKS}/shipped/{}/{}", EU_NIS2.0, EU_NIS2.1);

    let document = f.upload("parity-evidence").await;

    // 1. Overlapping current control: manual evidence, passing check, collected required doc,
    //    and in-force non-carrier linked policy.
    let ctrl_current = f.create_control("parity-current", "Current control").await;
    f.evidence(ctrl_current, 1).await;
    f.pin(
        ctrl_current,
        1,
        "parity-check-pass",
        "MFA enforced",
        "passed",
        1,
    )
    .await;
    let current_item = f
        .item(
            ctrl_current,
            "parity-item-current",
            "Signed approval",
            "required",
            "when_it_happens",
            None,
        )
        .await;
    f.collect(
        ctrl_current,
        &current_item,
        "parity-collect-current",
        &document,
        today,
    )
    .await;
    let non_carrier_in_force = f
        .policy("parity-policy-in-force", "Operational security policy")
        .await;
    f.approve(&non_carrier_in_force, "parity-approve-in-force")
        .await;
    f.link(&non_carrier_in_force, "parity-link-in-force", ctrl_current)
        .await;

    // 2. Overlapping due-soon control: current manual evidence + monthly required doc due in 5 days.
    let ctrl_due_soon = f
        .create_control("parity-due-soon", "Due soon control")
        .await;
    f.evidence(ctrl_due_soon, 1).await;
    let due_soon_item = f
        .item(
            ctrl_due_soon,
            "parity-item-due-soon",
            "Monthly review",
            "required",
            "periodic",
            Some("monthly"),
        )
        .await;
    let due_soon_evidence_on = today
        .checked_add_days(Days::new(5))
        .unwrap()
        .checked_sub_months(Months::new(1))
        .unwrap();
    f.collect(
        ctrl_due_soon,
        &due_soon_item,
        "parity-collect-due-soon",
        &document,
        due_soon_evidence_on,
    )
    .await;

    // 3. Overlapping stale control: expired manual evidence.
    let ctrl_stale = f.create_control("parity-stale", "Stale control").await;
    f.stale_evidence(ctrl_stale, 1, "parity-stale-evidence")
        .await;

    // 4. Overlapping never-provided control with both a missing and a stale required document.
    let ctrl_never = f
        .create_control("parity-never", "Never provided control")
        .await;
    f.item(
        ctrl_never,
        "parity-item-missing",
        "Missing access export",
        "required",
        "when_it_happens",
        None,
    )
    .await;
    let stale_doc_item = f
        .item(
            ctrl_never,
            "parity-item-stale",
            "Stale monthly review",
            "required",
            "periodic",
            Some("monthly"),
        )
        .await;
    let stale_evidence_on = today.checked_sub_months(Months::new(3)).unwrap();
    f.collect(
        ctrl_never,
        &stale_doc_item,
        "parity-collect-stale",
        &document,
        stale_evidence_on,
    )
    .await;

    // 5. Overlapping control with failing pinned check + draft non-carrier linked policy.
    let ctrl_failed = f
        .create_control("parity-failed", "Failed check control")
        .await;
    f.evidence(ctrl_failed, 1).await;
    f.pin(
        ctrl_failed,
        1,
        "parity-check-fail",
        "Encryption at rest",
        "failed",
        1,
    )
    .await;
    let non_carrier_draft = f
        .policy("parity-policy-draft", "Draft change procedure")
        .await;
    f.link(&non_carrier_draft, "parity-link-draft", ctrl_failed)
        .await;

    // 6. Overlapping excluded control (not_applicable) with a linked draft policy.
    let ctrl_excluded = f
        .create_control("parity-excluded", "Excluded control")
        .await;
    f.link(&non_carrier_draft, "parity-link-excluded", ctrl_excluded)
        .await;
    f.exclude_control(ctrl_excluded, "parity-exclude-ctrl", "Excluded control")
        .await;

    // Map overlapping controls across all 5 active packs.
    for (pack_path, req_id, control, tag) in [
        (&soc2_path, "CC1.1", ctrl_current, "soc2-cur"),
        (&soc2_path, "CC1.2", ctrl_due_soon, "soc2-soon"),
        (&soc2_path, "CC6.1", ctrl_never, "soc2-never"),
        (&soc2_path, "CC1.3", ctrl_excluded, "soc2-excl"),
        (&iso_path, "A.5.1", ctrl_current, "iso-cur"),
        (&iso_path, "A.5.9", ctrl_stale, "iso-stale"),
        (&iso_path, "A.5.15", ctrl_excluded, "iso-excl"),
        (&ai_path, "ART-4(1)", ctrl_current, "ai-cur"),
        (&ai_path, "ART-72(3)", ctrl_due_soon, "ai-soon"),
        (&ai_path, "ART-4a(1)", ctrl_failed, "ai-fail"),
        (&ai_path, "ART-4a(2)", ctrl_excluded, "ai-excl"),
        (&nis2_path, "ART-20(1)", ctrl_current, "nis2-cur"),
        (&nis2_path, "CIR-ART-5", ctrl_stale, "nis2-stale"),
        (&nis2_path, "CIR-ART-10", ctrl_excluded, "nis2-excl"),
    ] {
        f.map_control(pack_path, &format!("map-{tag}"), req_id, control)
            .await;
    }
    for (req_id, control, tag) in [
        ("R1", ctrl_current, "custom-r1"),
        ("R2", ctrl_due_soon, "custom-r2"),
        ("R3", ctrl_stale, "custom-r3"),
        ("R4", ctrl_never, "custom-r4"),
        ("R5", ctrl_failed, "custom-r5"),
        ("R6", ctrl_excluded, "custom-r6"),
    ] {
        f.map_control(PACK, &format!("map-{tag}"), req_id, control)
            .await;
    }

    // Adopt required-policy carriers in multiple states:
    // - security-policy: adopted across SOC 2, ISO 27001, EU NIS2 with an in-force linked policy.
    let sec_carrier = f
        .adopt_starter("adopt-sec", "security-policy", &[SOC2, ISO, EU_NIS2])
        .await;
    f.evidence(sec_carrier, 1).await;
    let sec_policy = f
        .policy("carrier-sec-policy", "Information security policy")
        .await;
    f.approve(&sec_policy, "approve-carrier-sec").await;
    f.link(&sec_policy, "link-carrier-sec", sec_carrier).await;

    // - risk-management-policy: adopted across all 4 shipped packs with a draft policy
    //   (not_in_force).
    let risk_carrier = f
        .adopt_starter(
            "adopt-risk",
            "risk-management-policy",
            &[SOC2, ISO, EU_AI_ACT, EU_NIS2],
        )
        .await;
    f.evidence(risk_carrier, 1).await;
    let risk_policy = f
        .policy("carrier-risk-policy", "Risk management policy draft")
        .await;
    f.link(&risk_policy, "link-carrier-risk", risk_carrier)
        .await;

    // - acceptable-use: adopted on ISO 27001 (RequiredWhenApplicable) and excluded.
    let aup_carrier = f.adopt_starter("adopt-aup", "acceptable-use", &[ISO]).await;
    f.exclude_control(aup_carrier, "exclude-aup", "Acceptable use of assets")
        .await;
    // Remaining required-policy carriers stay unadopted (control_not_adopted).

    // Read all 4 surfaces using the exact same due-soon window and assert exact figure +
    // per-requirement readiness equality across all 5 active packs.
    let window = Some(DueSoonWindow::of(WINDOW_DAYS));
    let member = access::Member::new(
        &f.workspace,
        "operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let (list_status, list_view) = call(&f.windowed, PACKS, Some(&f.operator), None).await;
    assert_eq!(list_status, StatusCode::OK, "{list_view}");
    let listed_packs = list_view["packs"].as_array().unwrap();
    assert!(
        listed_packs
            .iter()
            .filter(|pack| pack["active"] == false)
            .all(|pack| pack.get("readiness").is_none())
    );

    let active_packs = [
        (Origin::Shipped, "shipped", SOC2.0, SOC2.1),
        (Origin::Shipped, "shipped", ISO.0, ISO.1),
        (Origin::Shipped, "shipped", EU_AI_ACT.0, EU_AI_ACT.1),
        (Origin::Shipped, "shipped", EU_NIS2.0, EU_NIS2.1),
        (Origin::Custom, "custom", "readiness-ops", "2026"),
    ];

    let mut connection = f.pool.acquire().await.unwrap();
    for (origin, origin_slug, framework, edition) in active_packs {
        let listed = listed_packs
            .iter()
            .find(|pack| {
                pack["origin"] == origin_slug
                    && pack["framework"] == framework
                    && pack["edition"] == edition
            })
            .unwrap_or_else(|| panic!("active pack {origin_slug}/{framework}/{edition} missing"));
        let list_figure = &listed["readiness"];

        let (gaps_status, gaps_view) = call(
            &f.windowed,
            &format!("{PACKS}/{origin_slug}/{framework}/{edition}/requirements"),
            Some(&f.operator),
            None,
        )
        .await;
        assert_eq!(
            gaps_status,
            StatusCode::OK,
            "{framework}/{edition} requirements: {gaps_view}"
        );
        let gaps_figure = &gaps_view["pack"]["readiness"];

        let (readiness_status, readiness_view) = call(
            &f.windowed,
            &format!("{PACKS}/{origin_slug}/{framework}/{edition}/readiness"),
            Some(&f.operator),
            None,
        )
        .await;
        assert_eq!(
            readiness_status,
            StatusCode::OK,
            "{framework}/{edition} readiness: {readiness_view}"
        );
        let readiness_figure = &readiness_view["readiness"]["figure"];
        let readiness_pack_figure = &readiness_view["pack"]["readiness"];

        let direct = ok(of_pack(
            &mut connection,
            &member,
            origin,
            framework,
            edition,
            window,
            None,
        )
        .await)
        .unwrap_or_else(|| panic!("of_pack returned None for {framework}/{edition}"));
        let direct_figure = serde_json::to_value(direct.figure()).unwrap();

        let computed = ok(compute_for_pack(
            &mut connection,
            &member,
            origin,
            framework,
            edition,
            window,
            None,
        )
        .await)
        .unwrap_or_else(|| panic!("compute_for_pack returned None for {framework}/{edition}"));
        let computed_figure = serde_json::to_value(computed.report.figure()).unwrap();

        for field in [
            "met",
            "applicable",
            "percent",
            "dueSoon",
            "notMet",
            "notApplicable",
        ] {
            assert_eq!(
                list_figure[field], direct_figure[field],
                "{framework}/{edition} /api/framework-packs vs of_pack field `{field}`"
            );
            assert_eq!(
                gaps_figure[field], direct_figure[field],
                "{framework}/{edition} /requirements vs of_pack field `{field}`"
            );
            assert_eq!(
                readiness_figure[field], direct_figure[field],
                "{framework}/{edition} /readiness figure vs of_pack field `{field}`"
            );
            assert_eq!(
                readiness_pack_figure[field], direct_figure[field],
                "{framework}/{edition} /readiness pack.readiness vs of_pack field `{field}`"
            );
            assert_eq!(
                computed_figure[field], direct_figure[field],
                "{framework}/{edition} compute_for_pack vs of_pack field `{field}`"
            );
        }

        // Verify per-requirement readiness parity between /requirements and compute_for_pack.
        let mut non_section_count = 0usize;
        for req in gaps_view["requirements"].as_array().unwrap() {
            let identifier = req["identifier"].as_str().unwrap();
            if req["state"] == "section" {
                assert!(
                    req.get("readiness").is_none(),
                    "{framework}/{edition} section {identifier} must omit readiness"
                );
                assert!(
                    !computed.requirements_by_identifier.contains_key(identifier),
                    "{framework}/{edition} section {identifier} must not be in computed readiness map"
                );
            } else {
                non_section_count += 1;
                let expected = computed
                    .requirements_by_identifier
                    .get(identifier)
                    .unwrap_or_else(|| {
                        panic!("{framework}/{edition} missing {identifier} in compute_for_pack")
                    });
                assert_eq!(
                    req["readiness"],
                    serde_json::to_value(expected).unwrap(),
                    "{framework}/{edition} requirement {identifier} readiness mismatch"
                );
            }
        }
        assert_eq!(
            non_section_count,
            computed.requirements_by_identifier.len(),
            "{framework}/{edition} non-section requirement count mismatch"
        );
    }

    // Confirm the custom pack exercised every non-trivial figure state (met, dueSoon, notMet,
    // notApplicable) so parity is verified on real, varied judgements rather than empty counts.
    let custom_listed = listed_packs
        .iter()
        .find(|pack| pack["origin"] == "custom" && pack["framework"] == "readiness-ops")
        .unwrap();
    assert_eq!(
        custom_listed["readiness"],
        json!({"met":2,"applicable":5,"percent":40,"dueSoon":1,"notMet":3,"notApplicable":1})
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_covered_required_items_satisfy_framework_readiness_with_as_of_cutoff_and_revision_scope()
 {
    let f = fixture().await;
    let today = f.today().await;
    f.import_pack(3).await;

    // R1: control with a rule-matched automated required item + an explicitly linked required item.
    // R2: control with a required automated item covered only by a not_applicable check.
    // R3: control whose covering checks are linked AFTER a closed audit period's last day (as_of).
    let ctrl_covered = f.control("Check-covered control", "R1").await;
    let ctrl_na = f.control("Not-applicable check control", "R2").await;
    let ctrl_later = f.control("Linked-after-as-of control", "R3").await;

    let add_auto_item =
        |control: i64, req: &'static str, name: &'static str, rule: Option<&'static str>| {
            let app = f.app.clone();
            let ws = f.workspace.clone();
            let op = f.operator.clone();
            async move {
                let (status, added) = call(
                    &app,
                    &format!("/api/controls/{control}/evidence-items"),
                    Some(&op),
                    Some(json!({
                        "workspaceId": ws, "memberId": "operator", "requestId": req,
                        "name": name, "description": "Automated check item.",
                        "type": "automated", "cadence": "continuous", "interval": null,
                        "providingRole": "Engineering", "need": "required",
                        "requiredWhen": null, "rule": rule,
                    })),
                )
                .await;
                assert_eq!(status, StatusCode::CREATED, "{added}");
                added["item"].clone()
            }
        };

    let _rule_item = add_auto_item(
        ctrl_covered,
        "item-r1-rule",
        "Change approval check",
        Some("github.change-approval@1"),
    )
    .await;
    let explicit_item = add_auto_item(
        ctrl_covered,
        "item-r1-explicit",
        "Branch protection settings",
        None,
    )
    .await;
    let _na_item = add_auto_item(
        ctrl_na,
        "item-r2-na",
        "Change approval NA check",
        Some("github.change-approval@1"),
    )
    .await;
    let later_explicit_item = add_auto_item(
        ctrl_later,
        "item-r3-explicit",
        "Later branch protection",
        None,
    )
    .await;
    let _later_rule_item = add_auto_item(
        ctrl_later,
        "item-r3-rule",
        "Later change approval",
        Some("github.change-approval@1"),
    )
    .await;

    // Give R3 control-level manual evidence before the closed period so its control freshness is
    // Current at as_of = last_day; R3's standing in the closed period then depends strictly on
    // whether its two required automated items have covering checks recorded before the cut-off.
    f.evidence(ctrl_later, 1).await;

    // Backdate controls, mappings, manual evidence, and items to 20 days ago so they exist before the closed period.
    for (table, column) in [
        ("program_controls", "created_at"),
        ("program_control_revisions", "revised_at"),
        ("framework_requirement_mappings", "mapped_at"),
        ("control_manual_evidence", "recorded_at"),
        ("control_evidence_items", "created_at"),
        ("control_evidence_item_revisions", "revised_at"),
    ] {
        f.backdate(table, column, 20, "TRUE").await;
    }

    // Seed checks (passing rule-matched, passing explicit, not_applicable, later rule-matched, later explicit).
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'rdy-rule-pass','Approval pass','Synthetic','org/app',statement_timestamp() - interval '15 days','passed','github.change-approval@1'),
                ($1,'rdy-exp-pass','Branch pass','Synthetic','org/app',statement_timestamp() - interval '15 days','passed','github.branch-protection@1'),
                ($1,'rdy-na','Approval NA','Synthetic','org/app',statement_timestamp() - interval '15 days','not_applicable','github.change-approval@1'),
                ($1,'rdy-later-rule','Later approval','Synthetic','org/app',statement_timestamp(),'passed','github.change-approval@1'),
                ($1,'rdy-later-exp','Later branch','Synthetic','org/app',statement_timestamp(),'passed','github.branch-protection@1')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let digest_of = |check_id: &'static str| {
        let app = f.app.clone();
        let op = f.operator.clone();
        async move {
            let (status, review) = call(
                &app,
                &format!("/api/checks/{check_id}/review"),
                Some(&op),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{review}");
            review["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let rule_pass_digest = digest_of("rdy-rule-pass").await;
    let exp_pass_digest = digest_of("rdy-exp-pass").await;
    let na_digest = digest_of("rdy-na").await;
    let later_rule_digest = digest_of("rdy-later-rule").await;
    let later_exp_digest = digest_of("rdy-later-exp").await;

    // Link R1 checks and R2 not_applicable check, then backdate those links to 15 days ago.
    let (status, _) = call(
        &f.app,
        &format!("/api/controls/{ctrl_covered}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "rdy-rule-pass", "evidenceRevisionDigest": rule_pass_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let explicit_item_id = explicit_item["id"].as_str().unwrap();
    let (status, _) = call(
        &f.app,
        &format!("/api/controls/{ctrl_covered}/evidence-items/{explicit_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-r1-exp",
            "checkId": "rdy-exp-pass", "evidenceRevisionDigest": exp_pass_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &f.app,
        &format!("/api/controls/{ctrl_na}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "rdy-na", "evidenceRevisionDigest": na_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    f.backdate("control_evidence_links", "linked_at", 15, "TRUE")
        .await;
    f.backdate("control_evidence_item_checks", "linked_at", 15, "TRUE")
        .await;

    // Closed audit period ending 10 days ago: R1 is met, R2 (not_applicable) and R3 (no checks yet) are not met.
    let last_day = today - Days::new(10);
    let closed = f
        .engagement(
            "closed-check-cov",
            today - Days::new(100),
            last_day + Days::new(1),
            true,
        )
        .await;

    // After the closed period (today): link rule-matched and explicitly linked passing checks to R3.
    let (status, _) = call(
        &f.app,
        &format!("/api/controls/{ctrl_later}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "rdy-later-rule", "evidenceRevisionDigest": later_rule_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let later_explicit_id = later_explicit_item["id"].as_str().unwrap();
    let (status, _) = call(
        &f.app,
        &format!("/api/controls/{ctrl_later}/evidence-items/{later_explicit_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-r3-exp",
            "checkId": "rdy-later-exp", "evidenceRevisionDigest": later_exp_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 1. Live readiness: R1 and R3 are met; only R2 (not_applicable) is unmet.
    let live = f.read(&f.app).await;
    let live_unmet: Vec<&str> = live["readiness"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(live_unmet, ["R2"], "{live}");
    assert_eq!(live["readiness"]["figure"]["met"], 2, "{live}");

    // 2. Closed period (as_of = last_day): R1 is met; R2 and R3 are unmet because R3's checks
    //    were linked after the cut-off (even though R3's control-level freshness is Current from
    //    its backdated manual evidence, both of R3's required items are still uncollected).
    let (status, then) = f.read_period(&closed).await;
    assert_eq!(status, StatusCode::OK, "{then}");
    let then_unmet: Vec<&str> = then["readiness"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(then_unmet, ["R2", "R3"], "{then}");
    assert_eq!(then["readiness"]["figure"]["met"], 1, "{then}");
    let ctrl_later_id = ctrl_later.to_string();
    let r3_then_missing = then["readiness"]["controls"]["missing"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["controlId"] == ctrl_later_id.as_str())
        .unwrap();
    assert_eq!(
        r3_then_missing["documentsNotCollected"], 2,
        "{r3_then_missing}"
    );

    // 3. Revise R1 to revision 2 (without re-linking checks) -> R1's revision-1 explicit and
    //    rule-matched checks no longer cover revision 2, so live readiness flips R1 back to unmet
    //    (and its documentsNotCollected reports both required items missing).
    f.revise_at(
        ctrl_covered,
        2,
        Utc::now(),
        json!({"objective": "Revised control objective."}),
    )
    .await;
    f.evidence(ctrl_covered, 2).await;
    let after_rev2 = f.read(&f.app).await;
    let after_rev2_unmet: Vec<&str> = after_rev2["readiness"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(after_rev2_unmet, ["R1", "R2"], "{after_rev2}");
    let ctrl_covered_id = ctrl_covered.to_string();
    let r1_missing = after_rev2["readiness"]["controls"]["missing"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["controlId"] == ctrl_covered_id.as_str())
        .unwrap();
    assert_eq!(r1_missing["documentsNotCollected"], 2, "{r1_missing}");

    // Revising R1 after the closed period leaves R1 met in the closed period (its revision as of
    // last_day is still 1, so its revision-1 checks continue to cover its required items then).
    let (status, then_after_rev2) = f.read_period(&closed).await;
    assert_eq!(status, StatusCode::OK, "{then_after_rev2}");
    let then_after_rev2_unmet: Vec<&str> = then_after_rev2["readiness"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(then_after_rev2_unmet, ["R2", "R3"], "{then_after_rev2}");
    assert_eq!(
        then_after_rev2["readiness"]["figure"]["met"], 1,
        "{then_after_rev2}"
    );

    // 4. Tombstone R3's explicitly linked check -> R3 drops out of live readiness too.
    sqlx::query(
        "UPDATE checks SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = 'rdy-later-exp'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let after_tomb = f.read(&f.app).await;
    let after_tomb_unmet: Vec<&str> = after_tomb["readiness"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["identifier"].as_str().unwrap())
        .collect();
    assert_eq!(after_tomb_unmet, ["R1", "R2", "R3"], "{after_tomb}");
}
