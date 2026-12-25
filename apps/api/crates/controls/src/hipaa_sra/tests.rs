use axum::http::StatusCode;
use sqlx::{PgConnection, PgPool};

use super::*;
use crate::{
    ErrorCode,
    access::{Member, Role, random_token},
};
use open_compliance_core::csv_export::CsvSeparator;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ENCRYPTION: &str = "164.312(a)(2)(iv)";
const RISK_ANALYSIS: &str = "164.308(a)(1)(ii)(A)";
const LAPTOP: &str = "lost-or-stolen-laptop";

async fn database() -> PgPool {
    let url = std::env::var(DATABASE).unwrap();
    let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
    open_compliance_core::test_support::migrate_once(
        &url,
        &pool,
        &open_compliance_migrations::MIGRATOR,
    )
    .await
    .unwrap();
    pool
}

/// An operator of a workspace of their own.
async fn operator(pool: &PgPool, member: &str) -> Member {
    let workspace = random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(pool)
        .await
        .unwrap();
    colleague(&workspace, member)
}

fn colleague(workspace: &str, member: &str) -> Member {
    Member::new(workspace, member, Role::Operator, &[])
}

/// Runs one call in its own transaction, committed when it succeeds.
macro_rules! call {
    ($pool:expr, |$db:ident| $body:expr) => {{
        let mut tx = $pool.begin().await.unwrap();
        let result = {
            let $db: &mut PgConnection = &mut tx;
            $body.await
        };
        if result.is_ok() {
            tx.commit().await.unwrap();
        }
        result
    }};
}

fn refused<T>(result: Result<T, AppError>) -> (StatusCode, ErrorCode) {
    match result {
        Ok(_) => panic!("the call was not refused"),
        Err(error) => (error.status(), error.code()),
    }
}

fn create_input(title: &str, request: &str) -> CreateHipaaSraAssessment {
    CreateHipaaSraAssessment {
        title: title.to_owned(),
        request_id: request.to_owned(),
    }
}

fn answer_input(status: SafeguardStatus, note: &str) -> AnswerHipaaSafeguard {
    AnswerHipaaSafeguard {
        status,
        note: note.to_owned(),
        expected_updated_at: Some(None),
    }
}

fn rating_input(applicable: bool, likelihood: Option<i16>, impact: Option<i16>) -> RateHipaaThreat {
    RateHipaaThreat {
        applicable,
        likelihood,
        impact,
        note: String::new(),
        expected_updated_at: Some(None),
    }
}

async fn assessment(pool: &PgPool, member: &Member) -> i64 {
    let (_, created) = call!(pool, |db| store::create(
        db,
        member,
        &create_input("2027 risk analysis", "sra-2027")
    ))
    .unwrap();
    created.id.parse().unwrap()
}

async fn risk(pool: &PgPool, workspace: &str) -> String {
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_risks
             (workspace_id, title, risk_statement, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Lost laptop', 'A lost laptop exposes ePHI.', 'priya', 'priya', gen_random_uuid()::text)
         RETURNING id",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
    .to_string()
}

async fn events(pool: &PgPool, workspace: &str, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2")
        .bind(workspace)
        .bind(kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_completed_version_refuses_every_change() {
    let pool = database().await;
    let priya = operator(&pool, "priya").await;
    let id = assessment(&pool, &priya).await;
    let risk = risk(&pool, &priya.workspace_id).await;
    call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &rating_input(true, Some(3), Some(3))
    ))
    .unwrap();

    // Completion takes the version as it is, unanswered safeguards and all.
    let completed = call!(pool, |db| store::complete(db, &priya, id)).unwrap();
    assert_eq!(completed.version.state, AssessmentVersionState::Completed);
    assert_eq!(
        completed
            .version
            .completed_by
            .as_ref()
            .map(|p| p.id.as_str()),
        Some("priya")
    );
    assert!(completed.version.completed_at.is_some());

    let frozen = (StatusCode::CONFLICT, ErrorCode::AssessmentVersionCompleted);
    let answer = call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        ENCRYPTION,
        &answer_input(SafeguardStatus::Implemented, "")
    ));
    assert_eq!(refused(answer), frozen);
    let rate = call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &rating_input(false, None, None)
    ));
    assert_eq!(refused(rate), frozen);
    let link = call!(pool, |db| store::link(
        db,
        &priya,
        id,
        LAPTOP,
        &LinkHipaaThreatRisk {
            risk_id: risk.clone()
        }
    ));
    assert_eq!(refused(link), frozen);
    let again = call!(pool, |db| store::complete(db, &priya, id));
    assert_eq!(refused(again), frozen);

    let read = call!(pool, |db| store::read(db, &priya, id, None)).unwrap();
    assert!(read.safeguards.is_empty());
    assert_eq!(read.threats[0].likelihood, Some(3));
    assert_eq!(read.threats[0].risk_id, None);
    assert_eq!(
        events(&pool, &priya.workspace_id, "hipaa_sra_version_completed").await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_risk_link_and_an_assessment_read_only_within_the_workspace() {
    let pool = database().await;
    let priya = operator(&pool, "priya").await;
    let id = assessment(&pool, &priya).await;
    let own = risk(&pool, &priya.workspace_id).await;
    let outsider = operator(&pool, "olga").await;
    let foreign = risk(&pool, &outsider.workspace_id).await;
    let link = |risk: &str| LinkHipaaThreatRisk {
        risk_id: risk.to_owned(),
    };

    let unrated = call!(pool, |db| store::link(db, &priya, id, LAPTOP, &link(&own)));
    assert_eq!(
        refused(unrated),
        (StatusCode::CONFLICT, ErrorCode::ThreatNotApplicable)
    );
    let rated = call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &rating_input(false, None, None)
    ))
    .unwrap();
    let not_applicable = call!(pool, |db| store::link(db, &priya, id, LAPTOP, &link(&own)));
    assert_eq!(
        refused(not_applicable),
        (StatusCode::CONFLICT, ErrorCode::ThreatNotApplicable)
    );
    call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &RateHipaaThreat {
            expected_updated_at: Some(Some(rated.rated_at)),
            ..rating_input(true, Some(2), Some(2))
        }
    ))
    .unwrap();

    let missing = refused(call!(pool, |db| store::link(
        db,
        &priya,
        id,
        LAPTOP,
        &link("999999999999")
    )));
    assert_eq!(missing, (StatusCode::NOT_FOUND, ErrorCode::NotFound));
    let other_workspace = refused(call!(pool, |db| store::link(
        db,
        &priya,
        id,
        LAPTOP,
        &link(&foreign)
    )));
    assert_eq!(other_workspace, missing);

    let linked = call!(pool, |db| store::link(db, &priya, id, LAPTOP, &link(&own))).unwrap();
    assert_eq!(linked.risk_id.as_deref(), Some(own.as_str()));
    // Someone who adds the same threat a moment later keeps the first link; a repeat of the first one is answered.
    let second = risk(&pool, &priya.workspace_id).await;
    let late = call!(pool, |db| store::link(
        db,
        &priya,
        id,
        LAPTOP,
        &link(&second)
    ));
    assert_eq!(
        refused(late),
        (StatusCode::CONFLICT, ErrorCode::ThreatAlreadyLinked)
    );
    let kept = call!(pool, |db| store::read(db, &priya, id, None)).unwrap();
    assert_eq!(kept.threats[0].risk_id.as_deref(), Some(own.as_str()));
    assert_eq!(
        events(&pool, &priya.workspace_id, "hipaa_sra_risk_linked").await,
        1
    );

    // The outsider's workspace has no such assessment.
    let read = refused(call!(pool, |db| store::read(db, &outsider, id, None)));
    assert_eq!(read, missing);
    let answer = refused(call!(pool, |db| store::answer(
        db,
        &outsider,
        id,
        ENCRYPTION,
        &answer_input(SafeguardStatus::Implemented, "")
    )));
    assert_eq!(answer, missing);
    let complete = refused(call!(pool, |db| store::complete(db, &outsider, id)));
    assert_eq!(complete, missing);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_export_lists_every_safeguard_and_threat_and_neutralises_formulas() {
    let pool = database().await;
    let priya = operator(&pool, "priya").await;
    let id = assessment(&pool, &priya).await;
    let own = risk(&pool, &priya.workspace_id).await;
    call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        ENCRYPTION,
        &answer_input(
            SafeguardStatus::Implemented,
            "=HYPERLINK(\"https://example.test\")"
        )
    ))
    .unwrap();
    call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &RateHipaaThreat {
            applicable: true,
            likelihood: Some(5),
            impact: Some(4),
            note: "@SUM(A1)".to_owned(),
            expected_updated_at: Some(None),
        }
    ))
    .unwrap();
    call!(pool, |db| store::link(
        db,
        &priya,
        id,
        LAPTOP,
        &LinkHipaaThreatRisk {
            risk_id: own.clone()
        }
    ))
    .unwrap();
    // A low product can still band high, and a medium one stays medium: the band is the register's.
    for (threat, likelihood, impact) in [("ransomware", 4, 1), ("fire-or-flood", 3, 3)] {
        call!(pool, |db| store::rate(
            db,
            &priya,
            id,
            threat,
            &rating_input(true, Some(likelihood), Some(impact))
        ))
        .unwrap();
    }

    let (name, bytes) = call!(pool, |db| store::export(
        db,
        &priya,
        id,
        1,
        CsvSeparator::Semicolon
    ))
    .unwrap();
    assert_eq!(name, format!("hipaa-security-risk-assessment-{id}-v1.csv"));
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(b';')
        .from_reader(bytes.as_slice());
    let rows: Vec<csv::StringRecord> = reader.records().map(Result::unwrap).collect();
    let catalogue = catalogue::shipped().unwrap();
    let safeguards: Vec<&str> = rows
        .iter()
        .filter(|row| &row[0] == "Safeguard")
        .map(|row| &row[1])
        .collect();
    let threats: Vec<&str> = rows
        .iter()
        .filter(|row| &row[0] == "Threat")
        .map(|row| &row[1])
        .collect();
    assert_eq!(
        rows.len(),
        catalogue.safeguards.len() + catalogue.threats.len()
    );
    assert_eq!(safeguards, catalogue.safeguard_ids());
    assert_eq!(threats, catalogue.threat_keys());

    // An open version says so on every row.
    assert!(rows.iter().all(|row| &row[14] == "1, not completed"));
    let encryption = rows.iter().find(|row| &row[1] == ENCRYPTION).unwrap();
    assert_eq!(&encryption[5], "Implemented");
    assert_eq!(&encryption[11], "'=HYPERLINK(\"https://example.test\")");
    assert_eq!(&encryption[12], "priya");
    let laptop = rows.iter().find(|row| &row[1] == LAPTOP).unwrap();
    assert_eq!(&laptop[5], "Applicable");
    assert_eq!(
        (&laptop[6], &laptop[7], &laptop[8], &laptop[9]),
        ("5", "4", "20", "High")
    );
    assert_eq!(&laptop[10], own.as_str());
    assert_eq!(&laptop[11], "'@SUM(A1)");
    let ransomware = rows.iter().find(|row| &row[1] == "ransomware").unwrap();
    assert_eq!((&ransomware[8], &ransomware[9]), ("4", "High"));
    let flood = rows.iter().find(|row| &row[1] == "fire-or-flood").unwrap();
    assert_eq!((&flood[8], &flood[9]), ("9", "Medium"));
    let unanswered = rows.iter().find(|row| &row[1] == RISK_ANALYSIS).unwrap();
    assert_eq!(&unanswered[5], "Not answered");
    assert_eq!(
        events(&pool, &priya.workspace_id, "hipaa_sra_exported").await,
        1
    );

    let missing = call!(pool, |db| store::export(
        db,
        &priya,
        id,
        2,
        CsvSeparator::Comma
    ));
    assert_eq!(refused(missing).0, StatusCode::NOT_FOUND);
}
