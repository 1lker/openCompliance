use axum::http::StatusCode;
use sqlx::{PgConnection, PgPool};

use super::*;
use crate::{
    ErrorCode,
    access::{Member, Role, random_token},
};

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
    }
}

fn rating_input(applicable: bool, likelihood: Option<i16>, impact: Option<i16>) -> RateHipaaThreat {
    RateHipaaThreat {
        applicable,
        likelihood,
        impact,
        note: String::new(),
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
         VALUES ($1, 'Lost laptop', 'A lost laptop exposes ePHI.', 'priya', 'priya', 'risk-1')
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
async fn one_request_creates_one_assessment_and_replays_it() {
    let pool = database().await;
    let priya = operator(&pool, "priya").await;

    let input = create_input("  2027 risk analysis ", "sra-2027");
    let (created, first) = call!(pool, |db| store::create(db, &priya, &input)).unwrap();
    assert!(created);
    assert_eq!(first.title, "2027 risk analysis");
    assert_eq!(first.version.version, 1);
    assert_eq!(first.version.state, AssessmentVersionState::Open);
    assert_eq!(first.version.safeguards_total, 65);
    assert_eq!(first.version.threats_total, 31);
    assert_eq!(first.versions.len(), 1);

    let (created, again) = call!(pool, |db| store::create(
        db,
        &priya,
        &create_input("2027 risk analysis", "sra-2027")
    ))
    .unwrap();
    assert!(!created);
    assert_eq!(again.id, first.id);

    let other_title = call!(pool, |db| store::create(
        db,
        &priya,
        &create_input("Another title", "sra-2027")
    ));
    assert_eq!(
        refused(other_title),
        (StatusCode::CONFLICT, ErrorCode::RequestIdReused)
    );

    // Another member's request ID is their own.
    let sam = colleague(&priya.workspace_id, "sam");
    let (created, own) = call!(pool, |db| store::create(
        db,
        &sam,
        &create_input("2027 risk analysis", "sra-2027")
    ))
    .unwrap();
    assert!(created);
    assert_ne!(own.id, first.id);

    let listed = call!(pool, |db| store::list(db, &priya)).unwrap();
    assert_eq!(
        listed.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        [own.id.as_str(), first.id.as_str()]
    );
    assert_eq!(
        events(&pool, &priya.workspace_id, "hipaa_sra_assessment_created").await,
        2
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn answers_and_ratings_land_on_the_open_version() {
    let pool = database().await;
    let priya = operator(&pool, "priya").await;
    let id = assessment(&pool, &priya).await;

    let answer = call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        ENCRYPTION,
        &answer_input(SafeguardStatus::Partial, " Laptops only ")
    ))
    .unwrap();
    assert_eq!(answer.safeguard_id, ENCRYPTION);
    assert_eq!(answer.note, "Laptops only");
    let answer = call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        ENCRYPTION,
        &answer_input(SafeguardStatus::Implemented, "")
    ))
    .unwrap();
    assert_eq!(answer.status, SafeguardStatus::Implemented);
    assert_eq!(answer.answered_by.id, "priya");

    let unknown = call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        "164.312(z)",
        &answer_input(SafeguardStatus::Implemented, "")
    ));
    assert_eq!(refused(unknown).0, StatusCode::NOT_FOUND);

    for unscored in [
        rating_input(true, None, Some(4)),
        rating_input(true, Some(4), None),
        rating_input(true, Some(6), Some(4)),
        rating_input(false, Some(0), None),
    ] {
        let result = call!(pool, |db| store::rate(db, &priya, id, LAPTOP, &unscored));
        assert_eq!(refused(result).0, StatusCode::BAD_REQUEST);
    }
    let unknown = call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        "meteor-strike",
        &rating_input(false, None, None)
    ));
    assert_eq!(refused(unknown).0, StatusCode::NOT_FOUND);

    let rating = call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &rating_input(true, Some(5), Some(4))
    ))
    .unwrap();
    assert!(rating.applicable);
    assert_eq!((rating.likelihood, rating.impact), (Some(5), Some(4)));
    assert_eq!(rating.risk_id, None);
    // A threat is high as the register bands the risk it records: a likelihood or an impact of 4
    // or 5 makes it high, whatever the other is.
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
    call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        "power-loss",
        &rating_input(false, None, None)
    ))
    .unwrap();

    let read = call!(pool, |db| store::read(db, &priya, id, None)).unwrap();
    assert_eq!(read.safeguards.len(), 1);
    assert_eq!(read.threats.len(), 4);
    let summary = &read.version;
    assert_eq!(
        (
            summary.safeguards_answered,
            summary.threats_rated,
            summary.threats_applicable,
            summary.high_risks,
            summary.linked_risks
        ),
        (1, 4, 3, 2, 0)
    );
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
async fn a_new_version_starts_from_every_answer_of_the_completed_one() {
    let pool = database().await;
    let priya = operator(&pool, "priya").await;
    let id = assessment(&pool, &priya).await;
    let risk = risk(&pool, &priya.workspace_id).await;
    call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        RISK_ANALYSIS,
        &answer_input(SafeguardStatus::NotImplemented, "Due in March")
    ))
    .unwrap();
    call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &rating_input(true, Some(4), Some(4))
    ))
    .unwrap();
    call!(pool, |db| store::link(
        db,
        &priya,
        id,
        LAPTOP,
        &LinkHipaaThreatRisk {
            risk_id: risk.clone()
        }
    ))
    .unwrap();

    let start = StartHipaaSraVersion {
        request_id: "sra-2028".to_owned(),
    };
    let open = call!(pool, |db| store::start_version(db, &priya, id, &start));
    assert_eq!(
        refused(open),
        (StatusCode::CONFLICT, ErrorCode::AssessmentVersionOpen)
    );
    call!(pool, |db| store::complete(db, &priya, id)).unwrap();

    let (created, second) = call!(pool, |db| store::start_version(db, &priya, id, &start)).unwrap();
    assert!(created);
    assert_eq!(second.version.version, 2);
    assert_eq!(second.version.state, AssessmentVersionState::Open);
    assert_eq!(
        second
            .versions
            .iter()
            .map(|v| v.version)
            .collect::<Vec<_>>(),
        [2, 1]
    );
    assert_eq!(second.safeguards.len(), 1);
    assert_eq!(second.safeguards[0].status, SafeguardStatus::NotImplemented);
    assert_eq!(second.safeguards[0].note, "Due in March");
    assert_eq!(second.threats.len(), 1);
    assert_eq!(second.threats[0].risk_id.as_deref(), Some(risk.as_str()));
    assert_eq!(second.version.linked_risks, 1);

    let (created, replayed) =
        call!(pool, |db| store::start_version(db, &priya, id, &start)).unwrap();
    assert!(!created);
    assert_eq!(replayed.version.version, 2);

    // Changing the new version leaves the completed one as it was; the rating keeps its risk.
    call!(pool, |db| store::answer(
        db,
        &priya,
        id,
        RISK_ANALYSIS,
        &answer_input(SafeguardStatus::Implemented, "Done")
    ))
    .unwrap();
    let rerated = call!(pool, |db| store::rate(
        db,
        &priya,
        id,
        LAPTOP,
        &rating_input(true, Some(2), Some(4))
    ))
    .unwrap();
    assert_eq!(rerated.risk_id.as_deref(), Some(risk.as_str()));
    let first = call!(pool, |db| store::read(db, &priya, id, Some(1))).unwrap();
    assert_eq!(first.version.version, 1);
    assert_eq!(first.safeguards[0].status, SafeguardStatus::NotImplemented);
    assert_eq!(first.threats[0].likelihood, Some(4));
    let missing = call!(pool, |db| store::read(db, &priya, id, Some(3)));
    assert_eq!(refused(missing).0, StatusCode::NOT_FOUND);

    // A request ID names one version of one assessment.
    let other = call!(pool, |db| store::create(
        db,
        &priya,
        &create_input("Second", "sra-other")
    ))
    .unwrap()
    .1
    .id
    .parse::<i64>()
    .unwrap();
    call!(pool, |db| store::complete(db, &priya, other)).unwrap();
    let reused = call!(pool, |db| store::start_version(db, &priya, other, &start));
    assert_eq!(
        refused(reused),
        (StatusCode::CONFLICT, ErrorCode::RequestIdReused)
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
    call!(pool, |db| store::rate(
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
        &rating_input(true, Some(2), Some(2))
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

    let (name, bytes) = call!(pool, |db| store::export(db, &priya, id, 1)).unwrap();
    assert_eq!(name, format!("hipaa-security-risk-assessment-{id}-v1.csv"));
    let mut reader = csv::Reader::from_reader(bytes.as_slice());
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

    let missing = call!(pool, |db| store::export(db, &priya, id, 2));
    assert_eq!(refused(missing).0, StatusCode::NOT_FOUND);
}
