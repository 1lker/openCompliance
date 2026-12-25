//! One run: read every listed website and decide each rule for it.

use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use sqlx::PgPool;

use super::{
    COLLECTOR_VERSION,
    reader::{Reading, WebsiteReader},
    rules::{self, ALL},
    store::{self, Claim, Trigger},
};
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Target,
    store::{StoreError, record},
};

/// What a run found for one website.
struct WebsiteRun {
    name: String,
    finished_at: DateTime<Utc>,
    results: Vec<CheckResult>,
}

impl WebsiteRun {
    /// Whether everything the rules needed could be read without a connection gap.
    fn complete(&self) -> bool {
        self.results
            .iter()
            .all(|result| result.collection().coverage.complete_for_connection())
    }
}

/// Decides every rule for a website from what one run read.
pub fn evaluate(
    name: &str,
    reading: &Reading,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    ALL.into_iter()
        .map(|rule| {
            let evaluation = rules::evaluate(rule, name, reading, finished_at);
            CheckResult::new(
                Collection {
                    rule: rule.identity(),
                    target: Target {
                        id: name.to_owned(),
                        name: name.to_owned(),
                    },
                    run: CollectionRun {
                        requested_scope: vec![name.to_owned()],
                        window_from: None,
                        as_of: finished_at,
                        collector_version: COLLECTOR_VERSION,
                        started_at,
                        finished_at,
                    },
                    coverage: evaluation.coverage,
                },
                evaluation.outcome,
                evaluation.observations,
                evaluation.summary,
            )
        })
        .collect()
}

async fn run_website(
    reader: &dyn WebsiteReader,
    name: String,
    started_at: DateTime<Utc>,
) -> WebsiteRun {
    let reading = reader.read(&name).await;
    let finished_at = Utc::now();
    WebsiteRun {
        results: evaluate(&name, &reading, started_at, finished_at),
        name,
        finished_at,
    }
}

/// Why a run could not be recorded.
#[derive(Debug)]
pub struct RecordFailed;

impl From<sqlx::Error> for RecordFailed {
    fn from(_: sqlx::Error) -> Self {
        Self
    }
}

impl From<StoreError> for RecordFailed {
    fn from(_: StoreError) -> Self {
        Self
    }
}

/// Reads every listed website of the workspace, then records the results of those still listed and
/// ends the run, if its claim is still the newest. The reader bounds its own time, far below the
/// lease, and all websites are read at once, so a slow one never delays another. A run that cannot
/// record leaves its lease to expire.
pub(crate) async fn execute(
    pool: &PgPool,
    reader: &dyn WebsiteReader,
    claim: &Claim,
    trigger: Trigger,
) -> Result<(), RecordFailed> {
    let workspace = claim.workspace.as_str();
    let started_at = Utc::now();
    let listed = {
        let mut connection = pool.acquire().await?;
        store::websites(&mut connection, workspace).await?
    };
    let mut runs = join_all(
        listed
            .into_iter()
            .map(|website| run_website(reader, website.name, started_at)),
    )
    .await;
    let mut tx = pool.begin().await?;
    if !store::lock_claim(&mut tx, claim).await? {
        return Ok(());
    }
    let still_listed = store::listed_names(&mut tx, workspace).await?;
    runs.retain(|run| still_listed.contains(&run.name));
    for run in &runs {
        for result in &run.results {
            record(&mut tx, workspace, result).await?;
        }
        store::record_website(&mut tx, workspace, &run.name, run.finished_at).await?;
    }
    store::finish(
        &mut tx,
        workspace,
        &store::Finished {
            trigger,
            started_at,
            finished_at: Utc::now(),
            complete: runs.iter().all(WebsiteRun::complete),
            websites: i32::try_from(runs.len()).unwrap_or(i32::MAX),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
