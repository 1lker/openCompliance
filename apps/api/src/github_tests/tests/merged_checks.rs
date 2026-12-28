//! Merged pull requests and the evaluation GitHub keeps of the branch's rules for each merge.

use chrono::{DateTime, Duration, Utc};

use super::*;
use crate::{
    connector_contract::CheckResult,
    github_tests::merged_checks::{self, Budget, Reading, Repository, Turn},
};

const PULLS: &str = "/repos/northwind/payments-api/pulls";
const SUITES: &str = "/repos/northwind/payments-api/rulesets/rule-suites";
/// The rows of a page, so the reads must follow the Link header.
const ROWS: usize = 2;

/// The merges of the synthetic repository.
#[derive(Clone, Default)]
pub(super) struct History {
    pub(super) pulls: Vec<Value>,
    /// Each push to the branch with the rules GitHub judged for it.
    pub(super) suites: Vec<Value>,
    /// The commits of the branch, newest first.
    commits: Vec<&'static str>,
    /// The pull request somebody comments on once the first page was read.
    touched: Option<u64>,
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn hours_ago(hours: i64) -> DateTime<Utc> {
    Utc::now() - Duration::hours(hours)
}

fn pull(number: u64, commit: &str, hours: i64) -> Value {
    json!({
        "number": number,
        "merged_at": stamp(hours_ago(hours)),
        "updated_at": stamp(hours_ago(hours)),
        "merge_commit_sha": commit
    })
}

fn judged(kind: &str, enforcement: &str, result: &str) -> Value {
    json!({
        "rule_source": {"type": "ruleset", "id": 42, "name": "main"},
        "enforcement": enforcement,
        "result": result,
        "rule_type": kind,
        "details": (result == "fail").then_some("Required status check \"ci/test\" is expected.")
    })
}

fn suite(id: u64, before: &str, after: &str, hours: i64, rules: &[Value]) -> Value {
    let failed = rules
        .iter()
        .any(|rule| rule["enforcement"] == "active" && rule["result"] == "fail");
    json!({
        "id": id,
        "before_sha": before,
        "after_sha": after,
        "ref": "refs/heads/main",
        "pushed_at": stamp(hours_ago(hours)),
        "result": if failed { "bypass" } else { "pass" },
        "rule_evaluations": rules
    })
}

/// Three merges on two pages, each with its required check passed.
pub(super) fn green() -> History {
    let passed = [judged("required_status_checks", "active", "pass")];
    History {
        pulls: vec![pull(3, "c3", 1), pull(2, "c2", 2), pull(1, "c1", 3)],
        suites: vec![
            suite(33, "c2", "c3", 1, &passed),
            suite(22, "c1", "c2", 2, &passed),
            suite(11, "c0", "c1", 3, &passed),
        ],
        commits: vec!["c3", "c2", "c1", "c0"],
        touched: None,
    }
}

fn page(
    headers: &HeaderMap,
    path: &str,
    query: &BTreeMap<String, String>,
    rows: &[Value],
) -> Response {
    let number: usize = query["page"].parse().unwrap();
    let served: Vec<&Value> = rows.iter().skip((number - 1) * ROWS).take(ROWS).collect();
    let mut response = Json(served).into_response();
    if number * ROWS < rows.len() {
        let host = headers[header::HOST].to_str().unwrap();
        let link = format!("<http://{host}{path}?page={}>; rel=\"next\"", number + 1);
        response
            .headers_mut()
            .insert(header::LINK, link.parse().unwrap());
    }
    response
}

pub(super) async fn pulls(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if let Some(refused) = source
        .answer_response(PULLS.to_owned())
        .or_else(|| not_accessible(&source, rules::PULL_REQUESTS))
    {
        return refused;
    }
    assert_eq!(
        (
            query["state"].as_str(),
            query["base"].as_str(),
            query["sort"].as_str()
        ),
        ("closed", "main", "updated")
    );
    let rows = source.with(|github| {
        let rows = github.history.pulls.clone();
        if let Some(number) = github.history.touched.take() {
            let pulls = &mut github.history.pulls;
            let at = pulls
                .iter()
                .position(|pull| pull["number"] == number)
                .unwrap();
            let mut touched = pulls.remove(at);
            touched["updated_at"] = json!(stamp(Utc::now()));
            pulls.insert(0, touched);
        }
        rows
    });
    page(&headers, PULLS, &query, &rows)
}

pub(super) async fn suites(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if let Some(refused) = source
        .answer_response(SUITES.to_owned())
        .or_else(|| not_accessible(&source, ADMINISTRATION))
    {
        return refused;
    }
    assert_eq!(query["ref"], "refs/heads/main");
    // The listing leaves the rules out, as GitHub does.
    let mut rows = source.with(|github| github.history.suites.clone());
    for row in &mut rows {
        row.as_object_mut().unwrap().remove("rule_evaluations");
    }
    page(&headers, SUITES, &query, &rows)
}

pub(super) async fn one_suite(
    State(source): State<Synthetic>,
    Path((_, _, id)): Path<(String, String, u64)>,
) -> Response {
    if let Some(refused) = source.answer_response(format!("{SUITES}/{id}")) {
        return refused;
    }
    let suites = source.with(|github| github.history.suites.clone());
    match suites.into_iter().find(|suite| suite["id"] == id) {
        Some(suite) => Json(suite).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) async fn commits(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if let Some(refused) = not_accessible(&source, CONTENTS) {
        return refused;
    }
    let commits = source.with(|github| github.history.commits.clone());
    let from = commits
        .iter()
        .position(|commit| *commit == query["sha"])
        .unwrap();
    Json(
        commits[from..]
            .iter()
            .map(|commit| json!({"sha": commit}))
            .collect::<Vec<_>>(),
    )
    .into_response()
}

const PERMISSIONS: [&str; 4] = ["metadata", rules::PULL_REQUESTS, ADMINISTRATION, CONTENTS];

/// The rules every synthetic reading is made under.
const RULES: &str = "main, with the rules 0a1b2c3d4e5f.";

async fn read(source: &Synthetic, budget: &mut Budget, turn: Option<&Turn>) -> Reading {
    let (transport, credentials, server) = serve(source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let repository = Repository {
        id: NonZeroU64::new(REPOSITORY).unwrap(),
        full_name: "northwind/payments-api",
        default_branch: "main",
        rules: Some(RULES),
        turn,
    };
    let read = merged_checks::read(
        &transport,
        &credentials,
        &installation,
        repository,
        Utc::now(),
        budget,
    )
    .await;
    server.abort();
    read
}

async fn judge(source: &Synthetic) -> CheckResult {
    judge_within(source, &mut Budget::for_run()).await
}

async fn judge_within(source: &Synthetic, budget: &mut Budget) -> CheckResult {
    let started_at = Utc::now();
    let Reading::Judged(read) = read(source, budget, None).await else {
        panic!("no last result to keep");
    };
    merged_checks::result(
        "northwind",
        Target {
            id: REPOSITORY.to_string(),
            name: "northwind/payments-api".to_owned(),
        },
        Some("main"),
        read.as_ref().map_err(|gap| *gap),
        started_at,
        Utc::now(),
    )
}

async fn judge_history(change: impl FnOnce(&mut History)) -> CheckResult {
    let source = Synthetic::new(&PERMISSIONS);
    source.with(|github| {
        github.history = green();
        change(&mut github.history);
    });
    judge(&source).await
}

fn said(result: &CheckResult, key: &str) -> String {
    let found = result.observations().iter().find(|fact| fact.key == key);
    found
        .unwrap_or_else(|| panic!("{key}: {:?}", result.observations()))
        .detail
        .clone()
}

/// Each case changes the history of three merges that passed their checks.
pub(super) async fn a_merge_passes_only_with_the_evaluation_github_states_for_it() {
    use Outcome::{Failed, InsufficientEvidence, NotApplicable, Passed};
    let checks = |enforcement, result| judged("required_status_checks", enforcement, result);

    // A pass says of no earlier failure that it was fixed: the merge only left the period.
    let green_result = judge_history(|_| {}).await;
    assert_eq!(green_result.outcome(), Passed);
    assert_eq!(green_result.passed_over().unwrap(), ["pull-request"]);
    assert_eq!(
        judge_history(|history| history.pulls.clear())
            .await
            .outcome(),
        NotApplicable
    );

    // A bypassed check fails and names the pull request; a bypassed review alone does not.
    let bypassed = judge_history(|history| {
        history.suites[2] = suite(11, "c0", "c1", 3, &[checks("active", "fail")]);
    })
    .await;
    assert_eq!(bypassed.outcome(), Failed);
    let failing: Vec<&str> = bypassed
        .failing_resources()
        .iter()
        .map(|one| one.id.as_str())
        .collect();
    assert_eq!(failing, ["pull-request/1"]);
    assert!(said(&bypassed, "pull-request-1").contains("\"ci/test\" is expected"));
    let review = judge_history(|history| {
        let rules = [
            judged("pull_request", "active", "fail"),
            checks("active", "pass"),
        ];
        history.suites[2] = suite(11, "c0", "c1", 3, &rules);
    })
    .await;
    assert_eq!(review.outcome(), Passed);

    // No check required, a rule only tried out, a ruleset deleted since, and no evaluation.
    for rules in [
        Some(vec![judged("pull_request", "active", "pass")]),
        Some(vec![checks("evaluate", "pass")]),
        Some(vec![checks("deleted ruleset", "pass")]),
        None,
    ] {
        let result = judge_history(|history| match &rules {
            Some(rules) => history.suites[2] = suite(11, "c0", "c1", 3, rules),
            None => drop(history.suites.pop()),
        })
        .await;
        assert_eq!(result.outcome(), InsufficientEvidence, "{rules:?}");
    }

    // GitHub states each rule as it stands today. A ruleset switched to evaluate mode, or on, since
    // the merge leaves open which check was required, whatever another check says.
    for (result, enforcement) in [("bypass", "evaluate"), ("pass", "active")] {
        let switched = judge_history(|history| {
            let rules = [checks("active", "pass"), checks(enforcement, "fail")];
            history.suites[2] = suite(11, "c0", "c1", 3, &rules);
            history.suites[2]["result"] = json!(result);
        })
        .await;
        assert_eq!(switched.outcome(), InsufficientEvidence, "{result}");
    }
    let elsewhere = judge_history(|history| {
        history.suites[2]["ref"] = json!("refs/heads/release");
    })
    .await;
    assert_eq!(elsewhere.outcome(), InsufficientEvidence);

    // The third merge moves to the top, from a page that was not read yet.
    let touched = judge_history(|history| {
        history.touched = Some(1);
        history.suites[2] = suite(11, "c0", "c1", 3, &[checks("active", "fail")]);
    })
    .await;
    assert_eq!(touched.outcome(), Failed);

    // A merge before the period does not count, however late somebody commented on it.
    let old = judge_history(|history| {
        history.pulls[0]["merged_at"] = json!(stamp(hours_ago(24 * 8)));
        history.suites.remove(0);
    })
    .await;
    assert_eq!(old.outcome(), Passed);

    // A merge queue pushed the second and third together: one evaluation, found by its commits.
    let queue = |history: &mut History| {
        history.pulls[1] = pull(2, "c2", 1);
        history.suites[0] = suite(33, "c1", "c3", 1, &[checks("active", "pass")]);
        history.suites.remove(1);
    };
    assert_eq!(judge_history(queue).await.outcome(), Passed);
    let source = Synthetic::new(&PERMISSIONS[..3]);
    source.with(|github| {
        github.history = green();
        queue(&mut github.history);
    });
    let result = judge(&source).await;
    assert_eq!(result.outcome(), InsufficientEvidence);
    assert_eq!(said(&result, "missing-permission-contents"), CONTENTS);

    // A failure stays one beside an evaluation that was not read, without a list that looks whole.
    let source = Synthetic::new(&PERMISSIONS);
    source.with(|github| {
        github.history = green();
        github.history.suites[2] = suite(11, "c0", "c1", 3, &[checks("active", "fail")]);
        github
            .refused
            .insert(format!("{SUITES}/22"), StatusCode::TOO_MANY_REQUESTS);
    });
    let result = judge(&source).await;
    assert_eq!(result.outcome(), Failed);
    assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
    assert!(result.failing_resources().is_empty());
    // Without time left nothing was asked, and the repository keeps its turn for the next run.
    let result = judge_within(&source, &mut Budget::of(std::time::Duration::ZERO, 9)).await;
    assert_eq!(result.outcome(), InsufficientEvidence);
    assert!(said(&result, "merged-pull-requests").contains("ran out"));
    assert_eq!(result.collection().run.window_from, None);
    // Its last result stands meanwhile, while it is recent and was read under the same rules.
    let turn = |days, rules: &str| Turn {
        read_at: Utc::now() - Duration::days(days),
        read_to: Some(Utc::now() - Duration::days(days)),
        cut_short: false,
        counts: true,
        rules: Some(rules.to_owned()),
    };
    for (turn, kept) in [
        (turn(2, RULES), true),
        (turn(6, RULES), false),
        (turn(2, "main, with the rules ffffffffffff."), false),
        (
            Turn {
                counts: false,
                ..turn(2, RULES)
            },
            false,
        ),
    ] {
        let mut spent = Budget::of(std::time::Duration::ZERO, 9);
        let read = read(&source, &mut spent, Some(&turn)).await;
        assert_eq!(matches!(read, Reading::Kept), kept, "{turn:?}");
    }
    // A reading reaches back to the last finished one, so a merge between the two is judged, also
    // when a run in between stopped early.
    let source = Synthetic::new(&PERMISSIONS);
    source.with(|github| {
        github.history = green();
        let history = &mut github.history;
        history.pulls[2] = pull(1, "c1", 24 * 9);
        history.suites[2] = suite(11, "c0", "c1", 24 * 9, &[checks("active", "fail")]);
    });
    let stopped = |days: Option<i64>| Turn {
        read_to: days.map(|days| Utc::now() - Duration::days(days)),
        ..turn(1, RULES)
    };
    for (turn, merges, follows) in [
        (turn(2, RULES), 2, true),
        (turn(10, RULES), 3, true),
        (stopped(Some(10)), 3, true),
        (stopped(None), 3, false),
        (
            Turn {
                cut_short: true,
                ..stopped(None)
            },
            2,
            false,
        ),
    ] {
        let read = read(&source, &mut Budget::for_run(), Some(&turn)).await;
        let Reading::Judged(Ok(read)) = read else {
            panic!("{read:?}");
        };
        assert_eq!(
            (read.merges.len(), read.follows),
            (merges, follows),
            "{turn:?}"
        );
        assert!(read.finished());
    }
    // More merges than one run reads: without a failure the result says so, and the next run reads
    // the window alone instead of stopping at the same limit again.
    let source = Synthetic::new(&PERMISSIONS);
    source.with(|github| github.history = green());
    let minute = std::time::Duration::from_secs(60);
    let result = judge_within(&source, &mut Budget::of(minute, 2)).await;
    assert_eq!(result.outcome(), InsufficientEvidence);
    assert!(!said(&result, "cut-short-reading").is_empty());
    // One that gets only what others left over waits as well, but a failure it shows counts.
    for bypassed in [false, true] {
        let source = Synthetic::new(&PERMISSIONS);
        source.with(|github| github.history = green());
        let mut budget = Budget::of(std::time::Duration::from_secs(60), 4);
        let turn = turn(2, RULES);
        let first = read(&source, &mut budget, Some(&turn)).await;
        assert!(matches!(first, Reading::Judged(Ok(_))));
        if bypassed {
            source.with(|github| {
                github.history.suites[2] = suite(11, "c0", "c1", 3, &[checks("active", "fail")]);
            });
        }
        let second = read(&source, &mut budget, Some(&turn)).await;
        assert_eq!(matches!(second, Reading::Kept), !bypassed, "{second:?}");
    }
    // The same refusal without a failure, and a list of merges that broke off, never pass.
    for path in [format!("{SUITES}/22"), SUITES.to_owned(), PULLS.to_owned()] {
        let source = Synthetic::new(&PERMISSIONS);
        source.with(|github| {
            github.history = green();
            github.refused.insert(path.clone(), StatusCode::BAD_GATEWAY);
        });
        assert_eq!(
            judge(&source).await.outcome(),
            InsufficientEvidence,
            "{path}"
        );
    }
}
