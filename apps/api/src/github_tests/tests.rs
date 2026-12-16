//! The settings rules against hand-written GitHub responses (pass, fail and insufficient
//! evidence for every rule), the reads against a synthetic GitHub (paging, refused and
//! unaccepted permissions, rate limits), and the routes through the real router.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    path::Path as FsPath,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Notify};
use tower::ServiceExt;
use url::Url;

use super::{
    collect,
    evaluate::{
        self, Account, AccountKind, BranchProtection, BranchRules, CodeScanning, CodeScanningState,
        Gap, OrganizationFacts, RepositoryFacts, TwoFactorAccounts,
    },
    manifest,
    rules::{
        self, ADMINISTRATION, CONTENTS, MEMBERS, ORGANIZATION_ADMINISTRATION, REPOSITORY_RULES,
        SECURITY_EVENTS,
    },
    run,
};
use crate::{
    AppState,
    access::{self, AccessPolicy, OidcSessionPolicy, Role},
    connector_contract::{CoverageReason, CoverageState, Outcome, Target},
    github_repositories::SelectedRepository,
    github_routes::Connection,
    github_schedule,
    github_transport::{AppCredentials, GitHubTransport, Installation},
    test_catalog::{self, LibraryRule},
};

// ---------------------------------------------------------------------------------------
// Hand-written GitHub responses
// ---------------------------------------------------------------------------------------

/// Classic protection as GET /repos/{owner}/{repo}/branches/{branch}/protection returns it.
fn classic(reviews: u64, dismiss_stale: bool, code_owners: bool, contexts: &[&str]) -> Value {
    json!({
        "url": "https://api.github.com/repos/northwind/payments-api/branches/main/protection",
        "required_status_checks": {"strict": true, "contexts": contexts, "checks": contexts.iter().map(|context| json!({"context": context, "app_id": null})).collect::<Vec<_>>()},
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": dismiss_stale,
            "require_code_owner_reviews": code_owners,
            "require_last_push_approval": false,
            "required_approving_review_count": reviews
        },
        "enforce_admins": {"enabled": true},
        "allow_force_pushes": {"enabled": false},
        "allow_deletions": {"enabled": false}
    })
}

/// One rule as GET /repos/{owner}/{repo}/rules/branches/{branch} lists it.
fn ruleset_rule(kind: &str, parameters: Value) -> Value {
    json!({
        "type": kind,
        "parameters": parameters,
        "ruleset_source_type": "Organization",
        "ruleset_source": "northwind",
        "ruleset_id": 42
    })
}

fn pull_request_rule(reviews: u64, dismiss_stale: bool, code_owners: bool) -> Value {
    ruleset_rule(
        "pull_request",
        json!({
            "required_approving_review_count": reviews,
            "dismiss_stale_reviews_on_push": dismiss_stale,
            "require_code_owner_review": code_owners,
            "require_last_push_approval": false,
            "required_review_thread_resolution": false
        }),
    )
}

fn facts(
    protection: Result<Option<Value>, Gap>,
    rules: Result<Vec<Value>, Gap>,
) -> RepositoryFacts {
    RepositoryFacts {
        default_branch: "main".to_owned(),
        protection: protection.map(|value| match value {
            Some(value) => BranchProtection::Protected(value),
            None => BranchProtection::Unprotected,
        }),
        rules: rules.map(BranchRules::Rules),
        code_owners_file: Ok(true),
        dependabot_alerts: Ok(true),
        secret_scanning: Ok((Some("enabled".to_owned()), Some("enabled".to_owned()))),
        code_scanning: CodeScanning {
            default_setup: Ok(CodeScanningState::On),
            analyses: None,
        },
        alerts: crate::github_tests::alerts::OpenAlerts {
            dependabot: Some(Ok(Vec::new())),
            code_scanning: Some(Ok(Vec::new())),
            secret_scanning: Some(Ok(Vec::new())),
        },
        visibility: Some("private".to_owned()),
        has_issues: Some(true),
        security_issues: None,
        full_name: "northwind/payments-api".to_owned(),
    }
}

fn missing_administration() -> Gap {
    Gap::missing(ADMINISTRATION)
}

fn outcomes(facts: &RepositoryFacts) -> Vec<Outcome> {
    evaluate::repository(facts)
        .iter()
        .map(|evaluation| evaluation.outcome)
        .collect()
}

// ---------------------------------------------------------------------------------------
// Each rule: pass, fail, insufficient evidence
// ---------------------------------------------------------------------------------------

#[test]
fn branch_protection_passes_on_either_source_and_fails_only_when_both_read_none() {
    use Outcome::*;
    // Classic protection alone.
    let classic_only = facts(Ok(Some(classic(1, true, true, &["ci"]))), Ok(Vec::new()));
    assert_eq!(evaluate::branch_protected(&classic_only).outcome, Passed);
    // An organization ruleset alone, with classic protection unreadable: the rules for a
    // branch need only metadata, and one active rule is enough.
    let ruleset_only = facts(
        Err(missing_administration()),
        Ok(vec![ruleset_rule("deletion", json!(null))]),
    );
    let evaluation = evaluate::branch_protected(&ruleset_only);
    assert_eq!(evaluation.outcome, Passed);
    assert!(evaluation.gaps.is_empty());
    // GitHub reports the branch unprotected and no rule applies.
    let unprotected = facts(Ok(None), Ok(Vec::new()));
    assert_eq!(evaluate::branch_protected(&unprotected).outcome, Failed);
    // Unprotected classic but the rules could not be read: never a failure.
    let unread_rules = facts(Ok(None), Err(Gap::because(CoverageReason::RateLimit)));
    let evaluation = evaluate::branch_protected(&unread_rules);
    assert_eq!(evaluation.outcome, InsufficientEvidence);
    assert_eq!(
        evaluation.gaps,
        vec![Gap::because(CoverageReason::RateLimit)]
    );
    // No rule and protection not readable without the permission: insufficient, naming it.
    let unread_classic = facts(Err(missing_administration()), Ok(Vec::new()));
    let evaluation = evaluate::branch_protected(&unread_classic);
    assert_eq!(evaluation.outcome, InsufficientEvidence);
    assert_eq!(evaluation.gaps, vec![missing_administration()]);
}

#[test]
fn the_highest_required_review_count_of_any_source_is_the_effective_one() {
    use Outcome::*;
    let classic_zero_rule_two = facts(
        Ok(Some(classic(0, false, false, &[]))),
        Ok(vec![pull_request_rule(2, false, false)]),
    );
    assert_eq!(
        evaluate::approving_reviews(&classic_zero_rule_two).outcome,
        Passed
    );
    let classic_one = facts(Ok(Some(classic(1, false, false, &[]))), Ok(Vec::new()));
    assert_eq!(evaluate::approving_reviews(&classic_one).outcome, Passed);
    let zero_everywhere = facts(
        Ok(Some(classic(0, false, false, &[]))),
        Ok(vec![pull_request_rule(0, false, false)]),
    );
    assert_eq!(
        evaluate::approving_reviews(&zero_everywhere).outcome,
        Failed
    );
    let unprotected = facts(Ok(None), Ok(Vec::new()));
    assert_eq!(evaluate::approving_reviews(&unprotected).outcome, Failed);
    let unread = facts(
        Err(missing_administration()),
        Ok(vec![pull_request_rule(0, false, false)]),
    );
    assert_eq!(
        evaluate::approving_reviews(&unread).outcome,
        InsufficientEvidence
    );
    // A rule that requires one approval passes even while classic protection is unread.
    let rule_enough = facts(
        Err(missing_administration()),
        Ok(vec![pull_request_rule(1, false, false)]),
    );
    assert_eq!(evaluate::approving_reviews(&rule_enough).outcome, Passed);
}

#[test]
fn stale_approvals_pass_with_dismissal_or_last_push_approval_in_any_source() {
    use Outcome::*;
    let classic_dismisses = facts(Ok(Some(classic(1, true, false, &[]))), Ok(Vec::new()));
    assert_eq!(
        evaluate::stale_approvals(&classic_dismisses).outcome,
        Passed
    );
    let mut last_push = pull_request_rule(1, false, false);
    last_push["parameters"]["require_last_push_approval"] = json!(true);
    let rule_last_push = facts(Ok(None), Ok(vec![last_push]));
    assert_eq!(evaluate::stale_approvals(&rule_last_push).outcome, Passed);
    let neither = facts(
        Ok(Some(classic(1, false, false, &[]))),
        Ok(vec![pull_request_rule(1, false, false)]),
    );
    assert_eq!(evaluate::stale_approvals(&neither).outcome, Failed);
    let unread = facts(
        Err(missing_administration()),
        Ok(vec![pull_request_rule(1, false, false)]),
    );
    assert_eq!(
        evaluate::stale_approvals(&unread).outcome,
        InsufficientEvidence
    );
}

#[test]
fn force_push_and_deletion_fail_when_every_source_allows_either() {
    use Outcome::*;
    let blocked = facts(Ok(Some(classic(1, true, true, &[]))), Ok(Vec::new()));
    assert_eq!(evaluate::force_push_and_deletion(&blocked).outcome, Passed);
    let by_rules = facts(
        Ok(None),
        Ok(vec![
            ruleset_rule("non_fast_forward", json!(null)),
            ruleset_rule("deletion", json!(null)),
        ]),
    );
    assert_eq!(evaluate::force_push_and_deletion(&by_rules).outcome, Passed);
    let mut allows_force = classic(1, true, true, &[]);
    allows_force["allow_force_pushes"]["enabled"] = json!(true);
    let force_allowed = facts(
        Ok(Some(allows_force)),
        Ok(vec![ruleset_rule("deletion", json!(null))]),
    );
    assert_eq!(
        evaluate::force_push_and_deletion(&force_allowed).outcome,
        Failed
    );
    // Deletion is blocked by a rule but force pushes depend on unread classic protection.
    let unread = facts(
        Err(missing_administration()),
        Ok(vec![ruleset_rule("deletion", json!(null))]),
    );
    assert_eq!(
        evaluate::force_push_and_deletion(&unread).outcome,
        InsufficientEvidence
    );
}

#[test]
fn status_checks_need_at_least_one_required_check() {
    use Outcome::*;
    let classic_ci = facts(
        Ok(Some(classic(1, true, true, &["ci/test"]))),
        Ok(Vec::new()),
    );
    assert_eq!(evaluate::status_checks(&classic_ci).outcome, Passed);
    let rule_ci = facts(
        Ok(None),
        Ok(vec![ruleset_rule(
            "required_status_checks",
            json!({"required_status_checks": [{"context": "build", "integration_id": 15368}], "strict_required_status_checks_policy": true}),
        )]),
    );
    assert_eq!(evaluate::status_checks(&rule_ci).outcome, Passed);
    let none = facts(
        Ok(Some(classic(1, true, true, &[]))),
        Ok(vec![pull_request_rule(1, true, true)]),
    );
    assert_eq!(evaluate::status_checks(&none).outcome, Failed);
    let unread = facts(
        Ok(Some(classic(1, true, true, &[]))),
        Err(Gap::because(CoverageReason::PaginationGap)),
    );
    assert_eq!(
        evaluate::status_checks(&unread).outcome,
        InsufficientEvidence
    );
}

#[test]
fn code_owner_review_needs_the_requirement_and_a_codeowners_file() {
    use Outcome::*;
    let required = facts(Ok(Some(classic(1, true, true, &[]))), Ok(Vec::new()));
    assert_eq!(evaluate::code_owner_review(&required).outcome, Passed);
    let mut no_file = required.clone();
    no_file.code_owners_file = Ok(false);
    assert_eq!(evaluate::code_owner_review(&no_file).outcome, Failed);
    let not_required = facts(
        Ok(Some(classic(1, true, false, &[]))),
        Ok(vec![pull_request_rule(1, true, false)]),
    );
    assert_eq!(evaluate::code_owner_review(&not_required).outcome, Failed);
    let mut contents_unread = required.clone();
    contents_unread.code_owners_file = Err(Gap::missing(CONTENTS));
    let evaluation = evaluate::code_owner_review(&contents_unread);
    assert_eq!(evaluation.outcome, InsufficientEvidence);
    assert_eq!(evaluation.gaps, vec![Gap::missing(CONTENTS)]);
}

#[test]
fn dependabot_alerts_and_secret_scanning_read_their_own_settings() {
    use Outcome::*;
    let mut on = facts(Ok(None), Ok(Vec::new()));
    assert_eq!(evaluate::dependabot_alerts(&on).outcome, Passed);
    assert_eq!(evaluate::secret_scanning(&on).outcome, Passed);
    on.dependabot_alerts = Ok(false);
    on.secret_scanning = Ok((Some("enabled".to_owned()), Some("disabled".to_owned())));
    assert_eq!(evaluate::dependabot_alerts(&on).outcome, Failed);
    assert_eq!(evaluate::secret_scanning(&on).outcome, Failed);
    on.dependabot_alerts = Err(missing_administration());
    // GitHub hides the statuses from a caller it does not treat as an administrator.
    on.secret_scanning = Ok((None, None));
    assert_eq!(
        evaluate::dependabot_alerts(&on).outcome,
        InsufficientEvidence
    );
    assert_eq!(evaluate::secret_scanning(&on).outcome, InsufficientEvidence);
}

#[test]
fn organization_two_factor_never_fails_on_a_hidden_or_defaulted_value() {
    use Outcome::*;
    let hidden = Gap::missing(ORGANIZATION_ADMINISTRATION);
    let case = |rest, graphql| OrganizationFacts {
        administration: true,
        rest,
        graphql,
    };
    assert_eq!(
        evaluate::organization_two_factor(&case(Ok(Some(true)), None)).outcome,
        Passed
    );
    assert_eq!(
        evaluate::organization_two_factor(&case(Ok(Some(false)), None)).outcome,
        Failed
    );
    assert_eq!(
        evaluate::organization_two_factor(&case(Ok(None), Some(Ok(Some(true))))).outcome,
        Passed
    );
    // A GraphQL false may be a default shown to a non-owner: insufficient, never failed.
    let defaulted = evaluate::organization_two_factor(&case(Ok(None), Some(Ok(Some(false)))));
    assert_eq!(defaulted.outcome, InsufficientEvidence);
    assert_eq!(
        defaulted.gaps,
        vec![Gap::because(CoverageReason::SourceUnavailable)]
    );
    let unread = evaluate::organization_two_factor(&case(
        Err(Gap::because(CoverageReason::SourceUnavailable)),
        None,
    ));
    assert_eq!(unread.outcome, InsufficientEvidence);
    // Without Organization administration no value decides, a REST false included: it may be
    // what GitHub shows someone who is not an owner.
    for (rest, graphql) in [
        (Ok(Some(false)), None),
        (Ok(Some(true)), None),
        (Ok(None), Some(Ok(Some(false)))),
        (Ok(None), Some(Ok(Some(true)))),
    ] {
        let unaccepted = evaluate::organization_two_factor(&OrganizationFacts {
            administration: false,
            rest,
            graphql,
        });
        assert_eq!(unaccepted.outcome, InsufficientEvidence, "{rest:?}");
        assert_eq!(unaccepted.gaps, vec![hidden]);
    }
}

#[test]
fn code_scanning_needs_positive_evidence_without_a_feature_or_plan_refusal() {
    use CodeScanningState::{Off, On};
    use Outcome::*;
    let with = |default_setup, analyses| RepositoryFacts {
        code_scanning: CodeScanning {
            default_setup,
            analyses,
        },
        ..facts(Ok(None), Ok(Vec::new()))
    };
    let decided =
        |default_setup, analyses| evaluate::code_scanning(&with(default_setup, analyses)).outcome;
    let no_administration = Err(missing_administration());
    let no_alerts = Err(Gap::missing(SECURITY_EVENTS));
    assert_eq!(decided(Ok(On), None), Passed);
    // Advanced setup: default setup off, or not readable, and an analysis of the default branch.
    assert_eq!(decided(Ok(Off), Some(Ok(On))), Passed);
    assert_eq!(decided(no_administration, Some(Ok(On))), Passed);
    assert_eq!(decided(Ok(Off), Some(Ok(Off))), InsufficientEvidence);
    for refused in [
        Ok(CodeScanningState::Disabled),
        Ok(CodeScanningState::AdvancedSecurityDisabled),
        Err(Gap::because(CoverageReason::OutOfLicence)),
    ] {
        assert_eq!(decided(refused, Some(Ok(On))), InsufficientEvidence);
    }
    // Either source unread while the other shows nothing on: never a failure, and the gap names
    // what was not read.
    for (default_setup, analyses, gaps) in [
        (
            no_administration,
            Some(Ok(Off)),
            vec![missing_administration()],
        ),
        (
            Ok(Off),
            Some(no_alerts),
            vec![Gap::missing(SECURITY_EVENTS)],
        ),
        (
            no_administration,
            Some(no_alerts),
            vec![missing_administration(), Gap::missing(SECURITY_EVENTS)],
        ),
        (
            Err(Gap::because(CoverageReason::SourceUnavailable)),
            Some(Ok(Off)),
            vec![Gap::because(CoverageReason::SourceUnavailable)],
        ),
    ] {
        let evaluation = evaluate::code_scanning(&with(default_setup, analyses));
        assert_eq!(evaluation.outcome, InsufficientEvidence);
        assert_eq!(evaluation.gaps, gaps);
    }
}

fn account(id: u64, login: &str) -> Account {
    Account {
        id,
        login: login.to_owned(),
    }
}

/// Three members, read in full, and what each two-factor filter returned.
fn members(
    disabled: Result<Vec<Account>, Gap>,
    insecure: Result<Vec<Account>, Gap>,
) -> TwoFactorAccounts {
    TwoFactorAccounts {
        kind: AccountKind::Members,
        all: Ok(vec![
            account(1, "priya-shah"),
            account(2, "tomas-berg"),
            account(3, "amara-okafor"),
        ]),
        disabled,
        insecure,
    }
}

#[test]
fn accounts_without_two_factor_fail_by_name_and_never_pass_on_a_gap_or_an_ignored_filter() {
    use Outcome::*;
    let passed = evaluate::two_factor_accounts(&members(Ok(Vec::new()), Ok(Vec::new())));
    assert_eq!(passed.outcome, Passed);
    assert!(passed.gaps.is_empty());

    // One member without two-factor authentication and one with only an insecure method: the
    // result fails and names each by login and ID, with the filter that returned it.
    let failed = evaluate::two_factor_accounts(&members(
        Ok(vec![account(2, "tomas-berg")]),
        Ok(vec![account(3, "amara-okafor")]),
    ));
    assert_eq!(failed.outcome, Failed);
    let named: Vec<&str> = failed
        .facts
        .iter()
        .map(|(key, _, _)| key.as_str())
        .collect();
    assert!(named.contains(&"member-2fa_disabled-2"), "{named:?}");
    assert!(named.contains(&"member-2fa_insecure-3"), "{named:?}");
    assert!(
        failed
            .facts
            .iter()
            .any(|(_, _, detail)| detail.contains("tomas-berg") && detail.contains("ID 2"))
    );

    // A filter that returned every member may have been ignored: insufficient, never failed.
    let everyone = members(Ok(Vec::new()), Ok(Vec::new())).all;
    let ignored = evaluate::two_factor_accounts(&members(everyone.clone(), Ok(Vec::new())));
    assert_eq!(ignored.outcome, InsufficientEvidence);
    assert_eq!(
        ignored.gaps,
        vec![Gap::because(CoverageReason::SourceUnavailable)]
    );
    let ignored = evaluate::two_factor_accounts(&members(Ok(Vec::new()), everyone));
    assert_eq!(ignored.outcome, InsufficientEvidence);

    // A refused filter, a listing cut short or a permission not accepted: insufficient, even
    // when the other filter named someone.
    for gap in [
        Gap::because(CoverageReason::MissingPermission),
        Gap::because(CoverageReason::PaginationGap),
        Gap::missing(MEMBERS),
    ] {
        let unread =
            evaluate::two_factor_accounts(&members(Ok(vec![account(2, "tomas-berg")]), Err(gap)));
        assert_eq!(unread.outcome, InsufficientEvidence, "{gap:?}");
        assert_eq!(unread.gaps, vec![gap]);
    }
    let mut unlisted = members(Ok(Vec::new()), Ok(Vec::new()));
    unlisted.all = Err(Gap::because(CoverageReason::RateLimit));
    assert_eq!(
        evaluate::two_factor_accounts(&unlisted).outcome,
        InsufficientEvidence
    );

    // An organization with no outside collaborators passes; there is nothing to filter.
    let none = TwoFactorAccounts {
        kind: AccountKind::OutsideCollaborators,
        all: Ok(Vec::new()),
        disabled: Ok(Vec::new()),
        insecure: Ok(Vec::new()),
    };
    assert_eq!(evaluate::two_factor_accounts(&none).outcome, Passed);
}

/// The keys of an evaluation's facts that name one account each.
fn named_accounts(evaluation: &evaluate::Evaluation) -> Vec<&str> {
    evaluation
        .facts
        .iter()
        .map(|(key, _, _)| key.as_str())
        .filter(|key| key.contains("-2fa_"))
        .collect()
}

#[test]
fn an_ignored_or_inconsistent_filter_decides_nothing_and_accuses_no_one() {
    use Outcome::*;
    // A filter that returned every member: no member is named and nothing is counted as without
    // two-factor authentication; the result keeps the listing and the filter that was ignored.
    let everyone = members(Ok(Vec::new()), Ok(Vec::new())).all;
    for ignored in [
        members(everyone.clone(), Ok(Vec::new())),
        members(Ok(Vec::new()), everyone.clone()),
        members(everyone.clone(), everyone.clone()),
    ] {
        let evaluation = evaluate::two_factor_accounts(&ignored);
        assert_eq!(evaluation.outcome, InsufficientEvidence);
        assert_eq!(
            named_accounts(&evaluation),
            Vec::<&str>::new(),
            "{evaluation:?}"
        );
        let keys: Vec<&str> = evaluation
            .facts
            .iter()
            .map(|(key, _, _)| key.as_str())
            .collect();
        assert_eq!(
            keys,
            vec!["member-listing", "member-filter-ignored"],
            "{evaluation:?}"
        );
    }

    // A filtered listing names an account the unfiltered one did not, as when someone joins
    // between the reads: the lists disagree, so nothing is decided and no one is named.
    let joined = evaluate::two_factor_accounts(&members(
        Ok(vec![account(2, "tomas-berg"), account(4, "noor-haddad")]),
        Ok(Vec::new()),
    ));
    assert_eq!(joined.outcome, InsufficientEvidence);
    assert_eq!(named_accounts(&joined), Vec::<&str>::new());
    let collaborators = evaluate::two_factor_accounts(&TwoFactorAccounts {
        kind: AccountKind::OutsideCollaborators,
        all: Ok(Vec::new()),
        disabled: Ok(vec![account(4, "noor-haddad")]),
        insecure: Ok(Vec::new()),
    });
    assert_eq!(collaborators.outcome, InsufficientEvidence);
    assert_eq!(named_accounts(&collaborators), Vec::<&str>::new());
}

#[test]
fn an_account_listed_twice_is_counted_and_named_once() {
    // A member moved from one page to the next between page reads, once under a changed login.
    let mut listed = members(
        Ok(vec![account(2, "tomas-berg"), account(2, "tomas-b")]),
        Ok(Vec::new()),
    );
    listed.all = Ok(vec![
        account(1, "priya-shah"),
        account(2, "tomas-berg"),
        account(2, "tomas-berg"),
        account(3, "amara-okafor"),
    ]);
    let evaluation = evaluate::two_factor_accounts(&listed);
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert_eq!(named_accounts(&evaluation), vec!["member-2fa_disabled-2"]);
    let now = chrono::Utc::now();
    let result = run::result(
        "workspace",
        rules::MEMBERS_TWO_FACTOR,
        Target {
            id: "9001".to_owned(),
            name: "northwind".to_owned(),
        },
        evaluation,
        now,
        now,
    );
    let keys: BTreeSet<&str> = result
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert_eq!(keys.len(), result.observations().len());
}

#[test]
fn each_unread_listing_is_named_with_its_own_reason_once() {
    let mut unread = members(
        Err(Gap::because(CoverageReason::MissingPermission)),
        Err(Gap::because(CoverageReason::RateLimit)),
    );
    unread.all = Err(Gap::because(CoverageReason::RateLimit));
    let evaluation = evaluate::two_factor_accounts(&unread);
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        evaluation.gaps,
        vec![
            Gap::because(CoverageReason::RateLimit),
            Gap::because(CoverageReason::MissingPermission),
        ]
    );
    // One fact per listing that was not read, each with its own reason.
    assert_eq!(evaluation.facts.len(), 3, "{evaluation:?}");
    let details: BTreeSet<&str> = evaluation
        .facts
        .iter()
        .map(|(_, _, detail)| detail.as_str())
        .collect();
    assert_eq!(details.len(), 2, "{evaluation:?}");
}

#[test]
fn an_organization_read_that_timed_out_is_recorded_against_the_organization() {
    let evaluation =
        evaluate::organization_unreadable(Gap::because(CoverageReason::SourceUnavailable));
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    let keys: Vec<&str> = evaluation
        .facts
        .iter()
        .map(|(key, _, _)| key.as_str())
        .collect();
    assert_eq!(keys, vec!["organization"]);
}

#[test]
fn a_recorded_result_never_passes_with_a_gap_and_names_the_permission_to_accept() {
    let unread = facts(Err(missing_administration()), Ok(Vec::new()));
    let target = Target {
        id: "101".to_owned(),
        name: "northwind/payments-api".to_owned(),
    };
    let now = chrono::Utc::now();
    let result = run::result(
        "workspace",
        rules::BRANCH_PROTECTED,
        target.clone(),
        evaluate::branch_protected(&unread),
        now,
        now,
    );
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(result.observations().iter().any(|fact| {
        fact.key == format!("{}{ADMINISTRATION}", run::MISSING_PERMISSION_KEY)
            && fact.detail == ADMINISTRATION
    }));
    // A complete read records the rule's result with complete coverage and no permission.
    let read = facts(Ok(Some(classic(1, true, true, &["ci"]))), Ok(Vec::new()));
    let result = run::result(
        "workspace",
        rules::BRANCH_PROTECTED,
        target,
        evaluate::branch_protected(&read),
        now,
        now,
    );
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(
        !result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );
}

#[test]
fn every_rule_is_in_the_shipped_catalog_and_mapped_to_a_starter_control() {
    let library = crate::control_register::starter_controls::library::require_valid().unwrap();
    for rule in REPOSITORY_RULES
        .iter()
        .chain(&rules::JUDGED_RULES)
        .chain(&rules::ORGANIZATION_RULES)
    {
        let entry = test_catalog::rule_of(rule.version).expect("the rule is shipped");
        assert!(
            entry.starter_entries(library).next().is_some(),
            "{}",
            rule.id
        );
    }
    test_catalog::ensure_shipped_valid().unwrap();
}

#[test]
fn the_shipped_manifest_grants_exactly_the_read_permissions_the_github_rules_use_and_no_webhook() {
    let manifest = manifest::manifest();
    let granted: BTreeMap<String, String> =
        serde_json::from_value(manifest["default_permissions"].clone()).unwrap();
    assert!(granted.values().all(|level| level == "read"), "{granted:?}");
    let used: BTreeSet<String> = test_catalog::SHIPPED
        .iter()
        .filter(|entry| entry.rule.provider == crate::connector_contract::Provider::Github)
        .flat_map(|entry| entry.rule.permissions)
        .map(|permission| permission.trim_end_matches(":read").to_owned())
        .collect();
    assert_eq!(granted.keys().cloned().collect::<BTreeSet<_>>(), used);
    assert!(manifest.get("hook_attributes").is_none(), "{manifest}");
    assert_eq!(manifest["public"], json!(false));
    assert_eq!(manifest["default_events"], json!([]));
}

// ---------------------------------------------------------------------------------------
// Reads against a synthetic GitHub
// ---------------------------------------------------------------------------------------

const REPOSITORY: u64 = 101;
const INSTALLATION_ID: u64 = 2;

#[derive(Default)]
struct GitHub {
    /// The account the installation is on, as GitHub describes it.
    account: Value,
    /// The permissions the installation's owner has accepted.
    accepted: BTreeMap<String, String>,
    /// Paths answered with a status instead of their fixture.
    refused: BTreeMap<String, StatusCode>,
    /// Optional JSON error bodies served for refused paths (for example GitHub's real 403 bodies).
    refused_bodies: BTreeMap<String, Value>,
    /// Every request path, in order, and every token request body.
    requests: Vec<String>,
    token_requests: Vec<Value>,
    two_factor: Value,
    graphql_two_factor: Value,
    /// Classic protection, or `None` for GitHub's 404 "Branch not protected".
    protection: Option<Value>,
    /// The rules for the branch, served across pages of `rules_page` items.
    rules: Vec<Value>,
    codeowners_at: Option<&'static str>,
    dependabot_alerts: bool,
    /// The repository's own `security_and_analysis` block.
    security_and_analysis: Value,
    /// The code security configuration attached to the repository, or `None` for GitHub's
    /// 204 when none is.
    configuration: Option<Value>,
    /// The `state` code scanning default setup reports.
    default_setup: &'static str,
    /// How many code scanning analyses of the default branch exist.
    analyses: usize,
    /// `(id, login, two-factor)` of every member and every outside collaborator; two-factor is
    /// `enabled`, `disabled` or `insecure`.
    members: Vec<(u64, &'static str, &'static str)>,
    outside_collaborators: Vec<(u64, &'static str, &'static str)>,
    /// Whether the listings return every account whatever the filter, as an ignored filter would.
    ignore_filters: bool,
    /// How many accounts each page of a listing holds.
    accounts_per_page: usize,
    /// The permissions of the newest installation token, which the endpoints that need one
    /// check as GitHub does.
    granted: Value,
    /// Held once at the organization read: the first is notified when the read arrives, and the
    /// read answers only once the second is notified.
    hold: Option<(Arc<Notify>, Arc<Notify>)>,
    /// The endpoints that are never answered (`members`, `outside_collaborators` and
    /// `access_tokens`), so a read of one runs into its time limit.
    stalled: BTreeSet<&'static str>,
    /// The stalled endpoints that actually received a request before timing out.
    stalled_hits: BTreeSet<String>,
    /// The open alerts each listing returns; Dependabot's two to a page, by cursor.
    dependabot_open: Vec<Value>,
    code_scanning_open: Vec<Value>,
    secret_open: Vec<Value>,
    /// Whether the Dependabot listing's next link names a page number instead of a cursor.
    broken_cursor: bool,
    /// Whether the code scanning and secret scanning listings name their next page by the
    /// `after` cursor instead of the page number.
    scanning_by_cursor: bool,
    /// The repository's `visibility`.
    visibility: &'static str,
    /// The repository's name on GitHub now, when it was renamed since it was selected.
    renamed: Option<&'static str>,
    /// Organization owners (`role=admin`): `(id, login)`.
    owners: Vec<(u64, &'static str)>,
    /// Organization pending invitations (`GET /orgs/{org}/invitations`).
    invitations: Vec<Value>,
    /// Organization default code security configurations (`GET /orgs/{org}/code-security/configurations/defaults`).
    code_security_defaults: Vec<Value>,
    /// Organization code security configurations (`GET /orgs/{org}/code-security/configurations`).
    code_security_configurations: Vec<Value>,
    /// Attached repositories per code security configuration ID (`GET /orgs/{org}/code-security/configurations/{id}/repositories`).
    code_security_repositories: BTreeMap<u64, Vec<Value>>,
    /// Whether Issues is enabled on the repository (`has_issues` on `GET /repositories/{id}`).
    has_issues: Option<bool>,
    /// Repository issues (`GET /repos/{owner}/{name}/issues`), including any pull requests for filtering tests.
    issues: Vec<Value>,
}

#[derive(Clone)]
struct Synthetic(Arc<Mutex<GitHub>>);

impl Synthetic {
    fn new(accepted: &[&str]) -> Self {
        Self(Arc::new(Mutex::new(GitHub {
            account: json!({"id": 9001, "login": "northwind", "type": "Organization"}),
            accepted: accepted
                .iter()
                .map(|permission| ((*permission).to_owned(), "read".to_owned()))
                .collect(),
            two_factor: json!(true),
            graphql_two_factor: json!(null),
            protection: Some(classic(2, true, true, &["ci/test"])),
            rules: vec![
                pull_request_rule(1, true, true),
                ruleset_rule("non_fast_forward", json!(null)),
                ruleset_rule("deletion", json!(null)),
                ruleset_rule(
                    "required_status_checks",
                    json!({"required_status_checks": [{"context": "build"}]}),
                ),
            ],
            codeowners_at: Some("docs/CODEOWNERS"),
            dependabot_alerts: true,
            security_and_analysis: json!({
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"}
            }),
            default_setup: "configured",
            analyses: 1,
            members: vec![
                (1, "priya-shah", "enabled"),
                (2, "tomas-berg", "enabled"),
                (3, "amara-okafor", "enabled"),
            ],
            outside_collaborators: vec![
                (11, "lena-fischer", "enabled"),
                (12, "jonas-weber", "enabled"),
            ],
            accounts_per_page: 2,
            visibility: "private",
            owners: vec![(1, "priya-shah")],
            has_issues: Some(true),
            ..GitHub::default()
        })))
    }

    fn with<T>(&self, change: impl FnOnce(&mut GitHub) -> T) -> T {
        change(&mut self.0.lock().unwrap())
    }

    fn router(self) -> Router {
        Router::new()
            .route("/app/installations/{id}", get(installation))
            .route("/app/installations/{id}/access_tokens", post(token))
            .route("/repositories/{id}", get(repository))
            .route(
                "/repos/{owner}/{name}/branches/{branch}/protection",
                get(protection),
            )
            .route(
                "/repos/{owner}/{name}/rules/branches/{branch}",
                get(rules_for_branch),
            )
            .route("/repos/{owner}/{name}/contents/{*path}", get(contents))
            .route(
                "/repos/{owner}/{name}/vulnerability-alerts",
                get(vulnerability_alerts),
            )
            .route(
                "/repos/{owner}/{name}/code-security-configuration",
                get(code_security_configuration),
            )
            .route(
                "/repos/{owner}/{name}/code-scanning/default-setup",
                get(default_setup),
            )
            .route(
                "/repos/{owner}/{name}/code-scanning/analyses",
                get(code_scanning_analyses),
            )
            .route(
                "/repos/{owner}/{name}/dependabot/alerts",
                get(dependabot_alerts),
            )
            .route(
                "/repositories/{id}/dependabot/alerts",
                get(dependabot_alerts),
            )
            .route(
                "/repos/{owner}/{name}/code-scanning/alerts",
                get(code_scanning_alerts),
            )
            .route(
                "/repositories/{id}/code-scanning/alerts",
                get(code_scanning_alerts),
            )
            .route(
                "/repos/{owner}/{name}/secret-scanning/alerts",
                get(secret_scanning_alerts),
            )
            .route(
                "/repositories/{id}/secret-scanning/alerts",
                get(secret_scanning_alerts),
            )
            .route("/repos/{owner}/{name}/issues", get(repository_issues))
            .route("/repositories/{id}/issues", get(repository_issues_by_id))
            .route("/orgs/{org}", get(organization))
            .route("/orgs/{org}/{listing}", get(organization_accounts))
            .route(
                "/orgs/{org}/code-security/configurations/defaults",
                get(code_security_defaults),
            )
            .route(
                "/orgs/{org}/code-security/configurations",
                get(code_security_configurations),
            )
            .route(
                "/orgs/{org}/code-security/configurations/{id}/repositories",
                get(code_security_repositories),
            )
            .route("/graphql", post(graphql))
            .route("/app-manifests/{code}/conversions", post(conversion))
            .fallback(|| async { StatusCode::NOT_FOUND })
            .with_state(self)
    }

    /// Never returns when `endpoint` is stalled.
    async fn stall(&self, endpoint: &str) {
        let should_stall = self.with(|github| {
            if github.stalled.contains(endpoint) {
                github.stalled_hits.insert(endpoint.to_owned());
                true
            } else {
                false
            }
        });
        if should_stall {
            std::future::pending::<()>().await;
        }
    }

    /// The status a refused path answers with, recording the request either way.
    fn answer(&self, path: String) -> Option<StatusCode> {
        self.with(|github| {
            github.requests.push(path.clone());
            github.refused.get(&path).copied()
        })
    }

    /// The status and optional JSON body a refused path answers with, recording the request.
    fn answer_response(&self, path: String) -> Option<Response> {
        self.with(|github| {
            github.requests.push(path.clone());
            let status = github.refused.get(&path).copied()?;
            Some(match github.refused_bodies.get(&path) {
                Some(body) => (status, Json(body.clone())).into_response(),
                None => status.into_response(),
            })
        })
    }
}

async fn installation(State(source): State<Synthetic>, Path(id): Path<u64>) -> Response {
    if let Some(status) = source.answer(format!("/app/installations/{id}")) {
        return status.into_response();
    }
    let (account, accepted) =
        source.with(|github| (github.account.clone(), github.accepted.clone()));
    Json(json!({
        "id": id,
        "account": account,
        "permissions": accepted,
    }))
    .into_response()
}

async fn token(State(source): State<Synthetic>, Json(request): Json<Value>) -> Response {
    source.stall("access_tokens").await;
    let accepted = source.with(|github| {
        github.token_requests.push(request.clone());
        github.granted = request["permissions"].clone();
        github.accepted.clone()
    });
    // GitHub refuses a token that asks for a permission the installation has not accepted.
    let asked = request["permissions"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    if asked
        .keys()
        .any(|permission| !accepted.contains_key(permission))
    {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({"token": "settings-token", "permissions": asked})),
    )
        .into_response()
}

async fn repository(State(source): State<Synthetic>, Path(id): Path<u64>) -> Response {
    if let Some(status) = source.answer(format!("/repositories/{id}")) {
        return status.into_response();
    }
    if id != REPOSITORY {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (security_and_analysis, visibility, name, has_issues) = source.with(|github| {
        (
            github.security_and_analysis.clone(),
            github.visibility,
            github.renamed.unwrap_or("payments-api"),
            github.has_issues,
        )
    });
    let mut body = json!({
        "id": REPOSITORY,
        "name": name,
        "full_name": format!("northwind/{name}"),
        "visibility": visibility,
        "owner": {"login": "northwind"},
        "default_branch": "main",
        "security_and_analysis": security_and_analysis
    });
    if let Some(enabled) = has_issues {
        body["has_issues"] = json!(enabled);
    }
    Json(body).into_response()
}

async fn code_security_configuration(State(source): State<Synthetic>) -> Response {
    let path = "/repos/northwind/payments-api/code-security-configuration".to_owned();
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    match source.with(|github| github.configuration.clone()) {
        Some(configuration) => Json(configuration).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn protection(State(source): State<Synthetic>) -> Response {
    let path = "/repos/northwind/payments-api/branches/main/protection".to_owned();
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    match source.with(|github| github.protection.clone()) {
        Some(protection) => Json(protection).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"message": "Branch not protected"})),
        )
            .into_response(),
    }
}

async fn rules_for_branch(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let page: usize = query
        .get("page")
        .and_then(|page| page.parse().ok())
        .unwrap_or(1);
    let path = format!("/repos/northwind/payments-api/rules/branches/main?page={page}");
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
    // Two rules per page, so the reads must follow the Link header to the end.
    let rules = source.with(|github| github.rules.clone());
    let pages = rules.len().div_ceil(2).max(1);
    let items: Vec<Value> = rules.into_iter().skip((page - 1) * 2).take(2).collect();
    let mut response = Json(items).into_response();
    if page < pages {
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let link = format!(
            "<http://{host}/repos/northwind/payments-api/rules/branches/main?per_page=100&page={}>; rel=\"next\", <http://{host}/repos/northwind/payments-api/rules/branches/main?per_page=100&page={pages}>; rel=\"last\"",
            page + 1
        );
        response
            .headers_mut()
            .insert(header::LINK, link.parse().unwrap());
    }
    response
}

async fn contents(
    State(source): State<Synthetic>,
    Path((_, _, path)): Path<(String, String, String)>,
) -> Response {
    let _ = source.answer(format!("/contents/{path}"));
    if source.with(|github| github.codeowners_at) == Some(path.as_str()) {
        Json(json!({"type": "file", "path": path})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn vulnerability_alerts(State(source): State<Synthetic>) -> Response {
    let path = "/repos/northwind/payments-api/vulnerability-alerts".to_owned();
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    if source.with(|github| github.dependabot_alerts) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn organization(State(source): State<Synthetic>, Path(org): Path<String>) -> Response {
    if let Some((reached, release)) = source.with(|github| github.hold.take()) {
        reached.notify_one();
        release.notified().await;
    }
    if let Some(response) = source.answer_response(format!("/orgs/{org}")) {
        return response;
    }
    let two_factor = source.with(|github| github.two_factor.clone());
    Json(json!({"login": org, "id": 9001, "two_factor_requirement_enabled": two_factor}))
        .into_response()
}

async fn default_setup(State(source): State<Synthetic>) -> Response {
    let path = "/repos/northwind/payments-api/code-scanning/default-setup".to_owned();
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    // GitHub reads default setup under Repository "Administration".
    if let Some(refused) = not_accessible(&source, "administration") {
        return refused;
    }
    let state = source.with(|github| github.default_setup);
    Json(json!({"state": state, "languages": ["javascript-typescript"], "query_suite": "default", "schedule": "weekly"}))
        .into_response()
}

async fn code_scanning_analyses(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let path = "/repos/northwind/payments-api/code-scanning/analyses".to_owned();
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    // GitHub lists the analyses under Repository "Code scanning alerts".
    if let Some(refused) = not_accessible(&source, "security_events") {
        return refused;
    }
    assert_eq!(
        query.get("ref").map(String::as_str),
        Some("refs/heads/main")
    );
    match source.with(|github| github.analyses) {
        0 => (
            StatusCode::NOT_FOUND,
            Json(json!({"message": "no analysis found"})),
        )
            .into_response(),
        count => Json(
            (0..count)
                .map(|id| json!({"id": id + 1, "ref": "refs/heads/main", "tool": {"name": "CodeQL"}}))
                .collect::<Vec<_>>(),
        )
        .into_response(),
    }
}

/// The repository's open Dependabot alerts, two to a page, paged by the `after` cursor.
async fn dependabot_alerts(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    source.stall("dependabot-alerts").await;
    let state = query.get("state").cloned().unwrap_or_default();
    let after = query.get("after").cloned().unwrap_or_default();
    let path =
        format!("/repos/northwind/payments-api/dependabot/alerts?state={state}&after={after}");
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    if let Some(refused) = not_accessible(&source, "vulnerability_alerts") {
        return refused;
    }
    let (alerts, broken) =
        source.with(|github| (github.dependabot_open.clone(), github.broken_cursor));
    let start: usize = after
        .strip_prefix('c')
        .and_then(|start| start.parse().ok())
        .unwrap_or(0);
    let items: Vec<Value> = alerts.iter().skip(start).take(2).cloned().collect();
    let mut response = Json(items).into_response();
    if start + 2 < alerts.len() {
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let next = if broken {
            format!("page={}", start / 2 + 2)
        } else {
            format!("after=c{}", start + 2)
        };
        let link = format!(
            "<http://{host}/repositories/{REPOSITORY}/dependabot/alerts?state={state}&per_page=100&{next}>; rel=\"next\""
        );
        response
            .headers_mut()
            .insert(header::LINK, link.parse().unwrap());
    }
    response
}

/// One page of `alerts`, two to a page, with the link to the next page by page number or, with
/// `by_cursor`, by the `after` cursor, as GitHub documents both for the scanning listings.
fn alert_page(
    alerts: &[Value],
    query: &BTreeMap<String, String>,
    headers: &HeaderMap,
    path: &str,
    by_cursor: bool,
) -> Response {
    let start: usize = match (query.get("after"), query.get("page")) {
        (Some(after), _) => after
            .strip_prefix('c')
            .and_then(|start| start.parse().ok())
            .unwrap(),
        (None, Some(page)) => (page.parse::<usize>().unwrap() - 1) * 2,
        (None, None) => 0,
    };
    let items: Vec<Value> = alerts.iter().skip(start).take(2).cloned().collect();
    let mut response = Json(items).into_response();
    if start + 2 < alerts.len() {
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let mut params: Vec<(&str, String)> = query
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "after" | "page" | "per_page"))
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        params.push(("per_page", "100".to_owned()));
        if by_cursor {
            params.push(("after", format!("c{}", start + 2)));
        } else {
            params.push(("page", (start / 2 + 2).to_string()));
        }
        let next = Url::parse_with_params(&format!("http://{host}{path}"), &params).unwrap();
        let link = format!("<{next}>; rel=\"next\"");
        response
            .headers_mut()
            .insert(header::LINK, link.parse().unwrap());
    }
    response
}

async fn code_scanning_alerts(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    source.stall("code-scanning-alerts").await;
    let state = query.get("state").cloned().unwrap_or_default();
    let reference = query.get("ref").cloned().unwrap_or_default();
    let path =
        format!("/repos/northwind/payments-api/code-scanning/alerts?state={state}&ref={reference}");
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    if let Some(refused) = not_accessible(&source, "security_events") {
        return refused;
    }
    let (alerts, by_cursor) =
        source.with(|github| (github.code_scanning_open.clone(), github.scanning_by_cursor));
    alert_page(
        &alerts,
        &query,
        &headers,
        "/repositories/101/code-scanning/alerts",
        by_cursor,
    )
}

async fn secret_scanning_alerts(
    State(source): State<Synthetic>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    source.stall("secret-scanning-alerts").await;
    let state = query.get("state").cloned().unwrap_or_default();
    let hidden = query.get("hide_secret").cloned().unwrap_or_default();
    let path = format!(
        "/repos/northwind/payments-api/secret-scanning/alerts?state={state}&hide_secret={hidden}"
    );
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    if let Some(refused) = not_accessible(&source, "secret_scanning_alerts") {
        return refused;
    }
    let (alerts, by_cursor) =
        source.with(|github| (github.secret_open.clone(), github.scanning_by_cursor));
    alert_page(
        &alerts,
        &query,
        &headers,
        "/repositories/101/secret-scanning/alerts",
        by_cursor,
    )
}

/// GitHub's answer to a read whose permission the token does not carry.
fn not_accessible(source: &Synthetic, permission: &str) -> Option<Response> {
    let granted = source.with(|github| github.granted.get(permission).is_some());
    (!granted).then(|| {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"message": "Resource not accessible by integration"})),
        )
            .into_response()
    })
}

/// An organization's members (filtered by two-factor authentication or `role=admin`),
/// outside collaborators, or pending invitations, served `accounts_per_page` to a page,
/// so the reads must follow the Link header to the end.
async fn organization_accounts(
    State(source): State<Synthetic>,
    Path((org, listing)): Path<(String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let page: usize = query
        .get("page")
        .and_then(|page| page.parse().ok())
        .unwrap_or(1);
    if listing == "members" && query.get("role").map(String::as_str) == Some("admin") {
        source.stall("owners").await;
        if let Some(status) = source.answer(format!("/orgs/{org}/members?role=admin&page={page}")) {
            return status.into_response();
        }
        assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
        if let Some(refused) = not_accessible(&source, MEMBERS) {
            return refused;
        }
        let (owners, per_page) =
            source.with(|github| (github.owners.clone(), github.accounts_per_page));
        let listed: Vec<Value> = owners
            .into_iter()
            .map(|(id, login)| json!({"id": id, "login": login, "type": "User"}))
            .collect();
        let pages = listed.len().div_ceil(per_page).max(1);
        let items: Vec<Value> = listed
            .into_iter()
            .skip((page - 1) * per_page)
            .take(per_page)
            .collect();
        let mut response = Json(items).into_response();
        if page < pages {
            let host = headers[header::HOST].to_str().unwrap().to_owned();
            let link = format!(
                "<http://{host}/orgs/{org}/members?role=admin&per_page=100&page={}>; rel=\"next\"",
                page + 1
            );
            response
                .headers_mut()
                .insert(header::LINK, link.parse().unwrap());
        }
        return response;
    }
    if listing == "invitations" {
        source.stall("invitations").await;
        if let Some(status) = source.answer(format!("/orgs/{org}/invitations?page={page}")) {
            return status.into_response();
        }
        assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
        if let Some(refused) = not_accessible(&source, MEMBERS) {
            return refused;
        }
        let (invitations, per_page) =
            source.with(|github| (github.invitations.clone(), github.accounts_per_page));
        let pages = invitations.len().div_ceil(per_page).max(1);
        let items: Vec<Value> = invitations
            .into_iter()
            .skip((page - 1) * per_page)
            .take(per_page)
            .collect();
        let mut response = Json(items).into_response();
        if page < pages {
            let host = headers[header::HOST].to_str().unwrap().to_owned();
            let link = format!(
                "<http://{host}/orgs/{org}/invitations?per_page=100&page={}>; rel=\"next\"",
                page + 1
            );
            response
                .headers_mut()
                .insert(header::LINK, link.parse().unwrap());
        }
        return response;
    }
    source.stall(&listing).await;
    let filter = query
        .get("filter")
        .cloned()
        .unwrap_or_else(|| "all".to_owned());
    if let Some(status) =
        source.answer(format!("/orgs/{org}/{listing}?filter={filter}&page={page}"))
    {
        return status.into_response();
    }
    assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
    let (accounts, ignore_filters, per_page) = source.with(|github| {
        let accounts = match listing.as_str() {
            "members" => github.members.clone(),
            "outside_collaborators" => github.outside_collaborators.clone(),
            _ => Vec::new(),
        };
        (accounts, github.ignore_filters, github.accounts_per_page)
    });
    let listed: Vec<Value> = accounts
        .into_iter()
        .filter(|(_, _, two_factor)| {
            ignore_filters
                || match filter.as_str() {
                    "all" => true,
                    "2fa_disabled" => *two_factor == "disabled",
                    "2fa_insecure" => *two_factor == "insecure",
                    _ => false,
                }
        })
        .map(|(id, login, _)| json!({"id": id, "login": login, "type": "User"}))
        .collect();
    let pages = listed.len().div_ceil(per_page).max(1);
    let items: Vec<Value> = listed
        .into_iter()
        .skip((page - 1) * per_page)
        .take(per_page)
        .collect();
    let mut response = Json(items).into_response();
    if page < pages {
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let link = format!(
            "<http://{host}/orgs/{org}/{listing}?filter={filter}&per_page=100&page={}>; rel=\"next\"",
            page + 1
        );
        response
            .headers_mut()
            .insert(header::LINK, link.parse().unwrap());
    }
    response
}

async fn code_security_defaults(
    State(source): State<Synthetic>,
    Path(org): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    source.stall("code-security-defaults").await;
    let page: usize = query
        .get("page")
        .and_then(|page| page.parse().ok())
        .unwrap_or(1);
    if let Some(response) = source.answer_response(format!(
        "/orgs/{org}/code-security/configurations/defaults?page={page}"
    )) {
        return response;
    }
    assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
    if let Some(refused) = not_accessible(&source, ORGANIZATION_ADMINISTRATION) {
        return refused;
    }
    let items = source.with(|github| github.code_security_defaults.clone());
    alert_page(
        &items,
        &query,
        &headers,
        &format!("/orgs/{org}/code-security/configurations/defaults"),
        false,
    )
}

async fn code_security_configurations(
    State(source): State<Synthetic>,
    Path(org): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    source.stall("code-security-configurations").await;
    assert!(
        !query.contains_key("page"),
        "code security configurations endpoint documents cursor-only pagination: {query:?}"
    );
    let after = query.get("after").cloned().unwrap_or_default();
    if let Some(response) = source.answer_response(format!(
        "/orgs/{org}/code-security/configurations?after={after}"
    )) {
        return response;
    }
    assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
    if let Some(refused) = not_accessible(&source, ORGANIZATION_ADMINISTRATION) {
        return refused;
    }
    let items = source.with(|github| github.code_security_configurations.clone());
    alert_page(
        &items,
        &query,
        &headers,
        &format!("/orgs/{org}/code-security/configurations"),
        true,
    )
}

async fn code_security_repositories(
    State(source): State<Synthetic>,
    Path((org, id)): Path<(String, u64)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    source.stall("code-security-repositories").await;
    assert_eq!(
        query.get("status").map(String::as_str),
        Some("all"),
        "code security repositories listing must request status=all: {query:?}"
    );
    assert!(
        !query.contains_key("page"),
        "code security repositories endpoint documents cursor-only pagination: {query:?}"
    );
    let status_param = query.get("status").cloned().unwrap_or_default();
    let after = query.get("after").cloned().unwrap_or_default();
    if let Some(response) = source.answer_response(format!(
        "/orgs/{org}/code-security/configurations/{id}/repositories?status={status_param}&after={after}"
    )) {
        return response;
    }
    assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
    if let Some(refused) = not_accessible(&source, ORGANIZATION_ADMINISTRATION) {
        return refused;
    }
    let items = source.with(|github| {
        github
            .code_security_repositories
            .get(&id)
            .cloned()
            .unwrap_or_default()
    });
    alert_page(
        &items,
        &query,
        &headers,
        &format!("/orgs/{org}/code-security/configurations/{id}/repositories"),
        true,
    )
}

async fn repository_issues_by_id(
    State(source): State<Synthetic>,
    Path(id): Path<u64>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(id, REPOSITORY);
    let name = source.with(|github| github.renamed.unwrap_or("payments-api").to_owned());
    repository_issues_inner(source, "northwind".to_owned(), name, query, headers).await
}

async fn repository_issues(
    State(source): State<Synthetic>,
    Path((owner, name)): Path<(String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    repository_issues_inner(source, owner, name, query, headers).await
}

async fn repository_issues_inner(
    source: Synthetic,
    owner: String,
    name: String,
    query: BTreeMap<String, String>,
    headers: HeaderMap,
) -> Response {
    source.stall("issues").await;
    let labels = query.get("labels").cloned().unwrap_or_default();
    let state = query
        .get("state")
        .cloned()
        .unwrap_or_else(|| "open".to_owned());
    let (start, path) = match (query.get("after"), query.get("page")) {
        (None, None) => (
            0usize,
            format!("/repos/{owner}/{name}/issues?labels={labels}&state={state}&page=1"),
        ),
        (Some(after), Some(page)) => {
            let start = after
                .strip_prefix('c')
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap();
            (
                start,
                format!(
                    "/repos/{owner}/{name}/issues?labels={labels}&state={state}&after={after}&page={page}"
                ),
            )
        }
        (Some(after), None) => {
            let start = after
                .strip_prefix('c')
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap();
            (
                start,
                format!("/repos/{owner}/{name}/issues?labels={labels}&state={state}&after={after}"),
            )
        }
        (None, Some(page)) => {
            let page_num = page.parse::<usize>().unwrap();
            (
                (page_num - 1) * 2,
                format!("/repos/{owner}/{name}/issues?labels={labels}&state={state}&page={page}"),
            )
        }
    };
    if let Some(response) = source.answer_response(path) {
        return response;
    }
    assert_eq!(headers[header::AUTHORIZATION], "Bearer settings-token");
    if let Some(refused) = not_accessible(&source, "issues") {
        return refused;
    }
    if source.with(|github| github.has_issues) == Some(false) {
        return (
            StatusCode::GONE,
            Json(json!({"message": "Issues has been disabled in this repository."})),
        )
            .into_response();
    }
    let since = query
        .get("since")
        .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&chrono::Utc));
    let required_labels: Vec<String> = if labels.is_empty() {
        Vec::new()
    } else {
        labels
            .split(',')
            .map(|label| label.trim().to_ascii_lowercase())
            .filter(|label| !label.is_empty())
            .collect()
    };
    let issues = source.with(|github| github.issues.clone());
    let filtered: Vec<Value> = issues
        .into_iter()
        .filter(|issue| {
            let issue_state = issue.get("state").and_then(Value::as_str).unwrap_or("");
            let state_ok = state == "all" || issue_state == state;
            if !state_ok {
                return false;
            }
            if let Some(since) = since {
                let updated = issue
                    .get("updated_at")
                    .or_else(|| issue.get("closed_at"))
                    .or_else(|| issue.get("created_at"))
                    .and_then(Value::as_str)
                    .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                    .map(|dt| dt.with_timezone(&chrono::Utc));
                if updated.is_some_and(|dt| dt < since) {
                    return false;
                }
            }
            if !required_labels.is_empty() {
                let issue_labels: Vec<String> = issue
                    .get("labels")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| {
                                item.as_str()
                                    .or_else(|| item.get("name").and_then(Value::as_str))
                                    .map(|s| s.trim().to_ascii_lowercase())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !required_labels
                    .iter()
                    .all(|wanted| issue_labels.iter().any(|present| present == wanted))
                {
                    return false;
                }
            }
            true
        })
        .collect();
    let items: Vec<Value> = filtered.iter().skip(start).take(2).cloned().collect();
    let mut response = Json(items).into_response();
    if start + 2 < filtered.len() {
        let host = headers[header::HOST].to_str().unwrap().to_owned();
        let mut params: Vec<(&str, String)> =
            vec![("state", state), ("per_page", "100".to_owned())];
        if start == 0 {
            // Live api.github.com emits both `after` and `page=2` on page 1 of `/issues`,
            // then cursor-only links on page 2+.
            params.push(("after", "c2".to_owned()));
            params.push(("page", "2".to_owned()));
        } else {
            params.push(("after", format!("c{}", start + 2)));
        }
        if !labels.is_empty() {
            params.push(("labels", labels));
        }
        if let Some(raw_since) = query.get("since") {
            params.push(("since", raw_since.clone()));
        }
        let next = Url::parse_with_params(
            &format!("http://{host}/repositories/{REPOSITORY}/issues"),
            &params,
        )
        .unwrap();
        let link = format!("<{next}>; rel=\"next\"");
        response
            .headers_mut()
            .insert(header::LINK, link.parse().unwrap());
    }
    response
}

async fn graphql(State(source): State<Synthetic>) -> Json<Value> {
    let _ = source.answer("/graphql".to_owned());
    let value = source.with(|github| github.graphql_two_factor.clone());
    Json(json!({"data": {"organization": {"requiresTwoFactorAuthentication": value}}}))
}

async fn conversion(Path(code): Path<String>) -> Response {
    if code != "fresh" {
        return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "id": 31337, "slug": "open-compliance-northwind", "name": "Open Compliance Northwind",
            "html_url": "https://github.com/apps/open-compliance-northwind",
            "owner": {"login": "northwind"}, "pem": "-----BEGIN RSA PRIVATE KEY-----\nsynthetic\n-----END RSA PRIVATE KEY-----\n",
            "webhook_secret": null, "client_id": "Iv1.synthetic", "client_secret": "synthetic"
        })),
    )
        .into_response()
}

fn private_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

async fn serve(
    source: &Synthetic,
) -> (GitHubTransport, AppCredentials, tokio::task::JoinHandle<()>) {
    serve_installation(source, INSTALLATION_ID).await
}

/// The synthetic GitHub, with credentials for the installation `installation`.
async fn serve_installation(
    source: &Synthetic,
    installation: u64,
) -> (GitHubTransport, AppCredentials, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let routes = source.clone().router();
    let server = tokio::spawn(async move {
        axum::serve(listener, routes).await.unwrap();
    });
    let credentials = AppCredentials::new(
        NonZeroU64::MIN,
        NonZeroU64::new(installation).unwrap(),
        &private_key(),
    )
    .unwrap();
    (GitHubTransport::with_api(api).unwrap(), credentials, server)
}

const ALL: [&str; 6] = [
    "metadata",
    ADMINISTRATION,
    CONTENTS,
    ORGANIZATION_ADMINISTRATION,
    MEMBERS,
    SECURITY_EVENTS,
];

/// Every permission the GitHub rules read with, the alert listings' and issues' included.
const EVERY: [&str; 9] = [
    "metadata",
    ADMINISTRATION,
    CONTENTS,
    ORGANIZATION_ADMINISTRATION,
    MEMBERS,
    SECURITY_EVENTS,
    rules::VULNERABILITY_ALERTS,
    rules::SECRET_SCANNING_ALERTS,
    rules::ISSUES,
];

async fn read(
    source: &Synthetic,
) -> (
    Installation,
    Result<RepositoryFacts, Gap>,
    OrganizationFacts,
) {
    read_within(source, UNLIMITED).await
}

/// The same, with `limit` as the time the repository's settings and each alert listing have.
async fn read_within(
    source: &Synthetic,
    limit: Duration,
) -> (
    Installation,
    Result<RepositoryFacts, Gap>,
    OrganizationFacts,
) {
    let (transport, credentials, server) = serve(source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let reading = collect::repository(
        &transport,
        &credentials,
        &installation,
        NonZeroU64::new(REPOSITORY).unwrap(),
        limit,
    );
    let repository = if limit == UNLIMITED {
        reading.await
    } else {
        guarded(reading).await
    };
    let organization = collect::organization(&transport, &credentials, &installation).await;
    server.abort();
    (installation, repository, organization)
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn a_fully_accepted_installation_reads_every_source_through_every_page() {
    let source = Synthetic::new(&ALL);
    let (installation, repository, organization) = read(&source).await;
    assert!(installation.organization);
    let facts = repository.unwrap();
    // Four rules arrive on two pages; the second page is read.
    let BranchRules::Rules(ref listed_rules) = *facts.rules.as_ref().unwrap() else {
        panic!("expected rules listing: {:?}", facts.rules);
    };
    assert_eq!(listed_rules.len(), 4);
    assert_eq!(facts.code_owners_file, Ok(true));
    assert_eq!(
        outcomes(&facts),
        vec![Outcome::Passed; REPOSITORY_RULES.len()]
    );
    assert_eq!(
        evaluate::organization_two_factor(&organization).outcome,
        Outcome::Passed
    );
    source.with(|github| {
        assert!(github.requests.iter().any(|path| path.ends_with("page=2")));
        // The repository token names the one repository and asks only for read permissions.
        let repository_token = &github.token_requests[0];
        assert_eq!(repository_token["repository_ids"], json!([REPOSITORY]));
        assert!(
            repository_token["permissions"]
                .as_object()
                .unwrap()
                .values()
                .all(|level| level == "read")
        );
        // The organization was confirmed by REST alone.
        assert!(!github.requests.iter().any(|path| path == "/graphql"));
    });
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn an_unaccepted_permission_is_never_requested_and_is_named_as_the_gap() {
    // The installation predates the settings tests: only the pull request permissions.
    let source = Synthetic::new(&["metadata", "pull_requests"]);
    let (_, repository, organization) = read(&source).await;
    let facts = repository.unwrap();
    assert_eq!(facts.protection, Err(missing_administration()));
    assert_eq!(facts.dependabot_alerts, Err(missing_administration()));
    assert_eq!(facts.code_owners_file, Err(Gap::missing(CONTENTS)));
    let evaluations = evaluate::repository(&facts);
    // The rules for the branch need only metadata, so protection still passes on them.
    assert_eq!(evaluations[0].outcome, Outcome::Passed);
    assert_eq!(evaluations[6].outcome, Outcome::InsufficientEvidence);
    assert_eq!(evaluations[6].gaps, vec![missing_administration()]);
    // Without the organization permission no value decides, not even a REST false GitHub may
    // show someone who is not an owner, and the organization is not read at all.
    let evaluation = evaluate::organization_two_factor(&organization);
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        evaluation.gaps,
        vec![Gap::missing(ORGANIZATION_ADMINISTRATION)]
    );
    source.with(|github| github.two_factor = json!(false));
    let (_, _, organization_false) = read(&source).await;
    let evaluation = evaluate::organization_two_factor(&organization_false);
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        evaluation.gaps,
        vec![Gap::missing(ORGANIZATION_ADMINISTRATION)]
    );
    source.with(|github| {
        assert!(
            !github
                .requests
                .iter()
                .any(|path| path.ends_with("/protection")
                    || path.ends_with("/vulnerability-alerts")
                    || path.starts_with("/contents/")
                    || path.starts_with("/orgs/")
                    || path == "/graphql")
        );
        for request in &github.token_requests {
            let asked = request["permissions"].as_object().unwrap();
            assert!(
                asked.keys().all(|permission| permission == "metadata"),
                "{request}"
            );
        }
    });
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn refused_rate_limited_and_unprotected_answers_keep_their_meaning() {
    let source = Synthetic::new(&ALL);
    source.with(|github| {
        github.protection = None;
        github.rules.clear();
        github.dependabot_alerts = false;
        github.codeowners_at = None;
    });
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    // 404 from the protection call with no rule is a real "not protected".
    assert_eq!(evaluate::branch_protected(&facts).outcome, Outcome::Failed);
    assert_eq!(evaluate::dependabot_alerts(&facts).outcome, Outcome::Failed);
    assert_eq!(facts.code_owners_file, Ok(false));

    // The same with the rules refused or rate limited is insufficient evidence.
    source.with(|github| {
        github.refused.insert(
            "/repos/northwind/payments-api/rules/branches/main?page=1".to_owned(),
            StatusCode::FORBIDDEN,
        );
    });
    let (_, repository, _) = read(&source).await;
    let evaluation = evaluate::branch_protected(&repository.unwrap());
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        evaluation.gaps,
        vec![Gap::because(CoverageReason::MissingPermission)]
    );
    source.with(|github| {
        github.refused.insert(
            "/repos/northwind/payments-api/rules/branches/main?page=1".to_owned(),
            StatusCode::TOO_MANY_REQUESTS,
        );
    });
    let (_, repository, _) = read(&source).await;
    let evaluation = evaluate::branch_protected(&repository.unwrap());
    assert_eq!(
        evaluation.gaps,
        vec![Gap::because(CoverageReason::RateLimit)]
    );

    // A repository the token cannot read leaves every repository rule insufficient.
    source.with(|github| {
        github
            .refused
            .insert(format!("/repositories/{REPOSITORY}"), StatusCode::FORBIDDEN);
    });
    let (_, repository, _) = read(&source).await;
    assert_eq!(
        repository,
        Err(Gap::because(CoverageReason::MissingPermission))
    );
}

/// The secret scanning statuses read for a repository that shows `shown` in its own
/// `security_and_analysis` block and has `configuration` attached, and the rule's outcome.
async fn secret_scanning_read(
    source: &Synthetic,
    shown: Value,
    configuration: Option<Value>,
) -> ((Option<String>, Option<String>), Outcome) {
    source.with(|github| {
        github.security_and_analysis = shown;
        github.configuration = configuration;
    });
    let (_, repository, _) = read(source).await;
    let facts = repository.unwrap();
    let outcome = evaluate::secret_scanning(&facts).outcome;
    (facts.secret_scanning.unwrap(), outcome)
}

fn attached(status: &str, scanning: &str, push: &str) -> Option<Value> {
    Some(json!({
        "status": status,
        "configuration": {
            "id": 7, "name": "Northwind default", "enforcement": "enforced",
            "secret_scanning": scanning, "secret_scanning_push_protection": push
        }
    }))
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn secret_scanning_takes_a_code_security_configuration_only_where_github_applied_it() {
    use Outcome::*;
    let source = Synthetic::new(&ALL);
    let enabled = Some("enabled".to_owned());
    let disabled = Some("disabled".to_owned());
    // The repository shows no status, and the configuration was not applied to it: GitHub could
    // not attach it (for example without a Secret Protection licence), or is still applying it.
    for status in ["failed", "attaching", "updating", "detached", "removed"] {
        let read =
            secret_scanning_read(&source, json!(null), attached(status, "enabled", "enabled"))
                .await;
        assert_eq!(read, ((None, None), InsufficientEvidence), "{status}");
    }
    // An applied configuration fills both statuses.
    for status in ["attached", "enforced", "enterprise_enforced"] {
        let read =
            secret_scanning_read(&source, json!(null), attached(status, "enabled", "enabled"))
                .await;
        assert_eq!(
            read,
            ((enabled.clone(), enabled.clone()), Passed),
            "{status}"
        );
    }
    let enforced_off = secret_scanning_read(
        &source,
        json!(null),
        attached("enforced", "disabled", "enabled"),
    )
    .await;
    assert_eq!(enforced_off, ((disabled.clone(), enabled.clone()), Failed));
    // A configuration that leaves the settings as they are decides nothing.
    let not_set = secret_scanning_read(
        &source,
        json!(null),
        attached("attached", "not_set", "not_set"),
    )
    .await;
    assert_eq!(not_set.1, InsufficientEvidence);
    // The repository shows one status and the configuration disagrees: the repository's own
    // status wins, and the configuration fills only the one it did not show.
    let repository_on = secret_scanning_read(
        &source,
        json!({"secret_scanning": {"status": "enabled"}}),
        attached("attached", "disabled", "enabled"),
    )
    .await;
    assert_eq!(repository_on, ((enabled.clone(), enabled.clone()), Passed));
    let repository_off = secret_scanning_read(
        &source,
        json!({"secret_scanning_push_protection": {"status": "disabled"}}),
        attached("enforced", "enabled", "enabled"),
    )
    .await;
    assert_eq!(repository_off, ((enabled.clone(), disabled), Failed));
    // One status shown and no configuration attached: insufficient, never a pass.
    let partial = secret_scanning_read(
        &source,
        json!({"secret_scanning": {"status": "enabled"}}),
        None,
    )
    .await;
    assert_eq!(partial, ((enabled, None), InsufficientEvidence));
}

/// A read that must finish has no time limit.
const UNLIMITED: Duration = Duration::MAX;
/// The time limit of a multi-request read that must run into it, in place of the 30 seconds a run
/// gives each, with headroom for debug-mode RS256 signing and sequential loopback requests.
const READ_LIMIT: Duration = Duration::from_millis(600);
/// The shorter time limit for single-endpoint stall tests that only sign one token before
/// stalling.
const STALL_READ_LIMIT: Duration = Duration::from_millis(400);
/// How long a test waits for a read that must run into its time limit. A limit that is gone
/// fails the test at this bound instead of hanging it, before the transport's own 10 seconds
/// per request could end the read.
const GUARD: Duration = Duration::from_secs(5);

async fn guarded<T>(read: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(GUARD, read)
        .await
        .expect("the read did not end on its time limit")
}

/// The members and outside collaborators the synthetic GitHub lists, as the run reads them.
async fn read_accounts(source: &Synthetic) -> Vec<TwoFactorAccounts> {
    read_accounts_within(source, UNLIMITED).await
}

/// The same, with `limit` as the time each read has.
async fn read_accounts_within(source: &Synthetic, limit: Duration) -> Vec<TwoFactorAccounts> {
    let (transport, credentials, server) = serve(source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let read = guarded(collect::two_factor_accounts(
        &transport,
        &credentials,
        &installation,
        limit,
    ))
    .await;
    server.abort();
    read
}

fn account_outcomes(read: &[TwoFactorAccounts]) -> Vec<Outcome> {
    read.iter()
        .map(|accounts| evaluate::two_factor_accounts(accounts).outcome)
        .collect()
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn the_two_factor_listings_read_every_page_of_each_filter_with_a_members_token() {
    use Outcome::*;
    let source = Synthetic::new(&ALL);
    let read = read_accounts(&source).await;
    assert_eq!(read[0].kind, AccountKind::Members);
    assert_eq!(read[1].kind, AccountKind::OutsideCollaborators);
    // Three members arrive on two pages; the second page is read.
    assert_eq!(read[0].all.as_ref().unwrap().len(), 3);
    assert_eq!(account_outcomes(&read), vec![Passed, Passed]);
    source.with(|github| {
        for filter in ["all", "2fa_disabled", "2fa_insecure"] {
            for listing in ["members", "outside_collaborators"] {
                let path = format!("/orgs/northwind/{listing}?filter={filter}&page=1");
                assert!(github.requests.contains(&path), "{path}");
            }
        }
        assert!(
            github
                .requests
                .contains(&"/orgs/northwind/members?filter=all&page=2".to_owned())
        );
        // The token asks for Members (read) alone, for no repository.
        let token = github.token_requests.last().unwrap();
        assert_eq!(token["permissions"], json!({"members": "read"}));
        assert!(token.get("repository_ids").is_none());
    });

    // A member without two-factor authentication and a collaborator with only an insecure
    // method: both fail, each naming the account.
    source.with(|github| {
        github.members[1].2 = "disabled";
        github.outside_collaborators[0].2 = "insecure";
    });
    let read = read_accounts(&source).await;
    assert_eq!(account_outcomes(&read), vec![Failed, Failed]);
    assert_eq!(
        read[0].disabled.as_ref().unwrap(),
        &vec![account(2, "tomas-berg")]
    );
    assert_eq!(
        read[1].insecure.as_ref().unwrap(),
        &vec![account(11, "lena-fischer")]
    );

    // GitHub ignores the filters: every listing returns everyone, and nothing is decided.
    source.with(|github| github.ignore_filters = true);
    let read = read_accounts(&source).await;
    assert_eq!(
        account_outcomes(&read),
        vec![InsufficientEvidence, InsufficientEvidence]
    );
    source.with(|github| github.ignore_filters = false);

    // The owner-only filter refused, or a later page rate limited: insufficient with its reason,
    // and the other listing is still decided.
    source.with(|github| {
        github.refused.insert(
            "/orgs/northwind/members?filter=2fa_insecure&page=1".to_owned(),
            StatusCode::FORBIDDEN,
        );
    });
    let read = read_accounts(&source).await;
    let members = evaluate::two_factor_accounts(&read[0]);
    assert_eq!(members.outcome, InsufficientEvidence);
    assert_eq!(members.gaps[0].reason, CoverageReason::MissingPermission);
    assert!(members.facts[0].2.contains("Members (read)"));
    assert_eq!(account_outcomes(&read)[1], Failed);
    source.with(|github| {
        github.refused.clear();
        github.refused.insert(
            "/orgs/northwind/members?filter=all&page=2".to_owned(),
            StatusCode::TOO_MANY_REQUESTS,
        );
    });
    let read = read_accounts(&source).await;
    assert_eq!(
        evaluate::two_factor_accounts(&read[0]).gaps,
        vec![Gap::because(CoverageReason::RateLimit)]
    );
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn without_members_accepted_no_account_is_listed_and_the_gap_names_the_permission() {
    let source = Synthetic::new(&["metadata", ORGANIZATION_ADMINISTRATION]);
    let read = read_accounts(&source).await;
    for accounts in &read {
        let evaluation = evaluate::two_factor_accounts(accounts);
        assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
        assert_eq!(evaluation.gaps, vec![Gap::missing(MEMBERS)]);
    }
    source.with(|github| {
        assert!(
            !github
                .requests
                .iter()
                .any(|path| path.contains("members") || path.contains("outside_collaborators"))
        );
        assert!(github.token_requests.is_empty());
    });
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn a_listing_that_runs_out_of_time_leaves_the_other_kind_of_account_read() {
    use Outcome::*;
    let source = Synthetic::new(&ALL);
    for (stalled, slow) in [("members", 0), ("outside_collaborators", 1)] {
        source.with(|github| {
            github.stalled = BTreeSet::from([stalled]);
            github.stalled_hits.clear();
        });
        let read = read_accounts_within(&source, READ_LIMIT).await;
        assert!(
            source.with(|github| github.stalled_hits.contains(stalled)),
            "{stalled} endpoint was never reached before READ_LIMIT expired"
        );
        for (index, accounts) in read.iter().enumerate() {
            let evaluation = evaluate::two_factor_accounts(accounts);
            if index == slow {
                assert_eq!(evaluation.outcome, InsufficientEvidence, "{stalled}");
                assert_eq!(
                    evaluation.gaps,
                    vec![Gap::because(CoverageReason::SourceUnavailable)],
                    "{stalled}"
                );
            } else {
                assert_eq!(evaluation.outcome, Passed, "{stalled}");
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn a_token_that_runs_out_of_time_leaves_both_kinds_of_account_unread() {
    let source = Synthetic::new(&ALL);
    source.with(|github| github.stalled = BTreeSet::from(["access_tokens"]));
    let read = read_accounts_within(&source, STALL_READ_LIMIT).await;
    assert!(
        source.with(|github| github.stalled_hits.contains("access_tokens")),
        "access_tokens endpoint was never reached before STALL_READ_LIMIT expired"
    );
    assert_eq!(read.len(), 2);
    for accounts in &read {
        let evaluation = evaluate::two_factor_accounts(accounts);
        assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            evaluation.gaps,
            vec![Gap::because(CoverageReason::SourceUnavailable)]
        );
    }
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn an_organization_read_that_runs_out_of_time_is_recorded_against_the_organization() {
    let source = Synthetic::new(&ALL);
    // GitHub never answers the read of the organization.
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    source.with(|github| github.hold = Some((reached.clone(), release)));
    let (transport, credentials, server) = serve(&source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let now = chrono::Utc::now();
    let results = guarded(run::organization(
        "workspace",
        &transport,
        &credentials,
        &installation,
        &[],
        &run::RunSettings::defaults(),
        None,
        now,
        READ_LIMIT,
    ))
    .await;
    let reached_org = tokio::time::timeout(Duration::from_millis(100), reached.notified())
        .await
        .is_ok();
    server.abort();
    assert!(
        reached_org,
        "organization endpoint was never reached before READ_LIMIT expired"
    );
    let ids: Vec<&str> = results
        .iter()
        .map(|result| result.collection().rule.id)
        .collect();
    assert_eq!(
        ids,
        rules::ORGANIZATION_RULES.map(|rule| rule.id),
        "{results:?}"
    );
    // The organization is recorded as unread, against the organization; the members and the
    // outside collaborators were still read.
    let organization = &results[0];
    assert_eq!(organization.outcome(), Outcome::InsufficientEvidence);
    let keys: Vec<&str> = organization
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert_eq!(keys, vec!["organization"]);
    for accounts in &results[1..3] {
        assert_eq!(accounts.outcome(), Outcome::Passed);
    }
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn code_scanning_reads_default_setup_then_the_default_branch_analyses() {
    let source = Synthetic::new(&ALL);
    let (_, repository, _) = read(&source).await;
    assert_eq!(
        repository.unwrap().code_scanning,
        CodeScanning {
            default_setup: Ok(CodeScanningState::On),
            analyses: None,
        }
    );
    source.with(|github| {
        assert!(
            !github
                .requests
                .iter()
                .any(|path| path.ends_with("/analyses"))
        );
    });
    // Advanced setup: default setup is off and the default branch has an analysis.
    source.with(|github| github.default_setup = "not-configured");
    let (_, repository, _) = read(&source).await;
    assert_eq!(
        repository.unwrap().code_scanning,
        CodeScanning {
            default_setup: Ok(CodeScanningState::Off),
            analyses: Some(Ok(CodeScanningState::On)),
        }
    );
    // Neither: GitHub's 404 for no analysis is a real "off".
    source.with(|github| github.analyses = 0);
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    assert_eq!(
        facts.code_scanning.analyses,
        Some(Ok(CodeScanningState::Off))
    );
    assert_eq!(
        evaluate::code_scanning(&facts).outcome,
        Outcome::InsufficientEvidence
    );
    // Default setup refused, for example without GitHub Code Security on a private repository,
    // and no analysis: insufficient.
    source.with(|github| {
        github.refused.insert(
            "/repos/northwind/payments-api/code-scanning/default-setup".to_owned(),
            StatusCode::FORBIDDEN,
        );
    });
    let (_, repository, _) = read(&source).await;
    let facts = repository.unwrap();
    assert_eq!(
        evaluate::code_scanning(&facts).outcome,
        Outcome::InsufficientEvidence
    );
}

/// The code scanning evaluation of the synthetic repository as the run reads it.
async fn code_scanning_of(source: &Synthetic) -> evaluate::Evaluation {
    let (_, repository, _) = read(source).await;
    evaluate::code_scanning(&repository.unwrap())
}

/// GitHub reads code scanning default setup under Repository "Administration" (read) and lists
/// the analyses under Repository "Code scanning alerts" (read):
/// https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps
#[tokio::test]
#[ignore = "requires openssl"]
async fn code_scanning_reads_default_setup_with_administration_and_analyses_with_code_scanning_alerts()
 {
    use Outcome::*;
    let requested = |source: &Synthetic, ending: &str| {
        source.with(|github| github.requests.iter().any(|path| path.ends_with(ending)))
    };
    // Code scanning alerts alone: default setup is not requested, and an analysis of the
    // default branch shows code scanning runs.
    let source = Synthetic::new(&["metadata", CONTENTS, SECURITY_EVENTS]);
    source.with(|github| github.default_setup = "not-configured");
    assert_eq!(code_scanning_of(&source).await.outcome, Passed);
    assert!(!requested(&source, "/default-setup"));
    // With no analysis, default setup decides, and it was not read: the gap names Administration.
    source.with(|github| github.analyses = 0);
    let evaluation = code_scanning_of(&source).await;
    assert_eq!(evaluation.outcome, InsufficientEvidence);
    assert_eq!(evaluation.gaps, vec![Gap::missing(ADMINISTRATION)]);

    // Administration alone: default setup configured passes without listing the analyses.
    let source = Synthetic::new(&["metadata", ADMINISTRATION, CONTENTS]);
    assert_eq!(code_scanning_of(&source).await.outcome, Passed);
    assert!(!requested(&source, "/analyses"));
    // Default setup off, and the analyses could not be listed: the gap names Code scanning alerts.
    source.with(|github| github.default_setup = "not-configured");
    let evaluation = code_scanning_of(&source).await;
    assert_eq!(evaluation.outcome, InsufficientEvidence);
    assert_eq!(evaluation.gaps, vec![Gap::missing(SECURITY_EVENTS)]);

    // Neither: nothing is requested and both permissions are named.
    let source = Synthetic::new(&["metadata", CONTENTS]);
    let evaluation = code_scanning_of(&source).await;
    assert_eq!(evaluation.outcome, InsufficientEvidence);
    assert!(evaluation.gaps.contains(&Gap::missing(ADMINISTRATION)));
    assert!(evaluation.gaps.contains(&Gap::missing(SECURITY_EVENTS)));
    assert!(!requested(&source, "/default-setup") && !requested(&source, "/analyses"));

    // Default setup refused on a repository without GitHub Code Security, and advanced setup
    // uploads analyses: the analyses decide.
    let source = Synthetic::new(&ALL);
    source.with(|github| {
        github.refused.insert(
            "/repos/northwind/payments-api/code-scanning/default-setup".to_owned(),
            StatusCode::FORBIDDEN,
        );
    });
    assert_eq!(code_scanning_of(&source).await.outcome, Passed);

    // The rule asks for exactly the permissions GitHub documents for its reads.
    assert_eq!(
        rules::CODE_SCANNING.permissions,
        [
            "metadata:read",
            "administration:read",
            "security_events:read"
        ]
    );
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn a_manifest_code_is_exchanged_once_for_the_app_id_and_key() {
    let source = Synthetic::new(&ALL);
    let (transport, _, server) = serve(&source).await;
    let created = transport.convert_manifest("fresh").await.unwrap();
    assert_eq!(created.id.get(), 31337);
    assert!(created.pem.contains("PRIVATE KEY"));
    assert!(transport.convert_manifest("spent").await.is_err());
    server.abort();
}

// ---------------------------------------------------------------------------------------
// Routes through the real router
// ---------------------------------------------------------------------------------------

const ORIGIN: &str = "http://127.0.0.1:3000";
const DATABASE: &str = "OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL";
/// The fingerprint the collection policy tests share, so activating it never moves the
/// generation another test of the same database holds.
const POLICY_FINGERPRINT: [u8; 32] = [0x4a; 32];

struct Harness {
    pool: sqlx::PgPool,
    state: AppState,
    router: Router,
    workspace: String,
    operator: String,
    server: tokio::task::JoinHandle<()>,
}

async fn session(
    pool: &sqlx::PgPool,
    policy: &AccessPolicy,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let oidc = policy.oidc.as_ref().unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    crate::oidc_store::link(&mut tx, workspace, member, &oidc.issuer, member)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer,
                               identity_subject, identity_acr, oidc_generation)
         VALUES ($1, $2, $3, 'oidc', $4, $3, $5, $6)",
    )
    .bind(digest.as_slice())
    .bind(workspace)
    .bind(member)
    .bind(&oidc.issuer)
    .bind(&oidc.acr)
    .bind(oidc.generation)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    policy.cookie(&token, 3600)[0]
        .1
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn harness(source: &Synthetic) -> Harness {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let generation = crate::oidc_store::activate_policy(&pool, Some(&POLICY_FINGERPRINT), false)
        .await
        .unwrap()
        .unwrap();
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.oidc = Some(OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture-mfa".into(),
        generation,
    });
    let (transport, credentials, server) = serve(source).await;
    let workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let connection =
        Connection::fixture_without_repository(workspace.clone(), credentials, transport);
    let operator = session(&pool, &policy, &workspace, "operator", Role::Operator).await;
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: policy,
        oidc: None,
        github: Some(Arc::new(connection)),
    };
    let router = crate::app(state.clone(), FsPath::new("unused"));
    select_repository(&pool, &workspace).await;
    Harness {
        pool,
        state,
        router,
        workspace,
        operator,
        server,
    }
}

/// Selects the synthetic installation's one repository for `workspace`, as the operator
/// verifies and selects it on the repositories screen.
async fn select_repository(pool: &sqlx::PgPool, workspace: &str) {
    let scope_entry: i64 = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Payments platform', 'The services that move money', 'operator', 'scope-1')
         RETURNING id",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible, archived,
              observed_at, decision, scope_entry_id, decided_by_member_id, decided_at, decided_name)
         VALUES ($1, $2::numeric, $3::numeric, 'northwind/payments-api', true, false,
                 statement_timestamp(), 'selected', $4, 'operator', statement_timestamp(),
                 'northwind/payments-api')",
    )
    .bind(workspace)
    .bind(i64::try_from(INSTALLATION_ID).unwrap())
    .bind(i64::try_from(REPOSITORY).unwrap())
    .bind(scope_entry)
    .execute(pool)
    .await
    .unwrap();
}

/// A GitHub connection for `workspace` on a synthetic GitHub that answers every settings read
/// with every permission accepted, with its one repository selected.
pub(crate) async fn settings_connection(
    pool: &sqlx::PgPool,
    workspace: &str,
) -> (Arc<Connection>, tokio::task::JoinHandle<()>) {
    let (transport, credentials, server) = serve(&Synthetic::new(&ALL)).await;
    select_repository(pool, workspace).await;
    let connection =
        Connection::fixture_without_repository(workspace.to_owned(), credentials, transport);
    (Arc::new(connection), server)
}

async fn call(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = send(router, cookie, method, path, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn send(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
}

impl Harness {
    async fn run_now(&self, cookie: &str, member: &str, workspace: &str) -> (StatusCode, Value) {
        call(
            &self.router,
            cookie,
            Method::POST,
            "/api/connectors/github/tests/run",
            Some(json!({"workspaceId": workspace, "memberId": member})),
        )
        .await
    }
}

fn outcome_by_rule(target: &Value) -> BTreeMap<String, String> {
    target["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|test| {
            (
                test["ruleId"].as_str().unwrap().to_owned(),
                test["outcome"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

async fn assert_insufficient_receipt(
    test: &Harness,
    target: &Value,
    rule: &str,
    permission: Option<&str>,
) {
    let entry = target["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule)
        .unwrap_or_else(|| panic!("missing {rule}"));
    assert_eq!(entry["outcome"], "insufficient_evidence", "{entry}");
    if let Some(permission) = permission {
        let missing = entry["missingPermissions"].as_array().unwrap();
        assert!(missing.contains(&json!(permission)), "{entry}");
    }
    let verified = alerts::replay_export(test, entry["checkId"].as_str().unwrap()).await;
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence, "{entry}");
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_records_every_test_per_selected_repository_and_names_missing_permissions() {
    let source = Synthetic::new(&["metadata", "pull_requests", CONTENTS]);
    source.with(|github| github.visibility = "public");
    let test = harness(&source).await;
    let (status, before) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(before["repositories"][0]["tests"], json!([]));
    assert_eq!(before["lastRunAt"], Value::Null);

    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let repository = &report["repositories"][0];
    assert_eq!(repository["targetId"], REPOSITORY.to_string());
    let outcomes = outcome_by_rule(repository);
    assert_eq!(
        outcomes.len(),
        REPOSITORY_RULES.len() + rules::JUDGED_RULES.len()
    );
    assert_eq!(outcomes["github.production-branch-protected"], "passed");
    assert_eq!(
        outcomes["github.dependabot-alerts-enabled"],
        "insufficient_evidence"
    );
    assert_eq!(report["organization"]["name"], "northwind");
    let missing: Vec<&str> = report["missingPermissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["permission"].as_str().unwrap())
        .collect();
    assert!(missing.contains(&ADMINISTRATION), "{report}");
    // Exercise all thirteen checks through collection, export and offline replay. Metadata
    // shows a public repository, but the operator has not set the approved list yet.
    let org = &report["organization"];
    let repo = repository;
    let dependabot = Some(rules::VULNERABILITY_ALERTS);
    let scanning = Some(SECURITY_EVENTS);
    let secrets = Some(rules::SECRET_SCANNING_ALERTS);
    let administration = Some(ORGANIZATION_ADMINISTRATION);
    for (target, rule, permission) in [
        (org, rules::MEMBERS_TWO_FACTOR, Some(MEMBERS)),
        (org, rules::COLLABORATORS_TWO_FACTOR, Some(MEMBERS)),
        (org, rules::ORGANIZATION_OWNERS, Some(MEMBERS)),
        (org, rules::ACCOUNTS_LINKED_TO_PEOPLE, Some(MEMBERS)),
        (
            org,
            rules::DEFAULT_CODE_SECURITY_CONFIGURATION,
            administration,
        ),
        (repo, rules::REPOSITORY_VISIBILITY, None),
        (repo, rules::DEPENDABOT_CRITICAL, dependabot),
        (repo, rules::DEPENDABOT_HIGH, dependabot),
        (repo, rules::DEPENDABOT_MEDIUM_LOW, dependabot),
        (repo, rules::CODE_SCANNING, scanning),
        (repo, rules::CODE_SCANNING_CRITICAL_HIGH, scanning),
        (repo, rules::SECRET_ALERTS_RESOLVED, secrets),
        (repo, rules::SECURITY_ISSUES_RESOLVED, Some(rules::ISSUES)),
    ] {
        assert_insufficient_receipt(&test, target, rule.id, permission).await;
    }
    let checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND rule_id LIKE 'github.%' AND rule_id <> 'github.change-approval'",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(
        checks,
        i64::try_from(
            REPOSITORY_RULES.len() + rules::JUDGED_RULES.len() + rules::ORGANIZATION_RULES.len()
        )
        .unwrap()
    );

    // Once the owner accepts the permission, the next run reads the settings.
    source.with(|github| {
        github.visibility = "private";
        github
            .accepted
            .insert(ADMINISTRATION.to_owned(), "read".to_owned());
        for permission in [
            ORGANIZATION_ADMINISTRATION,
            MEMBERS,
            SECURITY_EVENTS,
            rules::VULNERABILITY_ALERTS,
            rules::SECRET_SCANNING_ALERTS,
            rules::ISSUES,
        ] {
            github
                .accepted
                .insert(permission.to_owned(), "read".to_owned());
        }
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let outcomes = outcome_by_rule(&report["repositories"][0]);
    assert_eq!(
        outcomes[rules::SECURITY_ISSUES_RESOLVED.id],
        "insufficient_evidence",
        "{report}"
    );
    assert!(
        outcomes
            .iter()
            .filter(|(rule, _)| rule.as_str() != rules::SECURITY_ISSUES_RESOLVED.id)
            .all(|(_, outcome)| outcome == "passed"),
        "{report}"
    );
    assert_eq!(report["missingPermissions"], json!([]));
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn the_two_factor_and_code_scanning_results_are_recorded_and_replay_offline() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.refused.insert(
            "/orgs/northwind/outside_collaborators?filter=2fa_disabled&page=1".to_owned(),
            StatusCode::FORBIDDEN,
        );
        github.members[1].2 = "disabled";
        github.default_setup = "not-configured";
        github.analyses = 0;
    });
    let test = harness(&source).await;
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let organization = outcome_by_rule(&report["organization"]);
    assert_eq!(organization[rules::ORGANIZATION_TWO_FACTOR.id], "passed");
    assert_eq!(organization[rules::MEMBERS_TWO_FACTOR.id], "failed");
    // Replay the refused owner-only filter and the disabled feature without contacting GitHub.
    for (target, rule) in [
        (&report["organization"], rules::COLLABORATORS_TWO_FACTOR),
        (&report["repositories"][0], rules::CODE_SCANNING),
    ] {
        assert_insufficient_receipt(&test, target, rule.id, None).await;
    }
    assert_eq!(report["missingPermissions"], json!([]));

    // The failing members result exports as a receipt that replays offline to its outcome,
    // naming the member.
    let check = report["organization"]["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == rules::MEMBERS_TWO_FACTOR.id)
        .unwrap()["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = send(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/checks/{check}/connector-record"),
        Some(json!({"workspaceId": test.workspace})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let verified = crate::connector_contract::portable::verify(
        bytes.as_ref(),
        &digest,
        test_catalog::replayable_rules(),
    )
    .unwrap();
    assert_eq!(verified.check_id, check);
    assert_eq!(verified.outcome, Outcome::Failed);
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(receipt.to_string().contains("tomas-berg"), "{receipt}");
    // No token or key appears in the receipt.
    assert!(!receipt.to_string().contains("settings-token"), "{receipt}");
    assert!(!receipt.to_string().contains("PRIVATE KEY"), "{receipt}");
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_scheduled_job_runs_the_settings_tests_for_each_selected_repository() {
    let source = Synthetic::new(&ALL);
    let test = harness(&source).await;
    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/schedule",
        Some(json!({"workspaceId": test.workspace, "memberId": "operator", "intervalHours": 24, "enabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "UPDATE github_check_schedules SET next_due_at = LEAST(next_due_at, statement_timestamp()), lease_expires_at = NULL
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    let settings = github_schedule::settings().unwrap();
    assert!(
        github_schedule::run_once(&test.state, &settings)
            .await
            .unwrap()
    );
    let (status, report) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        outcome_by_rule(&report["repositories"][0]).len(),
        REPOSITORY_RULES.len() + rules::JUDGED_RULES.len(),
        "{report}"
    );
    assert_eq!(
        outcome_by_rule(&report["organization"])["github.org-2fa-required"],
        "passed"
    );
    test.server.abort();
}

#[test]
fn alerts_format_authentication_gaps_with_shared_unread_detail() {
    use chrono::Utc;
    use open_compliance_connectors::test_settings::Settings;

    let now = Utc::now();
    let target = Target {
        id: REPOSITORY.to_string(),
        name: "northwind/payments-api".to_owned(),
    };
    let rule = &crate::github_tests::alerts::RULES[0];
    let settings = Settings::defaults(crate::github_tests::alerts::PARAMETERS[0].parameters);
    let result = crate::github_tests::alerts::result(
        "northwind",
        rule,
        target,
        Err(Gap::authentication()),
        &settings,
        now,
        now,
    );
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    let expected = evaluate::unread(&Gap::authentication());
    assert!(
        expected.contains("GitHub refused the credentials"),
        "{expected}"
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.detail == expected),
        "expected shared unread detail {expected:?} in {:?}",
        result.observations()
    );

    let visibility_settings =
        Settings::defaults(crate::github_tests::visibility::PARAMETERS.parameters);
    let vis_auth = crate::github_tests::visibility::result(
        "northwind",
        Target {
            id: REPOSITORY.to_string(),
            name: "northwind/payments-api".to_owned(),
        },
        Err(Gap::authentication()),
        &visibility_settings,
        now,
        now,
    );
    assert_eq!(vis_auth.outcome(), Outcome::InsufficientEvidence);
    assert!(
        vis_auth
            .observations()
            .iter()
            .any(|fact| fact.detail == expected),
        "expected shared unread detail {expected:?} in {:?}",
        vis_auth.observations()
    );

    let answered_gap = Gap::answered(CoverageReason::SourceUnavailable, "GitHub answered 410");
    let vis_answered = crate::github_tests::visibility::result(
        "northwind",
        Target {
            id: REPOSITORY.to_string(),
            name: "northwind/payments-api".to_owned(),
        },
        Err(answered_gap),
        &visibility_settings,
        now,
        now,
    );
    assert!(
        vis_answered
            .observations()
            .iter()
            .any(|fact| fact.detail == evaluate::unread(&answered_gap)),
        "expected shared answered unread detail in {:?}",
        vis_answered.observations()
    );
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_scheduled_job_judges_linked_people_with_only_its_workspaces_hr_roster() {
    use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
    use open_compliance_connectors::{
        connector_contract::Provider,
        hr_roster::{self, Person, Roster, Status},
    };

    use crate::github_tests::linked_people::{
        ACCOUNT_LINKS, APPROVED_SERVICE_ACCOUNTS, LEAVER_GRACE_DAYS,
    };

    let rule = rules::ACCOUNTS_LINKED_TO_PEOPLE.id;
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.members = vec![(1, "priya-shah", "enabled"), (2, "tomas-berg", "enabled")];
        github.outside_collaborators = Vec::new();
        github.invitations = Vec::new();
    });
    let test = harness(&source).await;

    let set = |param: &'static str, change: Value| {
        let router = &test.router;
        let operator = &test.operator;
        async move {
            let (status, body) = call(
                router,
                operator,
                Method::PUT,
                &format!("/api/test-catalog/{rule}/settings/{param}"),
                Some(change),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{param}: {body}");
        }
    };
    set(
        ACCOUNT_LINKS.key,
        json!({
            "state": "operator",
            "value": {
                "kind": "names",
                "names": [
                    "priya-shah:priya@northwind.example",
                    "tomas-berg:tomas@northwind.example"
                ]
            }
        }),
    )
    .await;
    set(APPROVED_SERVICE_ACCOUNTS.key, json!({"state": "none"})).await;
    set(
        LEAVER_GRACE_DAYS.key,
        json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
    )
    .await;

    let (status, body) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/schedule",
        Some(json!({"workspaceId": test.workspace, "memberId": "operator", "intervalHours": 24, "enabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let foreign = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&foreign)
        .execute(&test.pool)
        .await
        .unwrap();

    let now = Utc::now();
    let start_date = (now - ChronoDuration::days(365)).date_naive();
    let person = |id: &str, email: &str, status: Status, end_date: Option<NaiveDate>| Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "ACTIVE",
            Status::Leaver => "TERMINATED",
            _ => "OTHER",
        }
        .to_owned(),
        start_date: Some(start_date),
        end_date,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };

    let record_roster = |workspace: String, as_of: chrono::DateTime<Utc>, people: Vec<Person>| {
        let pool = test.pool.clone();
        async move {
            let mut conn = pool.acquire().await.unwrap();
            hr_roster::record(
                &mut conn,
                &workspace,
                Provider::Rippling,
                &Roster {
                    as_of,
                    complete: true,
                    people,
                    sources: Vec::new(),
                    conflicts: Vec::new(),
                },
            )
            .await
            .unwrap();
        }
    };

    let schedule_settings = github_schedule::settings().unwrap();
    let run_scheduled = || {
        let pool = &test.pool;
        let workspace = &test.workspace;
        let state = &test.state;
        let router = &test.router;
        let operator = &test.operator;
        let schedule_settings = &schedule_settings;
        async move {
            sqlx::query(
                "UPDATE github_check_schedules
                 SET next_due_at = LEAST(next_due_at, statement_timestamp()), lease_expires_at = NULL
                 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .execute(pool)
            .await
            .unwrap();
            assert!(
                github_schedule::run_once(state, schedule_settings)
                    .await
                    .unwrap()
            );
            let (status, report) = call(
                router,
                operator,
                Method::GET,
                "/api/connectors/github/tests",
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{report}");
            outcome_by_rule(&report["organization"])[rule].clone()
        }
    };

    // 1. Only the foreign workspace has a complete (and newer) roster: this workspace has none,
    // so the scheduled run must NOT read the foreign workspace's roster.
    record_roster(
        foreign.clone(),
        now + ChronoDuration::minutes(5),
        vec![
            person("f-1", "priya@northwind.example", Status::Active, None),
            person("f-2", "tomas@northwind.example", Status::Active, None),
        ],
    )
    .await;
    assert_eq!(run_scheduled().await, "insufficient_evidence");
    let without_roster = alerts::latest_check(&test, rule).await;

    // 2. Record an all-active roster for this workspace while the foreign workspace has an even
    // newer roster marking Tomas as a leaver past grace -> scheduled run uses ONLY this workspace's
    // roster and passes.
    let left_60 = (now - ChronoDuration::days(60)).date_naive();
    record_roster(
        test.workspace.clone(),
        now - ChronoDuration::minutes(5),
        vec![
            person("w-1", "priya@northwind.example", Status::Active, None),
            person("w-2", "tomas@northwind.example", Status::Active, None),
        ],
    )
    .await;
    record_roster(
        foreign.clone(),
        now + ChronoDuration::minutes(10),
        vec![
            person("f-1", "priya@northwind.example", Status::Active, None),
            person(
                "f-2",
                "tomas@northwind.example",
                Status::Leaver,
                Some(left_60),
            ),
        ],
    )
    .await;
    assert_eq!(run_scheduled().await, "passed");
    let passed_check = alerts::latest_check(&test, rule).await;

    // 3. Record Tomas as a leaver past grace in this workspace while the foreign workspace has an
    // even newer all-active roster -> scheduled run fails on this workspace's roster.
    let left_30 = (now - ChronoDuration::days(30)).date_naive();
    record_roster(
        test.workspace.clone(),
        now,
        vec![
            person("w-1", "priya@northwind.example", Status::Active, None),
            person(
                "w-2",
                "tomas@northwind.example",
                Status::Leaver,
                Some(left_30),
            ),
        ],
    )
    .await;
    record_roster(
        foreign,
        now + ChronoDuration::minutes(15),
        vec![
            person("f-1", "priya@northwind.example", Status::Active, None),
            person("f-2", "tomas@northwind.example", Status::Active, None),
        ],
    )
    .await;
    assert_eq!(run_scheduled().await, "failed");
    let failed_check = alerts::latest_check(&test, rule).await;

    // 4. Clearing live settings leaves every scheduled check replaying deterministically offline.
    set(ACCOUNT_LINKS.key, json!({"state": "cleared"})).await;
    set(APPROVED_SERVICE_ACCOUNTS.key, json!({"state": "cleared"})).await;
    set(LEAVER_GRACE_DAYS.key, json!({"state": "cleared"})).await;
    assert_eq!(
        alerts::replay_export(&test, &without_roster).await.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        alerts::replay_export(&test, &passed_check).await.outcome,
        Outcome::Passed
    );
    assert_eq!(
        alerts::replay_export(&test, &failed_check).await.outcome,
        Outcome::Failed
    );

    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn only_operators_of_the_workspace_read_run_and_convert() {
    let source = Synthetic::new(&ALL);
    let test = harness(&source).await;
    let foreign = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&foreign)
        .execute(&test.pool)
        .await
        .unwrap();
    let other = session(
        &test.pool,
        &test.state.access,
        &foreign,
        "other-operator",
        Role::Operator,
    )
    .await;
    // Another workspace's operator: the connection is not theirs to read or run.
    let (status, _) = call(
        &test.router,
        &other,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = test
        .run_now(&other, "other-operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let conversion = |workspace: &str, member: &str| json!({"workspaceId": workspace, "memberId": member, "code": "fresh"});
    let (status, _) = call(
        &test.router,
        &other,
        Method::POST,
        "/api/connectors/github/app-manifest/conversions",
        Some(conversion(&test.workspace, "other-operator")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A role the routes do not admit is refused by the route guard's one rule.
    for (member, role, refused) in [
        ("tester", Role::Tester, StatusCode::FORBIDDEN),
        ("participant", Role::Participant, StatusCode::FORBIDDEN),
    ] {
        let cookie = session(
            &test.pool,
            &test.state.access,
            &test.workspace,
            member,
            role,
        )
        .await;
        for (method, path, body) in [
            (Method::GET, "/api/connectors/github/tests", None),
            (Method::GET, "/api/connectors/github/app-manifest", None),
            (
                Method::POST,
                "/api/connectors/github/tests/run",
                Some(json!({"workspaceId": test.workspace, "memberId": member})),
            ),
            (
                Method::POST,
                "/api/connectors/github/app-manifest/conversions",
                Some(conversion(&test.workspace, member)),
            ),
        ] {
            let (status, _) = call(&test.router, &cookie, method, path, body).await;
            assert_eq!(status, refused, "{member} {path}");
        }
    }
    // Without a session nothing is read.
    let (status, _) = call(
        &test.router,
        "",
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The operator acting for another member is refused.
    let (status, _) = test
        .run_now(&test.operator, "tester", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Nothing was recorded by any refused call.
    let checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = ANY($1) AND rule_id <> 'github.change-approval'",
    )
    .bind(vec![test.workspace.clone(), foreign])
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(checks, 0);

    // The operator exchanges a code once; a malformed code never reaches GitHub.
    let (status, created) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/app-manifest/conversions",
        Some(conversion(&test.workspace, "operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["appId"], "31337");
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/app-manifest/conversions",
        Some(json!({"workspaceId": test.workspace, "memberId": "operator", "code": "../app"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The manifest route serves the shipped manifest as is: the browser names it and points it at
    // its own origin (`apps/web/src/github-connection/appManifest.ts`), so no origin to check here.
    let (status, manifest) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/github/app-manifest",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        manifest["manifest"].get("hook_attributes").is_none(),
        "{manifest}"
    );
    assert_eq!(manifest["manifest"]["default_events"], json!([]));
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn the_created_key_is_never_cached_and_a_spent_code_is_refused_without_a_key() {
    let source = Synthetic::new(&ALL);
    let test = harness(&source).await;
    let path = "/api/connectors/github/app-manifest/conversions";
    let conversion =
        |code: &str| json!({"workspaceId": test.workspace, "memberId": "operator", "code": code});
    let created = send(
        &test.router,
        &test.operator,
        Method::POST,
        path,
        Some(conversion("fresh")),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    assert_eq!(created.headers()[header::CACHE_CONTROL], "no-store");
    // GitHub answers a used or expired code with 404: its own error code, and no key.
    let (status, refused) = call(
        &test.router,
        &test.operator,
        Method::POST,
        path,
        Some(conversion("spent")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(refused["error"], manifest::CODE_REFUSED);
    assert!(refused.get("privateKey").is_none(), "{refused}");
    test.server.abort();
}

#[tokio::test]
async fn selected_repository_targets_use_the_immutable_id() {
    let selected = SelectedRepository::fixture(
        NonZeroU64::new(REPOSITORY).unwrap(),
        "northwind/payments-api",
    );
    // A key that could not be read: every rule is recorded, insufficient, without a request.
    let transport = GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap();
    let connection =
        Connection::fixture_without_bootstrap_key("northwind".to_owned(), transport, None);
    let results = run::collect(
        &connection,
        &[selected],
        &run::RunSettings::defaults(),
        None,
    )
    .await;
    assert_eq!(
        results.len(),
        REPOSITORY_RULES.len() + rules::JUDGED_RULES.len()
    );
    for result in &results {
        assert_eq!(result.collection().target.id, REPOSITORY.to_string());
        assert_eq!(result.collection().target.name, "northwind/payments-api");
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    }
}

// ---------------------------------------------------------------------------------------
// Organization results and the installation they were read from
// ---------------------------------------------------------------------------------------

/// The installation the deployment's connection moves to: on the personal account below.
const PERSONAL_INSTALLATION: u64 = 3;

/// Selects `repository` in `installation`, under the workspace's scope entry.
async fn select_named_repository_in(
    pool: &sqlx::PgPool,
    workspace: &str,
    installation: u64,
    repository: u64,
    full_name: &str,
) {
    sqlx::query(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible, archived,
              observed_at, decision, scope_entry_id, decided_by_member_id, decided_at, decided_name)
         SELECT $1, $2::numeric, $3::numeric, $4, true, false,
                statement_timestamp(), 'selected', scope.id, 'operator', statement_timestamp(),
                $4
         FROM program_scope_entries scope WHERE scope.workspace_id = $1
         ORDER BY scope.id LIMIT 1",
    )
    .bind(workspace)
    .bind(i64::try_from(installation).unwrap())
    .bind(i64::try_from(repository).unwrap())
    .bind(full_name)
    .execute(pool)
    .await
    .unwrap();
}

/// Selects the synthetic repository in `installation` too, under the workspace's scope entry.
async fn select_repository_in(pool: &sqlx::PgPool, workspace: &str, installation: u64) {
    select_named_repository_in(
        pool,
        workspace,
        installation,
        REPOSITORY,
        "northwind/payments-api",
    )
    .await;
}

/// The router of the same deployment once its connection uses `installation` instead.
async fn moved_to(
    test: &Harness,
    source: &Synthetic,
    installation: u64,
) -> (Router, tokio::task::JoinHandle<()>) {
    let (transport, credentials, server) = serve_installation(source, installation).await;
    let connection =
        Connection::fixture_without_repository(test.workspace.clone(), credentials, transport);
    let state = AppState {
        github: Some(Arc::new(connection)),
        ..test.state.clone()
    };
    (crate::app(state, FsPath::new("unused")), server)
}

/// The GitHub test `rule` in the connector coverage view.
fn covered<'a>(view: &'a Value, rule: &str) -> &'a Value {
    view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "github")
        .and_then(|github| {
            github["tests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|test| test["ruleId"] == rule)
        })
        .unwrap_or_else(|| panic!("{rule} is missing: {view}"))
}

/// Configures the operator settings, HR roster and synthetic code security configuration so
/// every rule in [`rules::ORGANIZATION_RULES`] produces a complete decided result when read.
async fn configure_organization_tests(test: &Harness, source: &Synthetic) {
    let configuration = json!({
        "id": 1,
        "name": "Northwind baseline",
        "target_type": "organization",
        "enforcement": "enforced",
        "secret_scanning": "enabled",
        "secret_scanning_push_protection": "enabled",
        "code_scanning_default_setup": "enabled",
        "dependabot_alerts": "enabled",
        "dependabot_security_updates": "enabled"
    });
    source.with(|github| {
        github.code_security_defaults = vec![json!({
            "default_for_new_repos": "all",
            "configuration": configuration
        })];
        github.code_security_configurations = vec![configuration];
        github.code_security_repositories.insert(
            1,
            vec![json!({
                "status": "enforced",
                "repository": {
                    "id": REPOSITORY,
                    "full_name": "northwind/payments-api"
                }
            })],
        );
    });
    for (rule, parameter, body) in [
        (
            rules::ORGANIZATION_OWNERS.id,
            "approved_owners",
            json!({"state": "operator", "value": {"kind": "names", "names": ["priya-shah"]}}),
        ),
        (
            rules::ACCOUNTS_LINKED_TO_PEOPLE.id,
            "account_links",
            json!({
                "state": "operator",
                "value": {
                    "kind": "names",
                    "names": [
                        "priya-shah:priya@northwind.example",
                        "tomas-berg:tomas@northwind.example",
                        "amara-okafor:amara@northwind.example",
                        "lena-fischer:lena@northwind.example",
                        "jonas-weber:jonas@northwind.example"
                    ]
                }
            }),
        ),
        (
            rules::DEFAULT_CODE_SECURITY_CONFIGURATION.id,
            "required_features",
            json!({"state": "operator", "value": {"kind": "names", "names": ["dependabot_alerts"]}}),
        ),
    ] {
        let (status, response) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            &format!("/api/test-catalog/{rule}/settings/{parameter}"),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule}/{parameter}: {response}");
    }
    let person = |id: &str, email: &str| open_compliance_connectors::hr_roster::Person {
        id: id.to_owned(),
        status: open_compliance_connectors::hr_roster::Status::Active,
        source_status: "ACTIVE".to_owned(),
        start_date: None,
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };
    let mut conn = test.pool.acquire().await.unwrap();
    open_compliance_connectors::hr_roster::record(
        &mut conn,
        &test.workspace,
        crate::connector_contract::Provider::Rippling,
        &open_compliance_connectors::hr_roster::Roster {
            as_of: chrono::Utc::now(),
            complete: true,
            people: vec![
                person("w-1", "priya@northwind.example"),
                person("w-2", "tomas@northwind.example"),
                person("w-3", "amara@northwind.example"),
                person("w-4", "lena@northwind.example"),
                person("w-5", "jonas@northwind.example"),
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn an_organization_result_stops_counting_once_the_connection_reads_another_account() {
    let source = Synthetic::new(&ALL);
    let test = harness(&source).await;
    configure_organization_tests(&test, &source).await;
    let repository_rule = rules::BRANCH_PROTECTED.id;
    // A complete run on the organization's installation: every organization test counts.
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["organization"]["targetId"], "9001");
    let (status, view) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(covered(&view, rule.id)["covers"], true, "{view}");
    }

    // The deployment moves to an installation on a personal account, where the repository is
    // selected too. Nothing has run since: the repository test still counts on its own complete
    // result, and the organization test, which was read from the earlier account, does not.
    source.with(|github| {
        github.account = json!({"id": 4242, "login": "priya-shah", "type": "User"});
    });
    select_repository_in(&test.pool, &test.workspace, PERSONAL_INSTALLATION).await;
    let (moved, server) = moved_to(&test, &source, PERSONAL_INSTALLATION).await;
    let (status, view) = call(
        &moved,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(covered(&view, repository_rule)["covers"], true, "{view}");
    for rule in rules::ORGANIZATION_RULES {
        let organization = covered(&view, rule.id);
        assert_eq!(organization["covers"], false, "{organization}");
        // It has not been read for this account: no complete run and no partial read to name.
        assert_eq!(
            organization["lastCompleteRunAt"],
            Value::Null,
            "{organization}"
        );
        assert_eq!(organization["partialReasons"], json!([]), "{organization}");
    }
    let catalog = test_catalog_of(&moved, &test.operator).await;
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(catalog_scope(&catalog, rule.id, "9001"), None, "{catalog}");
    }
    let (status, report) = call(
        &moved,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["organization"], Value::Null, "{report}");

    // A run on the personal account never runs the organization rule, and changes nothing.
    let (status, report) = call(
        &moved,
        &test.operator,
        Method::POST,
        "/api/connectors/github/tests/run",
        Some(json!({"workspaceId": test.workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["organization"], Value::Null, "{report}");
    let (_, view) = call(
        &moved,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(covered(&view, rule.id)["covers"], false, "{view}");
    }

    // The earlier account's result stays recorded, and counts again once the connection is back.
    let (status, view) = call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(covered(&view, rule.id)["covers"], true, "{view}");
    }
    server.abort();
    test.server.abort();
}

/// Another installation of the App on the same organization, as after the App is installed again.
const REINSTALLED: u64 = 5;
/// An installation on another organization.
const OTHER_ORGANIZATION: u64 = 6;

/// The test catalog as the operator reads it through `router`.
async fn test_catalog_of(router: &Router, cookie: &str) -> Value {
    let (status, catalog) = call(router, cookie, Method::GET, "/api/test-catalog", None).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    catalog
}

/// The test catalog's latest result of `rule` on `target`, when it shows one.
fn catalog_scope<'a>(catalog: &'a Value, rule: &str, target: &str) -> Option<&'a Value> {
    catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule)
        .and_then(|entry| {
            entry["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|scope| scope["targetId"] == target)
        })
}

/// Coverage, the GitHub connection screen and the test catalog through `router`.
async fn organization_views(router: &Router, cookie: &str) -> (Value, Value, Value) {
    let (status, coverage) =
        call(router, cookie, Method::GET, "/api/connector-coverage", None).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let (status, report) = call(
        router,
        cookie,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    (coverage, report, test_catalog_of(router, cookie).await)
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn an_organization_result_counts_only_through_the_installation_that_read_it() {
    use Outcome::*;
    let source = Synthetic::new(&ALL);
    let test = harness(&source).await;
    configure_organization_tests(&test, &source).await;
    let run_through = |router: Router| {
        let cookie = test.operator.clone();
        let workspace = test.workspace.clone();
        async move {
            let (status, report) = call(
                &router,
                &cookie,
                Method::POST,
                "/api/connectors/github/tests/run",
                Some(json!({"workspaceId": workspace, "memberId": "operator"})),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{report}");
            report
        }
    };

    // A complete result of each organization rule on northwind, recorded before results carried
    // the installation they were read through.
    let now = chrono::Utc::now();
    let complete = evaluate::organization_two_factor(&OrganizationFacts {
        administration: true,
        rest: Ok(Some(true)),
        graphql: None,
    });
    assert_eq!(complete.outcome, Passed);
    let mut tx = test.pool.begin().await.unwrap();
    for rule in rules::ORGANIZATION_RULES {
        let target = Target {
            id: "9001".to_owned(),
            name: "northwind".to_owned(),
        };
        let result = run::result(&test.workspace, rule, target, complete.clone(), now, now);
        crate::connector_contract::store::record(&mut tx, &test.workspace, &result)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    // They count for no installation and are not shown as current anywhere.
    let (coverage, report, catalog) = organization_views(&test.router, &test.operator).await;
    assert_eq!(report["organization"], Value::Null, "{report}");
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(covered(&coverage, rule.id)["covers"], false, "{coverage}");
        assert_eq!(
            covered(&coverage, rule.id)["lastCompleteRunAt"],
            Value::Null
        );
        assert_eq!(catalog_scope(&catalog, rule.id, "9001"), None, "{catalog}");
    }

    // The first run through the connection's installation cannot read the organization, because
    // Organization administration and Members are not accepted: no organization test has read
    // northwind whole through it, whatever was recorded before.
    source.with(|github| {
        github.accepted.remove(ORGANIZATION_ADMINISTRATION);
        github.accepted.remove(MEMBERS);
    });
    let report = run_through(test.router.clone()).await;
    assert!(
        outcome_by_rule(&report["organization"])
            .values()
            .all(|outcome| outcome == "insufficient_evidence"),
        "{report}"
    );
    let (coverage, _, catalog) = organization_views(&test.router, &test.operator).await;
    for rule in rules::ORGANIZATION_RULES {
        let test_coverage = covered(&coverage, rule.id);
        assert_eq!(test_coverage["covers"], false, "{test_coverage}");
        assert_eq!(
            test_coverage["lastCompleteRunAt"],
            Value::Null,
            "{test_coverage}"
        );
        let scope = catalog_scope(&catalog, rule.id, "9001").unwrap();
        assert_eq!(scope["result"], "insufficient_evidence", "{scope}");
        assert_eq!(scope["lastCompleteRunAt"], Value::Null, "{scope}");
    }

    // The App is installed again on northwind, everything accepted, and a run there reads the
    // organization whole: it counts while the connection uses that installation.
    source.with(|github| {
        for permission in [ORGANIZATION_ADMINISTRATION, MEMBERS] {
            github
                .accepted
                .insert(permission.to_owned(), "read".to_owned());
        }
    });
    select_repository_in(&test.pool, &test.workspace, REINSTALLED).await;
    let (reinstalled, reinstalled_server) = moved_to(&test, &source, REINSTALLED).await;
    let report = run_through(reinstalled.clone()).await;
    assert_eq!(report["organization"]["targetId"], "9001", "{report}");
    let (coverage, _, _) = organization_views(&reinstalled, &test.operator).await;
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(covered(&coverage, rule.id)["covers"], true, "{coverage}");
    }

    // Back on the first installation of the same organization, whose own read was incomplete:
    // the other installation's complete result does not count and is not shown.
    let (coverage, report, catalog) = organization_views(&test.router, &test.operator).await;
    for rule in rules::ORGANIZATION_RULES {
        let test_coverage = covered(&coverage, rule.id);
        assert_eq!(test_coverage["covers"], false, "{test_coverage}");
        assert_eq!(
            test_coverage["lastCompleteRunAt"],
            Value::Null,
            "{test_coverage}"
        );
        assert_eq!(
            catalog_scope(&catalog, rule.id, "9001").unwrap()["result"],
            "insufficient_evidence",
            "{catalog}"
        );
    }
    assert!(
        outcome_by_rule(&report["organization"])
            .values()
            .all(|outcome| outcome == "insufficient_evidence"),
        "{report}"
    );

    // The connection moves to an installation on another organization: nothing of northwind
    // counts or shows there until the organization tests run on it.
    source.with(|github| {
        github.account = json!({"id": 7007, "login": "southwind", "type": "Organization"});
    });
    select_repository_in(&test.pool, &test.workspace, OTHER_ORGANIZATION).await;
    let (other, other_server) = moved_to(&test, &source, OTHER_ORGANIZATION).await;
    let (coverage, report, catalog) = organization_views(&other, &test.operator).await;
    assert_eq!(report["organization"], Value::Null, "{report}");
    for rule in rules::ORGANIZATION_RULES {
        let test_coverage = covered(&coverage, rule.id);
        assert_eq!(test_coverage["covers"], false, "{test_coverage}");
        assert_eq!(
            test_coverage["lastCompleteRunAt"],
            Value::Null,
            "{test_coverage}"
        );
        assert_eq!(
            test_coverage["partialReasons"],
            json!([]),
            "{test_coverage}"
        );
        assert_eq!(catalog_scope(&catalog, rule.id, "9001"), None, "{catalog}");
    }
    let report = run_through(other.clone()).await;
    assert_eq!(report["organization"]["targetId"], "7007", "{report}");
    let (coverage, _, catalog) = organization_views(&other, &test.operator).await;
    for rule in rules::ORGANIZATION_RULES {
        assert_eq!(covered(&coverage, rule.id)["covers"], true, "{coverage}");
        assert!(
            catalog_scope(&catalog, rule.id, "7007").is_some(),
            "{catalog}"
        );
        assert_eq!(catalog_scope(&catalog, rule.id, "9001"), None, "{catalog}");
    }
    reinstalled_server.abort();
    other_server.abort();
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn report_last_run_at_uses_selected_repositories_and_separates_organization_targets() {
    const OTHER_REPOSITORY: u64 = 202;
    const SHARED_TARGET_ID: u64 = 9001;

    let source = Synthetic::new(&ALL);
    let test = harness(&source).await;

    // A complete run on the initial installation records results for REPOSITORY (101) and org 9001.
    let (status, first_report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{first_report}");
    assert!(
        first_report["lastRunAt"].as_str().is_some(),
        "{first_report}"
    );

    // Move to another installation that selects a different repository with no results yet:
    // the earlier installation's unselected repository must not supply lastRunAt.
    select_named_repository_in(
        &test.pool,
        &test.workspace,
        OTHER_ORGANIZATION,
        OTHER_REPOSITORY,
        "southwind/ledger",
    )
    .await;
    let (other, other_server) = moved_to(&test, &source, OTHER_ORGANIZATION).await;
    let (status, report) = call(
        &other,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["repositories"][0]["targetId"],
        OTHER_REPOSITORY.to_string(),
        "{report}"
    );
    assert_eq!(report["repositories"][0]["tests"], json!([]), "{report}");
    assert_eq!(report["organization"], Value::Null, "{report}");
    assert_eq!(report["lastRunAt"], Value::Null, "{report}");

    // Once the selected repository has an older recorded result, lastRunAt comes from that
    // selected repository rather than the newer unselected repository from the earlier installation.
    let earlier = chrono::DateTime::parse_from_rfc3339("2026-01-15T10:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let repo_evaluation = REPOSITORY_RULES
        .into_iter()
        .zip(evaluate::repository(&facts(
            Ok(Some(classic(1, true, true, &["ci"]))),
            Ok(Vec::new()),
        )))
        .find(|(rule, _)| rule.id == rules::CODE_OWNER_REVIEW.id)
        .unwrap()
        .1;
    let older_repo_result = run::result(
        &test.workspace,
        rules::CODE_OWNER_REVIEW,
        Target {
            id: OTHER_REPOSITORY.to_string(),
            name: "southwind/ledger".to_owned(),
        },
        repo_evaluation.clone(),
        earlier,
        earlier,
    );
    let mut tx = test.pool.begin().await.unwrap();
    run::record(
        &mut tx,
        &test.workspace,
        NonZeroU64::new(OTHER_ORGANIZATION).unwrap(),
        &[older_repo_result],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (status, report) = call(
        &other,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let reported_last_run = chrono::DateTime::parse_from_rfc3339(
        report["lastRunAt"]
            .as_str()
            .expect("selected repository result should populate lastRunAt"),
    )
    .unwrap()
    .with_timezone(&chrono::Utc);
    assert_eq!(reported_last_run, earlier, "{report}");

    // Repository and organization results with the exact same numeric target_id stay separate:
    // the repository's target_name must not overwrite the organization's name, and rules never mix.
    select_named_repository_in(
        &test.pool,
        &test.workspace,
        REINSTALLED,
        SHARED_TARGET_ID,
        "northwind/same-id-repo",
    )
    .await;
    let org_evaluation = evaluate::organization_two_factor(&OrganizationFacts {
        administration: true,
        rest: Ok(Some(true)),
        graphql: None,
    });
    let repo_time = chrono::DateTime::parse_from_rfc3339("2026-01-16T10:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let org_time = chrono::DateTime::parse_from_rfc3339("2026-01-16T11:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let colliding_repo = run::result(
        &test.workspace,
        rules::CODE_OWNER_REVIEW,
        Target {
            id: SHARED_TARGET_ID.to_string(),
            name: "northwind/same-id-repo".to_owned(),
        },
        repo_evaluation,
        repo_time,
        repo_time,
    );
    let colliding_org = run::result(
        &test.workspace,
        rules::ORGANIZATION_TWO_FACTOR,
        Target {
            id: SHARED_TARGET_ID.to_string(),
            name: "northwind".to_owned(),
        },
        org_evaluation,
        org_time,
        org_time,
    );
    let mut tx = test.pool.begin().await.unwrap();
    run::record(
        &mut tx,
        &test.workspace,
        NonZeroU64::new(REINSTALLED).unwrap(),
        &[colliding_repo, colliding_org],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (reinstalled, reinstalled_server) = moved_to(&test, &source, REINSTALLED).await;
    let (status, report) = call(
        &reinstalled,
        &test.operator,
        Method::GET,
        "/api/connectors/github/tests",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["repositories"][0]["targetId"],
        SHARED_TARGET_ID.to_string(),
        "{report}"
    );
    assert_eq!(
        report["repositories"][0]["name"], "northwind/same-id-repo",
        "{report}"
    );
    assert_eq!(
        report["repositories"][0]["tests"].as_array().unwrap().len(),
        1,
        "{report}"
    );
    assert_eq!(
        report["repositories"][0]["tests"][0]["ruleId"],
        rules::CODE_OWNER_REVIEW.id,
        "{report}"
    );
    assert_eq!(
        report["organization"]["targetId"],
        SHARED_TARGET_ID.to_string(),
        "{report}"
    );
    assert_eq!(report["organization"]["name"], "northwind", "{report}");
    assert_eq!(
        report["organization"]["tests"].as_array().unwrap().len(),
        1,
        "{report}"
    );
    assert_eq!(
        report["organization"]["tests"][0]["ruleId"],
        rules::ORGANIZATION_TWO_FACTOR.id,
        "{report}"
    );
    let colliding_last_run =
        chrono::DateTime::parse_from_rfc3339(report["lastRunAt"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc);
    assert_eq!(colliding_last_run, org_time, "{report}");

    reinstalled_server.abort();
    other_server.abort();
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_large_failing_listing_keeps_a_bounded_sample_that_exports_and_replays() {
    const WITHOUT_TWO_FACTOR: u64 = 400;
    let source = Synthetic::new(&ALL);
    source.with(|github| {
        github.accounts_per_page = 100;
        github.members.extend((1..=WITHOUT_TWO_FACTOR).map(|n| {
            let login: &'static str = Box::leak(format!("member-{n}").into_boxed_str());
            (1000 + n, login, "disabled")
        }));
    });
    let test = harness(&source).await;
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let check = report["organization"]["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == rules::MEMBERS_TWO_FACTOR.id)
        .unwrap();
    assert_eq!(check["outcome"], "failed", "{check}");
    let check = check["checkId"].as_str().unwrap().to_owned();
    let response = send(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/checks/{check}/connector-record"),
        Some(json!({"workspaceId": test.workspace})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let verified = crate::connector_contract::portable::verify(
        bytes.as_ref(),
        &digest,
        test_catalog::replayable_rules(),
    )
    .unwrap();
    assert_eq!(verified.outcome, Outcome::Failed);
    // The receipt names as many members as fit and says how many it leaves out.
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    let observations = receipt["record"]["observations"].as_array().unwrap();
    let named = observations
        .iter()
        .filter(|fact| {
            fact["key"]
                .as_str()
                .unwrap()
                .strip_prefix("member-2fa_disabled-")
                .is_some_and(|id| id.parse::<u64>().is_ok())
        })
        .count();
    assert!(named > 0 && named < 400, "{named}");
    // One observation counts the members left out, and its number is exactly that many.
    let left_out = (WITHOUT_TWO_FACTOR - u64::try_from(named).unwrap()).to_string();
    let not_listed: Vec<&Value> = observations
        .iter()
        .filter(|fact| fact["key"] == "member-not-listed")
        .collect();
    assert_eq!(not_listed.len(), 1, "{receipt}");
    let counted: Vec<&str> = not_listed[0]["detail"]
        .as_str()
        .unwrap()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|number| !number.is_empty())
        .collect();
    assert_eq!(counted, vec![left_out.as_str()], "{receipt}");
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn a_run_disconnected_while_github_was_read_records_nothing() {
    let source = Synthetic::new(&ALL);
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    source.with(|github| github.hold = Some((reached.clone(), release.clone())));
    let test = harness(&source).await;
    let running = {
        let (router, cookie, workspace) = (
            test.router.clone(),
            test.operator.clone(),
            test.workspace.clone(),
        );
        tokio::spawn(async move {
            call(
                &router,
                &cookie,
                Method::POST,
                "/api/connectors/github/tests/run",
                Some(json!({"workspaceId": workspace, "memberId": "operator"})),
            )
            .await
        })
    };
    // An operator disconnects GitHub while the run reads the organization.
    reached.notified().await;
    let (status, change) = call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/inventory/github/disconnect",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{change}");
    release.notify_one();
    let (status, body) = running.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "connector_disconnected");
    let recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connector_check_records WHERE workspace_id = $1")
            .bind(&test.workspace)
            .fetch_one(&test.pool)
            .await
            .unwrap();
    assert_eq!(recorded, 0);
    test.server.abort();
}

async fn github_inventory_health(router: &Router, cookie: &str) -> (String, Value) {
    let (status, inventory) = call(
        router,
        cookie,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let github = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "github")
        .unwrap_or_else(|| panic!("github missing from inventory: {inventory}"));
    (
        github["health"].as_str().unwrap().to_owned(),
        github["healthReason"].clone(),
    )
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_records_connection_health_on_success_failure_and_recovery() {
    let source = Synthetic::new(&EVERY);
    let test = harness(&source).await;

    // Before any action runs, the connection is unchecked.
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("unchecked".to_owned(), Value::Null)
    );

    // Full success records healthy with no failure reason.
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    // Partial missing permission records degraded with missing_permission.
    source.with(|github| {
        github.accepted.remove(rules::VULNERABILITY_ALERTS);
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("degraded".to_owned(), json!("missing_permission"))
    );

    // Removed installation (404) records failing with missing_permission.
    let installation_path = format!("/app/installations/{INSTALLATION_ID}");
    source.with(|github| {
        github
            .refused
            .insert(installation_path.clone(), StatusCode::NOT_FOUND);
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("failing".to_owned(), json!("missing_permission"))
    );

    // Refused credentials (401) records failing with null reason (distinct from missing_permission).
    source.with(|github| {
        github
            .refused
            .insert(installation_path.clone(), StatusCode::UNAUTHORIZED);
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("failing".to_owned(), Value::Null)
    );

    // Rate limited (429) records degraded with rate_limit.
    source.with(|github| {
        github
            .refused
            .insert(installation_path.clone(), StatusCode::TOO_MANY_REQUESTS);
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("degraded".to_owned(), json!("rate_limit"))
    );

    // Restoring access and running tests again recovers health to healthy.
    source.with(|github| {
        github.refused.remove(&installation_path);
        github
            .accepted
            .insert(rules::VULNERABILITY_ALERTS.to_owned(), "read".to_owned());
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_keeps_connection_healthy_on_per_repository_plan_or_feature_gaps() {
    let source = Synthetic::new(&EVERY);
    let test = harness(&source).await;

    // A clean run records healthy with no failure reason.
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    let repository_test = |report: &Value, rule_id: &str| -> Value {
        report["repositories"][0]["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["ruleId"] == rule_id)
            .cloned()
            .unwrap_or_else(|| panic!("rule {rule_id} missing from report: {report}"))
    };

    // Scenario A: per-repository plan/feature refusals (code scanning 403 when GHAS is not
    // enabled, secret scanning 404 when the repository is public or secret scanning is disabled)
    // still produce insufficient_evidence with out_of_licence / source_unavailable on those rules
    // without degrading the verified GitHub connection health.
    let code_alerts =
        "/repos/northwind/payments-api/code-scanning/alerts?state=open&ref=refs/heads/main";
    let secret_alerts =
        "/repos/northwind/payments-api/secret-scanning/alerts?state=open&hide_secret=true";
    source.with(|github| {
        github
            .refused
            .insert(code_alerts.to_owned(), StatusCode::FORBIDDEN);
        github.refused_bodies.insert(
            code_alerts.to_owned(),
            json!({
                "message": "Advanced Security must be enabled for this repository to use code scanning.",
                "documentation_url": "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                "status": "403"
            }),
        );
        github
            .refused
            .insert(secret_alerts.to_owned(), StatusCode::NOT_FOUND);
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    for (rule_id, reason) in [
        (rules::CODE_SCANNING_CRITICAL_HIGH.id, "out_of_licence"),
        (rules::SECRET_ALERTS_RESOLVED.id, "source_unavailable"),
    ] {
        let entry = repository_test(&report, rule_id);
        assert_eq!(entry["outcome"], "insufficient_evidence", "{report}");
        assert_eq!(entry["coverageReasons"], json!([reason]), "{report}");
    }
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    // Scenario B: omitted security_and_analysis on the repository response (for example a GitHub
    // Free private repository) with no code security configuration leaves secret scanning as
    // insufficient_evidence with source_unavailable while keeping connection health healthy.
    source.with(|github| {
        github.refused.clear();
        github.refused_bodies.clear();
        github.security_and_analysis = Value::Null;
        github.configuration = None;
    });
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let secret = repository_test(&report, rules::SECRET_SCANNING.id);
    assert_eq!(secret["outcome"], "insufficient_evidence", "{report}");
    assert_eq!(
        secret["coverageReasons"],
        json!(["source_unavailable"]),
        "{report}"
    );
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    test.server.abort();
}

mod alerts;
mod code_security;
mod linked_people;
mod owners;
mod plan_limits;
mod security_issues;
mod visibility;
