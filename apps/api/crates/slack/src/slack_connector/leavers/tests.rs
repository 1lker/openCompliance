use chrono::{DateTime, Duration, NaiveDate, Utc};

use super::{
    LEAVER_GRACE_DAYS, LEAVERS_DEACTIVATED, LEAVERS_JUDGE, LEAVERS_PARAMETERS, leavers_result,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, FailingResource, Outcome, Provider,
        portable::{self},
    },
    hr_roster::{Person, Recorded, Roster, Status},
    slack_connector::{
        client::{AdminListing, Listing, Member, Profile},
        rules::{OWNER_ADMIN_COUNT_PARAMETERS, Plan, REQUIRED_SCOPES, Reading, USERS_READ_EMAIL},
    },
    test_settings::{Settings, Value},
};

const WORKSPACE: &str = "northwind";

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

/// When the run finished; every date below is counted from it.
fn finished() -> DateTime<Utc> {
    at("2026-12-06T10:00:05Z")
}

/// The day `days` before the run finished.
fn ago(days: i64) -> NaiveDate {
    (finished() - Duration::days(days)).date_naive()
}

fn scopes(list: &[&str]) -> Vec<String> {
    list.iter().map(|scope| (*scope).to_owned()).collect()
}

fn member(id: &str, name: &str, email: Option<&str>, deleted: bool) -> Member {
    Member {
        id: id.to_owned(),
        name: name.to_lowercase().replace(' ', "."),
        real_name: Some(name.to_owned()),
        deleted,
        is_bot: false,
        is_app_user: false,
        is_workflow_bot: false,
        is_stranger: false,
        is_admin: Some(false),
        is_owner: Some(false),
        is_primary_owner: Some(false),
        is_restricted: false,
        is_ultra_restricted: false,
        has_2fa: Some(true),
        profile: Some(Profile {
            email: email.map(str::to_owned),
        }),
    }
}

fn leaver(id: &str, email: Option<&str>, end: Option<NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Leaver,
        source_status: "TERMINATED".to_owned(),
        start_date: Some(ago(900)),
        end_date: end,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn roster(people: Vec<Person>) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished() - Duration::hours(2),
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn grace(days: Option<u16>) -> Settings {
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters);
    match days {
        Some(days) => settings.with(LEAVER_GRACE_DAYS.key, Value::Days { days }),
        None => settings,
    }
}

fn reading<'a>(
    listing: &'a Listing,
    admin: Option<&'a AdminListing>,
    plan: Option<Plan>,
    granted: &'a [String],
) -> Reading<'a> {
    Reading {
        team_id: "T0NORTHWIND",
        team_name: "Northwind",
        plan,
        listing,
        admin,
        deactivated_admin: None,
        admins_and_owners: None,
        granted_scopes: granted,
        sso_enforces_mfa: false,
        sso_not_used: false,
        started_at: at("2026-12-06T10:00:00Z"),
        finished_at: finished(),
    }
}

fn check(members: Vec<Member>, people: Vec<Person>, days: Option<u16>) -> CheckResult {
    let listing = Listing {
        members,
        error: None,
    };
    let granted = scopes(REQUIRED_SCOPES);
    let read = reading(&listing, None, Some(Plan::NotEnterprise), &granted);
    leavers_result(&read, WORKSPACE, Some(&roster(people)), &grace(days))
}

fn fact<'a>(result: &'a CheckResult, key: &str) -> Option<(&'a str, &'a str)> {
    result
        .observations()
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| (fact.label.as_str(), fact.detail.as_str()))
}

fn replayed(result: &CheckResult) -> Outcome {
    let bundle = portable::export(WORKSPACE, result).unwrap();
    bundle
        .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
        .unwrap()
        .outcome
}

#[test]
fn missing_email_scope_or_unreadable_emails_is_insufficient_evidence_never_a_pass() {
    let people = vec![leaver(
        "w-gone",
        Some("gone@northwind.example"),
        Some(ago(30)),
    )];
    let people_roster = roster(people);

    // Scope header lacks users:read.email.
    let with_emails = Listing {
        members: vec![member(
            "U0PRIYA",
            "Priya Shah",
            Some("priya@northwind.example"),
            false,
        )],
        error: None,
    };
    let only_users_read = scopes(&["users:read"]);
    let read = reading(
        &with_emails,
        None,
        Some(Plan::NotEnterprise),
        &only_users_read,
    );
    let result = leavers_result(&read, WORKSPACE, Some(&people_roster), &grace(Some(14)));
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    let (_, detail) = fact(&result, "evidence-gap-email-scope").unwrap();
    assert!(detail.contains(USERS_READ_EMAIL), "{detail}");
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // Scopes not reported, and users.list returned no profile.email on any member.
    let no_emails = Listing {
        members: vec![member("U0PRIYA", "Priya Shah", None, false)],
        error: None,
    };
    let read = reading(&no_emails, None, Some(Plan::NotEnterprise), &[]);
    let result = leavers_result(&read, WORKSPACE, Some(&people_roster), &grace(Some(14)));
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(
        fact(&result, "evidence-gap-email-scope")
            .unwrap()
            .1
            .contains(USERS_READ_EMAIL)
    );
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // One active Slack member has no email while another does: cannot pass, but a confirmed active
    // leaver past grace days still fails.
    let partial_emails = vec![
        member(
            "U0PRIYA",
            "Priya Shah",
            Some("priya@northwind.example"),
            false,
        ),
        member("U0MYSTERY", "No Email", None, false),
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
    ];
    let cannot_pass = check(
        partial_emails.clone(),
        vec![leaver(
            "w-gone",
            Some("gone@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(cannot_pass.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        cannot_pass.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        cannot_pass.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(fact(&cannot_pass, "evidence-gap-member-emails").is_some());
    assert_eq!(replayed(&cannot_pass), Outcome::InsufficientEvidence);

    let still_fails = check(
        partial_emails,
        vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(still_fails.outcome(), Outcome::Failed);
    assert_eq!(replayed(&still_fails), Outcome::Failed);
    assert!(still_fails.failing_resources().is_empty());

    // A complete match names the Slack account alone, even when the roster uses another ID.
    let mut listing = with_emails;
    listing.members.push(member(
        "W0ANA",
        "Ana Silva",
        Some("ana@northwind.example"),
        false,
    ));
    let ana = FailingResource::new("slack-user/W0ANA", "Ana Silva");
    let complete = check(
        listing.members.clone(),
        vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(complete.failing_resources(), std::slice::from_ref(&ana));
    assert_eq!(replayed(&complete), Outcome::Failed);

    // Two-factor exceptions must be confined to the failing members of each rule.
    listing.members[0].is_admin = Some(true);
    for user in &mut listing.members {
        user.has_2fa = Some(false);
    }
    let results = |listing: &Listing| {
        let mut read = reading(listing, None, Some(Plan::NotEnterprise), &[]);
        read.sso_not_used = true;
        read.results(&Settings::defaults(OWNER_ADMIN_COUNT_PARAMETERS.parameters))
    };
    let checks = results(&listing);
    let admin = FailingResource::new("slack-user/U0PRIYA", "Priya Shah");
    assert_eq!(checks[0].failing_resources(), std::slice::from_ref(&admin));
    assert_eq!(checks[1].failing_resources(), [admin, ana]);

    listing.members[1].id = "W0/ANA".to_owned();
    assert!(results(&listing)[1].failing_resources().is_empty());
    listing.members[1].id = "W0ANA".to_owned();
    listing.members[1].has_2fa = None;
    let mixed = results(&listing);
    assert_eq!(mixed[1].outcome(), Outcome::Failed);
    assert!(mixed[1].failing_resources().is_empty());
}
