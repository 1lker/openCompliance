//! The Okta collection and rule against a synthetic org. No test calls Okta.

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{
    Config, Failure, RunSettings, deadline, directory_people, log_streams, observe,
    observe_with_settings, posture,
    roster::Decisions,
    rules::{self, Engine, Enrollment, Outcome, Receipt, SourceError},
    test_support::{
        AIKO, CONTRACTORS, ENGINE_PATH, EVERYONE, FakeOkta, MARCUS, PRIYA, Page, ROSTER,
        lena_excluded, private_key,
    },
};
use open_compliance_connectors::people_source::{AccountState, ReadFailure};

use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, FailingResource, Outcome as ContractOutcome,
        Provider, health::HealthState, portable,
    },
    hr_roster::{Latest, Recorded, Roster},
    test_settings::{Settings, TestParameterValue},
};

fn config(fake: &FakeOkta, key: std::path::PathBuf) -> Arc<Config> {
    Config::fixture("northwind", fake.origin.clone(), key)
}

fn northwind_roster() -> Decisions {
    Decisions::new(&ROSTER, vec![lena_excluded()])
}

fn account<'a>(receipt: &'a Receipt, id: &str) -> &'a super::rules::AccountResult {
    receipt
        .assessment
        .accounts
        .iter()
        .find(|account| account.user_id == id)
        .unwrap()
}

/// A shared buffer the log subscriber writes into.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A token request Okta answers with a rate limit or a timeout leaves health degraded and says
/// Okta could not be reached, never that it refused the key.
#[tokio::test]
async fn a_busy_token_endpoint_is_unavailable_not_a_refused_key() {
    let (_dir, key, _) = private_key();
    for status in [StatusCode::TOO_MANY_REQUESTS, StatusCode::REQUEST_TIMEOUT] {
        let fake = FakeOkta::start().await;
        fake.answer_token_requests(status);
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        assert_eq!(collected.failure, Some(Failure::Unavailable), "{status}");
        assert_eq!(collected.health.state, HealthState::Degraded, "{status}");
        assert_eq!(
            directory_people(&config(&fake, key.clone())).await,
            Err(ReadFailure::Unavailable),
            "{status}"
        );
    }

    // The people list keeps the deactivated accounts, which Okta leaves out of its plain list, and
    // a list that breaks off is no list.
    let fake = FakeOkta::start().await;
    let user = |id: &str, status: &str| {
        json!({"id": id, "status": status, "statusChanged": "2026-12-10T08:00:00.000Z",
               "profile": {"login": format!("{id}@northwind.example"), "firstName": "Ada", "lastName": id}})
    };
    fake.set(
        "/api/v1/users",
        Page::ok(json!([user("one", "ACTIVE")])).then("/api/v1/users?after=2"),
    );
    fake.set(
        "/api/v1/users?after=2",
        Page::ok(json!([user("two", "SUSPENDED")])),
    );
    fake.set(
        "/api/v1/users?filter=status+eq+%22DEPROVISIONED%22",
        Page::ok(json!([user("three", "DEPROVISIONED")])),
    );
    let people = directory_people(&config(&fake, key.clone())).await.unwrap();
    let mut states: Vec<_> = people
        .iter()
        .map(|person| (person.id.as_str(), person.state))
        .collect();
    states.sort_by_key(|(id, _)| *id);
    assert_eq!(
        states,
        [
            ("one", AccountState::Active),
            ("three", AccountState::Suspended),
            ("two", AccountState::Suspended),
        ]
    );
    for (page, failure) in [
        ("/api/v1/users?after=2", ReadFailure::Unavailable),
        ("/api/v1/users", ReadFailure::Refused),
    ] {
        fake.set(page, Page::status(StatusCode::FORBIDDEN));
        assert_eq!(
            directory_people(&config(&fake, key.clone())).await,
            Err(failure),
            "{page}"
        );
    }
}

/// A 404 from authenticator enrollments is never read as "no enrollments" without knowing the
/// engine: on Identity Engine, or when the engine could not be read, it stops the account reads
/// and the run is insufficient evidence, not a failed account.
#[tokio::test]
async fn a_404_from_enrollments_is_never_no_enrollments_without_knowing_the_engine() {
    let (_dir, key, _) = private_key();
    let fake = FakeOkta::start().await;
    let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
    let mut inputs = collected.receipt.inputs;
    let check = |inputs: &rules::Inputs| {
        rules::result(inputs, &rules::assess(inputs), collected.started_at)
    };
    assert_eq!(
        check(&inputs).failing_resources(),
        [
            FailingResource::new(format!("okta-user/{AIKO}"), "aiko.tanaka@northwind.example"),
            FailingResource::new(
                format!("okta-user/{MARCUS}"),
                "marcus.lee@northwind.example"
            ),
        ]
    );
    inputs.accounts_error = Some(SourceError::Unavailable);
    assert!(check(&inputs).failing_resources().is_empty());
    inputs.accounts_error = None;
    inputs.policy = None;
    let unknown_policy = check(&inputs);
    assert_eq!(unknown_policy.outcome(), ContractOutcome::Failed);
    assert!(unknown_policy.failing_resources().is_empty());

    let enrollments = format!("/api/v1/users/{AIKO}/authenticator-enrollments");
    for (label, published, known) in [
        (
            "identity engine",
            Some(json!({"pipeline": "idx"})),
            Some(Engine::IdentityEngine),
        ),
        ("engine not published", None, None),
        (
            "a pipeline this release does not know",
            Some(json!({"pipeline": "v2"})),
            None,
        ),
        ("an answer that is not an org", Some(json!("idx")), None),
    ] {
        let fake = FakeOkta::start().await;
        fake.remove(&enrollments);
        match published {
            Some(body) => fake.set(ENGINE_PATH, Page::ok(body)),
            None => fake.remove(ENGINE_PATH),
        }
        let collected = observe(&config(&fake, key.clone()), &northwind_roster(), deadline()).await;
        let receipt = &collected.receipt;
        assert_eq!(receipt.inputs.engine, known, "{label}");
        assert_eq!(
            receipt.inputs.accounts_error,
            Some(SourceError::Unavailable),
            "{label}"
        );
        assert_eq!(
            receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_ne!(
            account(receipt, AIKO).enrollment,
            Some(Enrollment::NotEnrolled),
            "{label}"
        );
        assert_eq!(fake.hits(&enrollments), 1, "{label}");
        assert_eq!(fake.hits(ENGINE_PATH), 1, "{label}");
    }
    org_checks_fail_on_weak_policies_and_never_pass_on_unread_ones(&key).await;
}

const EVERYONE_GROUP: &str = "/api/v1/groups?filter=type+eq+%22BUILT_IN%22";
const PASSWORDS: &str = "/api/v1/policies?type=PASSWORD";
const PASSWORD_RULES: &str = "/api/v1/policies/pwddefault/rules";
const SESSIONS: &str = "/api/v1/policies?type=OKTA_SIGN_ON";
const SESSION_RULES: &str = "/api/v1/policies/sesdefault/rules";
const DASHBOARD_RULES: &str = "/api/v1/policies/rstdashboard1/rules";
const CONSOLE_RULES: &str = "/api/v1/policies/rstconsole1/rules";
const USERS: &str = "/api/v1/users";

fn session_rule(id: &str, priority: u8, factor: bool, conditions: &Value) -> Value {
    json!({
        "id": id, "name": id, "status": "ACTIVE", "priority": priority, "conditions": conditions,
        "actions": {"signon": {"access": "ALLOW", "requireFactor": factor,
            "session": {"maxSessionIdleMinutes": 60, "maxSessionLifetimeMinutes": 1440}}}
    })
}

fn password_policy(length: u8, common: bool, attempts: u8) -> Value {
    json!([{
        "id": "pwddefault", "name": "Default Policy", "status": "ACTIVE", "priority": 1,
        "conditions": {"people": {"groups": {"include": [EVERYONE]}},
            "authProvider": {"provider": "OKTA"}},
        "settings": {"password": {
            "complexity": {"minLength": length, "dictionary": {"common": {"exclude": common}}},
            "lockout": {"maxAttempts": attempts}}}
    }])
}

fn app_rule(factors: &str) -> Value {
    json!([{"id": "ruldashboard", "name": "Catch-all Rule", "status": "ACTIVE", "priority": 99,
        "actions": {"appSignOn": {"access": "ALLOW",
            "verificationMethod": {"type": "ASSURANCE", "factorMode": factors}}}}])
}

/// An org every check on the whole org passes for.
async fn sound_org() -> FakeOkta {
    let anyone = json!({"network": {"connection": "ANYWHERE"}, "authContext": {"authType": "ANY"}});
    let fake = FakeOkta::start().await;
    fake.set(
        EVERYONE_GROUP,
        Page::ok(json!([{"id": EVERYONE, "profile": {"name": "Everyone"}}])),
    );
    fake.set(PASSWORDS, Page::ok(password_policy(12, true, 10)));
    fake.set(
        PASSWORD_RULES,
        Page::ok(json!([
            {"id": "pwdrule", "name": "Default Rule", "status": "ACTIVE", "priority": 1}
        ])),
    );
    fake.set(
        SESSIONS,
        Page::ok(
            json!([{"id": "sesdefault", "name": "Default Policy", "status": "ACTIVE",
            "priority": 1, "conditions": {"people": {"groups": {"include": [EVERYONE]}}}}]),
        ),
    );
    // The second rule is weak, but the first already decides for everyone.
    fake.set(
        SESSION_RULES,
        Page::ok(json!([
            session_rule("sesrule", 1, true, &anyone),
            session_rule("hidden", 2, false, &anyone),
        ])),
    );
    fake.set(DASHBOARD_RULES, Page::ok(app_rule("2FA")));
    fake.set(
        USERS,
        Page::ok(json!([
            {"id": PRIYA, "status": "ACTIVE", "lastLogin": chrono::Utc::now(),
                "profile": {"login": "priya@northwind.example", "email": "priya@northwind.example"}},
            {"id": MARCUS, "status": "SUSPENDED", "lastLogin": null,
                "profile": {"login": "marcus.lee", "email": "Marcus@northwind.example"}},
        ]))
        .then("/api/v1/users?after=1"),
    );
    fake.set("/api/v1/users?after=1", Page::ok(json!([])));
    fake
}

/// A people list that was read in full, on which Marcus left long ago.
fn marcus_left() -> Latest {
    let person = serde_json::from_value(json!({
        "id": "p-marcus", "status": "leaver", "sourceStatus": "TERMINATED",
        "startDate": null, "endDate": "2020-01-31", "workEmail": "marcus@northwind.example",
        "managerId": null, "department": null, "title": null,
    }))
    .unwrap();
    Latest::One(Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: chrono::Utc::now(),
            complete: true,
            people: vec![person],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    })
}

/// Adds a password policy for the accounts of an Active Directory, as strong as the one for Okta's.
fn directory_policy(fake: &FakeOkta) {
    let mut policies = password_policy(12, true, 10);
    let mut directory = policies[0].clone();
    directory["id"] = json!("pwddirectory");
    directory["conditions"]["authProvider"]["provider"] = json!("ACTIVE_DIRECTORY");
    policies.as_array_mut().unwrap().push(directory);
    fake.set(PASSWORDS, Page::ok(policies));
    fake.set(
        "/api/v1/policies/pwddirectory/rules",
        Page::ok(json!([{"id": "pwdrule2", "status": "ACTIVE", "priority": 1}])),
    );
}

/// A weak rule fails and is named, a part that was not read, or that says something this release
/// does not know, is insufficient evidence, and every record replays to the same outcome.
async fn org_checks_fail_on_weak_policies_and_never_pass_on_unread_ones(key: &std::path::Path) {
    type Change = fn(&FakeOkta);
    type Expected<'a> = &'a [(&'a str, ContractOutcome, &'a str)];
    use ContractOutcome::{Failed, InsufficientEvidence as Unread, Passed};
    let mfa = posture::policies::USERS_MFA.id;
    let password = posture::policies::PASSWORD.id;
    let session = posture::policies::SESSION.id;
    let inactive = posture::accounts::INACTIVE.id;
    let super_admins = posture::accounts::SUPER_ADMINS.id;
    let leavers = posture::leavers::LEAVERS.id;
    let cases: [(&str, Change, Expected<'_>); 34] = [
        ("sound", |_| {}, &[]),
        (
            "no policy scope",
            |fake| fake.revoke_scope(rules::POLICIES_SCOPE),
            &[
                (mfa, Unread, ""),
                (password, Unread, ""),
                (session, Unread, ""),
            ],
        ),
        (
            "no user scope",
            |fake| fake.revoke_scope(rules::USERS_SCOPE),
            &[
                (inactive, Unread, ""),
                (super_admins, Unread, ""),
                (leavers, Unread, ""),
            ],
        ),
        (
            "Everyone group not found",
            |fake| fake.set(EVERYONE_GROUP, Page::ok(json!([]))),
            &[
                (mfa, Unread, ""),
                (password, Unread, ""),
                (session, Unread, ""),
            ],
        ),
        (
            "last page of accounts missing",
            |fake| fake.remove("/api/v1/users?after=1"),
            &[(inactive, Unread, ""), (leavers, Unread, "")],
        ),
        (
            "an account nobody uses",
            |fake| {
                fake.set(
                    USERS,
                    Page::ok(
                        json!([{"id": MARCUS, "status": "LOCKED_OUT", "lastLogin": null,
                        "activated": "2020-01-01T00:00:00.000Z",
                        "profile": {"login": "marcus@northwind.example",
                            "email": "marcus@northwind.example"}}]),
                    ),
                );
            },
            // Marcus left, and a locked account can be used again.
            &[
                (inactive, Failed, "okta-user/00umarcus0lee0000002"),
                (leavers, Failed, "okta-user/00umarcus0lee0000002"),
            ],
        ),
        (
            "an account activated again since its last sign-in",
            |fake| {
                fake.set(
                    USERS,
                    Page::ok(json!([{"id": MARCUS, "status": "ACTIVE",
                        "lastLogin": "2020-01-01T00:00:00.000Z", "activated": chrono::Utc::now(),
                        "profile": {"login": "m.lee@example.com"}}])),
                );
            },
            // An open account whose email Okta left out could be the leaver's.
            &[(leavers, Unread, "")],
        ),
        (
            "an account status not known",
            |fake| {
                fake.set(
                    USERS,
                    Page::ok(json!([
                        {"id": PRIYA, "status": "ACTIVE", "lastLogin": chrono::Utc::now()},
                        {"id": MARCUS, "status": "FROZEN", "lastLogin": chrono::Utc::now()},
                    ])),
                );
            },
            &[(inactive, Unread, ""), (leavers, Unread, "")],
        ),
        (
            "common passwords allowed",
            |fake| fake.set(PASSWORDS, Page::ok(password_policy(12, false, 10))),
            &[(password, Failed, "okta-policy/pwddefault")],
        ),
        (
            "no lockout",
            |fake| fake.set(PASSWORDS, Page::ok(password_policy(12, true, 0))),
            &[(password, Failed, "okta-policy/pwddefault")],
        ),
        (
            "no password policy in use",
            |fake| fake.set(PASSWORDS, Page::ok(json!([]))),
            &[(password, Unread, "")],
        ),
        (
            "a session without a limit",
            |fake| {
                let mut rule = session_rule("sesrule", 1, true, &Value::Null);
                rule["actions"]["signon"]["session"]["maxSessionLifetimeMinutes"] = json!(0);
                fake.set(SESSION_RULES, Page::ok(json!([rule])));
            },
            &[(session, Failed, "okta-policy-rule/sesrule")],
        ),
        (
            "a session whose limits are not stated",
            |fake| {
                let mut rule = session_rule("sesrule", 1, true, &Value::Null);
                rule["actions"]["signon"]["session"] = Value::Null;
                fake.set(SESSION_RULES, Page::ok(json!([rule])));
            },
            &[(session, Unread, "")],
        ),
        (
            "a condition this release does not know hides no later rule",
            |fake| {
                fake.classic();
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([
                        session_rule("some", 1, true, &json!({"moonPhase": {"full": true}})),
                        session_rule("rest", 2, false, &Value::Null),
                    ])),
                );
            },
            &[(mfa, Failed, "okta-policy-rule/rest")],
        ),
        (
            "one factor for the session, engine not known",
            |fake| {
                fake.remove(ENGINE_PATH);
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([session_rule("rest", 1, false, &Value::Null)])),
                );
            },
            &[(mfa, Unread, "")],
        ),
        (
            "one factor for the session, and for contractors in the Admin Console",
            |fake| {
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([session_rule("rest", 1, false, &Value::Null)])),
                );
            },
            &[(mfa, Failed, "okta-policy-rule/rulcontractors")],
        ),
        (
            "one factor for the session, app rules not read",
            |fake| {
                fake.remove(DASHBOARD_RULES);
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([session_rule("rest", 1, false, &Value::Null)])),
                );
            },
            &[(mfa, Unread, "")],
        ),
        (
            "too many super administrators, two of them through a group",
            |fake| {
                fake.set(
                    &format!("/api/v1/groups/{CONTRACTORS}/roles"),
                    Page::ok(json!([{"id": "rag2", "type": "SUPER_ADMIN"}])),
                );
                fake.set(
                    &format!("/api/v1/groups/{CONTRACTORS}/users"),
                    Page::ok(json!([{"id": MARCUS, "status": "ACTIVE"},
                        {"id": AIKO, "status": "ACTIVE"}])),
                );
            },
            &[(super_admins, Failed, "")],
        ),
        (
            "the only super administrator never activated the account",
            |fake| {
                fake.set(
                    &format!("/api/v1/users/{PRIYA}"),
                    Page::ok(json!({"id": PRIYA, "status": "PROVISIONED"})),
                );
            },
            &[(super_admins, Failed, "")],
        ),
        (
            "the only super administrator is locked out",
            |fake| {
                fake.set(
                    &format!("/api/v1/users/{PRIYA}"),
                    Page::ok(json!({"id": PRIYA, "status": "LOCKED_OUT"})),
                );
            },
            &[(super_admins, Failed, "")],
        ),
        (
            "the only super administrator has a status not known",
            |fake| {
                fake.set(
                    &format!("/api/v1/users/{PRIYA}"),
                    Page::ok(json!({"id": PRIYA, "status": "FROZEN"})),
                );
            },
            &[(super_admins, Unread, "")],
        ),
        (
            "more super administrators than allowed only with a status not known",
            |fake| {
                fake.set(
                    &format!("/api/v1/groups/{CONTRACTORS}/roles"),
                    Page::ok(json!([{"id": "rag2", "type": "SUPER_ADMIN", "status": "ACTIVE"}])),
                );
                fake.set(
                    &format!("/api/v1/groups/{CONTRACTORS}/users"),
                    Page::ok(json!([{"id": MARCUS, "status": "ACTIVE"},
                        {"id": AIKO, "status": "ACTIVE"}])),
                );
                fake.set(
                    &format!("/api/v1/users/{AIKO}"),
                    Page::ok(json!({"id": AIKO, "status": "FROZEN"})),
                );
            },
            &[(super_admins, Unread, "")],
        ),
        (
            "the only super administrator role is not active",
            |fake| {
                fake.set(
                    &format!("/api/v1/users/{PRIYA}/roles"),
                    Page::ok(json!([{"id": "ra1", "type": "SUPER_ADMIN", "status": "INACTIVE"}])),
                );
            },
            &[(super_admins, Unread, "")],
        ),
        (
            "a policy for any provider reaches only directory accounts",
            |fake| {
                let mut policies = password_policy(12, true, 10);
                let mut rest = password_policy(4, true, 10)[0].take();
                rest["id"] = json!("pwddirectory");
                rest["priority"] = json!(2);
                rest["conditions"]["authProvider"]["provider"] = json!("ANY");
                policies.as_array_mut().unwrap().push(rest);
                fake.set(PASSWORDS, Page::ok(policies));
                fake.set(
                    "/api/v1/policies/pwddirectory/rules",
                    Page::ok(json!([{"id": "pwdrule2", "status": "ACTIVE", "priority": 1}])),
                );
            },
            &[(password, Unread, "")],
        ),
        (
            "a directory sets the length of its accounts' passwords",
            directory_policy,
            &[(password, Unread, "")],
        ),
        (
            "no password policy for everyone",
            |fake| {
                let mut policies = password_policy(12, true, 10);
                policies[0]["conditions"]["people"]["groups"]["include"] = json!([CONTRACTORS]);
                fake.set(PASSWORDS, Page::ok(policies));
            },
            &[(password, Unread, "")],
        ),
        (
            "a weak password policy without a priority is not hidden",
            |fake| {
                let mut policies = password_policy(12, true, 10);
                let mut weak = password_policy(4, true, 10)[0].take();
                weak["id"] = json!("pwdweak");
                weak["priority"] = Value::Null;
                policies.as_array_mut().unwrap().push(weak);
                fake.set(PASSWORDS, Page::ok(policies));
                fake.set(
                    "/api/v1/policies/pwdweak/rules",
                    Page::ok(json!([{"id": "pwdrule2", "status": "ACTIVE", "priority": 1}])),
                );
            },
            &[(password, Failed, "okta-policy/pwdweak")],
        ),
        (
            "a password policy with a condition not known hides no weak one",
            |fake| {
                let mut policies = password_policy(12, true, 10);
                policies[0]["conditions"]["moonPhase"] = json!({"full": true});
                let mut weak = password_policy(4, true, 10)[0].take();
                weak["id"] = json!("pwdweak");
                weak["priority"] = json!(2);
                policies.as_array_mut().unwrap().push(weak);
                fake.set(PASSWORDS, Page::ok(policies));
                fake.set(
                    "/api/v1/policies/pwdweak/rules",
                    Page::ok(json!([{"id": "pwdrule2", "status": "ACTIVE", "priority": 1}])),
                );
            },
            &[(password, Failed, "okta-policy/pwdweak")],
        ),
        (
            "a password policy without rules is never applied",
            |fake| fake.set(PASSWORD_RULES, Page::ok(json!([]))),
            &[(password, Unread, "")],
        ),
        (
            "a rule without a status hides no weak one",
            |fake| {
                fake.classic();
                let mut unstated = session_rule("sesrule", 1, true, &Value::Null);
                unstated["status"] = Value::Null;
                let rest = session_rule("rest", 2, false, &Value::Null);
                fake.set(SESSION_RULES, Page::ok(json!([unstated, rest])));
            },
            &[(mfa, Failed, "okta-policy-rule/rest")],
        ),
        (
            "no session rule for everyone",
            |fake| {
                fake.classic();
                let office = json!({"network": {"connection": "ZONE", "include": ["nzo1"]}});
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([session_rule("office", 1, true, &office)])),
                );
            },
            &[(mfa, Unread, ""), (session, Unread, "")],
        ),
        (
            "a failure beside a session rule that says nothing names no resource",
            |fake| {
                let mut unstated =
                    session_rule("some", 1, true, &json!({"moonPhase": {"full": true}}));
                unstated["actions"]["signon"]["session"] = Value::Null;
                let mut rest = session_rule("rest", 2, true, &Value::Null);
                rest["actions"]["signon"]["session"]["maxSessionIdleMinutes"] = json!(600);
                fake.set(SESSION_RULES, Page::ok(json!([unstated, rest])));
            },
            &[(session, Failed, "")],
        ),
        (
            "one factor for the session, an app policy that lists no rule",
            |fake| {
                fake.set(CONSOLE_RULES, Page::ok(app_rule("2FA")));
                fake.set(DASHBOARD_RULES, Page::ok(json!([])));
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([session_rule("rest", 1, false, &Value::Null)])),
                );
            },
            &[(mfa, Unread, "")],
        ),
        (
            "more app rules than one export can list",
            |fake| {
                let rules: Vec<Value> = (1..=900)
                    .map(|priority| {
                        let mut rule = app_rule("2FA")[0].take();
                        rule["id"] = json!(format!("rul{priority}"));
                        rule["name"] = json!(format!("Rule {priority} of a large organization"));
                        rule["priority"] = json!(priority);
                        if priority < 900 {
                            rule["conditions"] =
                                json!({"people": {"groups": {"include": [CONTRACTORS]}}});
                        }
                        rule
                    })
                    .collect();
                fake.set(CONSOLE_RULES, Page::ok(json!(rules)));
                fake.set(
                    SESSION_RULES,
                    Page::ok(json!([session_rule("rest", 1, false, &Value::Null)])),
                );
            },
            &[],
        ),
    ];
    let mut settings = RunSettings::defaults();
    settings.posture.super_admins = settings.posture.super_admins.with(
        posture::accounts::SUPER_ADMIN_RANGE.key,
        TestParameterValue::Range { min: 1, max: 2 },
    );
    settings.posture.leavers = settings.posture.leavers.with(
        posture::leavers::LEAVERS_PARAMETERS.parameters[0].key,
        TestParameterValue::Days { days: 0 },
    );
    settings.people = marcus_left();
    for (label, change, expected) in cases {
        let fake = sound_org().await;
        change(&fake);
        let config = config(&fake, key.to_path_buf());
        let collected =
            observe_with_settings(&config, &northwind_roster(), &settings, deadline()).await;
        assert_eq!(collected.posture_checks.len(), posture::RULES.len());
        for check in &collected.posture_checks {
            let rule = check.collection().rule.id;
            let (outcome, resource) = expected
                .iter()
                .find(|(id, ..)| *id == rule)
                .map_or((Passed, ""), |(_, outcome, resource)| (*outcome, *resource));
            assert_eq!(check.outcome(), outcome, "{label}: {rule}");
            assert_eq!(
                check.collection().coverage.state() == CoverageState::Complete,
                outcome == Passed
                    || !resource.is_empty()
                    || (rule, outcome) == (super_admins, Failed),
                "{label}: {rule}"
            );
            // A listing that was read but stated too little never reads as an unreachable source.
            let coverage = &check.collection().coverage;
            assert!(
                coverage.state() != CoverageState::Partial
                    || !coverage
                        .reasons()
                        .contains(&CoverageReason::SourceUnavailable),
                "{label}: {rule}"
            );
            let named: Vec<&str> = check
                .failing_resources()
                .iter()
                .map(|resource| resource.id.as_str())
                .collect();
            let wanted: Vec<&str> = [resource].into_iter().filter(|id| !id.is_empty()).collect();
            assert_eq!(named, wanted, "{label}: {rule}");
            assert_eq!(replayed(check), outcome, "{label}: {rule}");
            assert!(portable::fits("northwind", check), "{label}: {rule}");
        }
    }

    // Okta publishes no number, so without a range the check waits for one.
    let fake = sound_org().await;
    let collected = observe(
        &config(&fake, key.to_path_buf()),
        &northwind_roster(),
        deadline(),
    )
    .await;
    let unset = collected
        .posture_checks
        .iter()
        .find(|check| check.collection().rule.id == super_admins)
        .unwrap();
    assert_eq!(unset.outcome(), Unread);
    // Without a people list nobody who left is known, which is no pass.
    let no_people = collected
        .posture_checks
        .iter()
        .find(|check| check.collection().rule.id == leavers)
        .unwrap();
    assert_eq!(no_people.outcome(), Unread);
    assert_eq!(
        no_people.collection().coverage.reasons(),
        [CoverageReason::NoPeopleRoster]
    );

    // Okta does not report the directory's own password length. Until an operator enters it the
    // check waits for it, and a pass that rests on it says so.
    let entered = posture::policies::DIRECTORY_MIN_LENGTH.key;
    let fake = sound_org().await;
    directory_policy(&fake);
    for (length, expected) in [(None, Unread), (Some(4), Failed), (Some(14), Passed)] {
        let mut settings = RunSettings::defaults();
        if let Some(count) = length {
            settings.posture.password = settings
                .posture
                .password
                .with(entered, TestParameterValue::Count { count });
        }
        let config = config(&fake, key.to_path_buf());
        let collected =
            observe_with_settings(&config, &northwind_roster(), &settings, deadline()).await;
        let check = collected
            .posture_checks
            .iter()
            .find(|check| check.collection().rule.id == password)
            .unwrap();
        assert_eq!(check.outcome(), expected, "{length:?}");
        assert_eq!(replayed(check), expected, "{length:?}");
        let waits: &[&str] = if expected == Unread { &[entered] } else { &[] };
        let rests: &[&str] = if expected == Passed { &[entered] } else { &[] };
        assert_eq!(check.blocking_settings(), waits, "{length:?}");
        assert_eq!(check.entered_settings(), rests, "{length:?}");
        assert_eq!(
            check
                .description()
                .contains("not checked by Open Compliance"),
            length.is_some()
        );
        // A record of the first version, which had no such setting, still replays.
        let first = posture::JUDGES
            .iter()
            .find(|judge| judge.rule_version == posture::policies::PASSWORD_V1.version)
            .unwrap();
        let replay = (first.judge)(&portable::Judged {
            settings: Settings::defaults(&[
                posture::policies::MIN_LENGTH,
                posture::policies::MAX_ATTEMPTS,
            ]),
            judged: &portable::export("northwind", check).unwrap().record["judged"],
            finished_at: check.collection().run.finished_at,
        });
        assert_eq!(replay, Some(Unread));
    }
}

fn replayed(check: &CheckResult) -> ContractOutcome {
    portable::export("northwind", check)
        .unwrap()
        .replay_judged(posture::RULES, &posture::JUDGES)
        .unwrap()
        .outcome
}

const LOG_STREAMS_PAGE_1: &str = "/api/v1/logStreams?limit=200";

fn aws_eventbridge_stream_json(id: &str, name: &str, status: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": log_streams::TYPE_AWS_EVENTBRIDGE,
        "status": status,
        "created": "2026-01-10T09:00:00.000Z",
        "lastUpdated": "2026-06-15T14:30:00.000Z",
        "settings": {
            "accountId": "123456789012",
            "region": "us-east-1",
            "eventSourceName": "aws.partner/okta.com/northwind"
        }
    })
}

fn splunk_stream_json(id: &str, name: &str, status: &str, hec_token: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": log_streams::TYPE_SPLUNK_CLOUD,
        "status": status,
        "created": "2026-02-01T11:00:00.000Z",
        "lastUpdated": "2026-07-20T08:15:00.000Z",
        "settings": {
            "host": "northwind.splunkcloud.com",
            "edition": "aws",
            "token": hec_token
        }
    })
}

/// Active AWS EventBridge and Splunk Cloud log streams pass, record non-secret destination
/// metadata, replay offline to the exact same outcome, and never leak Splunk HEC tokens or Okta
/// credentials into exports or logs.
#[tokio::test]
async fn log_streaming_passes_with_active_stream_replays_offline_and_redacts_secrets() {
    const SPLUNK_HEC_TOKEN: &str = "splunk-hec-live-secret-token-xyz987654";
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeOkta::start().await;
    fake.grant_scope(log_streams::SCOPE);
    fake.set(
        LOG_STREAMS_PAGE_1,
        Page::ok(json!([
            aws_eventbridge_stream_json("lstaws1", "AWS EventBridge SIEM", "ACTIVE"),
            splunk_stream_json(
                "lstsplunk1",
                "Splunk Cloud SIEM",
                "ACTIVE",
                SPLUNK_HEC_TOKEN
            ),
        ])),
    );
    let (_dir, key, pem) = private_key();
    let collected = observe(&config(&fake, key), &northwind_roster(), deadline()).await;
    let check = &collected.log_streams_check;
    assert_eq!(check.outcome(), ContractOutcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);

    let bundle = portable::export("northwind", check).unwrap();
    let verified = bundle
        .replay_judged([log_streams::RULE], &[log_streams::JUDGE])
        .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    let exported = serde_json::to_string(&bundle).unwrap();
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(exported.contains("accountId=123456789012"));
    assert!(exported.contains("region=us-east-1"));
    assert!(exported.contains("host=northwind.splunkcloud.com"));
    assert!(exported.contains("edition=aws"));
    assert!(!exported.contains(SPLUNK_HEC_TOKEN));
    assert!(!logs.contains(SPLUNK_HEC_TOKEN));
    let key_lines: Vec<&str> = pem
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    for secret in fake.secrets() {
        assert!(!exported.contains(&secret));
        assert!(!logs.contains(&secret));
    }
    for line in key_lines {
        assert!(!exported.contains(line));
        assert!(!logs.contains(line));
    }
}
