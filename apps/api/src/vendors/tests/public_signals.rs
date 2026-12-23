use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use futures_util::future::BoxFuture;
use open_compliance_core::scratch_database::ScratchDatabase;
use open_compliance_email_domain::public_signals::{
    DomainSignals, EmailCheck, EmailSignal, HIDDEN_CONTACT, PublicSignalReader, SecurityTxtSignal,
    SignalState, TlsSignal, breaches::BreachNotice,
};

use super::{signal_schedule::SignalSchedule, *};

/// Answers every domain from recorded signals and counts the domains it was asked to read.
#[derive(Default)]
struct Recorded {
    reads: AtomicUsize,
    domains: Mutex<Vec<String>>,
    /// What the next reads find of TLS and the breach catalogue, when a test says so.
    found: Mutex<Option<(SignalState, Option<Vec<BreachNotice>>)>>,
    /// The outcomes of the SPF and DMARC tests the next reads find, when a test says so.
    email: Mutex<Option<[&'static str; 2]>>,
    /// The problems the next reads find in security.txt, by domain, when a test says so.
    files: Mutex<Option<BTreeMap<&'static str, &'static str>>>,
    /// Whether the pages the next reads look at are there, when a test says so.
    page: Mutex<Option<bool>>,
    /// Pauses this installation during the next reads, when a test says so.
    pauses: Mutex<Option<PgPool>>,
}

fn signals(domain: &str) -> DomainSignals {
    // `weak.example` publishes no DMARC record and serves an expired certificate.
    let weak = domain == "weak.example";
    DomainSignals {
        website: None,
        breaches: None,
        breaches_unreadable: None,
        breaches_read_at: None,
        email: EmailSignal {
            state: if weak {
                SignalState::NotMet
            } else {
                SignalState::Met
            },
            checks: vec![EmailCheck {
                title: "DMARC record published".to_owned(),
                outcome: if weak { "failed" } else { "passed" }.to_owned(),
                summary: if weak {
                    format!("No DMARC record is published at {domain} or any parent domain.")
                } else {
                    format!("DMARC record published at {domain} (p=reject).")
                },
            }],
        },
        tls: TlsSignal {
            state: if weak {
                SignalState::NotMet
            } else {
                SignalState::Met
            },
            protocol: (!weak).then(|| "TLS 1.3".to_owned()),
            certificate_expires_at: None,
            problem: weak.then(|| "The certificate has expired.".to_owned()),
        },
        security_txt: SecurityTxtSignal {
            state: SignalState::Unknown,
            url: None,
            contacts: Vec::new(),
            policy: None,
            expires_at: None,
            problem: Some("The website did not answer the request for security.txt.".to_owned()),
        },
        read_at: Utc::now(),
    }
}

impl PublicSignalReader for Recorded {
    fn is_public<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(std::future::ready(
            (!domain.starts_with("unanswered.")).then(|| !domain.starts_with("internal.")),
        ))
    }

    fn page_exists<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(std::future::ready(*self.page.lock().unwrap()))
    }

    fn read<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, DomainSignals> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.domains.lock().unwrap().push(domain.to_owned());
        let mut answer = signals(domain);
        if let Some((tls, breaches)) = self.found.lock().unwrap().clone() {
            answer.tls.state = tls;
            answer.tls.problem =
                (tls == SignalState::NotMet).then(|| "The certificate has expired.".to_owned());
            answer.breaches_read_at = breaches.is_some().then_some(answer.read_at);
            answer.breaches = breaches;
        }
        if let Some(outcomes) = *self.email.lock().unwrap() {
            answer.email.checks = ["SPF", "DMARC"]
                .into_iter()
                .zip(outcomes)
                .map(|(title, outcome)| EmailCheck {
                    title: title.to_owned(),
                    outcome: outcome.to_owned(),
                    // Published by the vendor: PostgreSQL refuses a NUL in a stored read.
                    summary: format!("redirect=\0{}", "x".repeat(5000)),
                })
                .collect();
        }
        if let Some(problems) = self.files.lock().unwrap().as_ref() {
            let problem = problems.get(domain);
            answer.security_txt.problem = problem.map(|problem| (*problem).to_owned());
            answer.security_txt.state = if problem.is_some() {
                SignalState::NotMet
            } else {
                SignalState::Met
            };
        }
        let pauses = self.pauses.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(pool) = pauses {
                sqlx::query(
                    "INSERT INTO installation_identity (id, mode, restored_from_backup_at)
                     VALUES (true, 'unconfirmed', now()) ON CONFLICT DO NOTHING",
                )
                .execute(&pool)
                .await
                .unwrap();
            }
            answer
        })
    }
}

fn notice(title: &str, listed_at: &str) -> BreachNotice {
    BreachNotice {
        title: title.to_owned(),
        breach_date: NaiveDate::from_ymd_opt(2026, 1, 2).unwrap(),
        listed_at: listed_at.parse().unwrap(),
        accounts: 1200,
        data_classes: Vec::new(),
        verified: true,
    }
}

struct Signals {
    fx: Fixture,
    app: Router,
    reader: Arc<Recorded>,
}

async fn signals_fixture() -> Signals {
    signals_on(fixture(None).await)
}

fn signals_on(fx: Fixture) -> Signals {
    let reader = Arc::new(Recorded::default());
    let shared: Arc<dyn PublicSignalReader> = reader.clone();
    let app = fx.app.clone().layer(Extension(shared));
    Signals { fx, app, reader }
}

impl Signals {
    fn path(&self, vendor: &Value, suffix: &str) -> String {
        format!(
            "{VENDORS}/{}/public-signals{suffix}",
            vendor["id"].as_str().unwrap()
        )
    }

    async fn add(&self, vendor: &Value, domain: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &self.path(vendor, "/domains"),
            Some(&self.fx.operator),
            Some(json!({"workspaceId":self.fx.workspace,"memberId":"priya","domain":domain})),
        )
        .await
    }

    async fn remove(&self, vendor: &Value, domain: &str) {
        let path = self.path(vendor, &format!("/domains/{domain}"));
        let request = Request::delete(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &self.fx.operator)
            .body(Body::empty())
            .unwrap();
        let removed = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(removed.status(), StatusCode::OK);
    }

    async fn read_again(&self, vendor: &Value) -> (StatusCode, Value) {
        call(
            &self.app,
            &self.path(vendor, "/read"),
            Some(&self.fx.operator),
            Some(json!({"workspaceId":self.fx.workspace,"memberId":"priya"})),
        )
        .await
    }

    async fn mark_seen(&self, vendor: &Value, ids: &[&str]) -> (StatusCode, Value) {
        call(
            &self.app,
            &self.path(vendor, "/changes/seen"),
            Some(&self.fx.operator),
            Some(json!({"workspaceId":self.fx.workspace,"memberId":"priya","ids":ids})),
        )
        .await
    }

    /// Makes every domain due and runs the schedule once; returns the vendor's changes and how
    /// many messages were raised about them so far.
    async fn scheduled(&self, vendor: &Value) -> (Vec<Value>, i64) {
        sqlx::query("UPDATE vendor_signal_domains SET next_read_at = statement_timestamp()")
            .execute(&self.fx.pool)
            .await
            .unwrap();
        let reader: Arc<dyn PublicSignalReader> = self.reader.clone();
        signal_schedule::run_once(&self.fx.pool, &reader, SignalSchedule::Daily)
            .await
            .unwrap();
        let (status, body) = call(
            &self.app,
            &self.path(vendor, ""),
            Some(&self.fx.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let messages = sqlx::query_scalar(
            "SELECT count(*) FROM notification_events WHERE event_kind = 'vendor_signal_changed'",
        )
        .fetch_one(&self.fx.pool)
        .await
        .unwrap();
        (body["changes"].as_array().unwrap().clone(), messages)
    }
}

/// The schedule tells of what a read finds new, once: never of what the first read found, nor of a
/// read that failed. It runs over every workspace, so it needs a database of its own.
async fn the_schedule_tells_of_a_change_once() {
    let url = std::env::var(DATABASE).unwrap();
    let source = ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR);
    ScratchDatabase::run(source, "oc_vendor_signals", |pool| async move {
        let s = signals_on(fixture_on(pool, None).await);
        let old = notice("Old breach", "2026-02-01T00:00:00Z");
        let new = notice("New breach", "2026-03-01T00:00:00Z");
        let find = |tls, breaches| *s.reader.found.lock().unwrap() = Some((tls, breaches));
        let email = |outcomes| *s.reader.email.lock().unwrap() = Some(outcomes);
        find(SignalState::Met, Some(vec![old.clone()]));
        email(["passed", "failed"]);
        let vendor =
            s.fx.create("signals-scheduled", "Relecloud", "none", "none")
                .await;
        let (status, body) = s.add(&vendor, "relecloud.example").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(s.scheduled(&vendor).await, (Vec::new(), 0));

        find(SignalState::Unknown, None);
        assert_eq!(s.scheduled(&vendor).await, (Vec::new(), 0));

        find(SignalState::NotMet, Some(vec![old, new]));
        let (changes, messages) = s.scheduled(&vendor).await;
        assert_eq!((changes.len(), messages), (2, 1), "{changes:?}");
        assert!(changes.iter().all(|change| change["title"] != "Old breach"));
        assert_eq!(s.scheduled(&vendor).await, (changes.clone(), 1));

        let ids: Vec<&str> = changes.iter().map(|c| c["id"].as_str().unwrap()).collect();
        let (status, seen) = s.mark_seen(&vendor, &ids).await;
        assert_eq!(status, StatusCode::OK, "{seen}");
        assert!(
            seen["changes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|change| change["open"] == false && change["seenBy"]["id"] == "priya"),
            "{seen}"
        );

        // A domain that always failed DMARC still loses SPF, once a later read confirms it.
        email(["failed", "failed"]);
        assert_eq!(s.scheduled(&vendor).await.0.len(), 2);
        sqlx::query(
            "UPDATE vendor_signal_domains SET known_signals = jsonb_set(
                 known_signals, '{email,SPF,lostSince}', to_jsonb(now() - interval '1 day'))",
        )
        .execute(&s.fx.pool)
        .await
        .unwrap();
        let (changes, messages) = s.scheduled(&vendor).await;
        assert_eq!(changes.len(), 3, "{changes:?}");
        assert_eq!((&changes[0]["kind"], messages), (&json!("email_lost"), 1));

        // Listed again after it was removed, the domain starts without its old changes.
        s.remove(&vendor, "relecloud.example").await;
        let (status, again) = s.add(&vendor, "relecloud.example").await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert!(
            again["changes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|change| change["open"] == false),
            "{again}"
        );
        a_first_read_is_not_a_comparison(&s).await;
        a_contact_that_was_never_shown_is_not_a_lost_one(&s).await;
        only_a_public_website_is_listed(&s).await;
        an_owner_and_program_manager_gets_one_message(&s).await;
        a_large_register_does_not_hold_up_another_workspace(&s, &vendor).await;
        a_restored_copy_contacts_nobody(&s, &vendor).await;
    })
    .await;
}

/// The vendor is not said to be unchanged for a time in which a signal had no earlier read.
async fn a_first_read_is_not_a_comparison(s: &Signals) {
    let vendor =
        s.fx.create("signals-compared", "Proseware", "none", "none")
            .await;
    let find = |breaches| *s.reader.found.lock().unwrap() = Some((SignalState::Met, breaches));
    find(None);
    let (_, first) = s.add(&vendor, "proseware.example").await;
    assert_eq!(first["domains"][0]["comparedSince"], Value::Null, "{first}");
    let listed = Some(vec![notice("Old breach", "2026-02-01T00:00:00Z")]);
    // The catalogue answers for the first time on the second of these reads.
    for (breaches, is_compared) in [(None, true), (listed.clone(), false), (listed, true)] {
        find(breaches);
        assert_eq!(s.scheduled(&vendor).await.0, Vec::<Value>::new());
        let (_, body) = call(&s.app, &s.path(&vendor, ""), Some(&s.fx.operator), None).await;
        let since = &body["domains"][0]["comparedSince"];
        assert_eq!(since.is_string(), is_compared, "{body}");
    }
}

/// A contact that is no longer shown is lost only when it was shown before: a file read before
/// contacts with hidden characters were left out may not have changed.
async fn a_contact_that_was_never_shown_is_not_a_lost_one(s: &Signals) {
    *s.reader.files.lock().unwrap() = Some(BTreeMap::new());
    let mut vendors = Vec::new();
    for (request, domain) in [
        ("signals-unchanged", "unchanged.example"),
        ("signals-edited", "edited.example"),
        ("signals-taken-out", "taken-out.example"),
    ] {
        let vendor = s.fx.create(request, "Contoso", "none", "none").await;
        let (status, body) = s.add(&vendor, domain).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        vendors.push(vendor);
    }
    // As a read before that rule left it, with a loss that waits to be confirmed.
    sqlx::query(
        "UPDATE vendor_signal_domains SET known_signals = jsonb_set(
             known_signals - 'hasShownContact', '{securityTxt,lostSince}',
             to_jsonb(now() - interval '1 day'))
         WHERE domain = 'unchanged.example'",
    )
    .execute(&s.fx.pool)
    .await
    .unwrap();
    *s.reader.files.lock().unwrap() = Some(BTreeMap::from([
        ("unchanged.example", HIDDEN_CONTACT),
        ("edited.example", HIDDEN_CONTACT),
        ("taken-out.example", "The file lists no Contact field."),
    ]));
    s.scheduled(&vendors[0]).await;
    let waiting: Vec<String> = sqlx::query_scalar(
        "UPDATE vendor_signal_domains SET known_signals = jsonb_set(
             known_signals, '{securityTxt,lostSince}', to_jsonb(now() - interval '1 day'))
         WHERE known_signals->'securityTxt' ? 'lostSince' RETURNING domain",
    )
    .fetch_all(&s.fx.pool)
    .await
    .unwrap();
    assert!(!waiting.contains(&"unchanged.example".to_owned()));
    for (vendor, is_lost) in vendors.iter().zip([false, true, true]) {
        let (changes, _) = s.scheduled(vendor).await;
        let kinds: Vec<_> = changes.iter().map(|change| &change["kind"]).collect();
        let expected = json!("security_txt_lost");
        assert_eq!(kinds, vec![&expected; usize::from(is_lost)], "{changes:?}");
        // Only the file whose contact was never shown has nothing to be compared with.
        let (_, body) = call(&s.app, &s.path(vendor, ""), Some(&s.fx.operator), None).await;
        assert_eq!(
            body["domains"][0]["securityTxtNotCompared"], !is_lost,
            "{body}"
        );
    }
    *s.reader.files.lock().unwrap() = None;
}

/// A change of a vendor without an owner goes to every program manager at once. One who owns a
/// vendor too gets what is told in the same look as one message. The page that did not
/// answer is named, and only while the record names it.
async fn an_owner_and_program_manager_gets_one_message(s: &Signals) {
    let own = signals_on(fixture_on(s.fx.pool.clone(), None).await);
    let fx = &own.fx;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "left", Role::Operator).await;
    let find = |titles: &[&str]| {
        let listed = titles
            .iter()
            .zip([
                "2026-02-01T00:00:00Z",
                "2026-03-01T00:00:00Z",
                "2026-04-01T00:00:00Z",
            ])
            .map(|(title, at)| notice(title, at));
        *own.reader.found.lock().unwrap() = Some((SignalState::Met, Some(listed.collect())));
    };
    let mut vendors = Vec::new();
    for (name, owner, page) in [
        (
            "Owned",
            "priya",
            Some("https://trust.owned.example/security"),
        ),
        (
            "Unowned",
            "left",
            Some("https://elsewhere.example/security"),
        ),
    ] {
        let mut body = fx.vendor_body(&name.to_lowercase(), name, "none", "none");
        body["ownerMemberId"] = json!(owner);
        body["securityPageUrl"] = json!(page);
        let (status, created) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        vendors.push(created["vendor"].clone());
    }
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, deactivated_at)
         VALUES ($1, 'left', 'Left', now())
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET deactivated_at = now()",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let events = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM notification_events
             WHERE workspace_id = $1 AND event_kind = 'vendor_signal_changed'",
        )
        .bind(&fx.workspace)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
    };

    find(&[]);
    own.add(&vendors[0], "owned.example").await;
    own.scheduled(&vendors[0]).await;
    find(&["First"]);
    own.scheduled(&vendors[0]).await;
    assert_eq!(events().await, 1);
    find(&["First"]);
    own.add(&vendors[1], "unowned.example").await;
    find(&["First", "Second"]);
    own.scheduled(&vendors[0]).await;
    assert_eq!(events().await, 2, "only the owner was told within the day");
    find(&["First", "Second", "Third"]);
    own.scheduled(&vendors[0]).await;
    assert_eq!(events().await, 2, "both were told within the day");

    sqlx::query(
        "UPDATE vendor_signal_changes SET announced_at = announced_at - interval '2 days'
         WHERE workspace_id = $1",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    own.scheduled(&vendors[0]).await;
    own.scheduled(&vendors[0]).await;
    assert_eq!(events().await, 4);
    let state = AppState {
        pool: fx.pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let config = crate::notifications::config::Config {
        smtp: None,
        webhook: None,
        public_origin: ORIGIN.to_owned(),
        due_soon_days: None,
        digest_hour_utc: 0,
        max_attempts: 1,
        retry_after: std::time::Duration::ZERO,
    };
    crate::notifications::worker::run_once(&state, &config)
        .await
        .unwrap();
    let told: Vec<(String, String)> = sqlx::query_as(
        "SELECT recipient_member_id, title FROM in_app_notifications
         WHERE workspace_id = $1 AND event_kind = 'vendor_signal_changed'
         ORDER BY recipient_member_id, id",
    )
    .bind(&fx.workspace)
    .fetch_all(&fx.pool)
    .await
    .unwrap();
    let told: Vec<_> = told
        .iter()
        .map(|(member, title)| (member.as_str(), title.as_str()))
        .collect();
    assert_eq!(
        told,
        [
            ("omar", "Unowned: New breach notice on Have I Been Pwned"),
            ("omar", "Unowned: New breach notice on Have I Been Pwned"),
            ("priya", "Owned: New breach notice on Have I Been Pwned"),
            ("priya", "Unowned: New breach notice on Have I Been Pwned"),
            ("priya", "Public signals changed for 2 vendors"),
        ]
    );

    let scheduled = own.app.clone().layer(Extension(SignalSchedule::Daily));
    let unread = async |vendor: &Value| {
        let (_, body) = call(&scheduled, &own.path(vendor, ""), Some(&fx.operator), None).await;
        body["domains"][0]["pagesUnread"].clone()
    };
    let page = "https://trust.owned.example/security";
    assert_eq!(unread(&vendors[0]).await, json!([page]));
    assert_eq!(unread(&vendors[1]).await, json!([]), "not on the domain");
    let (_, body) = call(
        &own.app,
        &own.path(&vendors[0], ""),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(body["domains"][0]["pagesUnread"], json!([]), "no schedule");
    let mut fields = fx.vendor_body("moved", "Owned", "none", "none");
    fields["securityPageUrl"] = json!("https://owned.example/trust");
    fx.changed(&vendors[0], "revisions", "moved", fields).await;
    assert_eq!(unread(&vendors[0]).await, json!([]));
    *own.reader.page.lock().unwrap() = Some(true);
    own.scheduled(&vendors[0]).await;
    assert_eq!(unread(&vendors[0]).await, json!([]));
}

/// The name of a host inside somebody's network never leaves it, and a corrected website takes
/// the place of the one the server listed without closing a breach notice nobody has seen.
async fn only_a_public_website_is_listed(s: &Signals) {
    let mut vendor =
        s.fx.create("signals-website", "Fabrikam", "none", "none")
            .await;
    for (request, website, listed) in [
        (
            "website-internal",
            "https://internal.fabrikam.example/",
            None,
        ),
        (
            "website-unanswered",
            "https://unanswered.fabrikam.example/",
            None,
        ),
        ("website-old", "https://old.example/", Some("old.example")),
        (
            "website-new",
            "https://www.new.example/",
            Some("new.example"),
        ),
    ] {
        let mut fields = s.fx.vendor_body(request, "Fabrikam", "none", "none");
        fields["website"] = json!(website);
        vendor = s.fx.changed(&vendor, "revisions", request, fields).await;
        s.scheduled(&vendor).await;
        let (_, body) = call(&s.app, &s.path(&vendor, ""), Some(&s.fx.operator), None).await;
        let domains = body["domains"].as_array().unwrap();
        assert_eq!(domains.len(), usize::from(listed.is_some()), "{body}");
        assert_eq!(domains.first().and_then(|d| d["domain"].as_str()), listed);
        if listed.is_none() {
            // Without an answer the lookup is tried again after an hour, not after a day.
            let is_soon: bool = sqlx::query_scalar(
                "SELECT website_lookup_due_at < now() + interval '2 hours' FROM vendors
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&s.fx.workspace)
            .bind(vendor["id"].as_str().unwrap().parse::<i64>().unwrap())
            .fetch_one(&s.fx.pool)
            .await
            .unwrap();
            assert_eq!(is_soon, request == "website-unanswered", "{request}");
        }
        if request == "website-old" {
            let old = notice("Old breach", "2026-02-01T00:00:00Z");
            let unseen = notice("Unseen breach", "2026-04-01T00:00:00Z");
            for breaches in [vec![old.clone()], vec![old, unseen]] {
                *s.reader.found.lock().unwrap() = Some((SignalState::Met, Some(breaches)));
                s.scheduled(&vendor).await;
            }
        }
        if request == "website-new" {
            let change = &body["changes"][0];
            assert_eq!(change["title"], "Unseen breach", "{body}");
            assert_eq!(change["domain"], "old.example", "{body}");
            assert_eq!(change["open"], true, "{body}");
        }
    }

    // Only a person's removal closes the notice.
    let (status, body) = s.add(&vendor, "old.example").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    s.remove(&vendor, "old.example").await;
    let (_, body) = call(&s.app, &s.path(&vendor, ""), Some(&s.fx.operator), None).await;
    assert_eq!(body["changes"][0]["open"], false, "{body}");
}

/// `vendor` lists more domains than one look of the schedule reads.
async fn a_restored_copy_contacts_nobody(s: &Signals, vendor: &Value) {
    let reviewed =
        s.fx.create("signals-paused", "Wingtip", "none", "none")
            .await;
    let reviewed = s.fx.tier(&reviewed, "no", "no").await;
    let (status, approved) = s.fx.approve(&reviewed, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let reviewed = approved["vendor"].clone();
    let (status, body) = s.add(&reviewed, "wingtip.example").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "UPDATE vendor_signal_domains SET signals = signals || jsonb_build_object(
             'readAt', statement_timestamp() - interval '2 minutes')
         WHERE domain = 'wingtip.example'",
    )
    .execute(&s.fx.pool)
    .await
    .unwrap();

    // Recognised as a copy while the schedule runs: only the reads under way are finished.
    let reads = || s.reader.reads.load(Ordering::SeqCst);
    let before = reads();
    *s.reader.pauses.lock().unwrap() = Some(s.fx.pool.clone());
    s.scheduled(vendor).await;
    let under_way = reads() - before;
    assert!((1..=4).contains(&under_way), "{under_way}");

    let before = reads();
    s.scheduled(vendor).await;
    for (status, refused) in [
        s.read_again(&reviewed).await,
        s.add(&reviewed, "other.example").await,
    ] {
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "collection_paused");
    }
    let (status, recorded) = call(
        &s.app,
        &format!("{VENDORS}/{}/reviews", reviewed["id"].as_str().unwrap()),
        Some(&s.fx.operator),
        Some(json!({
            "workspaceId":s.fx.workspace,"memberId":"priya","requestId":"signals-paused-review",
            "expectedRevision":reviewed["revision"],"reviewedOn":s.fx.today.to_string(),
            "decision":"continue"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(reads(), before);
}

async fn a_large_register_does_not_hold_up_another_workspace(s: &Signals, vendor: &Value) {
    let other = signals_on(fixture_on(s.fx.pool.clone(), None).await);
    let small = other
        .fx
        .create("signals-small", "Litware", "none", "none")
        .await;
    let (status, body) = other.add(&small, "litware.example").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "INSERT INTO vendor_signal_domains (workspace_id, vendor_id, domain, added_by_member_id, next_read_at)
         SELECT $1, $2, 'large' || n || '.example', 'priya', now() - interval '1 day'
         FROM generate_series(1, 50) n",
    )
    .bind(&s.fx.workspace)
    .bind(vendor["id"].as_str().unwrap().parse::<i64>().unwrap())
    .execute(&s.fx.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE vendor_signal_domains SET next_read_at = now() WHERE workspace_id = $1")
        .bind(&other.fx.workspace)
        .execute(&s.fx.pool)
        .await
        .unwrap();
    s.reader.domains.lock().unwrap().clear();
    let reader: Arc<dyn PublicSignalReader> = s.reader.clone();
    signal_schedule::run_once(&s.fx.pool, &reader, SignalSchedule::Daily)
        .await
        .unwrap();
    let read = s.reader.domains.lock().unwrap();
    assert_eq!(read.len(), 20);
    assert!(read.iter().any(|domain| domain == "litware.example"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn another_workspaces_vendor_reads_like_no_vendor_and_an_ended_vendor_is_not_read() {
    let s = signals_fixture().await;
    let vendor =
        s.fx.create("signals-three", "Fabrikam Pay", "internal", "none")
            .await;
    let missing = json!({"id": "999999999"});
    let (missing_status, missing_body) =
        call(&s.app, &s.path(&missing, ""), Some(&s.fx.operator), None).await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);

    let other = signals_fixture().await;
    let (status, body) = call(
        &other.app,
        &s.path(&vendor, ""),
        Some(&other.fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, missing_body);
    let (status, body) = other.mark_seen(&vendor, &["1"]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, missing_body);
    let (status, _) = other.add(&vendor, "fabrikam.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(other.reader.reads.load(Ordering::SeqCst), 0);

    let vendor = s.fx.tier(&vendor, "no", "no").await;
    let vendor = s.fx.in_use(&vendor).await;
    let ended =
        s.fx.changed(
            &vendor,
            "offboarding",
            "signals-three-end",
            json!({
                "endedOn": s.fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Deletion confirmed by vendor.",
            }),
        )
        .await;
    assert_eq!(ended["status"], "ended");
    let (status, refused) = s.add(&ended, "fabrikam.example").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "vendor_ended");
    let (status, refused) = s.read_again(&ended).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "vendor_ended");
    assert_eq!(s.reader.reads.load(Ordering::SeqCst), 0);

    the_schedule_tells_of_a_change_once().await;
}

/// Never answers: a vendor host that drops the connection.
struct Silent;

impl PublicSignalReader for Silent {
    fn is_public<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(std::future::ready(Some(false)))
    }

    fn read<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, DomainSignals> {
        Box::pin(futures_util::future::pending())
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_review_is_recorded_with_the_stored_read_when_a_domain_does_not_answer_and_a_refused_one_reads_nothing()
 {
    let s = signals_fixture().await;
    let vendor =
        s.fx.create("signals-silent", "Litware Chat", "none", "none")
            .await;
    let vendor = s.fx.tier(&vendor, "no", "no").await;
    let (status, approved) = s.fx.approve(&vendor, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let vendor = approved["vendor"].clone();
    let (status, body) = s.add(&vendor, "silent.example").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["met"], 2, "{body}");

    // A certificate that expired after it was read no longer counts, and a later read that
    // cannot read the breach catalogue keeps the notices known before, with their date.
    sqlx::query(
        "UPDATE vendor_signal_domains SET signals = signals || jsonb_build_object(
             'breaches', '[]'::jsonb,
             'readAt', statement_timestamp() - interval '2 minutes',
             'tls', signals->'tls' || jsonb_build_object(
                 'certificateExpiresAt', statement_timestamp() - interval '1 day'))
         WHERE workspace_id = $1 AND domain = 'silent.example'",
    )
    .bind(&s.fx.workspace)
    .execute(&s.fx.pool)
    .await
    .unwrap();
    // A row stored with a year past 9999 still lists: the whole register reads this column.
    sqlx::query(
        "UPDATE vendor_signal_domains SET signals = jsonb_set(
             signals, '{securityTxt,expiresAt}', '\"+10000-01-01T00:59:59Z\"')
         WHERE workspace_id = $1 AND domain = 'silent.example'",
    )
    .bind(&s.fx.workspace)
    .execute(&s.fx.pool)
    .await
    .unwrap();
    let (status, register) = call(&s.app, VENDORS, Some(&s.fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{register}");
    let (_, listed) = call(&s.app, &s.path(&vendor, ""), Some(&s.fx.operator), None).await;
    assert_eq!(listed["summary"]["met"], 1, "{listed}");
    assert_eq!(
        listed["domains"][0]["signals"]["tls"]["state"], "not_met",
        "{listed}"
    );
    let (status, again) = s.read_again(&vendor).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    let kept = &again["domains"][0]["signals"];
    assert_eq!(kept["breaches"], json!([]), "{again}");
    assert!(kept["breachesReadAt"].is_string(), "{again}");

    sqlx::query(
        "UPDATE vendor_signal_domains SET read_at = read_at - interval '2 minutes'
         WHERE workspace_id = $1 AND domain = 'silent.example'",
    )
    .bind(&s.fx.workspace)
    .execute(&s.fx.pool)
    .await
    .unwrap();
    let stored: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT read_at FROM vendor_signal_domains WHERE workspace_id = $1 AND domain = 'silent.example'",
    )
    .bind(&s.fx.workspace)
    .fetch_one(&s.fx.pool)
    .await
    .unwrap();
    let path = format!("{VENDORS}/{}/reviews", vendor["id"].as_str().unwrap());
    let review = |request: &str, reviewed_on: String| {
        json!({
            "workspaceId":s.fx.workspace,"memberId":"priya","requestId":request,
            "expectedRevision":vendor["revision"],"reviewedOn":reviewed_on,"decision":"continue"
        })
    };

    // A review refused before anything is read reads nothing.
    s.reader.domains.lock().unwrap().clear();
    let tomorrow = (s.fx.today + Days::new(1)).to_string();
    let (status, refused) = call(
        &s.app,
        &path,
        Some(&s.fx.operator),
        Some(review("signals-silent-tomorrow", tomorrow)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "review_date_in_future");
    assert!(s.reader.domains.lock().unwrap().is_empty());

    let silent: Arc<dyn PublicSignalReader> = Arc::new(Silent);
    let app = s.fx.app.clone().layer(Extension(silent));
    let started = std::time::Instant::now();
    let (status, recorded) = call(
        &app,
        &path,
        Some(&s.fx.operator),
        Some(review("signals-silent-record", s.fx.today.to_string())),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    let kept = &recorded["review"]["publicSignals"];
    let read_at = kept["readAt"]
        .as_str()
        .unwrap()
        .parse::<chrono::DateTime<Utc>>()
        .unwrap();
    assert_eq!(read_at, stored, "the review keeps the stored read: {kept}");
}
