use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use futures_util::future::BoxFuture;
use open_compliance_email_domain::public_signals::{
    DomainSignals, EmailCheck, EmailSignal, PublicSignalReader, SecurityTxtSignal, SignalState,
    TlsSignal,
};

use super::*;

/// Answers every domain from recorded signals and counts the domains it was asked to read.
#[derive(Default)]
struct Recorded {
    reads: AtomicUsize,
    domains: Mutex<Vec<String>>,
}

fn signals(domain: &str) -> DomainSignals {
    // `weak.example` publishes no DMARC record and serves an expired certificate.
    let weak = domain == "weak.example";
    DomainSignals {
        website: None,
        breaches: None,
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
    fn read<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, DomainSignals> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.domains.lock().unwrap().push(domain.to_owned());
        Box::pin(async move { signals(domain) })
    }
}

struct Signals {
    fx: Fixture,
    app: Router,
    reader: Arc<Recorded>,
}

async fn signals_fixture() -> Signals {
    let fx = fixture(None).await;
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

    async fn read_again(&self, vendor: &Value) -> (StatusCode, Value) {
        call(
            &self.app,
            &self.path(vendor, "/read"),
            Some(&self.fx.operator),
            Some(json!({"workspaceId":self.fx.workspace,"memberId":"priya"})),
        )
        .await
    }

    async fn remove(&self, vendor: &Value, domain: &str) -> StatusCode {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::delete(self.path(vendor, &format!("/domains/{domain}")))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &self.fx.operator)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        response.status()
    }

    async fn listed(&self) -> Value {
        let (status, page) = call(&self.app, VENDORS, Some(&self.fx.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn adding_domains_reads_their_signals_and_the_list_counts_what_holds_on_every_domain() {
    let s = signals_fixture().await;
    let vendor =
        s.fx.create("signals-one", "Northwind Mail", "internal", "none")
            .await;

    let (status, empty) = call(&s.app, &s.path(&vendor, ""), Some(&s.fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["domains"], json!([]));
    assert_eq!(empty["summary"], Value::Null);
    let page = s.listed().await;
    assert!(page["vendors"][0].get("publicSignals").is_none(), "{page}");

    // A URL's scheme and path are not a domain; the domain is lowercased.
    let (status, _) = s.add(&vendor, "https://northwind.example/").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = s.add(&vendor, "10.0.0.5").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(s.reader.reads.load(Ordering::SeqCst), 0);

    let (status, added) = s.add(&vendor, "Northwind.Example.").await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let domain = &added["domains"][0];
    assert_eq!(domain["domain"], "northwind.example");
    assert_eq!(domain["addedBy"]["displayName"], "Priya Shah");
    assert_eq!(domain["signals"]["email"]["state"], "met");
    assert_eq!(domain["signals"]["tls"]["protocol"], "TLS 1.3");
    assert!(domain["signals"]["readAt"].is_string());
    assert_eq!(added["summary"], json!({"met":2,"total":4}));

    let (status, added) = s.add(&vendor, "weak.example").await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let weak = &added["domains"][1]["signals"];
    assert_eq!(weak["email"]["state"], "not_met");
    assert_eq!(
        weak["email"]["checks"][0]["summary"],
        "No DMARC record is published at weak.example or any parent domain."
    );
    // Email and TLS no longer hold on every domain; security.txt was never known.
    assert_eq!(added["summary"], json!({"met":0,"total":4}));
    let page = s.listed().await;
    assert_eq!(
        page["vendors"][0]["publicSignals"],
        json!({"met":0,"total":4})
    );

    assert_eq!(s.remove(&vendor, "weak.example").await, StatusCode::OK);
    assert_eq!(
        s.remove(&vendor, "weak.example").await,
        StatusCode::NOT_FOUND
    );
    let page = s.listed().await;
    assert_eq!(
        page["vendors"][0]["publicSignals"],
        json!({"met":2,"total":4})
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn read_again_skips_domains_read_in_the_last_minute_and_caps_the_domains_at_five() {
    let s = signals_fixture().await;
    let vendor =
        s.fx.create("signals-two", "Contoso Files", "internal", "none")
            .await;
    for index in 1..=5 {
        let (status, body) = s.add(&vendor, &format!("d{index}.example")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, refused) = s.add(&vendor, "d6.example").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "vendor_domain_limit");
    // A listed domain may be added again: it is read again, not counted twice.
    let (status, body) = s.add(&vendor, "d5.example").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.reader.reads.load(Ordering::SeqCst), 6);

    let (status, body) = s.read_again(&vendor).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        s.reader.reads.load(Ordering::SeqCst),
        6,
        "read under a minute ago"
    );

    sqlx::query(
        "UPDATE vendor_signal_domains
         SET read_at = read_at - interval '2 minutes',
             signals = jsonb_set(signals, '{readAt}', to_jsonb(to_char((read_at - interval '2 minutes') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')))
         WHERE workspace_id = $1 AND domain IN ('d1.example','d2.example')",
    )
    .bind(&s.fx.workspace)
    .execute(&s.fx.pool)
    .await
    .unwrap();
    s.reader.domains.lock().unwrap().clear();
    let (status, body) = s.read_again(&vendor).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut again = s.reader.domains.lock().unwrap().clone();
    again.sort();
    assert_eq!(again, ["d1.example", "d2.example"]);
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn recording_a_review_reads_stale_domains_again_and_keeps_what_their_signals_showed() {
    let s = signals_fixture().await;
    let vendor =
        s.fx.create("signals-review", "Litware Mail", "none", "none")
            .await;
    let vendor = s.fx.tier(&vendor, "no", "no").await;
    let (status, approved) = s.fx.approve(&vendor, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let vendor = approved["vendor"].clone();
    for domain in ["fresh.example", "stale.example"] {
        let (status, body) = s.add(&vendor, domain).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    sqlx::query(
        "UPDATE vendor_signal_domains
         SET read_at = read_at - interval '2 minutes',
             signals = jsonb_set(signals, '{readAt}', to_jsonb(to_char((read_at - interval '2 minutes') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')))
         WHERE workspace_id = $1 AND domain = 'stale.example'",
    )
    .bind(&s.fx.workspace)
    .execute(&s.fx.pool)
    .await
    .unwrap();
    s.reader.domains.lock().unwrap().clear();

    let review = |request: &str| {
        json!({
            "workspaceId":s.fx.workspace,"memberId":"priya","requestId":request,
            "expectedRevision":vendor["revision"],"reviewedOn":s.fx.today.to_string(),
            "decision":"continue"
        })
    };
    let path = format!("{VENDORS}/{}/reviews", vendor["id"].as_str().unwrap());
    let (status, recorded) = call(
        &s.app,
        &path,
        Some(&s.fx.operator),
        Some(review("signals-review-record")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(*s.reader.domains.lock().unwrap(), ["stale.example"]);
    let kept = &recorded["review"]["publicSignals"];
    assert_eq!(
        (kept["met"].clone(), kept["total"].clone()),
        (json!(2), json!(4)),
        "{kept}"
    );
    let (status, signals) = call(&s.app, &s.path(&vendor, ""), Some(&s.fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{signals}");
    let time = |value: &Value| {
        value
            .as_str()
            .unwrap()
            .parse::<chrono::DateTime<Utc>>()
            .unwrap()
    };
    let oldest = signals["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|domain| time(&domain["signals"]["readAt"]))
        .min()
        .unwrap();
    // The column keeps microseconds; the stored signals keep the reader's own clock.
    assert!(
        (time(&kept["readAt"]) - oldest).abs() < chrono::TimeDelta::milliseconds(1),
        "the review keeps the oldest read: {kept} {oldest}"
    );
    assert!(
        Utc::now() - oldest < chrono::TimeDelta::seconds(60),
        "the stale domain was read again, so the oldest read is fresh"
    );

    // The same request again is the same review: nothing is read, nothing changes.
    let (status, replayed) = call(
        &s.app,
        &path,
        Some(&s.fx.operator),
        Some(review("signals-review-record")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["review"]["publicSignals"], *kept);
    assert_eq!(s.reader.domains.lock().unwrap().len(), 1);

    // A vendor that lists no domain keeps no signals with its review.
    let bare =
        s.fx.create("signals-review-bare", "Litware Files", "none", "none")
            .await;
    let bare = s.fx.tier(&bare, "no", "no").await;
    let (status, approved) = s.fx.approve(&bare, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let (status, recorded) =
        s.fx.review(&approved["vendor"], "signals-review-bare-record", json!({}))
            .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");
    assert_eq!(recorded["review"]["publicSignals"], Value::Null);
}

/// Never answers: a vendor host that drops the connection.
struct Silent;

impl PublicSignalReader for Silent {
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
