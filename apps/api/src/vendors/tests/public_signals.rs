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
