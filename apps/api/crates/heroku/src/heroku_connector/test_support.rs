//! Synthetic Heroku Platform API v3 server and fixtures for unit and integration tests.
//!
//! Uses `axum::serve` with `Handler::with_state` (no router builders) and supports `Range` /
//! `Next-Range` (`206 Partial Content`) pagination, `401`/`402`/`403`/`429` responses, and
//! pass/fail/insufficient fixtures across all 28 rules.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::Notify};
use url::Url;

use super::{
    Config,
    client::HEROKU_ACCEPT,
    rules::{Parameters, Receipt, RuleOutcome},
    store,
};
#[cfg(test)]
use super::{client::SourceError, rules::Inputs};
use crate::{
    connector_contract::Provider,
    hr_roster::{self, Person, Roster, Status},
};

/// Bearer token accepted by `FakeHeroku`.
pub const TOKEN: &str = "HRKU-AAfixture-secret-token-9f4e2a1b";
/// Embedded drain secret used in fixtures to prove URL credential redaction.
pub const DRAIN_SECRET: &str = "super-secret-drain-password-xyz987";
/// Embedded Fir telemetry exporter header secret to prove header omission.
pub const TELEMETRY_HEADER_SECRET: &str = "Bearer telemetry-header-secret-778899";
/// Embedded OAuth access token returned by `GET /oauth/authorizations` to prove stripping.
pub const OAUTH_LIST_SECRET: &str = "HRKU-never-persist-oauth-list-secret-554433";

/// One synthetic Heroku HTTP response.
#[derive(Clone)]
pub struct Page {
    pub status: StatusCode,
    pub body: Value,
    pub raw_body: Option<String>,
    pub headers: Vec<(String, String)>,
}

impl Page {
    pub fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
            raw_body: None,
            headers: Vec::new(),
        }
    }

    pub fn partial(body: Value, next_range: &str) -> Self {
        Self {
            status: StatusCode::PARTIAL_CONTENT,
            body,
            raw_body: None,
            headers: vec![("Next-Range".to_owned(), next_range.to_owned())],
        }
    }

    pub fn status(status: StatusCode, id: &str, message: &str) -> Self {
        Self {
            status,
            body: json!({ "id": id, "message": message }),
            raw_body: None,
            headers: Vec::new(),
        }
    }

    pub fn redirect(status: StatusCode, location: &str) -> Self {
        Self {
            status,
            body: json!({}),
            raw_body: Some(String::new()),
            headers: vec![("Location".to_owned(), location.to_owned())],
        }
    }

    pub fn raw(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            body: Value::Null,
            raw_body: Some(body.into()),
            headers: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

#[derive(Default)]
struct Inner {
    /// Keyed by `(path_and_query, optional Range header)` -> sequence of pages served on each hit.
    routes: HashMap<(String, Option<String>), Vec<Page>>,
    route_hits: HashMap<(String, Option<String>), usize>,
    hits: HashMap<String, usize>,
    gates: HashMap<String, (Arc<Notify>, Arc<Notify>)>,
    revoked: bool,
}

#[derive(Clone)]
pub struct FakeHeroku {
    inner: Arc<Mutex<Inner>>,
    pub origin: Url,
}

/// Writes `content` to a regular token file inside `dir` and returns its path.
pub fn write_token_file(dir: &Path, content: &str) -> PathBuf {
    let path = dir.join("heroku-token");
    std::fs::write(&path, content).expect("write Heroku test token file");
    path
}

/// Replays a serialized `Receipt` JSON payload offline and returns `(rule_id, outcome)` pairs.
pub fn replay_receipt_outcomes(receipt_json: Value) -> Result<Vec<(String, RuleOutcome)>, String> {
    let receipt: Receipt =
        serde_json::from_value(receipt_json).map_err(|err| format!("decode receipt: {err}"))?;
    let replayed = receipt.replay();
    Ok(replayed
        .assessments
        .into_iter()
        .map(|assessment| (assessment.rule_id, assessment.outcome))
        .collect())
}

/// Returns `true` when offline replay of `receipt_json` matches its stored assessments exactly.
pub fn verify_receipt_matches_replay(receipt_json: Value) -> Result<bool, String> {
    let receipt: Receipt =
        serde_json::from_value(receipt_json).map_err(|err| format!("decode receipt: {err}"))?;
    Ok(receipt.replay() == receipt)
}

/// Attempts `store::claim_due` for `workspace` and, if claimed, runs `run_scheduled_claim` once.
pub async fn claim_due_and_run_scheduled(
    pool: &PgPool,
    config: &Config,
) -> Result<bool, sqlx::Error> {
    let Some(claim) = store::claim_due(pool, config.workspace()).await? else {
        return Ok(false);
    };
    super::run_scheduled_claim(pool, config, &claim, super::deadline()).await;
    Ok(true)
}

/// Calls `store::claim_due` for `workspace` without running collection, releasing any claim.
pub async fn try_claim_due(pool: &PgPool, workspace: &str) -> Result<bool, sqlx::Error> {
    let Some(claim) = store::claim_due(pool, workspace).await? else {
        return Ok(false);
    };
    let mut conn = pool.acquire().await?;
    let _ = store::release(&mut conn, &claim).await;
    Ok(true)
}

/// Builds a minimal valid RFC 5280 ASN.1 DER X.509 PEM certificate carrying exact `UTCTime`
/// (`YYMMDDHHMMSSZ`) validity timestamps for deterministic SAML IdP certificate testing.
pub fn sample_pem_certificate(not_before_utc: &str, not_after_utc: &str) -> String {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push(((body.len() >> 8) & 0xFF) as u8);
            out.push((body.len() & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    let mut validity = Vec::new();
    validity.extend_from_slice(&tlv(0x17, not_before_utc.as_bytes()));
    validity.extend_from_slice(&tlv(0x17, not_after_utc.as_bytes()));

    let mut tbs = Vec::new();
    tbs.extend_from_slice(&tlv(0xA0, &tlv(0x02, &[2]))); // v3
    tbs.extend_from_slice(&tlv(0x02, &[1])); // serialNumber
    tbs.extend_from_slice(&tlv(0x30, &[])); // signature
    tbs.extend_from_slice(&tlv(0x30, &[])); // issuer
    tbs.extend_from_slice(&tlv(0x30, &validity)); // validity

    let mut cert = Vec::new();
    cert.extend_from_slice(&tlv(0x30, &tbs));
    cert.extend_from_slice(&tlv(0x30, &[]));
    cert.extend_from_slice(&tlv(0x03, &[0]));
    let der = tlv(0x30, &cert);

    let encoded = encode_base64(&der);
    format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----")
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Complete operator parameters matching the Northwind compliant fixture.
pub fn northwind_parameters() -> Parameters {
    Parameters {
        leaver_grace_days: Some(1),
        min_team_admins: Some(1),
        max_team_admins: Some(3),
        min_enterprise_managers: Some(1),
        max_enterprise_managers: Some(3),
        allowed_default_roles: Some(vec!["viewer".to_owned(), "member".to_owned()]),
        approved_collaborator_emails: Some(vec!["partner@contractor.example".to_owned()]),
        allowed_collaborator_domains: Some(vec!["contractor.example".to_owned()]),
        approved_non_federated_accounts: Some(vec!["bot@northwind.example".to_owned()]),
        min_archive_months: Some(3),
        allowed_email_domains: Some(vec!["northwind.example".to_owned()]),
        approved_external_members: Some(vec![]),
        production_apps: Some(vec!["nw-prod-api".to_owned(), "nw-fir-prod".to_owned()]),
        max_pending_invitation_days: Some(7),
        max_token_age_days: Some(90),
        require_token_expiry: Some(true),
        approved_key_fingerprints: Some(vec![]),
        max_ssh_key_age_days: Some(90),
        public_facing_spaces: Some(vec![]),
        min_ipv4_prefix_length: Some(24),
        require_shield_space: Some(false),
        internal_apps: Some(vec!["nw-internal-svc".to_owned()]),
        require_shield_data_plans: Some(false),
        exempt_addons: Some(vec![]),
        external_tls_domains: Some(vec![]),
        min_cert_days_remaining: Some(30),
        require_production_ha: Some(true),
        ephemeral_cache_addons: Some(vec![]),
        fail_on_deprecated_stack: Some(true),
        fail_on_allowlist_exceptions: Some(true),
    }
}

/// Complete HR roster containing one terminated leaver already removed from Heroku.
pub fn northwind_hr_roster(as_of: DateTime<Utc>) -> hr_roster::Recorded {
    hr_roster::Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of,
            complete: true,
            people: vec![
                Person {
                    id: "wkr-ana".to_owned(),
                    status: Status::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2023, 1, 10),
                    end_date: None,
                    work_email: Some("ana@northwind.example".to_owned()),
                    manager_id: None,
                    department: Some("Security".to_owned()),
                    title: Some("Admin".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "wkr-cleo".to_owned(),
                    status: Status::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: NaiveDate::from_ymd_opt(2022, 6, 1),
                    end_date: NaiveDate::from_ymd_opt(2026, 1, 15),
                    work_email: Some("cleo@northwind.example".to_owned()),
                    manager_id: Some("wkr-ana".to_owned()),
                    department: Some("Engineering".to_owned()),
                    title: Some("Engineer".to_owned()),
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

/// Complete passing `Inputs` fixture (zero network calls) where all 28 rules pass!
#[cfg(test)]
pub(crate) fn northwind_passing_inputs(now: DateTime<Utc>) -> Inputs {
    use super::client::{
        Account, Addon, AllowedAddonService, App, AppFeature, AuditArchive, AuditEventsDay,
        Collaborator, Domain, EnterpriseAccount, EnterpriseAccountMember, IdentityProviderDetail,
        IdentityProviderRef, InboundRule, InboundRuleset, LogDrain, OAuthAuthorization,
        SniEndpoint, Space, SpaceRef, SslCert, Stack, Team, TeamApp, TeamInvitation, TeamMember,
        TeamPreferences, TelemetryDrain,
    };

    let mut inputs = Inputs::empty(now);
    inputs.target_id = "acc-northwind-1".to_owned();
    inputs.target_name = "Northwind Compliance".to_owned();
    inputs.parameters = northwind_parameters();
    let recorded = northwind_hr_roster(now);
    inputs.hr_roster = Some(recorded.roster);
    inputs.hr_roster_provider = Some(recorded.provider);

    inputs.account = Some(Account {
        id: "acc-northwind-1".to_owned(),
        email: "bot@northwind.example".to_owned(),
        name: Some("Northwind Compliance".to_owned()),
        two_factor_authentication: Some(true),
        federated: Some(false),
        identity_provider: None,
    });

    let idp_ref = IdentityProviderRef {
        id: "idp-okta-1".to_owned(),
        name: Some("Northwind Okta".to_owned()),
    };

    // Enterprise Account created 2 years ago with 3 complete prior calendar months of archives.
    inputs.enterprise_accounts.push(EnterpriseAccount {
        id: "ent-nw-1".to_owned(),
        name: "northwind-enterprise".to_owned(),
        created_at: Some(now - Duration::days(730)),
        permissions: vec!["view".to_owned(), "manage".to_owned()],
        required_email_domains: vec!["northwind.example".to_owned()],
        identity_provider: Some(idp_ref.clone()),
    });
    inputs.enterprise_members.insert(
        "ent-nw-1".to_owned(),
        vec![EnterpriseAccountMember {
            id: "em-1".to_owned(),
            user_id: "usr-ana".to_owned(),
            email: "ana@northwind.example".to_owned(),
            permissions: vec!["view".to_owned(), "manage".to_owned()],
            two_factor_authentication: Some(true),
            identity_provider: Some(idp_ref.clone()),
        }],
    );

    // Build archives for current month + 3 prior complete calendar months.
    let mut archives = Vec::new();
    let (mut y, mut m) = (chrono::Datelike::year(&now), chrono::Datelike::month(&now));
    for idx in 0..=3 {
        archives.push(AuditArchive {
            id: format!("{y:04}-{m:02}"),
            year: y,
            month: m,
            created_at: Some(now - Duration::days(i64::from(idx) * 30)),
            checksum: Some(format!("sha256-valid-checksum-{idx}")),
            size: Some(4096),
            has_url: true,
        });
        if m == 1 {
            y -= 1;
            m = 12;
        } else {
            m -= 1;
        }
    }
    inputs
        .enterprise_archives
        .insert("ent-nw-1".to_owned(), archives);
    inputs.enterprise_events.insert(
        "ent-nw-1".to_owned(),
        AuditEventsDay {
            day: now.date_naive(),
            event_count: 12,
            event_types: vec!["app".to_owned(), "team_member".to_owned()],
        },
    );

    // Team
    inputs.teams.push(Team {
        id: "team-nw-1".to_owned(),
        name: "northwind-prod".to_owned(),
        team_type: Some("enterprise".to_owned()),
        team_role: Some("admin".to_owned()),
        identity_provider: Some(idp_ref.clone()),
    });
    inputs.team_members.insert(
        "team-nw-1".to_owned(),
        vec![
            TeamMember {
                id: "tm-ana".to_owned(),
                user_id: Some("usr-ana".to_owned()),
                email: "ana@northwind.example".to_owned(),
                member_role: Some("admin".to_owned()),
                two_factor_authentication: Some(true),
                federated: Some(true),
                identity_provider: Some(idp_ref.clone()),
            },
            TeamMember {
                id: "tm-bot".to_owned(),
                user_id: Some("usr-bot".to_owned()),
                email: "bot@northwind.example".to_owned(),
                member_role: Some("viewer".to_owned()),
                two_factor_authentication: Some(true),
                federated: Some(false),
                identity_provider: None,
            },
        ],
    );
    inputs.team_preferences.insert(
        "team-nw-1".to_owned(),
        TeamPreferences {
            default_permission: Some("viewer".to_owned()),
            addons_controls: Some(true),
        },
    );
    inputs.team_invitations.insert(
        "team-nw-1".to_owned(),
        vec![TeamInvitation {
            id: "inv-1".to_owned(),
            user_email: "newjoiner@northwind.example".to_owned(),
            invited_role: Some("member".to_owned()),
            invited_by_email: Some("ana@northwind.example".to_owned()),
            created_at: now - Duration::days(2),
            updated_at: Some(now - Duration::days(2)),
        }],
    );
    inputs.team_identity_providers.insert(
        "team-nw-1".to_owned(),
        vec![IdentityProviderDetail {
            id: "idp-okta-1".to_owned(),
            entity_id: Some("https://northwind.okta.com/exk1".to_owned()),
            sso_target_url: Some("https://northwind.okta.com/sso/saml".to_owned()),
            slo_target_url: None,
            updated_at: Some(now - Duration::days(30)),
            certificate_not_before: Some(now - Duration::days(60)),
            certificate_not_after: Some(now + Duration::days(300)),
            certificate_parse_error: false,
        }],
    );

    let space_cedar = SpaceRef {
        id: "spc-cedar-1".to_owned(),
        name: "nw-cedar-space".to_owned(),
        shield: Some(false),
    };
    let space_fir = SpaceRef {
        id: "spc-fir-1".to_owned(),
        name: "nw-fir-space".to_owned(),
        shield: Some(false),
    };
    inputs.spaces.push(Space {
        id: "spc-cedar-1".to_owned(),
        name: "nw-cedar-space".to_owned(),
        shield: Some(false),
        state: Some("allocated".to_owned()),
        region: Some("virginia".to_owned()),
        generation: Some("cedar".to_owned()),
        organization_name: Some("northwind-prod".to_owned()),
    });
    inputs.spaces.push(Space {
        id: "spc-fir-1".to_owned(),
        name: "nw-fir-space".to_owned(),
        shield: Some(false),
        state: Some("allocated".to_owned()),
        region: Some("virginia".to_owned()),
        generation: Some("fir".to_owned()),
        organization_name: Some("northwind-prod".to_owned()),
    });
    inputs.space_inbound_rulesets.insert(
        "spc-cedar-1".to_owned(),
        InboundRuleset {
            id: "rs-1".to_owned(),
            created_at: Some(now - Duration::days(10)),
            created_by: Some("ana@northwind.example".to_owned()),
            rules: vec![InboundRule {
                action: "allow".to_owned(),
                source: "198.51.100.0/24".to_owned(),
            }],
        },
    );
    inputs.space_inbound_rulesets.insert(
        "spc-fir-1".to_owned(),
        InboundRuleset {
            id: "rs-2".to_owned(),
            created_at: Some(now - Duration::days(10)),
            created_by: Some("ana@northwind.example".to_owned()),
            rules: vec![InboundRule {
                action: "allow".to_owned(),
                source: "203.0.113.0/24".to_owned(),
            }],
        },
    );
    inputs.space_telemetry_drains.insert(
        "spc-fir-1".to_owned(),
        vec![TelemetryDrain {
            id: "td-space-1".to_owned(),
            owner_id: Some("spc-fir-1".to_owned()),
            owner_type: Some("space".to_owned()),
            signals: vec!["logs".to_owned(), "metrics".to_owned()],
            exporter_type: Some("otlp".to_owned()),
            exporter_scheme: Some("https".to_owned()),
            exporter_redacted_endpoint: Some("https://otlp.siem.example".to_owned()),
        }],
    );

    // Stacks
    inputs.stacks = vec![
        Stack {
            id: "stk-26".to_owned(),
            name: "heroku-26".to_owned(),
            state: "public".to_owned(),
            default: false,
        },
        Stack {
            id: "stk-24".to_owned(),
            name: "heroku-24".to_owned(),
            state: "public".to_owned(),
            default: true,
        },
        Stack {
            id: "stk-22".to_owned(),
            name: "heroku-22".to_owned(),
            state: "deprecated".to_owned(),
            default: false,
        },
    ];

    // Apps: prod Cedar app + internal Cedar app + Fir prod app
    inputs.team_apps.insert(
        "team-nw-1".to_owned(),
        vec![
            TeamApp {
                id: "app-prod-1".to_owned(),
                name: "nw-prod-api".to_owned(),
                team_id: "team-nw-1".to_owned(),
                team_name: "northwind-prod".to_owned(),
                locked: Some(true),
                archived_at: None,
                internal_routing: Some(false),
                space: Some(space_cedar.clone()),
                stack: Some("heroku-24".to_owned()),
                build_stack: Some("heroku-24".to_owned()),
            },
            TeamApp {
                id: "app-internal-1".to_owned(),
                name: "nw-internal-svc".to_owned(),
                team_id: "team-nw-1".to_owned(),
                team_name: "northwind-prod".to_owned(),
                locked: Some(true),
                archived_at: None,
                internal_routing: Some(true),
                space: Some(space_cedar.clone()),
                stack: Some("heroku-26".to_owned()),
                build_stack: Some("heroku-26".to_owned()),
            },
            TeamApp {
                id: "app-fir-1".to_owned(),
                name: "nw-fir-prod".to_owned(),
                team_id: "team-nw-1".to_owned(),
                team_name: "northwind-prod".to_owned(),
                locked: Some(true),
                archived_at: None,
                internal_routing: Some(false),
                space: Some(space_fir.clone()),
                stack: Some("heroku-24".to_owned()),
                build_stack: Some("heroku-24".to_owned()),
            },
        ],
    );
    inputs.apps = vec![
        App {
            id: "app-prod-1".to_owned(),
            name: "nw-prod-api".to_owned(),
            team_id: Some("team-nw-1".to_owned()),
            team_name: Some("northwind-prod".to_owned()),
            space: Some(space_cedar.clone()),
            generation: Some("cedar".to_owned()),
            stack: Some("heroku-24".to_owned()),
            build_stack: Some("heroku-24".to_owned()),
            acm: Some(true),
            internal_routing: Some(false),
            archived_at: None,
            released_at: Some(now - Duration::days(3)),
            region: Some("virginia".to_owned()),
        },
        App {
            id: "app-internal-1".to_owned(),
            name: "nw-internal-svc".to_owned(),
            team_id: Some("team-nw-1".to_owned()),
            team_name: Some("northwind-prod".to_owned()),
            space: Some(space_cedar),
            generation: Some("cedar".to_owned()),
            stack: Some("heroku-26".to_owned()),
            build_stack: Some("heroku-26".to_owned()),
            acm: Some(false),
            internal_routing: Some(true),
            archived_at: None,
            released_at: Some(now - Duration::days(3)),
            region: Some("virginia".to_owned()),
        },
        App {
            id: "app-fir-1".to_owned(),
            name: "nw-fir-prod".to_owned(),
            team_id: Some("team-nw-1".to_owned()),
            team_name: Some("northwind-prod".to_owned()),
            space: Some(space_fir),
            generation: Some("fir".to_owned()),
            stack: Some("heroku-24".to_owned()),
            build_stack: Some("heroku-24".to_owned()),
            acm: Some(true),
            internal_routing: Some(false),
            archived_at: None,
            released_at: Some(now - Duration::days(1)),
            region: Some("virginia".to_owned()),
        },
    ];

    // Collaborators (one approved external contractor)
    inputs.app_collaborators.insert(
        "app-prod-1".to_owned(),
        vec![Collaborator {
            id: "col-1".to_owned(),
            user_id: Some("usr-partner".to_owned()),
            user_email: "partner@contractor.example".to_owned(),
            user_federated: Some(false),
            collaborator_role: Some("collaborator".to_owned()),
            permissions: vec!["view".to_owned()],
            created_at: Some(now - Duration::days(14)),
            updated_at: Some(now - Duration::days(14)),
        }],
    );
    inputs
        .app_collaborators
        .insert("app-internal-1".to_owned(), vec![]);
    inputs
        .app_collaborators
        .insert("app-fir-1".to_owned(), vec![]);

    // Add-ons: isolated private Postgres + private KVS, all in allowed-addon-services
    let pg_addon = Addon {
        id: "add-pg-1".to_owned(),
        name: "postgresql-private-1".to_owned(),
        addon_service_id: "svc-pg".to_owned(),
        addon_service_name: "heroku-postgresql".to_owned(),
        plan_name: "heroku-postgresql:private-0".to_owned(),
        state: Some("provisioned".to_owned()),
        app_id: Some("app-prod-1".to_owned()),
        app_name: Some("nw-prod-api".to_owned()),
        config_vars: vec!["DATABASE_URL".to_owned()],
        created_at: Some(now - Duration::days(90)),
        updated_at: Some(now - Duration::days(2)),
    };
    let kvs_addon = Addon {
        id: "add-kvs-1".to_owned(),
        name: "redis-private-1".to_owned(),
        addon_service_id: "svc-kvs".to_owned(),
        addon_service_name: "heroku-redis".to_owned(),
        plan_name: "heroku-redis:private-7".to_owned(),
        state: Some("provisioned".to_owned()),
        app_id: Some("app-prod-1".to_owned()),
        app_name: Some("nw-prod-api".to_owned()),
        config_vars: vec!["REDIS_URL".to_owned()],
        created_at: Some(now - Duration::days(90)),
        updated_at: Some(now - Duration::days(2)),
    };
    inputs.app_addons.insert(
        "app-prod-1".to_owned(),
        vec![pg_addon.clone(), kvs_addon.clone()],
    );
    inputs
        .app_addons
        .insert("app-internal-1".to_owned(), vec![]);
    inputs.app_addons.insert("app-fir-1".to_owned(), vec![]);
    inputs
        .team_addons
        .insert("team-nw-1".to_owned(), vec![pg_addon, kvs_addon]);
    inputs.team_allowed_addon_services.insert(
        "team-nw-1".to_owned(),
        vec![
            AllowedAddonService {
                id: "svc-pg".to_owned(),
                name: "heroku-postgresql".to_owned(),
            },
            AllowedAddonService {
                id: "svc-kvs".to_owned(),
                name: "heroku-redis".to_owned(),
            },
        ],
    );

    // Domains & SNI endpoints
    inputs.app_domains.insert(
        "app-prod-1".to_owned(),
        vec![Domain {
            id: "dom-1".to_owned(),
            hostname: "api.northwind.example".to_owned(),
            kind: "custom".to_owned(),
            status: Some("succeeded".to_owned()),
            acm_status: Some("cert issued".to_owned()),
            acm_status_reason: None,
            sni_endpoint_id: Some("sni-1".to_owned()),
            sni_endpoint_name: Some("sni-api".to_owned()),
        }],
    );
    inputs
        .app_domains
        .insert("app-internal-1".to_owned(), vec![]);
    inputs.app_domains.insert("app-fir-1".to_owned(), vec![]);
    inputs.app_sni_endpoints.insert(
        "app-prod-1".to_owned(),
        vec![SniEndpoint {
            id: "sni-1".to_owned(),
            name: "sni-api".to_owned(),
            domains: vec!["api.northwind.example".to_owned()],
            ssl_cert: Some(SslCert {
                id: Some("cert-1".to_owned()),
                ca_signed: Some(true),
                self_signed: Some(false),
                issuer: Some("Let's Encrypt".to_owned()),
                subject: Some("CN=api.northwind.example".to_owned()),
                cert_domains: vec!["api.northwind.example".to_owned()],
                starts_at: Some(now - Duration::days(15)),
                expires_at: Some(now + Duration::days(75)),
            }),
        }],
    );
    inputs
        .app_sni_endpoints
        .insert("app-internal-1".to_owned(), vec![]);
    inputs
        .app_sni_endpoints
        .insert("app-fir-1".to_owned(), vec![]);

    // Cedar Private Space TLS cipher features
    for app_id in ["app-prod-1", "app-internal-1"] {
        inputs.app_features.insert(
            app_id.to_owned(),
            vec![
                AppFeature {
                    id: format!("feat-modern-{app_id}"),
                    name: "spaces-tls-modern".to_owned(),
                    enabled: true,
                    state: Some("general".to_owned()),
                },
                AppFeature {
                    id: format!("feat-legacy-{app_id}"),
                    name: "spaces-tls-legacy".to_owned(),
                    enabled: false,
                    state: Some("general".to_owned()),
                },
            ],
        );
    }

    // Encrypted Cedar log drains
    inputs.app_log_drains.insert(
        "app-prod-1".to_owned(),
        vec![LogDrain {
            id: "drain-1".to_owned(),
            addon_name: None,
            scheme: "syslog+tls".to_owned(),
            host_port: "logs.siem.example:6514".to_owned(),
            redacted_url: "syslog+tls://logs.siem.example:6514".to_owned(),
            has_insecure_fragment: false,
            created_at: Some(now - Duration::days(30)),
        }],
    );
    inputs
        .app_log_drains
        .insert("app-internal-1".to_owned(), vec![]);
    inputs
        .app_telemetry_drains
        .insert("app-fir-1".to_owned(), vec![]);

    // Calling account OAuth authorizations & SSH keys
    inputs.oauth_authorizations = vec![OAuthAuthorization {
        id: "oauth-1".to_owned(),
        description: Some("Open Compliance read-only".to_owned()),
        scope: vec!["identity".to_owned(), "read".to_owned()],
        client_id: None,
        client_name: None,
        created_at: Some(now - Duration::days(10)),
        updated_at: Some(now - Duration::days(10)),
        access_token_expires_in: Some(28800),
        refresh_token_expires_in: None,
        user_id: Some("acc-northwind-1".to_owned()),
        user_email: Some("bot@northwind.example".to_owned()),
    }];
    inputs.ssh_keys = Vec::new();

    inputs
}

/// Helper building a personal-account `Inputs` fixture cleanly in tests.
#[cfg(test)]
pub(crate) fn personal_account_inputs(now: DateTime<Utc>) -> Inputs {
    let mut inputs = Inputs::empty(now);
    inputs.account = Some(super::client::Account {
        id: "acc-personal-1".to_owned(),
        email: "solo@northwind.example".to_owned(),
        name: Some("Solo Personal".to_owned()),
        two_factor_authentication: Some(true),
        federated: Some(false),
        identity_provider: None,
    });
    inputs.enterprise_accounts_error = Some(SourceError::PlanNotIncluded);
    inputs.spaces_error = Some(SourceError::PlanNotIncluded);
    inputs
}

impl FakeHeroku {
    pub async fn start() -> Self {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let service = handle.with_state(inner.clone());
        tokio::spawn(async move {
            axum::serve(listener, service.into_make_service())
                .await
                .unwrap();
        });
        Self { inner, origin }
    }

    /// Starts a fake Heroku server populated with the Northwind compliant Enterprise + Teams
    /// fixture (including raw secrets on drains, telemetry headers, and OAuth authorizations so
    /// tests verify full redaction).
    pub async fn start_northwind() -> Self {
        let fake = Self::start().await;
        fake.seed_northwind();
        fake
    }

    pub fn set(&self, path_and_query: &str, pages: Vec<Page>) {
        self.set_range(path_and_query, None, pages);
    }

    pub fn set_range(&self, path_and_query: &str, range: Option<&str>, pages: Vec<Page>) {
        self.inner
            .lock()
            .unwrap()
            .routes
            .insert((path_and_query.to_owned(), range.map(str::to_owned)), pages);
    }

    pub fn revoke(&self) {
        self.inner.lock().unwrap().revoked = true;
    }

    /// Registers a one-shot gate on `path_and_query`: when a request arrives, `hit` is notified
    /// and the server pauses until `release` is notified.
    pub fn set_gate(&self, path_and_query: &str, hit: Arc<Notify>, release: Arc<Notify>) {
        self.inner
            .lock()
            .unwrap()
            .gates
            .insert(path_and_query.to_owned(), (hit, release));
    }

    pub fn hits(&self, path_and_query: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .hits
            .get(path_and_query)
            .copied()
            .unwrap_or(0)
    }

    pub fn seed_northwind(&self) {
        let now = Utc::now();
        let today_str = now.date_naive().format("%Y-%m-%d").to_string();
        let valid_pem = sample_pem_certificate("250101000000Z", "301231235959Z");

        self.set(
            "/account",
            vec![Page::ok(json!({
                "id": "acc-northwind-1",
                "email": "bot@northwind.example",
                "name": "Northwind Compliance",
                "two_factor_authentication": true,
                "federated": false
            }))],
        );
        self.set(
            "/enterprise-accounts",
            vec![Page::ok(json!([{
                "id": "ent-nw-1",
                "name": "northwind-enterprise",
                "created_at": (now - Duration::days(730)).to_rfc3339(),
                "permissions": [{"name": "view"}, {"name": "manage"}],
                "required_email_domains": ["northwind.example"],
                "identity_provider": {"id": "idp-okta-1", "name": "Northwind Okta"}
            }]))],
        );
        self.set(
            "/enterprise-accounts/ent-nw-1",
            vec![Page::ok(json!({
                "id": "ent-nw-1",
                "name": "northwind-enterprise",
                "created_at": (now - Duration::days(730)).to_rfc3339(),
                "permissions": [{"name": "view"}, {"name": "manage"}],
                "required_email_domains": ["northwind.example"],
                "identity_provider": {"id": "idp-okta-1", "name": "Northwind Okta"}
            }))],
        );
        self.set(
            "/enterprise-accounts/ent-nw-1/members",
            vec![Page::ok(json!([{
                "id": "em-1",
                "user": {"id": "usr-ana", "email": "ana@northwind.example"},
                "permissions": [{"name": "view"}, {"name": "manage"}],
                "two_factor_authentication": true,
                "identity_provider": {"id": "idp-okta-1", "name": "Northwind Okta"}
            }]))],
        );
        self.set(
            "/enterprise-accounts/ent-nw-1/teams",
            vec![Page::ok(json!([{
                "id": "team-nw-1",
                "name": "northwind-prod",
                "type": "enterprise",
                "role": "admin",
                "identity_provider": {"id": "idp-okta-1", "name": "Northwind Okta"}
            }]))],
        );

        // Heroku Platform API v3 `definitions.archive` has no `id` field
        // (https://api.heroku.com/schema).
        let mut archives = Vec::new();
        let (mut y, mut m) = (chrono::Datelike::year(&now), chrono::Datelike::month(&now));
        for idx in 0..=3 {
            archives.push(json!({
                "year": y,
                "month": format!("{m:02}"),
                "created_at": (now - Duration::days(i64::from(idx) * 30)).to_rfc3339(),
                "checksum": format!("sha256-valid-{idx}"),
                "size": 8192,
                "url": "https://s3.amazonaws.com/ephemeral-signed-archive?X-Amz-Signature=secret-archive-sig"
            }));
            if m == 1 {
                y -= 1;
                m = 12;
            } else {
                m -= 1;
            }
        }
        self.set(
            "/enterprise-accounts/ent-nw-1/archives",
            vec![Page::ok(Value::Array(archives))],
        );
        self.set(
            &format!("/enterprise-accounts/ent-nw-1/events?day={today_str}"),
            vec![Page::ok(json!([{"id": "ev-1", "type": "app"}]))],
        );

        self.set(
            "/teams",
            vec![Page::ok(json!([{
                "id": "team-nw-1",
                "name": "northwind-prod",
                "type": "enterprise",
                "role": "admin",
                "identity_provider": {"id": "idp-okta-1", "name": "Northwind Okta"}
            }]))],
        );
        self.set(
            "/teams/northwind-prod/members",
            vec![Page::ok(json!([
                {
                    "id": "tm-ana",
                    "user": {"id": "usr-ana", "email": "ana@northwind.example"},
                    "email": "ana@northwind.example",
                    "role": "admin",
                    "two_factor_authentication": true,
                    "federated": true,
                    "identity_provider": {"id": "idp-okta-1", "name": "Northwind Okta"}
                },
                {
                    "id": "tm-bot",
                    "user": {"id": "usr-bot", "email": "bot@northwind.example"},
                    "email": "bot@northwind.example",
                    "role": "viewer",
                    "two_factor_authentication": true,
                    "federated": false,
                    "identity_provider": null
                }
            ]))],
        );
        self.set(
            "/teams/northwind-prod/preferences",
            vec![Page::ok(json!({
                "default-permission": "viewer",
                "addons-controls": true
            }))],
        );
        self.set(
            "/teams/northwind-prod/invitations",
            vec![Page::ok(json!([]))],
        );
        self.set(
            "/teams/northwind-prod/identity-providers",
            vec![Page::ok(json!([{
                "id": "idp-okta-1",
                "entity_id": "https://northwind.okta.com/exk1",
                "sso_target_url": "https://northwind.okta.com/sso/saml",
                "certificate": valid_pem,
                "updated_at": (now - Duration::days(5)).to_rfc3339()
            }]))],
        );
        self.set(
            "/teams/northwind-prod/apps",
            vec![Page::ok(json!([
                {
                    "id": "app-prod-1",
                    "name": "nw-prod-api",
                    "locked": true,
                    "archived_at": null,
                    "internal_routing": false,
                    "space": {"id": "spc-cedar-1", "name": "nw-cedar-space"},
                    "stack": {"id": "stk-24", "name": "heroku-24"},
                    "build_stack": {"id": "stk-24", "name": "heroku-24"}
                },
                {
                    "id": "app-internal-1",
                    "name": "nw-internal-svc",
                    "locked": true,
                    "archived_at": null,
                    "internal_routing": true,
                    "space": {"id": "spc-cedar-1", "name": "nw-cedar-space"},
                    "stack": {"id": "stk-26", "name": "heroku-26"},
                    "build_stack": {"id": "stk-26", "name": "heroku-26"}
                },
                {
                    "id": "app-fir-1",
                    "name": "nw-fir-prod",
                    "locked": true,
                    "archived_at": null,
                    "internal_routing": false,
                    "space": {"id": "spc-fir-1", "name": "nw-fir-space"},
                    "stack": {"id": "stk-24", "name": "heroku-24"},
                    "build_stack": {"id": "stk-24", "name": "heroku-24"}
                }
            ]))],
        );
        let addons_json = json!([
            {
                "id": "add-pg-1",
                "name": "postgresql-private-1",
                "addon_service": {"id": "svc-pg", "name": "heroku-postgresql"},
                "plan": {"id": "plan-pg", "name": "heroku-postgresql:private-0"},
                "state": "provisioned",
                "app": {"id": "app-prod-1", "name": "nw-prod-api"},
                "config_vars": ["DATABASE_URL"]
            },
            {
                "id": "add-kvs-1",
                "name": "redis-private-1",
                "addon_service": {"id": "svc-kvs", "name": "heroku-redis"},
                "plan": {"id": "plan-kvs", "name": "heroku-redis:private-7"},
                "state": "provisioned",
                "app": {"id": "app-prod-1", "name": "nw-prod-api"},
                "config_vars": ["REDIS_URL"]
            }
        ]);
        self.set(
            "/teams/northwind-prod/addons",
            vec![Page::ok(addons_json.clone())],
        );
        // Heroku Platform API v3 `definitions.allowed-add-on-service` nests
        // `addon_service.{id, name, human_name}` beneath a distinct allowlist entry `id`
        // (https://api.heroku.com/schema).
        self.set(
            "/teams/northwind-prod/allowed-addon-services",
            vec![Page::ok(json!([
                {
                    "id": "allow-entry-pg",
                    "added_at": (now - Duration::days(30)).to_rfc3339(),
                    "addon_service": {
                        "id": "svc-pg",
                        "name": "heroku-postgresql",
                        "human_name": "Heroku Postgres"
                    }
                },
                {
                    "id": "allow-entry-kvs",
                    "added_at": (now - Duration::days(30)).to_rfc3339(),
                    "addon_service": {
                        "id": "svc-kvs",
                        "name": "heroku-redis",
                        "human_name": "Heroku Key-Value Store"
                    }
                }
            ]))],
        );
        self.set(
            "/spaces",
            vec![Page::ok(json!([
                {
                    "id": "spc-cedar-1",
                    "name": "nw-cedar-space",
                    "shield": false,
                    "state": "allocated",
                    "region": {"name": "virginia"},
                    "generation": {"name": "cedar"},
                    "team": {"name": "northwind-prod"}
                },
                {
                    "id": "spc-fir-1",
                    "name": "nw-fir-space",
                    "shield": false,
                    "state": "allocated",
                    "region": {"name": "virginia"},
                    "generation": {"name": "fir"},
                    "team": {"name": "northwind-prod"}
                }
            ]))],
        );
        self.set(
            "/spaces/spc-cedar-1/inbound-ruleset",
            vec![Page::ok(json!({
                "id": "rs-1",
                "rules": [{"action": "allow", "source": "198.51.100.0/24"}]
            }))],
        );
        self.set(
            "/spaces/spc-fir-1/inbound-ruleset",
            vec![Page::ok(json!({
                "id": "rs-2",
                "rules": [{"action": "allow", "source": "203.0.113.0/24"}]
            }))],
        );
        self.set(
            "/spaces/spc-fir-1/telemetry-drains",
            vec![Page::ok(json!([{
                "id": "td-space-1",
                "owner": {"id": "spc-fir-1", "type": "space"},
                "signals": ["logs", "metrics"],
                "exporter": {
                    "type": "otlp",
                    "endpoint": format!("https://ingest:{DRAIN_SECRET}@otlp.siem.example/v1/logs?token={DRAIN_SECRET}"),
                    "headers": {"Authorization": TELEMETRY_HEADER_SECRET}
                }
            }]))],
        );
        self.set(
            "/stacks",
            vec![Page::ok(json!([
                {"id": "stk-26", "name": "heroku-26", "state": "public", "default": false},
                {"id": "stk-24", "name": "heroku-24", "state": "public", "default": true},
                {"id": "stk-22", "name": "heroku-22", "state": "deprecated", "default": false}
            ]))],
        );
        self.set(
            "/apps",
            vec![Page::ok(json!([
                {
                    "id": "app-prod-1",
                    "name": "nw-prod-api",
                    "team": {"id": "team-nw-1", "name": "northwind-prod"},
                    "space": {"id": "spc-cedar-1", "name": "nw-cedar-space", "shield": false},
                    "generation": {"name": "cedar"},
                    "stack": {"name": "heroku-24"},
                    "build_stack": {"name": "heroku-24"},
                    "acm": true,
                    "internal_routing": false,
                    "archived_at": null
                },
                {
                    "id": "app-internal-1",
                    "name": "nw-internal-svc",
                    "team": {"id": "team-nw-1", "name": "northwind-prod"},
                    "space": {"id": "spc-cedar-1", "name": "nw-cedar-space", "shield": false},
                    "generation": {"name": "cedar"},
                    "stack": {"name": "heroku-26"},
                    "build_stack": {"name": "heroku-26"},
                    "acm": false,
                    "internal_routing": true,
                    "archived_at": null
                },
                {
                    "id": "app-fir-1",
                    "name": "nw-fir-prod",
                    "team": {"id": "team-nw-1", "name": "northwind-prod"},
                    "space": {"id": "spc-fir-1", "name": "nw-fir-space", "shield": false},
                    "generation": {"name": "fir"},
                    "stack": {"name": "heroku-24"},
                    "build_stack": {"name": "heroku-24"},
                    "acm": true,
                    "internal_routing": false,
                    "archived_at": null
                }
            ]))],
        );
        self.set(
            "/teams/apps/app-prod-1/collaborators",
            vec![Page::ok(json!([{
                "id": "col-1",
                "user": {"id": "usr-partner", "email": "partner@contractor.example", "federated": false},
                "role": "collaborator",
                "permissions": [{"name": "view"}]
            }]))],
        );
        self.set(
            "/teams/apps/app-internal-1/collaborators",
            vec![Page::ok(json!([]))],
        );
        self.set(
            "/teams/apps/app-fir-1/collaborators",
            vec![Page::ok(json!([]))],
        );
        self.set("/apps/app-prod-1/addons", vec![Page::ok(addons_json)]);
        self.set("/apps/app-internal-1/addons", vec![Page::ok(json!([]))]);
        self.set("/apps/app-fir-1/addons", vec![Page::ok(json!([]))]);
        self.set(
            "/apps/app-prod-1/domains",
            vec![Page::ok(json!([{
                "id": "dom-1",
                "hostname": "api.northwind.example",
                "kind": "custom",
                "status": "succeeded",
                "acm_status": "cert issued",
                "sni_endpoint": {"id": "sni-1", "name": "sni-api"}
            }]))],
        );
        self.set("/apps/app-internal-1/domains", vec![Page::ok(json!([]))]);
        self.set("/apps/app-fir-1/domains", vec![Page::ok(json!([]))]);
        self.set(
            "/apps/app-prod-1/sni-endpoints",
            vec![Page::ok(json!([{
                "id": "sni-1",
                "name": "sni-api",
                "domains": ["api.northwind.example"],
                "ssl_cert": {
                    "id": "cert-1",
                    "ca_signed?": true,
                    "self_signed?": false,
                    "issuer": "Let's Encrypt",
                    "subject": "CN=api.northwind.example",
                    "cert_domains": ["api.northwind.example"],
                    "starts_at": (now - Duration::days(10)).to_rfc3339(),
                    "expires_at": (now + Duration::days(80)).to_rfc3339()
                }
            }]))],
        );
        self.set(
            "/apps/app-internal-1/sni-endpoints",
            vec![Page::ok(json!([]))],
        );
        self.set("/apps/app-fir-1/sni-endpoints", vec![Page::ok(json!([]))]);
        for app_id in ["app-prod-1", "app-internal-1"] {
            self.set(
                &format!("/apps/{app_id}/features"),
                vec![Page::ok(json!([
                    {"id": format!("f-mod-{app_id}"), "name": "spaces-tls-modern", "enabled": true},
                    {"id": format!("f-leg-{app_id}"), "name": "spaces-tls-legacy", "enabled": false}
                ]))],
            );
        }
        self.set(
            "/apps/app-prod-1/log-drains",
            vec![Page::ok(json!([{
                "id": "drain-1",
                "token": "d.secret-drain-token-999",
                "url": format!("https://drainuser:{DRAIN_SECRET}@logs.siem.example:8443/ingest?api_key={DRAIN_SECRET}")
            }]))],
        );
        self.set("/apps/app-internal-1/log-drains", vec![Page::ok(json!([]))]);
        self.set(
            "/apps/app-fir-1/telemetry-drains",
            vec![Page::ok(json!([]))],
        );
        self.set(
            "/oauth/authorizations",
            vec![Page::ok(json!([{
                "id": "oauth-1",
                "description": "Open Compliance read-only",
                "scope": ["identity", "read"],
                "created_at": (now - Duration::days(5)).to_rfc3339(),
                "updated_at": (now - Duration::days(5)).to_rfc3339(),
                "access_token": {"id": "at-1", "token": OAUTH_LIST_SECRET, "expires_in": 28800},
                "refresh_token": {"id": "rt-1", "token": "HRKU-refresh-secret-999", "expires_in": null},
                "grant": {"id": "gr-1", "code": "grant-secret-code-123"},
                "user": {"id": "acc-northwind-1", "email": "bot@northwind.example"}
            }]))],
        );
        self.set("/account/keys", vec![Page::ok(json!([]))]);
    }
}

async fn handle(
    State(inner): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            axum::Json(json!({
                "id": "method_not_allowed",
                "message": "Read-only Heroku endpoints accept GET only"
            })),
        )
            .into_response();
    }
    if headers
        .get(header::ACCEPT)
        .and_then(|val| val.to_str().ok())
        != Some(HEROKU_ACCEPT)
    {
        return (
            StatusCode::NOT_ACCEPTABLE,
            axum::Json(
                json!({"id": "not_acceptable", "message": "Missing Heroku v3 Accept header"}),
            ),
        )
            .into_response();
    }
    let path = uri.path();
    if path.starts_with("/enterprise-accounts/") && path.ends_with("/events") {
        let valid_day = uri.query().is_some_and(|query| {
            query.split('&').any(|pair| {
                pair.strip_prefix("day=")
                    .is_some_and(|val| NaiveDate::parse_from_str(val, "%Y-%m-%d").is_ok())
            })
        });
        if !valid_day {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "id": "invalid_params",
                    "message": "day query parameter (YYYY-MM-DD) is required"
                })),
            )
                .into_response();
        }
    }
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_default();

    let gate = {
        let mut guard = inner.lock().unwrap();
        let authorized = !guard.revoked
            && headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                == Some(format!("Bearer {TOKEN}").as_str());
        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(
                    json!({"id": "unauthorized", "message": "Invalid credentials provided."}),
                ),
            )
                .into_response();
        }
        guard.gates.remove(&path_and_query)
    };
    if let Some((hit, release)) = gate {
        hit.notify_one();
        release.notified().await;
    }

    let mut inner = inner.lock().unwrap();
    let range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    *inner.hits.entry(path_and_query.clone()).or_default() += 1;
    let route_key = if inner
        .routes
        .contains_key(&(path_and_query.clone(), range.clone()))
    {
        (path_and_query, range)
    } else {
        (path_and_query, None)
    };
    let hit = {
        let count = inner.route_hits.entry(route_key.clone()).or_default();
        *count += 1;
        *count
    };
    let Some(pages) = inner.routes.get(&route_key) else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"id": "not_found", "message": "Not found"})),
        )
            .into_response();
    };
    let page = pages[(hit - 1).min(pages.len() - 1)].clone();
    let mut response = match page.raw_body {
        Some(raw) => (
            page.status,
            [(header::CONTENT_TYPE, "application/json")],
            raw,
        )
            .into_response(),
        None => (page.status, axum::Json(page.body)).into_response(),
    };
    for (name, value) in &page.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}
