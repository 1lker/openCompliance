//! Suggested ISMS register records (`/api/iso-27001/registers/suggestions`): context issues and
//! interested parties derived from the company profile, and interested parties, approved
//! software and continuity dependencies derived from the vendor register. A suggestion is text
//! the operator reviews; accepting it creates an ordinary register record that names the
//! suggestion as its source, so it is not suggested again.

use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    access::Member,
    errors::{database_unavailable, forbidden, invalid, not_found},
    isms_registers::{IsmsRegisterKind, source_fits},
    people::{self, NamesPeople, PersonRef, person_sql},
};

/// The vendors a register reads suggestions from, in name order, at most this many.
const VENDORS_MAX: i64 = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuggestionQuery {
    kind: IsmsRegisterKind,
}

#[derive(Serialize, ToSchema, FromRow)]
pub struct SuggestedVendor {
    id: String,
    name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterSuggestion {
    /// `profile:<answer>` or `vendor:<id>`; send it as `source` when creating the record.
    source: String,
    title: String,
    details: String,
    response: String,
    /// The vendor the suggestion comes from.
    #[schema(required = true)]
    vendor: Option<SuggestedVendor>,
    /// The vendor's owner, when they are an operator who can own the record.
    #[schema(required = true)]
    owner: Option<PersonRef>,
    dismissed: bool,
}

impl NamesPeople for IsmsRegisterSuggestion {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.owner.iter_mut().collect()
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IsmsRegisterSuggestions {
    access: Member,
    /// Whether the company profile has been started; profile suggestions need it.
    profile_started: bool,
    suggestions: Vec<IsmsRegisterSuggestion>,
}

#[derive(FromRow, Default)]
struct Profile {
    headcount: Option<String>,
    work_model: Option<String>,
    markets: Vec<String>,
    data_kinds: Vec<String>,
    cloud_providers: Vec<String>,
}

#[derive(FromRow)]
struct VendorRow {
    id: String,
    name: String,
    service: String,
    data_shared: String,
    approval_conditions: Option<String>,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
}

struct Text {
    source: String,
    title: &'static str,
    details: &'static str,
    response: &'static str,
}

fn text(source: &str, title: &'static str, details: &'static str, response: &'static str) -> Text {
    Text {
        source: source.to_owned(),
        title,
        details,
        response,
    }
}

/// Clause 4.1 issues a profile answer raises.
fn context_from(profile: &Profile) -> Vec<Text> {
    let mut out = Vec::new();
    if matches!(profile.headcount.as_deref(), Some("up_to_10" | "up_to_50")) {
        out.push(text(
            "profile:small_team",
            "Small team",
            "Few people hold many roles, which limits separation of duties and leaves knowledge with one person.",
            "Document key tasks and add a second review where duties cannot be separated.",
        ));
    }
    match profile.work_model.as_deref() {
        Some("remote") => out.push(text(
            "profile:work_model:remote",
            "Remote work",
            "Our people work from home networks and other places outside our control.",
            "Manage devices centrally and require secure access from every location.",
        )),
        Some("hybrid") => out.push(text(
            "profile:work_model:hybrid",
            "Hybrid work",
            "Our people work both in the office and from places outside our control.",
            "Manage devices centrally and apply the same access rules in and out of the office.",
        )),
        _ => {}
    }
    for market in &profile.markets {
        match market.as_str() {
            "eu" => out.push(text(
                "profile:market:eu",
                "EU data protection law",
                "We serve customers in the EU, so the GDPR governs how we handle their personal data.",
                "Keep a record of processing and meet GDPR duties for EU customers.",
            )),
            "uk" => out.push(text(
                "profile:market:uk",
                "UK data protection law",
                "We serve customers in the UK, so the UK GDPR and the Data Protection Act 2018 apply.",
                "Meet UK data protection duties alongside our EU ones.",
            )),
            "us" => out.push(text(
                "profile:market:us",
                "US privacy and breach notification laws",
                "We serve customers in the US, where state laws set privacy and breach notification duties that differ by state.",
                "Track which state laws apply to us and how we meet their notice duties.",
            )),
            "tr" => out.push(text(
                "profile:market:tr",
                "Turkish data protection law (KVKK)",
                "We serve customers in Türkiye, so the KVKK governs how we handle their personal data.",
                "Meet KVKK duties, including registration and breach notification where they apply.",
            )),
            _ => {}
        }
    }
    for kind in &profile.data_kinds {
        match kind.as_str() {
            "personal" => out.push(text(
                "profile:data:personal",
                "Personal data",
                "We process personal data of customers and staff, which attackers target and privacy law protects.",
                "Know where personal data is stored and protect it in line with privacy law.",
            )),
            "card_payments" => out.push(text(
                "profile:data:card_payments",
                "Card payments",
                "Taking card payments brings PCI DSS duties from our payment processor and the card schemes.",
                "Keep card data out of our own systems where possible and confirm our PCI DSS scope every year.",
            )),
            "health" => out.push(text(
                "profile:data:health",
                "Health data",
                "Health data carries stricter legal duties and causes more harm when exposed.",
                "Limit who can reach health data and check the legal basis for each use.",
            )),
            _ => {}
        }
    }
    if !profile.cloud_providers.is_empty() {
        out.push(text(
            "profile:cloud_hosting",
            "Cloud providers",
            "Our service runs on outside cloud providers; an outage or a misconfiguration there affects our customers.",
            "Review each provider's security reports and check our own configuration continuously.",
        ));
    }
    out
}

/// Clause 4.2 interested parties a profile answer names.
fn parties_from(profile: &Profile) -> Vec<Text> {
    let mut out = vec![
        text(
            "profile:customers",
            "Customers",
            "They expect their data to stay confidential and the service to stay available.",
            "Meet our contract and security commitments and tell them about incidents that affect them.",
        ),
        text(
            "profile:staff",
            "Employees and contractors",
            "They need clear security rules, training, and protection of their own personal data.",
            "Publish policies, train everyone, and handle staff data lawfully.",
        ),
        text(
            "profile:owners",
            "Owners and investors",
            "They expect security risks to be managed and the business to keep running.",
            "Report security risks and incidents to them through management review.",
        ),
    ];
    for market in &profile.markets {
        match market.as_str() {
            "eu" => out.push(text(
                "profile:market:eu",
                "EU data protection authorities",
                "They expect GDPR compliance and notice of a personal data breach within 72 hours.",
                "Keep breach handling ready to notify within the legal deadline.",
            )),
            "uk" => out.push(text(
                "profile:market:uk",
                "UK Information Commissioner's Office",
                "It expects UK GDPR compliance and notice of a personal data breach within 72 hours.",
                "Keep breach handling ready to notify within the legal deadline.",
            )),
            "us" => out.push(text(
                "profile:market:us",
                "US regulators",
                "The FTC and state regulators expect truthful security claims and breach notices under state law.",
                "Keep public security claims accurate and know each state's notice duty.",
            )),
            "tr" => out.push(text(
                "profile:market:tr",
                "Turkish Personal Data Protection Authority",
                "It expects KVKK compliance and notice of a personal data breach.",
                "Keep breach handling ready to notify the authority as the law requires.",
            )),
            _ => {}
        }
    }
    if profile
        .data_kinds
        .iter()
        .any(|kind| kind == "card_payments")
    {
        out.push(text(
            "profile:data:card_payments",
            "Payment processor and card schemes",
            "They require PCI DSS compliance for how we take card payments.",
            "Complete the PCI DSS assessment our processor asks for.",
        ));
    }
    out
}

fn data_shared_label(value: &str) -> &'static str {
    match value {
        "none" => "no data",
        "internal" => "internal data",
        "personal" => "personal data",
        _ => "special category personal data",
    }
}

fn from_vendor(
    kind: IsmsRegisterKind,
    vendor: VendorRow,
    dismissed: bool,
) -> IsmsRegisterSuggestion {
    let shared = data_shared_label(&vendor.data_shared);
    let service = sentence(&vendor.service);
    let (details, response) = match kind {
        IsmsRegisterKind::Parties => (
            format!(
                "{service} They expect us to use the service as agreed and to protect the access they give us."
            ),
            "Meet our contract with them and review their security as the vendor review sets out."
                .to_owned(),
        ),
        IsmsRegisterKind::Continuity => (
            format!(
                "{service} It holds {shared}; work that depends on it stops while it is unavailable."
            ),
            format!(
                "Name a fallback and a recovery target for when {} is unavailable.",
                vendor.name
            ),
        ),
        _ => (
            vendor.service,
            vendor
                .approval_conditions
                .unwrap_or_else(|| format!("Approved in the vendor register. It holds {shared}.")),
        ),
    };
    IsmsRegisterSuggestion {
        source: format!("vendor:{}", vendor.id),
        title: vendor.name.clone(),
        details: clip(details),
        response: clip(response),
        vendor: Some(SuggestedVendor {
            id: vendor.id,
            name: vendor.name,
        }),
        owner: vendor.owner,
        dismissed,
    }
}

/// The vendor's service description as a sentence, so more text can follow it.
fn sentence(value: &str) -> String {
    let value = value.trim_end();
    if value.ends_with(['.', '!', '?']) {
        value.to_owned()
    } else {
        format!("{value}.")
    }
}

/// Keeps generated text inside the register's limit without cutting a character in half.
fn clip(value: String) -> String {
    const MAX: usize = open_compliance_core::limits::TEXT_MAX;
    if value.chars().count() <= MAX {
        value
    } else {
        let mut cut: String = value.chars().take(MAX - 1).collect();
        cut.push('…');
        cut
    }
}

async fn dismissed_sources(
    db: &mut PgConnection,
    member: &Member,
    kind: IsmsRegisterKind,
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar(
        "SELECT source FROM isms_register_suggestion_dismissals
         WHERE workspace_id = $1 AND kind = $2",
    )
    .bind(&member.workspace_id)
    .bind(kind)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/iso-27001/registers/suggestions",
    operation_id = "listIsmsRegisterSuggestions",
    params(("kind" = IsmsRegisterKind, Query)),
    responses(
        (status = 200, description = "Suggestions this register has not taken yet, dismissed ones included", body = IsmsRegisterSuggestions),
        (status = 400, description = "Invalid register", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 500, description = "Suggestions unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<SuggestionQuery>, QueryRejection>,
) -> Result<Json<IsmsRegisterSuggestions>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(SuggestionQuery { kind }) = query.map_err(|_| invalid())?;
    let taken: Vec<String> = sqlx::query_scalar(
        "SELECT source FROM isms_register_revisions
         WHERE workspace_id = $1 AND kind = $2 AND source IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(kind)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let dismissed = dismissed_sources(&mut tx, &member, kind).await?;
    let profile: Option<Profile> = sqlx::query_as(
        "SELECT headcount, work_model, markets, data_kinds, cloud_providers
         FROM program_profiles WHERE workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let profile_started = profile.is_some();
    let profile = profile.unwrap_or_default();

    let mut suggestions: Vec<IsmsRegisterSuggestion> = match kind {
        IsmsRegisterKind::Context if profile_started => context_from(&profile),
        IsmsRegisterKind::Parties if profile_started => parties_from(&profile),
        _ => Vec::new(),
    }
    .into_iter()
    .map(|t| IsmsRegisterSuggestion {
        dismissed: dismissed.contains(&t.source),
        source: t.source,
        title: t.title.to_owned(),
        details: t.details.to_owned(),
        response: t.response.to_owned(),
        vendor: None,
        owner: None,
    })
    .collect();

    if source_fits(kind, "vendor:1") {
        let vendors = sqlx::query_as::<_, VendorRow>(concat!(
            "SELECT v.vendor_id::text AS id, v.name, v.service, v.data_shared::text AS data_shared,
                    v.approval_conditions,
                    CASE WHEN EXISTS (SELECT FROM workspace_members m
                                      WHERE (m.workspace_id, m.member_id) = (v.workspace_id, v.owner_member_id)
                                        AND m.role = 'operator')
                         THEN ",
            person_sql!("v.workspace_id", "v.owner_member_id"),
            " END AS owner
             FROM vendor_current v
             WHERE v.workspace_id = $1 AND v.status IN ('approved', 'in_use')
               AND ($2 <> 'continuity' OR v.tier IS DISTINCT FROM 'low')
             ORDER BY lower(v.name), v.vendor_id
             LIMIT $3"
        ))
        .bind(&member.workspace_id)
        .bind(kind.as_str())
        .bind(VENDORS_MAX)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        suggestions.extend(vendors.into_iter().map(|vendor| {
            let source = format!("vendor:{}", vendor.id);
            from_vendor(kind, vendor, dismissed.contains(&source))
        }));
    }
    suggestions.retain(|s| !taken.contains(&s.source));
    people::as_seen_by(member.role, &mut suggestions);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(IsmsRegisterSuggestions {
        access: member,
        profile_started,
        suggestions,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetSuggestionDismissed {
    workspace_id: String,
    member_id: String,
    kind: IsmsRegisterKind,
    source: String,
    /// `true` sets the suggestion aside, `false` restores it.
    dismissed: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SuggestionDismissal {
    access: Member,
    source: String,
    dismissed: bool,
}

#[utoipa::path(
    put,
    path = "/api/iso-27001/registers/suggestions/dismissals",
    operation_id = "setIsmsRegisterSuggestionDismissed",
    request_body = SetSuggestionDismissed,
    responses(
        (status = 200, description = "Suggestion set aside or restored; repeating it changes nothing", body = SuggestionDismissal),
        (status = 400, description = "Invalid suggestion", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Workspace unavailable", body = ApiError),
        (status = 500, description = "Suggestions unavailable", body = ApiError)
    )
)]
pub async fn set_dismissed(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetSuggestionDismissed>, JsonRejection>,
) -> Result<Json<SuggestionDismissal>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !source_fits(input.kind, &input.source) {
        return Err(invalid());
    }
    let changed = if input.dismissed {
        sqlx::query(
            "INSERT INTO isms_register_suggestion_dismissals
                 (workspace_id, kind, source, dismissed_by_member_id)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(input.kind)
        .bind(&input.source)
        .bind(&member.member_id)
    } else {
        sqlx::query(
            "DELETE FROM isms_register_suggestion_dismissals
             WHERE workspace_id = $1 AND kind = $2 AND source = $3",
        )
        .bind(&member.workspace_id)
        .bind(input.kind)
        .bind(&input.source)
    }
    .execute(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        let event = if input.dismissed {
            "isms_register_suggestion_dismissed"
        } else {
            "isms_register_suggestion_restored"
        };
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(event)
        .bind(format!("{}:{}", input.kind.as_str(), input.source))
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(SuggestionDismissal {
        access: member,
        source: input.source,
        dismissed: input.dismissed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_answer() -> Profile {
        Profile {
            headcount: Some("up_to_10".into()),
            work_model: Some("remote".into()),
            markets: ["eu", "uk", "us", "tr", "other"].map(String::from).to_vec(),
            data_kinds: ["personal", "card_payments", "health"]
                .map(String::from)
                .to_vec(),
            cloud_providers: vec!["aws".into()],
        }
    }

    #[test]
    fn profile_suggestions_fit_their_register_and_its_limits() {
        let profile = every_answer();
        for (kind, texts) in [
            (IsmsRegisterKind::Context, context_from(&profile)),
            (IsmsRegisterKind::Parties, parties_from(&profile)),
        ] {
            let mut sources: Vec<_> = texts.iter().map(|t| t.source.clone()).collect();
            sources.sort();
            sources.dedup();
            assert_eq!(sources.len(), texts.len(), "a source is suggested once");
            for t in &texts {
                assert!(source_fits(kind, &t.source), "{}", t.source);
                assert!(t.title.chars().count() <= open_compliance_core::limits::TITLE_MAX);
                assert!(!t.details.is_empty() && !t.response.is_empty());
            }
        }
        assert!(context_from(&Profile::default()).is_empty());
        assert_eq!(parties_from(&Profile::default()).len(), 3);
    }

    #[test]
    fn vendor_text_stays_within_the_register_limit() {
        let vendor = |service: &str| VendorRow {
            id: "7".into(),
            name: "Mailer".into(),
            service: service.into(),
            data_shared: "personal".into(),
            approval_conditions: None,
            owner: None,
        };
        let long = "x".repeat(2000);
        for kind in [
            IsmsRegisterKind::Parties,
            IsmsRegisterKind::Software,
            IsmsRegisterKind::Continuity,
        ] {
            let s = from_vendor(kind, vendor(&long), false);
            assert_eq!(s.source, "vendor:7");
            assert!(s.details.chars().count() <= open_compliance_core::limits::TEXT_MAX);
            assert!(s.response.chars().count() <= open_compliance_core::limits::TEXT_MAX);
        }
        let s = from_vendor(IsmsRegisterKind::Software, vendor("Email delivery"), true);
        assert_eq!(s.details, "Email delivery");
        assert!(s.response.contains("personal data") && s.dismissed);
        let s = from_vendor(
            IsmsRegisterKind::Continuity,
            vendor("Email delivery"),
            false,
        );
        assert!(
            s.details
                .starts_with("Email delivery. It holds personal data;")
        );
    }
}
