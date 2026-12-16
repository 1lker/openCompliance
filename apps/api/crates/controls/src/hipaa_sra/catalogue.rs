//! The HIPAA Security Rule catalogue compiled into the server: the safeguards of 45 CFR
//! 164.308-164.316 and the threats a risk analysis weighs against them.

use std::{collections::HashSet, sync::OnceLock};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{AppError, ErrorCode, limits};

const SHIPPED: &str = include_str!("catalogue.json");
/// The longest safeguard reference or threat key the database accepts.
pub(super) const REFERENCE_MAX: usize = 64;
/// A likelihood or impact of at least 1 and at most this.
pub(super) const SCALE_MAX: i16 = 5;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafeguardFamily {
    Administrative,
    Physical,
    Technical,
    Organizational,
    Documentation,
}

impl SafeguardFamily {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Administrative => "Administrative",
            Self::Physical => "Physical",
            Self::Technical => "Technical",
            Self::Organizational => "Organizational",
            Self::Documentation => "Policies and documentation",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ThreatSource {
    HumanIntentional,
    HumanUnintentional,
    Environmental,
    Technical,
}

impl ThreatSource {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::HumanIntentional => "Human, intentional",
            Self::HumanUnintentional => "Human, unintentional",
            Self::Environmental => "Environmental",
            Self::Technical => "Technical",
        }
    }
}

/// A standard or implementation specification of the Security Rule.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Safeguard {
    /// The regulation reference, such as `164.312(a)(2)(iv)`.
    pub id: String,
    pub family: SafeguardFamily,
    pub standard: String,
    /// The implementation specification; null for the standard itself.
    #[schema(required = true)]
    pub specification: Option<String>,
    /// Required by the rule; false for an addressable implementation specification.
    pub required: bool,
    pub summary: String,
}

/// The risk the web app proposes for the register when a threat is rated as applicable.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThreatRiskTemplate {
    pub title: String,
    pub treatment: String,
}

/// A threat to electronic protected health information and the safeguards that answer it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Threat {
    pub key: String,
    pub title: String,
    pub description: String,
    pub source: ThreatSource,
    /// Safeguard references from the same catalogue.
    pub safeguards: Vec<String>,
    #[schema(minimum = 1, maximum = 5)]
    pub suggested_likelihood: i16,
    #[schema(minimum = 1, maximum = 5)]
    pub suggested_impact: i16,
    pub risk_template: ThreatRiskTemplate,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HipaaSraCatalogue {
    pub safeguards: Vec<Safeguard>,
    pub threats: Vec<Threat>,
}

impl HipaaSraCatalogue {
    pub(super) fn safeguard(&self, id: &str) -> Option<&Safeguard> {
        self.safeguards.iter().find(|safeguard| safeguard.id == id)
    }

    pub(super) fn threat(&self, key: &str) -> Option<&Threat> {
        self.threats.iter().find(|threat| threat.key == key)
    }

    pub(super) fn safeguard_ids(&self) -> Vec<String> {
        self.safeguards.iter().map(|s| s.id.clone()).collect()
    }

    pub(super) fn threat_keys(&self) -> Vec<String> {
        self.threats.iter().map(|t| t.key.clone()).collect()
    }
}

fn loaded() -> &'static Result<HipaaSraCatalogue, Vec<String>> {
    static CATALOGUE: OnceLock<Result<HipaaSraCatalogue, Vec<String>>> = OnceLock::new();
    CATALOGUE.get_or_init(|| parse(SHIPPED))
}

/// The catalogue shipped with this build.
pub(super) fn shipped() -> Result<&'static HipaaSraCatalogue, AppError> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped HIPAA security risk assessment catalogue failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
    })
}

fn parse(content: &str) -> Result<HipaaSraCatalogue, Vec<String>> {
    let catalogue: HipaaSraCatalogue =
        serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])?;
    let problems = problems(&catalogue);
    if problems.is_empty() {
        Ok(catalogue)
    } else {
        Err(problems)
    }
}

fn safeguard_reference(id: &str) -> bool {
    let Some(rest) = ["164.308", "164.310", "164.312", "164.314", "164.316"]
        .iter()
        .find_map(|section| id.strip_prefix(section))
    else {
        return false;
    };
    let mut groups = 0;
    let mut rest = rest;
    while let Some(inner) = rest.strip_prefix('(') {
        let Some((group, after)) = inner.split_once(')') else {
            return false;
        };
        if group.is_empty() || !group.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        groups += 1;
        rest = after;
    }
    rest.is_empty() && groups > 0 && id.len() <= REFERENCE_MAX
}

fn threat_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= REFERENCE_MAX
        && key.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn short(value: &str, maximum: usize) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed == value && value.chars().count() <= maximum
}

/// Unique, well-formed references and keys, text within the register's limits, scores on the
/// scale, and every threat naming only safeguards of this catalogue.
fn problems(catalogue: &HipaaSraCatalogue) -> Vec<String> {
    let mut problems = Vec::new();
    let mut ids = HashSet::new();
    for safeguard in &catalogue.safeguards {
        let id = &safeguard.id;
        if !safeguard_reference(id) || !ids.insert(id.as_str()) {
            problems.push(format!("{id}: invalid or duplicate safeguard reference"));
        }
        if !short(&safeguard.standard, limits::TITLE_MAX)
            || safeguard
                .specification
                .as_deref()
                .is_some_and(|spec| !short(spec, limits::TITLE_MAX))
            || !short(&safeguard.summary, limits::TEXT_MAX)
        {
            problems.push(format!("{id}: empty, padded or long text"));
        }
        if safeguard.specification.is_none() && !safeguard.required {
            problems.push(format!("{id}: a standard is always required"));
        }
    }
    let mut keys = HashSet::new();
    for threat in &catalogue.threats {
        let key = &threat.key;
        if !threat_key(key) || !keys.insert(key.as_str()) {
            problems.push(format!("{key}: invalid or duplicate threat key"));
        }
        if !short(&threat.title, limits::TITLE_MAX)
            || !short(&threat.description, limits::TEXT_MAX)
            || !short(&threat.risk_template.title, limits::TITLE_MAX)
            || !short(&threat.risk_template.treatment, limits::TEXT_MAX)
        {
            problems.push(format!("{key}: empty, padded or long text"));
        }
        for score in [threat.suggested_likelihood, threat.suggested_impact] {
            if !(1..=SCALE_MAX).contains(&score) {
                problems.push(format!("{key}: suggested score {score} is off the scale"));
            }
        }
        if threat.safeguards.is_empty() {
            problems.push(format!("{key}: names no safeguard"));
        }
        let mut named = HashSet::new();
        for safeguard in &threat.safeguards {
            if !ids.contains(safeguard.as_str()) || !named.insert(safeguard.as_str()) {
                problems.push(format!("{key}: unknown or repeated safeguard {safeguard}"));
            }
        }
    }
    if catalogue.safeguards.is_empty() || catalogue.threats.is_empty() {
        problems.push("the catalogue is empty".to_owned());
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_catalogue_is_whole_and_every_threat_names_known_safeguards() {
        let catalogue = parse(SHIPPED).unwrap_or_else(|problems| panic!("{problems:#?}"));
        assert_eq!(catalogue.safeguards.len(), 65);
        assert_eq!(catalogue.threats.len(), 31);
        for family in [
            SafeguardFamily::Administrative,
            SafeguardFamily::Physical,
            SafeguardFamily::Technical,
            SafeguardFamily::Organizational,
            SafeguardFamily::Documentation,
        ] {
            assert!(
                catalogue.safeguards.iter().any(|s| s.family == family),
                "no {family:?} safeguard"
            );
        }
        assert!(catalogue.safeguard("164.312(a)(2)(iv)").is_some());
        assert!(catalogue.safeguard("164.308(a)(1)(ii)(A)").is_some());
        assert!(catalogue.threat("lost-or-stolen-laptop").is_some());
    }

    #[test]
    fn a_threat_naming_an_unknown_safeguard_or_a_repeated_key_is_refused() {
        let mut catalogue = parse(SHIPPED).unwrap();
        catalogue.threats[0]
            .safeguards
            .push("164.312(z)".to_owned());
        let repeated = catalogue.threats[1].key.clone();
        catalogue.threats[2].key = repeated;
        catalogue.safeguards[1].id = catalogue.safeguards[0].id.clone();
        catalogue.threats[3].suggested_impact = 6;
        let found = problems(&catalogue);
        assert!(
            found
                .iter()
                .any(|p| p.contains("unknown or repeated safeguard 164.312(z)"))
        );
        assert!(found.iter().any(|p| p.contains("duplicate threat key")));
        assert!(
            found
                .iter()
                .any(|p| p.contains("duplicate safeguard reference"))
        );
        assert!(found.iter().any(|p| p.contains("off the scale")));
    }

    #[test]
    fn references_and_keys_keep_their_shape() {
        for good in ["164.308(a)(1)(ii)(A)", "164.310(c)", "164.316(b)(2)(iii)"] {
            assert!(safeguard_reference(good), "{good}");
        }
        for bad in [
            "164.312",
            "164.312()",
            "164.312(a",
            "164.320(a)",
            "164.312(a)x",
            "x",
        ] {
            assert!(!safeguard_reference(bad), "{bad}");
        }
        assert!(threat_key("lost-or-stolen-laptop"));
        for bad in ["", "Lost", "lost--laptop", "-lost", "lost_laptop"] {
            assert!(!threat_key(bad), "{bad}");
        }
    }
}
