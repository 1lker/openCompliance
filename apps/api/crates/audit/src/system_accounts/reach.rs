//! How far a role reaches, by the names a connected system reports. The web app reads the same file
//! on the access review screens (`roleReach.ts` says where the names come from).

use std::{collections::HashMap, sync::LazyLock};

use open_compliance_connectors::connector_contract::Provider;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// `high` where the system's own role model says it can change everything or who has access, `usual`
/// where it names a role that cannot, and `unknown` where the system states no role, or a name is
/// all there is, such as a group. A name never settles it, however it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum RoleReach {
    High,
    Usual,
    Unknown,
}

#[derive(Deserialize)]
struct Known {
    high: Vec<String>,
    usual: Vec<String>,
}

static KNOWN: LazyLock<HashMap<String, Known>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../../../web/src/access-reviews/role-reach.json"
    ))
    .expect("the known roles are valid JSON")
});

impl RoleReach {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Usual => "usual",
            Self::Unknown => "unknown",
        }
    }

    /// The furthest reach among the roles an account holds in `provider`.
    pub fn of(provider: Provider, roles: &[String]) -> Self {
        let Some(known) = KNOWN.get(provider.as_str()).filter(|_| !roles.is_empty()) else {
            return Self::Unknown;
        };
        if roles.iter().any(|role| known.high.contains(role)) {
            Self::High
        } else if roles.iter().all(|role| known.usual.contains(role)) {
            Self::Usual
        } else {
            Self::Unknown
        }
    }
}
