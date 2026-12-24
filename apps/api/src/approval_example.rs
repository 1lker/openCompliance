use std::{
    env,
    error::Error,
    ffi::OsString,
    io,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use sqlx::PgPool;

use crate::{
    access::WORKSPACE, evidence_store::EvidenceStore, github_approval::ApprovalSnapshot,
    github_store, members::example_roster as roster, oidc_store,
};

mod assets;
mod audit_requests;
mod business_impact;
mod connectors;
pub(crate) mod content;
mod demo_pack;
mod evidence_readiness;
mod organisation;
mod privacy;
mod program;
mod program_content;
mod prowler;
mod public_signals;
mod questionnaires;
mod samples;
pub(crate) mod switch;
mod templates;
mod test_owner;
#[cfg(test)]
mod tests;
mod trust_center;

/// Private evidence directory of the example when `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY` is
/// unset: the image's `/var/lib/open-compliance/evidence`, under the working directory, which
/// the default `WEB_DIST` is also relative to.
const LOCAL_EVIDENCE_DIRECTORY: &str = "open-compliance/evidence";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    pull_request: NonZeroU64,
    snapshot: ApprovalSnapshot,
}

pub(crate) fn require_local_settings() -> io::Result<()> {
    if crate::config::environment_os("OPEN_COMPLIANCE_AUTH_MODE")
        .is_some_and(|mode| mode != "preview")
    {
        return Err(io::Error::other(
            "the approval example requires preview authentication",
        ));
    }
    let configured_provider = env::vars_os().any(|(key, value)| {
        !crate::config::is_blank(&value)
            && key.to_str().is_some_and(|name| {
                name.starts_with("OPEN_COMPLIANCE_OIDC_")
                    || name.starts_with("OPEN_COMPLIANCE_GITHUB_")
                    || name.starts_with("OPEN_COMPLIANCE_GOOGLE_")
            })
    });
    if configured_provider {
        return Err(io::Error::other(
            "the approval example and its role switch require OIDC and other provider settings to be unset",
        ));
    }
    Ok(())
}

/// Whether the approval example is to be served to the public, read-only
/// (`PUBLIC_EXAMPLE=true`, with `APPROVAL_EXAMPLE=true`).
pub(crate) fn public_requested() -> bool {
    env::var("PUBLIC_EXAMPLE").is_ok_and(|value| value == "true")
}

/// Whether the approval example is requested (`APPROVAL_EXAMPLE=true`).
pub(crate) fn requested() -> bool {
    env::var("APPROVAL_EXAMPLE").is_ok_and(|value| value == "true")
}

/// The private evidence store. A configured directory wins and must already exist; a bad one is
/// an error, never a fall back. Without one, the example (`example_directory` is its working
/// directory) uses `LOCAL_EVIDENCE_DIRECTORY` under it, which `create` makes owner-only when
/// missing, as the app's own start does; the maintenance commands only open it. Errors on the
/// example's directory name its absolute path.
pub(crate) fn evidence_store(
    configured: Option<OsString>,
    example_directory: Option<&Path>,
    create: bool,
) -> io::Result<Option<EvidenceStore>> {
    if let Some(directory) = configured.filter(|directory| !directory.is_empty()) {
        return EvidenceStore::open(PathBuf::from(directory)).map(Some);
    }
    let Some(working_directory) = example_directory else {
        return Ok(None);
    };
    let directory = working_directory.join(LOCAL_EVIDENCE_DIRECTORY);
    let store = if create {
        EvidenceStore::create(directory.clone())
    } else {
        EvidenceStore::open(directory.clone())
    };
    store.map(Some).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "the approval example's private evidence directory {} is not usable: {error}",
                directory.display()
            ),
        )
    })
}

pub(crate) async fn seed(
    pool: &PgPool,
    evidence_store: Option<&EvidenceStore>,
) -> Result<(), Box<dyn Error>> {
    if oidc_store::activate_policy(pool, None, false)
        .await?
        .is_none()
    {
        return Err(
            io::Error::other("the approval example requires a separate preview database").into(),
        );
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!("../approval-example.json"))?;
    let mut transaction = pool.begin().await?;
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(WORKSPACE)
        .execute(&mut *transaction)
        .await?;
    for case in cases {
        github_store::store_example(
            &mut transaction,
            evidence_store,
            WORKSPACE,
            case.pull_request,
            case.snapshot,
        )
        .await?;
    }
    roster::ensure(&mut transaction).await?;
    transaction.commit().await?;
    Ok(())
}
