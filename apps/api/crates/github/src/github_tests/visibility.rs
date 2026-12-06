//! Whether each selected repository that is public is one the operator approved to be public.
//!
//! The approved list is specific to the organisation, so it has no default. A repository that is
//! not public passes whatever the list holds; a public repository passes only on the list, fails
//! off it, and waits for the list while it is unset. A visibility GitHub did not show is
//! insufficient evidence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{
    evaluate::{Evaluation, Gap, RepositoryFacts},
    rules::REPOSITORY_VISIBILITY,
    run,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, Observation, Outcome, Target,
        portable::{Judge, Judged},
    },
    test_settings::{Kind, Parameter, RuleParameters, Settings},
};

/// The longest owner GitHub allows: an account name has at most 39 characters.
/// https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication
const OWNER_MAX: usize = 39;
/// The longest repository name GitHub allows: 100 characters.
/// https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository
const NAME_MAX: usize = 100;

/// Whether `name` can be a repository's full name: an owner and a repository name, each of the
/// letters, digits and punctuation GitHub allows in them, within GitHub's lengths, and neither
/// `.` nor `..`.
fn repository_full_name(name: &str) -> bool {
    let allowed = |part: &str, longest: usize| {
        !part.is_empty()
            && part.len() <= longest
            && !matches!(part, "." | "..")
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    matches!(name.split_once('/'), Some((owner, repository)) if allowed(owner, OWNER_MAX) && allowed(repository, NAME_MAX))
}

/// The visibilities GitHub shows for a repository.
/// https://docs.github.com/en/rest/repos/repos#get-a-repository
const VISIBILITIES: [&str; 3] = ["public", "private", "internal"];

/// The repositories approved to be public. Specific to the organisation, so it has no default.
pub const APPROVED_PUBLIC: Parameter = Parameter {
    key: "approved_public_repositories",
    label: "Approved public repositories",
    description: "Full names of the repositories approved to be public, such as northwind/website. A public repository not on the list fails.",
    kind: Kind::Names,
    default: None,
    valid_name: repository_full_name,
    name_hint: "Repository full name, owner/name",
    ignore_case: true,
};

pub const PARAMETERS: RuleParameters = RuleParameters {
    rule_id: REPOSITORY_VISIBILITY.id,
    parameters: &[APPROVED_PUBLIC],
};

pub const JUDGE: Judge = Judge {
    rule_id: REPOSITORY_VISIBILITY.id,
    rule_version: REPOSITORY_VISIBILITY.version,
    judge,
};

/// What the rule judges: the repository's full name and its visibility, `None` when GitHub did
/// not show it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VisibilityInputs {
    repository: String,
    visibility: Option<String>,
}

/// Whether `repository` is on the approved list; GitHub's names do not depend on case.
fn approved(names: &[String], repository: &str) -> bool {
    names
        .iter()
        .any(|name| name.eq_ignore_ascii_case(repository))
}

fn outcome(inputs: &VisibilityInputs, settings: &Settings) -> Outcome {
    match inputs.visibility.as_deref() {
        Some("private" | "internal") => Outcome::Passed,
        Some("public") => match settings.names(APPROVED_PUBLIC.key) {
            None => Outcome::InsufficientEvidence,
            Some(names) if approved(&names, &inputs.repository) => Outcome::Passed,
            Some(_) => Outcome::Failed,
        },
        _ => Outcome::InsufficientEvidence,
    }
}

/// Replays a record only when it judged a repository's full name and one of GitHub's
/// visibilities, or none.
fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    let inputs: VisibilityInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    let shown = inputs
        .visibility
        .as_deref()
        .is_none_or(|visibility| VISIBILITIES.contains(&visibility));
    (shown
        && repository_full_name(&inputs.repository)
        && judged.settings.conforms(PARAMETERS.parameters))
    .then(|| outcome(&inputs, &judged.settings))
}

fn unread(gap: &Gap) -> String {
    match gap.permission {
        Some(permission) => {
            format!("Not read: the GitHub App has not been granted {permission} (read).")
        }
        None => format!("Not read: {}.", gap.reason.as_str().replace('_', " ")),
    }
}

/// The rule's result on one repository, judged with its settings, which it records with what it
/// judged. `facts` is `Err` when the repository itself could not be read.
pub fn result(
    workspace: &str,
    target: Target,
    facts: Result<&RepositoryFacts, Gap>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let inputs = VisibilityInputs {
        repository: facts.map_or_else(|_| target.name.clone(), |facts| facts.full_name.clone()),
        visibility: facts.ok().and_then(|facts| facts.visibility.clone()),
    };
    let (gaps, shown) = match (facts, inputs.visibility.as_deref()) {
        (Err(gap), _) => (vec![gap], unread(&gap)),
        (Ok(_), None) => {
            let gap = Gap::because(CoverageReason::SourceUnavailable);
            (vec![gap], unread(&gap))
        }
        (Ok(_), Some(visibility)) => (Vec::new(), format!("The repository is {visibility}.")),
    };
    let mut detail = vec![("visibility".to_owned(), "Visibility".to_owned(), shown)];
    let listed = settings.names(APPROVED_PUBLIC.key);
    if inputs.visibility.as_deref() == Some("public")
        && let Some(names) = &listed
    {
        detail.push((
            "approved-public".to_owned(),
            "Approved to be public".to_owned(),
            if approved(names, &inputs.repository) {
                format!("{} is on the approved list.", inputs.repository)
            } else {
                format!("{} is not on the approved list.", inputs.repository)
            },
        ));
    }
    let decided = outcome(&inputs, settings);
    let mut result = run::result(
        workspace,
        REPOSITORY_VISIBILITY,
        target,
        Evaluation {
            outcome: decided,
            gaps,
            facts: detail,
            named: None,
        },
        started_at,
        finished_at,
    );
    if inputs.visibility.as_deref() == Some("public") && listed.is_none() {
        result = result.undecided(vec![Observation {
            key: "setting-missing".to_owned(),
            label: "Setting not set".to_owned(),
            detail: format!(
                "{} is not set, and the verdict depends on it: {} is public. Set it on this test's page, or confirm none.",
                APPROVED_PUBLIC.label, inputs.repository
            ),
            source: "Open Compliance test settings".to_owned(),
            observed_at: finished_at,
        }]);
    }
    result
        .with_judged(serde_json::to_value(&inputs).unwrap_or_default())
        .with_settings(settings.clone())
}

/// The visibility GitHub shows for a repository: `visibility`, or, where GitHub leaves it out or
/// shows null, `private`. A value GitHub does not document, or one its `private` flag
/// contradicts, is not shown. https://docs.github.com/en/rest/repos/repos#get-a-repository
pub fn shown(described: &serde_json::Value) -> Option<String> {
    let private = described
        .get("private")
        .and_then(serde_json::Value::as_bool);
    match described.get("visibility") {
        None | Some(serde_json::Value::Null) => {
            private.map(|private| if private { "private" } else { "public" }.to_owned())
        }
        Some(serde_json::Value::String(visibility))
            if VISIBILITIES.contains(&visibility.as_str())
                && private.is_none_or(|private| private == (visibility != "public")) =>
        {
            Some(visibility.clone())
        }
        Some(_) => None,
    }
}
