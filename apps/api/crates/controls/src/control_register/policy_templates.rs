//! Starter policy templates shipped as plain text in
//! `apps/api/policy-templates/policy-templates.json`, validated at startup against the policy
//! register limits, the starter control library and the shipped framework packs.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::OnceLock,
};

use axum::{Json, extract::State, http::HeaderMap};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{
        policies,
        starter_controls::library::{self, Library},
    },
    errors::{self, invalid},
    framework_packs::{catalogue, format::ValidPack},
    limits::TEXT_MAX,
    valid_id,
    validation::single_line_text,
};

/// The policy template catalog file shipped with this build.
pub const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../policy-templates/policy-templates.json"
));
const FORMAT_VERSION: u32 = 2;
/// Most guidance notes a template may carry.
const GUIDANCE_MAX: usize = 12;

/// Why a framework pack relates to a policy template.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TemplateNeed {
    /// The framework text demands the policy.
    Required,
    /// Required while the underlying control is applicable.
    RequiredWhenApplicable,
    /// The framework names no policy; independent audit firms' guidance expects it.
    ExpectedByAuditors,
    /// Required where proportionate to the processing.
    RequiredWhenProportionate,
    /// Supports operational requirements without being listed as a required policy in the pack.
    SupportingOperational,
}

/// Framework requirement identifiers and need level for one shipped pack edition.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateFrameworkMapping {
    pub framework: String,
    pub edition: String,
    pub need: TemplateNeed,
    pub in_shipped_pack: bool,
    pub basis: String,
    pub requirements: Vec<String>,
}

/// Primary source cited by a policy template.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateSource {
    pub title: String,
    pub url: String,
    pub publisher: String,
    pub licence: String,
    pub date_read: String,
}

/// One editable plain-text starter policy template.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyTemplate {
    /// Stable slug; matches shipped required policy slugs where applicable.
    pub id: String,
    pub title: String,
    /// Raised by a release that changes the template's text. A policy started from a template keeps
    /// the version it came from; a newer one is offered as a comparison, never applied.
    #[schema(minimum = 1)]
    pub version: u32,
    pub purpose: String,
    pub scope: String,
    pub owner_role: String,
    pub in_shipped_required_policies: bool,
    #[schema(required = true)]
    pub shipped_primary_starter_control: Option<String>,
    pub section_outline: Vec<String>,
    pub starter_controls: Vec<String>,
    pub framework_mappings: Vec<TemplateFrameworkMapping>,
    pub placeholders: Vec<String>,
    /// Notes for the person adapting the template. They are shown while drafting and are never
    /// part of the policy text.
    pub guidance: Vec<String>,
    pub sources: Vec<TemplateSource>,
    pub content: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyTemplateLibrary {
    pub(crate) format_version: u32,
    pub source_note: String,
    pub licence_note: String,
    pub templates: Vec<PolicyTemplate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTemplateCatalog {
    access: Member,
    source_note: String,
    licence_note: String,
    templates: Vec<PolicyTemplate>,
}

/// The starter policy templates shipped with this build, parsed and validated once.
fn loaded() -> &'static Result<PolicyTemplateLibrary, Vec<String>> {
    static TEMPLATES: OnceLock<Result<PolicyTemplateLibrary, Vec<String>>> = OnceLock::new();
    TEMPLATES.get_or_init(|| parse(SHIPPED))
}

/// Validates the shipped starter policy templates before the server starts, so an invalid file
/// stops startup instead of serving broken templates.
pub fn require_valid() -> io::Result<&'static PolicyTemplateLibrary> {
    startup_check(loaded())
}

fn startup_check(
    loaded: &Result<PolicyTemplateLibrary, Vec<String>>,
) -> io::Result<&PolicyTemplateLibrary> {
    match loaded {
        Ok(templates) => Ok(templates),
        Err(problems) => Err(io::Error::other(format!(
            "The shipped starter policy templates failed validation: {}",
            problems.join("; ")
        ))),
    }
}

/// The shipped starter policy templates. The server refuses to start when the file is invalid, so
/// this only fails in a process that skipped the startup check.
pub fn shipped() -> Result<&'static PolicyTemplateLibrary, AppError> {
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped starter policy templates failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
    })
}

/// The shipped template with this id, if this build still ships it.
pub fn find(id: &str) -> Result<Option<&'static PolicyTemplate>, AppError> {
    Ok(shipped()?.templates.iter().find(|template| template.id == id))
}

/// The placeholders of the shipped starter templates that the policy's `texts` (its title, then its
/// content) still carry, in the order they first appear. Text the operator typed in square brackets
/// is not a placeholder: only the strings a template declares are.
pub fn unfilled_placeholders(texts: &[&str]) -> Result<Vec<String>, AppError> {
    let mut found: Vec<((usize, usize), &str)> = shipped()?
        .templates
        .iter()
        .flat_map(|template| &template.placeholders)
        .filter_map(|placeholder| {
            texts.iter().enumerate().find_map(|(index, text)| {
                text.find(placeholder.as_str())
                    .map(|at| ((index, at), placeholder.as_str()))
            })
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    Ok(found
        .into_iter()
        .map(|(_, placeholder)| placeholder.to_owned())
        .collect())
}

pub(crate) fn parse(content: &str) -> Result<PolicyTemplateLibrary, Vec<String>> {
    let library = library::require_valid().map_err(|error| vec![error.to_string()])?;
    validate(deserialize(content)?, library, catalogue::all())
}

/// The template file as written, before validation against limits, controls and packs.
pub(crate) fn deserialize(content: &str) -> Result<PolicyTemplateLibrary, Vec<String>> {
    serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])
}

/// Validates every template against the policy register limits, plain-text rules, shipped starter
/// control library and shipped framework packs.
pub fn validate(
    mut set: PolicyTemplateLibrary,
    library: &Library,
    packs: &[ValidPack],
) -> Result<PolicyTemplateLibrary, Vec<String>> {
    let mut problems = Vec::new();
    if set.format_version != FORMAT_VERSION {
        problems.push("unsupported format version".to_owned());
    }
    if set.templates.is_empty() {
        problems.push("template catalog is empty".to_owned());
    }
    for (label, value) in [
        ("sourceNote", &mut set.source_note),
        ("licenceNote", &mut set.licence_note),
    ] {
        match valid_plain_text(value, TEXT_MAX) {
            Ok(normalized) => *value = normalized,
            Err(_) => problems.push(format!("{label}: invalid text")),
        }
    }

    let starter_ids: HashSet<&str> = library
        .entries
        .iter()
        .map(|entry| entry.id.as_str())
        .collect();
    let mappable: HashMap<(&str, &str), HashSet<&str>> = packs
        .iter()
        .map(|pack| {
            (
                (pack.file.framework.as_str(), pack.file.edition.as_str()),
                pack.mappable(),
            )
        })
        .collect();

    let mut ids = HashSet::new();
    for template in &mut set.templates {
        let id = template.id.clone();
        if !template_id_shape(&id) || !ids.insert(id.clone()) {
            problems.push(format!("{id}: invalid or duplicate id"));
        }
        match valid_plain_text(&template.title, policies::TITLE_MAX) {
            Ok(normalized) => template.title = normalized,
            Err(_) => problems.push(format!("{id}: invalid title")),
        }
        for (label, value, maximum) in [
            ("purpose", &mut template.purpose, TEXT_MAX),
            ("scope", &mut template.scope, TEXT_MAX),
            ("ownerRole", &mut template.owner_role, policies::TITLE_MAX),
        ] {
            match valid_plain_text(value, maximum) {
                Ok(normalized) => *value = normalized,
                Err(_) => problems.push(format!("{id}: invalid {label}")),
            }
        }
        if template.content.trim().is_empty()
            || template.content.chars().count() > policies::CONTENT_MAX
        {
            problems.push(format!(
                "{id}: content is empty or exceeds {} characters",
                policies::CONTENT_MAX
            ));
        }
        if template
            .content
            .chars()
            .any(|ch| !policies::allowed_content_char(ch))
        {
            problems.push(format!(
                "{id}: content contains a disallowed control character"
            ));
        }
        if template
            .content
            .lines()
            .any(|line| line.trim_start().starts_with('#'))
        {
            problems.push(format!("{id}: content contains a Markdown heading line"));
        }
        if template.content.contains("**") {
            problems.push(format!("{id}: content contains Markdown bold markers"));
        }
        for (label, value) in [
            ("title", &template.title),
            ("purpose", &template.purpose),
            ("scope", &template.scope),
            ("ownerRole", &template.owner_role),
            ("content", &template.content),
        ] {
            if value.contains('`') {
                problems.push(format!(
                    "{id}: {label} contains a Markdown code mark (backtick)"
                ));
            }
        }
        if template.version == 0 {
            problems.push(format!("{id}: version must be 1 or more"));
        }
        if template.guidance.is_empty() || template.guidance.len() > GUIDANCE_MAX {
            problems.push(format!(
                "{id}: needs 1 to {GUIDANCE_MAX} guidance notes"
            ));
        }
        for note in &mut template.guidance {
            match valid_plain_text(note, TEXT_MAX) {
                Ok(normalized) if !normalized.contains('`') => *note = normalized,
                _ => problems.push(format!("{id}: invalid guidance note")),
            }
        }
        if template.section_outline.is_empty()
            || template
                .section_outline
                .iter()
                .any(|section| valid_plain_text(section, policies::TITLE_MAX).is_err())
        {
            problems.push(format!("{id}: invalid section outline"));
        }

        if template.starter_controls.is_empty() {
            problems.push(format!("{id}: no starter controls"));
        }
        let mut controls_seen = HashSet::new();
        for control_id in &template.starter_controls {
            if !controls_seen.insert(control_id.as_str()) {
                problems.push(format!("{id}: repeated starter control {control_id}"));
            }
            if !starter_ids.contains(control_id.as_str()) {
                problems.push(format!("{id}: unknown starter control {control_id}"));
            }
        }
        if let Some(primary) = template.shipped_primary_starter_control.as_deref()
            && !controls_seen.contains(primary)
        {
            problems.push(format!(
                "{id}: primary starter control {primary} is not in starterControls"
            ));
        }

        if template.framework_mappings.is_empty() {
            problems.push(format!("{id}: no framework mappings"));
        }
        let mut packs_seen = HashSet::new();
        for mapping in &template.framework_mappings {
            if !packs_seen.insert((mapping.framework.as_str(), mapping.edition.as_str()))
                || mapping.requirements.is_empty()
            {
                problems.push(format!("{id}: repeated or empty framework mapping"));
            }
            if valid_plain_text(&mapping.basis, TEXT_MAX).is_err() {
                problems.push(format!("{id}: invalid framework mapping basis"));
            }
            let Some(codes) = mappable.get(&(mapping.framework.as_str(), mapping.edition.as_str()))
            else {
                problems.push(format!(
                    "{id}: unknown pack {}/{}",
                    mapping.framework, mapping.edition
                ));
                continue;
            };
            let mut seen = HashSet::new();
            for code in &mapping.requirements {
                if !codes.contains(code.as_str()) {
                    problems.push(format!(
                        "{id}: {code} is not a mappable requirement of {}/{}",
                        mapping.framework, mapping.edition
                    ));
                } else if !seen.insert(code.as_str()) {
                    problems.push(format!(
                        "{id}: {code} is listed twice for {}/{}",
                        mapping.framework, mapping.edition
                    ));
                }
            }
        }

        let mut placeholders_seen = HashSet::new();
        for placeholder in &template.placeholders {
            if valid_plain_text(placeholder, TEXT_MAX).is_err()
                || !placeholders_seen.insert(placeholder.as_str())
                || !template.content.contains(placeholder.as_str())
            {
                problems.push(format!(
                    "{id}: invalid or missing placeholder {placeholder}"
                ));
            }
        }

        for source in &template.sources {
            for field in [
                &source.title,
                &source.url,
                &source.publisher,
                &source.licence,
                &source.date_read,
            ] {
                if valid_plain_text(field, TEXT_MAX).is_err() {
                    problems.push(format!("{id}: invalid source entry"));
                    break;
                }
            }
        }
    }

    if problems.is_empty() {
        Ok(set)
    } else {
        Err(problems)
    }
}

fn valid_plain_text(value: &str, maximum: usize) -> Result<String, AppError> {
    single_line_text(value, maximum).ok_or_else(invalid)
}

fn template_id_shape(value: &str) -> bool {
    valid_id(value)
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

#[utoipa::path(
    get,
    path = "/api/program/policies/templates",
    operation_id = "listProgramPolicyTemplates",
    responses(
        (status = 200, description = "Editable plain-text starter policy templates shipped with this release", body = PolicyTemplateCatalog),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read starter policy templates", body = ApiError),
        (status = 500, description = "Starter policy templates could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<PolicyTemplateCatalog>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let library = shipped()?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyTemplateCatalog {
        access: member,
        source_note: library.source_note.clone(),
        licence_note: library.licence_note.clone(),
        templates: library.templates.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped_set() -> &'static PolicyTemplateLibrary {
        require_valid().unwrap()
    }

    fn template_slice(count: usize) -> PolicyTemplateLibrary {
        let full = shipped_set();
        PolicyTemplateLibrary {
            format_version: full.format_version,
            source_note: full.source_note.clone(),
            licence_note: full.licence_note.clone(),
            templates: full.templates[..count].to_vec(),
        }
    }

    fn single_template_set() -> PolicyTemplateLibrary {
        template_slice(1)
    }

    fn two_template_set() -> PolicyTemplateLibrary {
        template_slice(2)
    }

    #[test]
    fn shipped_templates_pass_require_valid_and_cover_required_policies_and_controls() {
        let templates = require_valid().unwrap();
        assert_eq!(Ok(templates), loaded().as_ref());
        assert_eq!(templates.templates.len(), 29);

        let by_id: HashMap<&str, &PolicyTemplate> = templates
            .templates
            .iter()
            .map(|template| (template.id.as_str(), template))
            .collect();
        let mut required_slugs = HashSet::new();
        for pack in catalogue::all() {
            for item in catalogue::required_policies(&pack.file.framework, &pack.file.edition) {
                required_slugs.insert(item.policy.as_str());
                let template = by_id
                    .get(item.policy.as_str())
                    .unwrap_or_else(|| panic!("missing required policy slug: {}", item.policy));
                assert!(
                    template.in_shipped_required_policies,
                    "{}: expected inShippedRequiredPolicies to be true",
                    item.policy
                );
                assert_eq!(
                    template.shipped_primary_starter_control.as_deref(),
                    Some(item.starter_control.as_str()),
                    "{}: shippedPrimaryStarterControl mismatch",
                    item.policy
                );
                // The template drawer matches active packs against the template's mappings, so
                // the pack that lists the policy is mapped with its need and its requirements.
                let mapping = template
                    .framework_mappings
                    .iter()
                    .find(|mapping| {
                        (mapping.framework.as_str(), mapping.edition.as_str())
                            == (pack.file.framework.as_str(), pack.file.edition.as_str())
                    })
                    .unwrap_or_else(|| {
                        panic!("{}: no mapping for {}", item.policy, pack.file.framework)
                    });
                assert!(
                    mapping.in_shipped_pack,
                    "{}: {} mapping not in the shipped pack",
                    item.policy, pack.file.framework
                );
                assert_eq!(
                    serde_json::to_value(mapping.need).unwrap(),
                    serde_json::to_value(item.need).unwrap(),
                    "{}: {} need",
                    item.policy,
                    pack.file.framework
                );
                for code in &item.requirements {
                    assert!(
                        mapping.requirements.contains(code),
                        "{}: {} mapping lacks {code}",
                        item.policy,
                        pack.file.framework
                    );
                }
            }
        }
        assert_eq!(required_slugs.len(), 15);
        // A mapping says it is in a shipped pack only where that pack lists the policy.
        for template in &templates.templates {
            for mapping in template
                .framework_mappings
                .iter()
                .filter(|m| m.in_shipped_pack)
            {
                assert!(
                    catalogue::required_policies(&mapping.framework, &mapping.edition)
                        .iter()
                        .any(|item| item.policy == template.id),
                    "{}: {} is not listed by its pack",
                    template.id,
                    mapping.framework
                );
            }
        }

        let library = library::require_valid().unwrap();
        let expected_controls: HashSet<&str> = library
            .entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect();
        let linked_controls: HashSet<&str> = templates
            .templates
            .iter()
            .flat_map(|template| template.starter_controls.iter().map(String::as_str))
            .collect();
        assert_eq!(linked_controls, expected_controls);
    }

    /// The required-policies list merges the packs that name one policy into one row, so every
    /// pack names a policy that another pack also lists by its template's title, and the row reads
    /// the same whichever pack came first. A policy one pack alone lists keeps that pack's name.
    #[test]
    fn every_pack_names_a_shared_required_policy_by_its_template_title() {
        let templates = require_valid().unwrap();
        let mut listed_by: HashMap<&str, usize> = HashMap::new();
        for pack in catalogue::all() {
            for item in catalogue::required_policies(&pack.file.framework, &pack.file.edition) {
                *listed_by.entry(item.policy.as_str()).or_default() += 1;
            }
        }
        let mut first_title: HashMap<&str, &str> = HashMap::new();
        for pack in catalogue::all() {
            for item in catalogue::required_policies(&pack.file.framework, &pack.file.edition) {
                let template = templates
                    .templates
                    .iter()
                    .find(|template| template.id == item.policy)
                    .unwrap_or_else(|| panic!("missing required policy slug: {}", item.policy));
                if listed_by[item.policy.as_str()] > 1 {
                    assert_eq!(
                        item.title.to_lowercase(),
                        template.title.to_lowercase(),
                        "{} in {}",
                        item.policy,
                        pack.file.framework
                    );
                }
                // The template's titles are in title case and the packs' in sentence case; the
                // packs must still agree letter for letter, or the merged row's case and its
                // place in the list follow whichever pack was activated first.
                let first = first_title
                    .entry(item.policy.as_str())
                    .or_insert(item.title.as_str());
                assert_eq!(
                    *first, item.title,
                    "{} is titled differently in {}",
                    item.policy, pack.file.framework
                );
            }
        }
    }

    /// The packs whose required policies a template restates: the requirements it maps in that
    /// pack are the pack's own list, and the basis names the first four of them and counts the
    /// rest. The older packs word their basis by hand.
    const TEMPLATE_RESTATES_PACK_LIST: [&str; 14] = [
        "eu-nis2",
        "eu-dora",
        "eu-ai-act",
        "eu-cra",
        "uk-gdpr",
        "nist-csf",
        "nist-sp-800-53",
        "nist-sp-800-171",
        "cmmc",
        "fedramp",
        "nist-ai-rmf",
        "hipaa-security-rule",
        "nydfs-500",
        "ftc-safeguards",
    ];

    #[test]
    fn a_template_restates_the_requirements_a_pack_lists_and_its_basis_names_them() {
        let templates = require_valid().unwrap();
        let mut checked = 0;
        for pack in catalogue::all() {
            if !TEMPLATE_RESTATES_PACK_LIST.contains(&pack.file.framework.as_str()) {
                continue;
            }
            for item in catalogue::required_policies(&pack.file.framework, &pack.file.edition) {
                let template = templates
                    .templates
                    .iter()
                    .find(|template| template.id == item.policy)
                    .unwrap_or_else(|| panic!("missing required policy slug: {}", item.policy));
                let mapping = template
                    .framework_mappings
                    .iter()
                    .find(|mapping| {
                        mapping.framework == pack.file.framework
                            && mapping.edition == pack.file.edition
                    })
                    .unwrap_or_else(|| panic!("{}: no mapping", item.policy));
                let listed: Vec<&str> = item
                    .requirements
                    .iter()
                    .take(4)
                    .map(String::as_str)
                    .collect();
                let rest = item.requirements.len().saturating_sub(listed.len());
                let basis = if rest == 0 {
                    format!("Shipped requiredPolicies entry ({})", listed.join(", "))
                } else {
                    format!(
                        "Shipped requiredPolicies entry ({} and {rest} more)",
                        listed.join(", ")
                    )
                };
                assert_eq!(
                    mapping.requirements, item.requirements,
                    "{} in {}",
                    item.policy, pack.file.framework
                );
                assert_eq!(
                    mapping.basis, basis,
                    "{} in {}",
                    item.policy, pack.file.framework
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 81);
    }

    #[test]
    fn shipped_templates_have_plain_text_headings_no_bold_no_backticks_and_nist_password_wording() {
        let templates = require_valid().unwrap();
        for template in &templates.templates {
            assert!(
                !template
                    .content
                    .lines()
                    .any(|line| line.trim_start().starts_with('#')),
                "{}: found Markdown heading line",
                template.id
            );
            assert!(
                !template.content.contains("**"),
                "{}: found Markdown bold markers",
                template.id
            );
            for (field, value) in [
                ("title", &template.title),
                ("purpose", &template.purpose),
                ("scope", &template.scope),
                ("ownerRole", &template.owner_role),
                ("content", &template.content),
            ] {
                assert!(
                    !value.contains('`'),
                    "{}: found a Markdown code mark (backtick) in {field}",
                    template.id
                );
            }
            assert!(
                !template.content.contains('\u{2014}'),
                "{}: found em dash in template content",
                template.id
            );
            for section in &template.section_outline {
                assert!(
                    template.content.lines().any(|line| line == section),
                    "{}: section outline line {section:?} missing from plain-text content",
                    template.id
                );
            }
            assert!(
                !template.placeholders.is_empty(),
                "{}: expected placeholders",
                template.id
            );
            for placeholder in &template.placeholders {
                assert!(
                    template.content.contains(placeholder.as_str()),
                    "{}: placeholder {placeholder:?} missing from content",
                    template.id
                );
            }
        }

        let password = templates
            .templates
            .iter()
            .find(|template| template.id == "authentication-and-password-policy")
            .unwrap();
        assert!(password.content.contains("NIST SP 800-63B-4"));
        assert!(password.content.contains("at least 15 characters"));
        assert!(password.content.contains("at least 8 characters"));
        assert!(
            password
                .content
                .contains("allow a maximum of at least 64 characters")
        );
        assert!(password.content.contains("not a cap"));
    }

    #[test]
    fn every_guidance_url_a_template_cites_in_its_text_is_in_its_sources() {
        for template in &require_valid().unwrap().templates {
            for word in template.content.split_whitespace() {
                let Some(start) = word.find("https://") else {
                    continue;
                };
                let url = word[start..].trim_end_matches(['.', ',', ';', ':', ')']);
                assert!(
                    template.sources.iter().any(|source| source.url == url),
                    "{}: {url} is cited in the text but is not in sources",
                    template.id
                );
            }
        }
    }

    #[test]
    fn password_lengths_are_worded_as_nist_words_them_with_the_operators_value_beside_each() {
        let templates = require_valid().unwrap();
        let password = templates
            .templates
            .iter()
            .find(|template| template.id == "authentication-and-password-policy")
            .unwrap();
        let lines: Vec<&str> = password
            .content
            .lines()
            .filter(|line| line.contains("NIST SP 800-63B-4 baseline:"))
            .collect();
        let baselines = [
            "at least 15 characters",
            "at least 8 characters",
            "allow a maximum of at least 64 characters",
        ];
        assert_eq!(lines.len(), baselines.len(), "{lines:?}");
        for (line, baseline) in lines.iter().zip(baselines) {
            let placeholder = password
                .placeholders
                .iter()
                .find(|placeholder| line.contains(placeholder.as_str()))
                .unwrap_or_else(|| panic!("no operator placeholder beside: {line}"));
            assert!(placeholder.contains("set by the operator"), "{placeholder}");
            assert!(placeholder.contains(baseline), "{placeholder}");
        }

        let maximum = lines[2];
        assert!(
            maximum.contains("should allow"),
            "NIST SP 800-63B-4 says a verifier SHOULD permit a maximum of at least 64 characters: {maximum}"
        );
        assert!(!maximum.contains("must"), "{maximum}");
        assert!(maximum.contains("not a cap"), "{maximum}");
    }

    #[test]
    fn format_version_mismatch_stops_startup() {
        let mut broken = single_template_set();
        broken.format_version = FORMAT_VERSION + 1;
        let error = startup_check(&validate(
            broken,
            library::require_valid().unwrap(),
            catalogue::all(),
        ))
        .unwrap_err();
        assert!(error.to_string().contains("unsupported format version"));
    }

    #[test]
    fn unknown_field_stops_startup() {
        let mut broken = serde_json::to_value(single_template_set()).unwrap();
        broken["templates"][0]["extraField"] = serde_json::json!("unexpected");
        assert!(startup_check(&parse(&broken.to_string())).is_err());
        assert!(startup_check(&parse("{}")).is_err());
    }

    #[test]
    fn duplicate_or_invalid_id_stops_startup() {
        let library = library::require_valid().unwrap();
        let mut duplicate = two_template_set();
        let existing = duplicate.templates[0].id.clone();
        duplicate.templates[1].id = existing.clone();
        let error = startup_check(&validate(duplicate, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains(&existing));

        let mut bad_shape = single_template_set();
        bad_shape.templates[0].id = "Bad_Slug".to_owned();
        assert!(startup_check(&validate(bad_shape, library, catalogue::all())).is_err());
    }

    #[test]
    fn title_over_limit_or_with_control_char_stops_startup() {
        let library = library::require_valid().unwrap();
        let mut too_long = single_template_set();
        too_long.templates[0].title = "a".repeat(policies::TITLE_MAX + 1);
        let error = startup_check(&validate(too_long, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("invalid title"));

        let mut control_char = single_template_set();
        control_char.templates[0].title = "Policy\nTitle".to_owned();
        let error = startup_check(&validate(control_char, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("invalid title"));
    }

    #[test]
    fn content_over_limit_or_empty_stops_startup() {
        let library = library::require_valid().unwrap();
        let mut too_long = single_template_set();
        too_long.templates[0].placeholders.clear();
        too_long.templates[0].content = "a".repeat(policies::CONTENT_MAX + 1);
        let error = startup_check(&validate(too_long, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("content is empty or exceeds"));

        let mut empty = single_template_set();
        empty.templates[0].placeholders.clear();
        empty.templates[0].content = "   \n\t ".to_owned();
        let error = startup_check(&validate(empty, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("content is empty or exceeds"));
    }

    #[test]
    fn content_with_disallowed_control_character_stops_startup() {
        let library = library::require_valid().unwrap();
        for ch in ['\0', '\x07', '\r'] {
            let mut broken = single_template_set();
            broken.templates[0].content.push(ch);
            let error = startup_check(&validate(broken, library, catalogue::all())).unwrap_err();
            assert!(
                error.to_string().contains("disallowed control character"),
                "{error}"
            );
        }

        let mut allowed = single_template_set();
        allowed.templates[0].content.push_str("\n\tAllowed tab.");
        assert!(validate(allowed, library, catalogue::all()).is_ok());
    }

    #[test]
    fn markdown_heading_bold_or_code_markers_stop_startup() {
        let library = library::require_valid().unwrap();
        for heading in [
            "# Heading\nBody",
            "Intro\n## 1. Purpose",
            "Intro\n  ### Sub",
        ] {
            let mut broken = single_template_set();
            broken.templates[0].placeholders.clear();
            broken.templates[0].content = heading.to_owned();
            let error = startup_check(&validate(broken, library, catalogue::all())).unwrap_err();
            assert!(
                error.to_string().contains("Markdown heading line"),
                "{heading}: {error}"
            );
        }

        let mut bold = single_template_set();
        bold.templates[0].content.push_str("\nKeep **bold** out.");
        let error = startup_check(&validate(bold, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("Markdown bold markers"));

        let id = shipped_set().templates[0].id.clone();
        let message =
            startup_says_after(|set| set.templates[0].content.push_str("\nKeep `code` out."));
        assert!(message.contains("Markdown code mark"), "{message}");
        assert!(message.contains(&format!("{id}: content")), "{message}");
        let message = startup_says_after(|set| set.templates[0].purpose.push_str(" Handles `x`."));
        assert!(message.contains("Markdown code mark"), "{message}");
        assert!(message.contains(&format!("{id}: purpose")), "{message}");
    }

    #[test]
    fn unknown_starter_control_stops_startup_and_names_the_template() {
        let library = library::require_valid().unwrap();
        let mut broken = single_template_set();
        let template_id = broken.templates[0].id.clone();
        broken.templates[0]
            .starter_controls
            .push("nonexistent-starter-control".to_owned());
        let error = startup_check(&validate(broken, library, catalogue::all())).unwrap_err();
        let message = error.to_string();
        assert!(message.contains(&template_id), "{message}");
        assert!(message.contains("nonexistent-starter-control"), "{message}");
    }

    #[test]
    fn unknown_framework_pack_or_requirement_stops_startup() {
        let library = library::require_valid().unwrap();
        let mut unknown_code = single_template_set();
        unknown_code.templates[0].framework_mappings[0]
            .requirements
            .push("UNKNOWN-99".to_owned());
        let error = startup_check(&validate(unknown_code, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("not a mappable requirement"));

        let mut unknown_pack = single_template_set();
        unknown_pack.templates[0].framework_mappings[0].edition = "1999".to_owned();
        let error = startup_check(&validate(unknown_pack, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("unknown pack"));
    }

    #[test]
    fn missing_placeholder_stops_startup() {
        let library = library::require_valid().unwrap();
        let mut broken = single_template_set();
        broken.templates[0]
            .placeholders
            .push("[Placeholder Not In Body]".to_owned());
        let error = startup_check(&validate(broken, library, catalogue::all())).unwrap_err();
        assert!(error.to_string().contains("invalid or missing placeholder"));
    }

    /// What startup says about the shipped templates after `change` has broken one rule.
    #[test]
    fn a_template_needs_a_version_of_one_or_more() {
        let said = startup_says_after(|set| set.templates[0].version = 0);
        assert!(said.contains("version must be 1 or more"), "{said}");
    }

    #[test]
    fn a_template_needs_plain_text_guidance_notes() {
        for (change, case) in [
            (Vec::new(), "no notes"),
            (vec!["Two\nlines".to_owned()], "a control character"),
            (vec!["Uses `code`".to_owned()], "a backtick"),
            (vec!["  ".to_owned()], "a blank note"),
            (vec!["Note".to_owned(); GUIDANCE_MAX + 1], "too many notes"),
        ] {
            let said = startup_says_after(|set| set.templates[0].guidance = change);
            assert!(said.contains("guidance note"), "{case}: {said}");
        }
    }

    fn startup_says_after(change: impl FnOnce(&mut PolicyTemplateLibrary)) -> String {
        let mut broken = single_template_set();
        change(&mut broken);
        match startup_check(&validate(
            broken,
            library::require_valid().unwrap(),
            catalogue::all(),
        )) {
            Ok(_) => "startup accepted the broken file".to_owned(),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn an_empty_catalog_stops_startup() {
        let message = startup_says_after(|set| set.templates.clear());
        assert!(message.contains("template catalog is empty"), "{message}");
    }

    #[test]
    fn source_and_licence_notes_must_be_text_within_the_limit() {
        let message = startup_says_after(|set| set.source_note = "  ".to_owned());
        assert!(message.contains("sourceNote: invalid text"), "{message}");
        let message = startup_says_after(|set| set.licence_note = "a".repeat(TEXT_MAX + 1));
        assert!(message.contains("licenceNote: invalid text"), "{message}");
    }

    #[test]
    fn purpose_scope_and_owner_role_must_be_text_within_their_limits_and_name_the_template() {
        let id = shipped_set().templates[0].id.clone();
        let message = startup_says_after(|set| set.templates[0].purpose = String::new());
        assert!(
            message.contains(&format!("{id}: invalid purpose")),
            "{message}"
        );
        let message = startup_says_after(|set| set.templates[0].scope = "a".repeat(TEXT_MAX + 1));
        assert!(
            message.contains(&format!("{id}: invalid scope")),
            "{message}"
        );
        let message = startup_says_after(|set| {
            set.templates[0].owner_role = "a".repeat(policies::TITLE_MAX + 1);
        });
        assert!(
            message.contains(&format!("{id}: invalid ownerRole")),
            "{message}"
        );
    }

    #[test]
    fn a_template_needs_a_section_outline_of_single_lines() {
        let message = startup_says_after(|set| set.templates[0].section_outline.clear());
        assert!(message.contains("invalid section outline"), "{message}");
        let message = startup_says_after(|set| {
            set.templates[0]
                .section_outline
                .push("two\nlines".to_owned());
        });
        assert!(message.contains("invalid section outline"), "{message}");
    }

    #[test]
    fn a_template_needs_starter_controls() {
        let message = startup_says_after(|set| set.templates[0].starter_controls.clear());
        assert!(message.contains("no starter controls"), "{message}");
    }

    #[test]
    fn a_starter_control_is_listed_once_per_template() {
        let first = shipped_set().templates[0].starter_controls[0].clone();
        let message = startup_says_after(|set| {
            set.templates[0].starter_controls.push(first.clone());
        });
        assert!(
            message.contains(&format!("repeated starter control {first}")),
            "{message}"
        );
    }

    #[test]
    fn the_primary_starter_control_is_one_of_the_templates_controls() {
        let listed = shipped_set().templates[0].starter_controls.clone();
        let other = library::require_valid()
            .unwrap()
            .entries
            .iter()
            .map(|entry| entry.id.clone())
            .find(|id| !listed.contains(id))
            .unwrap();
        let message = startup_says_after(|set| {
            set.templates[0].shipped_primary_starter_control = Some(other.clone());
        });
        assert!(
            message.contains(&format!(
                "primary starter control {other} is not in starterControls"
            )),
            "{message}"
        );
    }

    #[test]
    fn a_template_needs_framework_mappings() {
        let message = startup_says_after(|set| set.templates[0].framework_mappings.clear());
        assert!(message.contains("no framework mappings"), "{message}");
    }

    #[test]
    fn a_framework_pack_is_mapped_once_with_at_least_one_requirement() {
        let message = startup_says_after(|set| {
            let again = set.templates[0].framework_mappings[0].clone();
            set.templates[0].framework_mappings.push(again);
        });
        assert!(
            message.contains("repeated or empty framework mapping"),
            "{message}"
        );
        let message = startup_says_after(|set| {
            set.templates[0].framework_mappings[0].requirements.clear();
        });
        assert!(
            message.contains("repeated or empty framework mapping"),
            "{message}"
        );
    }

    #[test]
    fn a_framework_mapping_needs_a_basis_in_plain_text() {
        let message = startup_says_after(|set| {
            set.templates[0].framework_mappings[0].basis = String::new();
        });
        assert!(
            message.contains("invalid framework mapping basis"),
            "{message}"
        );
    }

    #[test]
    fn a_requirement_is_mapped_once_per_pack() {
        let message = startup_says_after(|set| {
            let mapping = &mut set.templates[0].framework_mappings[0];
            let again = mapping.requirements[0].clone();
            mapping.requirements.push(again);
        });
        assert!(message.contains(" is listed twice for "), "{message}");
    }

    #[test]
    fn a_placeholder_is_listed_once_and_is_text() {
        let message = startup_says_after(|set| {
            let again = set.templates[0].placeholders[0].clone();
            set.templates[0].placeholders.push(again);
        });
        assert!(
            message.contains("invalid or missing placeholder"),
            "{message}"
        );
        let message = startup_says_after(|set| set.templates[0].placeholders.push(String::new()));
        assert!(
            message.contains("invalid or missing placeholder"),
            "{message}"
        );
    }

    #[test]
    fn a_source_entry_must_be_plain_text() {
        let id = shipped_set().templates[0].id.clone();
        let message = startup_says_after(|set| {
            set.templates[0].sources[0].url = "https://example.test/\nsecond-line".to_owned();
        });
        assert!(
            message.contains(&format!("{id}: invalid source entry")),
            "{message}"
        );
    }

    fn unfilled(content: &str) -> Vec<String> {
        unfilled_in(&[content])
    }

    fn unfilled_in(texts: &[&str]) -> Vec<String> {
        let Ok(found) = unfilled_placeholders(texts) else {
            panic!("the shipped templates must load");
        };
        found
    }

    #[test]
    fn unfilled_placeholders_lists_each_one_still_in_the_text_in_the_order_it_appears() {
        let set = shipped_set();
        let template = &set.templates[0];
        assert_eq!(unfilled(&template.content), {
            let mut order: Vec<(usize, &String)> = template
                .placeholders
                .iter()
                .map(|placeholder| {
                    (
                        template.content.find(placeholder.as_str()).unwrap(),
                        placeholder,
                    )
                })
                .collect();
            order.sort();
            order
                .into_iter()
                .map(|(_, placeholder)| placeholder.clone())
                .collect::<Vec<_>>()
        });
        let text = "Acme Ltd, effective [Effective Date], reviewed [Review Interval - set by the operator]; \
            see [literal text] and [Effective Date] again.";
        assert_eq!(
            unfilled(text),
            [
                "[Effective Date]",
                "[Review Interval - set by the operator]"
            ]
        );
    }

    #[test]
    fn unfilled_placeholders_reads_the_title_before_the_content_and_lists_each_once() {
        let title = "Incident Response Policy for [Organization Name]";
        let content = "[Effective Date]: Acme Ltd reports every incident to [Organization Name].";
        assert_eq!(
            unfilled_in(&[title, content]),
            ["[Organization Name]", "[Effective Date]"],
            "a placeholder in the title is listed, first, and once"
        );
        assert_eq!(
            unfilled_in(&["Incident Response Policy", content]),
            ["[Effective Date]", "[Organization Name]"],
            "with the title filled in, the content alone decides the list"
        );
        assert_eq!(
            unfilled_in(&[
                "Incident Response Policy",
                "Acme Ltd reports every incident."
            ]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn unfilled_placeholders_is_empty_once_every_placeholder_is_replaced() {
        let set = shipped_set();
        for template in &set.templates {
            let mut filled = template.content.clone();
            for placeholder in &template.placeholders {
                filled = filled.replace(placeholder.as_str(), "Northwind");
            }
            assert_eq!(unfilled(&filled), Vec::<String>::new(), "{}", template.id);
        }
    }
}
