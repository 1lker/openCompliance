//! Starter policy templates shipped as plain text in
//! `apps/api/policy-templates/policy-templates.json`, validated at startup against the policy
//! register limits, the starter control library and the shipped framework packs. Their texts in
//! other languages are files beside it (`tr.json`), validated against the English template.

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
/// The language the catalog file itself is written in, and of a policy that names no other.
pub const BASE_LANGUAGE: &str = "en";
/// The template texts in other languages, one file for each language.
const TRANSLATIONS: &[&str] = &[include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../policy-templates/tr.json"
))];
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
    /// The same template in other languages. The catalog file itself holds none: they come from
    /// the language files.
    #[serde(default)]
    #[schema(required = true)]
    pub translations: Vec<TemplateTranslation>,
}

/// One template's texts in another language. Its controls, frameworks and sources are the
/// template's own.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TemplateTranslation {
    /// Language code of these texts, such as `tr`.
    pub language: String,
    pub title: String,
    pub purpose: String,
    pub scope: String,
    pub owner_role: String,
    /// The template's placeholders in this language, in the template's own order.
    pub placeholders: Vec<String>,
    pub guidance: Vec<String>,
    pub content: String,
}

/// One language file as written.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TranslationFile {
    language: String,
    templates: Vec<TranslatedTemplate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TranslatedTemplate {
    id: String,
    /// The template version these texts translate.
    version: u32,
    title: String,
    purpose: String,
    scope: String,
    owner_role: String,
    placeholders: Vec<String>,
    guidance: Vec<String>,
    content: String,
}

/// The title and text of a template in one language.
pub struct TemplateText<'a> {
    pub title: &'a str,
    pub content: &'a str,
}

impl PolicyTemplate {
    /// The template's title and text in `language`; none when it is not translated into it.
    pub fn text(&self, language: &str) -> Option<TemplateText<'_>> {
        if language == BASE_LANGUAGE {
            return Some(TemplateText {
                title: &self.title,
                content: &self.content,
            });
        }
        self.translations
            .iter()
            .find(|translation| translation.language == language)
            .map(|translation| TemplateText {
                title: &translation.title,
                content: &translation.content,
            })
    }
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
    TEMPLATES.get_or_init(|| {
        let mut set = parse(SHIPPED)?;
        for file in TRANSLATIONS {
            add_translations(&mut set, file)?;
        }
        Ok(set)
    })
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
    Ok(shipped()?
        .templates
        .iter()
        .find(|template| template.id == id))
}

/// The placeholders of the shipped starter templates, in every language, that the policy's `texts`
/// (its title, then its content) still carry, in the order they first appear. Text the operator
/// typed in square brackets is not a placeholder: only the strings a template declares are.
pub fn unfilled_placeholders(texts: &[&str]) -> Result<Vec<String>, AppError> {
    let mut found: Vec<((usize, usize), &str)> = shipped()?
        .templates
        .iter()
        .flat_map(|template| {
            template.placeholders.iter().chain(
                template
                    .translations
                    .iter()
                    .flat_map(|translation| &translation.placeholders),
            )
        })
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

/// Adds one language file's texts to the templates they translate. Each text follows the same rules
/// as the English one and has its version, sections and placeholders.
fn add_translations(set: &mut PolicyTemplateLibrary, content: &str) -> Result<(), Vec<String>> {
    let file: TranslationFile =
        serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])?;
    let language = file.language;
    let mut problems = Vec::new();
    for text in file.templates {
        let id = format!("{} ({language})", text.id);
        let Some(template) = set
            .templates
            .iter_mut()
            .find(|template| template.id == text.id)
        else {
            problems.push(format!("{id}: no such template"));
            continue;
        };
        if template.text(&language).is_some() {
            problems.push(format!("{id}: translated twice"));
        }
        if text.version != template.version {
            problems.push(format!(
                "{id}: translates version {}, not {}",
                text.version, template.version
            ));
        }
        problems.extend(text_problems(
            &id,
            &[
                ("title", &text.title, policies::TITLE_MAX),
                ("purpose", &text.purpose, TEXT_MAX),
                ("scope", &text.scope, TEXT_MAX),
                ("ownerRole", &text.owner_role, policies::TITLE_MAX),
            ],
            &text.content,
        ));
        if text.guidance.len() != template.guidance.len()
            || text
                .guidance
                .iter()
                .any(|note| valid_plain_text(note, TEXT_MAX).is_err() || note.contains('`'))
        {
            problems.push(format!("{id}: invalid guidance"));
        }
        if text.placeholders.len() != template.placeholders.len() {
            problems.push(format!("{id}: other placeholders than the template"));
        }
        problems.extend(placeholder_problems(&id, &text.placeholders, &text.content));
        if section_numbers(&text.content) != section_numbers(&template.content) {
            problems.push(format!("{id}: other sections than the template"));
        }
        template.translations.push(TemplateTranslation {
            language: language.clone(),
            title: text.title,
            purpose: text.purpose,
            scope: text.scope,
            owner_role: text.owner_role,
            placeholders: text.placeholders,
            guidance: text.guidance,
            content: text.content,
        });
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// The numbers of a text's section headings (`3. Roles`), in the order they stand.
fn section_numbers(content: &str) -> Vec<&str> {
    content
        .lines()
        .filter_map(|line| line.split_once(". ").map(|(number, _)| number))
        .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .collect()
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
        for (value, maximum) in [
            (&mut template.title, policies::TITLE_MAX),
            (&mut template.purpose, TEXT_MAX),
            (&mut template.scope, TEXT_MAX),
            (&mut template.owner_role, policies::TITLE_MAX),
        ] {
            if let Ok(normalized) = valid_plain_text(value, maximum) {
                *value = normalized;
            }
        }
        problems.extend(text_problems(
            &id,
            &[
                ("title", &template.title, policies::TITLE_MAX),
                ("purpose", &template.purpose, TEXT_MAX),
                ("scope", &template.scope, TEXT_MAX),
                ("ownerRole", &template.owner_role, policies::TITLE_MAX),
            ],
            &template.content,
        ));
        if template.version == 0 {
            problems.push(format!("{id}: version must be 1 or more"));
        }
        if template.guidance.is_empty() || template.guidance.len() > GUIDANCE_MAX {
            problems.push(format!("{id}: needs 1 to {GUIDANCE_MAX} guidance notes"));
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

        problems.extend(placeholder_problems(
            &id,
            &template.placeholders,
            &template.content,
        ));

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

/// What is wrong with a template's single-line `fields` (label, value, limit) and its `content`.
fn text_problems(id: &str, fields: &[(&str, &String, usize)], content: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (label, value, maximum) in fields {
        if valid_plain_text(value, *maximum).is_err() {
            problems.push(format!("{id}: invalid {label}"));
        }
        if value.contains('`') {
            problems.push(format!(
                "{id}: {label} contains a Markdown code mark (backtick)"
            ));
        }
    }
    if content.trim().is_empty() || content.chars().count() > policies::CONTENT_MAX {
        problems.push(format!(
            "{id}: content is empty or exceeds {} characters",
            policies::CONTENT_MAX
        ));
    }
    if content
        .chars()
        .any(|ch| !policies::allowed_content_char(ch))
    {
        problems.push(format!(
            "{id}: content contains a disallowed control character"
        ));
    }
    if content
        .lines()
        .any(|line| line.trim_start().starts_with('#'))
    {
        problems.push(format!("{id}: content contains a Markdown heading line"));
    }
    if content.contains("**") {
        problems.push(format!("{id}: content contains Markdown bold markers"));
    }
    if content.contains('`') {
        problems.push(format!(
            "{id}: content contains a Markdown code mark (backtick)"
        ));
    }
    problems
}

/// The placeholders that are invalid, repeated or missing from the `content` they stand in.
fn placeholder_problems(id: &str, placeholders: &[String], content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    placeholders
        .iter()
        .filter(|placeholder| {
            valid_plain_text(placeholder, TEXT_MAX).is_err()
                || !seen.insert(placeholder.as_str())
                || !content.contains(placeholder.as_str())
        })
        .map(|placeholder| format!("{id}: invalid or missing placeholder {placeholder}"))
        .collect()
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
}
