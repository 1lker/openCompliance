import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isLanguage, languages, type Language } from "../i18n";
import { ApiError } from "../shared/apiError";
import { isNonEmptyString, isRecord } from "../shared/decoders";

export type PolicyTemplate = components["schemas"]["PolicyTemplate"];
type TemplateTranslation = components["schemas"]["TemplateTranslation"];

/** The language the templates' own fields are written in; their other languages are in `translations`. */
export const BASE_TEMPLATE_LANGUAGE: Language = "en";

function isTexts(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isNonEmptyString);
}

type TemplateNeed = components["schemas"]["TemplateNeed"];
const needs: readonly TemplateNeed[] = [
  "required", "required_when_applicable", "expected_by_auditors", "required_when_proportionate", "supporting_operational",
];

function isMapping(value: unknown) {
  return isRecord(value) && isNonEmptyString(value.framework) && isNonEmptyString(value.edition) && needs.includes(value.need as TemplateNeed)
    && typeof value.inShippedPack === "boolean" && isNonEmptyString(value.basis) && isTexts(value.requirements);
}

function isSource(value: unknown) {
  return isRecord(value) && isNonEmptyString(value.title) && isNonEmptyString(value.url) && isNonEmptyString(value.publisher) && isNonEmptyString(value.licence)
    && isNonEmptyString(value.dateRead);
}

function isTranslation(value: unknown): value is TemplateTranslation {
  return isRecord(value) && isNonEmptyString(value.language) && isNonEmptyString(value.title) && isNonEmptyString(value.purpose)
    && isNonEmptyString(value.scope) && isNonEmptyString(value.ownerRole) && isNonEmptyString(value.content)
    && isTexts(value.placeholders) && isTexts(value.guidance);
}

function isTemplate(value: unknown): value is PolicyTemplate {
  return isRecord(value) && isNonEmptyString(value.id) && isNonEmptyString(value.title) && isNonEmptyString(value.purpose) && isNonEmptyString(value.content)
    && isNonEmptyString(value.scope) && isNonEmptyString(value.ownerRole) && typeof value.inShippedRequiredPolicies === "boolean"
    && typeof value.version === "number" && Number.isInteger(value.version) && value.version > 0 && isTexts(value.guidance)
    && isTexts(value.sectionOutline) && isTexts(value.starterControls) && isTexts(value.placeholders)
    && (value.shippedPrimaryStarterControl === null || isNonEmptyString(value.shippedPrimaryStarterControl))
    && Array.isArray(value.sources) && value.sources.every(isSource)
    && Array.isArray(value.frameworkMappings) && value.frameworkMappings.every(isMapping)
    && Array.isArray(value.translations) && value.translations.every(isTranslation);
}

/** The starter policy templates this release ships, in the order the server lists them. */
export async function listPolicyTemplates(access: WorkspaceAccess, signal: AbortSignal): Promise<PolicyTemplate[]> {
  const { payload, status } = await requestControlResponse("/api/program/policies/templates", access, { signal });
  const { templates } = payload;
  if (status !== 200 || !Array.isArray(templates) || !templates.every(isTemplate)) throw new ControlScopeError();
  return templates;
}

/** The languages the templates can be read in, in the order the app lists its languages. */
export function templateLanguages(templates: readonly PolicyTemplate[] | undefined): Language[] {
  const translated = new Set(templates?.flatMap(({ translations }) => translations.map(({ language }) => language)));
  return languages.filter((code) => isLanguage(code) && (code === BASE_TEMPLATE_LANGUAGE || translated.has(code)));
}

/** The template with its texts in `language`, or in English when it is not translated, and the language they are in. */
export function templateIn(template: PolicyTemplate, language: Language): { template: PolicyTemplate; language: Language } {
  const translation = template.translations.find((candidate) => candidate.language === language);
  if (!translation) return { template, language: BASE_TEMPLATE_LANGUAGE };
  const { title, purpose, scope, ownerRole, placeholders, guidance, content } = translation;
  return { template: { ...template, title, purpose, scope, ownerRole, placeholders, guidance, content }, language };
}

/**
 * The placeholders the server lists when it refuses to submit or approve a draft that still has them, in the order
 * they appear in the text. Undefined for any other failure.
 */
export function refusedPlaceholders(failure: unknown): string[] | undefined {
  if (!(failure instanceof ApiError) || failure.status !== 422 || failure.code !== "policy_has_placeholders") return undefined;
  const list = isRecord(failure.payload) ? failure.payload.placeholders : undefined;
  return isTexts(list) && list.length > 0 ? list : undefined;
}
