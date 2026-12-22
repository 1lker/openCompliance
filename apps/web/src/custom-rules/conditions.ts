import type { components } from "../generated/schema";
import { i18n } from "../i18n";
import { translate } from "../i18n/policiesRisksChecks";
import { isNonEmptyString, isRecord } from "../shared/decoders";

export type CustomTestConditions = components["schemas"]["CustomTestConditions"];
export type CustomTestCondition = components["schemas"]["CustomTestCondition"];
export type CustomTestField = components["schemas"]["CustomTestField"];
export type CustomTestFieldChoice = components["schemas"]["CustomTestFieldChoice"];
export type CustomTestSource = components["schemas"]["CustomTestSource"];

function isCondition(value: unknown): value is CustomTestCondition {
  return isRecord(value) && isNonEmptyString(value.field) && isNonEmptyString(value.operator)
    && (value.key === undefined || typeof value.key === "string")
    && (value.value === undefined || typeof value.value === "string");
}

export function isConditionList(value: unknown): value is CustomTestCondition[] {
  return Array.isArray(value) && value.every(isCondition);
}

export function isConditions(value: unknown): value is CustomTestConditions {
  return isRecord(value) && isNonEmptyString(value.source) && isConditionList(value.appliesTo)
    && (value.match === "all" || value.match === "any") && isConditionList(value.passesWhen);
}

/** Facts whose value is one of a fixed set, and those answered with yes or no: their values are shown translated. */
const CHOICES: ReadonlySet<CustomTestField> = new Set(["visibility", "account_type"]);
const YES_NO: ReadonlySet<CustomTestField> = new Set([
  "archived", "suspended", "two_step_enrolled", "two_step_enforced", "disk_encrypted",
]);
/** Platforms under the name their maker gives them, the same in every language. */
const PLATFORMS: Record<string, string> = {
  macos: "macOS", windows: "Windows", linux: "Linux", ios: "iOS", ipados: "iPadOS", android: "Android",
  chromeos: "ChromeOS",
};

/** A fact's value as people read it. */
export function valueLabel(field: CustomTestField, value: string): string {
  if (YES_NO.has(field)) return translate(value === "true" ? "customTests.yes" : "customTests.no");
  if (CHOICES.has(field)) return translate(`customTests.options.${value}`);
  return field === "platform" ? PLATFORMS[value] ?? value : value;
}

export function sourceLabel(source: CustomTestSource): string {
  return translate(`customTests.sources.${source}`);
}

/** A condition as a sentence, such as `Visibility is Private`. */
export function conditionText({ field, key, operator, value }: CustomTestCondition): string {
  const name = translate(`customTests.fields.${field}`);
  return translate(`customTests.sentences.${YES_NO.has(field) ? "yes_no" : operator}`, {
    field: key ? `${name} ${key}` : name,
    value: value == null ? "" : valueLabel(field, value),
  });
}

/** Conditions in one sentence, joined as they are judged: all of them, or any one. */
export function joinConditions(conditions: readonly CustomTestCondition[], match: CustomTestConditions["match"]): string {
  return new Intl.ListFormat(i18n.language, { type: match === "all" ? "conjunction" : "disjunction" })
    .format(conditions.map(conditionText));
}

/** A whole version of a test's conditions as text, its filters first. */
export function conditionsText({ appliesTo, match, passesWhen }: CustomTestConditions): string {
  const filters = appliesTo.length > 0 ? joinConditions(appliesTo, "all") : translate("customTests.everyResource");
  return `${translate("customTests.appliesTo")}: ${filters}. ${translate("rules.passesWhen")}: ${joinConditions(passesWhen, match)}.`;
}
