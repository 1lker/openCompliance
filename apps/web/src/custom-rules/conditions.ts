import type { components } from "../generated/schema";
import { i18n } from "../i18n";
import { translate } from "../i18n/policiesRisksChecks";
import { isNonEmptyString, isRecord } from "../shared/decoders";

export type CustomTestConditions = components["schemas"]["CustomTestConditions"];
export type CustomTestCondition = components["schemas"]["CustomTestCondition"];
export type CustomTestField = components["schemas"]["CustomTestField"];
export type CustomTestFieldChoice = components["schemas"]["CustomTestFieldChoice"];
export type CustomTestSource = components["schemas"]["CustomTestSource"];
export type CustomTestChangedColumn = components["schemas"]["CustomTestChangedColumn"];
export type CustomTestComparison = components["schemas"]["CustomTestComparison"];
export type CustomTestMatchKey = components["schemas"]["CustomTestMatchKey"];
/** What a test reads: a connected source, or one of the workspace's own lists, which `sourceList` names. */
export type CustomTestPlace = Pick<CustomTestConditions, "source" | "sourceList">;

function isCondition(value: unknown): value is CustomTestCondition {
  return isRecord(value) && isNonEmptyString(value.field) && isNonEmptyString(value.operator)
    && (value.key === undefined || typeof value.key === "string")
    && (value.columnType === undefined || value.columnType === null || typeof value.columnType === "string")
    && (value.value === undefined || typeof value.value === "string");
}

export function isConditionList(value: unknown): value is CustomTestCondition[] {
  return Array.isArray(value) && value.every(isCondition);
}

function isPlace(value: Record<string, unknown>): boolean {
  const { source, sourceList } = value;
  return isNonEmptyString(source) && (sourceList === undefined || sourceList === null
    || (isRecord(sourceList) && isNonEmptyString(sourceList.id) && isNonEmptyString(sourceList.name)));
}

function isComparison(value: unknown): value is CustomTestComparison {
  return isRecord(value) && isPlace(value) && isNonEmptyString(value.matchBy)
    && (value.expected === "present" || value.expected === "absent") && isConditionList(value.having);
}

export function isConditions(value: unknown): value is CustomTestConditions {
  return isRecord(value) && isPlace(value) && isConditionList(value.appliesTo)
    && (value.match === "all" || value.match === "any") && isConditionList(value.passesWhen)
    && (value.comparedWith === undefined || value.comparedWith === null || isComparison(value.comparedWith));
}

/** Facts whose value is one of a fixed set, and those answered with yes or no: their values are shown translated. */
const CHOICES: ReadonlySet<CustomTestField> = new Set(["visibility", "account_type", "employment_status"]);
const YES_NO: ReadonlySet<CustomTestField> = new Set([
  "archived", "suspended", "two_step_enrolled", "two_step_enforced", "disk_encrypted",
]);
/** Platforms under the name their maker gives them, the same in every language. */
const PLATFORMS: Record<string, string> = {
  macos: "macOS", windows: "Windows", linux: "Linux", ios: "iOS", ipados: "iPadOS", android: "Android",
  chromeos: "ChromeOS",
};

/** A fact's value as people read it. A column takes yes or no where its values are, which `isYesNo` says. */
export function valueLabel(field: CustomTestField, value: string, isYesNo = YES_NO.has(field)): string {
  if (isYesNo) return translate(value === "true" ? "customTests.yes" : "customTests.no");
  if (CHOICES.has(field)) return translate(`customTests.options.${value}`);
  return field === "platform" ? PLATFORMS[value] ?? value : value;
}

export function sourceLabel({ source, sourceList }: CustomTestPlace): string {
  return sourceList?.name ?? translate(`customTests.sources.${source}`);
}

/** Tells one source from another: every list of the workspace is a source of its own. */
export function placeKey({ source, sourceList }: CustomTestPlace): string {
  return sourceList ? `${source}:${sourceList.id}` : source;
}

/** A fact by its name; a list's own column goes by the name the workspace sent. */
export function fieldLabel(field: CustomTestField, key?: string | null): string {
  if (field === "column") return key ?? "";
  const name = translate(`customTests.fields.${field}`);
  return key ? `${name} ${key}` : name;
}

export function matchKeyLabel(key: CustomTestMatchKey): string {
  return translate(`customTests.compare.keys.${key}`);
}

/** A condition as a sentence, such as `Visibility is Private`. */
export function conditionText({ field, key, columnType, operator, value }: CustomTestCondition): string {
  const isYesNo = YES_NO.has(field) || (columnType === "yes_no" && value != null);
  return translate(`customTests.sentences.${isYesNo ? "yes_no" : operator}`, {
    field: fieldLabel(field, key),
    value: value == null ? "" : valueLabel(field, value, isYesNo),
  });
}

/** Conditions in one sentence, joined as they are judged: all of them, or any one. */
export function joinConditions(conditions: readonly CustomTestCondition[], match: CustomTestConditions["match"]): string {
  return new Intl.ListFormat(i18n.language, { type: match === "all" ? "conjunction" : "disjunction" })
    .format(conditions.map(conditionText));
}

/**
 * A list's column that a condition can no longer read as it was written: `mfa is now text. Choose it again.`, or
 * `mfa is no longer sent.` without a type. A test that reads two lists names the column's list.
 */
export function changedColumnText({ name, type, listName }: CustomTestChangedColumn): string {
  return translate(`customTests.columnNow.${type ?? "gone"}`, { column: listName ? `${name} (${listName})` : name });
}

/** What the other source has to hold, or not, such as `Found in People (Work email), where Employment status is Active`. */
export function comparisonText(comparison: CustomTestComparison): string {
  const { matchBy, expected, having } = comparison;
  const match = translate(`customTests.compare.${expected}Text`, { source: sourceLabel(comparison), key: matchKeyLabel(matchBy) });
  return having.length > 0
    ? translate("customTests.compare.where", { match, conditions: joinConditions(having, "all") }) : match;
}

/** What a resource needs to pass: its conditions, and the comparison with the other source. */
export function passesWhenText({ match, passesWhen, comparedWith }: CustomTestConditions): string {
  const needed = [
    ...(passesWhen.length > 0 ? [joinConditions(passesWhen, match)] : []),
    ...(comparedWith ? [comparisonText(comparedWith)] : []),
  ];
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(needed);
}

/** Every source a test reads, the one it judges first. */
export function sourcesLabel(conditions: CustomTestConditions): string {
  const names = [conditions, ...(conditions.comparedWith ? [conditions.comparedWith] : [])].map(sourceLabel);
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names);
}

/** A whole version of a test's conditions as text, its filters first. */
export function conditionsText(conditions: CustomTestConditions): string {
  const { appliesTo } = conditions;
  const filters = appliesTo.length > 0 ? joinConditions(appliesTo, "all") : translate("customTests.everyResource");
  return `${translate("customTests.appliesTo")}: ${filters}. ${translate("rules.passesWhen")}: ${passesWhenText(conditions)}.`;
}
