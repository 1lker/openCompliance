import { translate } from "../i18n/controlsFrameworks";
import { isControlDate } from "../controls/transport";
import { isRecord } from "../shared/decoders";
import { formatDate } from "../ui/format";
import type { Requirement } from "./transport";

/** Requirement metadata facets offered as filter pickers on the gap view when a pack carries them. */
export const REQUIREMENT_FACETS = [
  "baseline",
  "level",
  "role",
  "riskClass",
  "specificationType",
  "appliesFrom",
] as const;

export type RequirementFacetKey = (typeof REQUIREMENT_FACETS)[number];

export type RequirementFacetFilters = Partial<Record<RequirementFacetKey, string>>;

export type RequirementFacetOption = {
  value: string;
  label: string;
};

export type RequirementFacetControl = {
  key: RequirementFacetKey;
  label: string;
  placeholder: string;
  options: RequirementFacetOption[];
};

const BASELINE_ORDER = ["low", "moderate", "high", "privacy"] as const;
const SPECIFICATION_TYPE_ORDER = ["required", "addressable"] as const;
const SNAKE_CASE_CSV_LIST = /^[a-z0-9_]+(?:,[a-z0-9_]+)+$/;

const TOKEN_LABELS: Record<string, string> = {
  get low() { return translate("low"); },
  get moderate() { return translate("moderate"); },
  get high() { return translate("high"); },
  get privacy() { return translate("privacy"); },
  get required() { return translate("required"); },
  get addressable() { return translate("addressable"); },
  get class_a_company() { return translate("classACompany"); },
  get admt_significant_decision_business() { return translate("admtSignificantDecisionBusiness"); },
  get gpai() { return translate("gpai"); },
  get gpai_provider() { return translate("gpaiProvider"); },
  get gpai_systemic() { return translate("gpaiSystemic"); },
  get important_class_i() { return translate("importantClassI"); },
  get important_class_ii() { return translate("importantClassII"); },
  get critical_ict_tpp() { return translate("criticalICTTPP"); },
  get financial_entity_and_ict_tpp() { return translate("financialEntityAndICTTPP"); },
  get financial_entity_cif() { return translate("financialEntityCIF"); },
  get simplified_rmf() { return translate("simplifiedRMF"); },
  get standard_rmf() { return translate("standardRMF"); },
  get third_party_cif() { return translate("thirdPartyCIF"); },
  get tlpt_advanced() { return translate("tlptAdvanced"); },
  get tlpt_subject_entity() { return translate("tlptSubjectEntity"); },
  get ctpp_oversight() { return translate("ctppOversight"); },
  get cdn_providers() { return translate("cdnProviders"); },
  get dns_service_providers() { return translate("dnsServiceProviders"); },
  get msp_mssp() { return translate("mspAndMSSP"); },
  get relevant_digital_entities_non_eu() { return translate("relevantDigitalEntitiesNonEU"); },
  get tld_and_domain_registration() { return translate("tldAndDomainRegistration"); },
  get tld_name_registries() { return translate("tldNameRegistries"); },
};

function detailsRecord(requirement: Pick<Requirement, "details">): Record<string, unknown> {
  const value: unknown = requirement.details;
  return isRecord(value) ? value : {};
}

function cleanString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function cleanStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const items: string[] = [];
  for (const entry of value) {
    const cleaned = cleanString(entry);
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    items.push(cleaned);
  }
  return items;
}

function cleanCsvTokens(value: unknown): string[] {
  if (typeof value !== "string") return [];
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function facetTokens(value: string | null): string[] {
  if (!value) return [];
  if (!SNAKE_CASE_CSV_LIST.test(value)) return [value];
  const seen = new Set<string>();
  const tokens: string[] = [];
  for (const part of value.split(",")) {
    if (seen.has(part)) continue;
    seen.add(part);
    tokens.push(part);
  }
  return tokens;
}

function formatSnakeToken(token: string): string {
  const mapped = Object.hasOwn(TOKEN_LABELS, token) ? TOKEN_LABELS[token] : undefined;
  if (mapped) return mapped;
  if (!/^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/.test(token)) return token;
  const words = token.split("_").join(" ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/**
 * Formats a requirement metadata token for display. Source prose with capitalization, spaces or
 * punctuation (such as CMMC `L1` or FedRAMP `20x MUST: B,C,D; MAY: A`) stays verbatim; known
 * lowercase and snake_case tokens read in plain language.
 */
export function formatDetailValue(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const mapped = Object.hasOwn(TOKEN_LABELS, trimmed) ? TOKEN_LABELS[trimmed] : undefined;
  if (mapped) return mapped;
  if (SNAKE_CASE_CSV_LIST.test(trimmed)) {
    return trimmed.split(",").map((part) => formatSnakeToken(part)).join(", ");
  }
  return formatSnakeToken(trimmed);
}

export function requirementBaselines(requirement: Pick<Requirement, "details">): string[] {
  return cleanStringList(detailsRecord(requirement).baselines);
}

export function requirementLevel(requirement: Pick<Requirement, "details">): string | null {
  return cleanString(detailsRecord(requirement).level);
}

export function requirementCriticalityLevels(requirement: Pick<Requirement, "details">): string[] {
  return cleanCsvTokens(detailsRecord(requirement).criticalityLevel);
}

export function requirementMaturityLevels(requirement: Pick<Requirement, "details">): string[] {
  return cleanStringList(detailsRecord(requirement).maturityLevels);
}

export function requirementSpecificationType(requirement: Pick<Requirement, "details">): string | null {
  return cleanString(detailsRecord(requirement).specificationType);
}

export function requirementRiskClass(requirement: Pick<Requirement, "details">): string | null {
  return cleanString(detailsRecord(requirement).riskClass);
}

export function requirementRiskClassTokens(requirement: Pick<Requirement, "details">): string[] {
  return facetTokens(requirementRiskClass(requirement));
}

export function requirementRole(requirement: Pick<Requirement, "details">): string | null {
  return cleanString(detailsRecord(requirement).role);
}

export function requirementRoleTokens(requirement: Pick<Requirement, "details">): string[] {
  return facetTokens(requirementRole(requirement));
}

function cleanControlDate(value: unknown): string | null {
  return isControlDate(value) ? value : null;
}

export function requirementEntityScope(requirement: Pick<Requirement, "details">): string | null {
  return cleanString(detailsRecord(requirement).entityScope);
}

export function requirementAppliesFrom(requirement: Pick<Requirement, "details">): string | null {
  return cleanControlDate(detailsRecord(requirement).appliesFrom);
}

export function requirementAppliesFromAnnexI(requirement: Pick<Requirement, "details">): string | null {
  return cleanControlDate(detailsRecord(requirement).appliesFromAnnexI);
}

export function requirementAppliesFromRev5(requirement: Pick<Requirement, "details">): string | null {
  return cleanControlDate(detailsRecord(requirement).appliesFromRev5);
}

export function requirementEffectiveMandatoryFrom(requirement: Pick<Requirement, "details">): string | null {
  return cleanControlDate(detailsRecord(requirement).effectiveMandatoryFrom);
}

const EUR_LEX_ACT_TYPES: Record<string, string> = {
  get R() { return translate("regulation"); },
  get L() { return translate("directive"); },
  get D() { return translate("decision"); },
};

/**
 * Formats a Sector-3 EUR-Lex CELEX act code from 2015 onward (such as `32026R1744` or `32025R0327`)
 * into the plain citation used in pack attributions (`Regulation (EU) 2026/1744`). Non-CELEX values
 * from custom packs are returned verbatim.
 */
export function formatAmendedBy(raw: string): string {
  const trimmed = raw.trim();
  const match = /^3(\d{4})([RLD])(\d{4})$/.exec(trimmed);
  if (!match) return trimmed;
  const [, yearText, actCode, actNumberText] = match;
  if (!yearText || !actCode || !actNumberText) return trimmed;
  const year = Number(yearText);
  const actType = EUR_LEX_ACT_TYPES[actCode];
  const actNumber = Number(actNumberText);
  if (year < 2015 || !actType || actNumber <= 0) return trimmed;
  return translate("euInstrument", { value: actType, second: year, third: actNumber });
}

export function requirementAmendedBy(requirement: Pick<Requirement, "details">): string | null {
  return cleanString(detailsRecord(requirement).amendedBy);
}

export function requirementAmendedFrom(requirement: Pick<Requirement, "details">): string | null {
  return cleanControlDate(detailsRecord(requirement).amendedFrom);
}

function compareNatural(a: string, b: string): number {
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
}

function compareWithCanonicalOrder(order: readonly string[]): (a: string, b: string) => number {
  return (a, b) => {
    const ai = order.indexOf(a);
    const bi = order.indexOf(b);
    if (ai !== -1 && bi !== -1) return ai - bi;
    if (ai !== -1) return -1;
    if (bi !== -1) return 1;
    return compareNatural(formatDetailValue(a), formatDetailValue(b));
  };
}

function buildOptions(
  values: ReadonlySet<string>,
  compare: (a: string, b: string) => number,
  labelOf: (value: string) => string,
): RequirementFacetOption[] {
  return [...values].sort(compare).map((value) => ({ value, label: labelOf(value) }));
}

/**
 * Derives the metadata filter pickers to show for a pack from its non-section requirements.
 * Only facets that at least one mappable requirement carries are returned.
 */
export function deriveRequirementFacets(requirements: readonly Requirement[]): RequirementFacetControl[] {
  const baselines = new Set<string>();
  const levels = new Set<string>();
  const roles = new Set<string>();
  const riskClasses = new Set<string>();
  const specificationTypes = new Set<string>();
  const appliesFromDates = new Set<string>();

  for (const requirement of requirements) {
    if (requirement.state === "section") continue;
    for (const baseline of requirementBaselines(requirement)) baselines.add(baseline);
    const level = requirementLevel(requirement);
    if (level) levels.add(level);
    for (const role of requirementRoleTokens(requirement)) roles.add(role);
    for (const riskClass of requirementRiskClassTokens(requirement)) riskClasses.add(riskClass);
    const specificationType = requirementSpecificationType(requirement);
    if (specificationType) specificationTypes.add(specificationType);
    const appliesFrom = requirementAppliesFrom(requirement);
    if (appliesFrom) appliesFromDates.add(appliesFrom);
    const appliesFromRev5 = requirementAppliesFromRev5(requirement);
    if (appliesFromRev5) appliesFromDates.add(appliesFromRev5);
  }

  const controls: RequirementFacetControl[] = [];
  if (baselines.size > 0) {
    controls.push({
      key: "baseline",
      label: translate("baseline"),
      placeholder: translate("allBaselines"),
      options: buildOptions(baselines, compareWithCanonicalOrder(BASELINE_ORDER), formatDetailValue),
    });
  }
  if (levels.size > 0) {
    controls.push({
      key: "level",
      label: translate("level"),
      placeholder: translate("allLevels"),
      options: buildOptions(levels, compareNatural, formatDetailValue),
    });
  }
  if (roles.size > 0) {
    controls.push({
      key: "role",
      label: translate("role"),
      placeholder: translate("allRoles"),
      options: buildOptions(roles, (a, b) => compareNatural(formatDetailValue(a), formatDetailValue(b)), formatDetailValue),
    });
  }
  if (riskClasses.size > 0) {
    controls.push({
      key: "riskClass",
      label: translate("riskClass"),
      placeholder: translate("allRiskClasses"),
      options: buildOptions(riskClasses, (a, b) => compareNatural(formatDetailValue(a), formatDetailValue(b)), formatDetailValue),
    });
  }
  if (specificationTypes.size > 0) {
    controls.push({
      key: "specificationType",
      label: translate("specificationType"),
      placeholder: translate("allSpecificationTypes"),
      options: buildOptions(specificationTypes, compareWithCanonicalOrder(SPECIFICATION_TYPE_ORDER), formatDetailValue),
    });
  }
  if (appliesFromDates.size > 0) {
    controls.push({
      key: "appliesFrom",
      label: translate("appliesFrom"),
      placeholder: translate("anyEffectiveDate"),
      options: buildOptions(appliesFromDates, (a, b) => a.localeCompare(b), (value) => formatDate(value)),
    });
  }
  return controls;
}

/** Keeps only facet filter values that belong to the loaded pack's available options. */
export function resolveFacetFilters(
  raw: RequirementFacetFilters,
  facets: readonly RequirementFacetControl[],
): RequirementFacetFilters {
  const byKey = new Map(facets.map((facet) => [facet.key, facet]));
  const resolved: RequirementFacetFilters = {};
  for (const key of REQUIREMENT_FACETS) {
    const value = raw[key];
    if (!value) continue;
    const facet = byKey.get(key);
    if (facet?.options.some((option) => option.value === value)) {
      resolved[key] = value;
    }
  }
  return resolved;
}

/** True when `requirement` satisfies every active metadata facet filter. */
export function matchesFacetFilters(
  requirement: Pick<Requirement, "details">,
  filters: RequirementFacetFilters,
): boolean {
  if (filters.baseline && !requirementBaselines(requirement).includes(filters.baseline)) return false;
  if (filters.level && requirementLevel(requirement) !== filters.level) return false;
  if (filters.role && !requirementRoleTokens(requirement).includes(filters.role)) return false;
  if (filters.riskClass && !requirementRiskClassTokens(requirement).includes(filters.riskClass)) return false;
  if (filters.specificationType && requirementSpecificationType(requirement) !== filters.specificationType) return false;
  if (filters.appliesFrom && requirementAppliesFrom(requirement) !== filters.appliesFrom
    && requirementAppliesFromRev5(requirement) !== filters.appliesFrom) return false;
  return true;
}
