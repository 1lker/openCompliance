import { translate } from "../i18n/auditEngagements";
import { createContext, useContext } from "react";
import type { components } from "../generated/schema";
import { neverInScopeRetiredOn, scopeDatesText } from "../program-scope/ScopeStatus";

export type AssuranceType = components["schemas"]["AssuranceType"];
export type FrameworkPackKey = components["schemas"]["FrameworkPackKey"];
export type PolicyApprovalRecord = components["schemas"]["PolicyApprovalRecord"];
export type PolicyVersionSelection = components["schemas"]["PolicyVersionSelection"];
export type PolicyRosterSelection = components["schemas"]["PolicyRosterSelection"];
export type PolicyRosterCounts = components["schemas"]["PolicyRosterCounts"];
export type PolicyRosterRow = components["schemas"]["PolicyRosterRow"];
export type PolicyRecipientState = components["schemas"]["PolicyRecipientState"];
export type PolicyTimelineResponse = components["schemas"]["PolicyTimelineResponse"];
export type PolicyTimelineVersion = components["schemas"]["PolicyTimelineVersion"];
export type PolicyRosterResponse = components["schemas"]["PolicyRosterResponse"];
export type SelectedPolicyDetail = components["schemas"]["SelectedPolicyDetail"];
export type SelectedPolicyRosterSummary = components["schemas"]["SelectedPolicyRosterSummary"];
export type SelectedPolicyRosterDetail = components["schemas"]["SelectedPolicyRosterDetail"];

type SchemaSelectedPolicy = components["schemas"]["SelectedPolicy"];
/**
 * A policy version pinned to an engagement. New server responses always include `revisionDigest`,
 * `supersededOn`, `approval` and `frozen`; keeping them optional here preserves compatibility with
 * older responses that send only identity and effective date.
 */
export type SelectedPolicy =
  Omit<SchemaSelectedPolicy, "approval" | "frozen" | "revisionDigest" | "supersededOn">
  & Partial<Pick<SchemaSelectedPolicy, "approval" | "frozen" | "revisionDigest" | "supersededOn">>;
/** A scope entry the engagement names, with the days the scope register holds it in scope. */
export type EngagementScopeEntry = components["schemas"]["ScopeEntryRef"];
export type AssuranceChange = components["schemas"]["AssuranceChange"];
export type AssuranceValues = components["schemas"]["AssuranceValues"];

/** Types an operator chooses for a new engagement, in the order the form lists them. */
export function assuranceTypes(): readonly { value: Exclude<AssuranceType, "unspecified">; label: string; description: string }[] {
  return [
    { value: "soc2_type1", label: translate("soc2Type1"), description: translate("designOfControlsAtADate") },
    { value: "soc2_type2", label: translate("soc2Type2"), description: translate("operationOfControlsOverAPeriod") },
    { value: "iso27001_stage1", label: translate("isoIEC27001Stage1"), description: translate("documentationReviewAtADate") },
    { value: "iso27001_stage2", label: translate("isoIEC27001Stage2"), description: translate("implementationOverAPeriod") },
    { value: "iso27001_surveillance", label: translate("isoIEC27001Surveillance"), description: translate("continuedOperationOverAPeriod") },
    { value: "gdpr_review", label: translate("gdprReview"), description: translate("processingRecordsAndSafeguardsOverAPeriod") },
  ];
}

const POINT_IN_TIME: ReadonlySet<AssuranceType> = new Set(["soc2_type1", "iso27001_stage1"]);

/** Point-in-time types are judged at an as-of date; the others over an operating period. */
export function isPointInTime(type: AssuranceType | undefined): boolean {
  return type !== undefined && POINT_IN_TIME.has(type);
}

/** The missing value an engagement created without an audit type reads: a state, never a type of its own. */
export function noAuditType() {
  return translate("noAuditType");
}

export function isAuditTypeStated(type: AssuranceType | undefined): type is Exclude<AssuranceType, "unspecified"> {
  return type !== undefined && type !== "unspecified";
}

export function assuranceLabel(type: AssuranceType | undefined): string {
  return assuranceTypes().find((entry) => entry.value === type)?.label ?? noAuditType();
}

/** The UTC day after an ISO date, the first excluded day of a one-day period. */
export function dayAfter(date: string): string {
  const next = new Date(`${date}T00:00:00Z`);
  next.setUTCDate(next.getUTCDate() + 1);
  return next.toISOString().slice(0, 10);
}

export { dayBefore } from "./helpers";

/**
 * The as-of date of the point-in-time engagement being created. Period answers then judge
 * evidence up to and including that date instead of a period.
 */
export const AsOfDateContext = createContext<string | undefined>(undefined);

export function useAsOfDate(): string | undefined {
  return useContext(AsOfDateContext);
}

/** Every stretch of days the scope register holds an entry in scope, as text. */
export function inScopeText(entry: Pick<EngagementScopeEntry, "inScope">): string | undefined {
  const stretches = (entry.inScope ?? []).filter((dates) => !neverInScopeRetiredOn(dates.inScopeFrom, dates.retiredOn));
  return stretches.length > 0
    ? stretches.map((dates) => scopeDatesText(dates.inScopeFrom, dates.retiredOn)).join(", ")
    : undefined;
}
