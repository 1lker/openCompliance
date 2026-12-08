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
export const ASSURANCE_TYPES: readonly { value: Exclude<AssuranceType, "unspecified">; label: string; description: string }[] = [
  { value: "soc2_type1", label: "SOC 2 Type 1", description: "Design of controls at a date" },
  { value: "soc2_type2", label: "SOC 2 Type 2", description: "Operation of controls over a period" },
  { value: "iso27001_stage1", label: "ISO/IEC 27001 stage 1", description: "Documentation review at a date" },
  { value: "iso27001_stage2", label: "ISO/IEC 27001 stage 2", description: "Implementation over a period" },
  { value: "iso27001_surveillance", label: "ISO/IEC 27001 surveillance", description: "Continued operation over a period" },
  { value: "gdpr_review", label: "GDPR review", description: "Processing records and safeguards over a period" },
];

const POINT_IN_TIME: ReadonlySet<AssuranceType> = new Set(["soc2_type1", "iso27001_stage1"]);

/** Longest auditor firm name the server accepts, the same bound as an engagement title. */
export const MAX_FIRM_CHARS = 160;

/** Point-in-time types are judged at an as-of date; the others over an operating period. */
export function isPointInTime(type: AssuranceType | undefined): boolean {
  return type !== undefined && POINT_IN_TIME.has(type);
}

/** The missing value an engagement created without an audit type reads: a state, never a type of its own. */
export const NO_AUDIT_TYPE = "No audit type";

export function isAuditTypeStated(type: AssuranceType | undefined): type is Exclude<AssuranceType, "unspecified"> {
  return type !== undefined && type !== "unspecified";
}

export function assuranceLabel(type: AssuranceType | undefined): string {
  return ASSURANCE_TYPES.find((entry) => entry.value === type)?.label ?? NO_AUDIT_TYPE;
}

/** The UTC day after an ISO date, the first excluded day of a one-day period. */
export function dayAfter(date: string): string {
  const next = new Date(`${date}T00:00:00Z`);
  next.setUTCDate(next.getUTCDate() + 1);
  return next.toISOString().slice(0, 10);
}

/** The UTC day before an ISO date, converting an exclusive period end to an inclusive calendar day. */
export function dayBefore(date: string): string {
  const prev = new Date(`${date}T00:00:00Z`);
  prev.setUTCDate(prev.getUTCDate() - 1);
  return prev.toISOString().slice(0, 10);
}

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
