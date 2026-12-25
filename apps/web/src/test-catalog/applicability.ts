import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";
import { isListConfirmation } from "../people-register/sourceTransport";
import { isPersonOf } from "../people/personRecord";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import type { CoverageReason } from "./transport";

type Schemas = components["schemas"];
export type Applicability = Schemas["TestApplicability"];
export type CheckBasis = Schemas["CheckBasis"];
export type LeftOutResource = Schemas["LeftOutResource"];

/** Gaps no setting or permission closes, so a member can decide that the test does not apply. The API refuses it for any other. */
const UNANSWERABLE_GAPS: ReadonlySet<CoverageReason> = new Set(["out_of_licence", "not_in_use", "not_stated"]);

export function hasUnanswerableGap(reasons: readonly CoverageReason[]): boolean {
  return reasons.some((reason) => UNANSWERABLE_GAPS.has(reason));
}

function decodeApplicability(value: unknown): Applicability {
  if (!isRecord(value) || typeof value.notApplicable !== "boolean" || !Array.isArray(value.decisions)
    || !value.decisions.every((item) => isRecord(item) && isNonNegativeSafeInteger(item.id) && typeof item.applies === "boolean"
      && (item.reason === null || isNonBlankString(item.reason)) && isTimestamp(item.decidedAt)
      && (item.answeredAt === null || isTimestamp(item.answeredAt))
      && isRecord(item.decidedBy) && typeof item.decidedBy.id === "string" && isPersonOf(item.decidedBy, item.decidedBy.id))) {
    throw new Error("Invalid applicability");
  }
  return value as Applicability;
}

/** Decides, with a reason, that a test does not apply, or takes that back. */
export async function decideApplicability(access: WorkspaceAccess, ruleId: string, reason: string | null): Promise<Applicability> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(`/api/test-catalog/${encodeURIComponent(ruleId)}/applicability`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ applies: reason === null, reason }),
    cache: "no-store",
    signal: withRequestTimeout(undefined),
  });
  if (!response.ok) throw await readApiError(response);
  return decodeApplicability(await response.json());
}

export const checkBasisKey = (access: WorkspaceAccess, checkId: string) => ["check-basis", ...sessionScopeKey(access), checkId] as const;

export function isLeftOutResource(value: unknown): value is LeftOutResource {
  return isRecord(value) && isNonBlankString(value.assetId) && isNonBlankString(value.name) && typeof value.service === "string"
    && typeof value.region === "string" && (value.reason === undefined || isNonBlankString(value.reason)) && isTimestamp(value.decidedAt)
    && isRecord(value.decidedBy) && typeof value.decidedBy.id === "string" && isPersonOf(value.decidedBy, value.decidedBy.id);
}

/** What members decided that a check's result stands on. */
export function decodeCheckBasis(value: unknown): CheckBasis {
  if (!isRecord(value) || !(value.ruleId === null || isNonBlankString(value.ruleId))
    || !(value.peopleList === null || (isRecord(value.peopleList) && isListConfirmation(value.peopleList.confirmation)
      && Array.isArray(value.peopleList.others) && value.peopleList.others.every(isListConfirmation)))
    || !Array.isArray(value.leftOut) || !value.leftOut.every(isLeftOutResource)) {
    throw new Error("Invalid check basis");
  }
  if (value.applicability !== null) decodeApplicability(value.applicability);
  return value as CheckBasis;
}

export async function readCheckBasis(checkId: string, signal: AbortSignal): Promise<CheckBasis> {
  const response = await fetch(`/api/checks/${encodeURIComponent(checkId)}/basis`, { cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await readApiError(response);
  return decodeCheckBasis(await response.json());
}
