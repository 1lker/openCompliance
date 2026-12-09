import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isRecord,
  isTimestamp,
} from "../shared/decoders";

export type HrPerson = components["schemas"]["HrPerson"];
export type HrRoster = components["schemas"]["HrRoster"];
export type HrHealthState = components["schemas"]["ConnectorHealth"];
export type HrOutcome = "passed" | "failed" | "insufficient_evidence";
export type HrCoverage = components["schemas"]["ConnectorCoverage"];
export type HrMissingField = "status" | "start_date" | "work_email";

export type HrScope = {
  scope: string;
  purpose: string;
  granted: boolean | null;
};

export type HrSchedule = {
  enabled: boolean;
  intervalHours: number;
};

export type HrPersonResult = {
  id: string;
  status: HrPerson["status"];
  sourceStatus: string;
  startDate: string | null;
  endDate: string | null;
  workEmail: string | null;
  missingFields: HrMissingField[];
};

export type HrAssessment = {
  outcome: HrOutcome;
  coverage: HrCoverage;
  coverageReasons: components["schemas"]["ConnectorCoverageReason"][];
  rosterComplete: boolean;
  totalPeople: number;
  active: number;
  leavers: number;
  notStarted: number;
  other: number;
  peopleWithMissingFields: number;
  leaversWithoutEndDate: number;
  people: HrPersonResult[];
};

export type HrJoinersAndLeavers = {
  joiners: HrPerson[];
  leavers: HrPerson[];
};

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const personStatuses = new Set(["active", "not_started", "leaver", "other"]);
const missingFields = new Set(["status", "start_date", "work_email"]);

export function isHrHealthState(value: unknown): value is HrHealthState {
  return typeof value === "string" && healthStates.has(value);
}

export function isNullableDay(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

export function isHrOutcome(value: unknown): value is HrOutcome {
  return typeof value === "string" && outcomes.has(value);
}

export function isHrScope(value: unknown): value is HrScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

export function isHrSchedule(value: unknown): value is HrSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

export function isHrPerson(value: unknown): value is HrPerson {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.status === "string" && personStatuses.has(value.status)
    && typeof value.sourceStatus === "string"
    && isNullableDay(value.startDate)
    && isNullableDay(value.endDate)
    && isNullableString(value.workEmail)
    && isNullableString(value.managerId)
    && isNullableString(value.department)
    && isNullableString(value.title);
}

export function isHrPersonResult(value: unknown): value is HrPersonResult {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.status === "string" && personStatuses.has(value.status)
    && typeof value.sourceStatus === "string"
    && isNullableDay(value.startDate)
    && isNullableDay(value.endDate)
    && isNullableString(value.workEmail)
    && Array.isArray(value.missingFields)
    && value.missingFields.every((field) => typeof field === "string" && missingFields.has(field));
}

export function isHrAssessment(value: unknown): value is HrAssessment {
  return isRecord(value)
    && isHrOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && typeof value.rosterComplete === "boolean"
    && isNonNegativeSafeInteger(value.totalPeople)
    && isNonNegativeSafeInteger(value.active)
    && isNonNegativeSafeInteger(value.leavers)
    && isNonNegativeSafeInteger(value.notStarted)
    && isNonNegativeSafeInteger(value.other)
    && isNonNegativeSafeInteger(value.peopleWithMissingFields)
    && isNonNegativeSafeInteger(value.leaversWithoutEndDate)
    && Array.isArray(value.people) && value.people.every(isHrPersonResult);
}

export function isHrRoster(value: unknown): value is HrRoster | null {
  return value === null || (
    isRecord(value)
    && isTimestamp(value.asOf)
    && typeof value.complete === "boolean"
    && Array.isArray(value.people) && value.people.every(isHrPerson)
  );
}

export function decodeHrJoinersAndLeavers<T extends HrJoinersAndLeavers>(
  payload: unknown,
  providerName: string,
): T {
  if (
    !isRecord(payload)
    || !Array.isArray(payload.joiners) || !payload.joiners.every(isHrPerson)
    || !Array.isArray(payload.leavers) || !payload.leavers.every(isHrPerson)
  ) {
    throw new Error(`Invalid ${providerName} joiners and leavers`);
  }
  return payload as unknown as T;
}

export function postHrAction(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}
