import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

export type GdprReadinessResponse = components["schemas"]["GdprReadinessResponse"];
export type GdprFramework = "eu-gdpr" | "uk-gdpr";

const GDPR_FRAMEWORKS: readonly GdprFramework[] = ["eu-gdpr", "uk-gdpr"];

export function isGdprFramework(value: unknown): value is GdprFramework {
  return typeof value === "string" && (GDPR_FRAMEWORKS as readonly string[]).includes(value);
}

function count(record: Record<string, unknown>, field: string): number {
  const value = record[field];
  if (!isNonNegativeSafeInteger(value)) throw new ControlScopeError(`Invalid ${field}`);
  return value;
}

function part(record: Record<string, unknown>, field: string): Record<string, unknown> {
  const value = record[field];
  if (!isRecord(value)) throw new ControlScopeError(`Invalid ${field}`);
  return value;
}

function counts<K extends string>(record: Record<string, unknown>, fields: readonly K[]): Record<K, number> {
  return Object.fromEntries(fields.map((field) => [field, count(record, field)])) as Record<K, number>;
}

function decodeReadiness(value: unknown): GdprReadinessResponse["readiness"] {
  if (value === null) return null;
  if (!isRecord(value) || !isTimestamp(value.asOf) || !isControlDate(value.judgedOn)) {
    throw new ControlScopeError("Invalid readiness");
  }
  const figure = part(value, "figure");
  const percent = figure.percent;
  if (percent !== null && !isNonNegativeSafeInteger(percent)) throw new ControlScopeError("Invalid percent");
  return {
    asOf: value.asOf,
    judgedOn: value.judgedOn,
    figure: { ...counts(figure, ["met", "applicable", "dueSoon", "notMet", "notApplicable"] as const), percent },
    evidenceNotDefinedCount: count(value, "evidenceNotDefinedCount"),
  };
}

/** Reads the GDPR overview of one GDPR pack: its readiness figure and the registers the regulation asks for. */
export async function readGdprReadiness(
  access: WorkspaceAccess,
  framework: GdprFramework,
  signal: AbortSignal,
): Promise<GdprReadinessResponse> {
  const path = `/api/gdpr/readiness?${new URLSearchParams({ framework })}`;
  const { payload, status } = await requestControlResponse(path, access, { signal, cache: "no-store" });
  if (status !== 200 || payload.framework !== framework || typeof payload.edition !== "string"
    || typeof payload.packActivated !== "boolean" || typeof payload.recordsOfProcessingKept !== "boolean") {
    throw new ControlScopeError("Invalid GDPR overview");
  }
  const retention = payload.requestRetentionDays;
  if (retention !== null && !isNonNegativeSafeInteger(retention)) throw new ControlScopeError("Invalid retention");
  const processing = part(payload, "processing");
  if (typeof processing.allActiveReviewedWithinInterval !== "boolean") throw new ControlScopeError("Invalid processing");
  return {
    access,
    framework,
    edition: payload.edition,
    packActivated: payload.packActivated,
    readiness: decodeReadiness(payload.readiness),
    processing: {
      ...counts(processing, [
        "totalActive", "controllerCount", "processorCount", "withoutLegalBasis", "withoutRetention", "overdueReview",
        "dueSoonReview", "neverReviewed", "dpiaRequiredPending", "dpiaCompleted",
      ] as const),
      allActiveReviewedWithinInterval: processing.allActiveReviewedWithinInterval,
    },
    recordsOfProcessingKept: payload.recordsOfProcessingKept,
    requests: counts(part(payload, "requests"), ["total", "open", "dueSoon", "overdue", "closedLate"] as const),
    requestRetentionDays: retention,
    breaches: counts(part(payload, "breaches"), [
      "totalIncidents", "openBreaches", "decisionPending", "pastDeadline", "dueSoon",
    ] as const),
    processors: counts(part(payload, "processors"), [
      "personalDataVendors", "withoutAgreement", "reviewOverdue", "subprocessorsInUse", "activitiesWithTransfers",
      "transfersWithoutSafeguard",
    ] as const),
  };
}
