import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

export type GdprReadinessResponse = components["schemas"]["GdprReadinessResponse"];
export type GdprProfile = components["schemas"]["GdprProfile"];
export type GdprWorkspaceRole = components["schemas"]["GdprWorkspaceRole"];

export const GDPR_ROLE_LABELS: Record<GdprWorkspaceRole, string> = {
  controller: "Controller",
  processor: "Processor",
  controller_and_processor: "Controller and processor",
};

const GDPR_ROLES = Object.keys(GDPR_ROLE_LABELS) as GdprWorkspaceRole[];

/** What the GDPR role form sends: the role, and blank texts as `null`. */
export type GdprProfileInput = Pick<GdprProfile, "role" | "dpoContact" | "representativeContact" | "leadSupervisoryAuthority">;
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

function optionalText(value: unknown, field: string): string | null {
  if (value !== null && typeof value !== "string") throw new ControlScopeError(`Invalid ${field}`);
  return value;
}

function decodeReviews(value: unknown): GdprReadinessResponse["reviews"] {
  if (!isRecord(value)) throw new ControlScopeError("Invalid reviews");
  const latest = value.latestOpen;
  if (latest !== null && !(isRecord(latest) && typeof latest.id === "string" && typeof latest.title === "string")) {
    throw new ControlScopeError("Invalid latest review");
  }
  return {
    ...counts(value, ["open", "closed"] as const),
    latestOpen: latest === null ? null : { id: latest.id as string, title: latest.title as string },
  };
}

function decodeProfile(value: unknown): GdprProfile | null {
  if (value === null) return null;
  if (!isRecord(value) || !GDPR_ROLES.includes(value.role as GdprWorkspaceRole) || !isTimestamp(value.updatedAt)) {
    throw new ControlScopeError("Invalid GDPR role");
  }
  const updatedBy = isRecord(value.updatedBy) && typeof value.updatedBy.id === "string"
    ? personOf(value.updatedBy, value.updatedBy.id)
    : undefined;
  if (!updatedBy) throw new ControlScopeError("Invalid GDPR role author");
  return {
    role: value.role as GdprWorkspaceRole,
    dpoContact: optionalText(value.dpoContact, "dpoContact"),
    representativeContact: optionalText(value.representativeContact, "representativeContact"),
    leadSupervisoryAuthority: optionalText(value.leadSupervisoryAuthority, "leadSupervisoryAuthority"),
    updatedBy,
    updatedAt: value.updatedAt,
  };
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
    || typeof payload.packActivated !== "boolean" || typeof payload.recordsOfProcessingKept !== "boolean"
    || typeof payload.controllerObligationsApply !== "boolean") {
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
    profile: decodeProfile(payload.profile),
    controllerObligationsApply: payload.controllerObligationsApply,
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
    reviews: decodeReviews(payload.reviews),
  };
}

/** Records the workspace's GDPR role and returns it as saved. */
export async function updateGdprProfile(
  access: WorkspaceAccess,
  input: GdprProfileInput,
  signal?: AbortSignal,
): Promise<GdprProfile> {
  const { payload, status } = await requestControlResponse("/api/gdpr/profile", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
  });
  const profile = status === 200 ? decodeProfile(payload.profile) : null;
  if (!profile) throw new ControlScopeError("Invalid GDPR role");
  return profile;
}
