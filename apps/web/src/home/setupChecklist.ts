import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type SetupChecklist = components["schemas"]["SetupChecklist"];
export type SetupStage = components["schemas"]["SetupChecklistStage"];
export type SetupStep = components["schemas"]["SetupChecklistStep"];
export type SetupCount = components["schemas"]["SetupChecklistCount"];
export type StageKey = SetupStage["key"];
export type StepKey = SetupStep["key"];

const checklistPath = "/api/workspace/setup-checklist";

export const STAGE_KEYS: readonly string[] = [
  "frameworks_and_scope", "controls_and_owners", "policies", "evidence", "people", "systems", "vendors", "risks", "audit",
] satisfies readonly StageKey[];

const STEP_KEYS: readonly string[] = [
  "frameworks_active", "scope_recorded", "applicability_recorded", "requirements_mapped", "responsibilities_assigned", "owners_assigned",
  "policies_in_force", "evidence_collected", "policies_acknowledged", "training_completed", "connectors_working",
  "reviews_scheduled", "vendors_tiered", "risks_assessed", "risks_approved", "auditor_invited", "auditor_request_list_ready",
] satisfies readonly StepKey[];

function isCount(value: unknown): value is SetupCount {
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.done) || !isNonNegativeSafeInteger(value.total) || value.done > value.total) return false;
  const framework = value.framework;
  return framework === undefined || framework === null || (isRecord(framework) && (framework.origin === "shipped" || framework.origin === "custom")
    && typeof framework.framework === "string" && typeof framework.edition === "string" && typeof framework.name === "string");
}

function isStep(value: unknown): value is SetupStep {
  return isRecord(value) && typeof value.key === "string" && STEP_KEYS.includes(value.key)
    && (value.state === "done" || value.state === "to_do" || value.state === "not_available")
    && Array.isArray(value.counts) && value.counts.every(isCount);
}

function isStage(value: unknown): value is SetupStage {
  return isRecord(value) && typeof value.key === "string" && STAGE_KEYS.includes(value.key) && Array.isArray(value.steps) && value.steps.every(isStep);
}

/** The setup checklist, each step counted by the server from the workspace's records. */
export async function readSetupChecklist(access: WorkspaceAccess, signal: AbortSignal): Promise<SetupChecklist> {
  const { payload, status } = await requestControlResponse(checklistPath, access, { signal });
  if (status !== 200 || typeof payload.asOf !== "string" || typeof payload.complete !== "boolean"
    || !Array.isArray(payload.connectors) || !payload.connectors.every((entry) =>
      isRecord(entry) && typeof entry.provider === "string" && Object.hasOwn(providerDisplay, entry.provider)
      && typeof entry.state === "string" && ["never_run", "healthy", "degraded", "failing"].includes(entry.state))
    || !Array.isArray(payload.stages) || !payload.stages.every(isStage)) {
    throw new ControlScopeError();
  }
  return payload as unknown as SetupChecklist;
}

/** This device remembers, per member, whether the checklist was complete when Home last read it. */
function completeKey(access: WorkspaceAccess) {
  return `open-compliance.setup-checklist-complete:${sessionScopeKey(access).join("|")}`;
}

/** Whether the checklist was complete when this member's Home last read it on this device. */
export function rememberedComplete(access: WorkspaceAccess): boolean {
  try {
    return window.localStorage.getItem(completeKey(access)) === "true";
  } catch {
    return false;
  }
}

export function rememberComplete(access: WorkspaceAccess, complete: boolean) {
  try {
    window.localStorage.setItem(completeKey(access), String(complete));
  } catch {
    // Without storage, Home shows the loading checklist until the read answers.
  }
}

export const setupChecklistKeys = {
  read: (access: WorkspaceAccess) => ["setup-checklist", ...sessionScopeKey(access)] as const,
};

export function setupChecklistQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: setupChecklistKeys.read(access),
    queryFn: ({ signal }) => readSetupChecklist(access, withRequestTimeout(signal)),
  });
}
