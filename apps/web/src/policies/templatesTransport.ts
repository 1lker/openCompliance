import type { WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";

export type PolicyTemplate = components["schemas"]["PolicyTemplate"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isTexts(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isText);
}

function isMapping(value: unknown) {
  return isRecord(value) && isText(value.framework) && isText(value.edition) && isTexts(value.requirements);
}

function isTemplate(value: unknown): value is PolicyTemplate {
  return isRecord(value) && isText(value.id) && isText(value.title) && isText(value.purpose) && isText(value.content)
    && isTexts(value.starterControls) && isTexts(value.placeholders)
    && (value.shippedPrimaryStarterControl === null || isText(value.shippedPrimaryStarterControl))
    && Array.isArray(value.frameworkMappings) && value.frameworkMappings.every(isMapping);
}

/** The starter policy templates this release ships, in the order the server lists them. */
export async function listPolicyTemplates(access: WorkspaceAccess, signal: AbortSignal): Promise<PolicyTemplate[]> {
  const { payload, status } = await requestControlResponse("/api/program/policies/templates", access, { signal });
  const { templates } = payload;
  if (status !== 200 || !Array.isArray(templates) || !templates.every(isTemplate)) throw new ControlScopeError();
  return templates;
}

/**
 * The placeholders the server lists when it refuses to submit or approve a draft that still has them, in the order
 * they appear in the text. Undefined for any other failure.
 */
export function refusedPlaceholders(failure: unknown): string[] | undefined {
  if (!(failure instanceof ControlApiError) || failure.status !== 422 || failure.code !== "policy_has_placeholders") return undefined;
  const list = isRecord(failure.payload) ? failure.payload.placeholders : undefined;
  return isTexts(list) && list.length > 0 ? list : undefined;
}
