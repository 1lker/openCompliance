import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type ExampleRoster = components["schemas"]["ExampleRoster"];
export type ExampleRosterMember = components["schemas"]["RosterMember"];

/** What each role does in the example workspace, one short line for the role chooser. */
export const exampleRoleSummaries: Record<WorkspaceAccess["role"], string> = {
  operator: "Manages the compliance program, its approvals and the workspace's members and settings.",
  reviewer: "Examines the evidence in an audit engagement and follows up.",
  tester: "Records what an external test found.",
  participant: "Reads an assigned policy and acknowledges it.",
};

function decodeRoster(value: unknown): ExampleRoster {
  if (!isRecord(value)) {
    throw new Error("Invalid example roster");
  }
  const { workspaceId, members, readOnly } = value;
  if (typeof workspaceId !== "string" || !Array.isArray(members) || members.length === 0) {
    throw new Error("Invalid example roster");
  }
  return {
    workspaceId,
    readOnly: readOnly === true,
    members: members.map((member: unknown) => {
      const { memberId, role } = decodeWorkspaceAccess({ workspaceId, ...(member as object) });
      const { displayName } = member as Record<string, unknown>;
      if (typeof displayName !== "string" || displayName.length === 0) throw new Error("Invalid example roster");
      return { memberId, displayName, role };
    }),
  };
}

/** Returns the example roster, or null when this deployment has no role switch. */
export async function loadExampleRoster(signal: AbortSignal): Promise<ExampleRoster | null> {
  const response = await fetch("/api/example/roster", {
    cache: "no-store",
    signal: withRequestTimeout(signal, SESSION_TIMEOUT_MS),
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new ApiError(response.status);
  return decodeRoster(await response.json());
}

export async function switchExampleRole(memberId: string): Promise<void> {
  const response = await fetch("/api/example/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ memberId }),
    signal: withRequestTimeout(undefined, SESSION_TIMEOUT_MS),
  });
  if (!response.ok) throw new ApiError(response.status);
}
