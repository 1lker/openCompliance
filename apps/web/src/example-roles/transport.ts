import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { views } from "../workspace-nav";

export type ExampleRoster = components["schemas"]["ExampleRoster"];
export type ExampleRosterMember = components["schemas"]["RosterMember"];

const requestTimeoutMs = 5_000;

/** Where each role starts after a switch: the view that holds its assigned work. */
export const exampleStartHrefs: Record<WorkspaceAccess["role"], string> = {
  operator: views.overview.href,
  reviewer: views.engagements.href,
  tester: views.findings.href,
  participant: views["assigned-policies"].href,
};

function decodeRoster(value: unknown): ExampleRoster {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Invalid example roster");
  }
  const { workspaceId, members } = value as Record<string, unknown>;
  if (typeof workspaceId !== "string" || !Array.isArray(members) || members.length === 0) {
    throw new Error("Invalid example roster");
  }
  return {
    workspaceId,
    members: members.map((member: unknown) => {
      const { memberId, role } = decodeWorkspaceAccess({ workspaceId, ...(member as object) });
      return { memberId, role };
    }),
  };
}

/** Returns the example roster, or null when this deployment has no role switch. */
export async function loadExampleRoster(signal: AbortSignal): Promise<ExampleRoster | null> {
  const response = await fetch("/api/example/roster", {
    cache: "no-store",
    signal: AbortSignal.any([signal, AbortSignal.timeout(requestTimeoutMs)]),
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
    signal: AbortSignal.timeout(requestTimeoutMs),
  });
  if (!response.ok) throw new ApiError(response.status);
}
