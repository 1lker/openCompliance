import { connectorText } from "../connectors/connectorText";
import type { EntraEvidence, EntraResult } from "./transport";

/** The reads a tenant can refuse, each with the permission that unlocks it. */
const GATED_FACTS = [
  { read: "eligibleAssignments", get fact() { return connectorText("providers.entra.eligibleRoleAssignments"); }, permission: "RoleEligibilitySchedule.Read.Directory" },
  { read: "eligibleGroupMembers", get fact() { return connectorText("providers.entra.eligibleGroupMembers"); }, permission: "PrivilegedEligibilitySchedule.Read.AzureADGroup" },
  { read: "registrationDetails", get fact() { return connectorText("providers.entra.registrationDetails"); }, permission: "AuditLog.Read.All" },
  { read: "conditionalAccess", get fact() { return connectorText("providers.entra.conditionalAccessPolicies"); }, permission: "Policy.Read.All" },
] as const satisfies readonly { read: keyof EntraEvidence; fact: string; permission: string }[];

export interface NotObservedRead {
  fact: string;
  permission: string;
  /** `refused`: Microsoft answered 403. `unread`: Microsoft Graph did not answer in full. */
  state: "refused" | "unread";
}

/**
 * The reads of a result that Microsoft refused or could not return in full. A run that read nothing at
 * all (`unknown` coverage) names none of them: that one fact is the whole notice.
 */
export function notObservedReads(result: EntraResult | null): NotObservedRead[] {
  if (!result?.evidence || result.coverage === "unknown") return [];
  const { evidence } = result;
  return GATED_FACTS.flatMap(({ read, fact, permission }) => {
    const state = evidence[read];
    // A run made before Open Compliance read this fact has no state for it.
    return state === null || state === "read" ? [] : [{ fact, permission, state }];
  });
}
