import type { EntraEvidence, EntraResult } from "./transport";

/** The three reads a tenant can refuse, each with the permission that unlocks it. */
const GATED_FACTS = [
  { read: "eligibleAssignments", fact: "Eligible role assignments", permission: "RoleEligibilitySchedule.Read.Directory" },
  { read: "registrationDetails", fact: "Registration details", permission: "AuditLog.Read.All" },
  { read: "conditionalAccess", fact: "Conditional Access policies", permission: "Policy.Read.All" },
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
    return state === "read" ? [] : [{ fact, permission, state }];
  });
}
