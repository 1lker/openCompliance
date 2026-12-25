import { connectorText } from "../connectors/connectorText";
import type { CoverageReason, TestCatalogEntry } from "../test-catalog/transport";
import { entraTestRows } from "./EntraResultRegion";
import type { EntraConnection, EntraEvidence, EntraResult } from "./transport";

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

/** The reasons that say a test's reads did not all come back, not that a setting or a fact is missing. */
const READ_GAPS: ReadonlySet<CoverageReason> = new Set<CoverageReason>([
  "missing_permission", "out_of_licence", "pagination_gap", "rate_limit", "source_unavailable", "credential_refused",
]);

/** A permission some read of the latest run may not have worked with. `state` is there when it is sure to be this one. */
export type UnreadPermission = { permission: string; state?: NotObservedRead["state"] };

/**
 * The permissions a connected page must keep in view: those of every test with a read that did not work. A result names
 * its tests' gaps and not the permission, so a test that reads with several keeps them all. `canFold` is false when too
 * little is known to fold the others: the tests did not load, or the latest run read nothing or recorded no result.
 */
export function unreadPermissions(connection: EntraConnection, catalog: readonly TestCatalogEntry[] | undefined): { unread: UnreadPermission[]; canFold: boolean } {
  const { lastRun, result } = connection;
  const readNothing = lastRun && !lastRun.running && lastRun.coverage !== "complete" && lastRun.coverage !== "partial";
  let canFold = catalog !== undefined && !readNothing && result?.coverage !== "unknown";
  const unread = new Map<string, UnreadPermission>();
  for (const { ruleId, coverageReasons = [] } of entraTestRows(connection, catalog)) {
    const gaps = coverageReasons.filter((reason) => READ_GAPS.has(reason));
    if (gaps.length === 0) continue;
    const permissions = catalog?.find((entry) => entry.ruleId === ruleId)?.permissions ?? [];
    if (permissions.length === 0) canFold = false;
    const state = permissions.length > 1 ? undefined
      : gaps.includes("missing_permission") ? "refused"
      : gaps.some((gap) => gap === "pagination_gap" || gap === "rate_limit" || gap === "source_unavailable") ? "unread"
      : undefined;
    for (const permission of permissions) {
      if (state || !unread.has(permission)) unread.set(permission, { permission, state });
    }
  }
  for (const { permission, state } of notObservedReads(result)) unread.set(permission, { permission, state });
  return { unread: [...unread.values()], canFold };
}
