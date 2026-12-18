import type { TFunction } from "i18next";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { inBatchScope } from "./PolicyBatchDecisionDialog";
import { policyKeys } from "./queries";
import { listPolicies, type Policy, type PolicyListFilters } from "./transport";

export type PolicySectionKey = "needs_decision" | "review_overdue" | "drafts" | "in_force" | "retired";

/** The library's groups in need order: the groups that ask for work come first and open, the rest start folded. */
export function policySections(t: TFunction<"policies-risks-checks">): readonly { key: PolicySectionKey; label: string; isOpen: boolean }[] {
  return [
    { key: "needs_decision", label: t("policies.needsADecision"), isOpen: true },
    { key: "review_overdue", label: t("policies.reviewOverdue"), isOpen: true },
    { key: "drafts", label: t("policies.drafts"), isOpen: true },
    { key: "in_force", label: t("policies.inForce"), isOpen: false },
    { key: "retired", label: t("policies.retired"), isOpen: false },
  ];
}

/**
 * The one group a policy sits in, the first that matches from the top. The row keeps its own exact state; the group
 * is the coarse rank. A revision in review, or approved and not yet put in force, waits on a decision; a policy with
 * nothing in force is never counted as in force.
 */
export function policySection(policy: Policy): PolicySectionKey {
  if (policy.currentState === "retired" || policy.retiredAt !== null) return "retired";
  if (policy.currentState === "in_review" || inBatchScope("publish", policy)) return "needs_decision";
  if (policy.reviewDue) return "review_overdue";
  if (policy.currentState === "draft" || policy.currentState === "changes_requested") return "drafts";
  if (policy.inForceRevision !== null) return "in_force";
  return "needs_decision";
}

/** Whether the in-force PDF holds the policy: it has a revision in force and is not retired. */
export function hasRevisionInForce(policy: Policy): boolean {
  return policy.retiredAt === null && policy.inForceRevision !== null;
}

/**
 * The library's pages after the first, read one after another from the same list with the same filters, so the whole
 * library can be grouped by state: the API filters the list and pages it by id, but does not group or count it. Reads
 * only while the first page names the page after it.
 */
export function useRemainingPolicyPages(
  access: WorkspaceAccess,
  filters: PolicyListFilters | null,
  after: string | null,
) {
  const q = filters?.q?.trim() ?? "";
  return useQuery({
    queryKey: policyKeys.remaining(access, q, filters ?? undefined, after),
    enabled: filters !== null && after !== null,
    placeholderData: keepPreviousData,
    queryFn: async ({ signal }) => {
      const policies: Policy[] = [];
      let before = after;
      while (before !== null) {
        const page = await listPolicies(access, before, withRequestTimeout(signal), { ...(filters ?? {}), q });
        policies.push(...page.items);
        before = page.nextBefore;
      }
      return policies;
    },
  });
}

/** The first page, then every policy of the later pages it does not hold, in the library's order. */
export function wholeLibrary(firstPage: readonly Policy[], laterPages: readonly Policy[]): Policy[] {
  const seen = new Set(firstPage.map((policy) => policy.id));
  const whole = [...firstPage];
  for (const policy of laterPages) {
    if (seen.has(policy.id)) continue;
    seen.add(policy.id);
    whole.push(policy);
  }
  return whole;
}
