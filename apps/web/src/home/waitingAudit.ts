import type { WorkspaceAccess } from "../api";
import { listRequests } from "../audit-engagements/requestsTransport";
import { listAuditEngagements } from "../audit-engagements/transport";
import { sameMemberScope } from "../shared/access";

type WaitingAudit = { id: string; title: string; waiting: number; overdue: number };

/** Requests live on the engagement, separately from the auditor follow-ups in My work.
 * Preview one open list, preferring overdue requests. Read serially under one deadline
 * and stop once an overdue list is found rather than loading every audit in parallel. */
export async function waitingAudit(access: WorkspaceAccess, signal: AbortSignal) {
  let first: WaitingAudit | undefined;
  let after: string | undefined;
  do {
    const page = await listAuditEngagements(after, signal, { list: "open" });
    if (!sameMemberScope(access, page.access)) throw new Error("Unexpected engagement scope");
    for (const engagement of page.engagements) {
      if (engagement.workspaceId !== access.workspaceId) throw new Error("Unexpected engagement workspace");
      if (engagement.state === "draft" || engagement.completedAt || engagement.revokedAt) continue;
      const list = await listRequests(engagement.id, signal);
      if (!sameMemberScope(access, list.access)) throw new Error("Unexpected request scope");
      // Match the Requests section's default Open filter, excluding answers with the auditor.
      const open = list.requests.filter(({ state }) => state === "open" || state === "returned" || state === "in_review");
      if (!open.length) continue;
      const overdue = open.filter((r) => r.dueState === "overdue" || r.internalDueState === "overdue").length;
      const audit = { id: engagement.id, title: engagement.title, waiting: open.length, overdue };
      if (overdue) return audit;
      first ??= audit;
    }
    after = page.nextAfter ?? undefined;
  } while (after);
  return first ?? null;
}
