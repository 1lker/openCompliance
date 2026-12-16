import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { SignInMethod } from "../members/transport";
import { withRequestTimeout } from "../shared/timeouts";
import { listAuditReviewers, type WorkspaceReviewer } from "./teamTransport";

export type ReviewerDirectory =
  | { status: "loading" }
  | { status: "error" }
  | { status: "ready"; signInMethod: SignInMethod; reviewers: WorkspaceReviewer[] };

/**
 * The workspace's active reviewer members, by name, and how the workspace signs in. Pickers offer people
 * from here; every page of the reviewer directory is read so nobody is missing from the choice. The
 * directory needs program management only, so a compliance manager who does not administer the workspace
 * can pick a reviewer too.
 */
export function useReviewerDirectory(access: WorkspaceAccess, enabled: boolean, reloadKey = 0): ReviewerDirectory {
  const [directory, setDirectory] = useState<ReviewerDirectory>({ status: "loading" });

  useEffect(() => {
    if (!enabled) return undefined;
    const controller = new AbortController();
    setDirectory({ status: "loading" });
    void (async () => {
      try {
        const reviewers: WorkspaceReviewer[] = [];
        let after: string | null = null;
        let signInMethod: SignInMethod | undefined;
        do {
          const page = await listAuditReviewers(access, after, withRequestTimeout(controller.signal));
          signInMethod = page.signInMethod;
          reviewers.push(...page.reviewers);
          after = page.nextAfter;
        } while (after !== null && !controller.signal.aborted);
        if (controller.signal.aborted || !signInMethod) return;
        reviewers.sort((left, right) => (left.displayName ?? left.memberId).localeCompare(right.displayName ?? right.memberId));
        setDirectory({ status: "ready", signInMethod, reviewers });
      } catch {
        if (!controller.signal.aborted) setDirectory({ status: "error" });
      }
    })();
    return () => controller.abort();
  }, [access, enabled, reloadKey]);

  return directory;
}
