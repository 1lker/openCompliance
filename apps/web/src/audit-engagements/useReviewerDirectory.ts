import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listMembers, type MemberRow, type SignInMethod } from "../members/transport";
import { withRequestTimeout } from "../shared/timeouts";

export type ReviewerDirectory =
  | { status: "loading" }
  | { status: "error" }
  | { status: "ready"; signInMethod: SignInMethod; reviewers: MemberRow[] };

/**
 * The workspace's active reviewer members, by name, and how the workspace signs in. Pickers offer people
 * from here; every page of the member directory is read so nobody is missing from the choice.
 */
export function useReviewerDirectory(access: WorkspaceAccess, enabled: boolean, reloadKey = 0): ReviewerDirectory {
  const [directory, setDirectory] = useState<ReviewerDirectory>({ status: "loading" });

  useEffect(() => {
    if (!enabled) return undefined;
    const controller = new AbortController();
    setDirectory({ status: "loading" });
    void (async () => {
      try {
        const reviewers: MemberRow[] = [];
        let after: string | null = null;
        let signInMethod: SignInMethod | undefined;
        do {
          const page = await listMembers(access, after, withRequestTimeout(controller.signal));
          signInMethod = page.signInMethod;
          reviewers.push(...page.members.filter((member) => member.role === "reviewer"));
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
