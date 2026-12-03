import { useCallback, useState } from "react";
import type { Check, WorkspaceAccess } from "../api";
import type { ReviewNotFoundScope } from "../AuditorReview";
import type { VerifiedReview404 } from "./types";

export function useReviewScopeState(
  access: WorkspaceAccess | undefined,
  bumpNavRevision: () => number,
) {
  const [reviewedByCheckId, setReviewedByCheckId] = useState<Record<string, Check>>({});
  const [verifiedReview404, setVerifiedReview404] = useState<VerifiedReview404>();

  const workspaceId = access?.workspaceId;
  const memberId = access?.memberId;
  const role = access?.role;

  const clearReviewedCheckMap = useCallback(() => setReviewedByCheckId({}), []);

  const clearReviewScope = useCallback(() => {
    setReviewedByCheckId({});
    setVerifiedReview404(undefined);
  }, []);

  const syncReviewedEvidence = useCallback((evidence: Check) => {
    setReviewedByCheckId((current) =>
      current[evidence.id] === evidence ? current : { ...current, [evidence.id]: evidence },
    );
  }, []);

  const handleReviewNotFound = useCallback((targetCheckId: string, scope: ReviewNotFoundScope) => {
    setReviewedByCheckId((current) => {
      if (!(targetCheckId in current)) return current;
      const next = { ...current };
      delete next[targetCheckId];
      return next;
    });
    const targetNavRevision = bumpNavRevision();
    if (workspaceId && memberId && role) {
      setVerifiedReview404({
        ...scope,
        workspaceId,
        memberId,
        role,
        checkId: targetCheckId,
        navRevision: targetNavRevision,
      });
    } else {
      setVerifiedReview404(undefined);
    }
  }, [bumpNavRevision, workspaceId, memberId, role]);

  return {
    reviewedByCheckId,
    verifiedReview404,
    clearReviewedCheckMap,
    clearReviewScope,
    syncReviewedEvidence,
    handleReviewNotFound,
  };
}
