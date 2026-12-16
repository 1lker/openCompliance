import { useInfiniteQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";
import type { Check, CheckSummary, WorkspaceAccess } from "../api";
import type { ConfirmedReview404, ReviewNotFoundScope } from "../AuditorReview";
import { useAuditorReview } from "../auditor-review/useAuditorReview";
import { useCheckDraft } from "../check-drafts/useCheckDraft";
import { useConnectorRemediation } from "../connector-remediation/useConnectorRemediation";
import { useRecordRetentionStatus } from "../evidence-retention/queries";
import { RetentionScopeError } from "../evidence-retention/transport";
import type { RecordRetentionStatusResponse, RetentionBlocker } from "../evidence-retention/types";
import { useCheckRemediation } from "../remediation/useCheckRemediation";
import type { ApiError } from "../shared/apiError";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { linkedControlKeys, readLinkedControls } from "./linkedControlsTransport";
import { checkRedactionKeys, readCheckRevisionRedactions } from "./redactionTransport";

const IDLE_ACCESS: WorkspaceAccess = { workspaceId: "", memberId: "", role: "participant" };
const IDLE_CHECK: Check = {
  id: "",
  title: "",
  repository: "",
  description: "",
  rule: "",
  checkedAt: "",
  status: "passed",
  observations: [],
};
const NOOP = () => undefined;

/**
 * Coordinates every sub-read of a check's detail pane so the initial view settles in one step
 * without piecemeal region arrivals or layout shifts, and caches sub-reads in the workspace
 * query client so returning to a check renders immediately while refreshing in the background.
 */
export function useCheckDetailData({
  check,
  checks,
  retentionDueAt,
  retentionHolders,
  access,
  confirmedReview404,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  check?: Check;
  checks: readonly CheckSummary[];
  /** The opened check's scheduled deletion date, read with its detail. */
  retentionDueAt?: string | null;
  /** The opened check's active holders, read with its detail; with them the check needs no retention read of its own. */
  retentionHolders?: RetentionBlocker[];
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const canReviewCheck = access !== undefined && (access.role === "operator" || access.role === "reviewer");
  const notDemo = access !== undefined && access.workspaceId !== "demo";
  const canReadRetention = notDemo && reachesSection(access, "recordRetentionStatus");
  const canPlaceLegalHold = notDemo && reachesSection(access, "manageLegalHolds");
  const canReadRedactions = notDemo && meets(access, "contribution:own_controls");
  const canCreateRedactions = notDemo && meets(access, "program_management:workspace");
  const canReadLinkedControls = notDemo && reachesSection(access, "receiptControlLinks");

  const showFollowUpDraft = Boolean(
    check
    && access?.role === "operator"
    && reachesSection(access, "checkDrafts")
    && onAccessChange
    && check.status === "insufficient_evidence",
  );
  const isConnectorRemediationOperator = Boolean(
    check
    && access?.role === "operator"
    && reachesSection(access, "remediationTasks")
    && onAccessChange
    && check.status === "failed"
    && check.source,
  );
  const isGithubRemediationReviewer = Boolean(
    check
    && access?.role === "reviewer"
    && onAccessChange
    && check.status === "failed"
    && check.source?.provider === "github",
  );
  const showConnectorRemediation = isConnectorRemediationOperator || isGithubRemediationReviewer;
  const showGithubRemediation = Boolean(
    check
    && canReviewCheck
    && access
    && onAccessChange
    && check.status === "failed"
    && (access.role !== "operator"
      || (reachesSection(access, "githubRemediations") && reachesSection(access, "githubSchedule")))
    && !check.selfReported
    && !check.source,
  );
  const showAuditorReview = Boolean(
    check
    && canReviewCheck
    && access
    && onAccessChange
    && onEvidenceSynced
    && onReviewNotFound,
  );

  const checkId = check?.id;
  const readStatus = useMemo<RecordRetentionStatusResponse | undefined>(
    () => (access && checkId && retentionHolders
      ? {
        access,
        evidenceClass: "connector_receipts",
        recordId: checkId,
        retentionDueAt: retentionDueAt ?? null,
        tombstonedAt: null,
        blockers: retentionHolders,
      }
      : undefined),
    [access, checkId, retentionDueAt, retentionHolders],
  );
  const recordStatus = useRecordRetentionStatus(
    canReadRetention && access ? access : null,
    "connector_receipts",
    canReadRetention && check ? check.id : null,
    onAccessChange,
    readStatus,
  );

  const resetDraftsRef = useRef<(() => void) | undefined>(undefined);
  const handleResetDrafts = useCallback(() => {
    resetDraftsRef.current?.();
  }, []);
  const handleEvidenceSynced = useCallback((evidence: Check) => {
    onEvidenceSynced?.(evidence);
  }, [onEvidenceSynced]);
  const handleReviewNotFound = useCallback((checkId: string, scope: ReviewNotFoundScope) => {
    onReviewNotFound?.(checkId, scope);
  }, [onReviewNotFound]);
  const handleAccessChange = useCallback((error?: ApiError) => {
    onAccessChange?.(error);
  }, [onAccessChange]);

  const review = useAuditorReview({
    checkId: check?.id ?? "",
    access: access ?? IDLE_ACCESS,
    confirmed404: confirmedReview404,
    enabled: showAuditorReview,
    onEvidenceSynced: handleEvidenceSynced,
    onReviewNotFound: handleReviewNotFound,
    onAccessChange: handleAccessChange,
    onResetDrafts: handleResetDrafts,
  });

  const revisionDigest = showAuditorReview && review.state.kind === "ready"
    ? review.state.review.evidenceRevisionDigest
    : undefined;

  const redactionsEnabled = Boolean(check && access && canReadRedactions && revisionDigest);
  const redactions = useInfiniteQuery({
    queryKey: check && access && revisionDigest
      ? checkRedactionKeys.revision(access, check.id, revisionDigest)
      : (["check-redactions", "idle"] as const),
    queryFn: ({ pageParam, signal }) =>
      readCheckRevisionRedactions(access!, check!.id, revisionDigest!, signal, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: redactionsEnabled,
  });

  const linkedControlsEnabled = Boolean(check && access && canReadLinkedControls && revisionDigest);
  const linkedControls = useInfiniteQuery({
    queryKey: check && access && revisionDigest
      ? linkedControlKeys.revision(access, check.id, revisionDigest)
      : (["check-linked-controls", "idle"] as const),
    queryFn: ({ pageParam, signal }) =>
      readLinkedControls(access!, check!.id, revisionDigest!, signal, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: linkedControlsEnabled,
  });

  useEffect(() => {
    if (redactions.error instanceof RetentionScopeError || linkedControls.error instanceof RetentionScopeError) {
      onAccessChange?.();
    }
  }, [redactions.error, linkedControls.error, onAccessChange]);

  const draft = useCheckDraft(
    access ?? IDLE_ACCESS,
    check?.id ?? "",
    onAccessChange ?? NOOP,
    { enabled: showFollowUpDraft },
  );

  const connectorRemediation = useConnectorRemediation({
    access: access ?? IDLE_ACCESS,
    checkId: check?.id ?? "",
    onAccessChange: onAccessChange ?? NOOP,
    enabled: isConnectorRemediationOperator,
  });

  const githubRemediation = useCheckRemediation({
    check: check ?? IDLE_CHECK,
    checks,
    access: access ?? IDLE_ACCESS,
    onAccessChange: onAccessChange ?? NOOP,
    enabled: showGithubRemediation,
  });

  const initialPending = Boolean(check) && (
    (canReadRetention && access !== undefined && recordStatus.isPending && recordStatus.data === undefined)
    || (showAuditorReview && review.state.kind === "loading")
    || (redactionsEnabled && redactions.isPending && redactions.data === undefined)
    || (linkedControlsEnabled && linkedControls.isPending && linkedControls.data === undefined)
    || (showFollowUpDraft && draft.load.kind === "loading")
    || (isConnectorRemediationOperator && connectorRemediation.state.phase === "loading")
    || (showGithubRemediation && access?.role === "operator" && githubRemediation.state.kind === "loading")
  );

  return {
    notDemo,
    canPlaceLegalHold,
    canReadRedactions,
    canCreateRedactions,
    showFollowUpDraft,
    showConnectorRemediation,
    showGithubRemediation,
    showAuditorReview,
    recordStatus,
    review,
    resetDraftsRef,
    revisionDigest,
    redactions,
    linkedControls,
    draft,
    connectorRemediation,
    githubRemediation,
    initialPending,
  };
}

export type CheckDetailData = ReturnType<typeof useCheckDetailData>;
