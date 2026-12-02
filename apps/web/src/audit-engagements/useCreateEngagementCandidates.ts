import { useCallback, useEffect, useRef, useState } from "react";
import { loadChecks, type ApiError, type Check, type WorkspaceAccess } from "../api";
import { isAuthError, sameAccess } from "./helpers";
import {
  getOperatorExternalFinding,
  listOperatorExternalFindings,
  loadOperatorCheckReview,
} from "./transport";
import type { AuditSelection, CheckCandidateState, FindingCandidateState } from "./types";

/** Operator-only hook loading workspace checks, revision digests, and external finding reports. */
export function useCreateEngagementCandidates({
  access,
  selections,
  onAddSelection,
  onRemoveSelection,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  selections: AuditSelection[];
  onAddSelection: (selection: AuditSelection) => void;
  onRemoveSelection: (selection: AuditSelection) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [checkState, setCheckState] = useState<CheckCandidateState>({
    loading: true,
    checks: [],
    digests: {},
  });
  const [findingState, setFindingState] = useState<FindingCandidateState>({
    loading: true,
    loadingMore: false,
    findings: [],
    nextAfter: null,
    detailsByFinding: {},
  });

  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;

    void loadChecks(AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).then(
      (response) => {
        if (controller.signal.aborted) return;
        if (response.access && !sameAccess(response.access, access)) {
          onAuthFailure();
          return;
        }
        setCheckState((prev) => ({ ...prev, loading: false, error: undefined, checks: response.checks }));
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailure(error);
          return;
        }
        setCheckState((prev) => ({
          ...prev,
          loading: false,
          error: "Could not load workspace checks for selection.",
        }));
      },
    );

    void listOperatorExternalFindings(
      undefined,
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (page.findings.some((item) => item.workspaceId !== access.workspaceId)) {
          onAuthFailure();
          return;
        }
        setFindingState((prev) => ({
          ...prev,
          loading: false,
          error: undefined,
          findings: page.findings,
          nextAfter: page.nextAfter ?? null,
        }));
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailure(error);
          return;
        }
        setFindingState((prev) => ({
          ...prev,
          loading: false,
          error: "Could not load external findings for selection.",
        }));
      },
    );

    return () => controller.abort();
  }, [access, onAuthFailure]);

  const toggleCheckSelection = useCallback(
    async (check: Check) => {
      const existing = selections.find(
        (entry): entry is Extract<AuditSelection, { kind: "check" }> =>
          entry.kind === "check" && entry.checkId === check.id,
      );
      if (existing) {
        onRemoveSelection(existing);
        return;
      }
      const cachedDigest = checkState.digests[check.id];
      if (cachedDigest) {
        onAddSelection({ kind: "check", checkId: check.id, evidenceRevisionDigest: cachedDigest });
        return;
      }
      const signal = controllerRef.current?.signal;
      if (!signal || signal.aborted) return;
      setCheckState((prev) => ({ ...prev, resolvingId: check.id, error: undefined }));
      try {
        const review = await loadOperatorCheckReview(
          check.id,
          AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
        );
        if (signal.aborted) return;
        if (
          review.workspaceId !== access.workspaceId
          || review.memberId !== access.memberId
          || review.role !== access.role
        ) {
          onAuthFailure();
          return;
        }
        setCheckState((prev) => ({
          ...prev,
          resolvingId: undefined,
          digests: { ...prev.digests, [check.id]: review.evidenceRevisionDigest },
        }));
        onAddSelection({
          kind: "check",
          checkId: check.id,
          evidenceRevisionDigest: review.evidenceRevisionDigest,
        });
      } catch (error: unknown) {
        if (signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailure(error);
          return;
        }
        setCheckState((prev) => ({
          ...prev,
          resolvingId: undefined,
          error: `Could not resolve revision digest for check ${check.id}.`,
        }));
      }
    },
    [access, checkState.digests, onAddSelection, onAuthFailure, onRemoveSelection, selections],
  );

  const loadFindingReports = useCallback(
    async (findingId: string, beforeRevision?: number) => {
      const signal = controllerRef.current?.signal;
      if (!signal || signal.aborted) return;
      setFindingState((prev) => ({ ...prev, loadingFindingId: findingId, error: undefined }));
      try {
        const details = await getOperatorExternalFinding(
          findingId,
          beforeRevision,
          AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
        );
        if (signal.aborted) return;
        if (details.workspaceId !== access.workspaceId) {
          onAuthFailure();
          return;
        }
        setFindingState((prev) => {
          const previous = prev.detailsByFinding[findingId];
          const mergedReports = beforeRevision !== undefined && previous
            ? [
                ...previous.reports,
                ...details.reports.filter(
                  (nextReport) => !previous.reports.some((existing) => existing.id === nextReport.id),
                ),
              ]
            : details.reports;
          return {
            ...prev,
            loadingFindingId: undefined,
            detailsByFinding: {
              ...prev.detailsByFinding,
              [findingId]: { ...details, reports: mergedReports },
            },
          };
        });
      } catch (error: unknown) {
        if (signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailure(error);
          return;
        }
        setFindingState((prev) => ({
          ...prev,
          loadingFindingId: undefined,
          error: `Could not load reports for finding ${findingId}.`,
        }));
      }
    },
    [access.workspaceId, onAuthFailure],
  );

  const loadMoreFindings = useCallback(async () => {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !findingState.nextAfter) return;
    setFindingState((prev) => ({ ...prev, loadingMore: true, error: undefined }));
    try {
      const page = await listOperatorExternalFindings(
        findingState.nextAfter,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (page.findings.some((item) => item.workspaceId !== access.workspaceId)) {
        onAuthFailure();
        return;
      }
      setFindingState((prev) => ({
        ...prev,
        loadingMore: false,
        findings: [
          ...prev.findings,
          ...page.findings.filter((item) => !prev.findings.some((existing) => existing.id === item.id)),
        ],
        nextAfter: page.nextAfter ?? null,
      }));
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      setFindingState((prev) => ({
        ...prev,
        loadingMore: false,
        error: "Could not load additional findings.",
      }));
    }
  }, [access.workspaceId, findingState.nextAfter, onAuthFailure]);

  return {
    signal: controllerRef.current?.signal,
    checkState,
    findingState,
    toggleCheckSelection,
    loadFindingReports,
    loadMoreFindings,
  };
}
