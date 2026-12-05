import { useCallback, useEffect, useRef, useState } from "react";
import { loadCheckPage, type ApiError, type CheckSummary, type WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../requestTimeout";
import { isAuthError, sameAccess } from "./helpers";
import {
  getOperatorExternalFinding,
  listOperatorExternalFindings,
  loadOperatorCheckReview,
} from "./transport";
import type { AuditSelection, CheckCandidateState, FindingCandidateState } from "./types";

/** Operator-only hook paging and searching workspace checks on the server, resolving revision digests, and loading external finding reports. */
export function useCreateEngagementCandidates({
  access,
  selections,
  onAddSelection,
  onRemoveSelection,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  selections: AuditSelection[];
  onAddSelection: (selection: AuditSelection, label?: string) => void;
  onRemoveSelection: (selection: AuditSelection) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [checkState, setCheckState] = useState<CheckCandidateState>({
    loading: true,
    loadingMore: false,
    search: "",
    results: [],
    checks: [],
    nextCursor: null,
    digests: {},
    resolvingIds: [],
  });
  const [findingState, setFindingState] = useState<FindingCandidateState>({
    loading: true,
    loadingMore: false,
    findings: [],
    nextAfter: null,
    detailsByFinding: {},
  });

  const controllerRef = useRef<AbortController | null>(null);
  const checkReadRef = useRef<AbortController | null>(null);
  const checkSearch = checkState.search;
  const checkResults = checkState.results;
  const [checkReload, setCheckReload] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    checkReadRef.current = controller;
    // The cursor belongs to the search that returned it; no cursor means no "Load more" until this read ends.
    setCheckState((prev) => ({ ...prev, loading: true, loadingMore: false, nextCursor: null, error: undefined }));

    void loadCheckPage({ search: checkSearch, results: checkResults }, withRequestTimeout(controller.signal)).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (page.access && !sameAccess(page.access, access)) {
          onAuthFailure();
          return;
        }
        setCheckState((prev) => ({
          ...prev,
          loading: false,
          error: undefined,
          checks: page.checks,
          nextCursor: page.nextCursor,
        }));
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

    return () => controller.abort();
  }, [access, checkSearch, checkResults, checkReload, onAuthFailure]);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;

    void listOperatorExternalFindings(
      undefined,
      withRequestTimeout(controller.signal),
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

  /**
   * Resolves each check's current revision and selects it, one after another, keeping the order given. Every
   * check waiting for its revision reads as ticked from the start, so a select-all never looks half done.
   */
  const selectChecks = useCallback(
    async (checks: readonly CheckSummary[]) => {
      const signal = controllerRef.current?.signal;
      if (!signal || signal.aborted) return;
      const digests = { ...checkState.digests };
      const chosen = checks.filter(
        (check) => !selections.some((entry) => entry.kind === "check" && entry.checkId === check.id),
      );
      const waiting = new Set(chosen.filter((check) => !digests[check.id]).map((check) => check.id));
      const release = (error?: string) => {
        const done = new Set(waiting);
        waiting.clear();
        setCheckState((prev) => ({
          ...prev,
          resolvingIds: prev.resolvingIds.filter((id) => !done.has(id)),
          ...(error ? { error } : {}),
        }));
      };
      if (waiting.size > 0) {
        setCheckState((prev) => ({
          ...prev,
          resolvingIds: [...prev.resolvingIds, ...[...waiting].filter((id) => !prev.resolvingIds.includes(id))],
          error: undefined,
        }));
      }
      for (const check of chosen) {
        const cachedDigest = digests[check.id];
        if (cachedDigest) {
          onAddSelection({ kind: "check", checkId: check.id, evidenceRevisionDigest: cachedDigest }, check.title);
          continue;
        }
        try {
          const review = await loadOperatorCheckReview(check.id, withRequestTimeout(signal));
          if (signal.aborted) return;
          if (
            review.workspaceId !== access.workspaceId
            || review.memberId !== access.memberId
            || review.role !== access.role
          ) {
            release();
            onAuthFailure();
            return;
          }
          digests[check.id] = review.evidenceRevisionDigest;
          waiting.delete(check.id);
          setCheckState((prev) => ({
            ...prev,
            resolvingIds: prev.resolvingIds.filter((id) => id !== check.id),
            digests: { ...prev.digests, [check.id]: review.evidenceRevisionDigest },
          }));
          onAddSelection({
            kind: "check",
            checkId: check.id,
            evidenceRevisionDigest: review.evidenceRevisionDigest,
          }, check.title);
        } catch (error: unknown) {
          if (signal.aborted) return;
          if (isAuthError(error)) {
            release();
            onAuthFailure(error);
            return;
          }
          release(`Could not select ${check.title}. Your other choices are kept.`);
          return;
        }
      }
    },
    [access, checkState.digests, onAddSelection, onAuthFailure, selections],
  );

  const toggleCheckSelection = useCallback(
    async (check: CheckSummary) => {
      const existing = selections.find(
        (entry): entry is Extract<AuditSelection, { kind: "check" }> =>
          entry.kind === "check" && entry.checkId === check.id,
      );
      if (existing) {
        onRemoveSelection(existing);
        return;
      }
      await selectChecks([check]);
    },
    [onRemoveSelection, selectChecks, selections],
  );

  const filterChecks = useCallback((results: CheckSummary["status"][]) => {
    setCheckState((prev) => ({ ...prev, results, nextCursor: null }));
  }, []);

  const retryChecks = useCallback(() => setCheckReload((value) => value + 1), []);

  const searchChecks = useCallback((text: string) => {
    const search = text.trim();
    setCheckState((prev) => (prev.search === search ? prev : { ...prev, search, nextCursor: null }));
  }, []);

  const loadMoreChecks = useCallback(async () => {
    const controller = checkReadRef.current;
    const cursor = checkState.nextCursor;
    if (!controller || controller.signal.aborted || !cursor) return;
    setCheckState((prev) => ({ ...prev, loadingMore: true, error: undefined }));
    try {
      const page = await loadCheckPage({ search: checkSearch, results: checkResults, cursor }, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      if (page.access && !sameAccess(page.access, access)) {
        onAuthFailure();
        return;
      }
      setCheckState((prev) => ({
        ...prev,
        loadingMore: false,
        checks: [
          ...prev.checks,
          ...page.checks.filter((item) => !prev.checks.some((existing) => existing.id === item.id)),
        ],
        nextCursor: page.nextCursor,
      }));
    } catch (error: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      setCheckState((prev) => ({
        ...prev,
        loadingMore: false,
        error: "Could not load additional checks.",
      }));
    }
  }, [access, checkResults, checkSearch, checkState.nextCursor, onAuthFailure]);

  const loadFindingReports = useCallback(
    async (findingId: string, beforeRevision?: number) => {
      const signal = controllerRef.current?.signal;
      if (!signal || signal.aborted) return;
      setFindingState((prev) => ({ ...prev, loadingFindingId: findingId, error: undefined }));
      try {
        const details = await getOperatorExternalFinding(
          findingId,
          beforeRevision,
          withRequestTimeout(signal),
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
        withRequestTimeout(signal),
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
    selectChecks,
    searchChecks,
    filterChecks,
    retryChecks,
    loadMoreChecks,
    loadFindingReports,
    loadMoreFindings,
  };
}
