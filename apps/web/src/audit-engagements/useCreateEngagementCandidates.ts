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

/** A review read answered for another workspace, member or role than the one asking. */
class ScopeMismatch extends Error {}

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
    setCheckState((prev) => ({ ...prev, loading: true, loadingMore: false, nextCursor: null, error: undefined, failed: undefined }));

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
          failed: { kind: "page" },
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
   * The read each check is waiting on, by check ID. A read adds its check only while it is still the one waited
   * on: taking the check back removes the entry, and ticking it again replaces the entry with a newer read, so an
   * earlier read that ends later can neither add a check taken back nor end the wait of the newer read.
   */
  const awaited = useRef(new Map<string, symbol>());

  /**
   * Resolves the current revision of every check at once and selects each that resolved, in the order given.
   * Every check waiting for its revision reads as ticked from the start, so a select-all never looks half done.
   */
  const selectChecks = useCallback(
    async (checks: readonly CheckSummary[]) => {
      const signal = controllerRef.current?.signal;
      if (!signal || signal.aborted) return;
      const known = checkState.digests;
      const pending = new Set(checkState.resolvingIds);
      const chosen = checks.filter(
        (check) => !pending.has(check.id)
          && !selections.some((entry) => entry.kind === "check" && entry.checkId === check.id),
      );
      const reads = new Map(chosen.map((check) => [check.id, Symbol(check.id)] as const));
      for (const [id, read] of reads) awaited.current.set(id, read);
      const current = (id: string) => awaited.current.get(id) === reads.get(id);
      const waiting = new Set(chosen.filter((check) => !known[check.id]).map((check) => check.id));
      if (waiting.size > 0) {
        setCheckState((prev) => ({
          ...prev,
          resolvingIds: [...prev.resolvingIds, ...[...waiting].filter((id) => !prev.resolvingIds.includes(id))],
          error: undefined,
          failed: undefined,
        }));
      }
      const outcomes = await Promise.allSettled(chosen.map(async (check) => {
        const cached = known[check.id];
        if (cached) return cached;
        const review = await loadOperatorCheckReview(check.id, withRequestTimeout(signal));
        if (
          review.workspaceId !== access.workspaceId
          || review.memberId !== access.memberId
          || review.role !== access.role
        ) {
          throw new ScopeMismatch();
        }
        return review.evidenceRevisionDigest;
      }));
      if (signal.aborted) return;
      const resolved: Record<string, string> = {};
      const failed: CheckSummary[] = [];
      let refusal: unknown;
      outcomes.forEach((outcome, index) => {
        const check = chosen[index]!;
        if (outcome.status === "fulfilled") resolved[check.id] = outcome.value;
        else if (outcome.reason instanceof ScopeMismatch || isAuthError(outcome.reason)) refusal ??= outcome.reason;
        else if (current(check.id)) failed.push(check);
      });
      // A check taken back or ticked again has left this read's wait; a newer read keeps its own.
      const ended = new Set([...waiting].filter((id) => current(id) || !awaited.current.has(id)));
      setCheckState((prev) => ({
        ...prev,
        resolvingIds: prev.resolvingIds.filter((id) => !ended.has(id)),
        digests: { ...prev.digests, ...resolved },
        ...(failed.length > 0
          ? { error: `Could not select ${failed[0]!.title}. Your other choices are kept.`, failed: { kind: "select" as const, checks: failed } }
          : {}),
      }));
      if (refusal !== undefined) {
        if (refusal instanceof ScopeMismatch) onAuthFailure();
        else onAuthFailure(refusal as ApiError);
        return;
      }
      for (const check of chosen) {
        if (!current(check.id)) continue;
        awaited.current.delete(check.id);
        const digest = resolved[check.id];
        if (digest) onAddSelection({ kind: "check", checkId: check.id, evidenceRevisionDigest: digest }, check.title);
      }
    },
    [access, checkState.digests, checkState.resolvingIds, onAddSelection, onAuthFailure, selections],
  );

  /** Takes checks out of the selection, including any whose revision is still being read. */
  const unselectChecks = useCallback(
    (checks: readonly CheckSummary[]) => {
      const ids = new Set(checks.map((check) => check.id));
      for (const entry of selections) {
        if (entry.kind === "check" && ids.has(entry.checkId)) onRemoveSelection(entry);
      }
      const pending = checkState.resolvingIds.filter((id) => ids.has(id));
      if (pending.length === 0) return;
      for (const id of pending) awaited.current.delete(id);
      setCheckState((prev) => ({ ...prev, resolvingIds: prev.resolvingIds.filter((id) => !pending.includes(id)) }));
    },
    [checkState.resolvingIds, onRemoveSelection, selections],
  );

  const filterChecks = useCallback((results: CheckSummary["status"][]) => {
    setCheckState((prev) => ({ ...prev, results, nextCursor: null }));
  }, []);

  const searchChecks = useCallback((text: string) => {
    const search = text.trim();
    setCheckState((prev) => (prev.search === search ? prev : { ...prev, search, nextCursor: null }));
  }, []);

  const loadMoreChecks = useCallback(async () => {
    const controller = checkReadRef.current;
    const cursor = checkState.nextCursor;
    if (!controller || controller.signal.aborted || !cursor) return;
    setCheckState((prev) => ({ ...prev, loadingMore: true, error: undefined, failed: undefined }));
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
        failed: { kind: "more" },
      }));
    }
  }, [access, checkResults, checkSearch, checkState.nextCursor, onAuthFailure]);

  /** Repeats only the read that failed: the first page, the next page from its cursor, or the checks' revisions. */
  const retryChecks = useCallback(() => {
    const failed = checkState.failed;
    if (failed?.kind === "more") void loadMoreChecks();
    else if (failed?.kind === "select") void selectChecks(failed.checks);
    else setCheckReload((value) => value + 1);
  }, [checkState.failed, loadMoreChecks, selectChecks]);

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
        setFindingState((prev) => {
          const title = prev.findings.find((item) => item.id === findingId)?.title;
          return {
            ...prev,
            loadingFindingId: undefined,
            error: title ? `Could not load reports for ${title}.` : "Could not load reports for this finding.",
          };
        });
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
    selectChecks,
    unselectChecks,
    searchChecks,
    filterChecks,
    retryChecks,
    loadMoreChecks,
    loadFindingReports,
    loadMoreFindings,
  };
}
