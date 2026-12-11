import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import {
  attachProwlerEvidence,
  listControlProwlerFindings,
  listProwlerEvidence,
  mapProwlerAttachError,
  mergeProwlerEvidence,
  prowlerRetryKey,
  readProwlerFindingVerification,
  readProwlerReportFile,
  type FindingVerificationReceipt,
  type ProwlerControlFindingsResponse,
  type ProwlerEvidence,
  type ProwlerEvidencePage,
  type ProwlerFindingView,
  type ReportedCoverage,
} from "./prowlerEvidenceTransport";
import { ControlScopeError, type Control } from "./transport";

export type ProwlerScopeUnavailableReason =
  | "unauthorized"
  | "demo_workspace"
  | "control_unavailable";

export type ProwlerFindingsState =
  | { kind: "loading" }
  | { kind: "scope_unavailable"; reason: ProwlerScopeUnavailableReason }
  | { kind: "error"; message: string }
  | {
      kind: "ready";
      data: ProwlerControlFindingsResponse;
      pagingStatus: "idle" | "loading" | "error";
    };

export type ProwlerVerificationState =
  | { kind: "closed" }
  | { kind: "loading"; finding: ProwlerFindingView }
  | { kind: "error"; finding: ProwlerFindingView; message: string; retryable: boolean }
  | { kind: "ready"; finding: ProwlerFindingView; receipt: FindingVerificationReceipt };

export type ProwlerListState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "scope_unavailable"; reason: ProwlerScopeUnavailableReason }
  | { kind: "error"; message: string }
  | { kind: "ready"; page: ProwlerEvidencePage; pagingStatus: "idle" | "loading" | "error" };

export type PreparedProwlerPayload = {
  fileName: string;
  byteLength: number;
  report: string;
};

export type ProwlerUploadState =
  | { kind: "closed" }
  | {
      kind: "open";
      file: File | null;
      prepared: PreparedProwlerPayload | null;
      readingFile: boolean;
      fileError: string;
      coverage: ReportedCoverage;
      submitting: boolean;
      submitError: string;
    };

export type ProwlerAttachAvailability =
  | { kind: "allowed"; configuredAccountId: string }
  | { kind: "disabled_scope" }
  | { kind: "revision_conflict"; latestObservedRevision?: number }
  | {
      kind: "read_only_history";
      reason: "older_revision" | "permission";
      viewingRevision: number;
      currentRevision: number;
      canReturnToCurrent: boolean;
    };

export type ProwlerRevisionFilter = "all" | "current" | number;

export function useControlProwlerEvidence({
  access,
  control,
  currentRevision,
  canAttach = true,
  needsReload,
  onAccessError,
  onStaleControl,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  currentRevision?: number;
  canAttach?: boolean;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const { workspaceId, memberId, role, presets, capabilities } = access;
  const stableAccess = useMemo<WorkspaceAccess>(
    () => ({
      workspaceId,
      memberId,
      role,
      ...(presets !== undefined ? { presets } : {}),
      ...(capabilities !== undefined ? { capabilities } : {}),
    }),
    [workspaceId, memberId, role, presets, capabilities],
  );
  const { id, revision } = control;
  const effectiveCurrentRevision = currentRevision ?? revision;

  const [findingsState, setFindingsState] = useState<ProwlerFindingsState>({ kind: "loading" });
  const [findingsCursorHistory, setFindingsCursorHistory] = useState<string[]>([]);
  const [failedFindingsPage, setFailedFindingsPage] = useState<{
    after: string | null;
    history: string[];
  } | null>(null);
  const [includeSuperseded, setIncludeSuperseded] = useState(false);
  const [verificationState, setVerificationState] = useState<ProwlerVerificationState>({ kind: "closed" });

  const [listState, setListState] = useState<ProwlerListState>({ kind: "loading" });
  const [legacyDisabledMidSession, setLegacyDisabledMidSession] = useState(false);
  const [uploadState, setUploadState] = useState<ProwlerUploadState>({ kind: "closed" });
  const [revisionFilter, setRevisionFilter] = useState<ProwlerRevisionFilter>("all");
  const toast = useActionToast();
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");

  const lifetime = useRef<AbortController | null>(null);
  const findingsRead = useRef<AbortController | null>(null);
  const verificationRead = useRef<AbortController | null>(null);
  const findingsSeq = useRef(0);
  const verificationSeq = useRef(0);
  const readingLegacy = useRef(false);
  const acting = useRef(false);
  const fileReadSeq = useRef(0);
  const pendingRequest = useRef<{ key: string; requestId: string } | undefined>(undefined);

  const onAccessErrorRef = useRef(onAccessError);
  const onStaleControlRef = useRef(onStaleControl);
  const onReloadControlRef = useRef(onReloadControl);
  const effectiveCurrentRevisionRef = useRef(effectiveCurrentRevision);
  const includeSupersededRef = useRef(includeSuperseded);
  const findingsCursorHistoryRef = useRef(findingsCursorHistory);

  useLayoutEffect(() => {
    onAccessErrorRef.current = onAccessError;
    onStaleControlRef.current = onStaleControl;
    onReloadControlRef.current = onReloadControl;
    effectiveCurrentRevisionRef.current = effectiveCurrentRevision;
    includeSupersededRef.current = includeSuperseded;
    findingsCursorHistoryRef.current = findingsCursorHistory;
  });

  const handleAccessError = useCallback((failure: unknown) => {
    if (!onAccessErrorRef.current(failure)) return false;
    lifetime.current?.abort();
    findingsRead.current?.abort();
    verificationRead.current?.abort();
    pendingRequest.current = undefined;
    fileReadSeq.current += 1;
    setUploadState({ kind: "closed" });
    setVerificationState({ kind: "closed" });
    setFindingsCursorHistory([]);
    findingsCursorHistoryRef.current = [];
    setFailedFindingsPage(null);
    const reason: ProwlerScopeUnavailableReason =
      failure instanceof ApiError && (failure.status === 401 || failure.status === 403)
        ? "unauthorized"
        : "control_unavailable";
    setFindingsState({ kind: "scope_unavailable", reason });
    setListState({ kind: "scope_unavailable", reason });
    return true;
  }, []);

  const loadFindingsPage = useCallback(
    async (
      after: string | null,
      targetHistory: string[],
      nextIncludeSuperseded?: boolean,
      replaceWhileLoading = false,
    ) => {
      const rootSignal = lifetime.current?.signal;
      if (!rootSignal || rootSignal.aborted) return;
      if (stableAccess.role !== "operator") {
        setFindingsState({ kind: "scope_unavailable", reason: "unauthorized" });
        return;
      }
      if (stableAccess.workspaceId === "demo") {
        setFindingsState({ kind: "scope_unavailable", reason: "demo_workspace" });
        return;
      }

      findingsRead.current?.abort();
      const controller = new AbortController();
      findingsRead.current = controller;
      const seq = ++findingsSeq.current;
      const signal = AbortSignal.any([rootSignal, controller.signal]);
      const supersededFlag = nextIncludeSuperseded ?? includeSupersededRef.current;

      setFailedFindingsPage(null);
      if (replaceWhileLoading) {
        setFindingsState({ kind: "loading" });
      } else {
        setFindingsState((prev) =>
          prev.kind === "ready" ? { ...prev, pagingStatus: "loading" } : { kind: "loading" },
        );
      }

      try {
        const next = await listControlProwlerFindings(
          stableAccess,
          id,
          { includeSuperseded: supersededFlag, after },
          withRequestTimeout(signal),
        );
        if (signal.aborted || findingsSeq.current !== seq) return;
        findingsCursorHistoryRef.current = targetHistory;
        setFindingsCursorHistory(targetHistory);
        setFailedFindingsPage(null);
        setFindingsState({ kind: "ready", data: next, pagingStatus: "idle" });
      } catch (failure) {
        if (signal.aborted || findingsSeq.current !== seq) return;
        if (
          failure instanceof ApiError
          && (failure.status === 401 || failure.status === 403 || failure.status === 404)
          && handleAccessError(failure)
        ) {
          return;
        }
        if (failure instanceof ControlScopeError && handleAccessError(failure)) {
          return;
        }
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          setFindingsCursorHistory([]);
          findingsCursorHistoryRef.current = [];
          setFailedFindingsPage(null);
          setFindingsState({ kind: "scope_unavailable", reason: "unauthorized" });
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          setFindingsCursorHistory([]);
          findingsCursorHistoryRef.current = [];
          setFailedFindingsPage(null);
          setFindingsState({ kind: "scope_unavailable", reason: "control_unavailable" });
          return;
        }
        if (!replaceWhileLoading) {
          setFailedFindingsPage({ after, history: targetHistory });
          setFindingsState((prev) =>
            prev.kind === "ready"
              ? { ...prev, pagingStatus: "error" }
              : { kind: "error", message: "Could not load Prowler scan findings." },
          );
          return;
        }
        if (failure instanceof ApiError && failure.status === 409) {
          setFindingsState({
            kind: "error",
            message: "Prowler findings changed while loading. Retry to refresh.",
          });
          return;
        }
        setFindingsState({
          kind: "error",
          message: "Could not load Prowler scan findings.",
        });
      }
    },
    [handleAccessError, id, stableAccess],
  );

  const loadFindings = useCallback(
    async (after: string | null = null, nextIncludeSuperseded?: boolean) => {
      if (after === null) {
        findingsCursorHistoryRef.current = [];
        setFindingsCursorHistory([]);
        await loadFindingsPage(null, [], nextIncludeSuperseded, true);
        return;
      }
      const nextHistory = [...findingsCursorHistoryRef.current, after];
      await loadFindingsPage(after, nextHistory, nextIncludeSuperseded, false);
    },
    [loadFindingsPage],
  );

  const findingsPageNumber = findingsCursorHistory.length + 1;
  const findingsHasMore =
    findingsState.kind === "ready" && findingsState.data.nextAfter !== null;

  const goToFindingsPage = useCallback(
    (targetPage: number) => {
      if (findingsState.kind !== "ready" || findingsState.pagingStatus === "loading") return;
      const currentHistory = findingsCursorHistoryRef.current;
      const currentPage = currentHistory.length + 1;
      const nextAfter = findingsState.data.nextAfter;
      if (targetPage > currentPage && nextAfter !== null) {
        void loadFindingsPage(nextAfter, [...currentHistory, nextAfter], undefined, false);
      } else if (targetPage < currentPage) {
        const nextHistory = currentHistory.slice(0, Math.max(targetPage - 1, 0));
        void loadFindingsPage(nextHistory.at(-1) ?? null, nextHistory, undefined, false);
      }
    },
    [findingsState, loadFindingsPage],
  );

  const retryFindingsPage = useCallback(() => {
    if (failedFindingsPage) {
      void loadFindingsPage(failedFindingsPage.after, failedFindingsPage.history, undefined, false);
      return;
    }
    void loadFindings(null);
  }, [failedFindingsPage, loadFindings, loadFindingsPage]);

  const changeIncludeSuperseded = useCallback(
    (next: boolean) => {
      setIncludeSuperseded(next);
      includeSupersededRef.current = next;
      findingsCursorHistoryRef.current = [];
      setFindingsCursorHistory([]);
      setFailedFindingsPage(null);
      void loadFindingsPage(null, [], next, false);
    },
    [loadFindingsPage],
  );

  const openVerification = useCallback(
    async (finding: ProwlerFindingView) => {
      const rootSignal = lifetime.current?.signal;
      if (!rootSignal || rootSignal.aborted) return;
      if (stableAccess.role !== "operator" || stableAccess.workspaceId === "demo") {
        setVerificationState({
          kind: "error",
          finding,
          message: "Verification receipts are unavailable in this workspace scope.",
          retryable: false,
        });
        return;
      }

      verificationRead.current?.abort();
      const controller = new AbortController();
      verificationRead.current = controller;
      const seq = ++verificationSeq.current;
      const signal = AbortSignal.any([rootSignal, controller.signal]);

      setVerificationState({ kind: "loading", finding });
      try {
        const receipt = await readProwlerFindingVerification(
          stableAccess,
          finding.scanId,
          finding.id,
          withRequestTimeout(signal),
        );
        if (signal.aborted || verificationSeq.current !== seq) return;
        setVerificationState({ kind: "ready", finding, receipt });
      } catch (failure) {
        if (signal.aborted || verificationSeq.current !== seq) return;
        if (failure instanceof ApiError && failure.status === 401 && handleAccessError(failure)) {
          return;
        }
        if (failure instanceof ApiError && failure.status === 403) {
          setVerificationState({
            kind: "error",
            finding,
            message: "You do not have permission to view this offline verification receipt.",
            retryable: false,
          });
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          setVerificationState({
            kind: "error",
            finding,
            message: "This scan finding is no longer available in this workspace.",
            retryable: false,
          });
          return;
        }
        if (failure instanceof ApiError && failure.status === 409) {
          setVerificationState({
            kind: "error",
            finding,
            message: "The finding verification receipt could not be read due to a conflict. Retry to reload.",
            retryable: true,
          });
          return;
        }
        setVerificationState({
          kind: "error",
          finding,
          message: "Could not load the offline verification receipt.",
          retryable: true,
        });
      }
    },
    [handleAccessError, stableAccess],
  );

  const closeVerification = useCallback(() => {
    verificationRead.current?.abort();
    verificationRead.current = null;
    verificationSeq.current += 1;
    setVerificationState({ kind: "closed" });
  }, []);

  const loadLegacy = useCallback(
    async (before: string | null = null) => {
      const signal = lifetime.current?.signal;
      if (!signal || signal.aborted || readingLegacy.current || acting.current) return;
      if (stableAccess.role !== "operator") {
        setListState({ kind: "scope_unavailable", reason: "unauthorized" });
        return;
      }
      if (stableAccess.workspaceId === "demo") {
        setListState({ kind: "scope_unavailable", reason: "demo_workspace" });
        return;
      }

      readingLegacy.current = true;
      if (before === null) {
        setListState({ kind: "loading" });
      } else {
        setListState((prev) =>
          prev.kind === "ready" ? { ...prev, pagingStatus: "loading" } : prev,
        );
      }

      try {
        const next = await listProwlerEvidence(stableAccess, id, before, withRequestTimeout(signal));
        if (signal.aborted) return;

        if (next.evidence.some((item) => item.controlRevision > effectiveCurrentRevisionRef.current)) {
          onStaleControlRef.current();
          setUploadState({ kind: "closed" });
        }

        setListState((prev) => {
          if (before !== null && prev.kind === "ready") {
            return {
              kind: "ready",
              page: {
                ...next,
                evidence: mergeProwlerEvidence(prev.page.evidence, next.evidence),
              },
              pagingStatus: "idle",
            };
          }
          return { kind: "ready", page: next, pagingStatus: "idle" };
        });
      } catch (failure) {
        if (signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          if (handleAccessError(failure)) return;
          setListState({ kind: "scope_unavailable", reason: "unauthorized" });
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          setListState({ kind: "unavailable" });
          return;
        }
        if (failure instanceof ControlScopeError) {
          setListState({ kind: "unavailable" });
          return;
        }
        if (before !== null) {
          setListState((prev) =>
            prev.kind === "ready" ? { ...prev, pagingStatus: "error" } : prev,
          );
        } else {
          setListState({
            kind: "error",
            message: "Could not load single-check Prowler attachments.",
          });
        }
      } finally {
        if (!signal.aborted) readingLegacy.current = false;
      }
    },
    [handleAccessError, id, stableAccess],
  );

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    findingsRead.current?.abort();
    findingsRead.current = null;
    verificationRead.current?.abort();
    verificationRead.current = null;
    findingsSeq.current += 1;
    verificationSeq.current += 1;
    readingLegacy.current = false;
    acting.current = false;
    fileReadSeq.current += 1;
    pendingRequest.current = undefined;
    setIncludeSuperseded(false);
    includeSupersededRef.current = false;
    setFindingsCursorHistory([]);
    findingsCursorHistoryRef.current = [];
    setFailedFindingsPage(null);
    setVerificationState({ kind: "closed" });
    setUploadState({ kind: "closed" });
    setLegacyDisabledMidSession(false);
    setRevisionFilter("all");
    setReloading(false);
    setReloadError("");
    void loadFindings(null, false);
    void loadLegacy(null);
    return () => {
      controller.abort();
      findingsRead.current?.abort();
      verificationRead.current?.abort();
    };
  }, [stableAccess, id, revision, loadFindings, loadLegacy]);

  const latestObservedRevision = useMemo(() => {
    if (listState.kind !== "ready") return revision;
    let maxRevision = revision;
    for (const item of listState.page.evidence) {
      if (item.controlRevision > maxRevision) maxRevision = item.controlRevision;
    }
    return maxRevision;
  }, [listState, revision]);

  const attachAvailability = useMemo<ProwlerAttachAvailability | null>(() => {
    if (listState.kind !== "ready") return null;
    if (needsReload || latestObservedRevision > effectiveCurrentRevision) {
      return {
        kind: "revision_conflict",
        latestObservedRevision:
          latestObservedRevision > effectiveCurrentRevision ? latestObservedRevision : undefined,
      };
    }
    if (!canAttach) {
      return {
        kind: "read_only_history",
        reason: "permission",
        viewingRevision: revision,
        currentRevision: effectiveCurrentRevision,
        canReturnToCurrent: false,
      };
    }
    if (listState.page.configuredAccountId === null) {
      return { kind: "disabled_scope" };
    }
    if (revision < effectiveCurrentRevision) {
      return {
        kind: "read_only_history",
        reason: "older_revision",
        viewingRevision: revision,
        currentRevision: effectiveCurrentRevision,
        canReturnToCurrent: false,
      };
    }
    if (typeof revisionFilter === "number" && revisionFilter < effectiveCurrentRevision) {
      return {
        kind: "read_only_history",
        reason: "older_revision",
        viewingRevision: revisionFilter,
        currentRevision: effectiveCurrentRevision,
        canReturnToCurrent: true,
      };
    }
    return {
      kind: "allowed",
      configuredAccountId: listState.page.configuredAccountId,
    };
  }, [
    canAttach,
    effectiveCurrentRevision,
    latestObservedRevision,
    listState,
    needsReload,
    revision,
    revisionFilter,
  ]);

  const availableRevisions = useMemo(() => {
    if (listState.kind !== "ready") return [];
    const seen = new Set<number>();
    for (const item of listState.page.evidence) {
      seen.add(item.controlRevision);
    }
    return [...seen].sort((a, b) => b - a);
  }, [listState]);

  const visibleEvidence = useMemo<ProwlerEvidence[]>(() => {
    if (listState.kind !== "ready") return [];
    if (revisionFilter === "all") return listState.page.evidence;
    const targetRevision =
      revisionFilter === "current" ? effectiveCurrentRevision : revisionFilter;
    return listState.page.evidence.filter((item) => item.controlRevision === targetRevision);
  }, [effectiveCurrentRevision, listState, revisionFilter]);

  const changeRevisionFilter = useCallback((next: ProwlerRevisionFilter) => {
    setRevisionFilter(next);
    if (typeof next === "number" && next < effectiveCurrentRevision && !acting.current) {
      fileReadSeq.current += 1;
      pendingRequest.current = undefined;
      setUploadState({ kind: "closed" });
    }
  }, [effectiveCurrentRevision]);

  const openUploadForm = useCallback(() => {
    if (attachAvailability?.kind !== "allowed" || readingLegacy.current || acting.current) return;
    fileReadSeq.current += 1;
    pendingRequest.current = undefined;
    setUploadState({
      kind: "open",
      file: null,
      prepared: null,
      readingFile: false,
      fileError: "",
      coverage: "unknown",
      submitting: false,
      submitError: "",
    });
  }, [attachAvailability]);

  const closeUploadForm = useCallback(() => {
    if (acting.current) return;
    fileReadSeq.current += 1;
    pendingRequest.current = undefined;
    setUploadState({ kind: "closed" });
  }, []);

  const selectFile = useCallback((nextFile: File | null) => {
    if (acting.current) return;
    const seq = (fileReadSeq.current += 1);
    pendingRequest.current = undefined;

    if (nextFile === null) {
      setUploadState((prev) =>
        prev.kind === "open"
          ? { ...prev, file: null, prepared: null, readingFile: false, fileError: "", submitError: "" }
          : prev,
      );
      return;
    }

    setUploadState((prev) =>
      prev.kind === "open"
        ? { ...prev, file: nextFile, prepared: null, readingFile: true, fileError: "", submitError: "" }
        : prev,
    );

    void readProwlerReportFile(nextFile).then((result) => {
      if (seq !== fileReadSeq.current || lifetime.current?.signal.aborted) return;
      setUploadState((prev) => {
        if (prev.kind !== "open") return prev;
        if (!result.ok) {
          return {
            ...prev,
            prepared: null,
            readingFile: false,
            fileError: result.message,
            submitError: "",
          };
        }
        return {
          ...prev,
          prepared: {
            fileName: result.fileName,
            byteLength: result.byteLength,
            report: result.report,
          },
          readingFile: false,
          fileError: "",
          submitError: "",
        };
      });
    });
  }, []);

  const selectCoverage = useCallback((coverage: ReportedCoverage) => {
    if (acting.current) return;
    setUploadState((prev) =>
      prev.kind === "open" ? { ...prev, coverage, submitError: "" } : prev,
    );
  }, []);

  const submitUpload = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (
      !signal
      || signal.aborted
      || acting.current
      || readingLegacy.current
      || uploadState.kind !== "open"
      || attachAvailability?.kind !== "allowed"
      || uploadState.readingFile
    ) {
      return;
    }

    if (!uploadState.prepared) {
      setUploadState((prev) =>
        prev.kind === "open" && !prev.fileError
          ? {
              ...prev,
              fileError: "Select an original UTF-8 Prowler JSON-OCSF report file before submitting.",
            }
          : prev,
      );
      return;
    }

    const { report } = uploadState.prepared;
    const { coverage } = uploadState;
    const { configuredAccountId } = attachAvailability;

    acting.current = true;
    setUploadState((prev) =>
      prev.kind === "open" ? { ...prev, submitting: true, submitError: "" } : prev,
    );

    const retryKey = prowlerRetryKey(id, revision, coverage, report);
    if (pendingRequest.current?.key !== retryKey) {
      pendingRequest.current = { key: retryKey, requestId: createRequestId() };
    }
    const requestId = pendingRequest.current.requestId;

    try {
      const result = await attachProwlerEvidence(
        stableAccess,
        id,
        revision,
        { report, coverage },
        requestId,
        withRequestTimeout(signal),
        configuredAccountId,
      );
      if (signal.aborted) return;

      pendingRequest.current = undefined;
      fileReadSeq.current += 1;
      setListState((prev) =>
        prev.kind === "ready"
          ? {
              ...prev,
              page: {
                ...prev.page,
                evidence: mergeProwlerEvidence(prev.page.evidence, [result.evidence]),
              },
            }
          : prev,
      );
      setUploadState({ kind: "closed" });
      toast.done(
        result.status === 201
          ? `Prowler scanner result attached to control revision ${revision}.`
          : "Prowler scanner result already recorded for this request.",
      );
    } catch (failure) {
      if (signal.aborted) return;

      if (
        failure instanceof ControlScopeError
        || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403))
      ) {
        if (handleAccessError(failure)) return;
        pendingRequest.current = undefined;
        setUploadState({ kind: "closed" });
        setListState({
          kind: "scope_unavailable",
          reason:
            failure instanceof ApiError && (failure.status === 401 || failure.status === 403)
              ? "unauthorized"
              : "control_unavailable",
        });
        return;
      }

      const mapped = mapProwlerAttachError(failure, configuredAccountId, revision);
      if (mapped.kind === "revision_changed") {
        pendingRequest.current = undefined;
        onStaleControlRef.current();
        setUploadState({ kind: "closed" });
        setReloadError("");
        return;
      }

      if (mapped.kind === "scope_disabled") {
        try {
          const refreshed = await listProwlerEvidence(stableAccess, id, null, withRequestTimeout(signal));
          if (signal.aborted) return;
          if (refreshed.evidence.some((item) => item.controlRevision > effectiveCurrentRevisionRef.current)) {
            pendingRequest.current = undefined;
            onStaleControlRef.current();
            setListState({ kind: "ready", page: refreshed, pagingStatus: "idle" });
            setUploadState({ kind: "closed" });
            setReloadError("");
            return;
          }
          if (refreshed.configuredAccountId === null) {
            pendingRequest.current = undefined;
            setLegacyDisabledMidSession(true);
            setListState({ kind: "ready", page: refreshed, pagingStatus: "idle" });
            setUploadState({ kind: "closed" });
            return;
          }
          setListState({ kind: "ready", page: refreshed, pagingStatus: "idle" });
          setUploadState((prev) =>
            prev.kind === "open"
              ? {
                  ...prev,
                  submitting: false,
                  submitError:
                    "Prowler import scope changed. Verify the configured AWS account and try again.",
                }
              : prev,
          );
          return;
        } catch (confirmFailure) {
          if (signal.aborted) return;
          if (
            confirmFailure instanceof ControlScopeError
            || (confirmFailure instanceof ApiError
              && (confirmFailure.status === 401
                || confirmFailure.status === 403
                || confirmFailure.status === 404))
          ) {
            if (handleAccessError(confirmFailure)) return;
            pendingRequest.current = undefined;
            setUploadState({ kind: "closed" });
            setListState({
              kind: "scope_unavailable",
              reason:
                confirmFailure instanceof ApiError
                && (confirmFailure.status === 401 || confirmFailure.status === 403)
                  ? "unauthorized"
                  : "control_unavailable",
            });
            return;
          }
          setUploadState((prev) =>
            prev.kind === "open"
              ? {
                  ...prev,
                  submitting: false,
                  submitError:
                    "Could not verify Prowler import availability. Retry with the same file to keep this request idempotent.",
                }
              : prev,
          );
          return;
        }
      }

      if (mapped.kind === "request_id_reused") {
        pendingRequest.current = undefined;
      }

      setUploadState((prev) =>
        prev.kind === "open"
          ? { ...prev, submitting: false, submitError: mapped.message }
          : prev,
      );
    } finally {
      if (!signal.aborted) {
        acting.current = false;
        setUploadState((prev) =>
          prev.kind === "open" && prev.submitting ? { ...prev, submitting: false } : prev,
        );
      }
    }
  }, [attachAvailability, handleAccessError, id, revision, stableAccess, toast, uploadState]);

  const reloadControl = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || acting.current || readingLegacy.current) return;
    acting.current = true;
    setReloading(true);
    setReloadError("");
    try {
      await onReloadControlRef.current(signal);
    } catch (failure) {
      if (!signal.aborted && !handleAccessError(failure)) {
        setReloadError("Could not load the current control revision.");
      }
    } finally {
      if (!signal.aborted) {
        acting.current = false;
        setReloading(false);
      }
    }
  }, [handleAccessError]);

  return {
    findingsState,
    findingsPageNumber,
    findingsHasMore,
    includeSuperseded,
    verificationState,
    loadFindings,
    goToFindingsPage,
    retryFindingsPage,
    changeIncludeSuperseded,
    openVerification,
    closeVerification,
    listState,
    legacyDisabledMidSession,
    uploadState,
    attachAvailability,
    effectiveCurrentRevision,
    revisionFilter,
    availableRevisions,
    visibleEvidence,
    reloading,
    reloadError,
    load: loadLegacy,
    changeRevisionFilter,
    openUploadForm,
    closeUploadForm,
    selectFile,
    selectCoverage,
    submitUpload,
    reloadControl,
  };
}
