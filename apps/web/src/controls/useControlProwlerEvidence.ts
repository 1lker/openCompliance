import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  attachProwlerEvidence,
  createProwlerRequestId,
  listProwlerEvidence,
  mapProwlerAttachError,
  mergeProwlerEvidence,
  prowlerRetryKey,
  readProwlerReportFile,
  type ProwlerEvidence,
  type ProwlerEvidencePage,
  type ReportedCoverage,
} from "./prowlerEvidenceTransport";
import { ControlScopeError, type Control } from "./transport";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(10_000)]);

export type ProwlerScopeUnavailableReason =
  | "unauthorized"
  | "demo_workspace"
  | "control_unavailable";

export type ProwlerListState =
  | { kind: "loading" }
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
  const { workspaceId, memberId, role } = access;
  const stableAccess = useMemo<WorkspaceAccess>(
    () => ({ workspaceId, memberId, role }),
    [workspaceId, memberId, role],
  );
  const { id, revision } = control;
  const effectiveCurrentRevision = currentRevision ?? revision;

  const [listState, setListState] = useState<ProwlerListState>({ kind: "loading" });
  const [uploadState, setUploadState] = useState<ProwlerUploadState>({ kind: "closed" });
  const [revisionFilter, setRevisionFilter] = useState<ProwlerRevisionFilter>("all");
  const [announcement, setAnnouncement] = useState("");
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");

  const lifetime = useRef<AbortController | null>(null);
  const reading = useRef(false);
  const acting = useRef(false);
  const fileReadSeq = useRef(0);
  const pendingRequest = useRef<{ key: string; requestId: string } | undefined>(undefined);

  const onAccessErrorRef = useRef(onAccessError);
  const onStaleControlRef = useRef(onStaleControl);
  const onReloadControlRef = useRef(onReloadControl);
  const effectiveCurrentRevisionRef = useRef(effectiveCurrentRevision);

  useLayoutEffect(() => {
    onAccessErrorRef.current = onAccessError;
    onStaleControlRef.current = onStaleControl;
    onReloadControlRef.current = onReloadControl;
    effectiveCurrentRevisionRef.current = effectiveCurrentRevision;
  });

  const handleAccessError = useCallback((failure: unknown) => {
    if (!onAccessErrorRef.current(failure)) return false;
    lifetime.current?.abort();
    pendingRequest.current = undefined;
    fileReadSeq.current += 1;
    setUploadState({ kind: "closed" });
    setListState({
      kind: "scope_unavailable",
      reason:
        failure instanceof ApiError && (failure.status === 401 || failure.status === 403)
          ? "unauthorized"
          : "control_unavailable",
    });
    return true;
  }, []);

  const load = useCallback(
    async (before: string | null = null) => {
      const signal = lifetime.current?.signal;
      if (!signal || signal.aborted || reading.current || acting.current) return;
      if (stableAccess.role !== "operator") {
        setListState({ kind: "scope_unavailable", reason: "unauthorized" });
        return;
      }
      if (stableAccess.workspaceId === "demo") {
        setListState({ kind: "scope_unavailable", reason: "demo_workspace" });
        return;
      }

      reading.current = true;
      if (before === null) {
        setListState({ kind: "loading" });
      } else {
        setListState((prev) =>
          prev.kind === "ready" ? { ...prev, pagingStatus: "loading" } : prev,
        );
      }

      try {
        const next = await listProwlerEvidence(stableAccess, id, before, bounded(signal));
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
        if (signal.aborted || handleAccessError(failure)) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          setListState({ kind: "scope_unavailable", reason: "unauthorized" });
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          setListState({ kind: "scope_unavailable", reason: "control_unavailable" });
          return;
        }
        if (before !== null) {
          setListState((prev) =>
            prev.kind === "ready" ? { ...prev, pagingStatus: "error" } : prev,
          );
        } else {
          setListState({
            kind: "error",
            message: "Could not load Prowler scanner results.",
          });
        }
      } finally {
        if (!signal.aborted) reading.current = false;
      }
    },
    [handleAccessError, id, stableAccess],
  );

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    reading.current = false;
    acting.current = false;
    fileReadSeq.current += 1;
    pendingRequest.current = undefined;
    setUploadState({ kind: "closed" });
    setRevisionFilter("all");
    setAnnouncement("");
    setReloading(false);
    setReloadError("");
    void load(null);
    return () => {
      controller.abort();
    };
  }, [stableAccess, id, revision, load]);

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
    if (attachAvailability?.kind !== "allowed" || reading.current || acting.current) return;
    fileReadSeq.current += 1;
    pendingRequest.current = undefined;
    setAnnouncement("");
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
      || reading.current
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
      pendingRequest.current = { key: retryKey, requestId: createProwlerRequestId() };
    }
    const requestId = pendingRequest.current.requestId;

    try {
      const result = await attachProwlerEvidence(
        stableAccess,
        id,
        revision,
        { report, coverage },
        requestId,
        bounded(signal),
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
      setAnnouncement(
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
          const refreshed = await listProwlerEvidence(stableAccess, id, null, bounded(signal));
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
  }, [attachAvailability, handleAccessError, id, revision, stableAccess, uploadState]);

  const reloadControl = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || acting.current || reading.current) return;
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
    listState,
    uploadState,
    attachAvailability,
    effectiveCurrentRevision,
    revisionFilter,
    availableRevisions,
    visibleEvidence,
    announcement,
    reloading,
    reloadError,
    load,
    changeRevisionFilter,
    openUploadForm,
    closeUploadForm,
    selectFile,
    selectCoverage,
    submitUpload,
    reloadControl,
  };
}
