import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { invalidateControlData } from "../controls/useControlRegister";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { invalidatePolicyData } from "../policies/queries";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import type { MigrationLimitSettings } from "./labels";
import { migrationKeys } from "./queries";
import {
  deleteMigrationUpload,
  getMigrationReport,
  listMigrations,
  previewMigration,
  runMigration,
  stageMigrationUpload,
  type MigrationArchiveSource,
  type MigrationImportSummary,
  type MigrationListPage,
  type MigrationOptions,
  type MigrationPreviewResponse,
  type MigrationReportResponse,
  type MigrationSourceLink,
  type MigrationUnresolvedItem,
  type MigrationUploadProgress,
  type SourcePlatform,
} from "./transport";

function isAccessDenied(failure: unknown): boolean {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
}

export function isAbortFailure(failure: unknown): boolean {
  return typeof failure === "object"
    && failure !== null
    && "name" in failure
    && (failure as { name?: unknown }).name === "AbortError";
}

/** Cursor-paged list of past workspace migrations (newest first) plus server storage limits. */
export function useMigrationList(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const family = migrationKeys.list(access);
  const paged = useCursorPagedQuery<MigrationListPage>({
    family,
    pageKey: (before) => [...family, before ?? "first"] as const,
    read: (before, signal) => listMigrations(access, before, signal),
    getNextCursor: (page) => page.nextBefore,
    isOutOfScope: isScopeFailure,
  });

  const data = paged.data;
  const pagingError = paged.status === "error" && paged.page > 1;
  const status = paged.unavailable
    ? "unavailable"
    : paged.status === "error" && !pagingError
      ? "error"
      : data
        ? "ready"
        : "loading";

  return {
    status,
    busy: paged.isFetching,
    pagingError,
    imports: data?.imports,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    settings: data ? {
      documentStorageAvailable: data.documentStorageAvailable,
      maxArchiveBytes: data.maxArchiveBytes,
      maxChunkBytes: data.maxChunkBytes,
      maxStagedArchiveBytes: data.maxStagedArchiveBytes,
      maxEvidenceFileBytes: data.maxEvidenceFileBytes,
      allowedEvidenceTypes: data.allowedEvidenceTypes,
    } satisfies MigrationLimitSettings : undefined,
    retry: paged.retry,
    goTo: paged.goTo,
    onAccessChange,
  } as const;
}

type CursorPageSlice<Item> = {
  items: Item[];
  nextCursor: string | null;
};

/** Reads one persisted migration report with cursor-paged migrated links and unresolved items. */
export function useMigrationReport(
  access: WorkspaceAccess,
  importId: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const [linkPage, setLinkPage] = useState(1);
  const [linkPages, setLinkPages] = useState<Map<number, CursorPageSlice<MigrationSourceLink>>>(() => new Map());
  const [linkFailedTarget, setLinkFailedTarget] = useState<{ page: number; cursor: string } | null>(null);
  const [unresolvedPage, setUnresolvedPage] = useState(1);
  const [unresolvedPages, setUnresolvedPages] = useState<Map<number, CursorPageSlice<MigrationUnresolvedItem>>>(
    () => new Map(),
  );
  const [unresolvedFailedTarget, setUnresolvedFailedTarget] = useState<{ page: number; cursor: string } | null>(null);
  const [loadingLinks, setLoadingLinks] = useState(false);
  const [loadingUnresolved, setLoadingUnresolved] = useState(false);
  const [completeLinks, setCompleteLinks] = useState<MigrationSourceLink[] | null>(null);
  const [completeUnresolved, setCompleteUnresolved] = useState<MigrationUnresolvedItem[] | null>(null);
  const [pagingError, setPagingError] = useState<"links" | "unresolved" | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const exportInFlight = useRef(false);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    exportInFlight.current = false;
    setUnavailable(false);
    setLinkPage(1);
    setLinkPages(new Map());
    setLinkFailedTarget(null);
    setUnresolvedPage(1);
    setUnresolvedPages(new Map());
    setUnresolvedFailedTarget(null);
    setLoadingLinks(false);
    setLoadingUnresolved(false);
    setCompleteLinks(null);
    setCompleteUnresolved(null);
    setPagingError(null);
    setExporting(false);
    setExportError(false);
    return () => controller.abort();
  }, [access, importId]);

  const queryKey = importId ? migrationKeys.report(access, importId) : [...migrationKeys.all(access), "report", "none"] as const;
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => getMigrationReport(access, importId!, {}, signal),
    enabled: Boolean(importId) && !unavailable,
  });

  const failure = query.error;
  const notFound = failure instanceof ApiError && failure.status === 404;

  useLayoutEffect(() => {
    if (!failure || notFound) return;
    if (!isAccessDenied(failure)) return;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    if (failure instanceof ControlScopeError) onAccessChange();
  }, [failure, notFound, onAccessChange, queryClient]);

  const base = unavailable || notFound ? undefined : query.data;
  const currentLinkSlice: CursorPageSlice<MigrationSourceLink> | undefined = linkPage === 1
    ? (base ? { items: base.sourceLinks, nextCursor: base.nextAfterLinkId } : undefined)
    : linkPages.get(linkPage);
  const currentUnresolvedSlice: CursorPageSlice<MigrationUnresolvedItem> | undefined = unresolvedPage === 1
    ? (base ? { items: base.unresolvedItems, nextCursor: base.nextAfterUnresolvedId } : undefined)
    : unresolvedPages.get(unresolvedPage);

  const sourceLinks = currentLinkSlice?.items ?? base?.sourceLinks ?? [];
  const unresolvedItems = currentUnresolvedSlice?.items ?? base?.unresolvedItems ?? [];
  const hasMoreLinks = currentLinkSlice?.nextCursor !== null && currentLinkSlice?.nextCursor !== undefined;
  const hasMoreUnresolved = currentUnresolvedSlice?.nextCursor !== null && currentUnresolvedSlice?.nextCursor !== undefined;

  const fetchLinksPage = useCallback(async (targetPage: number, cursor: string) => {
    const signal = lifetime.current?.signal;
    if (!importId || !signal || loadingLinks || exportInFlight.current) return;
    setLoadingLinks(true);
    setPagingError(null);
    setLinkFailedTarget(null);
    try {
      const next = await getMigrationReport(access, importId, { afterLinkId: cursor }, signal);
      if (signal.aborted) return;
      setLinkPages((current) => {
        const updated = new Map(current);
        updated.set(targetPage, { items: next.sourceLinks, nextCursor: next.nextAfterLinkId });
        return updated;
      });
      setLinkPage(targetPage);
    } catch (error) {
      if (signal.aborted) return;
      if (isAccessDenied(error)) {
        setUnavailable(true);
        onAccessChange(error instanceof ApiError ? error : undefined);
      } else {
        setLinkFailedTarget({ page: targetPage, cursor });
        setPagingError("links");
      }
    } finally {
      if (!signal.aborted) setLoadingLinks(false);
    }
  }, [access, importId, loadingLinks, onAccessChange]);

  const goToLinksPage = useCallback((target: number) => {
    if (loadingLinks || exportInFlight.current || target < 1 || target === linkPage) return;
    if (target === 1 || linkPages.has(target)) {
      setPagingError((current) => (current === "links" ? null : current));
      setLinkFailedTarget(null);
      setLinkPage(target);
      return;
    }
    if (target === linkPage + 1 && currentLinkSlice?.nextCursor) {
      void fetchLinksPage(target, currentLinkSlice.nextCursor);
    }
  }, [currentLinkSlice, fetchLinksPage, linkPage, linkPages, loadingLinks]);

  const retryLinksPage = useCallback(() => {
    if (linkFailedTarget) {
      void fetchLinksPage(linkFailedTarget.page, linkFailedTarget.cursor);
    }
  }, [fetchLinksPage, linkFailedTarget]);

  const fetchUnresolvedPage = useCallback(async (targetPage: number, cursor: string) => {
    const signal = lifetime.current?.signal;
    if (!importId || !signal || loadingUnresolved || exportInFlight.current) return;
    setLoadingUnresolved(true);
    setPagingError(null);
    setUnresolvedFailedTarget(null);
    try {
      const next = await getMigrationReport(access, importId, { afterUnresolvedId: cursor }, signal);
      if (signal.aborted) return;
      setUnresolvedPages((current) => {
        const updated = new Map(current);
        updated.set(targetPage, { items: next.unresolvedItems, nextCursor: next.nextAfterUnresolvedId });
        return updated;
      });
      setUnresolvedPage(targetPage);
    } catch (error) {
      if (signal.aborted) return;
      if (isAccessDenied(error)) {
        setUnavailable(true);
        onAccessChange(error instanceof ApiError ? error : undefined);
      } else {
        setUnresolvedFailedTarget({ page: targetPage, cursor });
        setPagingError("unresolved");
      }
    } finally {
      if (!signal.aborted) setLoadingUnresolved(false);
    }
  }, [access, importId, loadingUnresolved, onAccessChange]);

  const goToUnresolvedPage = useCallback((target: number) => {
    if (loadingUnresolved || exportInFlight.current || target < 1 || target === unresolvedPage) return;
    if (target === 1 || unresolvedPages.has(target)) {
      setPagingError((current) => (current === "unresolved" ? null : current));
      setUnresolvedFailedTarget(null);
      setUnresolvedPage(target);
      return;
    }
    if (target === unresolvedPage + 1 && currentUnresolvedSlice?.nextCursor) {
      void fetchUnresolvedPage(target, currentUnresolvedSlice.nextCursor);
    }
  }, [currentUnresolvedSlice, fetchUnresolvedPage, loadingUnresolved, unresolvedPage, unresolvedPages]);

  const retryUnresolvedPage = useCallback(() => {
    if (unresolvedFailedTarget) {
      void fetchUnresolvedPage(unresolvedFailedTarget.page, unresolvedFailedTarget.cursor);
    }
  }, [fetchUnresolvedPage, unresolvedFailedTarget]);

  const clearExportError = useCallback(() => {
    setExportError(false);
  }, []);

  /**
   * Fetches every remaining page of migrated links and unresolved items before JSON export so an export
   * is never partial. Independently tracks both cursors so completing one list never resets the other.
   */
  const loadCompleteReport = useCallback(async (): Promise<{
    import: MigrationImportSummary;
    sourceLinks: MigrationSourceLink[];
    unresolvedItems: MigrationUnresolvedItem[];
  } | null> => {
    const controller = lifetime.current;
    const signal = controller?.signal;
    if (!importId || !base || !controller || !signal || signal.aborted || exportInFlight.current) {
      return null;
    }

    const linksById = new Map<string, MigrationSourceLink>(
      base.sourceLinks.map((item) => [item.id, item]),
    );
    const unresolvedById = new Map<string, MigrationUnresolvedItem>(
      base.unresolvedItems.map((item) => [item.id, item]),
    );
    let linkCursor = base.nextAfterLinkId;
    let unresolvedCursor = base.nextAfterUnresolvedId;

    if (!linkCursor && !unresolvedCursor) {
      setExportError(false);
      return {
        import: base.import,
        sourceLinks: [...linksById.values()],
        unresolvedItems: [...unresolvedById.values()],
      };
    }

    exportInFlight.current = true;
    setExporting(true);
    setExportError(false);
    const seenLinkCursors = new Set<string>();
    const seenUnresolvedCursors = new Set<string>();

    try {
      while (linkCursor || unresolvedCursor) {
        const requestLinkCursor = linkCursor;
        const requestUnresolvedCursor = unresolvedCursor;

        if (requestLinkCursor) {
          if (seenLinkCursors.has(requestLinkCursor)) {
            throw new Error("Migration report link cursor repeated");
          }
          seenLinkCursors.add(requestLinkCursor);
        }
        if (requestUnresolvedCursor) {
          if (seenUnresolvedCursors.has(requestUnresolvedCursor)) {
            throw new Error("Migration report unresolved cursor repeated");
          }
          seenUnresolvedCursors.add(requestUnresolvedCursor);
        }

        const page = await getMigrationReport(
          access,
          importId,
          {
            afterLinkId: requestLinkCursor,
            afterUnresolvedId: requestUnresolvedCursor,
          },
          signal,
        );
        if (signal.aborted) return null;

        if (requestLinkCursor) {
          for (const link of page.sourceLinks) {
            linksById.set(link.id, link);
          }
          linkCursor = page.nextAfterLinkId;
        }
        if (requestUnresolvedCursor) {
          for (const item of page.unresolvedItems) {
            unresolvedById.set(item.id, item);
          }
          unresolvedCursor = page.nextAfterUnresolvedId;
        }
      }

      setPagingError(null);
      const allLinks = [...linksById.values()];
      const allUnresolved = [...unresolvedById.values()];
      setCompleteLinks(allLinks);
      setCompleteUnresolved(allUnresolved);

      return {
        import: base.import,
        sourceLinks: allLinks,
        unresolvedItems: allUnresolved,
      };
    } catch (error) {
      if (signal.aborted) return null;
      if (isAccessDenied(error)) {
        setUnavailable(true);
        void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
        queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
        onAccessChange(error instanceof ApiError ? error : undefined);
      } else {
        setExportError(true);
      }
      return null;
    } finally {
      if (lifetime.current === controller) {
        exportInFlight.current = false;
        setExporting(false);
      }
    }
  }, [access, base, importId, onAccessChange, queryClient]);

  const status = unavailable
    ? "unavailable"
    : notFound
      ? "not_found"
      : query.isFetching && !base
        ? "loading"
        : query.isError ? "error" : base ? "ready" : "loading";

  return {
    status,
    report: base ? {
      ...base,
      sourceLinks,
      unresolvedItems,
      nextAfterLinkId: currentLinkSlice?.nextCursor ?? null,
      nextAfterUnresolvedId: currentUnresolvedSlice?.nextCursor ?? null,
    } : undefined,
    linkPage,
    hasMoreLinks,
    unresolvedPage,
    hasMoreUnresolved,
    detailSourceLinks: completeLinks ?? sourceLinks,
    detailUnresolvedItems: completeUnresolved ?? unresolvedItems,
    hasMoreDetailLinks: completeLinks === null && hasMoreLinks,
    hasMoreDetailUnresolved: completeUnresolved === null && hasMoreUnresolved,
    loadingLinks,
    loadingUnresolved,
    pagingError,
    exporting,
    exportError,
    retry: () => {
      if (!query.isFetching && !unavailable) void query.refetch();
    },
    goToLinksPage,
    retryLinksPage,
    goToUnresolvedPage,
    retryUnresolvedPage,
    loadCompleteReport,
    clearExportError,
  } as const;
}

type StagedUpload = {
  uploadId: string;
  file: File;
  sourcePlatform: SourcePlatform;
};

/** Manages dry-run rehearsal preview, chunked upload staging/cancellation, and confirmed import with stable retry request IDs. */
export function useMigrationRehearsal(
  access: WorkspaceAccess,
  settings: MigrationLimitSettings | undefined,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const lifetime = useRef<AbortController | null>(null);
  const activeOperation = useRef<AbortController | null>(null);
  const requestIdRef = useRef<string>(createRequestId());
  const stagedUploadRef = useRef<StagedUpload | null>(null);
  const settingsRef = useRef<MigrationLimitSettings | undefined>(settings);
  settingsRef.current = settings;
  const uploadPhaseRef = useRef<MigrationUploadProgress["phase"] | null>(null);
  const [uploadProgress, setUploadProgress] = useState<MigrationUploadProgress | null>(null);

  const updateUploadProgress = useCallback((next: MigrationUploadProgress | null) => {
    uploadPhaseRef.current = next?.phase ?? null;
    setUploadProgress(next);
  }, []);

  const clearStagedUpload = useCallback(() => {
    const staged = stagedUploadRef.current;
    if (!staged) return;
    stagedUploadRef.current = null;
    void deleteMigrationUpload(access, staged.uploadId);
  }, [access]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    requestIdRef.current = createRequestId();
    updateUploadProgress(null);
    return () => {
      activeOperation.current?.abort();
      activeOperation.current = null;
      uploadPhaseRef.current = null;
      controller.abort();
      const staged = stagedUploadRef.current;
      stagedUploadRef.current = null;
      if (staged) void deleteMigrationUpload(access, staged.uploadId);
    };
  }, [access, updateUploadProgress]);

  const startOperation = useCallback((): { controller: AbortController; signal: AbortSignal } => {
    activeOperation.current?.abort();
    const controller = new AbortController();
    activeOperation.current = controller;
    const baseSignal = lifetime.current?.signal;
    const signal = baseSignal ? AbortSignal.any([baseSignal, controller.signal]) : controller.signal;
    return { controller, signal };
  }, []);

  const finishOperation = useCallback((controller: AbortController) => {
    if (activeOperation.current === controller) {
      activeOperation.current = null;
      updateUploadProgress(null);
    } else if (activeOperation.current === null) {
      updateUploadProgress(null);
    }
  }, [updateUploadProgress]);

  const resolveChunkLimits = useCallback(async (signal: AbortSignal): Promise<{
    maxChunkBytes: number;
    maxStagedArchiveBytes: number | null;
  }> => {
    const current = settingsRef.current;
    if (current) {
      return {
        maxChunkBytes: current.maxChunkBytes,
        maxStagedArchiveBytes: current.maxStagedArchiveBytes,
      };
    }
    const cachedPage = queryClient.getQueryData<MigrationListPage>([...migrationKeys.list(access), "first"]);
    if (cachedPage) {
      return {
        maxChunkBytes: cachedPage.maxChunkBytes,
        maxStagedArchiveBytes: cachedPage.maxStagedArchiveBytes,
      };
    }
    const fetched = await listMigrations(access, null, signal);
    return {
      maxChunkBytes: fetched.maxChunkBytes,
      maxStagedArchiveBytes: fetched.maxStagedArchiveBytes,
    };
  }, [access, queryClient]);

  const prepareArchiveSource = useCallback(async (
    file: File,
    sourcePlatform: SourcePlatform,
    finalPhase: "previewing" | "importing",
    signal: AbortSignal,
  ): Promise<{ source: MigrationArchiveSource; reusedStaged: boolean }> => {
    const { maxChunkBytes, maxStagedArchiveBytes } = await resolveChunkLimits(signal);
    if (maxStagedArchiveBytes !== null && file.size > maxStagedArchiveBytes) {
      throw new ApiError(413, "archive_too_large");
    }
    if (file.size <= maxChunkBytes) {
      return { source: { kind: "file", file }, reusedStaged: false };
    }
    const totalChunks = Math.ceil(file.size / maxChunkBytes);
    const existing = stagedUploadRef.current;
    if (existing && existing.file === file && existing.sourcePlatform === sourcePlatform) {
      updateUploadProgress({
        phase: finalPhase,
        uploadedBytes: file.size,
        totalBytes: file.size,
        completedChunks: totalChunks,
        totalChunks,
      });
      return {
        source: { kind: "upload", uploadId: existing.uploadId, fileName: file.name },
        reusedStaged: true,
      };
    }
    clearStagedUpload();
    const session = await stageMigrationUpload(
      access,
      file,
      sourcePlatform,
      maxChunkBytes,
      signal,
      (progress) => {
        if (!signal.aborted) updateUploadProgress(progress);
      },
    );
    if (signal.aborted) {
      void deleteMigrationUpload(access, session.uploadId);
      throw new DOMException("Upload cancelled", "AbortError");
    }
    stagedUploadRef.current = { uploadId: session.uploadId, file, sourcePlatform };
    updateUploadProgress({
      phase: finalPhase,
      uploadedBytes: file.size,
      totalBytes: file.size,
      completedChunks: session.chunkCount,
      totalChunks: session.chunkCount,
    });
    return {
      source: { kind: "upload", uploadId: session.uploadId, fileName: file.name },
      reusedStaged: false,
    };
  }, [access, clearStagedUpload, resolveChunkLimits, updateUploadProgress]);

  const previewMutation = useMutation<MigrationPreviewResponse, unknown, { file: File; options: MigrationOptions }>({
    mutationFn: async ({ file, options }) => {
      const { controller, signal } = startOperation();
      try {
        const prepared = await prepareArchiveSource(file, options.sourcePlatform, "previewing", signal);
        try {
          const result = await previewMigration(access, prepared.source, options, signal);
          if (signal.aborted) throw new DOMException("Upload cancelled", "AbortError");
          return result;
        } catch (failure) {
          if (
            prepared.reusedStaged
            && failure instanceof ApiError
            && failure.status === 404
            && !signal.aborted
          ) {
            stagedUploadRef.current = null;
            const restaged = await prepareArchiveSource(file, options.sourcePlatform, "previewing", signal);
            const result = await previewMigration(access, restaged.source, options, signal);
            if (signal.aborted) throw new DOMException("Upload cancelled", "AbortError");
            return result;
          }
          throw failure;
        }
      } catch (failure) {
        if (controller.signal.aborted && !isAbortFailure(failure)) {
          throw new DOMException("Upload cancelled", "AbortError");
        }
        throw failure;
      } finally {
        finishOperation(controller);
      }
    },
    onSuccess: () => {
      requestIdRef.current = createRequestId();
    },
    onError: (failure) => {
      if (isAbortFailure(failure)) return;
      if (isAccessDenied(failure)) {
        stagedUploadRef.current = null;
        if (failure instanceof ControlScopeError) onAccessChange();
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        stagedUploadRef.current = null;
      }
    },
  });

  const confirmMutation = useMutation<
    { status: 200 | 201; report: MigrationReportResponse },
    unknown,
    { file: File; options: MigrationOptions; expectedArchiveDigest: string }
  >({
    mutationFn: async ({ file, options, expectedArchiveDigest }) => {
      const { controller, signal } = startOperation();
      try {
        const prepared = await prepareArchiveSource(file, options.sourcePlatform, "importing", signal);
        const importSignal = lifetime.current?.signal ?? signal;
        return await runMigration(
          access,
          prepared.source,
          options,
          expectedArchiveDigest,
          requestIdRef.current,
          importSignal,
        );
      } catch (failure) {
        if (controller.signal.aborted && !isAbortFailure(failure)) {
          throw new DOMException("Upload cancelled", "AbortError");
        }
        throw failure;
      } finally {
        finishOperation(controller);
      }
    },
    onSuccess: ({ report }) => {
      clearStagedUpload();
      requestIdRef.current = createRequestId();
      queryClient.setQueryData(migrationKeys.report(access, report.import.id), report);
      void queryClient.invalidateQueries({ queryKey: migrationKeys.list(access) });
      invalidateControlData(queryClient, access);
      invalidatePolicyData(queryClient, access);
    },
    onError: (failure) => {
      if (isAbortFailure(failure)) return;
      if (isAccessDenied(failure)) {
        stagedUploadRef.current = null;
        if (failure instanceof ControlScopeError) onAccessChange();
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        stagedUploadRef.current = null;
      }
      if (failure instanceof ApiError && (failure.code === "request_id_reused" || failure.code === "archive_digest_mismatch")) {
        requestIdRef.current = createRequestId();
      }
    },
  });

  const cancelActiveUpload = useCallback((): boolean => {
    if (uploadPhaseRef.current !== "uploading") return false;
    activeOperation.current?.abort();
    activeOperation.current = null;
    updateUploadProgress(null);
    clearStagedUpload();
    return true;
  }, [clearStagedUpload, updateUploadProgress]);

  const resetRequestId = useCallback(() => {
    requestIdRef.current = createRequestId();
  }, []);

  return {
    previewMutation,
    confirmMutation,
    uploadProgress,
    cancelActiveUpload,
    clearStagedUpload,
    resetRequestId,
  } as const;
}
