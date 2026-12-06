import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isScopeFailure, merge } from "../program-scope/useScopeRecords";
import { migrationKeys } from "./queries";
import {
  getMigrationReport,
  listMigrations,
  MigrationApiError,
  newMigrationRequestId,
  previewMigration,
  runMigration,
  type MigrationImportSummary,
  type MigrationOptions,
  type MigrationPreviewResponse,
  type MigrationReportResponse,
  type MigrationSourceLink,
  type MigrationUnresolvedItem,
} from "./transport";

function isAccessDenied(failure: unknown): boolean {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
}

/** Cursor-paged list of past workspace migrations (newest first) plus server storage limits. */
export function useMigrationList(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const queryKey = migrationKeys.list(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => listMigrations(access, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: !unavailable,
  });

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [onAccessChange, queryClient]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure) rejectScope(failure);
  }, [failure, rejectScope]);

  const data = unavailable ? undefined : query.data;
  const firstPage = data?.pages[0];
  const imports = useMemo<MigrationImportSummary[] | undefined>(() => {
    if (!data) return undefined;
    return data.pages.reduce<MigrationImportSummary[]>((items, next) => merge(items, next.imports), []);
  }, [data]);
  const nextBefore = data?.pages[data.pages.length - 1]?.nextBefore ?? null;
  const status = unavailable
    ? "unavailable"
    : query.isFetchingNextPage || (query.isFetching && !data)
      ? "loading"
      : query.isError && !query.isFetchNextPageError ? "error" : data ? "ready" : "loading";

  return {
    status,
    busy: query.isFetching,
    loadingMore: query.isFetchingNextPage,
    pagingError: query.isFetchNextPageError,
    imports,
    nextBefore,
    settings: firstPage ? {
      documentStorageAvailable: firstPage.documentStorageAvailable,
      maxArchiveBytes: firstPage.maxArchiveBytes,
      maxEvidenceFileBytes: firstPage.maxEvidenceFileBytes,
      allowedEvidenceTypes: firstPage.allowedEvidenceTypes,
    } : undefined,
    retry: () => {
      if (!query.isFetching && !unavailable) void query.refetch();
    },
    loadMore: () => {
      if (!query.isFetching && !unavailable && nextBefore) void query.fetchNextPage();
    },
  } as const;
}

/** Reads one persisted migration report and supports loading older link/unresolved pages. */
export function useMigrationReport(
  access: WorkspaceAccess,
  importId: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const [extraLinks, setExtraLinks] = useState<MigrationSourceLink[]>([]);
  const [extraUnresolved, setExtraUnresolved] = useState<MigrationUnresolvedItem[]>([]);
  const [nextLinkCursor, setNextLinkCursor] = useState<string | null | undefined>(undefined);
  const [nextUnresolvedCursor, setNextUnresolvedCursor] = useState<string | null | undefined>(undefined);
  const [loadingLinks, setLoadingLinks] = useState(false);
  const [loadingUnresolved, setLoadingUnresolved] = useState(false);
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
    setExtraLinks([]);
    setExtraUnresolved([]);
    setNextLinkCursor(undefined);
    setNextUnresolvedCursor(undefined);
    setLoadingLinks(false);
    setLoadingUnresolved(false);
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
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [failure, notFound, onAccessChange, queryClient]);

  const base = unavailable || notFound ? undefined : query.data;
  const sourceLinks = useMemo(() => {
    if (!base) return [];
    const byId = new Map<string, MigrationSourceLink>();
    for (const item of [...base.sourceLinks, ...extraLinks]) byId.set(item.id, item);
    return [...byId.values()];
  }, [base, extraLinks]);
  const unresolvedItems = useMemo(() => {
    if (!base) return [];
    const byId = new Map<string, MigrationUnresolvedItem>();
    for (const item of [...base.unresolvedItems, ...extraUnresolved]) byId.set(item.id, item);
    return [...byId.values()];
  }, [base, extraUnresolved]);
  const afterLinkId = nextLinkCursor === undefined ? (base?.nextAfterLinkId ?? null) : nextLinkCursor;
  const afterUnresolvedId = nextUnresolvedCursor === undefined ? (base?.nextAfterUnresolvedId ?? null) : nextUnresolvedCursor;

  const loadMoreLinks = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!importId || !afterLinkId || !signal || loadingLinks || exportInFlight.current) return;
    setLoadingLinks(true);
    setPagingError(null);
    try {
      const next = await getMigrationReport(access, importId, { afterLinkId }, signal);
      if (signal.aborted) return;
      setExtraLinks((current) => [...current, ...next.sourceLinks]);
      setNextLinkCursor((current) => (current === null ? null : next.nextAfterLinkId));
    } catch (error) {
      if (signal.aborted) return;
      if (isAccessDenied(error)) {
        setUnavailable(true);
        onAccessChange(error instanceof ApiError ? error : undefined);
      } else {
        setPagingError("links");
      }
    } finally {
      if (!signal.aborted) setLoadingLinks(false);
    }
  }, [access, afterLinkId, importId, loadingLinks, onAccessChange]);

  const loadMoreUnresolved = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!importId || !afterUnresolvedId || !signal || loadingUnresolved || exportInFlight.current) return;
    setLoadingUnresolved(true);
    setPagingError(null);
    try {
      const next = await getMigrationReport(access, importId, { afterUnresolvedId }, signal);
      if (signal.aborted) return;
      setExtraUnresolved((current) => [...current, ...next.unresolvedItems]);
      setNextUnresolvedCursor((current) => (current === null ? null : next.nextAfterUnresolvedId));
    } catch (error) {
      if (signal.aborted) return;
      if (isAccessDenied(error)) {
        setUnavailable(true);
        onAccessChange(error instanceof ApiError ? error : undefined);
      } else {
        setPagingError("unresolved");
      }
    } finally {
      if (!signal.aborted) setLoadingUnresolved(false);
    }
  }, [access, afterUnresolvedId, importId, loadingUnresolved, onAccessChange]);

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
      sourceLinks.map((item) => [item.id, item]),
    );
    const unresolvedById = new Map<string, MigrationUnresolvedItem>(
      unresolvedItems.map((item) => [item.id, item]),
    );
    let linkCursor = afterLinkId;
    let unresolvedCursor = afterUnresolvedId;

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
    const fetchedLinks: MigrationSourceLink[] = [];
    const fetchedUnresolved: MigrationUnresolvedItem[] = [];
    let linksAdvanced = false;
    let unresolvedAdvanced = false;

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
            fetchedLinks.push(link);
          }
          linkCursor = page.nextAfterLinkId;
          linksAdvanced = true;
        }
        if (requestUnresolvedCursor) {
          for (const item of page.unresolvedItems) {
            unresolvedById.set(item.id, item);
            fetchedUnresolved.push(item);
          }
          unresolvedCursor = page.nextAfterUnresolvedId;
          unresolvedAdvanced = true;
        }
      }

      if (linksAdvanced) {
        setExtraLinks((current) => [...current, ...fetchedLinks]);
        setNextLinkCursor(linkCursor);
      }
      if (unresolvedAdvanced) {
        setExtraUnresolved((current) => [...current, ...fetchedUnresolved]);
        setNextUnresolvedCursor(unresolvedCursor);
      }
      setPagingError(null);

      return {
        import: base.import,
        sourceLinks: [...linksById.values()],
        unresolvedItems: [...unresolvedById.values()],
      };
    } catch (error) {
      if (signal.aborted) return null;
      if (linksAdvanced) {
        setExtraLinks((current) => [...current, ...fetchedLinks]);
        setNextLinkCursor(linkCursor);
      }
      if (unresolvedAdvanced) {
        setExtraUnresolved((current) => [...current, ...fetchedUnresolved]);
        setNextUnresolvedCursor(unresolvedCursor);
      }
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
  }, [access, afterLinkId, afterUnresolvedId, base, importId, onAccessChange, queryClient, sourceLinks, unresolvedItems]);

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
      nextAfterLinkId: afterLinkId,
      nextAfterUnresolvedId: afterUnresolvedId,
    } : undefined,
    loadingLinks,
    loadingUnresolved,
    pagingError,
    exporting,
    exportError,
    retry: () => {
      if (!query.isFetching && !unavailable) void query.refetch();
    },
    loadMoreLinks,
    loadMoreUnresolved,
    loadCompleteReport,
    clearExportError,
  } as const;
}

/** Manages dry-run rehearsal preview and confirmed import execution with stable retry request IDs. */
export function useMigrationRehearsal(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const lifetime = useRef<AbortController | null>(null);
  const requestIdRef = useRef<string>(newMigrationRequestId());

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    requestIdRef.current = newMigrationRequestId();
    return () => controller.abort();
  }, [access]);

  const previewMutation = useMutation<MigrationPreviewResponse, unknown, { file: File; options: MigrationOptions }>({
    mutationFn: ({ file, options }) => previewMigration(access, file, options, lifetime.current?.signal ?? new AbortController().signal),
    onSuccess: () => {
      requestIdRef.current = newMigrationRequestId();
    },
    onError: (failure) => {
      if (isAccessDenied(failure)) onAccessChange(failure instanceof ApiError ? failure : undefined);
    },
  });

  const confirmMutation = useMutation<
    { status: 200 | 201; report: MigrationReportResponse },
    unknown,
    { file: File; options: MigrationOptions; expectedArchiveDigest: string }
  >({
    mutationFn: ({ file, options, expectedArchiveDigest }) => runMigration(
      access,
      file,
      options,
      expectedArchiveDigest,
      requestIdRef.current,
      lifetime.current?.signal ?? new AbortController().signal,
    ),
    onSuccess: ({ report }) => {
      requestIdRef.current = newMigrationRequestId();
      queryClient.setQueryData(migrationKeys.report(access, report.import.id), report);
      void queryClient.invalidateQueries({ queryKey: migrationKeys.list(access), exact: true });
    },
    onError: (failure) => {
      if (isAccessDenied(failure)) {
        onAccessChange(failure instanceof ApiError ? failure : undefined);
        return;
      }
      if (failure instanceof MigrationApiError && (failure.code === "request_id_reused" || failure.code === "archive_digest_mismatch")) {
        requestIdRef.current = newMigrationRequestId();
      }
    },
  });

  const resetRequestId = useCallback(() => {
    requestIdRef.current = newMigrationRequestId();
  }, []);

  return {
    previewMutation,
    confirmMutation,
    resetRequestId,
  } as const;
}
