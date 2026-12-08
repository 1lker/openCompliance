import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import {
  importProwlerScan,
  listProwlerScans,
  prowlerRegisterKeys,
  type ProwlerImportsListReply,
  type ProwlerScanImportResponse,
} from "./prowlerRegisterTransport";

export type ProwlerScansLoadState =
  | "loading"
  | "ready"
  | "error"
  | "not_found"
  | "unauthorized";

function isAuthStatus(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

function isNotFoundStatus(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

/**
 * Loads one cursor-addressed page of imported Prowler scans (`GET /api/prowler-imports`)
 * and owns the full-scan upload mutation (`POST /api/prowler-imports`).
 */
export function useProwlerScans(
  access: WorkspaceAccess,
  after: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const query = useQuery<ProwlerImportsListReply>({
    queryKey: prowlerRegisterKeys.listPage(access, after),
    queryFn: ({ signal }) => listProwlerScans(access, after, signal),
    placeholderData: keepPreviousData,
  });

  const error = query.error;
  const scopeMismatch = error instanceof ControlScopeError;
  const authError = isAuthStatus(error);
  const notFoundError = isNotFoundStatus(error);

  useEffect(() => {
    if (authError) onAccessChangeRef.current(error);
  }, [authError, error]);

  const unavailable = authError || scopeMismatch;
  const data = unavailable || notFoundError ? undefined : query.data;
  const current = unavailable || notFoundError || query.isPlaceholderData ? undefined : query.data;
  const settled = !query.isPlaceholderData && !query.isFetching;

  const status: ProwlerScansLoadState = unavailable
    ? "unauthorized"
    : notFoundError
      ? "not_found"
      : query.isError
        ? "error"
        : data !== undefined
          ? "ready"
          : "loading";

  const retry = useCallback(() => {
    if (!query.isFetching) void query.refetch();
  }, [query]);

  const invalidateAfterImport = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: prowlerRegisterKeys.lists(access) });
    // First scan import locks the workspace AWS account in settings.
    void queryClient.invalidateQueries({ queryKey: prowlerRegisterKeys.settings(access), exact: true });
  }, [access, queryClient]);

  const upload = useMutation<ProwlerScanImportResponse, unknown, File>({
    mutationFn: (file) => importProwlerScan(access, file),
    onSuccess: () => {
      invalidateAfterImport();
    },
    onError: (failure) => {
      if (isAuthStatus(failure)) {
        onAccessChangeRef.current(failure);
      } else if (failure instanceof ApiError && failure.status === 409) {
        void queryClient.invalidateQueries({ queryKey: prowlerRegisterKeys.settings(access), exact: true });
      }
    },
  });

  return {
    data,
    current,
    loadedAt: query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined,
    status,
    failure: unavailable || notFoundError ? null : error,
    settled,
    isFetching: query.isFetching,
    retry,
    upload,
    invalidateAfterImport,
  };
}
