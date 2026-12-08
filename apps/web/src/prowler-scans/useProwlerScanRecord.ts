import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import {
  canReadProwlerImports,
  listProwlerCatalog,
  prowlerRecordKeys,
  readProwlerScanImport,
  type ProwlerCatalogResponse,
  type ProwlerScanImportDetailResponse,
} from "./prowlerRecordTransport";

export type ProwlerScanRecordState =
  | { kind: "unauthorized" }
  | { kind: "denied" }
  | { kind: "loading" }
  | { kind: "not_found" }
  | { kind: "conflict"; message: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; detail: ProwlerScanImportDetailResponse };

function isTerminalRecordError(error: unknown): boolean {
  return error instanceof ControlScopeError
    || (error instanceof ApiError && (error.status === 401 || error.status === 403 || error.status === 404));
}

function classifyDetailError(error: unknown): Exclude<ProwlerScanRecordState, { kind: "loading" | "ready" }> {
  if (error instanceof ControlScopeError) {
    return { kind: "unauthorized" };
  }
  if (error instanceof ApiError) {
    if (error.status === 401) return { kind: "unauthorized" };
    if (error.status === 403) return { kind: "denied" };
    if (error.status === 404 || error.status === 400) return { kind: "not_found" };
    if (error.status === 409) {
      return {
        kind: "conflict",
        message: "This Prowler scan changed before it could be read. Reload to view the current state.",
      };
    }
  }
  return {
    kind: "error",
    message: "The Prowler scan record could not be loaded. Try again.",
  };
}

export function useProwlerScanRecord(
  access: WorkspaceAccess,
  scanId: string,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const admitted = canReadProwlerImports(access);
  const validScanId = scanId.trim().length > 0;

  const detailQuery = useQuery({
    queryKey: prowlerRecordKeys.detail(access, scanId),
    queryFn: ({ signal }) => readProwlerScanImport(access, scanId, signal),
    enabled: admitted && validScanId,
  });

  const terminalError = detailQuery.isError && isTerminalRecordError(detailQuery.error);
  const detailData = terminalError ? undefined : detailQuery.data;
  const scannerVersion = detailData?.import.scannerVersion ?? null;

  // Supplementary catalog query used to populate known checks, services, and matched control titles.
  // A failure here never blocks the scan record itself.
  const catalogQuery = useQuery<ProwlerCatalogResponse>({
    queryKey: prowlerRecordKeys.catalog(access, scannerVersion),
    queryFn: ({ signal }) => listProwlerCatalog(access, scannerVersion, signal),
    enabled: admitted && detailData !== undefined && !terminalError,
    staleTime: 60_000,
  });
  const catalogTerminalError = catalogQuery.isError && isTerminalRecordError(catalogQuery.error);
  const catalog = catalogTerminalError ? null : (catalogQuery.data ?? null);

  useEffect(() => {
    const error = detailQuery.error;
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      onAccessChange(error);
    }
  }, [detailQuery.error, onAccessChange]);

  const retry = useCallback(() => {
    void detailQuery.refetch();
  }, [detailQuery]);

  const invalidateDetail = useCallback(() => {
    void queryClient.invalidateQueries({
      queryKey: prowlerRecordKeys.detail(access, scanId),
      exact: true,
    });
  }, [access, queryClient, scanId]);

  let state: ProwlerScanRecordState;
  if (!admitted) {
    state = { kind: "denied" };
  } else if (!validScanId) {
    state = { kind: "not_found" };
  } else if (terminalError) {
    state = classifyDetailError(detailQuery.error);
  } else if (detailData) {
    state = { kind: "ready", detail: detailData };
  } else if (detailQuery.isError) {
    state = classifyDetailError(detailQuery.error);
  } else {
    state = { kind: "loading" };
  }

  const refreshError = !terminalError && detailData && detailQuery.isError
    ? classifyDetailError(detailQuery.error)
    : null;

  return {
    state,
    refreshError,
    isFetching: detailQuery.isFetching,
    catalog,
    retry,
    invalidateDetail,
  };
}
