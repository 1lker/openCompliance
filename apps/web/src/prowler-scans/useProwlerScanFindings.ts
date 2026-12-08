import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import {
  canReadProwlerImports,
  getProwlerFindingVerification,
  listProwlerScanFindings,
  prowlerRecordKeys,
  type FindingVerificationReceipt,
  type ProwlerFindingsFilters,
  type ProwlerFindingsPage,
} from "./prowlerRecordTransport";

export type ProwlerFindingsState =
  | { kind: "unauthorized" }
  | { kind: "denied" }
  | { kind: "loading" }
  | { kind: "not_found"; message: string }
  | { kind: "conflict"; message: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; page: ProwlerFindingsPage };

export type ProwlerVerificationState =
  | { kind: "idle" }
  | { kind: "unauthorized" }
  | { kind: "denied" }
  | { kind: "loading" }
  | { kind: "not_found"; message: string }
  | { kind: "conflict"; message: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; receipt: FindingVerificationReceipt };

function isTerminalFindingsError(error: unknown): boolean {
  return error instanceof ControlScopeError
    || (error instanceof ApiError && (error.status === 401 || error.status === 403 || error.status === 404));
}

function classifyFindingsError(
  error: unknown,
  hasControlFilter: boolean,
): Exclude<ProwlerFindingsState, { kind: "loading" | "ready" }> {
  if (error instanceof ControlScopeError) return { kind: "unauthorized" };
  if (error instanceof ApiError) {
    if (error.status === 401) return { kind: "unauthorized" };
    if (error.status === 403) return { kind: "denied" };
    if (error.status === 404) {
      return {
        kind: "not_found",
        message: hasControlFilter
          ? "The selected control or scan could not be found in this workspace."
          : "This scan's findings could not be found in this workspace.",
      };
    }
    if (error.status === 409) {
      return {
        kind: "conflict",
        message: "The scan findings could not be read because the workspace state changed. Try again.",
      };
    }
  }
  return {
    kind: "error",
    message: "Findings for this scan could not be loaded. Try again.",
  };
}

function classifyVerificationError(
  error: unknown,
): Exclude<ProwlerVerificationState, { kind: "idle" | "loading" | "ready" }> {
  if (error instanceof ControlScopeError) return { kind: "unauthorized" };
  if (error instanceof ApiError) {
    if (error.status === 401) return { kind: "unauthorized" };
    if (error.status === 403) return { kind: "denied" };
    if (error.status === 404 || error.status === 400) {
      return {
        kind: "not_found",
        message: "The verification receipt for this finding was not found in this workspace.",
      };
    }
    if (error.status === 409) {
      return {
        kind: "conflict",
        message: "The finding verification state changed while reading. Try again.",
      };
    }
  }
  return {
    kind: "error",
    message: "The offline verification receipt could not be loaded. Try again.",
  };
}

function filterFingerprint(filters: ProwlerFindingsFilters): string {
  return JSON.stringify([
    filters.checkId ?? "",
    filters.region ?? "",
    filters.service ?? "",
    filters.verdict ?? "",
    filters.suppressed === null ? "" : String(filters.suppressed),
    filters.controlId ?? "",
  ]);
}

export function useProwlerScanFindings(
  access: WorkspaceAccess,
  scanId: string,
  filters: ProwlerFindingsFilters,
  after: string | null,
  enabled: boolean,
  onAfterChange: (nextAfter: string | null) => void,
  onAccessChange: (error?: ApiError) => void,
) {
  const admitted = canReadProwlerImports(access);
  const filtersKey = filterFingerprint(filters);

  // Track previous page cursors so Back returns to the exact preceding page.
  const [cursorHistory, setCursorHistory] = useState<string[]>(() => (after ? [after] : []));

  useEffect(() => {
    setCursorHistory(after ? [after] : []);
  }, [scanId, filtersKey]);

  useEffect(() => {
    setCursorHistory((prev) => {
      if (!after) return prev.length === 0 ? prev : [];
      const existingIndex = prev.lastIndexOf(after);
      if (existingIndex >= 0) {
        return existingIndex === prev.length - 1 ? prev : prev.slice(0, existingIndex + 1);
      }
      return [...prev, after];
    });
  }, [after]);

  const query = useQuery({
    queryKey: prowlerRecordKeys.findings(access, scanId, filters, after),
    queryFn: ({ signal }) => listProwlerScanFindings(access, scanId, filters, after, signal),
    enabled: admitted && enabled && scanId.trim().length > 0,
  });

  useEffect(() => {
    const error = query.error;
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      onAccessChange(error);
    }
  }, [query.error, onAccessChange]);

  const terminalError = query.isError && isTerminalFindingsError(query.error);
  const pageData = terminalError ? undefined : query.data;

  const pageNumber = cursorHistory.length + 1;
  const nextAfter = pageData?.nextAfter ?? null;
  const hasMore = Boolean(nextAfter);

  const goToPage = useCallback(
    (targetPage: number) => {
      if (targetPage > pageNumber && nextAfter) {
        setCursorHistory((prev) => [...prev, nextAfter]);
        onAfterChange(nextAfter);
      } else if (targetPage < pageNumber) {
        const nextHistory = cursorHistory.slice(0, Math.max(targetPage - 1, 0));
        setCursorHistory(nextHistory);
        onAfterChange(nextHistory.at(-1) ?? null);
      }
    },
    [cursorHistory, nextAfter, onAfterChange, pageNumber],
  );

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  let state: ProwlerFindingsState;
  if (!admitted) {
    state = { kind: "denied" };
  } else if (terminalError) {
    state = classifyFindingsError(query.error, Boolean(filters.controlId));
  } else if (pageData) {
    state = { kind: "ready", page: pageData };
  } else if (query.isError) {
    state = classifyFindingsError(query.error, Boolean(filters.controlId));
  } else {
    state = { kind: "loading" };
  }

  const refreshError = !terminalError && pageData && query.isError
    ? classifyFindingsError(query.error, Boolean(filters.controlId))
    : null;

  return {
    state,
    refreshError,
    isFetching: query.isFetching,
    pageNumber,
    hasMore,
    goToPage,
    retry,
  };
}

export function useProwlerFindingVerification(
  access: WorkspaceAccess,
  scanId: string,
  findingId: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  const admitted = canReadProwlerImports(access);
  const active = admitted && scanId.trim().length > 0 && Boolean(findingId);

  const query = useQuery({
    queryKey: prowlerRecordKeys.verification(access, scanId, findingId ?? ""),
    queryFn: ({ signal }) => getProwlerFindingVerification(scanId, findingId!, signal),
    enabled: active,
  });

  useEffect(() => {
    const error = query.error;
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      onAccessChange(error);
    }
  }, [query.error, onAccessChange]);

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  const terminalError = query.isError && isTerminalFindingsError(query.error);
  const receiptData = terminalError ? undefined : query.data;

  let state: ProwlerVerificationState;
  if (!findingId) {
    state = { kind: "idle" };
  } else if (!admitted) {
    state = { kind: "denied" };
  } else if (terminalError) {
    state = classifyVerificationError(query.error);
  } else if (receiptData) {
    state = { kind: "ready", receipt: receiptData };
  } else if (query.isError) {
    state = classifyVerificationError(query.error);
  } else {
    state = { kind: "loading" };
  }

  return {
    state,
    isFetching: query.isFetching,
    retry,
  };
}
