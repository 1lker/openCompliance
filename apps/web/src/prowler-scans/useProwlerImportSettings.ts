import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import {
  getProwlerImportSettings,
  listProwlerImportCatalog,
  prowlerRegisterKeys,
  updateProwlerImportSettings,
  type ProwlerCatalogReply,
  type ProwlerSettingsReply,
  type UpdateProwlerImportSettingsRequest,
} from "./prowlerRegisterTransport";

export type ProwlerSettingsLoadState =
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
 * Loads workspace Prowler import settings (`GET /api/prowler-imports/settings`),
 * lazily reads the Prowler check catalog (`GET /api/prowler-imports/catalog`) when the
 * settings editor opens, and saves changes via `PUT /api/prowler-imports/settings`.
 */
export function useProwlerImportSettings(
  access: WorkspaceAccess,
  loadCatalog: boolean,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const settingsQuery = useQuery<ProwlerSettingsReply>({
    queryKey: prowlerRegisterKeys.settings(access),
    queryFn: ({ signal }) => getProwlerImportSettings(access, signal),
  });

  const catalogQuery = useQuery<ProwlerCatalogReply>({
    queryKey: prowlerRegisterKeys.catalog(access),
    queryFn: ({ signal }) => listProwlerImportCatalog(access, signal),
    enabled: loadCatalog,
  });

  const settingsError = settingsQuery.error;
  const catalogError = catalogQuery.error;
  const authError = isAuthStatus(settingsError) ? settingsError : isAuthStatus(catalogError) ? catalogError : null;
  const scopeMismatch = settingsError instanceof ControlScopeError || catalogError instanceof ControlScopeError;
  const notFound = isNotFoundStatus(settingsError);

  useEffect(() => {
    if (authError) onAccessChangeRef.current(authError);
  }, [authError]);

  const unavailable = Boolean(authError) || scopeMismatch;
  const status: ProwlerSettingsLoadState = unavailable
    ? "unauthorized"
    : notFound
      ? "not_found"
      : settingsQuery.isError
        ? "error"
        : settingsQuery.data !== undefined
          ? "ready"
          : "loading";

  const retry = useCallback(() => {
    if (!settingsQuery.isFetching) void settingsQuery.refetch();
  }, [settingsQuery]);

  const retryCatalog = useCallback(() => {
    if (!catalogQuery.isFetching) void catalogQuery.refetch();
  }, [catalogQuery]);

  const save = useMutation<ProwlerSettingsReply, unknown, UpdateProwlerImportSettingsRequest>({
    mutationFn: (input) => updateProwlerImportSettings(access, input),
    onSuccess: (updated) => {
      queryClient.setQueryData(prowlerRegisterKeys.settings(access), updated);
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
    data: unavailable || notFound ? undefined : settingsQuery.data,
    loadedAt: settingsQuery.dataUpdatedAt > 0 ? settingsQuery.dataUpdatedAt : undefined,
    status,
    failure: unavailable || notFound ? null : settingsError,
    isFetching: settingsQuery.isFetching,
    retry,
    catalog: unavailable ? undefined : catalogQuery.data,
    catalogLoading: loadCatalog && catalogQuery.isLoading,
    catalogError: loadCatalog && !unavailable && catalogQuery.isError ? catalogError : null,
    retryCatalog,
    save,
  };
}
