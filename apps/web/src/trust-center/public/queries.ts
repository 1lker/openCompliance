import { queryOptions, useQuery } from "@tanstack/react-query";
import { useCallback } from "react";
import { isNotFoundError } from "../../shared/apiError";
import { isTransientFailure } from "../../data/queryClient";
import { embeddedPublicTrustCenter } from "./embedded";
import { loadPublicTrustCenter } from "./transport";
import type { PublicTrustCenterState } from "./types";

/** Query keys for anonymous public Trust Center reads, scoped by slug. */
export const publicTrustCenterKeys = {
  all: ["public-trust-center"] as const,
  bySlug: (slug: string) => [...publicTrustCenterKeys.all, slug] as const,
};

export function publicTrustCenterQuery(slug: string) {
  return queryOptions({
    queryKey: publicTrustCenterKeys.bySlug(slug),
    queryFn: ({ signal }) => loadPublicTrustCenter(slug, signal),
    retry: (failureCount, error) => failureCount < 1 && isTransientFailure(error),
  });
}

/** Loads the anonymous public Trust Center for `slug` and models loading, 404, error and ready states. */
export function usePublicTrustCenter(slug: string): PublicTrustCenterState {
  const trimmed = slug.trim();
  const query = useQuery({
    ...publicTrustCenterQuery(trimmed),
    enabled: trimmed.length > 0,
    initialData: () => embeddedPublicTrustCenter(trimmed)?.data,
    initialDataUpdatedAt: () => embeddedPublicTrustCenter(trimmed)?.readAt,
  });
  const { refetch } = query;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);

  if (trimmed.length === 0) return { kind: "not_found" };
  if (query.isError && isNotFoundError(query.error)) return { kind: "not_found" };
  if (query.data) {
    return {
      kind: "ready",
      data: query.data,
      refreshFailed: query.isError,
      loadedAt: query.dataUpdatedAt ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry,
      isFetching: query.isFetching,
    };
  }
  if (query.isError) {
    return { kind: "error", retry, isFetching: query.isFetching };
  }
  return { kind: "loading" };
}
