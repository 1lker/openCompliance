import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError, listControls, type Control } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { bounded } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../requestTimeout";
import {
  decideFrameworkSuggestion,
  isSuggestionsAuthFailure,
  listFrameworkSuggestions,
  newSuggestionRequestId,
  ProwlerSuggestionsApiError,
  ProwlerSuggestionsScopeError,
  type DecideSuggestionInput,
  type ProwlerFrameworkSuggestion,
  type ProwlerFrameworkSuggestionsPage,
  type SuggestionFilters,
} from "./prowlerSuggestionsTransport";

export const prowlerSuggestionKeys = {
  scanRoot: (access: WorkspaceAccess, scanId: string) =>
    ["prowler-framework-suggestions", ...sessionScopeKey(access), scanId] as const,
  family: (access: WorkspaceAccess, scanId: string, filters: SuggestionFilters) =>
    [
      "prowler-framework-suggestions",
      ...sessionScopeKey(access),
      scanId,
      filters.framework ?? "all",
      filters.status ?? "all",
    ] as const,
  page: (access: WorkspaceAccess, scanId: string, filters: SuggestionFilters, after: string | null) =>
    [
      "prowler-framework-suggestions",
      ...sessionScopeKey(access),
      scanId,
      filters.framework ?? "all",
      filters.status ?? "all",
      after ?? "first",
    ] as const,
  controls: (access: WorkspaceAccess) =>
    ["prowler-suggestion-controls", ...sessionScopeKey(access)] as const,
};

export type SuggestionsRegionState =
  | { kind: "loading" }
  | { kind: "unauthorized" }
  | { kind: "denied" }
  | { kind: "not_found" }
  | { kind: "unavailable" }
  | { kind: "error"; page?: ProwlerFrameworkSuggestionsPage }
  | { kind: "empty"; page: ProwlerFrameworkSuggestionsPage }
  | { kind: "ready"; page: ProwlerFrameworkSuggestionsPage };

type SuggestionsOutOfScopeKind = "unauthorized" | "denied" | "not_found" | "unavailable";

function classifyOutOfScope(error: unknown): SuggestionsOutOfScopeKind | null {
  if (error instanceof ApiError) {
    if (error.status === 401) return "unauthorized";
    if (error.status === 403) return "denied";
    if (error.status === 404) return "not_found";
  }
  if (error instanceof ProwlerSuggestionsScopeError) {
    return "unavailable";
  }
  return null;
}

export type ConfirmDecisionVariables = {
  suggestion: ProwlerFrameworkSuggestion;
  action: "confirm";
  control: Control;
};

export type DismissDecisionVariables = {
  suggestion: ProwlerFrameworkSuggestion;
  action: "dismiss";
};

export type DecisionVariables = ConfirmDecisionVariables | DismissDecisionVariables;

export type ConfirmControlsState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "authorization" }
  | { kind: "error" }
  | { kind: "empty" }
  | { kind: "ready"; controls: Control[] };

async function fetchAllWorkspaceControls(access: WorkspaceAccess, signal: AbortSignal): Promise<Control[]> {
  const controls: Control[] = [];
  const seenIds = new Set<string>();
  const seenCursors = new Set<string>();
  let cursor: string | null = null;

  while (true) {
    const page = await listControls(access, cursor, bounded(signal));
    for (const control of page.controls) {
      if (!seenIds.has(control.id)) {
        seenIds.add(control.id);
        controls.push(control);
      }
    }
    if (!page.nextBefore || seenCursors.has(page.nextBefore)) {
      return controls;
    }
    seenCursors.add(page.nextBefore);
    cursor = page.nextBefore;
  }
}

export function useProwlerFrameworkSuggestions({
  access,
  scanId,
  filters,
  after,
  onAfterChange,
  onAccessChange,
  onDecisionRecorded,
}: {
  access: WorkspaceAccess;
  scanId: string;
  filters: SuggestionFilters;
  after: string | null;
  onAfterChange: (nextAfter: string | null) => void;
  onAccessChange: (error?: ApiError) => void;
  onDecisionRecorded?: () => void;
}) {
  const queryClient = useQueryClient();
  const requestsRef = useRef(new Map<string, string>());
  const [knownControlTitles, setKnownControlTitles] = useState<Record<string, string>>({});

  const family = useMemo(
    () => prowlerSuggestionKeys.family(access, scanId, filters),
    [access, scanId, filters.framework, filters.status],
  );
  const familyKeyString = JSON.stringify(family);

  const [withdrawnScope, setWithdrawnScope] = useState<{
    scope: string;
    kind: SuggestionsOutOfScopeKind;
  } | null>(null);

  const activeWithdrawn = withdrawnScope?.scope === familyKeyString ? withdrawnScope.kind : null;

  // Track visited page cursors for the current filter family so Previous moves cleanly across
  // pages and reloading directly on page 2 (`?suggestionsAfter=<cursor>`) stays on page 2.
  const [historyState, setHistoryState] = useState<{ scope: string; cursors: string[] }>(() => ({
    scope: familyKeyString,
    cursors: after ? [after] : [],
  }));

  const cursorHistory = useMemo(() => {
    const base = historyState.scope === familyKeyString ? historyState.cursors : [];
    if (!after) return [];
    const existingIndex = base.lastIndexOf(after);
    if (existingIndex >= 0) return base.slice(0, existingIndex + 1);
    return [...base, after];
  }, [after, familyKeyString, historyState.cursors, historyState.scope]);

  useEffect(() => {
    setHistoryState((prev) => {
      const base = prev.scope === familyKeyString ? prev.cursors : [];
      let nextCursors: string[];
      if (!after) {
        nextCursors = [];
      } else {
        const existingIndex = base.lastIndexOf(after);
        nextCursors = existingIndex >= 0 ? base.slice(0, existingIndex + 1) : [...base, after];
      }
      if (
        prev.scope === familyKeyString
        && prev.cursors.length === nextCursors.length
        && prev.cursors.every((value, index) => value === nextCursors[index])
      ) {
        return prev;
      }
      return { scope: familyKeyString, cursors: nextCursors };
    });
  }, [after, familyKeyString]);

  const pageKey = useCallback(
    (cursor: string | null) => prowlerSuggestionKeys.page(access, scanId, filters, cursor),
    [access, scanId, filters.framework, filters.status],
  );

  const query = useQuery<ProwlerFrameworkSuggestionsPage>({
    queryKey: pageKey(after),
    queryFn: ({ signal }) => listFrameworkSuggestions(access, scanId, filters, after, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: activeWithdrawn === null,
  });

  const errorOutOfScope = query.isError ? classifyOutOfScope(query.error) : null;
  const outOfScopeKind = activeWithdrawn ?? errorOutOfScope;

  const keptRef = useRef<{ scope: string; cursor: string | null; page: ProwlerFrameworkSuggestionsPage } | undefined>(
    undefined,
  );
  if (outOfScopeKind !== null) {
    keptRef.current = undefined;
  } else if (query.data !== undefined && !query.isPlaceholderData) {
    keptRef.current = { scope: familyKeyString, cursor: after, page: query.data };
  }

  useLayoutEffect(() => {
    if (!errorOutOfScope || activeWithdrawn !== null) return;
    keptRef.current = undefined;
    setWithdrawnScope({ scope: familyKeyString, kind: errorOutOfScope });
    void queryClient.cancelQueries({ queryKey: family });
    queryClient.removeQueries({ queryKey: family, type: "inactive" });
  }, [activeWithdrawn, errorOutOfScope, family, familyKeyString, queryClient]);

  useEffect(() => {
    if (activeWithdrawn === null) return;
    void queryClient.cancelQueries({ queryKey: family });
    queryClient.removeQueries({ queryKey: family });
  }, [activeWithdrawn, family, queryClient]);

  const keptForScope = outOfScopeKind === null && keptRef.current?.scope === familyKeyString
    ? keptRef.current
    : undefined;
  const shownPage = outOfScopeKind !== null
    ? undefined
    : query.data !== undefined && (!query.isPlaceholderData || keptForScope !== undefined)
      ? query.data
      : query.isError
        ? keptForScope?.page
        : undefined;
  const currentPage = outOfScopeKind !== null || query.isPlaceholderData ? undefined : query.data;
  const nextAfter = currentPage?.nextAfter ?? null;
  const settled = !query.isPlaceholderData && !query.isFetching;
  const pageNumber = cursorHistory.length + 1;

  const goTo = useCallback(
    (target: number) => {
      if (!settled) return;
      if (target > pageNumber && nextAfter !== null) {
        onAfterChange(nextAfter);
      } else if (target < pageNumber) {
        const nextHistory = cursorHistory.slice(0, Math.max(0, target - 1));
        onAfterChange(nextHistory.at(-1) ?? null);
      }
    },
    [cursorHistory, nextAfter, onAfterChange, pageNumber, settled],
  );

  const retry = useCallback(() => {
    if (outOfScopeKind === null && !query.isFetching) {
      void query.refetch();
    }
  }, [outOfScopeKind, query]);

  const refetch = useCallback(() => {
    void query.refetch();
  }, [query]);

  const decideMutation = useMutation({
    mutationFn: async (variables: DecisionVariables) => {
      const requestKey = variables.action === "dismiss"
        ? `dismiss:${variables.suggestion.id}`
        : `confirm:${variables.suggestion.id}:${variables.control.id}:${variables.control.revision}`;
      const requestId = requestsRef.current.get(requestKey) ?? newSuggestionRequestId();
      requestsRef.current.set(requestKey, requestId);

      const input: DecideSuggestionInput = variables.action === "dismiss"
        ? { decision: "dismiss", requestId }
        : {
          decision: "confirm",
          requestId,
          controlId: variables.control.id,
          expectedRevision: variables.control.revision,
          packFramework: variables.suggestion.suggestedPackFramework,
          packEdition: variables.suggestion.suggestedPackEdition,
          requirementIdentifier: variables.suggestion.suggestedRequirementIdentifier,
        };

      const controller = new AbortController();
      const response = await decideFrameworkSuggestion(
        access,
        scanId,
        variables.suggestion.id,
        input,
        withRequestTimeout(controller.signal),
      );
      requestsRef.current.delete(requestKey);
      return response.suggestion;
    },
    onSuccess: (updated, variables) => {
      if (variables.action === "confirm") {
        setKnownControlTitles((current) => ({
          ...current,
          [variables.control.id]: variables.control.title,
        }));
      }

      const activeKey = pageKey(after);
      const matchesStatusFilter = !filters.status || filters.status === updated.status;

      const patchPage = (existing: ProwlerFrameworkSuggestionsPage): ProwlerFrameworkSuggestionsPage => ({
        ...existing,
        suggestions: matchesStatusFilter
          ? existing.suggestions.map((item) => (item.id === updated.id ? updated : item))
          : existing.suggestions.filter((item) => item.id !== updated.id),
      });

      queryClient.setQueryData<ProwlerFrameworkSuggestionsPage>(activeKey, (existing) =>
        existing ? patchPage(existing) : existing);
      if (keptRef.current && keptRef.current.scope === familyKeyString && keptRef.current.cursor === after) {
        keptRef.current = { ...keptRef.current, page: patchPage(keptRef.current.page) };
      }

      void queryClient.invalidateQueries({
        queryKey: prowlerSuggestionKeys.scanRoot(access, scanId),
      });
      onDecisionRecorded?.();
    },
    onError: (error) => {
      if (isSuggestionsAuthFailure(error)) {
        onAccessChange(error);
        return;
      }
      if (error instanceof ProwlerSuggestionsScopeError) {
        onAccessChange();
        return;
      }
      if (error instanceof ProwlerSuggestionsApiError && error.status === 409) {
        if (error.code === "suggestion_already_decided") {
          void queryClient.invalidateQueries({
            queryKey: prowlerSuggestionKeys.scanRoot(access, scanId),
          });
          onDecisionRecorded?.();
        } else if (error.code === "revision_changed") {
          void queryClient.invalidateQueries({
            queryKey: prowlerSuggestionKeys.controls(access),
          });
        }
      }
    },
  });

  const state = useMemo<SuggestionsRegionState>(() => {
    if (outOfScopeKind !== null) {
      return { kind: outOfScopeKind };
    }
    if (query.isError) {
      return { kind: "error", page: shownPage };
    }
    if (query.isPending || !shownPage) {
      return { kind: "loading" };
    }
    if (shownPage.suggestions.length === 0) {
      return { kind: "empty", page: shownPage };
    }
    return { kind: "ready", page: shownPage };
  }, [outOfScopeKind, query.isError, query.isPending, shownPage]);

  return {
    state,
    pageNumber,
    hasMore: nextAfter !== null,
    settled,
    isFetching: query.isFetching,
    goTo,
    retry,
    refetch,
    knownControlTitles,
    decideMutation,
  };
}

export function useConfirmControlChoices({
  access,
  enabled,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  enabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const query = useQuery({
    queryKey: prowlerSuggestionKeys.controls(access),
    queryFn: ({ signal }) => fetchAllWorkspaceControls(access, signal),
    enabled,
  });

  const error = query.error;
  const authError = error instanceof ApiError && (error.status === 401 || error.status === 403)
    ? error
    : error instanceof ControlScopeError
      ? error
      : null;

  useEffect(() => {
    if (authError instanceof ControlScopeError) {
      onAccessChange();
    }
  }, [authError, onAccessChange]);

  const state = useMemo<ConfirmControlsState>(() => {
    if (!enabled) return { kind: "idle" };
    if (authError) return { kind: "authorization" };
    if (query.isPending || (query.isFetching && !query.data)) return { kind: "loading" };
    if (query.isError) return { kind: "error" };
    if (!query.data || query.data.length === 0) return { kind: "empty" };
    return { kind: "ready", controls: query.data };
  }, [authError, enabled, query.data, query.isError, query.isFetching, query.isPending]);

  return {
    state,
    isFetching: query.isFetching,
    refetch: () => void query.refetch(),
  };
}
