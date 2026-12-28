import { queryOptions, useQuery, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { ControlScopeError } from "../controls/transport";
import { myWorkKeys } from "../my-work/queries";
import { testSelectionKeys } from "../settings/testSelection";
import { starterKeys } from "../starter-controls/queries";
import { ApiError } from "../shared/apiError";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { compareEditions, listPacks, packKey, readGaps, readReadiness, readSuggestions, type PackKey, type PackSummary, type ReadinessReading } from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of the framework packs, all scoped to the signed-in session. */
export const packKeys = {
  all: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...packKeys.all(access), "list"] as const,
  /** The same list without its readiness figures; under `list`, so what refreshes the list refreshes it too. */
  activation: (access: WorkspaceAccess) => [...packKeys.list(access), "activation"] as const,
  /** Requirements, mapped controls, and coverage counts for one active framework pack. */
  gaps: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.all(access), "gaps", packKey(pack)] as const,
  /** Read-only requirement tree preview for an inactive framework pack. */
  preview: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.all(access), "preview", packKey(pack)] as const,
  /** Keyed by the mapped controls too, so mapping a control reads the tests again. */
  controlTests: (access: WorkspaceAccess, pack: PackKey, identifier: string, controlIds: string[]) =>
    [...packKeys.all(access), "control-tests", packKey(pack), identifier, ...controlIds] as const,
  /** Keyed by the mapped controls too, so mapping a control reads the linked requirements again. */
  crosswalks: (access: WorkspaceAccess, pack: PackKey, identifier: string, controlIds: string[]) =>
    [...packKeys.all(access), "crosswalks", packKey(pack), identifier, ...controlIds] as const,
  comparison: (access: WorkspaceAccess, pack: PackKey, laterEdition: string) =>
    [...packKeys.all(access), "comparison", packKey(pack), laterEdition] as const,
  /** Every framework's suggested controls: a mapping in one framework changes what is suggested in the others. */
  suggestionReadings: (access: WorkspaceAccess) => [...packKeys.all(access), "control-suggestions"] as const,
  suggestions: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.suggestionReadings(access), packKey(pack)] as const,
  /** Every reading of one framework's readiness: today's and each closed audit period's. */
  readinessReadings: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.all(access), "readiness", packKey(pack)] as const,
  readiness: (access: WorkspaceAccess, pack: PackKey, period: string | null) =>
    [...packKeys.readinessReadings(access, pack), period] as const,
};

const SIGNED_OUT_PACKS_KEY = ["framework-packs", "signed-out", "list"] as const;
type PacksListKey = ReturnType<typeof packKeys.list> | typeof SIGNED_OUT_PACKS_KEY;

let currentPacksNavigation = 0;
let trackedPacksLocation: string | undefined;
const lastPacksFetchNavigation = new Map<string, number>();

function currentBrowserLocation(): string {
  return typeof window === "undefined" ? "" : `${window.location.pathname}${window.location.search}`;
}

/**
 * Advances the packs navigation generation whenever the active route changes, with no timer.
 * Idempotent for repeated renders on the same URL.
 */
export function notePacksNavigation(locationHref: string) {
  const normalized = locationHref.split("#", 1)[0] ?? "";
  if (trackedPacksLocation === undefined) {
    trackedPacksLocation = normalized;
    return;
  }
  if (trackedPacksLocation !== normalized) {
    trackedPacksLocation = normalized;
    currentPacksNavigation += 1;
  }
}

/**
 * Every pack the workspace can activate, with its activation and how many of its requirements have a control.
 * Shared between the shell's privacy check and pack-reading screens so a cold load whose lazy route chunk mounts
 * after the shell's request completes still issues one fetch, while navigating back from another route or
 * returning to the tab always refreshes server-derived readiness figures.
 */
export function packsQuery(access: WorkspaceAccess | undefined) {
  const scopeId = access ? sessionScopeKey(access).join("|") : "";
  return queryOptions<PackSummary[], Error, PackSummary[], PacksListKey>({
    queryKey: access ? packKeys.list(access) : SIGNED_OUT_PACKS_KEY,
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve([]);
      notePacksNavigation(currentBrowserLocation());
      lastPacksFetchNavigation.set(scopeId, currentPacksNavigation);
      return listPacks(access, withRequestTimeout(signal));
    },
    enabled: Boolean(access),
    staleTime: STALE_TIME.standard,
    // With no data, a late observer retries through retryOnMount, bypassing refetchOnMount.
    // Errors also set isInvalidated, so use the navigation to distinguish a new visit.
    retryOnMount: ({ state }) => {
      const unavailable = state.error instanceof ControlScopeError
        || (state.error instanceof ApiError && state.error.status === 404);
      if (!unavailable) return true;
      notePacksNavigation(currentBrowserLocation());
      return lastPacksFetchNavigation.get(scopeId) !== currentPacksNavigation;
    },
    refetchOnMount: (query) => {
      notePacksNavigation(currentBrowserLocation());
      if (query.state.isInvalidated || query.state.status === "error" || query.state.data === undefined) {
        return true;
      }
      return lastPacksFetchNavigation.get(scopeId) === currentPacksNavigation ? true : "always";
    },
    refetchOnWindowFocus: "always",
  });
}

/**
 * Which packs are active, for a reader that shows no readiness: the shell asks on every page load. The list a screen
 * read with its figures answers too while it is the newer one, so an activation shows at once.
 */
export function usePackActivation(access: WorkspaceAccess | undefined, { enabled = true, meta }: {
  enabled?: boolean;
  meta?: { shellBackground: true };
} = {}) {
  const full = useQuery({ ...packsQuery(access), enabled: false });
  const light = useQuery({
    queryKey: access ? packKeys.activation(access) : [...SIGNED_OUT_PACKS_KEY, "activation"] as const,
    queryFn: ({ signal }) => (access ? listPacks(access, withRequestTimeout(signal), { withReadiness: false }) : []),
    enabled: enabled && Boolean(access),
    staleTime: STALE_TIME.standard,
    ...(meta && { meta }),
  });
  const data = full.dataUpdatedAt > light.dataUpdatedAt ? full.data : light.data;
  return { data: enabled ? data : undefined, error: light.error, isError: light.isError, isFetching: light.isFetching };
}

/** Requirements and current control mappings of one active framework pack. */
export function gapsQuery(access: WorkspaceAccess, pack: PackKey) {
  return queryOptions({
    queryKey: packKeys.gaps(access, pack),
    queryFn: ({ signal }) => readGaps(access, pack, withRequestTimeout(signal)),
  });
}

/** Read-only requirement tree of an inactive framework pack, without activating it. */
export function previewGapsQuery(access: WorkspaceAccess, pack: PackKey) {
  return queryOptions({
    queryKey: packKeys.preview(access, pack),
    queryFn: ({ signal }) => readGaps(access, pack, withRequestTimeout(signal), { preview: true }),
    staleTime: STALE_TIME.standard,
  });
}

/** What changes between an edition and a later one. Read again every time the form opens: mappings may have changed. */
export function comparisonQuery(access: WorkspaceAccess, pack: PackKey, laterEdition: string) {
  return queryOptions({
    queryKey: packKeys.comparison(access, pack, laterEdition),
    queryFn: ({ signal }) => compareEditions(access, pack, laterEdition, withRequestTimeout(signal)),
    staleTime: 0,
    gcTime: 0,
  });
}

/** Invalidates what other screens derive from which frameworks are active, after one was switched or replaced. */
export function invalidateActivationReads(queryClient: QueryClient, access: WorkspaceAccess) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true }),
    queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true }),
    queryClient.invalidateQueries({ queryKey: testSelectionKeys.read(access), exact: true }),
    queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) }),
  ]);
}

/** The own controls suggested for the requirements of one active framework that have none. */
export function suggestionsQuery(access: WorkspaceAccess, pack: PackKey) {
  return queryOptions({
    queryKey: packKeys.suggestions(access, pack),
    queryFn: ({ signal }) => readSuggestions(access, pack, withRequestTimeout(signal)),
    staleTime: STALE_TIME.short,
  });
}

/** Invalidates the pack list, gap requirements, and readiness readings affected by a mapping change. */
export function invalidatePackReads(queryClient: QueryClient, access: WorkspaceAccess, pack: PackKey) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: packKeys.list(access) }),
    queryClient.invalidateQueries({ queryKey: packKeys.gaps(access, pack), exact: true }),
    queryClient.invalidateQueries({ queryKey: packKeys.readinessReadings(access, pack) }),
    queryClient.invalidateQueries({ queryKey: packKeys.suggestionReadings(access) }),
    queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true }),
  ]);
}

type ReadinessKey = ReturnType<typeof packKeys.readiness>;

/**
 * One active framework's readiness with what each part is missing: today's, or as of a closed audit period's last
 * day. While another period of the same framework is read for the same session, the last reading stays as a
 * placeholder so its period list stays in place; it is never shown as the new period's figure.
 */
export function readinessQuery(access: WorkspaceAccess, pack: PackKey, period: string | null) {
  const readings = JSON.stringify(packKeys.readinessReadings(access, pack));
  return queryOptions<ReadinessReading, Error, ReadinessReading, ReadinessKey>({
    queryKey: packKeys.readiness(access, pack, period),
    queryFn: ({ signal }) => readReadiness(access, pack, period, withRequestTimeout(signal)),
    placeholderData: (previous, previousQuery) =>
      previousQuery && JSON.stringify(previousQuery.queryKey.slice(0, -1)) === readings ? previous : undefined,
  });
}
