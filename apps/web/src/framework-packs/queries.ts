import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { listPacks, packKey, readGaps, readReadiness, type PackKey, type ReadinessReading } from "./transport";

/** Query keys of the framework packs, all scoped to the signed-in session. */
export const packKeys = {
  all: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...packKeys.all(access), "list"] as const,
  /** Requirements, mapped controls, and coverage counts for one active framework pack. */
  gaps: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.all(access), "gaps", packKey(pack)] as const,
  /** Keyed by the mapped controls too, so mapping a control reads the tests again. */
  controlTests: (access: WorkspaceAccess, pack: PackKey, identifier: string, controlIds: string[]) =>
    [...packKeys.all(access), "control-tests", packKey(pack), identifier, ...controlIds] as const,
  /** Every reading of one framework's readiness: today's and each closed audit period's. */
  readinessReadings: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.all(access), "readiness", packKey(pack)] as const,
  readiness: (access: WorkspaceAccess, pack: PackKey, period: string | null) =>
    [...packKeys.readinessReadings(access, pack), period] as const,
};

/** Every pack the workspace can activate, with its activation and how many of its requirements have a control. */
export function packsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: packKeys.list(access),
    queryFn: ({ signal }) => listPacks(access, withRequestTimeout(signal)),
  });
}

/** Requirements and current control mappings of one active framework pack. */
export function gapsQuery(access: WorkspaceAccess, pack: PackKey) {
  return queryOptions({
    queryKey: packKeys.gaps(access, pack),
    queryFn: ({ signal }) => readGaps(access, pack, withRequestTimeout(signal)),
  });
}

/** Invalidates the pack list, gap requirements, and readiness readings affected by a mapping change. */
export function invalidatePackReads(queryClient: QueryClient, access: WorkspaceAccess, pack: PackKey) {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true }),
    queryClient.invalidateQueries({ queryKey: packKeys.gaps(access, pack), exact: true }),
    queryClient.invalidateQueries({ queryKey: packKeys.readinessReadings(access, pack) }),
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
