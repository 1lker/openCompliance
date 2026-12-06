import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { bounded } from "../program-scope/useScopeRecords";
import { listPacks, packKey, readReadiness, type PackKey } from "./transport";

/** Query keys of the framework packs, all scoped to the signed-in session. */
export const packKeys = {
  all: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...packKeys.all(access), "list"] as const,
  /** Keyed by the mapped controls too, so mapping a control reads the tests again. */
  controlTests: (access: WorkspaceAccess, pack: PackKey, identifier: string, controlIds: string[]) =>
    [...packKeys.all(access), "control-tests", packKey(pack), identifier, ...controlIds] as const,
  readiness: (access: WorkspaceAccess, pack: PackKey) => [...packKeys.all(access), "readiness", packKey(pack)] as const,
};

/** Every pack the workspace can activate, with its activation and how many of its requirements have a control. */
export function packsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: packKeys.list(access),
    queryFn: ({ signal }) => listPacks(access, bounded(signal)),
  });
}

/** One active framework's readiness with what each part is missing. */
export function readinessQuery(access: WorkspaceAccess, pack: PackKey) {
  return queryOptions({
    queryKey: packKeys.readiness(access, pack),
    queryFn: ({ signal }) => readReadiness(access, pack, bounded(signal)),
  });
}
