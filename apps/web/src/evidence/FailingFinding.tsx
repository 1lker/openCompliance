import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { checkDetailQuery, failingFinding } from "./checkFinding";
import { STALE_TIME } from "../shared/queryTiming";

/** Whether this member may read a check's own record, so a screen may read and link it beside a test. */
export function readsChecks(access: WorkspaceAccess): boolean {
  return access.role === "operator" && !lacksViewCapability(access, "evidence");
}

/**
 * What a failed check found. Lists show two lines with the rest in a tooltip, records show the full finding. Nothing
 * while it loads; `fallback` when the member may not read checks or the check cannot tell. The read never refuses the
 * screen around it, which only borrows it.
 */
export function FailingFinding({ access, checkId, fallback = null, showFull = false }: {
  access: WorkspaceAccess;
  checkId: string;
  fallback?: ReactNode;
  showFull?: boolean;
}) {
  const readable = readsChecks(access);
  const check = useQuery({
    ...checkDetailQuery(access, checkId),
    enabled: readable,
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
  if (readable && check.isPending) return null;
  const finding = check.data ? failingFinding(check.data) : undefined;
  if (finding && showFull) return <Text>{finding.text}</Text>;
  return finding ? <Text color="secondary" maxLines={2}>{finding.text}</Text> : <>{fallback}</>;
}
