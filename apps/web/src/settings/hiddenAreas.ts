import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { workspaceBrandQuery } from "./workspaceBrand";

/**
 * True when the workspace switched `area` off for this member. An external auditor or tester keeps every area: what
 * was shared with them stays in their menu.
 */
export function isAreaHidden(access: WorkspaceAccess, hiddenAreas: readonly string[] | undefined, area: string): boolean {
  return access.role !== "reviewer" && access.role !== "tester" && Boolean(hiddenAreas?.includes(area));
}

/** The areas the workspace switched off, once its settings are read. The shell reports a read that fails. */
export function useHiddenAreas(access: WorkspaceAccess | undefined): readonly string[] | undefined {
  return useQuery({ ...workspaceBrandQuery(access), meta: { shellBackground: true } }).data?.hiddenAreas;
}
