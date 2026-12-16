import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { reachesSection } from "../workspace-session/capabilities";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { requirementsByFramework } from "./display";
import type { TestRequirement } from "./transport";

export type RequirementGroup = ReturnType<typeof requirementsByFramework>[number];

export function frameworkEditionKey(framework: string, edition: string): string {
  return `${framework}/${edition}`;
}

/**
 * Loads the workspace's active frameworks when the signed-in member has access to `/api/framework-packs`.
 * Members without `program_management:workspace` (reviewers, control owners) and demo sessions never issue
 * the request, returning `null` so screens fall back cleanly to showing every framework.
 */
export function useActiveFrameworks(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
): ReadonlySet<string> | null {
  const canRead = access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts");
  const packs = useQuery({
    ...packsQuery(access),
    enabled: canRead,
  });
  const refused = packs.error instanceof ApiError && (packs.error.status === 401 || packs.error.status === 403)
    ? packs.error
    : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);

  return useMemo(() => {
    if (!canRead || !packs.data) return null;
    const active = new Set<string>();
    for (const pack of packs.data) {
      if (!pack.active) continue;
      active.add(frameworkEditionKey(pack.framework, pack.edition));
      // Requirement groups key a framework shipped in parts by its family, so any active part makes it active.
      active.add(frameworkEditionKey(frameworkGroup(pack.framework, pack.name).key, pack.edition));
    }
    return active;
  }, [canRead, packs.data]);
}

export type PartitionedRequirements = {
  /** Groups belonging to active workspace frameworks (plus any explicitly filtered frameworks). */
  shown: RequirementGroup[];
  /** Remaining inactive framework groups when active frameworks are known and non-empty. */
  inactive: RequirementGroup[];
  /** All groups ordered with active workspace frameworks first. */
  ordered: RequirementGroup[];
};

/**
 * Groups requirements by framework and separates active workspace frameworks from inactive ones,
 * always ordering active frameworks first. When `activeKeys` is null or empty (no active frameworks
 * or member cannot read packs), all groups are returned in `shown` and `inactive` is empty.
 */
export function partitionRequirementGroups(
  requirements: TestRequirement[],
  activeKeys: ReadonlySet<string> | null,
  explicitFrameworks: readonly string[] = [],
): PartitionedRequirements {
  const groups = requirementsByFramework(requirements);
  if (!activeKeys || activeKeys.size === 0) {
    return { shown: groups, inactive: [], ordered: groups };
  }
  const active: RequirementGroup[] = [];
  const forced: RequirementGroup[] = [];
  const rest: RequirementGroup[] = [];
  for (const group of groups) {
    if (activeKeys.has(group.key)) {
      active.push(group);
    } else if (explicitFrameworks.includes(group.groupKey)) {
      forced.push(group);
    } else {
      rest.push(group);
    }
  }
  return {
    shown: [...active, ...forced],
    inactive: rest,
    ordered: [...active, ...forced, ...rest],
  };
}

/** Orders individual requirements with active workspace frameworks first while keeping relative order within each bucket. */
export function sortRequirementsActiveFirst(
  requirements: TestRequirement[],
  activeKeys: ReadonlySet<string> | null,
): TestRequirement[] {
  if (!activeKeys || activeKeys.size === 0) return requirements;
  const active: TestRequirement[] = [];
  const rest: TestRequirement[] = [];
  for (const requirement of requirements) {
    if (activeKeys.has(frameworkEditionKey(requirement.framework, requirement.edition))) {
      active.push(requirement);
    } else {
      rest.push(requirement);
    }
  }
  return [...active, ...rest];
}
