import { familyPart } from "../../framework-packs/frameworkFamilies";
import type { FrameworkStatus, TrustCenterFramework } from "../types";

/** An active framework as the Trust Center lists it: a framework shipped in parts (SOC 2) once, with its parts' packs. */
export type TrustFrameworkGroup = {
  key: string;
  name: string;
  packIds: string[];
  /** The framework whose mark stands before the name; a family takes its first part's. */
  mark: string;
  /** The active parts by name, in the family's order; empty for a framework that is one pack. */
  parts: string[];
  status: FrameworkStatus | null;
  certificateId: string | null;
};

/**
 * Groups the active packs as the public page shows them (the server folds them the same way): one status for the
 * whole framework, in progress while any part is, and the first proof.
 */
export function groupTrustFrameworks(frameworks: readonly TrustCenterFramework[]): TrustFrameworkGroup[] {
  const groups: TrustFrameworkGroup[] = [];
  for (const framework of frameworks) {
    const found = familyPart(framework);
    const key = found ? `family:${found.family.id}` : framework.packId;
    const listed = found ? groups.find((group) => group.key === key) : undefined;
    if (!listed) {
      groups.push({
        key,
        name: found ? found.family.name : framework.name,
        packIds: [framework.packId],
        mark: framework.framework,
        parts: found ? [found.part.label] : [],
        status: framework.status,
        certificateId: framework.certificateId,
      });
      continue;
    }
    listed.packIds.push(framework.packId);
    listed.parts.push(found!.part.label);
    listed.status = listed.status === "in_progress" || framework.status === "in_progress"
      ? "in_progress"
      : listed.status ?? framework.status;
    listed.certificateId ??= framework.certificateId;
  }
  for (const group of groups) {
    const found = familyPart(frameworks.find((framework) => framework.packId === group.packIds[0])!);
    if (found) {
      const order = [found.family.base, ...found.family.optional].map((part) => part.label);
      group.parts.sort((left, right) => order.indexOf(left) - order.indexOf(right));
    }
  }
  return groups;
}
