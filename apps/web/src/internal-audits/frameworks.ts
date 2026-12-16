import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { familyOfFramework, frameworkName, frameworkPickerPacks } from "../framework-packs/frameworkFamilies";
import { packsQuery } from "../framework-packs/queries";
import type { PackSummary } from "../framework-packs/transport";
import { frameworkMarks } from "../ui/marks/manifest";

export function frameworkPackCode(pack: Pick<PackSummary, "framework" | "edition">): string {
  return `${pack.framework}:${pack.edition}`;
}

/** A pack as the framework it belongs to: any part of a framework shipped in parts (SOC 2) reads as that framework. */
export function formatFrameworkPackLabel(pack: Pick<PackSummary, "name" | "edition" | "origin" | "framework">): string {
  const name = frameworkName(pack);
  return name.includes(pack.edition) ? name : `${name} (${pack.edition})`;
}

/**
 * Formats a stored framework reference code (for example `iso-iec-27001:2022`) into a human-readable
 * name using loaded framework packs first, then shipped mark labels as an offline/non-operator fallback.
 */
export function formatFrameworkCode(
  code: string,
  packs: readonly PackSummary[] | undefined,
): string {
  const trimmed = code.trim();
  if (!trimmed) return code;
  if (packs) {
    const exact = packs.find((pack) => frameworkPackCode(pack) === trimmed || pack.framework === trimmed);
    if (exact) return formatFrameworkPackLabel(exact);
  }
  const colonIndex = trimmed.indexOf(":");
  const slug = colonIndex > 0 ? trimmed.slice(0, colonIndex) : trimmed;
  const edition = colonIndex > 0 ? trimmed.slice(colonIndex + 1) : "";
  const mark = frameworkMarks[slug];
  if (mark) {
    return edition && !mark.text.includes(edition) ? `${mark.text} (${edition})` : mark.text;
  }
  return trimmed;
}

export function buildFrameworkOptions(
  packs: readonly PackSummary[] | undefined,
  selectedCodes: readonly string[],
): { value: string; label: string }[] {
  const map = new Map<string, string>();
  if (packs && packs.length > 0) {
    // A framework shipped in parts is offered once, as its required part.
    for (const pack of frameworkPickerPacks(packs)) {
      map.set(frameworkPackCode(pack), formatFrameworkPackLabel(pack));
    }
  } else {
    for (const [slug, mark] of Object.entries(frameworkMarks)) {
      // The parts of a framework shipped in parts share its mark: offer it once, as its required part.
      const found = familyOfFramework(slug);
      if (found && !found.required) continue;
      map.set(slug, mark.text);
    }
  }
  for (const code of selectedCodes) {
    const trimmed = code.trim();
    if (trimmed && !map.has(trimmed)) {
      map.set(trimmed, formatFrameworkCode(trimmed, packs));
    }
  }
  return [...map.entries()]
    .map(([value, label]) => ({ value, label }))
    .sort((left, right) => left.label.localeCompare(right.label));
}

/**
 * Loads workspace framework packs only for program managers (`GET /api/framework-packs` requires MANAGE_PROGRAM).
 * Reviewers and contributors gracefully fall back to shipped framework display labels without issuing a denied call.
 */
export function useFrameworkReferenceLabels(access: WorkspaceAccess, canReadPacks: boolean) {
  const query = useQuery({
    ...packsQuery(access),
    enabled: canReadPacks,
    retry: false,
  });
  const packs = query.data;
  const formatCode = useMemo(
    () => (code: string) => formatFrameworkCode(code, packs),
    [packs],
  );
  return {
    packs,
    isLoading: canReadPacks && query.isLoading,
    formatCode,
  };
}
