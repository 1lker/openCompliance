import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import type { PackSummary } from "../framework-packs/transport";
import { frameworkMarks } from "../ui/marks/manifest";

export function frameworkPackCode(pack: Pick<PackSummary, "framework" | "edition">): string {
  return `${pack.framework}:${pack.edition}`;
}

export function formatFrameworkPackLabel(pack: Pick<PackSummary, "name" | "edition">): string {
  return pack.name.includes(pack.edition) ? pack.name : `${pack.name} (${pack.edition})`;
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
    for (const pack of packs) {
      map.set(frameworkPackCode(pack), formatFrameworkPackLabel(pack));
    }
  } else {
    for (const [slug, mark] of Object.entries(frameworkMarks)) {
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
