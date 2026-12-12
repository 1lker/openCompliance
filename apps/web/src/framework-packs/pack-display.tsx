import { Text } from "@astryxdesign/core/Text";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { REQUIREMENT_FACETS, type RequirementFacetFilters } from "./requirementDetails";
import { packKey, type PackKey, type PackSummary } from "./transport";

export type GapFilter = "all" | "no_control" | "mapped";

export function parseGapFilter(value: string | null): GapFilter {
  return value === "no_control" || value === "mapped" ? value : "all";
}

export type PackSearchFilters = {
  state?: GapFilter;
  q?: string;
} & RequirementFacetFilters;

/**
 * The Frameworks view search for a pack and requirement, or for the list one readiness part is missing, as
 * `onNavigateSearch` takes it; with `period`, the readiness is read as of that closed audit period's last day,
 * and `filters` keeps the gap view's state, search query and metadata facet filters in the URL.
 */
export function packSearch(
  pack?: PackKey,
  requirement?: string,
  missing?: string,
  period?: string | null,
  filters?: PackSearchFilters,
) {
  const params = new URLSearchParams({ view: "frameworks" });
  if (pack) params.set("pack", packKey(pack));
  if (requirement) params.set("requirement", requirement);
  if (missing) params.set("missing", missing);
  if (pack && period) params.set("period", period);
  if (pack && filters?.state && filters.state !== "all") params.set("state", filters.state);
  if (pack && filters?.q) params.set("q", filters.q);
  if (pack && filters) {
    for (const key of REQUIREMENT_FACETS) {
      const value = filters[key];
      if (value) params.set(key, value);
    }
  }
  return `?${params}`;
}

export function packHref(
  pack?: PackKey,
  requirement?: string,
  missing?: string,
  period?: string | null,
  filters?: PackSearchFilters,
) {
  return hrefForViewSearch(packSearch(pack, requirement, missing, period, filters));
}

/** Human-readable short edition labels for shipped frameworks whose canonical edition key is a slug. */
const SHIPPED_EDITION_LABELS: Record<string, Record<string, string>> = {
  "eu-gdpr": { "2016-679": "2016/679" },
  "tr-kvkk": { "6698-2024": "Law 6698 (2024)" },
  "tr-big-rehberi": { "1.1-2026-03": "v1.1 (Mar 2026)" },
  "au-essential-eight": { "2023-11-ism-2026.09.4": "Nov 2023 (ISM 2026.09)" },
  "eu-nis2": { "2022-2555-2024-2690": "2022/2555 & 2024/2690" },
  "eu-dora": { "2022-2554-l2-2024-2025": "2022/2554 & Level 2" },
  "eu-ai-act": { "2024-1689-2026-07-27": "2024/1689 (Jul 2026)" },
  "eu-cra": { "2024-2847": "2024/2847" },
  "uk-gdpr": { "2016-679-uk-2026-09-30": "UK GDPR (Sep 2026)" },
  "uk-cyber-essentials": { "v3.3": "v3.3 (Apr 2026)" },
  "nist-csf": { "2.0": "2.0 (Feb 2024)" },
  "nist-sp-800-53": { "r5-5.2.0": "Rev. 5 (5.2.0)" },
  "nist-sp-800-171": { "r3": "Rev. 3 (May 2024)" },
  "cmmc": { "2.0-32cfr170": "2.0 (32 CFR 170)" },
  "fedramp": { "cr26-v33": "CR26 v33" },
  "nist-ai-rmf": { "1.0": "1.0 (Jan 2023)" },
  "hipaa-security-rule": { "45cfr164c-2020": "45 CFR 164 C (2020)" },
  "ccpa-cpra": { "2026": "2026" },
  "nydfs-500": { "23nycrr500-2023": "23 NYCRR 500 (2023)" },
  "ftc-safeguards": { "16cfr314-2024": "16 CFR 314 (2024)" },
};

/** Returns a concise human-readable edition string for register cells and summaries. */
export function formatPackEdition(pack: Pick<PackSummary, "framework" | "edition">): string {
  const mapped = SHIPPED_EDITION_LABELS[pack.framework]?.[pack.edition];
  return mapped ?? pack.edition;
}

/**
 * Only labels packs that differ from the standard shipped-with-official-identifiers norm:
 * custom packs and shipped packs whose identifiers this project assigned.
 */
export function OriginLabel({ pack }: { pack: Pick<PackSummary, "origin" | "assignedIdentifiers"> }) {
  if (pack.origin === "custom") return <Text type="supporting">Custom pack</Text>;
  if (pack.assignedIdentifiers) return <Text type="supporting">Open Compliance identifiers</Text>;
  return null;
}

/** Record lifecycle: on while the framework is active, a plain word otherwise. */
export function PackStatus({ pack, size }: { pack: Pick<PackSummary, "active" | "activation">; size?: StatusTextSize }) {
  return <LifecycleText kind="framework" state={pack.active ? "active" : "not_active"} size={size} />;
}

export function ActiveSince({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  if (!pack.active || !pack.activation) return null;
  return <Text type="supporting">Since <DateText value={pack.activation.recordedAt} /></Text>;
}
