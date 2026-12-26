import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { Text } from "@astryxdesign/core/Text";
import { hrefForViewSearch } from "../routes/paths";
import { formatCount } from "../ui/format";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { REQUIREMENT_FACETS, type RequirementFacetFilters } from "./requirementDetails";
import { packKey, type PackKey, type PackSummary } from "./transport";

export type GapFilter = "all" | "no_control" | "mapped" | "not_applicable" | "outside_level";

export function parseGapFilter(value: string | null): GapFilter {
  return value === "no_control" || value === "mapped" || value === "not_applicable" || value === "outside_level" ? value : "all";
}

export type PackSearchFilters = {
  state?: GapFilter;
  q?: string;
  /** Also lists what is outside the chosen level, which the list leaves out by itself. */
  show?: "all";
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
  if (pack && filters?.show) params.set("show", filters.show);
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
  "tr-kvkk": { get "6698-2024"() { return translate("law66982024"); } },
  "tr-big-rehberi": { get "1.1-2026-03"() { return translate("v11Mar2026"); } },
  "au-essential-eight": { get "2023-11-ism-2026.09.4"() { return translate("nov2023ISM202609"); } },
  "eu-nis2": { "2022-2555-2024-2690": "2022/2555 & 2024/2690" },
  "eu-dora": { get "2022-2554-l2-2024-2025"() { return translate("label20222554Level2"); } },
  "eu-ai-act": { get "2024-1689-2026-07-27"() { return translate("label20241689Jul2026"); } },
  "eu-cra": { "2024-2847": "2024/2847" },
  "uk-gdpr": { get "2016-679-uk-2026-09-30"() { return translate("ukGDPRSep2026"); } },
  "uk-cyber-essentials": { get "v3.3"() { return translate("v33Apr2026"); } },
  "nist-csf": { get "2.0"() { return translate("label20Feb2024"); } },
  "nist-sp-800-53": { get "r5-5.2.0"() { return translate("rev5520"); } },
  "nist-sp-800-171": { get "r3"() { return translate("rev3May2024"); } },
  "cmmc": { get "2.0-32cfr170"() { return translate("label2032CFR170"); } },
  "fedramp": { get "cr26-v33"() { return translate("cr26V33"); } },
  "nist-ai-rmf": { get "1.0"() { return translate("label10Jan2023"); } },
  "hipaa-security-rule": { get "45cfr164c-2020"() { return translate("label45CFR164C2020"); } },
  "ccpa-cpra": { "2026": "2026" },
  "nydfs-500": { get "23nycrr500-2023"() { return translate("label23NYCRR5002023"); } },
  "ca-pipeda": { get "2025-03-04"() { return translate("mar2025"); } },
  "ftc-safeguards": { get "16cfr314-2024"() { return translate("label16CFR3142024"); } },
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
  const { t } = useTranslation("controls-frameworks");
  if (pack.origin === "custom") return <Text type="supporting">{t("customPack")}</Text>;
  if (pack.assignedIdentifiers) return <Text type="supporting">{t("openComplianceIdentifiers")}</Text>;
  return null;
}

/** Record lifecycle: on while the framework is active, a plain word otherwise. */
export function PackStatus({ pack, size }: { pack: Pick<PackSummary, "active" | "activation">; size?: StatusTextSize }) {
  return <LifecycleText kind="framework" state={pack.active ? "active" : "not_active"} size={size} />;
}

/** How many requirements stand outside the chosen level, beside a count that leaves them out: "727 outside the level". */
export function outsideLevelWords({ outsideLevel = 0 }: { outsideLevel?: number }): string | undefined {
  return outsideLevel > 0 ? translate("frameworkLevel.outsideCount", { value: formatCount(outsideLevel) }) : undefined;
}

/** How many requirements do not apply, beside a count that leaves them out: "3 not applicable". Nothing when all apply. */
export function leftOutWords(figure: { notApplicable: number }): string | undefined {
  return figure.notApplicable > 0 ? translate("notApplicableCount", { value: formatCount(figure.notApplicable) }) : undefined;
}
