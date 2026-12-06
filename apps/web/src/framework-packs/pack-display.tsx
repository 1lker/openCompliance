import { Text } from "@astryxdesign/core/Text";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { packKey, type PackKey, type PackSummary } from "./transport";
import { hrefForViewSearch } from "../routes/paths";

/**
 * The Frameworks view search for a pack and requirement, or for the list one readiness part is missing, as
 * `onNavigateSearch` takes it; with `period`, the readiness is read as of that closed audit period's last day.
 */
export function packSearch(pack?: PackKey, requirement?: string, missing?: string, period?: string | null) {
  const params = new URLSearchParams({ view: "frameworks" });
  if (pack) params.set("pack", packKey(pack));
  if (requirement) params.set("requirement", requirement);
  if (missing) params.set("missing", missing);
  if (pack && period) params.set("period", period);
  return `?${params}`;
}

export function packHref(pack?: PackKey, requirement?: string, missing?: string, period?: string | null) {
  return hrefForViewSearch(packSearch(pack, requirement, missing, period));
}

/** Whose identifiers the pack uses: the source's own, ones this project assigned, or a custom pack's. */
export function OriginLabel({ pack }: { pack: Pick<PackSummary, "origin" | "assignedIdentifiers"> }) {
  const label = pack.origin === "custom" ? "Custom pack"
    : pack.assignedIdentifiers ? "Open Compliance identifiers" : "Official identifiers";
  return <Text type="supporting">{label}</Text>;
}

/** Record lifecycle: on while the framework is active, a plain word otherwise. */
export function PackStatus({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  return <LifecycleText kind="framework" state={pack.active ? "active" : "not_active"} />;
}

export function ActiveSince({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  if (!pack.active || !pack.activation) return null;
  return <Text type="supporting">Since <CheckTimestamp value={pack.activation.recordedAt} /></Text>;
}
