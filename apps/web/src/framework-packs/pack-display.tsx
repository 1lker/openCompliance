import { Text } from "@astryxdesign/core/Text";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { packKey, type PackKey, type PackSummary } from "./transport";
import { workspaceHref } from "../routes/paths";

export function packHref(pack?: PackKey, requirement?: string) {
  const params = new URLSearchParams();
  if (pack) params.set("pack", packKey(pack));
  if (requirement) params.set("requirement", requirement);
  return workspaceHref("frameworks", params);
}

export function OriginLabel({ pack }: { pack: Pick<PackSummary, "origin"> }) {
  return <Text type="supporting">{pack.origin === "custom" ? "Custom pack" : "Official identifiers"}</Text>;
}

/** Record lifecycle: on while the framework is active, a plain word otherwise. */
export function PackStatus({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  return <LifecycleText kind="framework" state={pack.active ? "active" : "not_active"} />;
}

export function ActiveSince({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  if (!pack.active || !pack.activation) return null;
  return <Text type="supporting">Since <CheckTimestamp value={pack.activation.recordedAt} /></Text>;
}
