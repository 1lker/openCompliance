import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { CheckTimestamp } from "../WorkspaceOverview";
import { packKey, type PackKey, type PackSummary } from "./transport";

export function packHref(pack?: PackKey, requirement?: string) {
  const params = new URLSearchParams({ view: "frameworks" });
  if (pack) params.set("pack", packKey(pack));
  if (requirement) params.set("requirement", requirement);
  return `/?${params}`;
}

export function OriginLabel({ pack }: { pack: Pick<PackSummary, "origin"> }) {
  return <Text type="supporting">{pack.origin === "custom" ? "Custom pack" : "Official identifiers"}</Text>;
}

/** Record lifecycle: an icon and a word, neutral in every state. */
export function PackStatus({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  return (
    <HStack gap={1} vAlign="center">
      <Icon icon={pack.active ? "success" : "stop"} size="sm" />
      <Text>{pack.active ? "Active" : "Not active"}</Text>
    </HStack>
  );
}

export function ActiveSince({ pack }: { pack: Pick<PackSummary, "active" | "activation"> }) {
  if (!pack.active || !pack.activation) return null;
  return <Text type="supporting">Since <CheckTimestamp value={pack.activation.recordedAt} compact /></Text>;
}
