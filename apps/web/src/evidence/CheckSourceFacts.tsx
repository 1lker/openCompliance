import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check, CheckSource } from "../api";

const coverage: Record<CheckSource["coverage"], { label: string; icon: IconName; gap: boolean }> = {
  complete: { label: "Covered", icon: "check", gap: false },
  partial: { label: "Partly covered", icon: "warning", gap: true },
  unknown: { label: "Not assessed", icon: "info", gap: true },
};

const reasons: Record<CheckSource["coverageReasons"][number], string> = {
  missing_permission: "missing permission",
  pagination_gap: "pagination gap",
  rate_limit: "rate limit",
  source_unavailable: "source unavailable",
  out_of_licence: "out of licence",
};

const ID_EDGE = 8;

export function CheckIdentifier({ id }: { id: string }) {
  const shown = id.length > ID_EDGE * 2 + 1 ? `${id.slice(0, ID_EDGE)}…${id.slice(-ID_EDGE)}` : id;
  return (
    <HStack gap={1} vAlign="center">
      <Code color="secondary" className="evidence-check-id">{shown}</Code>
      <IconButton
        label="Copy check ID"
        icon={<Icon icon="copy" />}
        variant="ghost"
        size="sm"
        onClick={() => void navigator.clipboard?.writeText(id)}
      />
    </HStack>
  );
}

export function CheckSourceFacts({ check }: { check: Check }) {
  const source = check.source;
  const location = !source || source.provider === "github"
    ? <MetadataListItem label="Repository"><Code>{check.repository}</Code></MetadataListItem>
    : <MetadataListItem label="Source"><Text>{source.targetName}</Text></MetadataListItem>;
  if (!source) return location;
  const state = coverage[source.coverage];
  const gaps = source.coverageReasons.map((reason) => reasons[reason]).join(", ");
  return (
    <>
      {location}
      <MetadataListItem label="Coverage">
        <HStack as="span" gap={1} vAlign="center">
          <Icon icon={state.icon} color={state.gap ? "warning" : undefined} />
          <Text>{gaps ? `${state.label}: ${gaps}` : state.label}</Text>
        </HStack>
      </MetadataListItem>
    </>
  );
}
