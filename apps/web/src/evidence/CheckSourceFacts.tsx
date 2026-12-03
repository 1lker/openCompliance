import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check, CheckSource } from "../api";
import "../ui/icons";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";

const coverage: Record<CheckSource["coverage"], { label: string; icon: IconName | `oc:${string}`; gap: boolean }> = {
  complete: { label: "Covered", icon: "success", gap: false },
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

const UNAVAILABLE = "Not available";

/** The noun a source is known by, and whether its name is a machine identifier users copy. */
function sourceNoun(source: CheckSource | null | undefined): { label: string; identifier: boolean } {
  if (source?.provider === "google_workspace") return { label: "Google Workspace tenant", identifier: false };
  return { label: "Repository", identifier: true };
}

/**
 * A single-source check: the source by its own noun, the connector's health and
 * the coverage of that one source, without a count.
 */
export function CheckSourceFacts({ check }: { check: Check }) {
  const source = check.source;
  const noun = sourceNoun(source);
  const location = (
    <MetadataListItem label={noun.label}>
      {noun.identifier ? <Code>{check.repository}</Code> : <Text>{source?.targetName ?? check.repository}</Text>}
    </MetadataListItem>
  );
  if (!source) return location;
  const state = coverage[source.coverage];
  const gaps = source.coverageReasons.map((reason) => reasons[reason]).join(", ");
  return (
    <>
      {location}
      <MetadataListItem label="Connection">
        {source.health ? <ConnectorHealthText state={source.health} /> : <Text color="secondary">{UNAVAILABLE}</Text>}
      </MetadataListItem>
      <MetadataListItem label="Coverage">
        <HStack as="span" gap={1} vAlign="center">
          <Icon icon={state.icon} color={state.gap ? "warning" : undefined} />
          <Text>{gaps ? `${state.label}: ${gaps}` : state.label}</Text>
        </HStack>
      </MetadataListItem>
    </>
  );
}
