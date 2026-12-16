import { evidenceText } from "./messages";
import { formatNumber } from "../i18n";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { Observation } from "../api";
import { Identifier } from "../ui/Identifier";
import { Facts, InlineRow, Region, TightStack } from "../ui/layout";

/**
 * What a copy control says it copies: the label as written, with a plain capitalised first word
 * lowercased ("Review" is "review") and a name such as "GitHub" left as it is.
 */
function copiedName(label: string): string {
  return label.replace(/^[A-Z][a-z]+(?=\s|$)/, (word) => word.toLowerCase());
}

/**
 * One Details entry for each observation that names its source record by identifiers, such as the
 * GitHub account and the review number of a pull request review. An observation recorded before
 * identifiers were kept has none.
 */
export function observationIdentifierItems(observations: readonly Observation[]): ReactNode[] {
  const named = observations.filter((observation) => observation.identifiers !== undefined);
  return named.map((observation, index) => (
    <MetadataListItem
      key={observation.id}
      label={named.length > 1 ? evidenceText("evidence.row", { label: observation.label, row: formatNumber(index + 1) }) : observation.label}
    >
      <TightStack>
        {observation.identifiers?.map(({ label, value }) => (
          <InlineRow key={label}>
            <Text type="supporting">{label}</Text>
            <Identifier value={value} label={copiedName(label)} />
          </InlineRow>
        ))}
      </TightStack>
    </MetadataListItem>
  ));
}

/**
 * The identifiers of a check's observations in a region inside the caller's region, titled by the
 * caller, for a pinned copy of the check. Nothing when no observation has any.
 */
export function ObservationIdentifiers({ observations, title }: {
  observations: readonly Observation[];
  title: string;
}) {
  const items = observationIdentifierItems(observations);
  if (items.length === 0) return null;
  return (
    <Region title={title} level={3}>
      <Facts placement="stack">{items}</Facts>
    </Region>
  );
}
