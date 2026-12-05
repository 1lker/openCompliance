import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import type { Observation } from "../api";
import { Identifier } from "../ui/Identifier";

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
      label={named.length > 1 ? `${observation.label} ${index + 1}` : observation.label}
    >
      <VStack gap={1}>
        {observation.identifiers?.map(({ label, value }) => (
          <HStack key={label} gap={2} vAlign="center">
            <Text type="supporting">{label}</Text>
            <Identifier value={value} label={copiedName(label)} />
          </HStack>
        ))}
      </VStack>
    </MetadataListItem>
  ));
}

/**
 * The identifiers of a check's observations under a heading of the caller's, for a pinned copy of
 * the check. Nothing when no observation has any.
 */
export function ObservationIdentifiers({ observations, title }: {
  observations: readonly Observation[];
  title: ReactNode;
}) {
  const items = observationIdentifierItems(observations);
  if (items.length === 0) return null;
  return (
    <VStack gap={1.5}>
      {title}
      <MetadataList label={{ position: "top" }}>{items}</MetadataList>
    </VStack>
  );
}
