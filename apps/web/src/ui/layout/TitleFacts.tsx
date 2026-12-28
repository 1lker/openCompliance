import { HStack } from "@astryxdesign/core/HStack";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { FactPills } from "./FactPills";

/**
 * The two or three facts of a working screen on one line under its title, each after its own quiet label
 * ("Due 31 Dec 2026"), so the work starts higher than under a strip of labelled columns. On a phone they are the pills
 * of a record page (`FactPills`), all in view. A record's many facts go in `Facts`.
 */
export function TitleFacts({ facts }: { facts: readonly { label: string; value: ReactNode }[] }) {
  const isNarrow = useIsNarrow();
  if (isNarrow) {
    return (
      <FactPills
        labels={facts.map(({ label }) => label)}
        facts={facts.map(({ label, value }) => <MetadataListItem key={label} label={label}>{value}</MetadataListItem>)}
      />
    );
  }
  return (
    <HStack gap={4} wrap="wrap" vAlign="center">
      {facts.map(({ label, value }) => (
        <HStack key={label} gap={1} vAlign="center">
          <Text color="secondary">{label}</Text>
          <Text color="secondary">{value}</Text>
        </HStack>
      ))}
    </HStack>
  );
}
