import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";

/**
 * The two or three facts of a working screen on one line under its title, each after its own quiet label
 * ("Due 31 Dec 2026"), so the work starts higher than under a strip of labelled columns. A record's many facts go in
 * `Facts`.
 */
export function TitleFacts({ facts }: { facts: readonly { label: string; value: ReactNode }[] }) {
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
