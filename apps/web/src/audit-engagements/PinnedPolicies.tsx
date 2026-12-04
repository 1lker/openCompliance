import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import type { SelectedPolicy } from "./assurance";

/** Policy versions pinned to the engagement: in force on its as-of date, or during its period. */
export default function PinnedPolicies({ items, pointInTime }: { items: readonly SelectedPolicy[]; pointInTime: boolean }) {
  return (
    <VStack as="section" aria-labelledby="pinned-policies-heading" gap={2}>
      <Heading id="pinned-policies-heading" level={3}>Policies ({items.length})</Heading>
      <Text as="p" color="secondary">
        {pointInTime
          ? "The version of each policy in force on the as-of date."
          : "Every version of each policy in force during the period."}
      </Text>
      <VStack as="ul" gap={2} aria-label="Pinned policy versions">
        {items.map((policy) => (
          <VStack as="li" key={`${policy.policyId}:${policy.revision}`} gap={0}>
            <Text weight="semibold">{policy.title}</Text>
            <Text color="secondary" hasTabularNumbers>
              Version {policy.revision}, in force from <DateText value={policy.effectiveFrom} />
            </Text>
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}
