import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import type { SelectedPolicy } from "./assurance";

/** Policy versions pinned to the engagement: in force on its as-of date, or during its period. */
export default function PinnedPolicies({ items, pointInTime, headingLevel = 2 }: {
  items: readonly SelectedPolicy[];
  pointInTime: boolean;
  headingLevel?: 2 | 3;
}) {
  return (
    <Region
      title={`Policies (${items.length})`}
      headingId="pinned-policies-heading"
      level={headingLevel}
      description={
        pointInTime
          ? "The version of each policy in force on the as-of date."
          : "Every version of each policy in force during the period."
      }
    >
      <Rows aria-label="Pinned policy versions">
        {items.map((policy) => (
          <ListItem
            key={`${policy.policyId}:${policy.revision}`}
            label={policy.title}
            description={
              <Text type="supporting" color="secondary" hasTabularNumbers>
                Version {policy.revision}, in force from <DateText value={policy.effectiveFrom} />
              </Text>
            }
          />
        ))}
      </Rows>
    </Region>
  );
}
