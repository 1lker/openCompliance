import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { DateText } from "../ui/DateText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import type { SelectedPolicy } from "./assurance";
import { policyVersionSelectionKey, type TargetDispositionSummary } from "./helpers";

/** Policy versions pinned to the engagement: in force on its as-of date, or during its period. */
export default function PinnedPolicies({
  items,
  pointInTime,
  headingLevel = 2,
  dispositions,
  activePolicy,
  onInspect,
}: {
  items: readonly SelectedPolicy[];
  pointInTime: boolean;
  headingLevel?: 2 | 3;
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  activePolicy?: { policyId: string; revision: number } | null;
  onInspect?: (policy: SelectedPolicy) => void;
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
        {items.map((policy) => {
          const key = policyVersionSelectionKey(policy);
          const disposition = dispositions?.get(key);
          const selected = Boolean(
            activePolicy
            && activePolicy.policyId === policy.policyId
            && activePolicy.revision === policy.revision,
          );
          return (
            <ListItem
              key={`${policy.policyId}:${policy.revision}`}
              align="start"
              label={policy.title}
              description={
                <TightStack>
                  <InlineFacts
                    items={[
                      <>
                        Version {policy.revision}, in force from <DateText value={policy.effectiveFrom} />
                        {policy.supersededOn ? <> – <DateText value={policy.supersededOn} /></> : null}
                      </>,
                      policy.approval ? `Approved by ${policy.approval.reviewedBy.displayName}` : undefined,
                      policy.frozen ? "Frozen" : (policy.supersededOn === null ? "Current" : undefined),
                    ]}
                  />
                  {disposition && (
                    <DispositionText
                      disposition={disposition.disposition}
                      reviewer={disposition.reviewerName}
                    />
                  )}
                </TightStack>
              }
              endContent={onInspect ? (
                <Button
                  label={`Inspect ${policy.title}, version ${policy.revision}`}
                  variant="ghost"
                  aria-current={selected ? "true" : undefined}
                  onClick={() => onInspect(policy)}
                >
                  Inspect
                </Button>
              ) : undefined}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
