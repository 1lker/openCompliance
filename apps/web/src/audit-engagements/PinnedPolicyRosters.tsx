import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import type { SelectedPolicyRosterSummary } from "./assurance";
import { policyRosterTargetKey, type TargetDispositionSummary } from "./helpers";

/** Frozen dated policy acknowledgement rosters pinned to the engagement. */
export default function PinnedPolicyRosters({
  items,
  headingLevel = 2,
  dispositions,
  activeRosterId,
  onInspect,
}: {
  items: readonly SelectedPolicyRosterSummary[];
  headingLevel?: 2 | 3;
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  activeRosterId?: string | null;
  onInspect: (roster: SelectedPolicyRosterSummary) => void;
}) {
  return (
    <Region
      title={`Policy acknowledgement rosters (${items.length})`}
      headingId="pinned-policy-rosters-heading"
      level={headingLevel}
      description="Dated acknowledgement rosters frozen at selection."
    >
      <Rows aria-label="Pinned policy acknowledgement rosters">
        {items.map((roster) => {
          const disposition = dispositions?.get(policyRosterTargetKey(roster.id));
          const selected = activeRosterId === roster.id;
          return (
            <ListItem
              key={roster.id}
              align="start"
              label={roster.policyTitle}
              description={
                <TightStack>
                  <InlineFacts
                    items={[
                      `Version ${roster.revision}`,
                      <>As of <DateText value={roster.asOfOn} /></>,
                      `${roster.counts.acknowledged} of ${roster.counts.requiredTotal} acknowledged`,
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
              endContent={
                <Button
                  label={`Inspect ${roster.policyTitle}, version ${roster.revision} roster as of ${formatDate(roster.asOfOn)}`}
                  variant="ghost"
                  aria-current={selected ? "true" : undefined}
                  onClick={() => onInspect(roster)}
                >
                  Inspect
                </Button>
              }
            />
          );
        })}
      </Rows>
    </Region>
  );
}
