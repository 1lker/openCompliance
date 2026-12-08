import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { InlineFacts, InlineRow, Rows, TightStack } from "../ui/layout";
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
      description="Dated acknowledgement rosters frozen at selection with their digests."
    >
      <Rows aria-label="Pinned policy acknowledgement rosters">
        {items.map((roster) => {
          const disposition = dispositions?.get(policyRosterTargetKey(roster.id));
          const selected = activeRosterId === roster.id;
          return (
            <ListItem
              key={roster.id}
              align="start"
              label={`${roster.policyTitle}, version ${roster.revision}`}
              description={
                <TightStack>
                  <InlineFacts
                    items={[
                      <>As of <DateText value={roster.asOfOn} /></>,
                      `Acknowledged ${roster.counts.acknowledged} of ${roster.counts.requiredTotal}`,
                      roster.counts.overdue > 0 ? `${roster.counts.overdue} overdue` : undefined,
                      roster.counts.excluded > 0 ? `${roster.counts.excluded} excluded` : undefined,
                      roster.counts.notRequired > 0 ? `${roster.counts.notRequired} not required` : undefined,
                    ]}
                  />
                  <InlineRow>
                    <Text type="supporting" color="secondary">Roster digest</Text>
                    <Identifier value={roster.rosterDigest} label="acknowledgement roster digest" />
                  </InlineRow>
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
