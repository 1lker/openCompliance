import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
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
    >
      <Rows aria-label="Pinned policy acknowledgement rosters">
        {items.map((roster) => {
          const disposition = dispositions?.get(policyRosterTargetKey(roster.id));
          const selected = activeRosterId === roster.id;
          const asOfText = formatDate(roster.asOfOn);
          const metaTitle = `Version ${roster.revision} · As of ${asOfText} · ${roster.counts.acknowledged} of ${roster.counts.requiredTotal} acknowledged`;
          return (
            <ListRow
              key={roster.id}
              title={roster.policyTitle}
              status={disposition ? (
                <DispositionText
                  disposition={disposition.disposition}
                  reviewer={disposition.reviewerName}
                />
              ) : undefined}
              meta={(
                <InlineFacts
                  items={[
                    `Version ${roster.revision}`,
                    <>As of <DateText value={roster.asOfOn} /></>,
                    `${roster.counts.acknowledged} of ${roster.counts.requiredTotal} acknowledged`,
                  ]}
                />
              )}
              metaTitle={metaTitle}
              onActivate={() => onInspect(roster)}
              activateLabel={`Inspect ${roster.policyTitle}, version ${roster.revision} roster as of ${asOfText}`}
              isCurrent={selected}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
