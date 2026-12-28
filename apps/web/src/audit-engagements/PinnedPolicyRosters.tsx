import { inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import type { SelectedPolicyRosterSummary } from "./assurance";
import { policyRosterTargetKey, type TargetDispositionSummary } from "./helpers";
import { PinnedPages } from "./PinnedPages";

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
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <Region
      title={auditT("policyAcknowledgementRostersValue")}
      meta={inlineCount(items.length)}
      headingId="pinned-policy-rosters-heading"
      level={headingLevel}
    >
      <PinnedPages items={items} label={auditT("pinnedPolicyAcknowledgementRosters")} activeIndex={items.findIndex((roster) => roster.id === activeRosterId)}>
        {(shown) => (
          <Rows aria-label={auditT("pinnedPolicyAcknowledgementRosters")}>
            {shown.map((roster) => {
              const disposition = dispositions?.get(policyRosterTargetKey(roster.id));
              const selected = activeRosterId === roster.id;
              const asOfText = formatDate(roster.asOfOn);
              const metaTitle = auditT("versionRevisionAsOfAsOfTextAcknowledgedOfRequiredTotalAcknowledged", { revision: inlineCount(roster.revision), asOfText, acknowledged: inlineCount(roster.counts.acknowledged), requiredTotal: inlineCount(roster.counts.requiredTotal) });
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
                        auditT("versionRevision", { revision: inlineCount(roster.revision) }),
                        <>{auditT("asOf")} <DateText value={roster.asOfOn} /></>,
                        auditT("acknowledgedOfRequiredTotalAcknowledged", { acknowledged: inlineCount(roster.counts.acknowledged), requiredTotal: inlineCount(roster.counts.requiredTotal) }),
                      ]}
                    />
                  )}
                  metaTitle={metaTitle}
                  onActivate={() => onInspect(roster)}
                  activateLabel={auditT("inspectPolicyTitleVersionRevisionRosterAsOfAsOfText", { policyTitle: roster.policyTitle, revision: inlineCount(roster.revision), asOfText })}
                  isCurrent={selected}
                />
              );
            })}
          </Rows>
        )}
      </PinnedPages>
    </Region>
  );
}
