import { Button } from "@astryxdesign/core/Button";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { getPolicyDistributionRound } from "../policy-acknowledgements/transport";
import { DateText } from "../ui/DateText";
import { InlineFact, InlineFacts, ListRow, PageFailure, Region, Rows } from "../ui/layout";
import { PersonTitle } from "../ui/layout/RowFacts";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { policyLinkKeys, useLinkQuery } from "./queries";

/** How many people the policy's own page names before it leaves the rest to the Acknowledgements tab. */
const SHOWN_PEOPLE = 3;

/** Who has not acknowledged the revision in force: the late ones first, a few by name, the rest on their own tab. */
export function AwaitingAcknowledgements({ access, policyId, roundId, waiting, version, onOpenAll }: {
  access: WorkspaceAccess;
  policyId: string;
  roundId: string;
  /** People the round still waits for, late ones included. */
  waiting: number;
  /** Changes when the round's people change, so the names are read again. */
  version: number;
  onOpenAll: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const people = useLinkQuery(
    [...policyLinkKeys.all(access), "awaiting", policyId, roundId, version],
    async (signal) => {
      const late = (await getPolicyDistributionRound(access, policyId, roundId, { status: "overdue" }, signal)).recipients;
      if (late.length >= SHOWN_PEOPLE) return late.slice(0, SHOWN_PEOPLE);
      const open = (await getPolicyDistributionRound(access, policyId, roundId, { status: "pending" }, signal)).recipients;
      return [...late, ...open].slice(0, SHOWN_PEOPLE);
    },
  );
  if (people.status === "unavailable") return null;
  return (
    <Region
      title={t("ack.outstanding")}
      meta={formatInlineCount(waiting)}
      actions={<Button label={waiting > SHOWN_PEOPLE ? t("policies.showAll", { value: formatInlineCount(waiting) }) : t("ack.openRoster")} variant="ghost" onClick={onOpenAll} />}
    >
      {people.data ? (
        <Rows aria-label={t("ack.outstanding")}>
          {people.data.map((recipient) => (
            <ListRow
              key={recipient.id}
              wrapMeta
              title={<PersonTitle name={recipient.displayName} />}
              meta={(
                <InlineFacts>
                  <InlineFact>
                    <DueText date={recipient.dueOn} state={recipient.state === "overdue" ? "overdue" : "due_soon"} size="supporting" />
                  </InlineFact>
                  {recipient.lastRemindedAt && (
                    <InlineFact>
                      <Trans ns="policies-risks-checks" i18nKey="ack.remindedDate"
                        values={{ value: formatInlineCount(recipient.reminderCount) }}
                        components={{ date: <DateText value={recipient.lastRemindedAt} /> }} />
                    </InlineFact>
                  )}
                </InlineFacts>
              )}
            />
          ))}
        </Rows>
      ) : people.status === "error" ? (
        <PageFailure kind="load" title={t("ack.recipientsFailed")} onRetry={people.refetch} />
      ) : (
        <RegionSkeleton label={t("ack.loadingRecipients")} rows={Math.min(waiting, SHOWN_PEOPLE)} />
      )}
    </Region>
  );
}
