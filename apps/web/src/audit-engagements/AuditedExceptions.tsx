import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, Rows, TightStack, Timeline, TimelineEntry } from "../ui/layout";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import type { AuditedPolicyException } from "./assurance";

/** Whether the policy's retirement ended the exception: it stopped before the agreed day, and nobody ended it that day. */
function endedByRetirement({ inForceUntil, expiresOn, end }: AuditedPolicyException): boolean {
  return inForceUntil !== expiresOn && !end?.endedAt.startsWith(inForceUntil);
}

/** When an exception ended early, was approved and was proposed, and by whom, newest first. */
function Course({ exception }: { exception: AuditedPolicyException }) {
  const { t } = useTranslation("audit-engagements");
  const { end } = exception;
  return (
    <Timeline aria-label={t("policyExceptions.title")}>
      {end && (
        <TimelineEntry icon="oc:withdrawn" title={t("policyExceptions.ended")}
          at={<DateText value={end.endedAt} withTime />} by={[<Person key="who" person={end.endedBy} inline />]} />
      )}
      <TimelineEntry icon="oc:approved" tone="success" title={t("policyExceptions.approved")}
        at={<DateText value={exception.approvedAt} withTime />} by={[<Person key="who" person={exception.approvedBy} inline />]}>
        {exception.approvalReason && <WrittenText as="p">{exception.approvalReason}</WrittenText>}
      </TimelineEntry>
      <TimelineEntry icon="oc:add" title={t("policyExceptions.proposed")}
        at={<DateText value={exception.proposedAt} withTime />} by={[<Person key="who" person={exception.proposedBy} inline />]}>
        {exception.inForceUntil !== exception.expiresOn && (
          <Text color="secondary">
            <Trans ns="audit-engagements" i18nKey="policyExceptions.until" components={{ date: <DateText value={exception.expiresOn} /> }} />
          </Text>
        )}
      </TimelineEntry>
    </Timeline>
  );
}

/** The exceptions to a pinned policy that were in force during the engagement's window. */
export function AuditedExceptions({ exceptions }: { exceptions: readonly AuditedPolicyException[] }) {
  const { t } = useTranslation("audit-engagements");
  if (exceptions.length === 0) return <Text color="secondary">{t("policyExceptions.none")}</Text>;
  return (
    <>
      {exceptions.some((exception) => exception.exempt === null) && (
        <Text color="secondary">{t("policyExceptions.withheld")}</Text>
      )}
      <Rows kind="log" aria-label={t("policyExceptions.title")}>
        {exceptions.map((exception) => (
          <ListRow
            key={exception.id}
            title={exception.exempt ?? t(exception.exemptsPerson ? "policyExceptions.person" : "policyExceptions.thing")}
            meta={(
              <InlineFacts
                items={[
                  <Trans
                    ns="audit-engagements"
                    i18nKey="policyExceptions.until"
                    components={{ date: <DateText value={exception.inForceUntil} /> }}
                  />,
                  endedByRetirement(exception) ? t("policyExceptions.policyRetired") : undefined,
                  exception.singleOperator ? t("noIndependentApprover") : undefined,
                ]}
              />
            )}
            body={(
              <TightStack>
                {exception.reason && <WrittenText>{exception.reason}</WrittenText>}
                <Course exception={exception} />
              </TightStack>
            )}
          />
        ))}
      </Rows>
    </>
  );
}
