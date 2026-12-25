import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { DividerRows, InlineFacts, ListRow, Rows, TightStack, TimelineEntry } from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import type { AuditedPolicyException } from "./assurance";

/** When an exception was proposed, approved and ended early, and by whom. */
function Course({ exception }: { exception: AuditedPolicyException }) {
  const { t } = useTranslation("audit-engagements");
  const by = (person: PersonRecord, at: string) => [
    <Person key="who" person={person} inline />, <DateText key="at" value={at} withTime />,
  ];
  return (
    <DividerRows aria-label={t("policyExceptions.title")}>
      <TimelineEntry title={t("policyExceptions.proposed")} isMetaInline meta={by(exception.proposedBy, exception.proposedAt)} />
      <TimelineEntry title={t("policyExceptions.approved")} isMetaInline meta={by(exception.approvedBy, exception.approvedAt)}>
        {exception.approvalReason && <WrittenText as="p">{exception.approvalReason}</WrittenText>}
      </TimelineEntry>
      {exception.end && (
        <TimelineEntry title={t("policyExceptions.ended")} isMetaInline meta={by(exception.end.endedBy, exception.end.endedAt)} />
      )}
    </DividerRows>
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
                    components={{ date: <DateText value={exception.end?.endedAt ?? exception.expiresOn} /> }}
                  />,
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
