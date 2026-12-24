import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { decidedAsLabel, singleOperatorText } from "../check-exceptions/approvalMark";
import { exceptionReasons, type CheckException } from "../check-exceptions/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, InlineRow, Rows, TightStack } from "../ui/layout";
import { type PersonRecord } from "../ui/Person";
import { personName } from "../ui/personName";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";

const named = (person: PersonRecord | undefined) => <bdi>{person ? personName(person) : translate("unknownMember")}</bdi>;

/**
 * The exception of a check an auditor reads in an engagement, read-only: its state, the facts it was
 * granted on, then the proposal and the decision, each with who made it, when, and why.
 */
export function PinnedException({ exception, level = 3 }: { exception: CheckException; level?: 2 | 3 }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { decision } = exception;
  const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
  return (
    <ContentStack as="section" aria-labelledby="pinned-check-exception-heading">
      <TightStack>
        <InlineRow>
          <Heading level={level} id="pinned-check-exception-heading">{auditT("exception")}</Heading>
          <ExceptionStateText state={exception.state} proposedAt={exception.proposedAt} expiresAt={exception.expiresAt} />
        </InlineRow>
        {decision?.singleOperator && <Text as="p" color="secondary">{singleOperatorText(exception)}</Text>}
      </TightStack>
      <Facts placement="page">
        <MetadataListItem label={auditT("owner")}><MemberPerson person={exception.owner} /></MetadataListItem>
        {expiry && <MetadataListItem label={expiry}><DateText value={exception.expiresAt} withTime /></MetadataListItem>}
        {exception.riskTitle && <MetadataListItem label={auditT("acceptedRisk")}>{exception.riskTitle}</MetadataListItem>}
        {exception.compensatingControl && (
          <MetadataListItem label={auditT("compensatingControl")}>
            {auditT("referenceWithRevision", { title: exception.compensatingControl.controlTitle, revision: inlineCount(exception.compensatingControl.controlRevision) })}
          </MetadataListItem>
        )}
      </Facts>
      {exception.reasonCode && (
        <TightStack>
          <Text type="label">{auditT("reason2")}</Text>
          <Text as="p">{exceptionReasons[exception.reasonCode].label}</Text>
        </TightStack>
      )}
      <Rows>
        <ListItem label={<Text>{auditT("proposal")}</Text>} description={(
          <TightStack>
            <InlineFacts
              items={[
                named(exception.proposedBy),
                <DateText value={exception.proposedAt} withTime />,
              ]}
            />
            <WrittenText><bdi>{exception.reason}</bdi></WrittenText>
          </TightStack>
        )} />
        {decision && (
          <ListItem label={<Text>{auditT("decision")}</Text>} description={(
            <TightStack>
              <InlineFacts
                items={[
                  named(decision.decidedBy),
                  decision.decidedAs && decidedAsLabel(decision.decidedAs),
                  <DateText value={decision.decidedAt} withTime />,
                ]}
              />
              <WrittenText><bdi>{decision.reason}</bdi></WrittenText>
            </TightStack>
          )} />
        )}
      </Rows>
    </ContentStack>
  );
}
