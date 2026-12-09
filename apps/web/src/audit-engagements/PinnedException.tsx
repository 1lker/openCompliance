import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { decidedAsLabel, singleOperatorText } from "../check-exceptions/approvalMark";
import { exceptionReasons, type CheckException } from "../check-exceptions/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, InlineRow, Rows, TightStack } from "../ui/layout";
import { type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";

const named = (person: PersonRecord | undefined) => <bdi>{person ? personName(person) : UNKNOWN_MEMBER_LABEL}</bdi>;

/**
 * The exception of a check an auditor reads in an engagement, read-only: its state, the facts it was
 * granted on, then the proposal and the decision, each with who made it, when, and why.
 */
export function PinnedException({ exception }: { exception: CheckException }) {
  const { decision } = exception;
  const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
  return (
    <ContentStack as="section" aria-labelledby="pinned-check-exception-heading">
      <TightStack>
        <InlineRow>
          <Heading level={3} id="pinned-check-exception-heading">Exception</Heading>
          <ExceptionStateText state={exception.state} proposedAt={exception.proposedAt} expiresAt={exception.expiresAt} />
        </InlineRow>
        {decision?.singleOperator && <Text as="p" color="secondary">{singleOperatorText(exception)}</Text>}
      </TightStack>
      <Facts placement="page">
        <MetadataListItem label="Owner"><MemberPerson person={exception.owner} /></MetadataListItem>
        {expiry && <MetadataListItem label={expiry}><DateText value={exception.expiresAt} withTime /></MetadataListItem>}
        {exception.riskTitle && <MetadataListItem label="Accepted risk">{exception.riskTitle}</MetadataListItem>}
        {exception.compensatingControl && (
          <MetadataListItem label="Compensating control">
            {exception.compensatingControl.controlTitle}, revision {exception.compensatingControl.controlRevision}
          </MetadataListItem>
        )}
      </Facts>
      {exception.reasonCode && (
        <TightStack>
          <Text type="label">Reason</Text>
          <Text as="p">{exceptionReasons[exception.reasonCode].label}</Text>
        </TightStack>
      )}
      <Rows>
        <ListItem label={<Text>Proposal</Text>} description={(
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
          <ListItem label={<Text>Decision</Text>} description={(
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
