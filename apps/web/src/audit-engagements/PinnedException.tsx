import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { decidedAsLabel, singleOperatorText } from "../check-exceptions/approvalMark";
import type { CheckException } from "../check-exceptions/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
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
  const narrow = useIsNarrow();
  const { decision } = exception;
  const expiry = exception.state === "expired" ? null : expiryLabel(exception.state);
  return (
    <VStack as="section" gap={3} aria-labelledby="pinned-check-exception-heading">
      <VStack gap={1}>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Heading level={3} id="pinned-check-exception-heading">Exception</Heading>
          <ExceptionStateText state={exception.state} proposedAt={exception.proposedAt} expiresAt={exception.expiresAt} />
        </HStack>
        {decision?.singleOperator && <Text as="p" type="supporting" color="secondary">{singleOperatorText(exception)}</Text>}
      </VStack>
      <MetadataList label={{ position: "top" }} orientation={narrow ? "vertical" : "horizontal"}>
        <MetadataListItem label="Owner"><MemberPerson person={exception.owner} /></MetadataListItem>
        {expiry && <MetadataListItem label={expiry}><DateText value={exception.expiresAt} withTime /></MetadataListItem>}
        {exception.riskTitle && <MetadataListItem label="Accepted risk">{exception.riskTitle}</MetadataListItem>}
        {exception.compensatingControl && (
          <MetadataListItem label="Compensating control">
            {exception.compensatingControl.controlTitle}, revision {exception.compensatingControl.controlRevision}
          </MetadataListItem>
        )}
      </MetadataList>
      <List hasDividers edge="flush">
        <ListItem label={<Text type="body">Proposal</Text>} description={(
          <VStack gap={1}>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{named(exception.proposedBy)}</Fact>
              <Fact><DateText value={exception.proposedAt} withTime /></Fact>
            </Text>
            <WrittenText><bdi>{exception.reason}</bdi></WrittenText>
          </VStack>
        )} />
        {decision && (
          <ListItem label={<Text type="body">Decision</Text>} description={(
            <VStack gap={1}>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>{named(decision.decidedBy)}</Fact>
                {decision.decidedAs && <Fact>{decidedAsLabel(decision.decidedAs)}</Fact>}
                <Fact><DateText value={decision.decidedAt} withTime /></Fact>
              </Text>
              <WrittenText><bdi>{decision.reason}</bdi></WrittenText>
            </VStack>
          )} />
        )}
      </List>
    </VStack>
  );
}
