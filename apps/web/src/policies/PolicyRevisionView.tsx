import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import type { PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { PolicyDate } from "./dates";
import PolicyStatus from "./PolicyStatus";
import type { PolicyRevision } from "./transport";

function RecordLine({ label, member, timestamp }: { label: string; member: PersonRecord | string; timestamp: string }) {
  return (
    <Text as="p" type="supporting" hasTabularNumbers>
      {label} <bdi>{personInSentence(member)}</bdi> · <DateText value={timestamp} withTime />
    </Text>
  );
}

function PolicyPublication({ revision }: { revision: PolicyRevision }) {
  const publication = revision.publication;
  if (!publication) return null;
  return (
    <VStack gap={1}>
      <RecordLine label="Scheduled by" member={publication.publishedBy ?? publication.publishedByMemberId} timestamp={publication.publishedAt} />
      <Text as="p" type="supporting" hasTabularNumbers>
        Effective from <PolicyDate value={publication.effectiveFrom} missing="" /> · Next review{" "}
        <PolicyDate value={publication.nextReviewOn} missing="not set" />
        {publication.supersedesRevision !== null ? ` · Replaces revision ${publication.supersedesRevision}` : ""}
      </Text>
      {!publication.approvalRecorded && (
        <Text as="p" type="supporting">Approval record not kept: this revision took effect before approvals recorded independence and effective dates.</Text>
      )}
    </VStack>
  );
}

function PolicyApproval({ revision }: { revision: PolicyRevision }) {
  const review = revision.review;
  if (!review) return null;
  return (
    <VStack gap={1}>
      <RecordLine label={review.decision === "approved" ? "Approved by" : "Changes requested by"}
        member={review.reviewedBy ?? review.reviewedByMemberId} timestamp={review.reviewedAt} />
      {review.singleOperator && <Text as="p" type="supporting" weight="semibold">No independent approver: the author approved this revision.</Text>}
      <WrittenText as="p" type="supporting">Reason: {review.reason}</WrittenText>
    </VStack>
  );
}

export default function PolicyRevisionView({
  revision,
  headingRef,
  headingLevel = 2,
  headingText,
  showStatus = true,
  showDraftLine = true,
}: {
  revision: PolicyRevision;
  headingRef?: Ref<HTMLHeadingElement>;
  headingLevel?: 2 | 3;
  headingText?: string;
  showStatus?: boolean;
  showDraftLine?: boolean;
}) {
  return (
    <VStack gap={3}>
      <VStack gap={1}>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Heading level={headingLevel} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
            {headingText ?? `Revision ${revision.revision}`}
          </Heading>
          {showStatus && <PolicyStatus state={revision.state} />}
        </HStack>
        {showDraftLine && (
          <RecordLine label="Drafted by" member={revision.createdBy ?? revision.createdByMemberId} timestamp={revision.createdAt} />
        )}
        {revision.change && (
          <WrittenText as="p" type="supporting">
            {revision.change.class === "material" ? "Material change: people must acknowledge it again" : "Minor change"}
            {revision.change.reason ? ` · ${revision.change.reason}` : ""}
          </WrittenText>
        )}
        {revision.submission && (
          <RecordLine label="Submitted for review by" member={revision.submission.submittedBy ?? revision.submission.submittedByMemberId} timestamp={revision.submission.submittedAt} />
        )}
        <PolicyApproval revision={revision} />
        <PolicyPublication revision={revision} />
      </VStack>
      <WrittenText as="p" dir="auto">{revision.content}</WrittenText>
    </VStack>
  );
}
