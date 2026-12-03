import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import { CheckTimestamp } from "../WorkspaceOverview";
import { PolicyDate } from "./dates";
import PolicyPerson from "./PolicyPerson";
import PolicyStatus from "./PolicyStatus";
import type { PolicyRevision } from "./transport";

function RecordLine({ label, memberId, timestamp }: { label: string; memberId: string; timestamp: string }) {
  return (
    <Text as="p" type="supporting" hasTabularNumbers>
      {label} <PolicyPerson memberId={memberId} /> · <CheckTimestamp value={timestamp} compact />
    </Text>
  );
}

function PolicyPublication({ revision }: { revision: PolicyRevision }) {
  const publication = revision.publication;
  if (!publication) return null;
  return (
    <VStack gap={1}>
      <RecordLine label="Scheduled by" memberId={publication.publishedByMemberId} timestamp={publication.publishedAt} />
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
        memberId={review.reviewedByMemberId} timestamp={review.reviewedAt} />
      {review.singleOperator && <Text as="p" type="supporting" weight="semibold">No independent approver: the author approved this revision.</Text>}
      <Text as="p" type="supporting" style={{ whiteSpace: "pre-wrap" }}>Reason: {review.reason}</Text>
    </VStack>
  );
}

export default function PolicyRevisionView({ revision, headingRef }: { revision: PolicyRevision; headingRef?: Ref<HTMLHeadingElement> }) {
  return (
    <VStack gap={3}>
      <VStack gap={1}>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Heading level={3} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>Revision {revision.revision}</Heading>
          <PolicyStatus state={revision.state} />
        </HStack>
        <RecordLine label="Drafted by" memberId={revision.createdByMemberId} timestamp={revision.createdAt} />
        {revision.change && (
          <Text as="p" type="supporting" style={{ whiteSpace: "pre-wrap" }}>
            {revision.change.class === "material" ? "Material change: people must acknowledge it again" : "Minor change"}
            {revision.change.reason ? ` · ${revision.change.reason}` : ""}
          </Text>
        )}
        {revision.submission && (
          <RecordLine label="Submitted for review by" memberId={revision.submission.submittedByMemberId} timestamp={revision.submission.submittedAt} />
        )}
        <PolicyApproval revision={revision} />
        <PolicyPublication revision={revision} />
      </VStack>
      <Text as="p" dir="auto" className="policy-text">{revision.content}</Text>
    </VStack>
  );
}
