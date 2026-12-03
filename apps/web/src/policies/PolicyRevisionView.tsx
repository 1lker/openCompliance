import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import PolicyStatus, { PolicyDate } from "./PolicyStatus";
import type { PolicyRevision } from "./transport";

export function PolicyPublication({ revision }: { revision: PolicyRevision }) {
  const publication = revision.publication;
  return publication && (
    <VStack gap={1}>
      <ScopeRecordTime label="Scheduled by" member={publication.publishedByMemberId} timestamp={publication.publishedAt} />
      <Text type="supporting">
        Effective from <PolicyDate value={publication.effectiveFrom} missing="" /> · Next review <PolicyDate value={publication.nextReviewOn} missing="not set" />
        {publication.supersedesRevision !== null ? ` · Replaces revision ${publication.supersedesRevision}` : ""}
      </Text>
      {!publication.approvalRecorded && (
        <Text type="supporting">Approval record not kept: published before approvals recorded independence and effective dates.</Text>
      )}
    </VStack>
  );
}

export function PolicyApproval({ revision }: { revision: PolicyRevision }) {
  const review = revision.review;
  return review && (
    <VStack gap={1}>
      <Text type="supporting">
        {review.decision === "approved" ? "Approved" : "Changes requested"} by <Code>{review.reviewedByMemberId}</Code> on <CheckTimestamp value={review.reviewedAt} />
      </Text>
      {review.singleOperator && <Text type="supporting" weight="semibold">No independent approver: the author approved this revision.</Text>}
      <Text as="p" type="supporting" style={{ whiteSpace: "pre-wrap" }}>Reason · {review.reason}</Text>
    </VStack>
  );
}

export default function PolicyRevisionView({ revision, showText = true }: { revision: PolicyRevision; showText?: boolean }) {
  return (
    <VStack gap={3}>
      <VStack gap={1}>
        <Text as="p" weight="semibold" dir="auto">{revision.title}</Text>
        <PolicyStatus state={revision.state} revision={revision.revision} />
        <ScopeRecordTime label="Draft recorded by" member={revision.createdByMemberId} timestamp={revision.createdAt} />
        {revision.change && (
          <Text type="supporting" style={{ whiteSpace: "pre-wrap" }}>
            {revision.change.class === "material" ? "Material change: re-acknowledgement required" : "Minor change"}
            {revision.change.reason ? ` · ${revision.change.reason}` : ""}
          </Text>
        )}
        {revision.submission && (
          <ScopeRecordTime label="Submitted for review by" member={revision.submission.submittedByMemberId} timestamp={revision.submission.submittedAt} />
        )}
        <PolicyApproval revision={revision} />
        <PolicyPublication revision={revision} />
      </VStack>
      {showText && <Text as="p" dir="auto" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{revision.content}</Text>}
    </VStack>
  );
}
