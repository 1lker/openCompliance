import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import MemberName from "../identifiers/MemberName";
import { CalendarDate } from "../WorkspaceOverview";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import type { EvidenceRequest } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";

export default function EvidenceRequestFacts({ request, hideSubmission }: { request: EvidenceRequest; hideSubmission: boolean }) {
  const headingId = useId();
  return (
    <VStack gap={2} hAlign="start">
      <Text type="supporting">{request.controlTitle} · Revision {request.controlRevision}</Text>
      <Text type="supporting">
        {request.status === "submitted" ? "Submitted" : request.overdue ? "Open · Overdue" : "Open"}
        {" · Due "}<CalendarDate value={request.dueOn} />
      </Text>
      <Text type="supporting">Assignee <MemberName memberId={request.assigneeMemberId} active={request.assigneeActive} /></Text>
      <ScopeRecordTime label="Requested by" member={request.requestedByMemberId} timestamp={request.requestedAt} />
      {request.submission && !hideSubmission && (
        <VStack gap={1}>
          <ScopeRecordTime label="Submitted by" member={request.submission.submittedByMemberId} timestamp={request.submission.submittedAt} />
          <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
          <ManualEvidenceDetails evidence={request.submission.evidence} />
        </VStack>
      )}
      {request.review && (
        <VStack as="section" aria-labelledby={headingId} gap={1}>
          <Heading level={4} id={headingId}>Internal review</Heading>
          <Text type="supporting" weight="semibold">{request.review.decision === "accepted" ? "Accepted" : "Follow-up requested"}</Text>
          <Text as="p" type="supporting" style={{ whiteSpace: "pre-wrap" }}>{request.review.reason}</Text>
          <ScopeRecordTime label="Reviewed by" member={request.review.reviewedByMemberId} timestamp={request.review.reviewedAt} />
        </VStack>
      )}
    </VStack>
  );
}
