import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import type { EvidenceRequest } from "./evidenceRequestTransport";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { formatDateTime } from "../ui/format";
import { FORMER_OPERATOR_LABEL, Person, type PersonRecord } from "../ui/Person";
import ManualEvidenceDetails from "./ManualEvidenceDetails";

/** Who did something to the request and when: the person by name, or the member ID as plain text from older releases. */
function RecordedBy({ label, person, member, timestamp }: {
  label: string; person: PersonRecord | undefined; member: string; timestamp: string;
}) {
  if (!person) return <ScopeRecordTime label={`${label} by`} member={member} timestamp={timestamp} />;
  return <Person person={person} secondary={`${label} ${formatDateTime(timestamp)}`} />;
}

export default function EvidenceRequestFacts({ request, hideSubmission }: { request: EvidenceRequest; hideSubmission: boolean }) {
  const headingId = useId();
  return (
    <VStack gap={2} hAlign="start">
      <Text type="supporting">{request.controlTitle} · Revision {request.controlRevision}</Text>
      <Text type="supporting">
        {request.status === "submitted" ? "Submitted" : request.overdue ? "Open · Overdue" : "Open"}
        {" · Due "}<DateText value={request.dueOn} />
      </Text>
      {request.period && (
        <Text type="supporting">
          Covers <DateText value={request.period.start} /> – <DateText value={request.period.end} />
          {request.period.reassignedFromMemberId && " · Asked of the control owner because the named assignee is no longer an active operator"}
        </Text>
      )}
      {request.assignee ? <Person person={request.assignee} secondary="Assignee" operator={request.assigneeActive} /> : (
        <HStack gap={1} vAlign="center" wrap="wrap">
          <Text type="supporting">Assignee</Text>
          <Identifier value={request.assigneeMemberId} label="member ID" />
          {!request.assigneeActive && <Text type="supporting" color="secondary">{FORMER_OPERATOR_LABEL}</Text>}
        </HStack>
      )}
      <RecordedBy label="Requested" person={request.requestedBy} member={request.requestedByMemberId} timestamp={request.requestedAt} />
      {request.submission && !hideSubmission && (
        <VStack gap={1}>
          <RecordedBy label="Submitted" person={request.submission.submittedBy} member={request.submission.submittedByMemberId}
            timestamp={request.submission.submittedAt} />
          <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
          <ManualEvidenceDetails evidence={request.submission.evidence} />
        </VStack>
      )}
      {request.review && (
        <VStack as="section" aria-labelledby={headingId} gap={1}>
          <Heading level={4} id={headingId}>Internal review</Heading>
          <Text type="supporting" weight="semibold">{request.review.decision === "accepted" ? "Accepted" : "Follow-up requested"}</Text>
          <Text as="p" type="supporting" style={{ whiteSpace: "pre-wrap" }}>{request.review.reason}</Text>
          <RecordedBy label="Reviewed" person={request.review.reviewedBy} member={request.review.reviewedByMemberId}
            timestamp={request.review.reviewedAt} />
        </VStack>
      )}
    </VStack>
  );
}
