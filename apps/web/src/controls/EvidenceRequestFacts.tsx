import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import type { EvidenceRequest, RequestAttempt } from "./evidenceRequestTransport";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { formatDateTime } from "../ui/format";
import { FORMER_OPERATOR_LABEL, Person, type PersonRecord } from "../ui/Person";
import { DispositionText } from "../ui/status/DispositionText";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import ManualEvidenceDetails from "./ManualEvidenceDetails";

/** Who did something to the request and when: the person by name, or the member ID as plain text from older releases. */
function RecordedBy({ label, person, member, timestamp }: {
  label: string; person: PersonRecord | undefined; member: string; timestamp: string;
}) {
  if (!person) return <ScopeRecordTime label={`${label} by`} member={member} timestamp={timestamp} />;
  return <Person person={person} secondary={`${label} ${formatDateTime(timestamp)}`} />;
}

type Submission = NonNullable<EvidenceRequest["submission"]>;
type Review = RequestAttempt["review"];

export function SubmittedBy({ submission }: { submission: Submission }) {
  return <RecordedBy label="Submitted" person={submission.submittedBy} member={submission.submittedByMemberId} timestamp={submission.submittedAt} />;
}

/** A review decision in the status kit: an acceptance or follow-up is a disposition; a return or rejection ends that submission. */
function ReviewDecision({ review }: { review: Review }) {
  const reviewer = review.reviewedBy?.displayName;
  if (review.decision === "returned") return <LifecycleText kind="evidence_request" state="returned" detail={reviewer} />;
  if (review.decision === "rejected") return <LifecycleText kind="evidence_request" state="rejected" detail={reviewer} />;
  return <DispositionText disposition={review.decision} reviewer={reviewer} />;
}

function ReviewFacts({ review }: { review: Review }) {
  return (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <ReviewDecision review={review} />
        {review.independent === false && <LifecycleText kind="evidence_review" state="not_independent" />}
      </HStack>
      <WrittenText as="p" type="supporting">{review.reason}</WrittenText>
      <RecordedBy label="Reviewed" person={review.reviewedBy} member={review.reviewedByMemberId} timestamp={review.reviewedAt} />
    </VStack>
  );
}

/** Earlier submissions that came back, each with who reviewed it, when and why, and every reassignment with its reason. */
export function RequestHistory({ request, canDownload }: { request: EvidenceRequest; canDownload: boolean }) {
  const headingId = useId();
  const history = request.history ?? [];
  const reassignments = request.reassignments ?? [];
  if (!history.length && !reassignments.length) return null;
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={4} id={headingId}>History</Heading>
      <List hasDividers density="compact" aria-label="Request history">
        {history.map(({ submission, review }) => (
          <ListItem key={`attempt-${submission.attempt}`}
            label={submission.evidence.title}
            description={(
              <VStack gap={1}>
                <SubmittedBy submission={submission} />
                <ManualEvidenceDetails evidence={submission.evidence} file={submission.document} canDownload={canDownload} />
                <ReviewFacts review={review} />
              </VStack>
            )} />
        ))}
        {reassignments.map((change) => (
          <ListItem key={`reassigned-${change.reassignedAt}`} label={`Reassigned from ${change.from.displayName} to ${change.to.displayName}`}
            description={(
              <VStack gap={1}>
                <WrittenText as="p" type="supporting">{change.reason}</WrittenText>
                <Person person={change.reassignedBy} secondary={`Reassigned ${formatDateTime(change.reassignedAt)}`} />
              </VStack>
            )} />
        ))}
      </List>
    </VStack>
  );
}

/** The request and its latest submission. Only a reader who may open the document library downloads a submitted file. */
export default function EvidenceRequestFacts({ request, hideSubmission, canDownload }: {
  request: EvidenceRequest; hideSubmission: boolean; canDownload: boolean;
}) {
  const headingId = useId();
  const waiting = request.status === "open" || request.status === "returned";
  return (
    <VStack gap={2} hAlign="start">
      <Text type="supporting">{request.controlTitle} · Revision {request.controlRevision}</Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        {request.status === "submitted"
          ? <LifecycleText kind="evidence_request" state="submitted" detail={<>due <DateText value={request.dueOn} /></>} />
          : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "due_soon"} />}
        {request.status === "returned" && <LifecycleText kind="evidence_request" state="returned" />}
        {waiting && !request.assigneeActive && <LifecycleText kind="evidence_request" state="assignee_inactive" />}
      </HStack>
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
          <SubmittedBy submission={request.submission} />
          <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
          <ManualEvidenceDetails evidence={request.submission.evidence} file={request.submission.document}
            canDownload={canDownload} />
        </VStack>
      )}
      {request.review && (
        <VStack as="section" aria-labelledby={headingId} gap={1}>
          <Heading level={4} id={headingId}>Internal review</Heading>
          <ReviewFacts review={request.review} />
        </VStack>
      )}
      {!hideSubmission && <RequestHistory request={request} canDownload={canDownload} />}
    </VStack>
  );
}
