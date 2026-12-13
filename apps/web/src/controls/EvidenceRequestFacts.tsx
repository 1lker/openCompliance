import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useId } from "react";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { awaitsSubmission, coveredBeforeAnswer, type EvidenceRequest, type RequestAttempt } from "./evidenceRequestTransport";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { DispositionText } from "../ui/status/DispositionText";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import { useControlSubsectionLevel } from "./outline";

/** Who did something to the request and when: the person by name, or "Unknown member" when the response sent none. */
function RecordedBy({ label, person, member, timestamp }: {
  label: string; person: PersonRecord | undefined; member: string; timestamp: string;
}) {
  if (!person) return <ScopeRecordTime label={`${label} by`} member={member} timestamp={timestamp} />;
  return <Person person={person} secondary={`${label} ${formatDateTime(timestamp)}`} inline />;
}

type Submission = NonNullable<EvidenceRequest["submission"]>;
type Review = RequestAttempt["review"];

export function SubmittedBy({ submission }: { submission: Submission }) {
  return <RecordedBy label="Submitted" person={submission.submittedBy} member={submission.submittedByMemberId} timestamp={submission.submittedAt} />;
}

/** The request's due, submitted or covered state, plus any returned or inactive-assignee notice. */
export function EvidenceRequestStatus({ request }: { request: EvidenceRequest }) {
  const waiting = awaitsSubmission(request);
  return (
    <InlineRow>
      {request.status === "submitted"
        ? <LifecycleText kind="evidence_request" state="submitted" detail={<>due <DateText value={request.dueOn} /></>} />
        : coveredBeforeAnswer(request)
          ? <LifecycleText kind="evidence_request" state="covered" />
          : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "due_soon"} />}
      {request.status === "returned" && waiting && <LifecycleText kind="evidence_request" state="returned" />}
      {waiting && !request.assigneeActive && <LifecycleText kind="evidence_request" state="assignee_inactive" />}
    </InlineRow>
  );
}

/** A review decision in the status kit: an acceptance or follow-up is a disposition; a return or rejection ends that submission. */
function ReviewDecision({ review }: { review: Review }) {
  const reviewer = review.reviewedBy?.displayName;
  if (review.decision === "returned") return <LifecycleText kind="evidence_request" state="returned" detail={reviewer} />;
  if (review.decision === "rejected") return <LifecycleText kind="evidence_request" state="rejected" detail={reviewer} />;
  return <DispositionText disposition={review.decision} reviewer={reviewer} />;
}

export function ReviewFacts({ review }: { review: Review }) {
  return (
    <TightStack>
      <InlineRow>
        <ReviewDecision review={review} />
        {review.independent === false && <LifecycleText kind="evidence_review" state="not_independent" />}
      </InlineRow>
      <RecordedBy label="Reviewed" person={review.reviewedBy} member={review.reviewedByMemberId} timestamp={review.reviewedAt} />
      <WrittenText as="p">{review.reason}</WrittenText>
    </TightStack>
  );
}

type Change = { at: string } & (
  | { kind: "reassigned"; change: NonNullable<EvidenceRequest["reassignments"]>[number] }
  | { kind: "due"; change: NonNullable<EvidenceRequest["dueDateChanges"]>[number] }
);

/** Each change of assignee and of due date, oldest first. */
function changesOf(request: EvidenceRequest): Change[] {
  const changes: Change[] = [
    ...(request.reassignments ?? []).map((change): Change => ({ kind: "reassigned", change, at: change.reassignedAt })),
    ...(request.dueDateChanges ?? []).map((change): Change => ({ kind: "due", change, at: change.changedAt })),
  ];
  return changes.sort((left, right) => Date.parse(left.at) - Date.parse(right.at));
}

/** Earlier submissions that came back, each with who reviewed it, when and why, and every reassignment and due date change with its reason. */
export function RequestHistory({ request, canDownload, level }: {
  request: EvidenceRequest;
  canDownload: boolean;
  /** Shared section heading level (2 on a record page, 3 inside a section or drawer); omits to follow the control outline. */
  level?: 2 | 3;
}) {
  const subsectionLevel = useControlSubsectionLevel();
  const headingId = useId();
  const history = request.history ?? [];
  const changes = changesOf(request);
  if (!history.length && !changes.length) return null;
  const list = (
    <Rows kind="log" aria-label="Request history">
      {history.map(({ submission, review }) => (
        <ListItem key={`attempt-${submission.attempt}`}
          label={submission.evidence.title}
          description={(
            <TightStack>
              <SubmittedBy submission={submission} />
              <ManualEvidenceDetails evidence={submission.evidence} file={submission.document} canDownload={canDownload} hideControlRevision />
              <ReviewFacts review={review} />
            </TightStack>
          )} />
      ))}
      {changes.map((entry, index) => entry.kind === "reassigned" ? (
        <ListItem key={`reassigned-${index}`}
          label={`Reassigned from ${entry.change.from.displayName} to ${entry.change.to.displayName}`}
          description={(
            <TightStack>
              <Person person={entry.change.reassignedBy} secondary={`Reassigned ${formatDateTime(entry.change.reassignedAt)}`} inline />
              <WrittenText as="p">{entry.change.reason}</WrittenText>
            </TightStack>
          )} />
      ) : (
        <ListItem key={`due-${index}`}
          label={<>Due date changed from <DateText value={entry.change.fromDueOn} /> to <DateText value={entry.change.toDueOn} /></>}
          description={(
            <TightStack>
              <Person person={entry.change.changedBy} secondary={`Changed ${formatDateTime(entry.change.changedAt)}`} inline />
              <WrittenText as="p">{entry.change.reason}</WrittenText>
            </TightStack>
          )} />
      ))}
    </Rows>
  );
  const effectiveLevel = level ?? subsectionLevel;
  if (effectiveLevel === 2 || effectiveLevel === 3) {
    return <Region title="History" level={effectiveLevel}>{list}</Region>;
  }
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Heading level={3} accessibilityLevel={4} id={headingId}>History</Heading>
      {list}
    </ContentStack>
  );
}

/** The request and its latest submission. Only a reader who may open the document library downloads a submitted file. */
export default function EvidenceRequestFacts({ request, hideSubmission, canDownload }: {
  request: EvidenceRequest; hideSubmission: boolean; canDownload: boolean;
}) {
  const level = useControlSubsectionLevel();
  const headingId = useId();
  return (
    <ContentStack>
      <TightStack>
        <Text type="supporting">{request.controlTitle}</Text>
        <Text type="supporting" color="secondary">Revision {request.controlRevision}</Text>
        <EvidenceRequestStatus request={request} />
        {request.period && (
          <TightStack>
            <Text type="supporting">
              Covers <DateText value={request.period.start} /> – <DateText value={request.period.end} />
            </Text>
            {request.period.reassignedFromMemberId && (
              <Text type="supporting" color="secondary">
                Asked of the control owner because the named assignee is no longer an active operator.
              </Text>
            )}
          </TightStack>
        )}
        <MemberPerson person={request.assignee} secondary="Assignee" operator={request.assigneeActive} inline />
        <RecordedBy label="Requested" person={request.requestedBy} member={request.requestedByMemberId} timestamp={request.requestedAt} />
      </TightStack>
      {request.submission && !hideSubmission && (
        <TightStack>
          <SubmittedBy submission={request.submission} />
          <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
          <ManualEvidenceDetails evidence={request.submission.evidence} file={request.submission.document}
            canDownload={canDownload} hideControlRevision />
        </TightStack>
      )}
      {request.review && (
        level === 3 ? (
          <Region title="Internal review" level={3}>
            <ReviewFacts review={request.review} />
          </Region>
        ) : (
          <ContentStack as="section" aria-labelledby={headingId}>
            <TightStack>
              <Heading level={3} accessibilityLevel={4} id={headingId}>Internal review</Heading>
              <ReviewFacts review={request.review} />
            </TightStack>
          </ContentStack>
        )
      )}
      {!hideSubmission && <RequestHistory request={request} canDownload={canDownload} />}
    </ContentStack>
  );
}
