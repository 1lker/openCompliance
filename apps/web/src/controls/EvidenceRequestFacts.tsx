import { useTranslation } from "react-i18next";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useId } from "react";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { awaitsSubmission, coveredBeforeAnswer, type EvidenceRequest, type RequestAttempt } from "./evidenceRequestTransport";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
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
  const { t } = useTranslation("controls-frameworks");
  if (!person) return <ScopeRecordTime label={t("actionBy", { value: label })} member={member} timestamp={timestamp} />;
  return <Person person={person} secondary={`${label} ${formatDateTime(timestamp)}`} inline />;
}

type Submission = NonNullable<EvidenceRequest["submission"]>;
type Review = RequestAttempt["review"];

export function SubmittedBy({ submission }: { submission: Submission }) {
  const { t } = useTranslation("controls-frameworks");
  return <RecordedBy label={t("submitted")} person={submission.submittedBy} member={submission.submittedByMemberId} timestamp={submission.submittedAt} />;
}

/**
 * The request's due, submitted, decided or covered state, plus any returned or inactive-assignee notice. A decided
 * submission waits for nobody, so its due date stands beside the decision without a late mark; who decided stands with
 * the review.
 */
export function EvidenceRequestStatus({ request }: { request: EvidenceRequest }) {
  const { t } = useTranslation("controls-frameworks");
  const waiting = awaitsSubmission(request);
  return (
    <InlineRow>
      {request.status === "submitted" && request.review
        ? <>
          <ReviewDecision decision={request.review.decision} />
          <DueText date={request.dueOn} state="none" prefix={t("due")} />
        </>
        : request.status === "submitted"
        ? <LifecycleText kind="evidence_request" state="submitted" detail={<>{t("dueText")} <DateText value={request.dueOn} /></>} />
        : coveredBeforeAnswer(request)
          ? <LifecycleText kind="evidence_request" state="covered" />
          : <DueText date={request.dueOn} state={request.overdue ? "overdue" : "due_soon"} />}
      {request.status === "returned" && waiting && <LifecycleText kind="evidence_request" state="returned" />}
      {waiting && !request.assigneeActive && <LifecycleText kind="evidence_request" state="assignee_inactive" />}
    </InlineRow>
  );
}

/** A review decision in the status kit: an acceptance or follow-up is a disposition; a return or rejection ends that submission. */
function ReviewDecision({ decision, reviewer }: { decision: Review["decision"]; reviewer?: string }) {
  if (decision === "returned") return <LifecycleText kind="evidence_request" state="returned" detail={reviewer} />;
  if (decision === "rejected") return <LifecycleText kind="evidence_request" state="rejected" detail={reviewer} />;
  return <DispositionText disposition={decision} reviewer={reviewer} />;
}

export function ReviewFacts({ review }: { review: Review }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <TightStack>
      <InlineRow>
        <ReviewDecision decision={review.decision} reviewer={review.reviewedBy?.displayName} />
        {review.independent === false && <LifecycleText kind="evidence_review" state="not_independent" />}
      </InlineRow>
      <RecordedBy label={t("reviewed")} person={review.reviewedBy} member={review.reviewedByMemberId} timestamp={review.reviewedAt} />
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
/** True when the request has submissions or changes to list: a caller that draws its own heading checks it first. */
export function hasRequestHistory(request: EvidenceRequest) {
  return Boolean((request.history ?? []).length || changesOf(request).length);
}

export function RequestHistory({ request, canDownload, level, bare = false }: {
  request: EvidenceRequest;
  canDownload: boolean;
  /** Shared section heading level (2 on a record page, 3 inside a section or drawer); omits to follow the control outline. */
  level?: 2 | 3;
  /** Only the list: the caller draws the heading (a peek's `PeekBlock`). */
  bare?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const subsectionLevel = useControlSubsectionLevel();
  const headingId = useId();
  const history = request.history ?? [];
  const changes = changesOf(request);
  if (!history.length && !changes.length) return null;
  const list = (
    <Rows kind="log" aria-label={t("requestHistory")}>
      {history.map(({ submission, review }) => (
        <ListItem key={`attempt-${submission.attempt}`}
          label={<Text dir="auto">{submission.evidence.title}</Text>}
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
          label={<Text dir="auto">{t("reassignedFrom1To2", { value: entry.change.from.displayName, second: entry.change.to.displayName })}</Text>}
          description={(
            <TightStack>
              <Person person={entry.change.reassignedBy} secondary={t("reassigned1", { value: formatDateTime(entry.change.reassignedAt) })} inline />
              <WrittenText as="p">{entry.change.reason}</WrittenText>
            </TightStack>
          )} />
      ) : (
        <ListItem key={`due-${index}`}
          label={<>{t("dueDateChangedFrom")} <DateText value={entry.change.fromDueOn} /> {t("to")} <DateText value={entry.change.toDueOn} /></>}
          description={(
            <TightStack>
              <Person person={entry.change.changedBy} secondary={t("changed1", { value: formatDateTime(entry.change.changedAt) })} inline />
              <WrittenText as="p">{entry.change.reason}</WrittenText>
            </TightStack>
          )} />
      ))}
    </Rows>
  );
  if (bare) return list;
  const effectiveLevel = level ?? subsectionLevel;
  if (effectiveLevel === 2 || effectiveLevel === 3) {
    return <Region title={t("history")} level={effectiveLevel}>{list}</Region>;
  }
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Heading level={3} accessibilityLevel={4} id={headingId}>{t("history")}</Heading>
      {list}
    </ContentStack>
  );
}
