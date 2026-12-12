import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { Ref } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineRow, TightStack } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { PolicyDate } from "./dates";
import PolicyStatus from "./PolicyStatus";
import type { Policy, PolicyRevision } from "./transport";

function RecordLine({ label, member, timestamp }: { label: string; member: PersonRecord | string; timestamp: string }) {
  return (
    <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
      {label} <bdi>{personInSentence(member)}</bdi> · <DateText value={timestamp} withTime />
    </Text>
  );
}

function PolicyPublication({
  revision,
  policy,
}: {
  revision: PolicyRevision;
  policy?: Pick<Policy, "inForceRevision" | "nextReviewOn">;
}) {
  const publication = revision.publication;
  if (!publication) return null;
  const nextReviewOn =
    policy && revision.state === "in_force" && policy.inForceRevision === revision.revision
      ? policy.nextReviewOn
      : publication.nextReviewOn;
  return (
    <TightStack>
      <RecordLine label="Scheduled by" member={publication.publishedBy ?? publication.publishedByMemberId} timestamp={publication.publishedAt} />
      <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
        Effective from <PolicyDate value={publication.effectiveFrom} missing="" /> ·{" "}
        {nextReviewOn ? (
          <>Next review <PolicyDate value={nextReviewOn} missing="" /></>
        ) : (
          "No review date"
        )}
        {publication.supersedesRevision !== null ? ` · Replaces revision ${publication.supersedesRevision}` : ""}
      </Text>
      {!publication.approvalRecorded && (
        <Text as="p" color="secondary">Approval record not kept: this revision took effect before approvals recorded independence and effective dates.</Text>
      )}
    </TightStack>
  );
}

function PolicyApproval({ revision }: { revision: PolicyRevision }) {
  const review = revision.review;
  if (!review) return null;
  return (
    <TightStack>
      <RecordLine label={review.decision === "approved" ? "Approved by" : "Changes requested by"}
        member={review.reviewedBy ?? review.reviewedByMemberId} timestamp={review.reviewedAt} />
      {review.singleOperator && <Text as="p" weight="semibold">No independent approver: the author approved this revision.</Text>}
      <WrittenText as="p" color="secondary">Reason: {review.reason}</WrittenText>
    </TightStack>
  );
}

export default function PolicyRevisionView({
  revision,
  policy,
  headingRef,
  headingLevel = 2,
  headingText,
  showStatus = true,
  showDraftLine = true,
}: {
  revision: PolicyRevision;
  policy?: Pick<Policy, "inForceRevision" | "nextReviewOn">;
  headingRef?: Ref<HTMLHeadingElement>;
  headingLevel?: 2 | 3;
  headingText?: string;
  showStatus?: boolean;
  showDraftLine?: boolean;
}) {
  const hasProcessLog = Boolean(
    showDraftLine
    || revision.change
    || revision.submission
    || revision.review
    || revision.publication,
  );
  return (
    <ContentStack>
      <InlineRow>
        <Heading level={headingLevel} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
          {headingText ?? `Revision ${revision.revision}`}
        </Heading>
        {showStatus && <PolicyStatus state={revision.state} />}
      </InlineRow>
      <WrittenText as="p" dir="auto">{revision.content}</WrittenText>
      {hasProcessLog && (
        <>
          <Divider />
          <TightStack>
            {showDraftLine && (
              <RecordLine label="Drafted by" member={revision.createdBy ?? revision.createdByMemberId} timestamp={revision.createdAt} />
            )}
            {revision.change && (
              <WrittenText as="p" type="supporting" color="secondary">
                {revision.change.class === "material" ? "Material change: people must acknowledge it again" : "Minor change"}
                {revision.change.reason ? ` · ${revision.change.reason}` : ""}
              </WrittenText>
            )}
            {revision.submission && (
              <RecordLine label="Submitted for review by" member={revision.submission.submittedBy ?? revision.submission.submittedByMemberId} timestamp={revision.submission.submittedAt} />
            )}
            <PolicyApproval revision={revision} />
            <PolicyPublication revision={revision} policy={policy} />
          </TightStack>
        </>
      )}
    </ContentStack>
  );
}
