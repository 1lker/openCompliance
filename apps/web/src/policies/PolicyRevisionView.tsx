import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type Ref } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, Facts, InlineFacts, InlineRow, Region, TightStack, type FactItem } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { PolicyDate } from "./dates";
import PolicyStatus from "./PolicyStatus";
import type { Policy, PolicyRevision } from "./transport";

function RecordLine({ label, member, timestamp }: { label: string; member: PersonRecord | string; timestamp: string }) {
  return (
    <InlineFacts
      items={[
        <Fragment key="who">{label} <bdi>{personInSentence(member)}</bdi></Fragment>,
        <DateText key="at" value={timestamp} withTime />,
      ]}
    />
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
      <InlineFacts
        items={[
          <Fragment key="effective">Effective from <PolicyDate value={publication.effectiveFrom} missing="" /></Fragment>,
          nextReviewOn ? <Fragment key="review">Next review <PolicyDate value={nextReviewOn} missing="" /></Fragment> : false,
          publication.supersedesRevision !== null ? `Replaces revision ${publication.supersedesRevision}` : false,
        ]}
      />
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
      {review.singleOperator && <Text as="p">No independent approver: the author approved this revision.</Text>}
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
  showHeading = true,
  showStatus = true,
  showDraftLine = true,
}: {
  revision: PolicyRevision;
  policy?: Pick<Policy, "inForceRevision" | "nextReviewOn">;
  headingRef?: Ref<HTMLHeadingElement>;
  headingLevel?: 2 | 3;
  headingText?: string;
  showHeading?: boolean;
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
      {(showHeading || showStatus) && (
        <InlineRow>
          {showHeading && (
            <Heading level={headingLevel} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
              {headingText ?? `Revision ${revision.revision}`}
            </Heading>
          )}
          {showStatus && <PolicyStatus state={revision.state} />}
        </InlineRow>
      )}
      <WrittenText as="p" dir="auto">{revision.content}</WrittenText>
      {hasProcessLog && (
        <TightStack>
          {showDraftLine && (
            <RecordLine label="Drafted by" member={revision.createdBy ?? revision.createdByMemberId} timestamp={revision.createdAt} />
          )}
          {revision.change && (
            <WrittenText as="p" type="supporting" color="secondary">
              {revision.change.class === "material" ? "Material change: people must acknowledge it again" : "Minor change"}
              {revision.change.reason ? `. ${revision.change.reason}` : ""}
            </WrittenText>
          )}
          {revision.submission && (
            <RecordLine label="Submitted for review by" member={revision.submission.submittedBy ?? revision.submission.submittedByMemberId} timestamp={revision.submission.submittedAt} />
          )}
          <PolicyApproval revision={revision} />
          <PolicyPublication revision={revision} policy={policy} />
        </TightStack>
      )}
    </ContentStack>
  );
}

/** Who signed a step and when: the person's name over the date and time. */
function SignedBy({ person, at }: { person: PersonRecord | null | undefined; at: string }) {
  return (
    <TightStack>
      <MemberPerson person={person} inline />
      <Text type="supporting" color="secondary"><DateText value={at} withTime /></Text>
    </TightStack>
  );
}

/**
 * The sign-off of one revision on the policy record (record-page-body; region and facts specs): who drafted, submitted,
 * approved and scheduled it, each name over its date in one row of facts, then the reasons given, each under its own
 * label. The effective date and next review of the revision in force are in the page's facts strip, so they are left
 * out here for that revision only; a revision scheduled for later keeps its own.
 */
export function PolicySignOff({
  revision,
  policy,
}: {
  revision: PolicyRevision;
  policy: Pick<Policy, "inForceRevision" | "nextReviewOn">;
}) {
  const { change, submission, review, publication } = revision;
  const inForceHere = policy.inForceRevision !== null && policy.inForceRevision === revision.revision;
  const nextReviewOn = publication && !inForceHere ? publication.nextReviewOn : null;
  const steps: FactItem[] = [
    { label: "Drafted", value: <SignedBy person={revision.createdBy} at={revision.createdAt} /> },
    ...(submission ? [{
      label: "Submitted",
      value: <SignedBy person={submission.submittedBy} at={submission.submittedAt} />,
    }] : []),
    ...(review ? [{
      label: review.decision === "approved" ? "Approved" : "Changes requested",
      value: <SignedBy person={review.reviewedBy} at={review.reviewedAt} />,
    }] : []),
    ...(publication ? [{
      label: "Scheduled",
      value: <SignedBy person={publication.publishedBy} at={publication.publishedAt} />,
    }] : []),
    ...(publication && !inForceHere ? [{
      label: "Effective from",
      value: (
        <TightStack>
          <PolicyDate value={publication.effectiveFrom} missing="" />
          {nextReviewOn && (
            <Text type="supporting" color="secondary">Next review <PolicyDate value={nextReviewOn} missing="" /></Text>
          )}
        </TightStack>
      ),
    }] : []),
  ];
  const reasons: FactItem[] = [
    ...(change ? [{
      label: "Change",
      value: (
        <TightStack>
          <Text as="p">{change.class === "material" ? "Material change: people must acknowledge it again" : "Minor change"}</Text>
          {change.reason && <WrittenText as="p" dir="auto">{change.reason}</WrittenText>}
        </TightStack>
      ),
    }] : []),
    ...(review ? [{
      label: review.decision === "approved" ? "Approval" : "Changes requested",
      value: (
        <TightStack>
          {review.singleOperator && <Text as="p">No independent approver: the author approved this revision.</Text>}
          <WrittenText as="p" dir="auto">{review.reason}</WrittenText>
        </TightStack>
      ),
    }] : []),
    ...(publication && publication.supersedesRevision !== null ? [{
      label: "Replaces",
      value: `Revision ${publication.supersedesRevision}`,
    }] : []),
    ...(publication && !publication.approvalRecorded ? [{
      label: "Approval record",
      value: <Text as="p">Not kept: this revision took effect before approvals recorded independence and effective dates.</Text>,
    }] : []),
  ];
  return (
    <Region title="Sign-off">
      <ContentStack>
        <Facts placement="page" aria-label="Sign-off" items={steps} />
        {reasons.length > 0 && <Facts placement="stack" aria-label="Reasons" items={reasons} />}
      </ContentStack>
    </Region>
  );
}
