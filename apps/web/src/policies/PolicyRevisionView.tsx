import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type Ref } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, Facts, InlineFacts, ProseMeasure, Region, TightStack, type FactItem } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { WrittenText } from "../ui/WrittenText";
import { PolicyDate } from "./dates";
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
  const { t } = useTranslation("policies-risks-checks");
  const publication = revision.publication;
  if (!publication) return null;
  const nextReviewOn =
    policy && revision.state === "in_force" && policy.inForceRevision === revision.revision
      ? policy.nextReviewOn
      : publication.nextReviewOn;
  return (
    <TightStack>
      <RecordLine label={t("policies.scheduledBy")} member={publication.publishedBy ?? publication.publishedByMemberId} timestamp={publication.publishedAt} />
      <InlineFacts
        items={[
          <Fragment key="effective"><Trans ns="policies-risks-checks" i18nKey="policies.effectiveFromDate" components={{ date: <PolicyDate value={publication.effectiveFrom} missing="" /> }} /></Fragment>,
          nextReviewOn ? <Fragment key="review"><Trans ns="policies-risks-checks" i18nKey="policies.nextReviewDate" components={{ date: <PolicyDate value={nextReviewOn} missing="" /> }} /></Fragment> : false,
          publication.supersedesRevision !== null ? t("policies.replacesRevision", { value: formatInlineCount(publication.supersedesRevision) }) : false,
        ]}
      />
      {!publication.approvalRecorded && (
        <Text as="p" color="secondary">{t("policies.approvalRecordUnavailable")}</Text>
      )}
    </TightStack>
  );
}

function PolicyApproval({ revision }: { revision: PolicyRevision }) {
  const { t } = useTranslation("policies-risks-checks");
  const review = revision.review;
  if (!review) return null;
  return (
    <TightStack>
      <RecordLine label={review.decision === "approved" ? t("policies.approvedBy") : t("policies.changesRequestedBy")}
        member={review.reviewedBy ?? review.reviewedByMemberId} timestamp={review.reviewedAt} />
      {review.singleOperator && <Text as="p">{t("policies.noIndependentApprover")}</Text>}
      <WrittenText as="p" color="secondary">{t("policies.reviewReasonText", { reason: review.reason })}</WrittenText>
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
}: {
  revision: PolicyRevision;
  policy?: Pick<Policy, "inForceRevision" | "nextReviewOn">;
  headingRef?: Ref<HTMLHeadingElement>;
  headingLevel?: 2 | 3;
  headingText?: string;
  showHeading?: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const hasProcessLog = Boolean(
    revision.change
    || revision.submission
    || revision.review
    || revision.publication,
  );
  const changeLabel = revision.change?.class === "material" ? t("policies.materialAcknowledgement") : t("policies.minorChange");
  return (
    <ContentStack>
      {showHeading && (
        <Heading level={headingLevel} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
          {headingText ?? t("policies.numberedRevision", { value: formatInlineCount(revision.revision) })}
        </Heading>
      )}
      <MarkdownText text={revision.content} />
      {hasProcessLog && (
        <TightStack>
          {revision.change && (
            <WrittenText as="p" color="secondary">
              {revision.change.reason ? t("policies.changeWithReason", { change: changeLabel, reason: revision.change.reason }) : changeLabel}
            </WrittenText>
          )}
          {revision.submission && (
            <RecordLine label={t("policies.submittedForReviewBy")} member={revision.submission.submittedBy ?? revision.submission.submittedByMemberId} timestamp={revision.submission.submittedAt} />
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
 * The sign-off of one revision on the policy record (DESIGN.md "Record page" and facts strip): who drafted, submitted,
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
  const { t } = useTranslation("policies-risks-checks");
  const { change, submission, review, publication } = revision;
  const inForceHere = policy.inForceRevision !== null && policy.inForceRevision === revision.revision;
  const nextReviewOn = publication && !inForceHere ? publication.nextReviewOn : null;
  const steps: FactItem[] = [
    { label: t("policies.drafted"), value: <SignedBy person={revision.createdBy} at={revision.createdAt} /> },
    ...(submission ? [{
      label: t("policies.submitted"),
      value: <SignedBy person={submission.submittedBy} at={submission.submittedAt} />,
    }] : []),
    ...(review ? [{
      label: review.decision === "approved" ? t("policies.approved") : t("policies.changesRequested"),
      value: <SignedBy person={review.reviewedBy} at={review.reviewedAt} />,
    }] : []),
    ...(publication ? [{
      label: t("policies.scheduled"),
      value: <SignedBy person={publication.publishedBy} at={publication.publishedAt} />,
    }] : []),
    ...(publication && !inForceHere ? [{
      label: t("policies.effectiveFrom"),
      value: (
        <TightStack>
          <PolicyDate value={publication.effectiveFrom} missing="" />
          {nextReviewOn && (
            <Text type="supporting" color="secondary"><Trans ns="policies-risks-checks" i18nKey="policies.nextReviewDate" components={{ date: <PolicyDate value={nextReviewOn} missing="" /> }} /></Text>
          )}
        </TightStack>
      ),
    }] : []),
  ];
  const reasons: FactItem[] = [
    ...(change ? [{
      label: t("policies.change"),
      value: (
        <TightStack>
          <Text as="p">{change.class === "material" ? t("policies.materialAcknowledgement") : t("policies.minorChange")}</Text>
          {change.reason && <WrittenText as="p" dir="auto">{change.reason}</WrittenText>}
        </TightStack>
      ),
    }] : []),
    ...(review ? [{
      label: t("policies.reviewReason"),
      value: (
        <TightStack>
          {review.singleOperator && <Text as="p">{t("policies.noIndependentApprover")}</Text>}
          <WrittenText as="p" dir="auto">{review.reason}</WrittenText>
        </TightStack>
      ),
    }] : []),
    ...(publication && publication.supersedesRevision !== null ? [{
      label: t("policies.replaces"),
      value: t("policies.numberedRevision", { value: formatInlineCount(publication.supersedesRevision) }),
    }] : []),
    ...(publication && !publication.approvalRecorded ? [{
      label: t("policies.approvalRecord"),
      value: <Text as="p">{t("policies.approvalNotKept")}</Text>,
    }] : []),
  ];
  return (
    <Region title={t("policies.signOff")}>
      <ContentStack>
        <Facts placement="page" aria-label={t("policies.signOff")} items={steps} />
        {reasons.length > 0 && (
          <ProseMeasure>
            <Facts placement="stack" aria-label={t("policies.reasons")} items={reasons} />
          </ProseMeasure>
        )}
      </ContentStack>
    </Region>
  );
}
