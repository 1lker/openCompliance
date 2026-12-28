import { Notice } from "../ui/states/Notice";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { Fragment } from "react";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, Facts, InlineFacts, ProseMeasure, Region, TightStack, Timeline, TimelineEntry, type FactItem } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { WrittenText } from "../ui/WrittenText";
import { PolicyDate } from "./dates";
import { PolicyLanguageSwitch, usePolicyTextLanguage } from "./PolicyTextLanguage";
import { textIn } from "./secondText";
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
      {review.singleOperator && <Notice status="warning" title={t("policies.noIndependentApprover")} />}
      <WrittenText as="p" color="secondary">{t("policies.reviewReasonText", { reason: review.reason })}</WrittenText>
    </TightStack>
  );
}

export default function PolicyRevisionView({
  revision,
  policy,
  headingLevel = 2,
  headingText,
  showHeading = true,
}: {
  revision: PolicyRevision;
  policy?: Pick<Policy, "inForceRevision" | "nextReviewOn">;
  headingLevel?: 2 | 3;
  headingText?: string;
  showHeading?: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { language, setLanguage } = usePolicyTextLanguage(revision.secondText);
  const text = textIn(revision, language);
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
        <Heading level={headingLevel}>
          {headingText ?? t("policies.numberedRevision", { value: formatInlineCount(revision.revision) })}
        </Heading>
      )}
      {revision.secondText && <PolicyLanguageSwitch second={revision.secondText} value={language} onChange={setLanguage} />}
      {text.title !== revision.title && <Heading level={headingLevel}>{text.title}</Heading>}
      <MarkdownText text={text.content} />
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

/**
 * The sign-off of one revision on the policy record (DESIGN.md "Record page", pattern 1 History): one `TimelineEntry` per
 * step, grouping a draft, approval and scheduling by one person in the same minute. Other steps keep
 * the date on the same line and the reason given under the step it belongs to. The effective date and next review of
 * the revision in force are in the page's Properties, so they are left out here for that revision only; a revision
 * scheduled for later keeps its own.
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
  const minute = (value: string) => new Date(value).setUTCSeconds(0, 0);
  const sameStep = (member: string, at: string) =>
    member === revision.createdByMemberId && minute(at) === minute(revision.createdAt);
  const combined = !submission && review?.decision === "approved" && publication
    && sameStep(review.reviewedByMemberId, review.reviewedAt)
    && sameStep(publication.publishedByMemberId, publication.publishedAt);
  const signed = (person: PersonRecord | null | undefined, at: string) => ({
    at: <DateText value={at} withTime />,
    by: [<MemberPerson key="who" person={person} inline />],
  });
  const scheduleFacts: FactItem[] = publication ? [
    ...(!inForceHere ? [{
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
    ...(publication.supersedesRevision !== null ? [{
      label: t("policies.replaces"),
      value: t("policies.numberedRevision", { value: formatInlineCount(publication.supersedesRevision) }),
    }] : []),
    ...(!publication.approvalRecorded ? [{ label: t("policies.approvalRecord"), value: <Text as="p">{t("policies.approvalNotKept")}</Text> }] : []),
  ] : [];
  const approval = review && (
    <ProseMeasure>
      <TightStack>
        {review.singleOperator && <Notice status="warning" title={t("policies.noIndependentApprover")} />}
        <WrittenText as="p" dir="auto">{review.reason}</WrittenText>
      </TightStack>
    </ProseMeasure>
  );
  const schedule = scheduleFacts.length > 0 && <Facts placement="peek" aria-label={t("policies.scheduled")} items={scheduleFacts} />;
  return (
    <Region title={t("policies.signOff")}>
      <Timeline aria-label={t("policies.signOff")}>
        <TimelineEntry icon="oc:draft" title={combined ? t("policies.draftedApprovedScheduled") : t("policies.drafted")}
          {...signed(revision.createdBy, revision.createdAt)}>
          {change && (
            <TightStack>
              <Text as="p" color="secondary">{change.class === "material" ? t("policies.materialAcknowledgement") : t("policies.minorChange")}</Text>
              {change.reason && <WrittenText as="p" dir="auto">{change.reason}</WrittenText>}
            </TightStack>
          )}
          {combined && approval}
          {combined && schedule}
        </TimelineEntry>
        {!combined && submission && (
          <TimelineEntry icon="oc:remind" title={t("policies.submitted")} {...signed(submission.submittedBy, submission.submittedAt)} />
        )}
        {!combined && review && (
          <TimelineEntry icon={review.decision === "approved" ? "oc:approved" : "oc:withdrawn"} tone={review.decision === "approved" ? "success" : "warning"}
            title={review.decision === "approved" ? t("policies.approved") : t("policies.changesRequested")}
            {...signed(review.reviewedBy, review.reviewedAt)}>
            {approval}
          </TimelineEntry>
        )}
        {!combined && publication && (
          <TimelineEntry icon="oc:factDate" title={t("policies.scheduled")} {...signed(publication.publishedBy, publication.publishedAt)}>
            {schedule}
          </TimelineEntry>
        )}
      </Timeline>
    </Region>
  );
}
