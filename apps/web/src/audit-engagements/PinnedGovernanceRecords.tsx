import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import {
  DECISION_CATEGORY_LABELS,
  MANAGEMENT_REVIEW_INPUTS,
  SEVERITY_LABELS,
} from "../internal-audits/constants";
import {
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
} from "../internal-audits/route";
import {
  AuditStatusText,
  EffectivenessOutcomeText,
  FindingGradeText,
  NonconformityStatusText,
  ReviewActionStatusText,
  ReviewStatusText,
} from "../internal-audits/StatusBadges";
import type {
  SelectedInternalAudit,
  SelectedManagementReview,
  SelectedNonconformity,
} from "../internal-audits/types";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, InlineFacts, InlineRow, ProseMeasure, Rows, TightStack } from "../ui/layout";
import { UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { TextLink } from "../ui/layout/TextLink";

/** A labelled paragraph of a pinned record, kept to the reading measure. */
function PinnedText({ label, children }: { label: string; children: ReactNode }) {
  return (
    <ProseMeasure>
      <TightStack>
        <Text type="label" color="secondary">{label}</Text>
        <WrittenText as="p"><bdi>{children}</bdi></WrittenText>
      </TightStack>
    </ProseMeasure>
  );
}

function PinnedAudit({
  audit,
  engagementId,
}: {
  audit: SelectedInternalAudit;
  engagementId: string;
}) {
  const auditorLabel = audit.auditor ? personName(audit.auditor) : (audit.auditorName || UNKNOWN_MEMBER_LABEL);
  return (
    <ContentStack>
      <TightStack>
        <InlineRow>
          <Link href={internalAuditHref(audit.id, { revision: audit.revision, engagementId })}>
            {audit.title}
          </Link>
          <AuditStatusText status={audit.status} />
        </InlineRow>
        <InlineFacts
          items={[
            `Revision ${audit.revision}`,
            `Auditor: ${auditorLabel}`,
            audit.auditDate
              ? <>Held <DateText value={audit.auditDate} /></>
              : <>Planned <DateText value={audit.plannedDate} /></>,
          ]}
        />
      </TightStack>
      {audit.scope && <PinnedText label="Scope">{audit.scope}</PinnedText>}
      {audit.criteria && <PinnedText label="Criteria">{audit.criteria}</PinnedText>}
      {audit.independenceNote && <PinnedText label="Independence note">{audit.independenceNote}</PinnedText>}
      {audit.summary && <PinnedText label="Summary">{audit.summary}</PinnedText>}
      {audit.findings.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">Pinned findings ({audit.findings.length})</Text>
            <Rows aria-label={`Pinned findings for ${audit.title}`}>
              {audit.findings.map((finding) => (
                <ListItem
                  key={finding.id}
                  label={(
                    <InlineRow>
                      <Text type="label">{finding.title}</Text>
                      <FindingGradeText grade={finding.grade} />
                    </InlineRow>
                  )}
                  description={(
                    <TightStack>
                      <WrittenText as="p"><bdi>{finding.description}</bdi></WrittenText>
                      {finding.nonconformityIds.length > 0 && (
                        <InlineRow>
                          {finding.nonconformityIds.map((ncId) => (
                            <TextLink key={ncId} href={nonconformityHref(ncId, { engagementId })}>
                              NC-{ncId}
                            </TextLink>
                          ))}
                        </InlineRow>
                      )}
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
          </TightStack>
        </ProseMeasure>
      )}
    </ContentStack>
  );
}

function PinnedReview({
  review,
  engagementId,
}: {
  review: SelectedManagementReview;
  engagementId: string;
}) {
  return (
    <ContentStack>
      <TightStack>
        <InlineRow>
          <Link href={managementReviewHref(review.id, { revision: review.revision, engagementId })}>
            {review.title}
          </Link>
          <ReviewStatusText status={review.status} />
        </InlineRow>
        <InlineFacts
          items={[
            `Revision ${review.revision}`,
            <>Held <DateText value={review.reviewDate} /></>,
            `${review.addressedCount + review.notApplicableCount} of ${MANAGEMENT_REVIEW_INPUTS.length} inputs covered`,
          ]}
        />
      </TightStack>
      {review.summary && <PinnedText label="Summary">{review.summary}</PinnedText>}
      {review.decisions.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">Decisions ({review.decisions.length})</Text>
            <Rows aria-label={`Pinned decisions for ${review.title}`}>
              {review.decisions.map((decision, idx) => (
                <ListItem
                  key={`${decision.category}:${idx}`}
                  label={DECISION_CATEGORY_LABELS[decision.category]}
                  description={<WrittenText as="p"><bdi>{decision.summary}</bdi></WrittenText>}
                />
              ))}
            </Rows>
          </TightStack>
        </ProseMeasure>
      )}
      {review.actions.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">Pinned actions ({review.actions.length})</Text>
            <Rows aria-label={`Pinned actions for ${review.title}`}>
              {review.actions.map((action) => (
                <ListItem
                  key={action.id}
                  label={(
                    <InlineRow>
                      <Text type="label">{action.title}</Text>
                      <ReviewActionStatusText status={action.status} />
                    </InlineRow>
                  )}
                  description={(
                    <InlineFacts
                      items={[
                        `Owner: ${action.owner ? personName(action.owner) : UNKNOWN_MEMBER_LABEL}`,
                        <>Due <DateText value={action.dueOn} /></>,
                      ]}
                    />
                  )}
                />
              ))}
            </Rows>
          </TightStack>
        </ProseMeasure>
      )}
    </ContentStack>
  );
}

function PinnedNonconformity({
  nc,
  engagementId,
}: {
  nc: SelectedNonconformity;
  engagementId: string;
}) {
  return (
    <ContentStack>
      <TightStack>
        <InlineRow>
          <Link href={nonconformityHref(nc.id, { revision: nc.revision, engagementId })}>
            {nc.title}
          </Link>
          <NonconformityStatusText status={nc.status} />
        </InlineRow>
        <InlineFacts
          items={[
            `Revision ${nc.revision}`,
            SEVERITY_LABELS[nc.severity],
            `Owner: ${nc.owner ? personName(nc.owner) : UNKNOWN_MEMBER_LABEL}`,
          ]}
        />
      </TightStack>
      {nc.description && <PinnedText label="Description">{nc.description}</PinnedText>}
      {nc.rootCause && <PinnedText label="Root cause">{nc.rootCause}</PinnedText>}
      {nc.correctiveAction && <PinnedText label="Corrective action">{nc.correctiveAction}</PinnedText>}
      {nc.effectivenessReviews.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">Effectiveness reviews ({nc.effectivenessReviews.length})</Text>
            <Rows aria-label={`Pinned effectiveness reviews for ${nc.title}`}>
              {nc.effectivenessReviews.map((review) => (
                <ListItem
                  key={review.id}
                  label={(
                    <InlineRow>
                      <EffectivenessOutcomeText outcome={review.outcome} />
                      <Text type="supporting" color="secondary">
                        Reviewed <DateText value={review.reviewedOn} />
                      </Text>
                    </InlineRow>
                  )}
                  description={(
                    <TightStack>
                      <InlineFacts
                        items={[
                          `Reviewer: ${review.reviewer ? personName(review.reviewer) : UNKNOWN_MEMBER_LABEL}`,
                          `Revision ${review.nonconformityRevision}`,
                        ]}
                      />
                      <WrittenText as="p"><bdi>{review.notes}</bdi></WrittenText>
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
          </TightStack>
        </ProseMeasure>
      )}
    </ContentStack>
  );
}

/**
 * Read-only pinned governance records (internal audits, management reviews, and nonconformities /
 * corrective actions) selected for an audit engagement, showing frozen revision details inline
 * and linking directly to the pinned revision snapshot.
 */
export default function PinnedGovernanceRecords({
  engagementId,
  internalAudits,
  managementReviews,
  nonconformities,
}: {
  engagementId: string;
  internalAudits: readonly SelectedInternalAudit[];
  managementReviews: readonly SelectedManagementReview[];
  nonconformities: readonly SelectedNonconformity[];
}) {
  const total = internalAudits.length + managementReviews.length + nonconformities.length;
  if (total === 0) return null;

  return (
    <Region
      title={`Internal audits, management reviews and corrective actions (${total})`}
      headingId="pinned-governance-heading"
      level={2}
      description="Governance records pinned at the revision selected for this engagement."
    >
      <ContentStack>
        {internalAudits.length > 0 && (
          <Region title={`Internal audits (${internalAudits.length})`} level={3}>
            <DividerRows aria-label="Selected internal audits">
              {internalAudits.map((audit) => (
                <PinnedAudit key={audit.id} audit={audit} engagementId={engagementId} />
              ))}
            </DividerRows>
          </Region>
        )}

        {managementReviews.length > 0 && (
          <Region title={`Management reviews (${managementReviews.length})`} level={3}>
            <DividerRows aria-label="Selected management reviews">
              {managementReviews.map((review) => (
                <PinnedReview key={review.id} review={review} engagementId={engagementId} />
              ))}
            </DividerRows>
          </Region>
        )}

        {nonconformities.length > 0 && (
          <Region title={`Corrective actions (${nonconformities.length})`} level={3}>
            <DividerRows aria-label="Selected corrective actions">
              {nonconformities.map((nc) => (
                <PinnedNonconformity key={nc.id} nc={nc} engagementId={engagementId} />
              ))}
            </DividerRows>
          </Region>
        )}
      </ContentStack>
    </Region>
  );
}
