import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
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
import { Fact } from "../ui/Fact";
import { UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";

function PinnedAudit({
  audit,
  engagementId,
  separated,
}: {
  audit: SelectedInternalAudit;
  engagementId: string;
  separated: boolean;
}) {
  const auditorLabel = audit.auditor ? personName(audit.auditor) : (audit.auditorName || UNKNOWN_MEMBER_LABEL);
  return (
    <VStack as="li" gap={3}>
      {separated && <Divider />}
      <VStack gap={1}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Link href={internalAuditHref(audit.id, { revision: audit.revision, engagementId })}>
            {audit.title}
          </Link>
          <AuditStatusText status={audit.status} />
        </HStack>
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>Revision {audit.revision}</Fact>
          <Fact>Auditor: {auditorLabel}</Fact>
          <Fact>
            {audit.auditDate
              ? <>Held <DateText value={audit.auditDate} /></>
              : <>Planned <DateText value={audit.plannedDate} /></>}
          </Fact>
        </Text>
      </VStack>
      {audit.scope && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Scope</Text>
          <WrittenText as="p"><bdi>{audit.scope}</bdi></WrittenText>
        </VStack>
      )}
      {audit.criteria && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Criteria</Text>
          <WrittenText as="p"><bdi>{audit.criteria}</bdi></WrittenText>
        </VStack>
      )}
      {audit.independenceNote && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Independence note</Text>
          <WrittenText as="p"><bdi>{audit.independenceNote}</bdi></WrittenText>
        </VStack>
      )}
      {audit.summary && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Summary</Text>
          <WrittenText as="p"><bdi>{audit.summary}</bdi></WrittenText>
        </VStack>
      )}
      {audit.findings.length > 0 && (
        <VStack gap={2}>
          <Text type="label" color="secondary">Pinned findings ({audit.findings.length})</Text>
          <List aria-label={`Pinned findings for ${audit.title}`} hasDividers edge="flush">
            {audit.findings.map((finding) => (
              <ListItem
                key={finding.id}
                label={(
                  <HStack gap={2} vAlign="center" wrap="wrap">
                    <Text type="label">{finding.title}</Text>
                    <FindingGradeText grade={finding.grade} />
                  </HStack>
                )}
                description={(
                  <VStack gap={1}>
                    <WrittenText as="p"><bdi>{finding.description}</bdi></WrittenText>
                    {finding.nonconformityIds.length > 0 && (
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        {finding.nonconformityIds.map((ncId) => (
                          <Link key={ncId} href={nonconformityHref(ncId, { engagementId })} hasUnderline>
                            NC-{ncId}
                          </Link>
                        ))}
                      </HStack>
                    )}
                  </VStack>
                )}
              />
            ))}
          </List>
        </VStack>
      )}
    </VStack>
  );
}

function PinnedReview({
  review,
  engagementId,
  separated,
}: {
  review: SelectedManagementReview;
  engagementId: string;
  separated: boolean;
}) {
  return (
    <VStack as="li" gap={3}>
      {separated && <Divider />}
      <VStack gap={1}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Link href={managementReviewHref(review.id, { revision: review.revision, engagementId })}>
            {review.title}
          </Link>
          <ReviewStatusText status={review.status} />
        </HStack>
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>Revision {review.revision}</Fact>
          <Fact>Held <DateText value={review.reviewDate} /></Fact>
          <Fact>
            {review.addressedCount + review.notApplicableCount} of {MANAGEMENT_REVIEW_INPUTS.length} inputs covered
          </Fact>
        </Text>
      </VStack>
      {review.summary && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Summary</Text>
          <WrittenText as="p"><bdi>{review.summary}</bdi></WrittenText>
        </VStack>
      )}
      {review.decisions.length > 0 && (
        <VStack gap={2}>
          <Text type="label" color="secondary">Decisions ({review.decisions.length})</Text>
          <List aria-label={`Pinned decisions for ${review.title}`} hasDividers edge="flush">
            {review.decisions.map((decision, idx) => (
              <ListItem
                key={`${decision.category}:${idx}`}
                label={DECISION_CATEGORY_LABELS[decision.category]}
                description={<WrittenText as="p"><bdi>{decision.summary}</bdi></WrittenText>}
              />
            ))}
          </List>
        </VStack>
      )}
      {review.actions.length > 0 && (
        <VStack gap={2}>
          <Text type="label" color="secondary">Pinned actions ({review.actions.length})</Text>
          <List aria-label={`Pinned actions for ${review.title}`} hasDividers edge="flush">
            {review.actions.map((action) => (
              <ListItem
                key={action.id}
                label={(
                  <HStack gap={2} vAlign="center" wrap="wrap">
                    <Text type="label">{action.title}</Text>
                    <ReviewActionStatusText status={action.status} />
                  </HStack>
                )}
                description={(
                  <Text type="supporting" color="secondary" className="oc-facts-line">
                    <Fact>Owner: {action.owner ? personName(action.owner) : UNKNOWN_MEMBER_LABEL}</Fact>
                    <Fact>Due <DateText value={action.dueOn} /></Fact>
                  </Text>
                )}
              />
            ))}
          </List>
        </VStack>
      )}
    </VStack>
  );
}

function PinnedNonconformity({
  nc,
  engagementId,
  separated,
}: {
  nc: SelectedNonconformity;
  engagementId: string;
  separated: boolean;
}) {
  return (
    <VStack as="li" gap={3}>
      {separated && <Divider />}
      <VStack gap={1}>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Link href={nonconformityHref(nc.id, { revision: nc.revision, engagementId })}>
            {nc.title}
          </Link>
          <NonconformityStatusText status={nc.status} />
        </HStack>
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>Revision {nc.revision}</Fact>
          <Fact>{SEVERITY_LABELS[nc.severity]}</Fact>
          <Fact>Owner: {nc.owner ? personName(nc.owner) : UNKNOWN_MEMBER_LABEL}</Fact>
        </Text>
      </VStack>
      {nc.description && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Description</Text>
          <WrittenText as="p"><bdi>{nc.description}</bdi></WrittenText>
        </VStack>
      )}
      {nc.rootCause && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Root cause</Text>
          <WrittenText as="p"><bdi>{nc.rootCause}</bdi></WrittenText>
        </VStack>
      )}
      {nc.correctiveAction && (
        <VStack gap={1}>
          <Text type="label" color="secondary">Corrective action</Text>
          <WrittenText as="p"><bdi>{nc.correctiveAction}</bdi></WrittenText>
        </VStack>
      )}
      {nc.effectivenessReviews.length > 0 && (
        <VStack gap={2}>
          <Text type="label" color="secondary">Effectiveness reviews ({nc.effectivenessReviews.length})</Text>
          <List aria-label={`Pinned effectiveness reviews for ${nc.title}`} hasDividers edge="flush">
            {nc.effectivenessReviews.map((review) => (
              <ListItem
                key={review.id}
                label={(
                  <HStack gap={2} vAlign="center" wrap="wrap">
                    <EffectivenessOutcomeText outcome={review.outcome} />
                    <Text type="supporting" color="secondary">
                      Reviewed <DateText value={review.reviewedOn} />
                    </Text>
                  </HStack>
                )}
                description={(
                  <VStack gap={1}>
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact>Reviewer: {review.reviewer ? personName(review.reviewer) : UNKNOWN_MEMBER_LABEL}</Fact>
                      <Fact>Revision {review.nonconformityRevision}</Fact>
                    </Text>
                    <WrittenText as="p"><bdi>{review.notes}</bdi></WrittenText>
                  </VStack>
                )}
              />
            ))}
          </List>
        </VStack>
      )}
    </VStack>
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
  headingLevel = 2,
}: {
  engagementId: string;
  internalAudits: readonly SelectedInternalAudit[];
  managementReviews: readonly SelectedManagementReview[];
  nonconformities: readonly SelectedNonconformity[];
  headingLevel?: 2 | 3;
}) {
  const total = internalAudits.length + managementReviews.length + nonconformities.length;
  if (total === 0) return null;
  const subheadingLevel = headingLevel === 2 ? 3 : 4;

  return (
    <Region
      title={`Internal audits, management reviews and corrective actions (${total})`}
      headingId="pinned-governance-heading"
      level={headingLevel}
      description="Governance records pinned at the revision selected for this engagement."
    >
      <VStack gap={5}>
        {internalAudits.length > 0 && (
          <VStack gap={3}>
            <Heading level={subheadingLevel}>Internal audits ({internalAudits.length})</Heading>
            <VStack as="ul" gap={4} aria-label="Selected internal audits">
              {internalAudits.map((audit, index) => (
                <PinnedAudit key={audit.id} audit={audit} engagementId={engagementId} separated={index > 0} />
              ))}
            </VStack>
          </VStack>
        )}

        {managementReviews.length > 0 && (
          <VStack gap={3}>
            <Heading level={subheadingLevel}>Management reviews ({managementReviews.length})</Heading>
            <VStack as="ul" gap={4} aria-label="Selected management reviews">
              {managementReviews.map((review, index) => (
                <PinnedReview key={review.id} review={review} engagementId={engagementId} separated={index > 0} />
              ))}
            </VStack>
          </VStack>
        )}

        {nonconformities.length > 0 && (
          <VStack gap={3}>
            <Heading level={subheadingLevel}>Corrective actions ({nonconformities.length})</Heading>
            <VStack as="ul" gap={4} aria-label="Selected corrective actions">
              {nonconformities.map((nc, index) => (
                <PinnedNonconformity key={nc.id} nc={nc} engagementId={engagementId} separated={index > 0} />
              ))}
            </VStack>
          </VStack>
        )}
      </VStack>
    </Region>
  );
}
