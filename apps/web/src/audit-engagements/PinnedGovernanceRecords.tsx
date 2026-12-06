import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  MANAGEMENT_REVIEW_INPUTS,
  NONCONFORMITY_SOURCE_LABELS,
  SEVERITY_LABELS,
} from "../internal-audits/constants";
import {
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
} from "../internal-audits/route";
import {
  AuditStatusText,
  NonconformityStatusText,
  ReviewStatusText,
} from "../internal-audits/StatusBadges";
import type {
  InternalAudit,
  ManagementReview,
  Nonconformity,
} from "../internal-audits/types";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";

/**
 * Read-only pinned governance records (internal audits, management reviews, and nonconformities /
 * corrective actions) selected for an audit engagement. Reviewers see only selected revisions.
 */
export default function PinnedGovernanceRecords({
  internalAudits,
  managementReviews,
  nonconformities,
}: {
  internalAudits: readonly InternalAudit[];
  managementReviews: readonly ManagementReview[];
  nonconformities: readonly Nonconformity[];
}) {
  const total = internalAudits.length + managementReviews.length + nonconformities.length;
  if (total === 0) return null;

  return (
    <>
      <Divider />
      <VStack as="section" gap={4} aria-labelledby="pinned-governance-heading">
        <Heading level={3} id="pinned-governance-heading">
          Internal audits, management reviews and corrective actions ({total})
        </Heading>
        <Text as="p" color="secondary">
          Governance records pinned at the revision selected for this engagement.
        </Text>

        {internalAudits.length > 0 && (
          <VStack gap={2}>
            <Text type="label" weight="semibold">Internal audits ({internalAudits.length})</Text>
            <List aria-label="Selected internal audits" hasDividers edge="flush">
              {internalAudits.map((audit) => (
                <ListItem
                  key={audit.id}
                  label={(
                    <HStack gap={2} vAlign="center" wrap="wrap">
                      <Link href={internalAuditHref(audit.id)}>{audit.title}</Link>
                      <AuditStatusText status={audit.status} />
                    </HStack>
                  )}
                  description={(
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact>Revision {audit.revision}</Fact>
                      <Fact>Auditor: {audit.auditor ? personName(audit.auditor) : (audit.auditorName || UNKNOWN_MEMBER_LABEL)}</Fact>
                      <Fact>
                        {audit.auditDate
                          ? <>Held <DateText value={audit.auditDate} /></>
                          : <>Planned <DateText value={audit.plannedDate} /></>}
                      </Fact>
                    </Text>
                  )}
                />
              ))}
            </List>
          </VStack>
        )}

        {managementReviews.length > 0 && (
          <VStack gap={2}>
            <Text type="label" weight="semibold">Management reviews ({managementReviews.length})</Text>
            <List aria-label="Selected management reviews" hasDividers edge="flush">
              {managementReviews.map((review) => (
                <ListItem
                  key={review.id}
                  label={(
                    <HStack gap={2} vAlign="center" wrap="wrap">
                      <Link href={managementReviewHref(review.id)}>{review.title}</Link>
                      <ReviewStatusText status={review.status} />
                    </HStack>
                  )}
                  description={(
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact>Revision {review.revision}</Fact>
                      <Fact>Held <DateText value={review.reviewDate} /></Fact>
                      <Fact>
                        {review.addressedCount + review.notApplicableCount} of {MANAGEMENT_REVIEW_INPUTS.length} inputs covered
                      </Fact>
                    </Text>
                  )}
                />
              ))}
            </List>
          </VStack>
        )}

        {nonconformities.length > 0 && (
          <VStack gap={2}>
            <Text type="label" weight="semibold">Corrective actions ({nonconformities.length})</Text>
            <List aria-label="Selected corrective actions" hasDividers edge="flush">
              {nonconformities.map((nc) => (
                <ListItem
                  key={nc.id}
                  label={(
                    <HStack gap={2} vAlign="center" wrap="wrap">
                      <Link href={nonconformityHref(nc.id)}>{nc.title}</Link>
                      <NonconformityStatusText status={nc.status} />
                    </HStack>
                  )}
                  description={(
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact>Revision {nc.revision}</Fact>
                      <Fact>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Fact>
                      <Fact>{SEVERITY_LABELS[nc.severity]}</Fact>
                      <Fact>Owner: {nc.owner ? personName(nc.owner) : UNKNOWN_MEMBER_LABEL}</Fact>
                    </Text>
                  )}
                />
              ))}
            </List>
          </VStack>
        )}
      </VStack>
    </>
  );
}
