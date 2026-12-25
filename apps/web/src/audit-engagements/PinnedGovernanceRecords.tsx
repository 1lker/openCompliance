import { workspaceHref } from "../routes/paths";
import { tabParams, type Revision } from "../governance/api";
import { inlineCount, translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import {
  MANAGEMENT_REVIEW_INPUTS,
} from "../internal-audits/constants";
import { SeverityFact } from "../internal-audits/rowFacts";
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
import { ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ProseMeasure, Rows, RowSummary, TightStack } from "../ui/layout";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { TextLink } from "../ui/layout/TextLink";
import { PinnedPages } from "./PinnedPages";

/** A written fact of a pinned record. */
function PinnedText({ children }: { children: string }) {
  return <ProseMeasure><WrittenText as="p"><bdi>{children}</bdi></WrittenText></ProseMeasure>;
}

/** What a pinned record says, each part beside its label, so a reader finds one part without reading the others. */
function PinnedFacts({ children }: { children: ReactNode }) {
  return <Facts placement="peek">{children}</Facts>;
}

function PinnedAudit({
  audit,
  engagementId,
  opensInternalAudits,
}: {
  audit: SelectedInternalAudit;
  engagementId: string;
  opensInternalAudits: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const auditorLabel = audit.auditor ? personName(audit.auditor) : (audit.auditorName || translate("unknownMember"));
  return (
    <ContentStack>
      <TightStack>
        <RowSummary
          title={opensInternalAudits
            ? <Link href={internalAuditHref(audit.id, { revision: audit.revision, engagementId })} color="inherit" weight="semibold">{audit.title}</Link>
            : <Text weight="semibold">{audit.title}</Text>}
          status={<AuditStatusText status={audit.status} />}
        />
        <InlineFacts
          items={[
            auditT("revisionRevision", { revision: inlineCount(audit.revision) }),
            auditT("auditorAuditorLabel", { auditorLabel }),
            audit.auditDate
              ? <>{auditT("held")} <DateText value={audit.auditDate} /></>
              : <>{auditT("planned")} <DateText value={audit.plannedDate} /></>,
          ]}
        />
      </TightStack>
      <PinnedFacts>
        {audit.scope && <MetadataListItem label={auditT("scope")}><PinnedText>{audit.scope}</PinnedText></MetadataListItem>}
        {audit.criteria && <MetadataListItem label={auditT("criteria")}><PinnedText>{audit.criteria}</PinnedText></MetadataListItem>}
        {audit.independenceNote && <MetadataListItem label={auditT("independenceNote")}><PinnedText>{audit.independenceNote}</PinnedText></MetadataListItem>}
        {audit.summary && <MetadataListItem label={auditT("summary")}><PinnedText>{audit.summary}</PinnedText></MetadataListItem>}
        {audit.findings.length > 0 && (
          <MetadataListItem label={auditT("pinnedFindings", { value: inlineCount(audit.findings.length) })}>
            <Rows aria-label={auditT("pinnedFindingsForTitle", { title: audit.title })}>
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
                          {finding.nonconformityIds.map((ncId) => (opensInternalAudits
                            ? <TextLink key={ncId} href={nonconformityHref(ncId, { engagementId })}>{auditT("ncReference", { id: ncId })}</TextLink>
                            : <Text key={ncId} type="supporting">{auditT("ncReference", { id: ncId })}</Text>))}
                        </InlineRow>
                      )}
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
          </MetadataListItem>
        )}
      </PinnedFacts>
    </ContentStack>
  );
}

function PinnedReview({
  review,
  engagementId,
  opensInternalAudits,
}: {
  review: SelectedManagementReview;
  engagementId: string;
  opensInternalAudits: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <ContentStack>
      <TightStack>
        <RowSummary
          title={opensInternalAudits
            ? <Link href={managementReviewHref(review.id, { revision: review.revision, engagementId })} color="inherit" weight="semibold">{review.title}</Link>
            : <Text weight="semibold">{review.title}</Text>}
          status={<ReviewStatusText status={review.status} />}
        />
        <InlineFacts
          items={[
            auditT("revisionRevision", { revision: inlineCount(review.revision) }),
            <>{auditT("held")} <DateText value={review.reviewDate} /></>,
            auditT("valueOfValueNextInputsCovered", { value: review.addressedCount + review.notApplicableCount, valueNext: inlineCount(MANAGEMENT_REVIEW_INPUTS.length) }),
          ]}
        />
      </TightStack>
      <PinnedFacts>
        {review.summary && <MetadataListItem label={auditT("summary")}><PinnedText>{review.summary}</PinnedText></MetadataListItem>}
        {review.decisions.length > 0 && (
          <MetadataListItem label={auditT("decisions", { value: inlineCount(review.decisions.length) })}>
            <Rows aria-label={auditT("pinnedDecisionsForTitle", { title: review.title })}>
              {review.decisions.map((decision, idx) => (
                <ListItem
                  key={`${decision.category}:${idx}`}
                  label={auditT("decisionCategory." + decision.category)}
                  description={<WrittenText as="p"><bdi>{decision.summary}</bdi></WrittenText>}
                />
              ))}
            </Rows>
          </MetadataListItem>
        )}
        {review.actions.length > 0 && (
          <MetadataListItem label={auditT("pinnedActions", { value: inlineCount(review.actions.length) })}>
            <Rows aria-label={auditT("pinnedActionsForTitle", { title: review.title })}>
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
                        auditT("ownerValue", { value: action.owner ? personName(action.owner) : translate("unknownMember") }),
                        <>{auditT("due")} <DateText value={action.dueOn} /></>,
                      ]}
                    />
                  )}
                />
              ))}
            </Rows>
          </MetadataListItem>
        )}
      </PinnedFacts>
    </ContentStack>
  );
}

function PinnedNonconformity({
  nc,
  engagementId,
  opensInternalAudits,
}: {
  nc: SelectedNonconformity;
  engagementId: string;
  opensInternalAudits: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <ContentStack>
      <TightStack>
        <RowSummary
          title={opensInternalAudits
            ? <Link href={nonconformityHref(nc.id, { revision: nc.revision, engagementId })} color="inherit" weight="semibold">{nc.title}</Link>
            : <Text weight="semibold">{nc.title}</Text>}
          status={<NonconformityStatusText status={nc.status} />}
        />
        <InlineFacts
          items={[
            auditT("revisionRevision", { revision: inlineCount(nc.revision) }),
            <SeverityFact key="severity" severity={nc.severity} isLabelled />,
            auditT("ownerValue", { value: nc.owner ? personName(nc.owner) : translate("unknownMember") }),
          ]}
        />
      </TightStack>
      <PinnedFacts>
        {nc.description && <MetadataListItem label={auditT("description")}><PinnedText>{nc.description}</PinnedText></MetadataListItem>}
        {nc.rootCause && <MetadataListItem label={auditT("rootCause")}><PinnedText>{nc.rootCause}</PinnedText></MetadataListItem>}
        {nc.correctiveAction && <MetadataListItem label={auditT("correctiveAction")}><PinnedText>{nc.correctiveAction}</PinnedText></MetadataListItem>}
        {nc.effectivenessReviews.length > 0 && (
          <MetadataListItem label={auditT("effectivenessReviews", { value: inlineCount(nc.effectivenessReviews.length) })}>
            <Rows aria-label={auditT("pinnedEffectivenessReviewsForTitle", { title: nc.title })}>
              {nc.effectivenessReviews.map((review) => (
                <ListItem
                  key={review.id}
                  label={(
                    <InlineRow>
                      <EffectivenessOutcomeText outcome={review.outcome} />
                      <Text type="supporting" color="secondary">{auditT("reviewed")} <DateText value={review.reviewedOn} />
                      </Text>
                    </InlineRow>
                  )}
                  description={(
                    <TightStack>
                      <InlineFacts
                        items={[
                          auditT("reviewerValue", { value: review.reviewer ? personName(review.reviewer) : translate("unknownMember") }),
                          auditT("revisionNonconformityRevision", { nonconformityRevision: review.nonconformityRevision }),
                        ]}
                      />
                      <WrittenText as="p"><bdi>{review.notes}</bdi></WrittenText>
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
          </MetadataListItem>
        )}
      </PinnedFacts>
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
  opensInternalAudits,
}: {
  engagementId: string;
  internalAudits: readonly SelectedInternalAudit[];
  managementReviews: readonly SelectedManagementReview[];
  nonconformities: readonly SelectedNonconformity[];
  /** Whether the member may open the internal audits view; without it these records show here only. */
  opensInternalAudits: boolean;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const total = internalAudits.length + managementReviews.length + nonconformities.length;
  if (total === 0) return null;

  return (
    <Region
      title={auditT("governanceRecordsHeading")}
      meta={inlineCount(total)}
      headingId="pinned-governance-heading"
      level={2}
    >
      <ContentStack>
        {internalAudits.length > 0 && (
          <Region title={auditT("internalAuditsHeading")} meta={inlineCount(internalAudits.length)} level={3}>
            <PinnedPages items={internalAudits} label={auditT("selectedInternalAudits")}>
              {(shown) => (
                <DividerRows aria-label={auditT("selectedInternalAudits")}>
                  {shown.map((audit) => (
                    <PinnedAudit key={audit.id} audit={audit} engagementId={engagementId} opensInternalAudits={opensInternalAudits} />
                  ))}
                </DividerRows>
              )}
            </PinnedPages>
          </Region>
        )}

        {managementReviews.length > 0 && (
          <Region title={auditT("managementReviewsHeading")} meta={inlineCount(managementReviews.length)} level={3}>
            <PinnedPages items={managementReviews} label={auditT("selectedManagementReviews")}>
              {(shown) => (
                <DividerRows aria-label={auditT("selectedManagementReviews")}>
                  {shown.map((review) => (
                    <PinnedReview key={review.id} review={review} engagementId={engagementId} opensInternalAudits={opensInternalAudits} />
                  ))}
                </DividerRows>
              )}
            </PinnedPages>
          </Region>
        )}

        {nonconformities.length > 0 && (
          <Region title={auditT("correctiveActionsHeading")} meta={inlineCount(nonconformities.length)} level={3}>
            <PinnedPages items={nonconformities} label={auditT("selectedCorrectiveActions")}>
              {(shown) => (
                <DividerRows aria-label={auditT("selectedCorrectiveActions")}>
                  {shown.map((nc) => (
                    <PinnedNonconformity key={nc.id} nc={nc} engagementId={engagementId} opensInternalAudits={opensInternalAudits} />
                  ))}
                </DividerRows>
              )}
            </PinnedPages>
          </Region>
        )}
      </ContentStack>
    </Region>
  );
}

export function RegisterPins({ records, engagementId }: { records: readonly Revision[]; engagementId: string }) {
  const { t } = useTranslation("audit-engagements");
  return <Region title={t("registerRecords")}>
    <PinnedPages items={records} label={t("registerRecords")}>
      {(shown) => (
        <DividerRows aria-label={t("registerRecords")}>
          {shown.map(record => <Link key={record.id} href={workspaceHref("governance", {
            record: record.id, engagement: engagementId, ...tabParams(record.kind),
          })}>{t("pinnedRevision", { title: record.title, number: inlineCount(record.revision) })}</Link>)}
        </DividerRows>
      )}
    </PinnedPages>
  </Region>;
}
