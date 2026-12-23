import { workspaceHref } from "../routes/paths";
import type { Revision } from "../governance/api";
import { inlineCount, translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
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
import { ContentStack, DividerRows, InlineFacts, InlineRow, ProseMeasure, Rows, RowSummary, TightStack } from "../ui/layout";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { TextLink } from "../ui/layout/TextLink";
import { PinnedPages } from "./PinnedPages";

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
      {audit.scope && <PinnedText label={auditT("scope")}>{audit.scope}</PinnedText>}
      {audit.criteria && <PinnedText label={auditT("criteria")}>{audit.criteria}</PinnedText>}
      {audit.independenceNote && <PinnedText label={auditT("independenceNote")}>{audit.independenceNote}</PinnedText>}
      {audit.summary && <PinnedText label={auditT("summary")}>{audit.summary}</PinnedText>}
      {audit.findings.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">{auditT("pinnedFindings", { value: inlineCount(audit.findings.length) })}</Text>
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
          </TightStack>
        </ProseMeasure>
      )}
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
      {review.summary && <PinnedText label={auditT("summary")}>{review.summary}</PinnedText>}
      {review.decisions.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">{auditT("decisions", { value: inlineCount(review.decisions.length) })}</Text>
            <Rows aria-label={auditT("pinnedDecisionsForTitle", { title: review.title })}>
              {review.decisions.map((decision, idx) => (
                <ListItem
                  key={`${decision.category}:${idx}`}
                  label={auditT("decisionCategory." + decision.category)}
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
            <Text type="label" color="secondary">{auditT("pinnedActions", { value: inlineCount(review.actions.length) })}</Text>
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
          </TightStack>
        </ProseMeasure>
      )}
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
      {nc.description && <PinnedText label={auditT("description")}>{nc.description}</PinnedText>}
      {nc.rootCause && <PinnedText label={auditT("rootCause")}>{nc.rootCause}</PinnedText>}
      {nc.correctiveAction && <PinnedText label={auditT("correctiveAction")}>{nc.correctiveAction}</PinnedText>}
      {nc.effectivenessReviews.length > 0 && (
        <ProseMeasure>
          <TightStack>
            <Text type="label" color="secondary">{auditT("effectivenessReviews", { value: inlineCount(nc.effectivenessReviews.length) })}</Text>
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
      title={auditT("internalAuditsManagementReviewsAndCorrectiveActionsTotal", { total: inlineCount(total) })}
      headingId="pinned-governance-heading"
      level={2}
    >
      <ContentStack>
        {internalAudits.length > 0 && (
          <Region title={auditT("internalAuditsValue", { value: inlineCount(internalAudits.length) })} level={3}>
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
          <Region title={auditT("managementReviewsValue", { value: inlineCount(managementReviews.length) })} level={3}>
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
          <Region title={auditT("correctiveActionsValue", { value: inlineCount(nonconformities.length) })} level={3}>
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
            record: record.id, engagement: engagementId, ...(record.kind === "ai_system" ? { tab: "ai-systems" } : {}),
          })}>{t("pinnedRevision", { title: record.title, number: inlineCount(record.revision) })}</Link>)}
        </DividerRows>
      )}
    </PinnedPages>
  </Region>;
}
