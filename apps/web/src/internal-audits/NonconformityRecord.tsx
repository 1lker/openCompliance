import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch } from "../audit-engagements/helpers";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Fact } from "../ui/Fact";
import { PageHeader } from "../ui/PageHeader";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { NONCONFORMITY_SOURCE_LABELS, SEVERITY_LABELS } from "./constants";
import { governanceKeys, nonconformityDetailQuery, useGovernanceRevisionHistory } from "./queries";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
  type NonconformityRecordTab,
} from "./route";
import { EffectivenessOutcomeText, NonconformityStatusText } from "./StatusBadges";
import { listNonconformityRevisions } from "./transport";
import type { Nonconformity, NonconformityDetail, PinnedGovernanceRead } from "./types";

const TABS: readonly NonconformityRecordTab[] = ["details", "effectiveness", "history"];

function resolveTab(raw: string | null): NonconformityRecordTab {
  return TABS.includes(raw as NonconformityRecordTab) ? (raw as NonconformityRecordTab) : "details";
}

function ProseBlock({ label, children }: { label: string; children: ReactNode }) {
  return (
    <VStack gap={1}>
      <Text type="label" color="secondary">{label}</Text>
      {children}
    </VStack>
  );
}

function NonconformityHistory({
  access,
  nc,
  pinned,
  revisionCount,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  nc: Nonconformity;
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [page, setPage] = useState(1);
  const pinnedRevision = pinned?.revision;
  const pinnedEngagementId = pinned?.engagementId;
  const pinnedScope = useMemo<PinnedGovernanceRead | undefined>(
    () => (pinnedRevision !== undefined || pinnedEngagementId
      ? {
          ...(pinnedRevision !== undefined ? { revision: pinnedRevision } : {}),
          ...(pinnedEngagementId ? { engagementId: pinnedEngagementId } : {}),
        }
      : undefined),
    [pinnedRevision, pinnedEngagementId],
  );
  const queryKey = useMemo(
    () => governanceKeys.nonconformityRevisions(access, nc.id, pinnedScope),
    [access, nc.id, pinnedScope],
  );
  const readRevisions = useCallback(
    (before: string | null, signal: AbortSignal) => listNonconformityRevisions(access, nc.id, before, signal, pinnedScope),
    [access, nc.id, pinnedScope],
  );
  const revisions = useGovernanceRevisionHistory({
    queryKey,
    readRevisions,
    totalCount: revisionCount,
    pageNumber: page,
    onAccessChange,
  });

  return (
    <Region title="Revision history" meta={`${revisionCount}`}>
      {revisions.status === "unavailable" ? (
        <Banner status="warning" role="alert" title="Revision history is not available" />
      ) : (
        <VStack gap={3}>
          {revisions.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load revision history"
              description={revisions.loaded ? "Showing loaded revisions." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={revisions.retry} />}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading revision history">
              {[0, 1].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <List aria-label="Corrective action revisions" hasDividers edge="flush">
                {(revisions.revisions.length > 0 ? revisions.revisions : [nc]).map((rev) => (
                  <ListItem
                    key={rev.revision}
                    label={(
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        <Text type="label">Revision {rev.revision}</Text>
                        <NonconformityStatusText status={rev.status} />
                      </HStack>
                    )}
                    description={(
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        <Fact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</Fact>
                        <Fact><DateText value={rev.revisedAt} withTime /></Fact>
                        <Fact>Due <DateText value={rev.dueOn} /></Fact>
                      </Text>
                    )}
                  />
                ))}
              </List>
              {revisions.totalPages > 1 && (
                <Pagination
                  label="Corrective action revision pages"
                  page={page}
                  totalPages={revisions.totalPages}
                  isDisabled={revisions.busy}
                  onChange={setPage}
                />
              )}
            </>
          ) : revisions.loaded && page > 1 && revisions.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No revisions on this page"
              description="The revision history changed since this page was read."
              actions={<Button label="Go to first page" variant="secondary" onClick={() => setPage(1)} />}
            />
          ) : null}
        </VStack>
      )}
    </Region>
  );
}

/** Full record page for one nonconformity and its corrective action (DESIGN.md pattern 1, 960px column). */
export default function NonconformityRecord({
  access,
  nonconformityId,
  pinned,
  rawTab,
  canReadProgramRecords,
  canManageProgram,
  canUpdateNonconformity,
  onBack,
  onTab,
  onEdit,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  nonconformityId: string;
  pinned?: PinnedGovernanceRead;
  rawTab: string | null;
  canReadProgramRecords: boolean;
  canManageProgram: boolean;
  canUpdateNonconformity: boolean;
  onBack: () => void;
  onTab: (tab: NonconformityRecordTab) => void;
  onEdit: (detail: NonconformityDetail) => void;
  onReviewEffectiveness: (detail: NonconformityDetail) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const tab = resolveTab(rawTab);
  const pinnedEngagementId = pinned?.engagementId;
  const isPinned = Boolean(pinned?.revision !== undefined || pinnedEngagementId);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const detailQuery = useQuery(nonconformityDetailQuery(access, nonconformityId, pinned));

  useEffect(() => {
    const err = detailQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, onAccessChange]);

  const detail = detailQuery.data;
  const nc = detail?.nonconformity;
  useRecordTitle(nc?.title);

  useEffect(() => {
    if (nc?.id) headingRef.current?.focus();
  }, [nc?.id]);

  const listHref = governanceHref({ section: "corrective-actions" });
  const crumbs = (
    <Breadcrumbs label="Corrective action navigation">
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        Corrective actions
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{nc?.title ?? "Corrective action"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <Layout height="auto" contentWidth={960} padding={0}>
        <VStack gap={6} maxWidth={960}>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Corrective action not found"
            description="It may not exist or may not be shared with you."
            actions={<Button label="Back to corrective actions" variant="secondary" onClick={onBack} />}
          />
        </VStack>
      </Layout>
    );
  }

  if (!detail || !nc) {
    return (
      <Layout height="auto" contentWidth={960} padding={0}>
        <VStack gap={6} maxWidth={960}>
          {crumbs}
          {detailQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load corrective action"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          ) : (
            <VStack gap={3} role="status" aria-busy="true" aria-label="Loading corrective action">
              <Skeleton height="var(--spacing-8)" width="45%" />
              <Skeleton height="var(--spacing-12)" width="100%" />
              <Skeleton height="var(--spacing-12)" width="100%" />
            </VStack>
          )}
        </VStack>
      </Layout>
    );
  }

  const open = nc.status !== "closed";
  const canEdit = !isPinned && open && (
    canManageProgram || (canUpdateNonconformity && nc.ownerMemberId === access.memberId)
  );
  const canReviewEffectiveness = !isPinned && open && canManageProgram;

  return (
    <Layout height="auto" contentWidth={960} padding={0}>
      <VStack gap={6} maxWidth={960}>
          <VStack gap={3}>
            {crumbs}
            <PageHeader
              title={nc.title}
              description={isPinned
                ? `NC-${nc.id} · Pinned revision ${nc.revision}`
                : `NC-${nc.id} · Revision ${nc.revision}`}
              headingRef={headingRef}
              primaryAction={canReviewEffectiveness ? (
                <Button
                  label="Record effectiveness review"
                  variant="primary"
                  onClick={() => onReviewEffectiveness(detail)}
                />
              ) : canEdit ? (
                <Button label="Edit details" variant="primary" onClick={() => onEdit(detail)} />
              ) : undefined}
              secondaryActions={canReviewEffectiveness && canEdit ? (
                <Button label="Edit details" variant="secondary" onClick={() => onEdit(detail)} />
              ) : undefined}
            />
            {isPinned && (
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Text color="secondary">
                  Viewing pinned revision {nc.revision} in read-only mode.
                </Text>
                <Link href={nonconformityHref(nc.id)} hasUnderline>
                  View latest revision
                </Link>
              </HStack>
            )}
          </VStack>

          {detailQuery.isError && (
            <Banner
              status="warning"
              role="status"
              title="Corrective action could not be refreshed"
              description="Showing the last loaded revision."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          )}

          <MetadataList
            orientation="vertical"
            columns="multi"
            label={{ position: "top" }}
          >
            <MetadataListItem label="Status">
              <NonconformityStatusText status={nc.status} />
            </MetadataListItem>
            <MetadataListItem label="Owner">
              <Person person={nc.owner} inline />
            </MetadataListItem>
            <MetadataListItem label="Severity">
              <Text>{SEVERITY_LABELS[nc.severity]}</Text>
            </MetadataListItem>
            <MetadataListItem label="Due date">
              {nc.status === "closed"
                ? <DateText value={nc.dueOn} />
                : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />}
            </MetadataListItem>
            <MetadataListItem label="Source">
              <Text>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Text>
            </MetadataListItem>
          </MetadataList>

          <TabList
            value={tab}
            onChange={(value) => onTab(value as NonconformityRecordTab)}
            hasDivider
            aria-label="Corrective action sections"
          >
            <Tab value="details" label="Details" />
            <Tab
              value="effectiveness"
              label={narrow ? "Reviews" : "Effectiveness reviews"}
              endContent={<Text type="supporting">{detail.effectivenessReviews.length}</Text>}
            />
            <Tab value="history" label="History" endContent={<Text type="supporting">{detail.revisionCount}</Text>} />
          </TabList>

          {tab === "details" && (
            <VStack gap={6}>
              <Region title="Nonconformity and corrective action">
                <VStack gap={4}>
                  <ProseBlock label="Description">
                    <WrittenText as="p">{nc.description}</WrittenText>
                  </ProseBlock>
                  <ProseBlock label="Immediate correction">
                    {nc.correction
                      ? <WrittenText as="p">{nc.correction}</WrittenText>
                      : <Text color="secondary">Not recorded yet</Text>}
                  </ProseBlock>
                  <ProseBlock label="Root cause">
                    {nc.rootCause
                      ? <WrittenText as="p">{nc.rootCause}</WrittenText>
                      : <Text color="secondary">Not recorded yet</Text>}
                  </ProseBlock>
                  <ProseBlock label="Corrective action">
                    {nc.correctiveAction
                      ? <WrittenText as="p">{nc.correctiveAction}</WrittenText>
                      : <Text color="secondary">Not recorded yet</Text>}
                  </ProseBlock>
                  {nc.dueReason && (
                    <ProseBlock label="Due date note">
                      <WrittenText as="p">{nc.dueReason}</WrittenText>
                    </ProseBlock>
                  )}
                  <MetadataList
                    orientation="vertical"
                    columns="multi"
                    label={{ position: "top" }}
                  >
                    <MetadataListItem label="Discovered on">
                      <DateText value={nc.discoveredOn} />
                    </MetadataListItem>
                    {nc.controlId && (
                      <MetadataListItem label="Related control">
                        {canManageProgram ? (
                          <Link href={workspaceHref("controls", { control: nc.controlId })} hasUnderline>
                            {nc.controlTitle ?? `Control ${nc.controlId}`}
                          </Link>
                        ) : (
                          <Text>{nc.controlTitle ?? `Control ${nc.controlId}`}</Text>
                        )}
                      </MetadataListItem>
                    )}
                  </MetadataList>
                </VStack>
              </Region>

              {(detail.internalAuditSource || detail.engagementSource || detail.checkSource || detail.managementReviewSource) && (
                <>
                  <Divider />
                  <Region title="Linked source">
                    <MetadataList
                      orientation="vertical"
                      columns="multi"
                      label={{ position: "top" }}
                    >
                      {detail.internalAuditSource && (
                        <MetadataListItem label="Internal audit">
                          <VStack gap={1}>
                            {canReadProgramRecords ? (
                              <Link
                                href={internalAuditHref(
                                  detail.internalAuditSource.auditId,
                                  pinnedEngagementId ? { tab: "findings", engagementId: pinnedEngagementId } : "findings",
                                )}
                                hasUnderline
                              >
                                IA-{detail.internalAuditSource.auditId} · {detail.internalAuditSource.auditTitle}
                              </Link>
                            ) : (
                              <Text>
                                IA-{detail.internalAuditSource.auditId} · {detail.internalAuditSource.auditTitle}
                              </Text>
                            )}
                            {detail.internalAuditSource.findingTitle && (
                              <Text type="supporting" color="secondary">
                                Finding: {detail.internalAuditSource.findingTitle}
                              </Text>
                            )}
                          </VStack>
                        </MetadataListItem>
                      )}
                      {detail.engagementSource && (
                        <MetadataListItem label="Audit engagement exception">
                          <VStack gap={1}>
                            {canReadProgramRecords ? (
                              <Link
                                href={hrefForViewSearch(buildEngagementsSearch({ engagementId: detail.engagementSource.engagementId }))}
                                hasUnderline
                              >
                                {detail.engagementSource.engagementTitle}
                              </Link>
                            ) : (
                              <Text>{detail.engagementSource.engagementTitle}</Text>
                            )}
                            <Text type="supporting" color="secondary" className="oc-facts-line">
                              <Fact>{detail.engagementSource.selectionLabel}</Fact>
                              {detail.engagementSource.auditor && (
                                <Fact>{personName(detail.engagementSource.auditor)}</Fact>
                              )}
                              {detail.engagementSource.recordedAt && (
                                <Fact><DateText value={detail.engagementSource.recordedAt} withTime /></Fact>
                              )}
                            </Text>
                          </VStack>
                        </MetadataListItem>
                      )}
                      {detail.checkSource && (
                        <MetadataListItem label="Failed check">
                          <Link href={evidenceHref(detail.checkSource.checkId)} hasUnderline>
                            {detail.checkSource.title ?? detail.checkSource.checkId}
                          </Link>
                        </MetadataListItem>
                      )}
                      {detail.managementReviewSource && (
                        <MetadataListItem label="Management review">
                          {canReadProgramRecords ? (
                            <Link
                              href={managementReviewHref(
                                detail.managementReviewSource.reviewId,
                                pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined,
                              )}
                              hasUnderline
                            >
                              MR-{detail.managementReviewSource.reviewId} · {detail.managementReviewSource.title}
                            </Link>
                          ) : (
                            <Text>
                              MR-{detail.managementReviewSource.reviewId} · {detail.managementReviewSource.title}
                            </Text>
                          )}
                        </MetadataListItem>
                      )}
                    </MetadataList>
                  </Region>
                </>
              )}
            </VStack>
          )}

          {tab === "effectiveness" && (
            <Region
              title="Effectiveness reviews"
              meta={`${detail.effectivenessReviews.length}`}
            >
              {detail.effectivenessReviews.length === 0 ? (
                <EmptyState
                  isCompact
                  headingLevel={3}
                  title="No effectiveness review recorded"
                  description={canReviewEffectiveness
                    ? "A member other than the corrective action owner must verify effectiveness before closing this item."
                    : "No effectiveness review has been recorded on the shared revisions."}
                />
              ) : (
                <List aria-label="Effectiveness reviews" hasDividers edge="flush">
                  {detail.effectivenessReviews.map((review) => (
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
                            <Fact><DateText value={review.recordedAt} withTime /></Fact>
                            <Fact>Revision {review.nonconformityRevision}</Fact>
                          </Text>
                          <WrittenText as="p">{review.notes}</WrittenText>
                        </VStack>
                      )}
                    />
                  ))}
                </List>
              )}
            </Region>
          )}

          {tab === "history" && (
            <NonconformityHistory
              key={`${nc.id}:${pinned?.revision ?? ""}:${pinned?.engagementId ?? ""}`}
              access={access}
              nc={nc}
              pinned={pinned}
              revisionCount={detail.revisionCount}
              onAccessChange={onAccessChange}
            />
          )}
      </VStack>
    </Layout>
  );
}
