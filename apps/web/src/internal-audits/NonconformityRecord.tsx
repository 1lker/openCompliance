import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { buildEngagementsSearch } from "../audit-engagements/helpers";
import { evidenceHref } from "../overview-workflow/workflowState";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  Page,
  Rows,
  TightStack,
} from "../ui/layout";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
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
    <TightStack>
      <Text type="label" color="secondary">{label}</Text>
      {children}
    </TightStack>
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
        <ContentStack>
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
            <RegionSkeleton label="Loading revision history" rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <Rows kind="log" aria-label="Corrective action revisions">
                {(revisions.revisions.length > 0 ? revisions.revisions : [nc]).map((rev) => (
                  <ListItem
                    key={rev.revision}
                    label={(
                      <InlineRow>
                        <Text type="label">Revision {rev.revision}</Text>
                        <NonconformityStatusText status={rev.status} />
                      </InlineRow>
                    )}
                    description={(
                      <InlineFacts>
                        <InlineFact>{rev.revisedBy ? personName(rev.revisedBy) : "Recorded"}</InlineFact>
                        <InlineFact><DateText value={rev.revisedAt} withTime /></InlineFact>
                        <InlineFact>Due <DateText value={rev.dueOn} /></InlineFact>
                      </InlineFacts>
                    )}
                  />
                ))}
              </Rows>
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
        </ContentStack>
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
  overlays,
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
  overlays?: ReactNode;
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
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Corrective action not found"
            description="It may not exist or may not be shared with you."
            actions={<Button label="Back to corrective actions" variant="secondary" onClick={onBack} />}
          />
        </ContentStack>
      </Page>
    );
  }

  if (!detail || !nc) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          {detailQuery.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load corrective action"
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
            />
          ) : (
            <PageSkeleton kind="record" label="Loading corrective action" />
          )}
        </ContentStack>
      </Page>
    );
  }

  const open = nc.status !== "closed";
  const canEdit = !isPinned && open && (
    canManageProgram || (canUpdateNonconformity && nc.ownerMemberId === access.memberId)
  );
  const canReviewEffectiveness = !isPinned && open && canManageProgram;

  const noticeItems = [
    isPinned ? (
      <InlineRow key="pinned">
        <Text color="secondary">
          Viewing pinned revision {nc.revision} in read-only mode.
        </Text>
        <Link href={nonconformityHref(nc.id)} hasUnderline>
          View latest revision
        </Link>
      </InlineRow>
    ) : null,
    detailQuery.isError ? (
      <Banner
        key="refresh"
        status="warning"
        role="status"
        title="Corrective action could not be refreshed"
        description="Showing the last loaded revision."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      value={tab}
      onChange={(value) => onTab(value as NonconformityRecordTab)}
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
  );

  const facts = (
    <Facts placement="page">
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
    </Facts>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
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
      tabs={tabs}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={facts}
      overlays={overlays}
    >
      {tab === "details" && (
        <>
          <Region title="Nonconformity and corrective action">
            <ContentStack>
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
              <Facts placement="page">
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
              </Facts>
            </ContentStack>
          </Region>

          {(detail.internalAuditSource || detail.engagementSource || detail.checkSource || detail.managementReviewSource) && (
            <Region title="Linked source">
              <Facts placement="page">
                {detail.internalAuditSource && (
                  <MetadataListItem label="Internal audit">
                    <TightStack>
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
                    </TightStack>
                  </MetadataListItem>
                )}
                {detail.engagementSource && (
                  <MetadataListItem label="Audit engagement exception">
                    <TightStack>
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
                      <InlineFacts>
                        <InlineFact>{detail.engagementSource.selectionLabel}</InlineFact>
                        {detail.engagementSource.auditor && (
                          <InlineFact>{personName(detail.engagementSource.auditor)}</InlineFact>
                        )}
                        {detail.engagementSource.recordedAt && (
                          <InlineFact><DateText value={detail.engagementSource.recordedAt} withTime /></InlineFact>
                        )}
                      </InlineFacts>
                    </TightStack>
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
              </Facts>
            </Region>
          )}
        </>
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
            <Rows aria-label="Effectiveness reviews">
              {detail.effectivenessReviews.map((review) => (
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
                      <InlineFacts>
                        <InlineFact>Reviewer: {review.reviewer ? personName(review.reviewer) : UNKNOWN_MEMBER_LABEL}</InlineFact>
                        <InlineFact><DateText value={review.recordedAt} withTime /></InlineFact>
                        <InlineFact>Revision {review.nonconformityRevision}</InlineFact>
                      </InlineFacts>
                      <WrittenText as="p">{review.notes}</WrittenText>
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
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
    </Page>
  );
}
