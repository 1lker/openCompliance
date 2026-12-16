import { TabCount } from "../ui/layout/TabCount";
import { NONCONFORMITY_STATUS_LABELS } from "./constants";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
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
  PageFailure,
  DividerRows,
  Rows,
  TightStack,
  useTabPanelIds,
} from "../ui/layout";
import { OwnerField } from "../ui/people/OwnerField";
import { UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { isReadyForEffectivenessReview, NONCONFORMITY_SOURCE_LABELS, SEVERITY_LABELS } from "./constants";
import { useNonconformityOwnerSave } from "./ownerSave";
import { governanceKeys, nonconformityDetailQuery, useGovernanceRevisionHistory } from "./queries";
import { engagementBackLink } from "./EngagementBackLink";
import { NonconformityRevisionItem } from "./RevisionHistoryEntries";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
  type NonconformityRecordTab,
} from "./route";
import { EffectivenessOutcomeText, NonconformityStatusText } from "./StatusBadges";
import { listNonconformityRevisions } from "./transport";
import type { EffectivenessReview, Nonconformity, NonconformityDetail, PinnedGovernanceRead } from "./types";
import { Pager, RecordNotFound } from "../ui/states";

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
  effectivenessReviews,
  pinned,
  revisionCount,
}: {
  access: WorkspaceAccess;
  nc: Nonconformity;
  effectivenessReviews: readonly EffectivenessReview[];
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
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
  });

  return (
    <Region title="Revision history">
      {revisions.status === "unavailable" ? (
        <PageFailure kind="denied" title="Revision history is not available" />
      ) : (
        <ContentStack>
          {revisions.status === "error" && (
            <PageFailure
              kind={revisions.loaded ? "refresh" : "load"}
              announcement="alert"
              title="Could not load revision history"
              description={revisions.loaded ? "Showing loaded revisions." : undefined}
              onRetry={revisions.retry}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <RegionSkeleton label="Loading revision history" rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <DividerRows kind="log" aria-label="Corrective action revisions">
                {(() => {
                  const displayed = revisions.revisions.length > 0 ? revisions.revisions : [nc];
                  const byRev = new Map<number, Nonconformity>();
                  for (const entry of revisions.allRevisions) byRev.set(entry.revision, entry);
                  byRev.set(nc.revision, nc);
                  return displayed.map((rev) => (
                    <NonconformityRevisionItem
                      key={rev.revision}
                      rev={rev}
                      previous={byRev.get(rev.revision - 1)}
                      effectivenessReviews={effectivenessReviews}
                    />
                  ));
                })()}
              </DividerRows>
              {revisions.totalPages > 1 && (
                <Pager
                  label="Corrective action revision pages"
                  page={page}
                  pageSize={revisions.pageSize}
                  itemCount={revisions.revisions.length}
                  totalPages={revisions.totalPages}
                  hasMore={revisions.hasMore}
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
  onEdit: (detail: NonconformityDetail, nextStatus?: "open" | "action_completed") => void;
  onReviewEffectiveness: (detail: NonconformityDetail) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const tab = resolveTab(rawTab);
  const pinnedEngagementId = pinned?.engagementId;
  const isPinned = Boolean(pinned?.revision !== undefined || pinnedEngagementId);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const detailQuery = useQuery(nonconformityDetailQuery(access, nonconformityId, pinned));
  const ownerSave = useNonconformityOwnerSave(access);

  const detail = detailQuery.data;
  const nc = detail?.nonconformity;
  useRecordTitle(nc?.title);
  const { tabId, panelId } = useTabPanelIds<NonconformityRecordTab>();

  useEffect(() => {
    if (nc?.id) headingRef.current?.focus();
  }, [nc?.id]);

  const listHref = governanceHref({ section: "corrective-actions" });
  const crumbs = (
    <Breadcrumbs label="Corrective action navigation">
      <BreadcrumbItem href={governanceHref({ section: "audits" })}>Internal audits</BreadcrumbItem>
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
      <Page type="record" title="Corrective action" breadcrumbs={crumbs} overlays={overlays}>
        <RecordNotFound title="Corrective action not found" back={{ href: listHref, label: "Back to corrective actions" }} />
      </Page>
    );
  }

  if (!detail || !nc) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          {detailQuery.isError ? (
            <PageFailure
              kind="load"
              title="Could not load corrective action"
              onRetry={() => void detailQuery.refetch()}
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
  const promoteEffectiveness = canReviewEffectiveness && isReadyForEffectivenessReview(access.memberId, nc);

  const noticeItems = [
    isPinned ? (
      <InlineRow key="pinned">
        <Text color="secondary">
          Viewing pinned revision {nc.revision} in read-only mode.
        </Text>
        <Link href={nonconformityHref(nc.id)}>
          View latest revision
        </Link>
      </InlineRow>
    ) : null,
    detailQuery.isError ? (
      <PageFailure
        key="refresh"
        kind="refresh"
        title="Corrective action could not be refreshed"
        description="Showing the last loaded revision."
        onRetry={() => void detailQuery.refetch()}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => onTab(value as NonconformityRecordTab)}
      aria-label="Corrective action sections"
    >
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label="Details" />
      <Tab
        id={tabId("effectiveness")}
        panelId={panelId("effectiveness")}
        value="effectiveness"
        label={narrow ? "Reviews" : "Effectiveness reviews"}
        endContent={<TabCount value={detail.effectivenessReviews.length} />}
      />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label="History" />
    </TabList>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Owner">
        <OwnerField
          access={access}
          owner={nc.owner}
          canChange={!isPinned && open && canManageProgram}
          onSave={(memberId, requestId) => ownerSave.save(nc, memberId, requestId)}
          onReload={() => ownerSave.reload(nc.id)}
          onAuthFailure={onAccessChange}
        />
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
      <MetadataListItem label="Discovered on">
        <DateText value={nc.discoveredOn} />
      </MetadataListItem>
    </Facts>
  );

  return (
    <Page
      type="record"
      arrivalBack={engagementBackLink(pinnedEngagementId)}
      breadcrumbs={crumbs}
      title={nc.title}
      status={!canEdit && <NonconformityStatusText status={nc.status} />}
      summary={isPinned
        ? `NC-${nc.id} · Pinned revision ${nc.revision}`
        : `NC-${nc.id} · Revision ${nc.revision}`}
      headingRef={headingRef}
      primaryAction={(
        <>
          {canEdit && (
            <RecordStatusSelect
              label="Corrective action status"
              value={NONCONFORMITY_STATUS_LABELS[nc.status]}
              transitions={[{
                label: nc.status === "open" ? "Mark action completed" : "Return to open",
                onClick: () => onEdit(detail, nc.status === "open" ? "action_completed" : "open"),
              }]}
            />
          )}
          {promoteEffectiveness ? (
            <Button
              label="Record effectiveness review"
              variant="primary"
              onClick={() => onReviewEffectiveness(detail)}
            />
          ) : canEdit ? (
            <Button label="Edit details" variant="primary" onClick={() => onEdit(detail)} />
          ) : canReviewEffectiveness ? (
            <Button
              label="Record effectiveness review"
              variant="primary"
              onClick={() => onReviewEffectiveness(detail)}
            />
          ) : undefined}
        </>
      )}
      secondaryActions={promoteEffectiveness && canEdit ? (
        <Button label="Edit details" variant="secondary" onClick={() => onEdit(detail)} />
      ) : !promoteEffectiveness && canEdit && canReviewEffectiveness ? (
        <Button
          label="Record effectiveness review"
          variant="secondary"
          onClick={() => onReviewEffectiveness(detail)}
        />
      ) : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={tab === "details" ? facts : undefined}
      factsOnTab
      overlays={overlays}
    >
      {tab === "details" && (
        <>
          <Region title="Corrective action details">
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
            </ContentStack>
          </Region>

          {(nc.controlId || detail.internalAuditSource || detail.engagementSource || detail.checkSource || detail.managementReviewSource) && (
            <Region title="Linked source">
              <Facts placement="page">
                {nc.controlId && (
                  <MetadataListItem label="Related control">
                    {canManageProgram ? (
                      <Link href={workspaceHref("controls", { control: nc.controlId })}>
                        {nc.controlTitle ?? `Control ${nc.controlId}`}
                      </Link>
                    ) : (
                      <Text>{nc.controlTitle ?? `Control ${nc.controlId}`}</Text>
                    )}
                  </MetadataListItem>
                )}
                {detail.internalAuditSource && (
                  <MetadataListItem label="Internal audit">
                    <TightStack>
                      {canReadProgramRecords ? (
                        <Link
                          href={internalAuditHref(
                            detail.internalAuditSource.auditId,
                            pinnedEngagementId ? { tab: "findings", engagementId: pinnedEngagementId } : "findings",
                          )}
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
                    <Link href={evidenceHref(detail.checkSource.checkId)}>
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
        <Region title="Effectiveness reviews">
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
          effectivenessReviews={detail.effectivenessReviews}
          pinned={pinned}
          revisionCount={detail.revisionCount}
        />
      )}
    </Page>
  );
}
