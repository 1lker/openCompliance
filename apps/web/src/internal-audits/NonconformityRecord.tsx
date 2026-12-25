import { testTitle } from "../i18n/testTitles";
import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { TabCount } from "../ui/layout/TabCount";
import { NONCONFORMITY_STATUS_LABELS } from "./constants";
import { SeverityFact } from "./rowFacts";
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
import { OutcomeBody, OutcomeSection } from "../ui/layout/OutcomePanel";
import { OwnerField } from "../ui/people/OwnerField";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { isReadyForEffectivenessReview, NONCONFORMITY_SOURCE_LABELS } from "./constants";
import { useNonconformityOwnerSave } from "./ownerSave";
import { governanceKeys, nonconformityDetailQuery, useGovernanceRevisionHistory } from "./queries";
import { engagementBackLink } from "./EngagementBackLink";
import { ACTION_DETAILS_ID, LatestEffectivenessReview, NonconformityOutcome } from "./NonconformityOutcome";
import { NonconformityRevisionItem } from "./RevisionHistoryEntries";
import {
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
  type NonconformityRecordTab,
} from "./route";
import { EffectivenessOutcomeText, NonconformityStatusText } from "./StatusBadges";
import { listNonconformityRevisions } from "./transport";
import type { EffectivenessReview, Nonconformity, NonconformityDetail, PinnedGovernanceRead } from "./types";
import { Pager, RecordNotFound } from "../ui/states";
import { TASK_OWNER } from "../shared/ownerEligibility";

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
  const { t } = useTranslation("incidents-actions-registers");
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
    <Region title={t("revisionHistory")}>
      {revisions.status === "unavailable" ? (
        <PageFailure kind="denied" title={t("revisionHistoryIsNotAvailable")} />
      ) : (
        <ContentStack>
          {revisions.status === "error" && (
            <PageFailure
              kind={revisions.loaded ? "refresh" : "load"}
              announcement="alert"
              title={t("couldNotLoadRevisionHistory")}
              description={revisions.loaded ? t("showingLoadedRevisions") : undefined}
              onRetry={revisions.retry}
            />
          )}
          {(!revisions.loaded && revisions.busy) || (revisions.isDraining && revisions.revisions.length === 0) ? (
            <RegionSkeleton label={t("loadingRevisionHistory")} rows={2} />
          ) : revisions.revisions.length > 0 || (revisions.loaded && page === 1) ? (
            <>
              <DividerRows kind="log" aria-label={t("correctiveActionRevisions")}>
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
                  label={t("correctiveActionRevisionPages")}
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
              title={t("noRevisionsOnThisPage")}
              description={t("theRevisionHistoryChangedSinceThisPage")}
              actions={<Button label={t("goToFirstPage")} variant="secondary" onClick={() => setPage(1)} />}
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
  listHref,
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
  listHref: string;
  onBack: () => void;
  onTab: (tab: NonconformityRecordTab) => void;
  onEdit: (detail: NonconformityDetail, nextStatus?: "open" | "action_completed") => void;
  onReviewEffectiveness: (detail: NonconformityDetail) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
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

  const crumbs = (
    <Breadcrumbs label={t("correctiveActionNavigation")}>
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        {t("correctiveActions")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{nc?.title ?? t("correctiveAction")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <Page type="record" title={t("correctiveAction")} breadcrumbs={crumbs} overlays={overlays}>
        <RecordNotFound title={t("correctiveActionNotFound")} back={{ href: listHref, label: t("backToCorrectiveActions") }} />
      </Page>
    );
  }

  if (!detail || !nc) {
    return detailQuery.isError ? (
      <Page type="record" title={t("correctiveAction")} breadcrumbs={crumbs} overlays={overlays}>
        <PageFailure
          kind="load"
          title={t("couldNotLoadCorrectiveAction")}
          onRetry={() => void detailQuery.refetch()}
        />
      </Page>
    ) : (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          <PageSkeleton kind="record" label={t("loadingCorrectiveAction")} />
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
        <Text color="secondary">{t("viewingPinnedRevisionInReadOnlyMode", { revision: formatCount(nc.revision) })}</Text>
        <Link href={nonconformityHref(nc.id)}>
          {t("viewLatestRevision")}</Link>
      </InlineRow>
    ) : null,
    detailQuery.isError ? (
      <PageFailure
        key="refresh"
        kind="refresh"
        title={t("correctiveActionCouldNotBeRefreshed")}
        description={t("showingTheLastLoadedRevision")}
        onRetry={() => void detailQuery.refetch()}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => onTab(value as NonconformityRecordTab)}
      aria-label={t("correctiveActionSections")}
    >
      <Tab id={tabId("details")} panelId={panelId("details")} value="details" label={t("details")} />
      <Tab
        id={tabId("effectiveness")}
        panelId={panelId("effectiveness")}
        value="effectiveness"
        label={narrow ? t("reviews") : t("effectivenessReviews")}
        endContent={<TabCount value={detail.effectivenessReviews.length} />}
      />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label={t("history")} />
    </TabList>
  );

  // The panel on the details tab dates the finding and, while the action is open, its deadline; the other tabs have none.
  const hasPanel = tab === "details";
  const isPanelPinned = isPinned || !(canManageProgram || canUpdateNonconformity);
  // A pinned panel gives the deadline without saying that it has passed.
  const panelSaysDue = hasPanel && nc.status === "open" && !(isPanelPinned && nc.overdue);
  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t("owner")}>
        <OwnerField
          access={access}
          owner={nc.owner}
          eligible={TASK_OWNER}
          canChange={!isPinned && open && canManageProgram}
          onSave={(memberId, requestId) => ownerSave.save(nc, memberId, requestId)}
          onReload={() => ownerSave.reload(nc.id)}
          onAuthFailure={onAccessChange}
        />
      </MetadataListItem>
      <MetadataListItem label={t("severity")}>
        <SeverityFact severity={nc.severity} isLabelled />
      </MetadataListItem>
      {!panelSaysDue && (
        <MetadataListItem label={t("dueDate")}>
          {nc.status === "closed"
            ? <DateText value={nc.dueOn} />
            : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />}
        </MetadataListItem>
      )}
      <MetadataListItem label={t("source")}>
        <Text>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Text>
      </MetadataListItem>
      {!hasPanel && (
        <MetadataListItem label={t("discoveredOn")}>
          <DateText value={nc.discoveredOn} />
        </MetadataListItem>
      )}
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
        ? t("ncPinnedRevision", { id: nc.id, revision: formatCount(nc.revision) })
        : t("ncRevision", { id: nc.id, revision: formatCount(nc.revision) })}
      isSummaryQuiet
      headingRef={headingRef}
      primaryAction={(
        <>
          {canEdit && (
            <RecordStatusSelect
              label={t("correctiveActionStatus")}
              value={NONCONFORMITY_STATUS_LABELS[nc.status]}
              transitions={[
                {
                  label: nc.status === "open" ? t("markActionCompleted") : t("returnToOpen"),
                  onClick: () => onEdit(detail, nc.status === "open" ? "action_completed" : "open"),
                },
                ...(canReviewEffectiveness
                  ? [{ label: t("recordEffectivenessReview"), onClick: () => onReviewEffectiveness(detail) }]
                  : []),
              ]}
            />
          )}
          {promoteEffectiveness ? (
            <Button
              label={t("recordEffectivenessReview")}
              variant="primary"
              onClick={() => onReviewEffectiveness(detail)}
            />
          ) : canEdit ? (
            <Button label={t("editDetails")} variant="primary" onClick={() => onEdit(detail)} />
          ) : canReviewEffectiveness ? (
            <Button
              label={t("recordEffectivenessReview")}
              variant="primary"
              onClick={() => onReviewEffectiveness(detail)}
            />
          ) : undefined}
        </>
      )}
      secondaryActions={promoteEffectiveness && canEdit ? (
        <Button label={t("editDetails")} variant="secondary" onClick={() => onEdit(detail)} />
      ) : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={facts}
      plainFacts
      leadFacts={[t("owner"), t("severity")]}
      overlays={overlays}
    >
      {tab === "details" && (
        <>
          <NonconformityOutcome
            nc={nc}
            reviews={detail.effectivenessReviews}
            isPinned={isPanelPinned}
            onRecordCause={canEdit ? () => onEdit(detail) : undefined}
            onCompleteAction={canEdit ? () => onEdit(detail, "action_completed") : undefined}
            onReview={canReviewEffectiveness ? () => onReviewEffectiveness(detail) : undefined}
            onOpenReviews={() => onTab("effectiveness")}
          />
          <OutcomeBody>
            <LatestEffectivenessReview reviews={detail.effectivenessReviews} canOpenDocuments={canReadProgramRecords} />

            <OutcomeSection id={ACTION_DETAILS_ID} title={t("correctiveActionDetails")}>
              <ContentStack>
                <ProseBlock label={t("description")}>
                  <WrittenText as="p">{nc.description}</WrittenText>
                </ProseBlock>
                <ProseBlock label={t("immediateCorrection")}>
                  {nc.correction
                    ? <WrittenText as="p">{nc.correction}</WrittenText>
                    : <Text color="secondary">{t("notRecordedYet")}</Text>}
                </ProseBlock>
                <ProseBlock label={t("rootCause")}>
                  {nc.rootCause
                    ? <WrittenText as="p">{nc.rootCause}</WrittenText>
                    : <Text color="secondary">{t("notRecordedYet")}</Text>}
                </ProseBlock>
                <ProseBlock label={t("correctiveAction")}>
                  {nc.correctiveAction
                    ? <WrittenText as="p">{nc.correctiveAction}</WrittenText>
                    : <Text color="secondary">{t("notRecordedYet")}</Text>}
                </ProseBlock>
                {nc.dueReason && (
                  <ProseBlock label={t("dueDateNote")}>
                    <WrittenText as="p">{nc.dueReason}</WrittenText>
                  </ProseBlock>
                )}
              </ContentStack>
            </OutcomeSection>

            {(nc.controlId || detail.internalAuditSource || detail.engagementSource || detail.checkSource || detail.managementReviewSource) && (
              <OutcomeSection title={t("linkedSource")}>
                <Facts placement="page">
                  {nc.controlId && (
                    <MetadataListItem label={t("relatedControl")}>
                      {canManageProgram ? (
                        <Link href={workspaceHref("controls", { control: nc.controlId })}>
                          {nc.controlTitle ?? t("controlReference", { controlId: nc.controlId })}
                        </Link>
                      ) : (
                        <Text>{nc.controlTitle ?? t("controlReference", { controlId: nc.controlId })}</Text>
                      )}
                    </MetadataListItem>
                  )}
                  {detail.internalAuditSource && (
                    <MetadataListItem label={t("internalAudit")}>
                      <TightStack>
                        {canReadProgramRecords ? (
                          <Link
                            href={internalAuditHref(
                              detail.internalAuditSource.auditId,
                              pinnedEngagementId ? { tab: "findings", engagementId: pinnedEngagementId } : "findings",
                            )}
                          >
                            {t("auditSource", { id: detail.internalAuditSource.auditId, title: detail.internalAuditSource.auditTitle })}
                          </Link>
                        ) : (
                          <Text>
                            {t("auditSource", { id: detail.internalAuditSource.auditId, title: detail.internalAuditSource.auditTitle })}
                          </Text>
                        )}
                        {detail.internalAuditSource.findingTitle && (
                          <Text type="supporting" color="secondary">{t("findingTitle", { findingTitle: detail.internalAuditSource.findingTitle })}</Text>
                        )}
                      </TightStack>
                    </MetadataListItem>
                  )}
                  {detail.engagementSource && (
                    <MetadataListItem label={t("auditEngagementException")}>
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
                    <MetadataListItem label={t("failedCheck")}>
                      <Link href={evidenceHref(detail.checkSource.checkId)}>
                        {detail.checkSource.title ? testTitle(detail.checkSource.title) : detail.checkSource.checkId}
                      </Link>
                    </MetadataListItem>
                  )}
                  {detail.managementReviewSource && (
                    <MetadataListItem label={t("managementReview")}>
                      {canReadProgramRecords ? (
                        <Link
                          href={managementReviewHref(
                            detail.managementReviewSource.reviewId,
                            pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined,
                          )}
                        >
                          {t("reviewSource", { id: detail.managementReviewSource.reviewId, title: detail.managementReviewSource.title })}
                        </Link>
                      ) : (
                        <Text>
                          {t("reviewSource", { id: detail.managementReviewSource.reviewId, title: detail.managementReviewSource.title })}
                        </Text>
                      )}
                    </MetadataListItem>
                  )}
                </Facts>
              </OutcomeSection>
            )}
          </OutcomeBody>
        </>
      )}

      {tab === "effectiveness" && (
        <Region title={t("effectivenessReviews")}>
          {detail.effectivenessReviews.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={t("noEffectivenessReviewRecorded")}
              description={canReviewEffectiveness
                ? t("aMemberOtherThanTheCorrectiveAction")
                : t("noEffectivenessReviewHasBeenRecordedOn")}
            />
          ) : (
            <Rows aria-label={t("effectivenessReviews")}>
              {detail.effectivenessReviews.map((review) => (
                <ListItem
                  key={review.id}
                  label={(
                    <InlineRow>
                      <EffectivenessOutcomeText outcome={review.outcome} />
                      <Text type="supporting" color="secondary"><Trans ns="incidents-actions-registers" i18nKey="reviewed" components={{ date: <DateText value={review.reviewedOn} /> }} /></Text>
                    </InlineRow>
                  )}
                  description={(
                    <TightStack>
                      <InlineFacts>
                        <InlineFact>{t("reviewer", { value: review.reviewer ? personName(review.reviewer) : translate("unknownMember") })}</InlineFact>
                        <InlineFact><DateText value={review.recordedAt} withTime /></InlineFact>
                        <InlineFact>{t("actionRevision", { nonconformityRevision: review.nonconformityRevision })}</InlineFact>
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
