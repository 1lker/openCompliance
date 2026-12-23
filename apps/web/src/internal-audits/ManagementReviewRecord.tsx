import { formatCount } from "../ui/format";
import { Trans, useTranslation } from "react-i18next";
import { TabCount } from "../ui/layout/TabCount";
import { Banner } from "@astryxdesign/core/Banner";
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
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ListRow,
  Page,
  PageFailure,
  DividerRows,
  Rows,
  TightStack,
  useTabPanelIds,
} from "../ui/layout";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person, personFact } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import {
  DECISION_CATEGORY_LABELS,
  MANAGEMENT_REVIEW_INPUT_BY_KEY,
  MANAGEMENT_REVIEW_INPUTS,
} from "./constants";
import { SeverityFact } from "./rowFacts";
import {
  governanceKeys,
  managementReviewDetailQuery,
  useEveryGovernanceRecord,
  useGovernanceRevisionHistory,
} from "./queries";
import { reachesSection } from "../workspace-session/capabilities";
import { engagementBackLink } from "./EngagementBackLink";
import { ManagementReviewRevisionItem } from "./RevisionHistoryEntries";
import {
  governanceHref,
  internalAuditHref,
  managementReviewHref,
  nonconformityHref,
  type ReviewRecordTab,
} from "./route";
import { ManagementReviewOutcome } from "./ManagementReviewOutcome";
import {
  AuditStatusText,
  NonconformityStatusText,
  ReviewActionStatusText,
  ReviewInputStatusText,
  ReviewStatusText,
} from "./StatusBadges";
import {
  completeManagementReview,
  completeManagementReviewAction,
  listInternalAudits,
  listManagementReviewRevisions,
  listNonconformities,
} from "./transport";
import {
  GovernanceApiError,
  type ManagementReview,
  type ManagementReviewDetail,
  type ManagementReviewInputKey,
  type PinnedGovernanceRead,
} from "./types";
import { Pager, RecordNotFound, EmptyState as OcEmptyState } from "../ui/states";

const TABS: readonly ReviewRecordTab[] = ["inputs", "decisions", "history"];

function resolveTab(raw: string | null): ReviewRecordTab {
  return TABS.includes(raw as ReviewRecordTab) ? (raw as ReviewRecordTab) : "inputs";
}

function ManagementReviewHistory({
  access,
  review,
  linkedAudits,
  linkedNonconformities,
  pinned,
  revisionCount,
}: {
  access: WorkspaceAccess;
  review: ManagementReview;
  linkedAudits: readonly ManagementReviewDetail["linkedAudits"][number][];
  linkedNonconformities: readonly ManagementReviewDetail["linkedNonconformities"][number][];
  pinned?: PinnedGovernanceRead;
  revisionCount: number;
}) {
  const { t } = useTranslation("audit-review");
  const [page, setPage] = useState(1);
  const isScopedView = access.role === "reviewer" || Boolean(pinned?.engagementId);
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
    () => governanceKeys.reviewRevisions(access, review.id, pinnedScope),
    [access, review.id, pinnedScope],
  );
  const readRevisions = useCallback(
    (before: string | null, signal: AbortSignal) => listManagementReviewRevisions(access, review.id, before, signal, pinnedScope),
    [access, review.id, pinnedScope],
  );
  const revisions = useGovernanceRevisionHistory({
    queryKey,
    readRevisions,
    totalCount: revisionCount,
    pageNumber: page,
  });

  const needsAuditLookup = useMemo(() => {
    if (access.role !== "reviewer" && !reachesSection(access, "internalAuditsRegister")) return false;
    const known = new Set(linkedAudits.map((audit) => audit.id));
    return revisions.allRevisions.some((entry) => entry.internalAuditIds?.some((id) => !known.has(id)) ?? false);
  }, [access, linkedAudits, revisions.allRevisions]);

  const needsNonconformityLookup = useMemo(() => {
    const known = new Set(linkedNonconformities.map((nc) => nc.id));
    return revisions.allRevisions.some((entry) => entry.nonconformityIds?.some((id) => !known.has(id)) ?? false);
  }, [linkedNonconformities, revisions.allRevisions]);

  const readAudits = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listInternalAudits(access, { before }, signal).then((result) => ({
        items: result.audits,
        nextBefore: result.nextBefore,
      })),
    [access],
  );
  const readNonconformities = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { before }, signal).then((result) => ({
        items: result.nonconformities,
        nextBefore: result.nextBefore,
      })),
    [access],
  );
  const auditsLookup = useEveryGovernanceRecord(
    governanceKeys.selectorAudits(access),
    readAudits,
    needsAuditLookup,
  );
  const nonconformitiesLookup = useEveryGovernanceRecord(
    governanceKeys.selectorNonconformities(access),
    readNonconformities,
    needsNonconformityLookup,
  );

  const auditLabels = useMemo(() => {
    const map = new Map<string, string>();
    for (const audit of auditsLookup.items) map.set(audit.id, t("auditLink", { id: audit.id, title: audit.title }));
    for (const audit of linkedAudits) map.set(audit.id, t("auditLink", { id: audit.id, title: audit.title }));
    return map;
  }, [auditsLookup.items, linkedAudits, t]);

  const nonconformityLabels = useMemo(() => {
    const map = new Map<string, string>();
    for (const nc of nonconformitiesLookup.items) map.set(nc.id, t("actionLink", { id: nc.id, title: nc.title }));
    for (const nc of linkedNonconformities) map.set(nc.id, t("actionLink", { id: nc.id, title: nc.title }));
    return map;
  }, [linkedNonconformities, nonconformitiesLookup.items, t]);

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
              <DividerRows kind="log" aria-label={t("managementReviewRevisions")}>
                {(() => {
                  const displayed = revisions.revisions.length > 0 ? revisions.revisions : [review];
                  const byRev = new Map<number, ManagementReview>();
                  for (const entry of revisions.allRevisions) byRev.set(entry.revision, entry);
                  byRev.set(review.revision, review);
                  return displayed.map((rev) => (
                    <ManagementReviewRevisionItem
                      key={rev.revision}
                      rev={rev}
                      previous={byRev.get(rev.revision - 1)}
                      auditLabels={auditLabels}
                      nonconformityLabels={nonconformityLabels}
                      isScopedView={isScopedView}
                    />
                  ));
                })()}
              </DividerRows>
              {revisions.totalPages > 1 && (
                <Pager
                  label={t("managementReviewRevisionPages")}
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
              description={t("theRevisionHistoryChangedSinceThisPageWas")}
              actions={<Button label={t("goToFirstPage")} variant="secondary" onClick={() => setPage(1)} />}
            />
          ) : null}
        </ContentStack>
      )}
    </Region>
  );
}

/**
 * Full record page for one management review (DESIGN.md pattern 1, 960px column, no bordered panels).
 * Enforces Acc 1: "Mark complete" validates and surfaces any incomplete clause 9.3.2 inputs via Banner.
 * Visibly covers all 4 mandatory outputs (continual improvement, ISMS/scope/policy/SoA changes,
 * resource allocations with owners & due dates, and date/attendees/completion sign-off).
 */
export default function ManagementReviewRecord({
  access,
  reviewId,
  pinned,
  rawTab,
  operator,
  overlays,
  listHref,
  onBack,
  onTab,
  onEdit,
  onEditInput,
  onAddDecision,
  onAddAction,
  onChanged,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  pinned?: PinnedGovernanceRead;
  rawTab: string | null;
  operator: boolean;
  overlays?: ReactNode;
  listHref: string;
  onBack: () => void;
  onTab: (tab: ReviewRecordTab) => void;
  onEdit: (detail: ManagementReviewDetail) => void;
  onEditInput: (detail: ManagementReviewDetail, inputKey: ManagementReviewInputKey) => void;
  onAddDecision: (detail: ManagementReviewDetail) => void;
  onAddAction: (detail: ManagementReviewDetail) => void;
  onChanged: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("audit-review");
  const tab = resolveTab(rawTab);
  const pinnedEngagementId = pinned?.engagementId;
  const isPinned = Boolean(pinned?.revision !== undefined || pinnedEngagementId);
  const canMutate = operator && !isPinned;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [completing, setCompleting] = useState(false);
  const [completeError, setCompleteError] = useState<{ title: string; description?: string; isUnexplained?: boolean } | null>(null);
  const [actionError, setActionError] = useState<{ title: string; description: string } | null>(null);
  const [confirmingComplete, setConfirmingComplete] = useState(false);
  const [completingActionId, setCompletingActionId] = useState<string | null>(null);
  const completeRequestId = useRef(createRequestId("mcomp"));
  const mutationControllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => mutationControllerRef.current?.abort(), []);

  const detailQuery = useQuery(managementReviewDetailQuery(access, reviewId, pinned));

  const detail = detailQuery.data;
  const review = detail?.review;
  useRecordTitle(review?.title);
  const { tabId, panelId } = useTabPanelIds<ReviewRecordTab>();

  // Completing the review removes the button that had the focus, so the heading takes it again.
  useEffect(() => {
    if (review?.id) headingRef.current?.focus();
  }, [review?.id, review?.status]);

  useEffect(() => {
    setCompleteError(null);
    setActionError(null);
    // The question was about the earlier revision; somebody else may have completed or changed it meanwhile.
    setConfirmingComplete(false);
  }, [review?.revision]);

  const crumbs = (
    <Breadcrumbs label={t("managementReviewNavigation")}>
      <BreadcrumbItem href={governanceHref({ section: "audits" })}>{t("internalAudits")}</BreadcrumbItem>
      <BreadcrumbItem
        href={listHref}
        onClick={(event) => {
          event.preventDefault();
          onBack();
        }}
      >
        {t("managementReviews")}
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{review?.title ?? t("managementReview")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  async function handleComplete(current: ManagementReviewDetail) {
    if (completing) return;
    const controller = new AbortController();
    mutationControllerRef.current = controller;
    setCompleting(true);
    setCompleteError(null);
    try {
      await completeManagementReview(
        access,
        current.review.id,
        current.review.revision,
        completeRequestId.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      completeRequestId.current = createRequestId("mcomp");
      setConfirmingComplete(false);
      onChanged(t("managementReviewMarkedComplete"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "management_review_inputs_incomplete") {
          const names = (failure.missingInputKeys as readonly ManagementReviewInputKey[])
            .map((key) => MANAGEMENT_REVIEW_INPUT_BY_KEY[key]?.topic ?? key);
          setCompleteError({
            title: names.length > 0
              ? t("pendingTopics", { count: names.length, total: formatCount(names.length) })
              : t("completeRequiredReviewTopicsFirst"),
            description: names.length > 0
              ? names.join(" · ")
              : t("addressEachRequiredTopicOrMarkItNot"),
          });
          return;
        }
        if (failure.code === "management_review_attendees_required") {
          setCompleteError({
            title: t("cannotMarkManagementReviewComplete"),
            description: t("recordAtLeastOneMeetingAttendeeBeforeMarking"),
          });
          return;
        }
        if (failure.code === "review_date_in_future") {
          setCompleteError({
            title: t("cannotMarkManagementReviewComplete"),
            description: t("dateAfterToday"),
          });
          return;
        }
        if (failure.code === "management_review_completed") {
          setCompleteError({
            title: t("managementReviewChanged"),
            description: t("thisManagementReviewIsAlreadyCompletedAndCannot"),
          });
          void detailQuery.refetch();
          return;
        }
        if (failure.code === "stale_revision") {
          setCompleteError({
            title: t("managementReviewChanged"),
            description: t("refreshThisPageToLoadTheLatestRevision"),
          });
          return;
        }
      }
      setCompleteError({
        title: t("couldNotMarkManagementReviewComplete"),
        description: t("tryAgain"),
        isUnexplained: true,
      });
    } finally {
      if (!controller.signal.aborted) setCompleting(false);
    }
  }

  async function handleCompleteAction(current: ManagementReviewDetail, actionId: string) {
    if (completingActionId) return;
    const controller = new AbortController();
    mutationControllerRef.current = controller;
    setCompletingActionId(actionId);
    setActionError(null);
    try {
      await completeManagementReviewAction(
        access,
        current.review.id,
        actionId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      onChanged(t("reviewActionMarkedCompleted"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setActionError({ title: t("couldNotUpdateReviewAction"), description: t("tryAgain") });
    } finally {
      if (!controller.signal.aborted) setCompletingActionId(null);
    }
  }

  if (detailQuery.error instanceof ApiError && detailQuery.error.status === 404) {
    return (
      <Page type="record" title={t("managementReview")} breadcrumbs={crumbs} overlays={overlays}>
        <RecordNotFound title={t("managementReviewNotFound")} back={{ href: listHref, label: t("backToManagementReviews") }} />
      </Page>
    );
  }

  if (!detail || !review) {
    return (
      <Page type="record" hideHeader overlays={overlays}>
        <ContentStack>
          {crumbs}
          {detailQuery.isError ? (
            <PageFailure
              kind="load"
              title={t("couldNotLoadManagementReview")}
              onRetry={() => void detailQuery.refetch()}
            />
          ) : (
            <PageSkeleton kind="record" label={t("loadingManagementReview")} hasOutcome hasTabs />
          )}
        </ContentStack>
      </Page>
    );
  }

  const coveredCount = review.addressedCount + review.notApplicableCount;
  const isDraft = review.status === "draft";
  const readyToComplete = isDraft && coveredCount >= MANAGEMENT_REVIEW_INPUTS.length && review.attendees.length > 0;

  const noticeItems = [
    isPinned ? (
      <InlineRow key="pinned">
        <Text color="secondary">
          {t("pinnedReadOnly", { revision: formatCount(review.revision) })}
        </Text>
        <Link href={managementReviewHref(review.id)}>
          {t("viewLatestRevision")}
        </Link>
      </InlineRow>
    ) : null,
    completeError && !confirmingComplete ? (
      <Banner
        key="complete-error"
        status="error"
        role="alert"
        title={completeError.title}
        description={completeError.description}
      />
    ) : null,
    actionError ? (
      <Banner
        key="action-error"
        status="error"
        role="alert"
        title={actionError.title}
        description={actionError.description}
      />
    ) : null,
    detailQuery.isError ? (
      <PageFailure
        key="refresh"
        kind="refresh"
        title={t("managementReviewCouldNotBeRefreshed")}
        description={t("showingTheLastLoadedRevision")}
        onRetry={() => void detailQuery.refetch()}
      />
    ) : null,
  ].filter(Boolean);

  const tabs = (
    <TabList
      role="tablist"
      value={tab}
      onChange={(value) => onTab(value as ReviewRecordTab)}
      aria-label={t("managementReviewSections")}
    >
      <Tab
        id={tabId("inputs")}
        panelId={panelId("inputs")}
        value="inputs"
        label={t("inputs")}
        endContent={<TabCount value={t("coverageRatio", { covered: formatCount(coveredCount), total: formatCount(MANAGEMENT_REVIEW_INPUTS.length) })} />}
      />
      <Tab
        id={tabId("decisions")}
        panelId={panelId("decisions")}
        value="decisions"
        label={t("decisionsActions")}
        endContent={<TabCount value={review.decisions.length + detail.actions.length} />}
      />
      <Tab id={tabId("history")} panelId={panelId("history")} value="history" label={t("history")} />
    </TabList>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t("meetingDate")}>
        {review.status === "completed"
          ? <DateText value={review.reviewDate} />
          : <DueText date={review.reviewDate} state={review.overdue ? "overdue" : "none"} />}
      </MetadataListItem>
      <MetadataListItem label={t("attendees")}>
        <Text hasTabularNumbers>{formatCount(review.attendees.length)}</Text>
      </MetadataListItem>
      {review.completedAt && review.completedBy && (
        <MetadataListItem label={t("signOff")}>
          <Person person={review.completedBy} inline />
        </MetadataListItem>
      )}
    </Facts>
  );

  const headerMenu = (
    <PageHeaderMenu
      label={t("moreActions", { title: review.title })}
      items={[
        { label: t("addDecision"), onClick: () => onAddDecision(detail) },
        { label: t("addAction"), onClick: () => onAddAction(detail) },
      ]}
    />
  );

  return (
    <Page
      type="record"
      arrivalBack={engagementBackLink(pinnedEngagementId)}
      breadcrumbs={crumbs}
      title={review.title}
      status={<ReviewStatusText status={review.status} />}
      summary={isPinned
        ? t("reviewPinned", { id: review.id, revision: formatCount(review.revision) })
        : t("reviewRevision", { id: review.id, revision: formatCount(review.revision) })}
      isSummaryQuiet
      headingRef={headingRef}
      primaryAction={canMutate && isDraft ? (
        readyToComplete ? (
          <Button
            label={t("markComplete")}
            variant="primary"
            onClick={() => {
              setCompleteError(null);
              setConfirmingComplete(true);
            }}
          />
        ) : (
          <Button label={t("editDraft")} variant="primary" onClick={() => onEdit(detail)} />
        )
      ) : undefined}
      secondaryActions={canMutate && isDraft ? (
        <>
          {readyToComplete ? (
            <Button label={t("editDraft")} variant="secondary" onClick={() => onEdit(detail)} />
          ) : (
            <Button
              label={t("markComplete")}
              variant="secondary"
              isLoading={completing}
              onClick={() => void handleComplete(detail)}
            />
          )}
          {headerMenu}
        </>
      ) : undefined}
      tabs={tabs}
      tabPanel={{ id: panelId(tab), labelledBy: tabId(tab) }}
      notice={noticeItems.length > 0 ? <ContentStack>{noticeItems}</ContentStack> : undefined}
      facts={facts}
      plainFacts
      leadFacts={[t("meetingDate"), t("attendees")]}
      overlays={(
        <>
          {overlays}
          <ConfirmDialog
            isOpen={confirmingComplete && canMutate && readyToComplete}
            title={t("completeReviewQuestion", { title: review.title })}
            description={review.decisions.length === 0 ? t("completeReviewWithoutDecisions") : t("completeReviewConsequence")}
            actionLabel={t("markComplete")}
            actionVariant="primary"
            isBusy={completing}
            error={completeError?.isUnexplained ? completeError.title : completeError?.description}
            returnFocusFallbackRef={headingRef}
            onClose={() => {
              setConfirmingComplete(false);
              setCompleteError(null);
            }}
            onConfirm={() => void handleComplete(detail)}
          />
        </>
      )}
    >
      {tab === "inputs" && (
        <>
          <ManagementReviewOutcome review={review} actions={detail.actions} isPinned={isPinned || !operator} onOpenActions={() => onTab("decisions")} />
          <Region title={t("requiredReviewTopics")}>
            <Rows aria-label={t("managementReviewInputs")}>
              {MANAGEMENT_REVIEW_INPUTS.map((canonical) => {
                const entry = review.inputs.find((item) => item.key === canonical.key);
                const status = entry?.status ?? "pending";
                const title = t("numberedTitle", { number: formatCount(canonical.order), title: canonical.topic });
                return (
                  <ListRow
                    key={canonical.key}
                    title={title}
                    status={<ReviewInputStatusText status={status} />}
                    body={
                      status === "addressed" && entry?.summary
                        ? <WrittenText as="p">{entry.summary}</WrittenText>
                        : status === "not_applicable" && entry?.notApplicableReason
                          ? <WrittenText as="p">{entry.notApplicableReason}</WrittenText>
                          : undefined
                    }
                    onActivate={canMutate && isDraft ? () => onEditInput(detail, canonical.key) : undefined}
                    activateLabel={canMutate && isDraft ? t("editTopic", { title }) : undefined}
                  />
                );
              })}
            </Rows>
          </Region>

          <Region title={t("attendeesAndSignOff")}>
            <ContentStack>
              {review.attendees.length === 0 ? (
                <OcEmptyState variant="first-use">{t("noAttendeesRecordedYet")}</OcEmptyState>
              ) : (
                <Rows aria-label={t("meetingAttendees")}>
                  {review.attendees.map((attendee, index) => (
                    <ListItem
                      key={`${attendee.name}:${index}`}
                      label={attendee.name}
                      description={attendee.roleTitle}
                    />
                  ))}
                </Rows>
              )}
              {review.summary && (
                <TightStack>
                  <Text type="label" color="secondary">{t("summary")}</Text>
                  <WrittenText as="p">{review.summary}</WrittenText>
                </TightStack>
              )}
              {review.completedAt && (
                <InlineFacts>
                  <InlineFact>{t("signedOff", { name: review.completedBy ? personName(review.completedBy) : t("operator") })}</InlineFact>
                  <InlineFact><DateText value={review.completedAt} withTime /></InlineFact>
                </InlineFacts>
              )}
            </ContentStack>
          </Region>

          <Region title={t("linkedInternalAudits")} meta={formatCount(detail.linkedAudits.length)}>
            {detail.linkedAudits.length === 0 ? (
              <Text color="secondary">{t("noInternalAuditsLinkedToThisReview")}</Text>
            ) : (
              <Rows aria-label={t("linkedInternalAudits")}>
                {detail.linkedAudits.map((audit) => (
                  <ListItem
                    key={audit.id}
                    label={(
                      <InlineRow>
                        <Link href={internalAuditHref(audit.id, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}>
                          {audit.title}
                        </Link>
                        <AuditStatusText status={audit.status} />
                      </InlineRow>
                    )}
                    description={(
                      <InlineFacts>
                        <InlineFact>{t("auditId", { id: audit.id })}</InlineFact>
                        <InlineFact>
                          {audit.auditDate
                            ? <><Trans ns="audit-review" i18nKey="heldOn" components={{ date: <DateText value={audit.auditDate} /> }} /></>
                            : <><Trans ns="audit-review" i18nKey="plannedOn" components={{ date: <DateText value={audit.plannedDate} /> }} /></>}
                        </InlineFact>
                      </InlineFacts>
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>

          <Region title={t("linkedCorrectiveActions")} meta={formatCount(detail.linkedNonconformities.length)}>
            {detail.linkedNonconformities.length === 0 ? (
              <Text color="secondary">{t("noCorrectiveActionsLinkedToThisReview")}</Text>
            ) : (
              <Rows aria-label={t("linkedCorrectiveActions")}>
                {detail.linkedNonconformities.map((nc) => (
                  <ListItem
                    key={nc.id}
                    label={(
                      <InlineRow>
                        <Link href={nonconformityHref(nc.id, pinnedEngagementId ? { engagementId: pinnedEngagementId } : undefined)}>
                          {nc.title}
                        </Link>
                        <NonconformityStatusText status={nc.status} />
                      </InlineRow>
                    )}
                    description={(
                      <InlineFacts>
                        <InlineFact>{t("actionId", { id: nc.id })}</InlineFact>
                        <InlineFact><SeverityFact severity={nc.severity} isLabelled /></InlineFact>
                        <InlineFact><Trans ns="audit-review" i18nKey="dueOn" components={{ date: <DateText value={nc.dueOn} /> }} /></InlineFact>
                      </InlineFacts>
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>
        </>
      )}

      {tab === "decisions" && (
        <>
          <Region
            title={t("recordedDecisions")}
            meta={formatCount(review.decisions.length)}
            actions={canMutate && isDraft
              ? <Button label={t("addDecision")} variant="secondary" onClick={() => onAddDecision(detail)} />
              : undefined}
          >
            {review.decisions.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("noDecisionsRecorded")}
                description={canMutate && isDraft
                  ? t("recordLeadershipDecisionsOnContinualImprovementProgramChanges")
                  : t("noDecisionsWereRecordedForThisManagementReview")}
              />
            ) : (
              <Rows aria-label={t("recordedDecisions")}>
                {review.decisions.map((decision, idx) => (
                  <ListItem
                    key={`${decision.category}:${idx}`}
                    label={DECISION_CATEGORY_LABELS[decision.category]}
                    description={<WrittenText as="p">{decision.summary}</WrittenText>}
                  />
                ))}
              </Rows>
            )}
          </Region>

          <Region
            title={t("assignedActions")}
            meta={formatCount(detail.actions.length)}
            actions={canMutate
              ? <Button label={t("addAction")} variant="secondary" onClick={() => onAddAction(detail)} />
              : undefined}
          >
            {detail.actions.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("noActionsAssigned")}
                description={canMutate
                  ? t("assignFollowUpActionsWithNamedOwnersAnd")
                  : t("noActionsWereRecordedForThisManagementReview")}
              />
            ) : (
              <Rows aria-label={t("managementReviewActions")}>
                {detail.actions.map((action) => (
                  <ListRow
                    key={action.id}
                    title={action.title}
                    status={<ReviewActionStatusText status={action.status} />}
                    meta={(
                      <InlineFacts
                        items={[
                          action.owner ? personFact(action.owner, [t("ownerNote")]) : t("unknownOwner"),
                          action.status === "open" ? (
                            <InlineFact key="due">
                              <Trans ns="audit-review" i18nKey={action.overdue ? "overdueOn" : "dueOn"} components={{ date: <DateText value={action.dueOn} /> }} />
                            </InlineFact>
                          ) : action.completedAt ? (
                            <InlineFact key="completed">
                              <Trans ns="audit-review" i18nKey="completedOn" components={{ date: <DateText value={action.completedAt} withTime /> }} />
                            </InlineFact>
                          ) : null,
                        ]}
                      />
                    )}
                    body={action.description ? <WrittenText as="p">{action.description}</WrittenText> : undefined}
                    menu={canMutate && action.status === "open" ? (
                      <Button
                        label={t("markCompleted")}
                        variant="ghost"
                        isLoading={completingActionId === action.id}
                        onClick={() => void handleCompleteAction(detail, action.id)}
                      />
                    ) : undefined}
                  />
                ))}
              </Rows>
            )}
          </Region>
        </>
      )}

      {tab === "history" && (
        <ManagementReviewHistory
          key={`${review.id}:${pinned?.revision ?? ""}:${pinned?.engagementId ?? ""}`}
          access={access}
          review={review}
          linkedAudits={detail.linkedAudits}
          linkedNonconformities={detail.linkedNonconformities}
          pinned={pinned}
          revisionCount={detail.revisionCount}
        />
      )}
    </Page>
  );
}
