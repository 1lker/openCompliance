import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { isNotFoundError } from "../shared/apiError";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFacts,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { auditsListTabs } from "../audits/AuditsShell";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PeekSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type { GovernanceRegisterShellProps } from "./InternalAuditsView";
import { MANAGEMENT_REVIEW_INPUTS, REVIEW_STATUS_LABELS } from "./constants";
import { governanceKeys, managementReviewDetailQuery, useGovernancePagedList } from "./queries";
import { governanceHref, type GovernanceRoute } from "./route";
import { reviewDateFact } from "./rowFacts";
import { ReviewStatusText } from "./StatusBadges";
import { listManagementReviews } from "./transport";
import type { ManagementReview, ManagementReviewStatus } from "./types";
import { EmptyState as OcEmptyState, Pager, PeekNotFound } from "../ui/states";

const STATUS_OPTIONS = (Object.keys(REVIEW_STATUS_LABELS) as ManagementReviewStatus[]).map((value) => ({
  value,
  get label() { return REVIEW_STATUS_LABELS[value]; },
}));

function matchesReview(review: ManagementReview, term: string): boolean {
  return review.title.toLowerCase().includes(term)
    || (review.summary ?? "").toLowerCase().includes(term);
}

function ReviewPeek({
  access,
  reviewId,
  operator,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  fullHref,
  onOpenFull,
  onEdit,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  operator: boolean;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  fullHref: string;
  onOpenFull: (id: string) => void;
  onEdit: (id: string) => void;
}) {
  const { t } = useTranslation("audit-review");
  const detailQuery = useQuery(managementReviewDetailQuery(access, reviewId));

  const detail = detailQuery.data;
  const review = detail?.review;
  const completedInputs = review ? review.addressedCount + review.notApplicableCount : 0;

  return (
    <PeekPanel
      title={review?.title ?? t("managementReview")}
      subtitle={review ? t("reviewRevision", { id: review.id, revision: formatCount(review.revision) }) : undefined}
      status={detail && review ? <ReviewStatusText status={review.status} /> : undefined}
      isOpen
      focusKey={reviewId}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      onClose={onClose}
      footer={review ? (
        <>
          <Button
            label={t("openFullRecord")}
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onOpenFull(review.id);
            }}
          />
          {operator && review.status === "draft" && (
            <Button label={t("editDraft")} variant="primary" onClick={() => onEdit(review.id)} />
          )}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <PeekSkeleton label={t("loadingManagementReview")} />
      ) : isNotFoundError(detailQuery.error) && !detail ? (
        <PeekNotFound title={t("managementReviewNotFound")} />
      ) : detailQuery.isError && !detail ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadManagementReview")}
          onRetry={() => void detailQuery.refetch()}
        />
      ) : detail && review ? (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label={t("meetingDate")}>
                {review.status === "completed" ? (
                  <DateText value={review.reviewDate} />
                ) : (
                  <DueText
                    date={review.reviewDate}
                    state={review.overdue ? "overdue" : "none"}
                  />
                )}
              </MetadataListItem>
              <MetadataListItem label={t("topicsCovered")}>
                <Text hasTabularNumbers>{t("topicRatio", { covered: formatCount(completedInputs), total: formatCount(MANAGEMENT_REVIEW_INPUTS.length) })}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("attendees")}>
                <Text hasTabularNumbers>{formatCount(review.attendees.length)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("decisions")}>
                <Text hasTabularNumbers>{formatCount(review.decisions.length)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("actions")}>
                <Text hasTabularNumbers>{formatCount(detail.actions.length)}</Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {review.summary && (
            <PeekBlock title={t("summary")}>
              <WrittenText as="p">{review.summary}</WrittenText>
            </PeekBlock>
          )}
        </>
      ) : null}
    </PeekPanel>
  );
}

/** Management reviews register table + peek (DESIGN.md pattern 1). */
export default function ManagementReviewsSection({
  access,
  route,
  operator,
  shell,
  hasOpenDrawer,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onNavigate,
  onCreateReview,
  onEditReview,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  operator: boolean;
  shell: GovernanceRegisterShellProps;
  hasOpenDrawer: boolean;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onNavigate: (next: Partial<GovernanceRoute>, options?: boolean | NavigateSearchOptions) => void;
  onCreateReview: () => void;
  onEditReview: (id: string) => void;
}) {
  const { t } = useTranslation("audit-review");
  const narrow = useIsNarrow();
  const serverStatus = route.status.length === 1 ? (route.status[0] ?? "") : "";
  const statusFilterSet = useMemo(() => new Set(route.status), [route.status]);
  const filterByStatus = useCallback(
    (review: ManagementReview) => statusFilterSet.has(review.status),
    [statusFilterSet],
  );
  const queryKey = useMemo(
    () => governanceKeys.reviewList(access, serverStatus ? [serverStatus] : []),
    [access, serverStatus],
  );
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listManagementReviews(access, { status: serverStatus, before }, signal).then((page) => ({
        items: page.reviews,
        nextBefore: page.nextBefore,
        total: page.total,
      })),
    [access, serverStatus],
  );
  const list = useGovernancePagedList({
    queryKey,
    readPage,
    pageNumber: route.page,
    searchTerm: route.q,
    matches: matchesReview,
    isClientFiltered: route.status.length > 1,
    filterItem: filterByStatus,
  });

  const peekId = route.peek?.kind === "review" ? route.peek.id : null;
  const peekIndex = peekId ? list.items.findIndex((review) => review.id === peekId) : -1;
  const previousReview = peekIndex > 0 ? list.items[peekIndex - 1] ?? null : null;
  const nextReview = peekIndex >= 0 && peekIndex + 1 < list.items.length ? list.items[peekIndex + 1] ?? null : null;
  const activePeek = useMemo(
    () => (peekId && !hasOpenDrawer
      ? {
        id: peekId,
        hasNavigation: previousReview !== null || nextReview !== null,
        previousId: previousReview?.id ?? null,
        nextId: nextReview?.id ?? null,
      }
      : null),
    [hasOpenDrawer, nextReview?.id, peekId, previousReview?.id],
  );

  function openRow(review: ManagementReview) {
    if (narrow) {
      onNavigate({ reviewId: review.id, revision: null, engagementId: null, peek: null, tab: null });
    } else {
      onNavigate({ peek: { kind: "review", id: review.id } }, { replace: peekId !== null, settled: true });
    }
  }

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (review: ManagementReview) => (
    <Link
      href={narrow ? governanceHref({ ...route, reviewId: review.id }) : governanceHref({
        ...route,
        section: "reviews",
        auditId: null,
        reviewId: null,
        nonconformityId: null,
        peek: { kind: "review", id: review.id },
      })}
      aria-current={peekId === review.id ? "true" : undefined}
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        openRow(review);
      }}
    >
      {review.title}
    </Link>
  );

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over reference, topics covered and attendees, with the meeting date at the end of that line, under the status.
  const columns: TableColumn<ManagementReview>[] = [{
    key: "review",
    header: t("managementReview"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (review) => (
      <RowSummary
        title={titleLink(review)}
        status={<ReviewStatusText status={review.status} />}
        meta={(
          <InlineFacts
            items={[
              t("reviewId", { id: review.id }),
              t("topicsTotal", { covered: formatCount(review.addressedCount + review.notApplicableCount), total: formatCount(MANAGEMENT_REVIEW_INPUTS.length) }),
              t("attendeeCount", { count: review.attendees.length, total: formatCount(review.attendees.length) }),
            ]}
          />
        )}
        date={reviewDateFact(review)}
        columns={[
          { key: "id", size: "reference", content: t("reviewId", { id: review.id }) },
          { key: "topics", size: "text", content: t("topicsTotal", { covered: formatCount(review.addressedCount + review.notApplicableCount), total: formatCount(MANAGEMENT_REVIEW_INPUTS.length) }) },
          { key: "attendees", size: "short", content: t("attendeeCount", { count: review.attendees.length, total: formatCount(review.attendees.length) }) },
          { key: "date", size: "date", content: reviewDateFact(review) },
        ]}
      />
    ),
  }];

  const factHeaders = [
    { key: "id", label: t("referenceColumn") },
    { key: "topics", label: t("topicsColumn") },
    { key: "attendees", label: t("attendees") },
    { key: "date", label: t("dateColumn") },
    { key: "status", label: t("status") },
  ];

  const hasFilters = route.status.length > 0 || Boolean(route.q.trim());
  // A list that could not be read says so in its banner; its count does not go on saying that it loads.
  const statusSummary = !list.loaded
    ? list.status === "error" ? undefined : t("loadingManagementReviews")
    : list.isDraining
      ? (list.isSearching ? t("searchingManagementReviews") : t("loadingManagementReviewPage"))
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? t("reviewRange", { start: formatCount(list.rangeStart), end: formatCount(list.rangeEnd), total: formatCount(list.totalCount) })
        : t("reviewCount", { count: list.totalCount, total: formatCount(list.totalCount) });

  const filterBar = (
    <FilterBar count={narrow ? <VisuallyHidden role="status">{statusSummary}</VisuallyHidden> : statusSummary}>
      <TextInput
        label={t("searchManagementReviews")}
        isLabelHidden
        placeholder={t("searchReviews")}
        type="search"
        startIcon="search"
        value={route.q}
        onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
      />
      <MultiSelector
        label={t("status")}
        isLabelHidden
        placeholder={t("status")}
        hasClear
        options={STATUS_OPTIONS}
        value={route.status}
        onChange={(values) => onNavigate({ status: values, page: 1, before: null }, true)}
      />
    </FilterBar>
  );

  return (
    <PageHostProvider areaTabs={auditsListTabs(access, "internal-audits", filterBar)}>
      <Page
        type="register"
        title={shell.title}
        primaryAction={shell.primaryAction}
        secondaryActions={shell.secondaryActions}
        facts={shell.facts}
        overlays={shell.overlays}
      >
        <ContentStack>

        {list.status === "unavailable" ? (
          <PageFailure
            kind="denied"
            title={t("managementReviewsAreNotAvailableInThisWorkspace")}
          />
        ) : (
          <>
            {list.status === "error" && (
              <PageFailure
                kind={list.loaded ? "refresh" : "load"}
                announcement="alert"
                title={t("managementReviewsCouldNotBeLoaded")}
                description={list.loaded ? t("showingTheLastLoadedList") : undefined}
                onRetry={list.retry}
              />
            )}

            {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
              <RegionSkeleton label={t("loadingManagementReviews")} rows={3} />
            ) : list.items.length > 0 ? (
              <RegisterTable
                kind="records"
                aria-label={t("managementReviews")}
                aria-busy={list.busy}
                data={list.items}
                idKey="id"
                columns={columns}
                factHeaders={factHeaders}
                isOneColumnList
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={onRecentlySavedEnd}
                pagination={(route.page > 1 || list.hasMore) ? (
                  <Pager
                    label={t("managementReviewPages")}
                    page={route.page}
                    pageSize={list.pageSize}
                    itemCount={list.items.length}
                    totalPages={list.totalPages}
                    hasMore={list.hasMore}
                    isDisabled={list.busy}
                    onChange={(target) => onNavigate({ page: target })}
                  />
                ) : undefined}
              />
            ) : list.loaded && route.page > 1 && list.totalCount > 0 ? (
              <EmptyState
                isCompact
                headingLevel={2}
                title={t("noManagementReviewsOnThisPage")}
                description={t("theRegisterChangedSinceThisPageWasRead")}
                actions={<Button label={t("goToFirstPage")} variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
              />
            ) : list.loaded && hasFilters ? (
              <OcEmptyState variant="no-results"
                headingLevel={2}
                hint={t("filterReviewsHint")}
                action={
                  <Button
                    label={t("clearFilters")}
                    variant="secondary"
                    onClick={() => onNavigate({ status: [], q: "", page: 1, before: null }, true)}
                  />
                }>
                {t("noManagementReviewsMatch")}
              </OcEmptyState>
            ) : list.loaded ? (
              <OcEmptyState variant="first-use" keepsFilters headingLevel={2}
                hint={operator
                  ? t("recordAManagementReviewWithAttendeesRequiredReview")
                  : t("managementReviewsSelectedInYourAuditEngagementsAppear")}
                action={operator ? <Button data-create-action="true" label={t("newManagementReview")} variant="secondary" onClick={onCreateReview} /> : undefined}>
                {operator ? t("noManagementReviewsRecorded") : t("noManagementReviewsShared")}
              </OcEmptyState>
            ) : null}
          </>
        )}

        <OverlayPresence value={activePeek}>
          {(active) => {
            const { previousId, nextId } = active;
            return (
              <ReviewPeek
                access={access}
                reviewId={active.id}
                operator={operator}
                hasNavigation={active.hasNavigation}
                onPrevious={previousId
                  ? () => onNavigate({ peek: { kind: "review", id: previousId } }, { replace: true, settled: true })
                  : undefined}
                onNext={nextId
                  ? () => onNavigate({ peek: { kind: "review", id: nextId } }, { replace: true, settled: true })
                  : undefined}
                onClose={() => onNavigate({ peek: null }, { unwindPeek: true, settled: true })}
                fullHref={governanceHref({ ...route, reviewId: active.id })}
                onOpenFull={(id) => onNavigate({ reviewId: id, revision: null, engagementId: null, peek: null, tab: null })}
                onEdit={(id) => {
                  onNavigate({ peek: null }, { unwindPeek: true, settled: true });
                  onEditReview(id);
                }}
              />
            );
          }}
        </OverlayPresence>
        </ContentStack>
      </Page>
    </PageHostProvider>
  );
}
