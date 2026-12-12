import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  FilterBar,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  RegisterTable,
  TightStack,
} from "../ui/layout";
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
import { governanceHref, managementReviewHref, type GovernanceRoute } from "./route";
import { ReviewStatusText } from "./StatusBadges";
import { listManagementReviews } from "./transport";
import type { ManagementReview, ManagementReviewStatus } from "./types";

const STATUS_OPTIONS = (Object.keys(REVIEW_STATUS_LABELS) as ManagementReviewStatus[]).map((value) => ({
  value,
  label: REVIEW_STATUS_LABELS[value],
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
  onOpenFull: (id: string) => void;
  onEdit: (id: string) => void;
}) {
  const detailQuery = useQuery(managementReviewDetailQuery(access, reviewId));

  const detail = detailQuery.data;
  const review = detail?.review;
  const fullHref = managementReviewHref(reviewId);
  const completedInputs = review ? review.addressedCount + review.notApplicableCount : 0;

  return (
    <PeekPanel
      title={review?.title ?? "Management review"}
      subtitle={review ? `MR-${review.id} · Revision ${review.revision}` : undefined}
      isOpen
      focusKey={reviewId}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      onClose={onClose}
      footer={review ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onOpenFull(review.id);
            }}
          />
          {operator && review.status === "draft" && (
            <Button label="Edit draft" variant="primary" onClick={() => onEdit(review.id)} />
          )}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <PeekSkeleton label="Loading management review" />
      ) : detailQuery.isError && !detail ? (
        <PageFailure
          kind="load"
          title="Could not load management review"
          description="It may not exist or may not be shared with you."
          onRetry={() => void detailQuery.refetch()}
        />
      ) : detail && review ? (
        <>
          <ContentStack>
            <ReviewStatusText status={review.status} />
            <Facts placement="peek">
              <MetadataListItem label="Meeting date">
                {review.status === "completed" ? (
                  <DateText value={review.reviewDate} />
                ) : (
                  <DueText
                    date={review.reviewDate}
                    state={review.overdue ? "overdue" : "none"}
                  />
                )}
              </MetadataListItem>
              <MetadataListItem label="Inputs covered">
                <Text hasTabularNumbers>{completedInputs} of {MANAGEMENT_REVIEW_INPUTS.length}</Text>
              </MetadataListItem>
              <MetadataListItem label="Attendees">
                <Text hasTabularNumbers>{review.attendees.length}</Text>
              </MetadataListItem>
              <MetadataListItem label="Decisions">
                <Text hasTabularNumbers>{review.decisions.length}</Text>
              </MetadataListItem>
              <MetadataListItem label="Actions">
                <Text hasTabularNumbers>{detail.actions.length}</Text>
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {review.summary && (
            <PeekBlock title="Summary">
              <WrittenText as="p">{review.summary}</WrittenText>
            </PeekBlock>
          )}
          <PeekBlock>
            <TightStack>
              <Link
                href={managementReviewHref(review.id, "inputs")}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  onOpenFull(review.id);
                }}
              >
                Required review topics · {completedInputs} of {MANAGEMENT_REVIEW_INPUTS.length} covered
              </Link>
              <Link href={managementReviewHref(review.id, "decisions")}>
                Decisions & actions · {review.decisions.length + detail.actions.length}
              </Link>
              <Link href={managementReviewHref(review.id, "history")}>
                History · {detail.revisionCount} {detail.revisionCount === 1 ? "revision" : "revisions"}
              </Link>
            </TightStack>
          </PeekBlock>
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

  const columns: TableColumn<ManagementReview>[] = [
    {
      key: "title",
      header: "Review",
      width: proportional(2.5, { minWidth: 0 }),
      renderCell: (review) => (
        <ItemLines
          lead={(
            <Link
              href={governanceHref({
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
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>MR-{review.id}</InlineFact>
              <InlineFact>{review.attendees.length} {review.attendees.length === 1 ? "attendee" : "attendees"}</InlineFact>
              <InlineFact>{review.decisions.length} {review.decisions.length === 1 ? "decision" : "decisions"}</InlineFact>
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (review) => <ReviewStatusText status={review.status} />,
    },
    {
      key: "inputs",
      header: "Inputs covered",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (review) => (
        <Text hasTabularNumbers>
          {review.addressedCount + review.notApplicableCount} of {MANAGEMENT_REVIEW_INPUTS.length}
        </Text>
      ),
    },
    {
      key: "date",
      header: "Meeting date",
      width: pixel(260),
      renderCell: (review) => (
        review.status === "completed"
          ? <DateText value={review.reviewDate} />
          : <DueText date={review.reviewDate} state={review.overdue ? "overdue" : "none"} />
      ),
    },
  ];

  const narrowColumns: TableColumn<ManagementReview>[] = [
    {
      key: "review",
      header: "Management review",
      width: proportional(1),
      renderCell: (review) => {
        const covered = review.addressedCount + review.notApplicableCount;
        return (
          <ItemLines
            lead={(
              <Link
                href={managementReviewHref(review.id)}
                aria-current={peekId === review.id ? "true" : undefined}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  openRow(review);
                }}
              >
                {review.title}
              </Link>
            )}
            supporting={(
              <InlineFacts>
                <InlineFact>MR-{review.id}</InlineFact>
                <InlineFact>{covered} of {MANAGEMENT_REVIEW_INPUTS.length} inputs</InlineFact>
                <InlineFact>{review.attendees.length} {review.attendees.length === 1 ? "attendee" : "attendees"}</InlineFact>
              </InlineFacts>
            )}
            body={(
              <InlineRow>
                <ReviewStatusText status={review.status} />
                {review.status === "completed" ? (
                  <DateText value={review.reviewDate} />
                ) : (
                  <DueText
                    date={review.reviewDate}
                    state={review.overdue ? "overdue" : "none"}
                  />
                )}
              </InlineRow>
            )}
          />
        );
      },
    },
  ];

  const hasFilters = route.status.length > 0 || Boolean(route.q.trim());
  const statusSummary = !list.loaded
    ? "Loading management reviews"
    : list.isDraining
      ? (list.isSearching ? "Searching management reviews" : "Loading management review page")
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? `Showing ${list.rangeStart}–${list.rangeEnd} of ${list.totalCount} reviews · newest first`
        : `Showing ${list.totalCount} ${list.totalCount === 1 ? "review" : "reviews"} · newest first`;

  const filterBar = (
    <FilterBar count={statusSummary}>
      <TextInput
        label="Search management reviews"
        isLabelHidden
        placeholder="Search reviews"
        type="search"
        value={route.q}
        onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Any status"
        hasClear
        options={STATUS_OPTIONS}
        value={route.status}
        onChange={(values) => onNavigate({ status: values, page: 1, before: null }, true)}
      />
    </FilterBar>
  );

  return (
    <Page
      type="register"
      title={shell.title}
      description={shell.description}
      primaryAction={shell.primaryAction}
      secondaryActions={shell.secondaryActions}
      toolbar={filterBar}
      facts={shell.facts}
      overlays={shell.overlays}
    >
      <ContentStack>

      {list.status === "unavailable" ? (
        <PageFailure
          kind="denied"
          title="Management reviews are not available in this workspace"
        />
      ) : (
        <>
          {list.status === "error" && (
            <PageFailure
              kind={list.loaded ? "refresh" : "load"}
              announcement="alert"
              title="Management reviews could not be loaded"
              description={list.loaded ? "Showing the last loaded list." : undefined}
              onRetry={list.retry}
            />
          )}

          {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
            <RegionSkeleton label="Loading management reviews" rows={3} />
          ) : list.items.length > 0 ? (
            <RegisterTable
              kind="records"
              aria-label="Management reviews"
              aria-busy={list.busy}
              data={list.items}
              idKey="id"
              columns={columns}
              narrowColumns={narrowColumns}
              verticalAlign="middle"
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={onRecentlySavedEnd}
              pagination={(route.page > 1 || list.hasMore) ? (
                <Pagination
                  label="Management review pages"
                  page={route.page}
                  totalPages={list.totalPages}
                  isDisabled={list.busy}
                  onChange={(target) => onNavigate({ page: target })}
                />
              ) : undefined}
            />
          ) : list.loaded && route.page > 1 && list.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No management reviews on this page"
              description="The register changed since this page was read."
              actions={<Button label="Go to first page" variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
            />
          ) : list.loaded && hasFilters ? (
            <EmptyState
              headingLevel={2}
              title="No management reviews match"
              description="Change or clear the filters to see more reviews."
              actions={
                <Button
                  label="Clear filters"
                  variant="secondary"
                  onClick={() => onNavigate({ status: [], q: "", page: 1, before: null }, true)}
                />
              }
            />
          ) : list.loaded ? (
            <EmptyState
              headingLevel={2}
              title="No management reviews recorded"
              description={operator
                ? "Record a management review with attendees, required review topics, decisions, and assigned actions."
                : "Management reviews selected in your audit engagements appear here."}
              actions={operator ? <Button label="New management review" variant="secondary" onClick={onCreateReview} /> : undefined}
            />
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
  );
}
