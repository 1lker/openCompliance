import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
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
  onClose,
  onOpenFull,
  onEdit,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  reviewId: string;
  operator: boolean;
  onClose: () => void;
  onOpenFull: (id: string) => void;
  onEdit: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const detailQuery = useQuery(managementReviewDetailQuery(access, reviewId));
  useEffect(() => {
    const err = detailQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, onAccessChange]);

  const detail = detailQuery.data;
  const review = detail?.review;
  const fullHref = managementReviewHref(reviewId);
  const completedInputs = review ? review.addressedCount + review.notApplicableCount : 0;

  return (
    <InfoDrawer
      title={review?.title ?? "Management review"}
      subtitle={review ? `MR-${review.id} · Revision ${review.revision}` : undefined}
      isOpen
      onClose={onClose}
      footer={review ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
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
        <VStack gap={3} role="status" aria-busy="true" aria-label="Loading management review">
          <Skeleton height="var(--spacing-6)" width="60%" />
          <Skeleton height="var(--spacing-10)" width="100%" />
          <Skeleton height="var(--spacing-12)" width="100%" />
        </VStack>
      ) : detailQuery.isError && !detail ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load management review"
          description="It may not exist or may not be shared with you."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
        />
      ) : detail && review ? (
        <VStack gap={4}>
          <ReviewStatusText status={review.status} />
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Review date">
              <DueText
                date={review.reviewDate}
                state={review.status === "draft" && review.overdue ? "overdue" : "none"}
              />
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
          </MetadataList>
          {review.summary && (
            <>
              <Divider />
              <VStack gap={1}>
                <Heading level={3} accessibilityLevel={2}>Summary</Heading>
                <WrittenText as="p">{review.summary}</WrittenText>
              </VStack>
            </>
          )}
          <Divider />
          <VStack gap={1}>
            <Link href={managementReviewHref(review.id, "inputs")} onClick={(event) => { event.preventDefault(); onOpenFull(review.id); }}>
              Inputs checklist · {completedInputs} of {MANAGEMENT_REVIEW_INPUTS.length} covered
            </Link>
            <Link href={managementReviewHref(review.id, "decisions")}>
              Decisions and actions · {review.decisions.length + detail.actions.length}
            </Link>
            <Link href={managementReviewHref(review.id, "history")}>
              History · {detail.revisionCount} {detail.revisionCount === 1 ? "revision" : "revisions"}
            </Link>
          </VStack>
        </VStack>
      ) : null}
    </InfoDrawer>
  );
}

/** Management reviews register table + peek (DESIGN.md pattern 1). */
export default function ManagementReviewsSection({
  access,
  route,
  operator,
  onNavigate,
  onCreateReview,
  onEditReview,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  operator: boolean;
  onNavigate: (next: Partial<GovernanceRoute>, replace?: boolean) => void;
  onCreateReview: () => void;
  onEditReview: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const queryKey = useMemo(() => governanceKeys.reviewList(access, route.status), [access, route.status]);
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listManagementReviews(access, { status: route.status, before }, signal).then((page) => ({
        items: page.reviews,
        nextBefore: page.nextBefore,
        total: page.total,
      })),
    [access, route.status],
  );
  const list = useGovernancePagedList({
    queryKey,
    readPage,
    pageNumber: route.page,
    searchTerm: route.q,
    matches: matchesReview,
    onAccessChange,
  });

  const peekId = route.peek?.kind === "review" ? route.peek.id : null;

  function openRow(review: ManagementReview) {
    if (narrow) {
      onNavigate({ reviewId: review.id, revision: null, engagementId: null, peek: null, tab: null });
    } else {
      onNavigate({ peek: { kind: "review", id: review.id } });
    }
  }

  const columns: TableColumn<ManagementReview>[] = narrow
    ? [{
        key: "review",
        header: "Management review",
        width: proportional(1),
        renderCell: (review) => {
          const covered = review.addressedCount + review.notApplicableCount;
          return (
            <VStack gap={1}>
              <Link
                href={managementReviewHref(review.id)}
                onClick={(event) => {
                  event.preventDefault();
                  openRow(review);
                }}
              >
                {review.title}
              </Link>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>MR-{review.id}</Fact>
                <Fact>{covered} of {MANAGEMENT_REVIEW_INPUTS.length} inputs</Fact>
                <Fact>{review.attendees.length} {review.attendees.length === 1 ? "attendee" : "attendees"}</Fact>
              </Text>
              <HStack gap={3} vAlign="center" wrap="wrap">
                <ReviewStatusText status={review.status} />
                <DueText
                  date={review.reviewDate}
                  state={review.status === "draft" && review.overdue ? "overdue" : "none"}
                />
              </HStack>
            </VStack>
          );
        },
      }]
    : [
        {
          key: "title",
          header: "Review",
          width: proportional(2.5, { minWidth: 0 }),
          renderCell: (review) => (
            <VStack gap={0.5}>
              <Link
                href={governanceHref({ section: "reviews", peek: { kind: "review", id: review.id } })}
                aria-current={peekId === review.id ? "true" : undefined}
                onClick={(event) => {
                  event.preventDefault();
                  openRow(review);
                }}
              >
                {review.title}
              </Link>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>MR-{review.id}</Fact>
                <Fact>{review.attendees.length} {review.attendees.length === 1 ? "attendee" : "attendees"}</Fact>
                <Fact>{review.decisions.length} {review.decisions.length === 1 ? "decision" : "decisions"}</Fact>
              </Text>
            </VStack>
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
          width: proportional(1.2, { minWidth: 0 }),
          renderCell: (review) => (
            review.status === "completed"
              ? <DateText value={review.reviewDate} />
              : <DueText date={review.reviewDate} state={review.overdue ? "overdue" : "none"} />
          ),
        },
      ];

  const hasFilters = Boolean(route.status || route.q.trim());
  const statusSummary = !list.loaded
    ? "Loading management reviews"
    : list.isDraining
      ? (list.isSearching ? "Searching management reviews" : "Loading management review page")
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? `Showing ${list.rangeStart}–${list.rangeEnd} of ${list.totalCount} reviews · newest first`
        : `Showing ${list.totalCount} ${list.totalCount === 1 ? "review" : "reviews"} · newest first`;

  return (
    <VStack gap={4}>
      <HStack gap={3} vAlign="center" wrap="wrap">
        <TextInput
          label="Search management reviews"
          isLabelHidden
          placeholder="Search reviews"
          type="search"
          value={route.q}
          onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <MultiSelector
          label="Status"
          isLabelHidden
          placeholder="Any status"
          hasClear
          options={STATUS_OPTIONS}
          value={route.status ? [route.status] : []}
          onChange={(values) => onNavigate({ status: values[values.length - 1] ?? "", page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
          {statusSummary}
        </Text>
      </HStack>

      {list.status === "unavailable" ? (
        <Banner
          status="warning"
          role="alert"
          title="Management reviews are not available in this workspace"
        />
      ) : (
        <>
          {list.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Management reviews could not be loaded"
              description={list.loaded ? "Showing the last loaded list." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          )}

          {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading management reviews">
              {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : list.items.length > 0 ? (
            <VStack gap={3}>
              <Table
                aria-label="Management reviews"
                aria-busy={list.busy}
                data={list.items}
                idKey="id"
                columns={columns}
                density="compact"
                dividers="rows"
                hasHover
                verticalAlign="middle"
              />
              {(route.page > 1 || list.hasMore) && (
                <Pagination
                  label="Management review pages"
                  page={route.page}
                  totalPages={list.totalPages}
                  isDisabled={list.busy}
                  onChange={(target) => onNavigate({ page: target })}
                />
              )}
            </VStack>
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
                  onClick={() => onNavigate({ status: "", q: "", page: 1, before: null }, true)}
                />
              }
            />
          ) : list.loaded ? (
            <EmptyState
              headingLevel={2}
              title="No management reviews recorded"
              description={operator
                ? "Record a management review with attendees, the 8 clause 9.3.2 inputs, decisions, and assigned actions."
                : "Management reviews selected in your audit engagements appear here."}
              actions={operator ? <Button label="New management review" variant="secondary" onClick={onCreateReview} /> : undefined}
            />
          ) : null}
        </>
      )}

      {peekId && (
        <ReviewPeek
          access={access}
          reviewId={peekId}
          operator={operator}
          onClose={() => onNavigate({ peek: null })}
          onOpenFull={(id) => onNavigate({ reviewId: id, revision: null, engagementId: null, peek: null, tab: null })}
          onEdit={(id) => {
            onNavigate({ peek: null }, true);
            onEditReview(id);
          }}
          onAccessChange={onAccessChange}
        />
      )}
    </VStack>
  );
}
