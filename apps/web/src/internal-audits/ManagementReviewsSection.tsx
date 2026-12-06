import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { MANAGEMENT_REVIEW_INPUTS, REVIEW_STATUS_LABELS } from "./constants";
import { managementReviewDetailQuery, managementReviewsQuery } from "./queries";
import { governanceHref, managementReviewHref, type GovernanceRoute } from "./route";
import { ReviewStatusText } from "./StatusBadges";
import type { ManagementReview, ManagementReviewStatus } from "./types";

const STATUS_OPTIONS = [
  { value: "", label: "All statuses" },
  ...(Object.keys(REVIEW_STATUS_LABELS) as ManagementReviewStatus[]).map((value) => ({
    value,
    label: REVIEW_STATUS_LABELS[value],
  })),
];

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
          <MetadataList>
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
  const listQuery = useQuery(managementReviewsQuery(access, route.status, route.before));
  useEffect(() => {
    const err = listQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [listQuery.error, onAccessChange]);

  const page = listQuery.data;
  const filtered = useMemo(() => {
    const reviews = page?.reviews ?? [];
    const term = route.q.trim().toLowerCase();
    if (!term) return reviews;
    return reviews.filter((review) => (
      review.title.toLowerCase().includes(term)
      || (review.summary ?? "").toLowerCase().includes(term)
    ));
  }, [page?.reviews, route.q]);

  const peekId = route.peek?.kind === "review" ? route.peek.id : null;
  const pageNumber = route.before ? 2 : 1;

  function openRow(review: ManagementReview) {
    if (narrow) {
      onNavigate({ reviewId: review.id, peek: null, tab: null });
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
          width: proportional(2.5),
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
                <Fact>Revision {review.revision}</Fact>
                <Fact>{review.attendees.length} {review.attendees.length === 1 ? "attendee" : "attendees"}</Fact>
              </Text>
            </VStack>
          ),
        },
        {
          key: "status",
          header: "Status",
          width: proportional(1),
          renderCell: (review) => <ReviewStatusText status={review.status} />,
        },
        {
          key: "inputs",
          header: "Inputs covered",
          width: proportional(1.1),
          renderCell: (review) => (
            <Text hasTabularNumbers>
              {review.addressedCount + review.notApplicableCount} of {MANAGEMENT_REVIEW_INPUTS.length}
            </Text>
          ),
        },
        {
          key: "date",
          header: "Meeting date",
          width: proportional(1.2),
          renderCell: (review) => (
            review.status === "completed"
              ? <DateText value={review.reviewDate} />
              : <DueText date={review.reviewDate} state={review.overdue ? "overdue" : "none"} />
          ),
        },
        {
          key: "decisions",
          header: "Decisions",
          width: proportional(0.7),
          align: "end",
          renderCell: (review) => <Text hasTabularNumbers>{review.decisions.length}</Text>,
        },
      ];

  const hasFilters = Boolean(route.status || route.q.trim());

  return (
    <VStack gap={4}>
      <HStack gap={3} vAlign="center" wrap="wrap">
        <TextInput
          label="Search management reviews"
          isLabelHidden
          placeholder="Search management reviews"
          type="search"
          value={route.q}
          onChange={(q) => onNavigate({ q, before: null }, true)}
          width={narrow ? "100%" : "min(100%, 20rem)"}
        />
        <Selector
          label="Status"
          isLabelHidden
          options={STATUS_OPTIONS}
          value={route.status}
          onChange={(value) => onNavigate({ status: value ?? "", before: null }, true)}
          width={narrow ? "100%" : "12rem"}
        />
        <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
          {page
            ? `Showing ${filtered.length} ${filtered.length === 1 ? "review" : "reviews"} · newest first`
            : "Loading management reviews"}
        </Text>
      </HStack>

      {listQuery.isError && (
        <Banner
          status="error"
          role="alert"
          title="Management reviews could not be loaded"
          description={page ? "Showing the last loaded list." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void listQuery.refetch()} />}
        />
      )}

      {!page && listQuery.isLoading ? (
        <VStack gap={2} role="status" aria-busy="true" aria-label="Loading management reviews">
          {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
        </VStack>
      ) : filtered.length > 0 ? (
        <VStack gap={3}>
          <Table
            aria-label="Management reviews"
            aria-busy={listQuery.isFetching}
            data={filtered}
            idKey="id"
            columns={columns}
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
          />
          {(route.before || page?.nextBefore) && (
            <Pagination
              variant="none"
              label="Management review pages"
              page={pageNumber}
              hasMore={Boolean(page?.nextBefore)}
              onChange={() => undefined}
              getPageHref={(target) => governanceHref({
                section: "reviews",
                status: route.status,
                q: route.q,
                before: target < pageNumber ? null : (page?.nextBefore ?? null),
              })}
            />
          )}
        </VStack>
      ) : page && hasFilters ? (
        <EmptyState
          headingLevel={2}
          title="No management reviews match"
          description="Change or clear the filters to see more reviews."
          actions={
            <Button
              label="Clear filters"
              variant="secondary"
              onClick={() => onNavigate({ status: "", q: "", before: null }, true)}
            />
          }
        />
      ) : page ? (
        <EmptyState
          headingLevel={2}
          title="No management reviews recorded"
          description={operator
            ? "Record a management review with attendees, the 8 clause 9.3.2 inputs, decisions, and assigned actions."
            : "Management reviews selected in your audit engagements appear here."}
          actions={operator ? <Button label="New management review" variant="secondary" onClick={onCreateReview} /> : undefined}
        />
      ) : null}

      {peekId && (
        <ReviewPeek
          access={access}
          reviewId={peekId}
          operator={operator}
          onClose={() => onNavigate({ peek: null })}
          onOpenFull={(id) => onNavigate({ reviewId: id, peek: null, tab: null })}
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
