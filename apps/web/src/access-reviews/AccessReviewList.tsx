import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, InlineFacts, Page, RecordPages, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { personFact } from "../ui/Person";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_ACCESS_REVIEWS_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { accessReviewKeys, rememberAccessReview } from "./queries";
import { accessReviewsHref, accessReviewsSearch, type AccessReviewRoute } from "./route";
import StartAccessReviewDrawer from "./StartAccessReviewDrawer";
import { listAccessReviews, type AccessReview, type AccessReviewStatus } from "./transport";

const TABS: readonly { id: AccessReviewStatus; label: string }[] = [
  { id: "in_review", label: "Open" },
  { id: "completed", label: "Signed off" },
];

export function reviewState(review: AccessReview): "in_review" | "overdue" | "completed" {
  if (review.status === "completed") return "completed";
  return review.overdue ? "overdue" : "in_review";
}

function progress(review: AccessReview): string {
  if (review.status === "completed") {
    return review.revokedCount === 1 ? "1 revoked" : `${review.revokedCount} revoked`;
  }
  if (review.openChangeCount) return review.openChangeCount === 1 ? "1 change pending" : `${review.openChangeCount} changes pending`;
  return `${review.decidedCount} of ${review.accountCount} decided`;
}

/**
 * DESIGN.md pattern 1 (register list): access reviews as one-column list rows (system, reviewer ·
 * progress · due or signed-off date, the review's state at the end), Open and Signed off tabs synced to
 * the URL, and Start review as the page's one primary action.
 */
export default function AccessReviewList({
  access,
  route,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: AccessReviewRoute;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [starting, setStarting] = useState(false);
  const canStart = meets(access, MANAGE_ACCESS_REVIEWS_REQUIRES);
  const { status } = route;
  const toPage = useCallback((page: number) => {
    onNavigateSearch(accessReviewsSearch({ status, page }), { replace: true, settled: true });
  }, [onNavigateSearch, status]);
  const records = usePagedRecordsQuery(
    accessReviewKeys.list(access, status),
    (before, signal) => listAccessReviews(access, status, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page: route.page, onPageChange: toPage },
  );
  const reviews = records.page?.items ?? [];

  const open = (id: string) => onNavigateSearch(accessReviewsSearch({ reviewId: id }), { settled: true });

  const columns: TableColumn<AccessReview>[] = [{
    key: "review",
    header: "Access review",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (review) => (
      <RowSummary
        title={(
          <Link
            href={accessReviewsHref({ reviewId: review.id })}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              open(review.id);
            }}
          >
            <bdi>{review.systemName}</bdi>
          </Link>
        )}
        status={<LifecycleText kind="access_review" state={reviewState(review)} />}
        meta={<InlineFacts items={[`Reviewer ${personFact(review.reviewer)}`, progress(review)]} />}
        metaTitle={personFact(review.reviewer)}
        date={review.status === "completed" && review.signedOffAt
          ? <>Signed off <DateText value={review.signedOffAt} /></>
          : <>Due <DateText value={review.dueOn} /></>}
      />
    ),
  }];

  return (
    <Page
      type="register"
      title="Access reviews"
      primaryAction={canStart ? (
        <Button label="Start review" variant="primary" onClick={() => setStarting(true)} />
      ) : undefined}
      toolbar={(
        <ViewTabs
          label="Review status"
          level="secondary"
          tabs={TABS.map((tab) => ({ ...tab, href: accessReviewsHref({ status: tab.id }) }))}
          currentId={route.status}
          onSelect={(id) => onNavigateSearch(
            accessReviewsSearch({ status: id === "completed" ? "completed" : "in_review" }),
            { replace: true, settled: true },
          )}
        />
      )}
      overlays={(
        <OverlayPresence value={starting}>
          <StartAccessReviewDrawer
            access={access}
            onClose={() => setStarting(false)}
            onAuthFailure={onAccessChange}
            onStarted={(detail) => {
              rememberAccessReview(queryClient, access, detail);
              setStarting(false);
              open(detail.review.id);
            }}
          />
        </OverlayPresence>
      )}
    >
      <ContentStack>
        {records.page && reviews.length === 0 ? (
          <EmptyState
            headingLevel={2}
            variant="first-use"
            hint={route.status === "completed"
              ? "A review appears here once every account is decided, every change and removal is recorded and it is signed off."
              : "Start a review to have someone confirm who should keep access to a system."}
          >
            {route.status === "completed" ? "No signed-off reviews yet" : "No open access reviews"}
          </EmptyState>
        ) : reviews.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label="Access reviews"
            data={reviews}
            idKey="id"
            columns={columns}
            isOneColumnList
            pagination={(
              <RecordPages label="Access review pages" page={records.pageNumber} hasMore={records.hasNext}
                pageSize={REGISTER_PAGE_SIZE} itemCount={reviews.length}
                isDisabled={records.busy} onChange={records.goTo}
                failure={records.pageFailed
                  ? { title: "Could not load this page of access reviews.", onRetry: records.retryPage, isRetrying: records.busy }
                  : undefined} />
            )}
          />
        ) : null}
        <ScopePageActions
          label="access reviews"
          status={records.status}
          hasOlder={false}
          load={() => records.load()}
        />
      </ContentStack>
    </Page>
  );
}
