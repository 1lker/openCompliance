import { useListSearch } from "../routes/useListSearch";
import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { translate } from "../i18n/accessReviews";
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
import { ContentStack, EmptyState, FilterBar, InlineFacts, Page, RecordPages, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { personFact } from "../ui/Person";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { StatusMark } from "../ui/status/StatusMark";
import { MANAGE_ACCESS_REVIEWS_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { accessReviewKeys, rememberAccessReview } from "./queries";
import { accessReviewsHref, accessReviewsSearch, type AccessReviewRoute } from "./route";
import StartAccessReviewDrawer from "./StartAccessReviewDrawer";
import { listAccessReviews, type AccessReview, type AccessReviewStatus } from "./transport";

export function ReviewStatus({ review }: { review: AccessReview }) {
  const { t } = useTranslation("access-reviews");
  if (review.status === "completed") return <StatusMark form="done" label={t("signed")} />;
  return review.overdue
    ? <StatusMark form="attention" label={t("overdue")} />
    : <StatusMark form="progress" label={t("inReview")} />;
}

function progress(review: AccessReview): string {
  if (review.status === "completed") {
    return translate("revokedCount", { count: review.revokedCount, formattedCount: formatCount(review.revokedCount) });
  }
  if (review.openChangeCount) return translate("pending", { count: review.openChangeCount, formattedCount: formatCount(review.openChangeCount) });
  return translate("progress", { decided: formatCount(review.decidedCount), total: formatCount(review.accountCount) });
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
  const { t } = useTranslation("access-reviews");
  const tabs: readonly { id: AccessReviewStatus; label: string }[] = [
    { id: "in_review", label: t("open") },
    { id: "completed", label: t("signed") },
  ];
  const queryClient = useQueryClient();
  const [starting, setStarting] = useState(false);
  const canStart = meets(access, MANAGE_ACCESS_REVIEWS_REQUIRES);
  const { status, q } = route;
  const search = useListSearch(t("searchReviews"), "q", t("searchReviewsPlaceholder"));
  const toPage = useCallback((page: number) => {
    onNavigateSearch(accessReviewsSearch({ status, page, q }), { replace: true, settled: true });
  }, [onNavigateSearch, status, q]);
  const records = usePagedRecordsQuery(
    accessReviewKeys.list(access, status),
    (before, signal) => listAccessReviews(access, status, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page: route.page, onPageChange: toPage },
  );
  const reviews = records.page?.items ?? [];

  const visible = reviews.filter((review) => search.matches(review.systemName, personFact(review.reviewer)));
  const open = (id: string) => onNavigateSearch(accessReviewsSearch({ ...route, reviewId: id }), { settled: true });

  const columns: TableColumn<AccessReview>[] = [{
    key: "review",
    header: t("review"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (review) => (
      <RowSummary
        title={(
          <Link
            href={accessReviewsHref({ ...route, reviewId: review.id })}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              open(review.id);
            }}
          >
            <bdi>{review.systemName}</bdi>
          </Link>
        )}
        status={<ReviewStatus review={review} />}
        meta={<InlineFacts items={[t("reviewerName", { name: personFact(review.reviewer) }), progress(review)]} />}
        metaTitle={personFact(review.reviewer)}
        date={review.status === "completed" && review.signedOffAt
          ? <>{t("signed")} <DateText value={review.signedOffAt} /></>
          : <>{t("due")} <DateText value={review.dueOn} /></>}
        columns={[
          { key: "reviewer", size: "text", content: t("reviewerName", { name: personFact(review.reviewer) }) },
          { key: "progress", size: "text", content: progress(review) },
          { key: "date", size: "date", content: review.status === "completed" && review.signedOffAt ? <>{t("signed")} <DateText value={review.signedOffAt} /></> : <>{t("due")} <DateText value={review.dueOn} /></> },
        ]}
      />
    ),
  }];

  return (
    <Page
      type="register"
      title={t("reviews")}
      primaryAction={canStart ? (
        <Button label={t("start")} variant="primary" onClick={() => setStarting(true)} />
      ) : undefined}
      toolbar={(
        <ViewTabs
          label={t("status")}
          tabs={tabs.map((tab) => ({ ...tab, href: accessReviewsHref({ status: tab.id, q }) }))}
          currentId={route.status}
          onSelect={(id) => onNavigateSearch(
            accessReviewsSearch({ q, status: id === "completed" ? "completed" : "in_review" }),
            { replace: true, settled: true },
          )}
          end={!records.page || reviews.length > 0 ? <FilterBar committedSearch={search.q}>{search.input}</FilterBar> : undefined}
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
            hint={route.status === "completed" ? t("signedHint") : t("startHint")}
          >
            {route.status === "completed" ? t("noSigned") : t("noOpen")}
          </EmptyState>
        ) : reviews.length > 0 && !visible.length ? (
          <EmptyState variant="no-results" headingLevel={2} />
        ) : reviews.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={t("reviews")}
            data={visible}
            idKey="id"
            columns={columns}
            isOneColumnList
          />
        ) : null}
        {reviews.length > 0 && (
          <RecordPages label={t("pages")} page={records.pageNumber} hasMore={records.hasNext}
            pageSize={REGISTER_PAGE_SIZE} itemCount={reviews.length}
            isDisabled={records.busy} onChange={records.goTo}
            failure={records.pageFailed
              ? { title: t("pageFailed"), onRetry: records.retryPage, isRetrying: records.busy }
              : undefined} />
        )}
        <ScopePageActions
          label={t("listLabel")}
          status={records.status}
          hasOlder={false}
          load={() => records.load()}
        />
      </ContentStack>
    </Page>
  );
}
