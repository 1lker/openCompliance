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
import { LateFact, PersonCell } from "../ui/layout/RowFacts";
import { ContentStack, EmptyState, FilterBar, InlineFacts, Page, RecordPages, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { personFact } from "../ui/Person";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { StatusMark } from "../ui/status/StatusMark";
import { MANAGE_ACCESS_REVIEWS_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { accessReviewKeys, rememberAccessReview } from "./queries";
import { accessReviewsHref, accessReviewsSearch, type AccessReviewRoute, type AccessReviewTab } from "./route";
import AccessReviewSchedules from "./AccessReviewSchedules";
import { ReviewSystems, reviewProviders } from "./ReviewSystems";
import { systemLabel } from "./systems";
import StartAccessReviewDrawer from "./StartAccessReviewDrawer";
import { listAccessReviews, type AccessReview } from "./transport";

export function ReviewStatus({ review }: { review: AccessReview }) {
  const { t } = useTranslation("access-reviews");
  if (review.status === "completed") return <StatusMark form="done" label={t("signed")} />;
  return review.overdue
    ? <StatusMark form="attention" label={t("overdue")} />
    : <StatusMark form="progress" label={t("inReview")} />;
}

type Reviewed = Pick<AccessReview, "reviewer" | "systemReviewers">;

/** How many people other than the reviewer review a system of their own. */
function otherReviewers(review: Reviewed): number {
  return new Set(review.systemReviewers.map((item) => item.reviewer.id).filter((id) => id !== review.reviewer.id)).size;
}

/** The reviewers under a column of that name: no word before them. */
export function ReviewersCell({ review }: { review: Reviewed }) {
  const others = otherReviewers(review);
  const name = personFact(review.reviewer);
  return <PersonCell person={review.reviewer} label={others > 0 ? `${name} +${formatCount(others)}` : name} />;
}

/** The reviewer, and how many others review a system of their own. */
export function reviewers(review: Reviewed): string {
  const others = otherReviewers(review);
  const name = personFact(review.reviewer);
  return others > 0
    ? translate("reviewerNames", { name, count: others, formattedCount: formatCount(others) })
    : translate("reviewerName", { name });
}

function progress(review: AccessReview): string {
  if (review.status === "completed") {
    return translate("revokedCount", { count: review.revokedCount, formattedCount: formatCount(review.revokedCount) });
  }
  if (review.openChangeCount) return translate("pending", { count: review.openChangeCount, formattedCount: formatCount(review.openChangeCount) });
  return translate("progress", { decided: formatCount(review.decidedCount), total: formatCount(review.accountCount) });
}

/** `progress` under a column that names what is counted. */
function progressFigure(review: AccessReview): string {
  if (review.status === "completed") {
    return translate("decidedCount", { decided: formatCount(review.revokedCount), total: formatCount(review.accountCount) });
  }
  return review.openChangeCount
    ? progress(review)
    : translate("decidedCount", { decided: formatCount(review.decidedCount), total: formatCount(review.accountCount) });
}

/** The day that governs the review: its sign-off, or when it is due. */
function ReviewDate({ review }: { review: AccessReview }) {
  if (review.status === "completed") return review.signedOffAt ? <DateText value={review.signedOffAt} /> : null;
  const due = <DateText value={review.dueOn} />;
  return review.overdue ? <LateFact>{due}</LateFact> : due;
}

/**
 * DESIGN.md pattern 1 (register list): access reviews as one-column list rows (system, reviewer ·
 * progress · due or signed-off date, the review's state at the end), Open, Signed off and Repeating tabs
 * synced to the URL, and Start review as the page's one primary action.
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
  const queryClient = useQueryClient();
  const [starting, setStarting] = useState(false);
  const canStart = meets(access, MANAGE_ACCESS_REVIEWS_REQUIRES);
  // Only program management may start a review, so only they see the ones that repeat.
  const tabs: readonly { id: AccessReviewTab; label: string }[] = [
    { id: "in_review", label: t("open") },
    { id: "completed", label: t("signed") },
    ...(canStart ? [{ id: "repeating", label: t("repeating") } as const] : []),
  ];
  const { q } = route;
  const repeating = canStart && route.status === "repeating";
  const status = route.status === "completed" ? "completed" : "in_review";
  const search = useListSearch(t("searchReviews"), "q", t("searchReviewsPlaceholder"));
  const toPage = useCallback((page: number) => {
    onNavigateSearch(accessReviewsSearch({ status, page, q }), { replace: true, settled: true });
  }, [onNavigateSearch, status, q]);
  const records = usePagedRecordsQuery(
    accessReviewKeys.list(access, status),
    (before, signal) => listAccessReviews(access, status, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { enabled: !repeating, numbered: true, page: route.page, onPageChange: toPage },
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
        meta={<InlineFacts items={[reviewProviders(review).map(systemLabel).join(", "), reviewers(review), progress(review)]} />}
        metaTitle={[...new Set([review.reviewer, ...review.systemReviewers.map((item) => item.reviewer)].map((person) => personFact(person)))].join(", ")}
        date={<>{t(review.status === "completed" ? "signed" : "due")} <ReviewDate review={review} /></>}
        columns={[
          { key: "systems", size: "reason", content: <ReviewSystems source={review.source} providers={reviewProviders(review)} note={review.sourceNote} /> },
          { key: "reviewer", size: "person", content: <ReviewersCell review={review} /> },
          { key: "progress", size: "text", content: progressFigure(review) },
          { key: "date", size: "date", content: <ReviewDate review={review} /> },
        ]}
      />
    ),
  }];
  const factHeaders = [
    { key: "systems", label: t("source") },
    { key: "reviewer", label: t("reviewer") },
    { key: "progress", label: t(status === "completed" ? "revoked" : "decided") },
    { key: "date", label: t(status === "completed" ? "signed" : "due") },
  ];

  return (
    <Page
      type="register"
      title={t("reviews")}
      primaryAction={canStart ? (
        <Button data-create-action="true" data-command-id="start-access-review" label={t("start")} variant="primary" onClick={() => setStarting(true)} />
      ) : undefined}
      toolbar={(
        <ViewTabs
          label={t("status")}
          tabs={tabs.map((tab) => ({ ...tab, href: accessReviewsHref({ status: tab.id, q }) }))}
          currentId={repeating ? "repeating" : status}
          onSelect={(id) => onNavigateSearch(
            accessReviewsSearch({ q, status: tabs.find((tab) => tab.id === id)?.id }),
            { replace: true, settled: true },
          )}
          end={!repeating && (!records.page || reviews.length > 0) ? <FilterBar committedSearch={search.q}>{search.input}</FilterBar> : undefined}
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
              if (detail.review.repeat) void queryClient.invalidateQueries({ queryKey: accessReviewKeys.schedules(access), exact: true });
              setStarting(false);
              open(detail.review.id);
            }}
          />
        </OverlayPresence>
      )}
    >
      {repeating ? <AccessReviewSchedules access={access} onAccessChange={onAccessChange} /> : (
      <ContentStack>
        {records.page && reviews.length === 0 ? (
          <EmptyState
            headingLevel={2}
            variant="first-use"
            hint={route.status === "completed" ? t("signedHint") : t(canStart ? "startHint" : "assignedHint")}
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
            factHeaders={factHeaders}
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
      )}
    </Page>
  );
}
