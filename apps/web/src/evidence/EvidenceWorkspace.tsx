import { useTranslation } from "react-i18next";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, Check, CheckCursor, CheckPage, CheckSummary, WorkspaceAccess } from "../api";
import type { ConfirmedReview404, ReviewNotFoundScope } from "../AuditorReview";
import { CheckDetailPending, WorkspacePending } from "../WorkspaceFeedback";
import type { RetentionBlocker } from "../evidence-retention/types";
import { hrefForViewSearch } from "../routes/paths";
import { COMPACT_MEDIA_QUERY } from "../ui/breakpoints";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Page, PageFailure } from "../ui/layout";
import { RecordNotFound } from "../ui/states";
import { CheckDetail } from "./CheckDetail";
import CheckPeek from "./CheckPeek";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { CheckFilters, CheckTable, useCheckSearch } from "./CheckTable";
import { EMPTY_EVIDENCE_FILTERS, evidencePageSearch, openCheckSearch, type EvidenceFilters } from "./route";
import { useCheckDetailData } from "./useCheckDetailData";

function focusCompactDetail(target: HTMLElement | null) {
  if (window.matchMedia(COMPACT_MEDIA_QUERY).matches) target?.focus();
}

export default function EvidenceWorkspace({
  checks,
  resultCounts,
  cursor,
  nextCursor,
  filters = EMPTY_EVIDENCE_FILTERS,
  check,
  retentionDueAt,
  retentionHolders,
  openingId,
  detailFailed = false,
  failedCheckId,
  missingCheckId,
  fullRecordId,
  onRetryDetail,
  followUpId,
  peekId = null,
  onPeekChange,
  access,
  confirmedReview404,
  openDetail,
  restoreSelectionFocus,
  tabs,
  onFocusRestored,
  onSelect,
  onFiltersChange,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checks: CheckSummary[];
  resultCounts?: CheckPage["resultCounts"];
  /** The cursor this page starts after; null on the newest page. */
  cursor: CheckCursor | null;
  nextCursor: CheckCursor | null;
  /** The check filters active in the URL. */
  filters?: EvidenceFilters;
  /** The opened check; absent while the detail of `openingId` is being read. */
  check?: Check;
  /** Scheduled deletion date for the opened check under the connector_receipts retention rule. */
  retentionDueAt?: string | null;
  /** Active holders of the opened check, read with its detail; absent when the member cannot read them. */
  retentionHolders?: RetentionBlocker[];
  /** The check the URL names while its detail is read; the list stays and the detail shows a placeholder. */
  openingId?: string;
  /** True when reading the opened check's detail failed while the Checks page itself loaded. */
  detailFailed?: boolean;
  /** The check whose detail failed to load, kept selected in the list beside the Retry banner. */
  failedCheckId?: string;
  /** The check the URL names whose detail read answered 404: the list stays and the detail says it was not found. */
  missingCheckId?: string;
  /** The check the URL names (`?check=`): its full record replaces the list, also while it is read. */
  fullRecordId?: string;
  /** Retries reading the failed check detail. */
  onRetryDetail?: () => void;
  /** Optional auditor follow-up ID deep-linked from My work or a shared URL. */
  followUpId?: string | null;
  /** The check the list's peek shows, from the URL; the list stays in place under it. */
  peekId?: string | null;
  /** Opens a check in the peek beside the list, or closes the peek with `null`. */
  onPeekChange?: (checkId: string | null) => void;
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  openDetail: boolean;
  restoreSelectionFocus: boolean;
  /** The page's tabs row, given the Checks filters for its right end (absent while a check replaces the list). */
  tabs?: (checkFilters: ReactNode | undefined) => ReactNode;
  onFocusRestored: () => void;
  onSelect: (check: CheckSummary) => void;
  onFiltersChange?: (filters: EvidenceFilters, options?: { replace?: boolean }) => void;
  onEvidenceSynced: (evidence: Check) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const focusOnMount = useRef(openDetail);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const failedDetailRef = useRef<HTMLDivElement>(null);
  const selectedLinkRef = useRef<HTMLAnchorElement>(null);
  const focusDetailRef = useRef(false);
  const detailId = check?.id;
  const groups = usePageGroups(access ?? { workspaceId: "demo", memberId: "demo" }, "evidence", {
    rows: checks, keyOf: (check) => check.status, peekId,
  });
  // A check named in the URL (`?check=`) is its full record, a page of its own with a way back to the list. The list
  // opens a check in the standard side peek instead (`?peek=`), like every other list (Linear's peek).
  const isFullRecord = Boolean(fullRecordId || check || openingId || detailFailed || missingCheckId);
  const search = useCheckSearch({ cursor, filters, active: !isFullRecord, onFiltersChange });
  useRecordTitle(missingCheckId ? t("evidence.checkNotFound") : openDetail ? check?.title : undefined);

  const detailData = useCheckDetailData({
    check,
    checks,
    retentionDueAt,
    retentionHolders,
    access,
    confirmedReview404,
    onEvidenceSynced,
    onReviewNotFound,
    onAccessChange,
  });

  // Hold the whole first-load split skeleton until the initial check's sub-queries settle so the
  // check list and detail regions appear together in one step with zero layout shift. Once shown,
  // switching checks keeps the list mounted and shows CheckDetailPending only in the detail pane.
  const [revealed, setRevealed] = useState(() => !check || !detailData.initialPending);
  if (!revealed && (!check || !detailData.initialPending)) {
    setRevealed(true);
  }
  const detailReady = revealed && !detailData.initialPending;

  // The full record replaces the list (opened from its peek, a link, Back or Forward), so focus moves to the record
  // at every width.
  useEffect(() => {
    if (fullRecordId) focusDetailRef.current = true;
  }, [fullRecordId]);

  useEffect(() => {
    if (!detailReady) return;
    if (detailId !== undefined && focusDetailRef.current) {
      focusDetailRef.current = false;
      headingRef.current?.focus();
    }
  }, [detailId, detailReady]);

  useEffect(() => {
    if (!detailFailed || !focusDetailRef.current) return;
    focusDetailRef.current = false;
    failedDetailRef.current?.focus();
  }, [detailFailed, failedCheckId]);

  useEffect(() => {
    if (!detailReady) return;
    if (restoreSelectionFocus) {
      if (window.matchMedia(COMPACT_MEDIA_QUERY).matches) {
        headingRef.current?.focus();
      } else {
        selectedLinkRef.current?.focus();
      }
      onFocusRestored();
      return;
    }
    if (focusOnMount.current) {
      focusOnMount.current = false;
      focusCompactDetail(headingRef.current);
    }
  }, [detailReady, onFocusRestored, restoreSelectionFocus]);

  if (!revealed) {
    return <WorkspacePending view="evidence" />;
  }

  const checksHref = hrefForViewSearch(evidencePageSearch(cursor, filters));
  const pageSearch = evidencePageSearch(cursor, filters);

  if (isFullRecord) {
    return (
      <Page type="register" tabs={tabs?.(undefined)}>
        {check ? (
          detailData.initialPending ? (
            <CheckDetailPending />
          ) : (
            <CheckDetail
              key={check.id}
              check={check}
              checks={checks}
              checksHref={checksHref}
              retentionDueAt={retentionDueAt ?? checks.find((item) => item.id === check.id)?.retentionDueAt ?? null}
              access={access}
              followUpId={followUpId}
              confirmedReview404={confirmedReview404}
              detailData={detailData}
              headingRef={headingRef}
              showBack
              onEvidenceSynced={onEvidenceSynced}
              onReviewNotFound={onReviewNotFound}
              onAccessChange={onAccessChange}
            />
          )
        ) : openingId ? (
          <CheckDetailPending />
        ) : detailFailed ? (
          <ContentStack as="section" aria-label={t("evidence.couldNotLoadCheck")} tabIndex={-1} containerRef={failedDetailRef}>
            <PageFailure
              kind="load"
              headingLevel={2}
              title={t("evidence.couldNotLoadCheck")}
              description={t("evidence.thisCheckCouldNotBeRetrievedTry")}
              onRetry={onRetryDetail}
            />
          </ContentStack>
        ) : missingCheckId ? (
          <RecordNotFound title={t("evidence.checkNotFound")} back={{ href: checksHref, label: t("evidence.backToChecks") }} />
        ) : (
          <CheckDetailPending />
        )}
      </Page>
    );
  }

  const checkFilters = onFiltersChange ? (
    <CheckFilters
      cursor={cursor}
      filters={filters}
      checksCount={checks.length}
      search={search}
      onFiltersChange={onFiltersChange}
    />
  ) : undefined;
  const peekIndex = peekId ? groups.visible.findIndex((item) => item.id === peekId) : -1;
  const peekSummary = peekIndex >= 0 ? groups.visible[peekIndex] : undefined;

  return (
    <Page type="register" tabs={tabs?.(checkFilters)}>
      <CheckTable
        groups={groups}
        resultCounts={resultCounts}
        checks={checks}
        cursor={cursor}
        selectedId={peekId ?? ""}
        filters={filters}
        newestHref={cursor ? hrefForViewSearch(evidencePageSearch(null, filters)) : undefined}
        olderHref={nextCursor ? hrefForViewSearch(evidencePageSearch(nextCursor, filters)) : undefined}
        selectedLinkRef={selectedLinkRef}
        detailShown={false}
        onSelect={(selected) => {
          search.discardPending();
          if (onPeekChange) onPeekChange(selected.id);
          else onSelect(selected);
        }}
        onClearFilters={onFiltersChange ? search.clearAll : undefined}
      />
      {access && peekId && (
        <CheckPeek
          access={access}
          checkId={peekId}
          openHref={hrefForViewSearch(openCheckSearch(pageSearch, { id: peekId }))}
          fallbackTitle={peekSummary?.title}
          focusKey={peekId}
          omitRowFacts
          hasNavigation={groups.visible.length > 1 && peekIndex >= 0}
          onPrevious={peekIndex > 0 ? () => onPeekChange?.(groups.visible[peekIndex - 1]!.id) : undefined}
          onNext={peekIndex >= 0 && peekIndex < groups.visible.length - 1 ? () => onPeekChange?.(groups.visible[peekIndex + 1]!.id) : undefined}
          onAccessError={onAccessChange}
          onClose={() => onPeekChange?.(null)}
        />
      )}
    </Page>
  );
}
