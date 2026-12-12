import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, Check, CheckCursor, CheckSummary, WorkspaceAccess } from "../api";
import type { ConfirmedReview404, ReviewNotFoundScope } from "../AuditorReview";
import { CheckDetailPending, WorkspacePending } from "../WorkspaceFeedback";
import { hrefForViewSearch } from "../routes/paths";
import { COMPACT_MEDIA_QUERY } from "../ui/breakpoints";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Page, PageFailure, SplitView } from "../ui/layout";
import { CheckDetail } from "./CheckDetail";
import { CheckTable } from "./CheckTable";
import { EMPTY_EVIDENCE_FILTERS, evidencePageSearch, hasActiveEvidenceFilters, type EvidenceFilters } from "./route";
import { useCheckDetailData } from "./useCheckDetailData";

function focusCompactDetail(target: HTMLElement | null) {
  if (window.matchMedia(COMPACT_MEDIA_QUERY).matches) target?.focus();
}

export default function EvidenceWorkspace({
  checks,
  cursor,
  nextCursor,
  filters = EMPTY_EVIDENCE_FILTERS,
  check,
  retentionDueAt,
  openingId,
  detailFailed = false,
  failedCheckId,
  onRetryDetail,
  followUpId,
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
  /** The cursor this page starts after; null on the newest page. */
  cursor: CheckCursor | null;
  nextCursor: CheckCursor | null;
  /** The check filters active in the URL. */
  filters?: EvidenceFilters;
  /** The opened check; absent while the detail of `openingId` is being read. */
  check?: Check;
  /** Scheduled deletion date for the opened check under the connector_receipts retention rule. */
  retentionDueAt?: string | null;
  /** The check the URL names while its detail is read; the list stays and the detail shows a placeholder. */
  openingId?: string;
  /** True when reading the opened check's detail failed while the Checks page itself loaded. */
  detailFailed?: boolean;
  /** The check whose detail failed to load, kept selected in the list beside the Retry banner. */
  failedCheckId?: string;
  /** Retries reading the failed check detail. */
  onRetryDetail?: () => void;
  /** Optional auditor follow-up ID deep-linked from My work or a shared URL. */
  followUpId?: string | null;
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  openDetail: boolean;
  restoreSelectionFocus: boolean;
  /** Optional section tabs rendered on the Page header divider. */
  tabs?: ReactNode;
  onFocusRestored: () => void;
  onSelect: (check: CheckSummary) => void;
  onFiltersChange?: (filters: EvidenceFilters, options?: { replace?: boolean }) => void;
  onEvidenceSynced: (evidence: Check) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const focusOnMount = useRef(openDetail);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const failedDetailRef = useRef<HTMLDivElement>(null);
  const selectedLinkRef = useRef<HTMLAnchorElement>(null);
  const focusDetailRef = useRef(false);
  const detailId = check?.id;
  const [listCollapsed, setListCollapsed] = useState(false);
  // On a narrow screen the check replaces the list; the way back returns focus to the row of the check just left.
  const shownCheckId = openingId ?? check?.id ?? failedCheckId;
  const lastShownCheckRef = useRef<string | undefined>(shownCheckId);
  const [returnFocusId, setReturnFocusId] = useState<string>();
  if (shownCheckId !== undefined) {
    lastShownCheckRef.current = shownCheckId;
  } else if (listCollapsed && lastShownCheckRef.current !== undefined) {
    setReturnFocusId(lastShownCheckRef.current);
    lastShownCheckRef.current = undefined;
  }
  useRecordTitle(openDetail ? check?.title : undefined);

  const detailData = useCheckDetailData({
    check,
    checks,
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

  useEffect(() => {
    if (!detailReady) return;
    if (detailId !== undefined && focusDetailRef.current) {
      focusDetailRef.current = false;
      focusCompactDetail(headingRef.current);
    }
  }, [detailId, detailReady]);

  useEffect(() => {
    if (!detailFailed || !focusDetailRef.current) return;
    focusDetailRef.current = false;
    focusCompactDetail(failedDetailRef.current);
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

  return (
    <Page type="split" tabs={tabs}>
      <SplitView
        list={(
          <CheckTable
            checks={checks}
            cursor={cursor}
            selectedId={openingId ?? check?.id ?? failedCheckId ?? ""}
            filters={filters}
            newestHref={cursor ? hrefForViewSearch(evidencePageSearch(null, filters)) : undefined}
            olderHref={nextCursor ? hrefForViewSearch(evidencePageSearch(nextCursor, filters)) : undefined}
            selectedLinkRef={selectedLinkRef}
            returnFocusId={returnFocusId}
            onReturnFocus={() => setReturnFocusId(undefined)}
            onSelect={(selected) => {
              onSelect(selected);
              focusDetailRef.current = true;
              window.requestAnimationFrame(() => {
                if (!headingRef.current) return;
                focusDetailRef.current = false;
                focusCompactDetail(headingRef.current);
              });
            }}
            onFiltersChange={onFiltersChange}
          />
        )}
        detail={check ? (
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
              showBack={listCollapsed}
              onEvidenceSynced={onEvidenceSynced}
              onReviewNotFound={onReviewNotFound}
              onAccessChange={onAccessChange}
            />
          )
        ) : openingId ? (
          <CheckDetailPending />
        ) : detailFailed ? (
          <ContentStack as="section" aria-label="Could not load check" tabIndex={-1} containerRef={failedDetailRef}>
            <PageFailure
              kind="load"
              headingLevel={2}
              title="Could not load check"
              description="This check could not be retrieved. Try again."
              onRetry={onRetryDetail}
            />
          </ContentStack>
        ) : hasActiveEvidenceFilters(filters) && checks.length === 0 && !listCollapsed ? (
          <ContentStack as="section" aria-label="No check selected">
            <Text color="secondary">Adjust or clear the filters to inspect a check.</Text>
          </ContentStack>
        ) : undefined}
        detailKey={openingId ?? check?.id ?? failedCheckId}
        detailLabel="Selected check"
        compactLayout="replace"
        onCollapsedChange={setListCollapsed}
      />
    </Page>
  );
}
