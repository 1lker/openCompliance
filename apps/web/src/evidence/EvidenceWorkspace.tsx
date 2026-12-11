import { useEffect, useRef, type ReactNode } from "react";
import type { ApiError, Check, CheckCursor, CheckSummary, WorkspaceAccess } from "../api";
import type { ConfirmedReview404, ReviewNotFoundScope } from "../AuditorReview";
import { CheckDetailPending } from "../WorkspaceFeedback";
import { hrefForViewSearch } from "../routes/paths";
import { COMPACT_MEDIA_QUERY } from "../ui/breakpoints";
import { useRecordTitle } from "../ui/documentTitle";
import { Page, SplitView } from "../ui/layout";
import { CheckDetail } from "./CheckDetail";
import { CheckTable } from "./CheckTable";
import { EMPTY_EVIDENCE_FILTERS, evidencePageSearch, type EvidenceFilters } from "./route";

function focusCompactDetail(heading: HTMLHeadingElement | null) {
  if (window.matchMedia(COMPACT_MEDIA_QUERY).matches) heading?.focus();
}

export default function EvidenceWorkspace({
  checks,
  cursor,
  nextCursor,
  filters = EMPTY_EVIDENCE_FILTERS,
  check,
  retentionDueAt,
  openingId,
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
  const selectedLinkRef = useRef<HTMLAnchorElement>(null);
  const focusDetailRef = useRef(false);
  const detailId = check?.id;
  useRecordTitle(openDetail ? check?.title : undefined);

  useEffect(() => {
    if (detailId !== undefined && focusDetailRef.current) {
      focusDetailRef.current = false;
      focusCompactDetail(headingRef.current);
    }
  }, [detailId]);

  useEffect(() => {
    if (restoreSelectionFocus) {
      if (window.matchMedia(COMPACT_MEDIA_QUERY).matches) {
        headingRef.current?.focus();
      } else {
        selectedLinkRef.current?.focus();
      }
      onFocusRestored();
      return;
    }
    if (focusOnMount.current) focusCompactDetail(headingRef.current);
  }, [onFocusRestored, restoreSelectionFocus]);

  const checksHref = hrefForViewSearch(evidencePageSearch(cursor, filters));

  return (
    <Page type="split" tabs={tabs}>
      <SplitView
        list={(
          <CheckTable
            checks={checks}
            cursor={cursor}
            selectedId={openingId ?? check?.id ?? ""}
            filters={filters}
            newestHref={cursor ? hrefForViewSearch(evidencePageSearch(null, filters)) : undefined}
            olderHref={nextCursor ? hrefForViewSearch(evidencePageSearch(nextCursor, filters)) : undefined}
            selectedLinkRef={selectedLinkRef}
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
          <CheckDetail
            key={check.id}
            check={check}
            checks={checks}
            checksHref={checksHref}
            retentionDueAt={retentionDueAt ?? checks.find((item) => item.id === check.id)?.retentionDueAt ?? null}
            access={access}
            followUpId={followUpId}
            confirmedReview404={confirmedReview404}
            headingRef={headingRef}
            onBack={() => (selectedLinkRef.current ?? document.getElementById("checks-heading"))?.focus()}
            onEvidenceSynced={onEvidenceSynced}
            onReviewNotFound={onReviewNotFound}
            onAccessChange={onAccessChange}
          />
        ) : openingId ? (
          <CheckDetailPending />
        ) : undefined}
        detailKey={openingId ?? check?.id}
        detailLabel="Selected check"
      />
    </Page>
  );
}
