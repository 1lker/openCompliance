import { useEffect, useRef } from "react";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import type { ConfirmedReview404, ReviewNotFoundScope } from "../AuditorReview";
import { CheckDetail } from "./CheckDetail";
import { CheckTable } from "./CheckTable";

function focusNarrowDetail(heading: HTMLHeadingElement | null) {
  if (!window.matchMedia("(min-width: 48rem)").matches) heading?.focus();
}

export default function EvidenceWorkspace({
  checks,
  check,
  access,
  confirmedReview404,
  openDetail,
  restoreSelectionFocus,
  onFocusRestored,
  onSelect,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checks: Check[];
  check: Check;
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  openDetail: boolean;
  restoreSelectionFocus: boolean;
  onFocusRestored: () => void;
  onSelect: (check: Check) => void;
  onEvidenceSynced: (evidence: Check) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const focusOnMount = useRef(openDetail);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (restoreSelectionFocus) {
      if (window.matchMedia("(min-width: 48rem)").matches) {
        selectedButtonRef.current?.focus();
      } else {
        headingRef.current?.focus();
      }
      onFocusRestored();
      return;
    }
    if (focusOnMount.current) focusNarrowDetail(headingRef.current);
  }, [onFocusRestored, restoreSelectionFocus]);

  return (
    <div className="evidence-layout">
      <CheckTable
        checks={checks}
        selectedId={check.id}
        selectedButtonRef={selectedButtonRef}
        onSelect={(selected) => {
          onSelect(selected);
          window.requestAnimationFrame(() => focusNarrowDetail(headingRef.current));
        }}
      />
      <CheckDetail
        check={check}
        checks={checks}
        access={access}
        confirmedReview404={confirmedReview404}
        headingRef={headingRef}
        onBack={() => selectedButtonRef.current?.focus()}
        onEvidenceSynced={onEvidenceSynced}
        onReviewNotFound={onReviewNotFound}
        onAccessChange={onAccessChange}
      />
    </div>
  );
}
