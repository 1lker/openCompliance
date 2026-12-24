import { translate } from "../i18n/controlsFrameworks";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { WHOLE_LIST_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { listControlsPage, type Control, type ControlListFilters } from "./transport";
import { controlRegisterKeys } from "./useControlRegister";

export type ControlSectionKey = "check_failed" | "needs_attention" | "review_overdue" | "no_evidence" | "current" | "excluded";

/** The register's groups in need order: the groups that ask for work come first and open, the rest start folded. */
export const CONTROL_SECTIONS: readonly { key: ControlSectionKey; label: string; isOpen: boolean }[] = [
  { key: "check_failed", get label() { return translate("checkFailed"); }, isOpen: true },
  { key: "needs_attention", get label() { return translate("needsAttention"); }, isOpen: true },
  { key: "review_overdue", get label() { return translate("reviewOverdueText"); }, isOpen: true },
  { key: "no_evidence", get label() { return translate("noEvidence"); }, isOpen: true },
  { key: "current", get label() { return translate("current"); }, isOpen: false },
  { key: "excluded", get label() { return translate("excludedAndRetired"); }, isOpen: false },
];

/** Rows a group shows before its `Show all <n>` link. */
export const SECTION_PREVIEW_ROWS = 6;

/**
 * The one group a control sits in, the first that matches from the top. The row keeps its own exact health mark;
 * the group is the coarse rank. A control whose health cannot be read is never counted as current.
 */
export function controlSection(control: Control): ControlSectionKey {
  const state = control.health?.state;
  if (control.retirement || control.applicability === "excluded" || state === "excluded" || state === "retired") {
    return "excluded";
  }
  if (state === "check_failed") return "check_failed";
  if (
    state === "check_insufficient"
    || state === "required_items_missing"
    || state === "stale"
    || state === "source_disconnected"
    || state === "needs_work"
  ) {
    return "needs_attention";
  }
  if (control.reviewState === "overdue") return "review_overdue";
  if (state === "current" || state === "due_soon") return "current";
  return "no_evidence";
}

/**
 * The whole register, read in large pages from the same list endpoint with the same filters and order, so it can be
 * grouped by health: the API filters and sorts the list but does not group it. Reads only while `firstPage` says
 * more follow; its total says how many pages there are, and they are read one after another, because together they
 * keep a small server busy for everyone else. `wholeRegister` drops the controls the first page holds.
 */
export function useRemainingControlPages(
  access: WorkspaceAccess,
  filters: ControlListFilters | null,
  firstPage: { hasMore: boolean; totalCount: number } | null,
) {
  const totalCount = firstPage?.totalCount ?? 0;
  return useQuery({
    queryKey: controlRegisterKeys.remaining(access, filters, totalCount),
    enabled: filters !== null && Boolean(firstPage?.hasMore),
    placeholderData: keepPreviousData,
    queryFn: async ({ signal }) => {
      const pageCount = Math.max(1, Math.ceil(totalCount / WHOLE_LIST_PAGE_SIZE));
      const controls: Control[] = [];
      for (let page = 1; page <= pageCount; page += 1) {
        const { controls: pageControls } = await listControlsPage(
          access,
          { ...filters, page, pageSize: WHOLE_LIST_PAGE_SIZE },
          withRequestTimeout(signal),
        );
        controls.push(...pageControls);
      }
      return controls;
    },
  });
}

/** The first page, then every control of the later pages it does not hold, in the register's order. */
export function wholeRegister(firstPage: readonly Control[], laterPages: readonly Control[]): Control[] {
  const seen = new Set(firstPage.map((control) => control.id));
  const whole = [...firstPage];
  for (const control of laterPages) {
    if (seen.has(control.id)) continue;
    seen.add(control.id);
    whole.push(control);
  }
  return whole;
}
