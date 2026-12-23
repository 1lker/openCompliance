import { useMemo, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { AUDIT_ENGAGEMENT_LIST_PAGE_SIZE } from "../shared/limits";
import { ContentStack } from "../ui/layout";
import { Pager } from "../ui/states/Pager";

/**
 * One page of a list the engagement already holds in full, and the pager that belongs under it (none for a list that
 * fits on one page). `activeIndex` is the row whose detail is open: the list turns to its page when that row changes,
 * so a link to one record never opens on a page without it.
 */
export function usePinnedPage<T>(items: readonly T[], label: string, activeIndex = -1): { shown: readonly T[]; pager: ReactNode } {
  const [page, setPage] = useState(1);
  const [followed, setFollowed] = useState(-1);
  if (activeIndex !== followed) {
    setFollowed(activeIndex);
    if (activeIndex >= 0) setPage(Math.floor(activeIndex / AUDIT_ENGAGEMENT_LIST_PAGE_SIZE) + 1);
  }
  const current = Math.min(page, Math.max(1, Math.ceil(items.length / AUDIT_ENGAGEMENT_LIST_PAGE_SIZE)));
  const shown = useMemo(
    () => items.slice((current - 1) * AUDIT_ENGAGEMENT_LIST_PAGE_SIZE, current * AUDIT_ENGAGEMENT_LIST_PAGE_SIZE),
    [items, current],
  );
  const pager = items.length > AUDIT_ENGAGEMENT_LIST_PAGE_SIZE ? (
    <Pager label={label} page={current} pageSize={AUDIT_ENGAGEMENT_LIST_PAGE_SIZE} totalItems={items.length} onChange={setPage} />
  ) : null;
  return { shown, pager };
}

/** A pinned list whose rows are drawn by `children`, one page at a time. */
export function PinnedPages<T>({ items, label, activeIndex, children }: {
  items: readonly T[];
  /** What the list holds; it names the pager's landmark. */
  label: string;
  activeIndex?: number;
  children: (shown: readonly T[]) => ReactNode;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { shown, pager } = usePinnedPage(items, auditT("pinnedPages", { list: label }), activeIndex);
  if (!pager) return children(shown);
  return <ContentStack>{children(shown)}{pager}</ContentStack>;
}
