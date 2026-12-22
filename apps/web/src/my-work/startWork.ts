import { groupRecords, type WorkGroupKey, type WorkItem } from "./transport";
import type { GroupPageView } from "./useMyWork";

export type WorkView = { key: WorkGroupKey; view: GroupPageView };

function opensAsCard({ view }: WorkView): boolean {
  const kind = view.group.items[0]?.kind;
  return kind === "engagement" || kind === "finding";
}

/** The start card is not drawn over a group of several pages, whose pager describes the rows it shows. */
function hasPager({ view }: WorkView): boolean {
  return view.page > 1 || view.group.nextCursor !== null;
}

/**
 * The groups an outside role's My work shows. The group whose first item opens as the start card leads the page, also
 * past the waiting group, which holds the answers sent to an auditor. An auditor's start card lists the answers of its
 * own engagement, so those leave the waiting group for `answers`; another engagement's answers stay there. With no
 * card to list them, every group stays as it is.
 */
export function startViews(views: WorkView[]): { views: WorkView[]; answers: WorkItem[] } {
  const lead = views.slice(0, 2).find((entry, index) => (index === 0 || views[0]?.key === "waiting") && opensAsCard(entry));
  const first = lead?.view.group.items[0];
  if (!lead || !first || hasPager(lead)) return { views, answers: [] };
  const answers: WorkItem[] = [];
  const isOnCard = (item: WorkItem) => item.primaryAction === "decide_audit_answer" && item.parentId === first.id;
  const others = views.filter((entry) => entry !== lead).flatMap((entry) => {
    const { group } = entry.view;
    if (entry.key !== "waiting" || hasPager(entry)) return [entry];
    const items = group.items.filter((item) => !isOnCard(item));
    const removed = group.items.length - items.length;
    answers.push(...group.items.filter(isOnCard));
    if (items.length === 0) return [];
    return [{
      ...entry,
      view: { ...entry.view, group: { ...group, items, total: group.total - removed, records: groupRecords(group) - removed } },
    }];
  });
  return { views: [lead, ...others], answers };
}
