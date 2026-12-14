import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { myWorkQuery } from "../my-work/queries";
import { workRowHref, type WorkGroupKey, type WorkItem } from "../my-work/transport";
import { kindLabels, rowTitle } from "../my-work/WorkTable";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { DateText } from "../ui/DateText";
import { formatLateness } from "../ui/format";
import { InlineFacts } from "../ui/layout";
import type { InboxItem } from "../ui/overlay/NotificationCenter";
import { isRoleRestricted } from "../workspace-session/selectors";

/**
 * PREVIEW (catalog item 15): the in-app inbox is built from the member's own My work queue (the same read Home's
 * Needs attention uses, so it costs no extra request on Home), taking what is late, due today or waiting on them.
 * Read marks live in this browser only (`localStorage`); a real inbox needs a server-side notification feed with
 * per-member read receipts (see the catalog report).
 */
const INBOX_GROUPS: readonly WorkGroupKey[] = ["overdue", "dueToday", "waiting"];
const INBOX_LIMIT = 10;

function readMarksKey(access: WorkspaceAccess) {
  return `open-compliance.preview-inbox-read:${sessionScopeKey(access).join("|")}`;
}

function loadReadMarks(access: WorkspaceAccess): Set<string> {
  try {
    const raw: unknown = JSON.parse(window.localStorage.getItem(readMarksKey(access)) ?? "[]");
    return new Set(Array.isArray(raw) ? raw.filter((id): id is string => typeof id === "string") : []);
  } catch {
    return new Set();
  }
}

function saveReadMarks(access: WorkspaceAccess, marks: ReadonlySet<string>) {
  try {
    window.localStorage.setItem(readMarksKey(access), JSON.stringify([...marks]));
  } catch {
    // Without storage the marks last until the page reloads.
  }
}

function actionLabel(item: WorkItem): string {
  switch (item.primaryAction) {
    case "upload_evidence": return "Upload evidence";
    case "review_control": return "Review control";
    case "open_check": return "Open check";
    case "acknowledge_policy": return "Read and acknowledge";
    case "assign_owner": return "Assign owner";
    case "review_policy": return "Review policy";
    case "open_connection": return "Open connection";
    default: return `Open ${kindLabels[item.kind].toLowerCase()}`;
  }
}

function timeText(item: WorkItem, group: WorkGroupKey, asOf: string) {
  if (group === "overdue" && item.dueOn) return formatLateness(item.dueOn, asOf) ?? "Overdue";
  if (group === "dueToday") return "Due today";
  if (item.waitingSince) return <>Since <DateText value={item.waitingSince} /></>;
  return null;
}

function lineText(item: WorkItem, group: WorkGroupKey) {
  const facts = [kindLabels[item.kind]];
  if (group === "overdue" && item.dueOn) return <InlineFacts items={[...facts, <>Was due <DateText key="due" value={item.dueOn} /></>]} />;
  if (group === "waiting") facts.push("Waiting on you");
  if (item.kind === "failed_check") facts.push("Check failed");
  if (item.kind === "insufficient_evidence") facts.push("Insufficient evidence");
  return <InlineFacts items={facts} />;
}

export function useInbox(access: WorkspaceAccess | undefined) {
  const enabled = Boolean(access && !isRoleRestricted(access, "my-work"));
  const query = useQuery({
    ...myWorkQuery(access as WorkspaceAccess),
    enabled,
    meta: { shellBackground: true },
  });
  const [marks, setMarks] = useState<Set<string>>(() => (access ? loadReadMarks(access) : new Set()));

  const items = useMemo<InboxItem[]>(() => {
    const work = query.data;
    if (!access || !work) return [];
    return INBOX_GROUPS.flatMap((group) => work.groups[group].items.map((item) => ({ item, group })))
      .slice(0, INBOX_LIMIT)
      .map(({ item, group }) => {
        const id = `${group}:${item.kind}:${item.id}`;
        return {
          id,
          title: rowTitle(item),
          line: lineText(item, group),
          time: timeText(item, group, work.asOf),
          href: workRowHref(item, group, access),
          actionLabel: actionLabel(item),
          isUnread: !marks.has(id),
        };
      });
  }, [access, marks, query.data]);

  const markRead = useCallback((id: string) => {
    if (!access) return;
    setMarks((current) => {
      const next = new Set(current).add(id);
      saveReadMarks(access, next);
      return next;
    });
  }, [access]);

  const markAllRead = useCallback(() => {
    if (!access) return;
    setMarks((current) => {
      const next = new Set(current);
      for (const item of items) next.add(item.id);
      saveReadMarks(access, next);
      return next;
    });
  }, [access, items]);

  return {
    isEnabled: enabled,
    isLoading: enabled && query.isLoading,
    items,
    markRead,
    markAllRead,
    viewAllHref: workspaceHref("my-work"),
  };
}
