import type { WorkspaceAccess } from "../api";
import { translate } from "../i18n/workspaceAdmin";
import { workRowHref, type MyWork, type WorkGroupKey } from "../my-work/transport";
import { queueRows, rowTitle, workKindLabel, WorkUrgency } from "../my-work/WorkTable";
import type { RecordCommand } from "../ui/CommandMenu";
import { workGlyph } from "../ui/MyWorkLayout";
import { isRoleRestricted } from "../workspace-session/selectors";
import { asRecent, OPENING_ROWS, recentToRead, recordAtHref } from "./recent";
import { recordKinds } from "./recordKinds";

/** The groups of My work that wait on the member now, the most urgent first. Later and undated work stays in My work. */
const WAITING_GROUPS: readonly WorkGroupKey[] = ["overdue", "waiting", "dueToday", "dueSoon"];

/**
 * The first of the member's own work, in My work's order and with Home's words for how late or near each is. Work on the
 * record that is open now is left out: its actions already stand first in the menu.
 */
export function waitingRecords(work: MyWork, access: WorkspaceAccess, openId: string | undefined): RecordCommand[] {
  const here = window.location.pathname + window.location.search;
  const isOpen = (href: string) => href === here || (openId !== undefined && recordAtHref(href) === openId);
  return WAITING_GROUPS.flatMap((group) => queueRows(work.groups[group].items, group))
    .map((row) => ({ row, href: workRowHref(row, row.group, access) }))
    .filter(({ href }) => !isOpen(href))
    .slice(0, OPENING_ROWS)
    .map(({ row, href }) => ({
      id: `work:${row.rowKey}`,
      label: rowTitle(row),
      group: translate("myWork.group.waitingForYou"),
      icon: workGlyph(row.kind),
      hint: workKindLabel(row.kind),
      note: <WorkUrgency item={row} asOf={work.asOf} />,
      href,
      opens: recordAtHref(href),
    }));
}

/**
 * The records the member opened last on this device, but not the one that is open now. The device keeps only their ids:
 * each is read again, so its name is current and a record that is gone or closed to the member is left out. A record
 * whose read would be recorded in Activity is not read. A row says only which register it is from.
 */
export async function recentRecords(
  key: string,
  openId: string | undefined,
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<RecordCommand[]> {
  const reads = recentToRead(key, openId, access).flatMap(({ slug, recordId }) => {
    const kind = recordKinds.find((candidate) => candidate.slug === slug);
    const read = kind?.read;
    return kind && read && !isRoleRestricted(access, kind.view) ? [() => read(access, recordId, signal)] : [];
  }).slice(0, OPENING_ROWS);
  const settled = await Promise.allSettled(reads.map((read) => read()));
  return settled.flatMap((result) => (result.status === "fulfilled" && result.value ? [asRecent({ ...result.value, hint: undefined })] : []));
}
